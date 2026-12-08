"""Signed HTTP transport layer built on `wreq` with lossless cookie serialization."""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

from .crypto import RequestSigner
from .exceptions import ConfigurationError, HttpTransportError
from .proxies import parse_proxy_url
from .types import DeviceProfile, StoredCookie

_SIGN_HEADER_KEYS = frozenset(
    {
        "x-argus",
        "x-gorgon",
        "x-khronos",
        "x-ladon",
        "x-ss-stub",
        "x-ss-req-ticket",
    }
)


def _load_wreq() -> tuple[Any, Any, Any, Any, Any, Any, Any, Any]:
    try:
        from wreq import Cookie, DnsOptions, Jar, Method, Proxy, SameSite
        from wreq.blocking import Client
        from wreq.redirect import Policy
    except ModuleNotFoundError as exc:
        raise ConfigurationError(
            "wreq is required for HTTP transport; install with `pip install 'ttrev[http]'`"
        ) from exc
    return Client, Cookie, DnsOptions, Jar, Method, Policy, Proxy, SameSite


@dataclass(frozen=True)
class RawResponse:
    status: int
    url: str
    headers: dict[str, str]
    content: bytes

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def text(self) -> str:
        raw = self.content
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        return raw.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.text)


def _normalize_origin(url: str, path: str = "/") -> str:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or parts.hostname is None:
        raise ValueError(f"cookie origin must be an HTTP(S) URL: {url!r}")
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def export_cookies(jar: Any, origins: Iterable[str]) -> list[StoredCookie]:
    origin_list = [_normalize_origin(o) for o in origins]
    out: list[StoredCookie] = []
    for c in jar.get_all():
        path = c.path or "/"
        if c.domain is not None:
            origin = _normalize_origin(f"https://{c.domain.lstrip('.')}", path)
        else:
            origin = next(
                (
                    cand
                    for cand in (_normalize_origin(item, path) for item in origin_list)
                    if jar.get(c.name, cand) is not None
                ),
                "",
            )
            if not origin:
                raise HttpTransportError(f"cannot determine host-only origin for cookie {c.name!r}")
        same_site: Literal["lax", "strict"] | None = (
            "lax" if c.same_site_lax else "strict" if c.same_site_strict else None
        )
        out.append(
            StoredCookie(
                name=c.name,
                value=c.value,
                domain=c.domain,
                path=c.path,
                max_age=c.max_age.total_seconds() if c.max_age is not None else None,
                expires=c.expires.isoformat() if c.expires is not None else None,
                http_only=c.http_only,
                secure=c.secure,
                same_site=same_site,
                url=origin,
            )
        )
    return out


def import_cookies(jar: Any, items: Iterable[StoredCookie]) -> None:
    _, cookie_cls, _, _, _, _, _, same_site_enum = _load_wreq()
    jar.clear()
    for item in items:
        ss = (
            same_site_enum.Lax
            if item.same_site == "lax"
            else same_site_enum.Strict
            if item.same_site == "strict"
            else None
        )
        cookie = cookie_cls(
            item.name,
            item.value,
            domain=item.domain,
            path=item.path,
            max_age=timedelta(seconds=item.max_age) if item.max_age is not None else None,
            expires=datetime.fromisoformat(item.expires) if item.expires is not None else None,
            http_only=item.http_only,
            secure=item.secure,
            same_site=ss,
        )
        jar.add(cookie, _normalize_origin(item.url, cookie.path or "/"))


def _decode_header(val: Any) -> str:
    return bytes(val).decode("latin1") if isinstance(val, (bytes, bytearray, memoryview)) else str(val)


def _read_resp(resp: Any) -> RawResponse:
    raw = bytes(resp.bytes())
    hdrs: dict[str, str] = {}
    for name in resp.headers.keys():  # noqa: SIM118
        k = _decode_header(name).lower()
        v = resp.headers.get(k)
        if v is not None:
            hdrs[k] = _decode_header(v)
    return RawResponse(status=resp.status.as_int(), url=str(resp.url), headers=hdrs, content=raw)


class HttpTransport:
    """Persistent `wreq` HTTP transport with sticky proxy, cookies, and automatic signing."""

    def __init__(
        self,
        device: DeviceProfile | Mapping[str, Any],
        *,
        build: str | None = None,
        proxy: str | None = None,
        default_headers: Mapping[str, str] | None = None,
        client_options: Mapping[str, Any] | None = None,
    ) -> None:
        client_cls, _, dns_cls, _, method_enum, policy_cls, proxy_cls, _ = _load_wreq()
        self._methods = method_enum
        self.signer = RequestSigner(device, build=build)
        self.default_headers: dict[str, str] = {k.lower(): str(v) for k, v in (default_headers or {}).items()}
        opts: dict[str, Any] = dict(client_options or {})
        opts.setdefault("cookie_store", True)
        opts.setdefault("redirect", policy_cls.limited(5))
        opts.setdefault("dns_options", dns_cls(system_dns=True))
        opts.setdefault("timeout", timedelta(seconds=30))
        opts.setdefault("connect_timeout", timedelta(seconds=15))
        self.proxy_url: str | None = parse_proxy_url(proxy) if proxy else None
        if self.proxy_url:
            opts["proxies"] = [proxy_cls.all(self.proxy_url)]
        self._client = client_cls(**opts)
        self._closed = False
        self._origins: set[str] = set()

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def device(self) -> DeviceProfile:
        return self.signer.device

    @property
    def build_id(self) -> str:
        return self.signer.build_id

    def set_device(
        self,
        device: DeviceProfile | Mapping[str, Any] | None = None,
        **updates: Any,
    ) -> DeviceProfile:
        return self.signer.set_device(device, **updates)

    def _check_open(self) -> None:
        if self._closed:
            raise HttpTransportError("HttpTransport is closed")

    @property
    def cookie_jar(self) -> Any:
        self._check_open()
        jar = self._client.cookie_jar
        if jar is None:
            raise HttpTransportError("wreq cookie store unavailable")
        return jar

    def send(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
        sign: bool = True,
        sign_opts: Mapping[str, Any] | None = None,
        check_url_device: bool = True,
    ) -> RawResponse:
        self._check_open()
        self._origins.add(_normalize_origin(url))

        merged = dict(self.default_headers)
        for k, v in (headers or {}).items():
            merged[k.lower()] = str(v)

        if sign:
            for key in _SIGN_HEADER_KEYS:
                merged.pop(key, None)
            signed = self.signer.sign(
                url,
                method=method,
                headers=merged,
                body=body,
                check_url_device=check_url_device,
                **dict(sign_opts or {}),
            )
            req_headers = {**merged, **signed.headers}
        else:
            req_headers = merged

        verb = getattr(self._methods, method.upper())
        try:
            with self._client.request(verb, url, headers=req_headers, body=body if body else None) as resp:
                return _read_resp(resp)
        except Exception as exc:
            raise HttpTransportError(f"HTTP {method.upper()} transport error: {exc}") from exc

    def get(self, url: str, **kwargs: Any) -> RawResponse:
        return self.send("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> RawResponse:
        return self.send("POST", url, **kwargs)

    def put(self, url: str, **kwargs: Any) -> RawResponse:
        return self.send("PUT", url, **kwargs)

    def cookies_for(self, url: str) -> dict[str, str]:
        parts = urlsplit(url)
        host = parts.hostname
        if host is None:
            raise ValueError("cookie URL must include a host")
        host = host.lower()
        req_path = parts.path or "/"
        out: dict[str, str] = {}
        for c in self.cookie_jar.get_all():
            cpath = c.path or "/"
            if req_path != cpath and not req_path.startswith(cpath.rstrip("/") + "/"):
                continue
            if c.secure and parts.scheme != "https":
                continue
            if c.domain is None:
                lookup = urlunsplit((parts.scheme, parts.netloc, cpath, "", ""))
                if self.cookie_jar.get(c.name, lookup) is None:
                    continue
            else:
                dom = c.domain.lstrip(".").lower()
                if host != dom and not host.endswith("." + dom):
                    continue
            out[c.name] = c.value
        return out

    def put_cookie(self, name: str, value: str, url: str) -> None:
        _, cookie_cls, _, _, _, _, _, _ = _load_wreq()
        self._origins.add(_normalize_origin(url))
        self.cookie_jar.add(cookie_cls(name, value, path="/"), url)

    def dump_cookies(self, extra_origins: Iterable[str] = ()) -> list[StoredCookie]:
        return export_cookies(self.cookie_jar, [*self._origins, *extra_origins])

    def restore_cookies(self, items: Iterable[StoredCookie]) -> None:
        data = list(items)
        for item in data:
            self._origins.add(_normalize_origin(item.url))
        import_cookies(self.cookie_jar, data)

    def clear_cookies(self) -> None:
        self.cookie_jar.clear()

    def close(self) -> None:
        if not self._closed:
            self._client.close()
            self._closed = True

    def __enter__(self) -> HttpTransport:
        self._check_open()
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()
