"""Session-aware TikTok API client unifying HttpTransport, TicketGuard, and captcha hooks."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlencode, urlsplit

from .crypto import guard_client_header, guard_keygen, guard_parse_server
from .exceptions import (
    AuthExpiredError,
    CaptchaChallengeError,
    HttpTransportError,
    UpstreamApiError,
)
from .http import HttpTransport, RawResponse
from .identity.captcha import ChallengeInput, ChallengeResolver
from .params import append_query, default_query_params, format_user_agent
from .types import AccountState

_CHALLENGE_FIELDS = frozenset(
    {
        "captcha",
        "recaptcha",
        "recaptcha_token",
        "shark_ticket",
        "verify_ticket",
        "verify_center_decision_conf",
    }
)

_EXPIRED_CODES = frozenset({8, 9, 1006, 1007, "8", "9", "1006", "1007"})


class MobileClient:
    """High-level TikTok mobile client handling signing, common params, TicketGuard, and retries."""

    def __init__(
        self,
        account: AccountState,
        *,
        transport: HttpTransport | None = None,
        resolver: ChallengeResolver | None = None,
    ) -> None:
        self.account = account
        self.resolver = resolver
        base_headers = {
            "user-agent": format_user_agent(account.device, account.locale, build=account.build_id),
            "accept-encoding": "gzip",
            "sdk-version": "2",
            "x-tt-bypass-dp": "1",
            **account.extra_headers,
        }
        self._owns_transport = transport is None
        self.transport = transport or HttpTransport(
            account.device,
            build=account.build_id,
            proxy=account.proxy_url,
            default_headers=base_headers,
        )
        if account.cookies:
            self.transport.restore_cookies(account.cookies)
        self.last_response: RawResponse | None = None

    def _sync_resolver(self) -> None:
        hook = getattr(self.resolver, "attach_session", None)
        if callable(hook):
            try:
                hook(
                    device_id=self.account.device.device_id or "0",
                    install_id=self.account.device.install_id or "0",
                    channel=self.account.device.channel,
                    proxy=self.account.proxy_url,
                )
            except TypeError:
                hook(
                    device_id=self.account.device.device_id or "0",
                    install_id=self.account.device.install_id or "0",
                    channel=self.account.device.channel,
                )

    def ensure_guard_keys(self) -> tuple[str, str]:
        g = self.account.guard
        if g.private_hex and g.public_b64:
            return g.private_hex, g.public_b64
        priv, pub = guard_keygen(g.private_hex)
        g.private_hex = priv
        g.public_b64 = pub
        return priv, pub

    def _ingest_response(self, resp: RawResponse) -> None:
        self.last_response = resp
        tok = resp.headers.get("x-tt-token")
        if tok and self.account.session_token is not None:
            self.account.session_token = tok
        srv_tg = resp.headers.get("tt-ticket-guard-server-data")
        if srv_tg:
            try:
                parsed = guard_parse_server(srv_tg)
            except Exception:
                parsed = None
            if parsed is not None:
                self.account.guard.ticket = parsed[0]
                self.account.guard.ts_sign = parsed[1]

    def sync_cookies(self) -> AccountState:
        origins = [self.account.locale.api_host, self.account.locale.core_host]
        self.account.cookies = self.transport.dump_cookies(extra_origins=origins)
        return self.account

    def _prepare_headers(
        self,
        url: str,
        path: str,
        extra: Mapping[str, str] | None,
    ) -> dict[str, str]:
        is_passport = path.startswith("/passport/")
        hdrs: dict[str, str] = {k.lower(): str(v) for k, v in (extra or {}).items()}
        hdrs.setdefault("sdk-version", "2")
        hdrs.setdefault("x-tt-bypass-dp", "1")

        priv, pub = self.ensure_guard_keys()
        hdrs.setdefault("tt-ticket-guard-public-key", pub)
        hdrs.setdefault("tt-ticket-guard-version", "3")
        hdrs.setdefault("tt-ticket-guard-iteration-version", "0")

        if self.account.session_token:
            hdrs.setdefault("x-tt-token", self.account.session_token)
            if self.account.guard.ticket:
                hdrs.setdefault(
                    "tt-ticket-guard-client-data",
                    guard_client_header(
                        priv,
                        self.account.guard.ticket,
                        self.account.guard.ts_sign,
                        path,
                        int(time.time()),
                    ),
                )

        if is_passport:
            hdrs.setdefault("passport-sdk-version", "1")
            hdrs.setdefault("passport-sdk-settings", "x-tt-token")
            hdrs.setdefault("passport-sdk-sign", "x-tt-token")
            hdrs.setdefault("x-vc-bdturing-sdk-version", "2.4.4.i18n")
            ck = self.transport.cookies_for(url)
            csrf = ck.get("passport_csrf_token") or ck.get("passport_csrf_token_default")
            if csrf:
                hdrs.setdefault("x-tt-passport-csrf-token", csrf)

        return hdrs

    def decode_response(self, resp: RawResponse) -> dict[str, Any]:
        if not resp.ok:
            raise HttpTransportError(
                f"upstream HTTP {resp.status}",
                status_code=resp.status,
                body=resp.text[:500],
            )
        if not resp.content:
            raise UpstreamApiError("upstream returned empty 200 body", code="empty_body")
        try:
            payload = resp.json()
        except (ValueError, json.JSONDecodeError) as exc:
            raise UpstreamApiError("upstream returned invalid JSON", data=str(exc)) from exc
        if not isinstance(payload, dict):
            raise UpstreamApiError("upstream JSON root must be an object")

        data = payload.get("data")
        data_map = data if isinstance(data, dict) else {}
        message = payload.get("message")

        code = payload.get("error_code", payload.get("code"))
        if code in (None, 0, "0"):
            code = data_map.get("error_code", data_map.get("code"))

        status_code = payload.get("status_code")
        if status_code not in (None, 0, "0") and code in (None, 0, "0"):
            msg = str(payload.get("status_msg") or payload.get("message") or f"aweme error {status_code}")
            if status_code in _EXPIRED_CODES:
                raise AuthExpiredError(msg, code=status_code, data=payload)
            if any(bool(payload.get(k)) for k in _CHALLENGE_FIELDS) or status_code == 2136:
                raise CaptchaChallengeError(
                    msg,
                    code=status_code,
                    data=payload,
                    decision_conf=payload.get("verify_center_decision_conf"),
                    shark_ticket=payload.get("shark_ticket"),
                )
            raise UpstreamApiError(msg, code=status_code, data=payload)

        if (message in {"error", "exception"} or code not in (None, 0, "0")) and not data_map.get(
            "sms_code_key"
        ):
            desc = str(
                data_map.get("description")
                or payload.get("description")
                or data_map.get("message")
                or (message if message not in {None, "error", "exception"} else None)
                or f"api error {code}"
            )
            if any(bool(data_map.get(k)) for k in _CHALLENGE_FIELDS) or code in {
                2136,
                1105,
                1001,
                "2136",
                "1105",
                "1001",
            }:
                raise CaptchaChallengeError(
                    desc,
                    code=code,
                    data=data_map,
                    decision_conf=data_map.get("verify_center_decision_conf"),
                    shark_ticket=data_map.get("shark_ticket"),
                )
            if code in _EXPIRED_CODES:
                raise AuthExpiredError(desc, code=code, data=data_map)
            raise UpstreamApiError(desc, code=code, data=data_map)

        return payload

    def call(
        self,
        path: str,
        *,
        method: str = "POST",
        base_url: str | None = None,
        query: Mapping[str, Any] | None = None,
        form: Mapping[str, Any] | None = None,
        json_body: Any = None,
        raw_body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        include_common: bool = True,
        sign_opts: Mapping[str, Any] | None = None,
        check_url_device: bool = True,
        _allow_challenge_retry: bool = True,
    ) -> dict[str, Any]:
        host = (base_url or self.account.locale.api_host).rstrip("/")
        clean_path = urlsplit(path).path
        is_passport = clean_path.startswith("/passport/")

        qparams: dict[str, Any] = {}
        if include_common:
            qparams.update(
                default_query_params(
                    self.account.device,
                    self.account.locale,
                    build=self.account.build_id,
                )
            )
        if is_passport:
            qparams.setdefault("passport-sdk-version", "1")
            if method.upper() == "GET":
                qparams.setdefault("account_sdk_source", "app")
                qparams.setdefault("multi_login", "1")
        if query:
            qparams.update({k: v for k, v in query.items() if v is not None})

        fields = dict(form or {})
        if is_passport and method.upper() != "GET" and raw_body is None and json_body is None:
            fields.setdefault("account_sdk_source", "app")
            fields.setdefault("multi_login", "1")

        url = append_query(host + path, qparams)
        req_headers = self._prepare_headers(url, clean_path, headers)

        if method.upper() == "GET":
            if fields:
                url = append_query(url, fields)
            body_bytes = b""
        elif raw_body is not None:
            body_bytes = raw_body
        elif json_body is not None:
            body_bytes = json.dumps(json_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            req_headers.setdefault("content-type", "application/json; charset=utf-8")
        else:
            body_bytes = urlencode([(k, str(v)) for k, v in fields.items()]).encode("utf-8")
            req_headers.setdefault("content-type", "application/x-www-form-urlencoded; charset=UTF-8")

        resp = self.transport.send(
            method,
            url,
            headers=req_headers,
            body=body_bytes,
            sign_opts=sign_opts,
            check_url_device=check_url_device,
        )
        self._ingest_response(resp)
        try:
            return self.decode_response(resp)
        except CaptchaChallengeError as exc:
            if self.resolver is None or not _allow_challenge_retry:
                raise
            self._sync_resolver()
            answer = self.resolver.resolve(
                ChallengeInput(
                    code=exc.code,
                    message=str(exc),
                    decision_conf=exc.decision_conf,
                    shark_ticket=exc.shark_ticket,
                    raw_data=exc.data if isinstance(exc.data, dict) else {},
                )
            )
            retry_form = dict(form or {})
            retry_query = dict(query or {})
            if method.upper() == "GET" or json_body is not None:
                if answer.captcha:
                    retry_query["captcha"] = answer.captcha
                if answer.recaptcha_token:
                    retry_query["recaptcha_token"] = answer.recaptcha_token
                if answer.verify_ticket:
                    retry_query["verify_ticket"] = answer.verify_ticket
                retry_query.update(answer.extra_fields)
            else:
                if answer.captcha:
                    retry_form["captcha"] = answer.captcha
                if answer.recaptcha_token:
                    retry_form["recaptcha_token"] = answer.recaptcha_token
                if answer.verify_ticket:
                    retry_form["verify_ticket"] = answer.verify_ticket
                retry_form.update(answer.extra_fields)
            retry_headers = {**dict(headers or {}), **answer.extra_headers}
            return self.call(
                path,
                method=method,
                base_url=base_url,
                query=retry_query or query,
                form=retry_form if method.upper() != "GET" else form,
                json_body=json_body,
                raw_body=raw_body,
                headers=retry_headers,
                include_common=include_common,
                sign_opts=sign_opts,
                check_url_device=check_url_device,
                _allow_challenge_retry=False,
            )

    def close(self) -> None:
        if self._owns_transport:
            self.transport.close()

    def __enter__(self) -> MobileClient:
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()
