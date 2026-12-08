"""Proxy URL normalization, credential redaction, and thread-safe proxy pool."""

from __future__ import annotations

import os
import random
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Literal
from urllib.parse import quote, urlsplit, urlunsplit

RotationPolicy = Literal["round_robin", "random"]

_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})


def _check_host_port(host: str, port_text: str) -> None:
    if not host.strip():
        raise ValueError("proxy host must not be empty")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError(f"invalid proxy port: {port_text!r}") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"proxy port out of range: {port}")


def parse_proxy_url(raw: str, *, default_scheme: str = "http") -> str:
    """Normalize standard URLs and `host:port[:user:pass]` / `user:pass@host:port` shorthands."""
    text = raw.strip()
    if not text:
        raise ValueError("proxy URL must not be empty")
    if default_scheme not in _SCHEMES:
        raise ValueError(f"unsupported default scheme: {default_scheme!r}")

    if "://" in text:
        parsed = urlsplit(text)
        scheme = parsed.scheme.lower()
        if scheme not in _SCHEMES:
            allowed = sorted(_SCHEMES)
            raise ValueError(f"unsupported proxy scheme {parsed.scheme!r}; expected one of {allowed}")
        if not parsed.hostname or parsed.port is None:
            raise ValueError(f"proxy URL must include host and port: {mask_proxy_url(text)!r}")
        return urlunsplit((scheme, parsed.netloc, parsed.path, "", ""))

    if "@" in text:
        creds, hostport = text.rsplit("@", 1)
        if ":" not in hostport:
            raise ValueError("proxy shorthand must include :port")
        host, port_s = hostport.rsplit(":", 1)
        _check_host_port(host, port_s)
        if ":" in creds:
            user, pwd = creds.split(":", 1)
            auth = f"{quote(user, safe='')}:{quote(pwd, safe='')}@"
        else:
            auth = f"{quote(creds, safe='')}@"
        return f"{default_scheme}://{auth}{host}:{int(port_s)}"

    parts = text.split(":")
    if len(parts) == 2:
        host, port_s = parts
        _check_host_port(host, port_s)
        return f"{default_scheme}://{host}:{int(port_s)}"
    if len(parts) == 4:
        host, port_s, user, pwd = parts
        _check_host_port(host, port_s)
        auth = f"{quote(user, safe='')}:{quote(pwd, safe='')}@"
        return f"{default_scheme}://{auth}{host}:{int(port_s)}"

    raise ValueError("invalid proxy format; expected scheme://[user:pass@]host:port or host:port[:user:pass]")


def mask_proxy_url(url: str | None) -> str | None:
    """Redact credentials in a proxy URL before logging or API output."""
    if not url:
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<invalid-proxy>"
    if not parts.hostname:
        return url
    hostport = f"{parts.hostname}:{parts.port}" if parts.port is not None else parts.hostname
    netloc = f"***@{hostport}" if (parts.username is not None or parts.password is not None) else hostport
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


class ProxyManager:
    """Thread-safe rotating & sticky proxy manager with per-endpoint cooldowns."""

    def __init__(
        self,
        proxies: Iterable[str] = (),
        *,
        policy: RotationPolicy = "round_robin",
        cooldown_seconds: float = 120.0,
        default_scheme: str = "http",
    ) -> None:
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds must be nonnegative")
        unique: list[str] = []
        seen: set[str] = set()
        for entry in proxies:
            if not entry or not entry.strip():
                continue
            norm = parse_proxy_url(entry, default_scheme=default_scheme)
            if norm not in seen:
                seen.add(norm)
                unique.append(norm)
        self._entries = unique
        self._policy: RotationPolicy = policy
        self._cooldown = cooldown_seconds
        self._index = 0
        self._penalties: dict[str, float] = {}
        self._bindings: dict[str, str] = {}
        self._lock = threading.Lock()

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        policy: RotationPolicy = "round_robin",
        cooldown_seconds: float = 120.0,
        default_scheme: str = "http",
    ) -> ProxyManager:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
        entries = [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]
        return cls(
            entries,
            policy=policy,
            cooldown_seconds=cooldown_seconds,
            default_scheme=default_scheme,
        )

    @classmethod
    def from_env(
        cls,
        *,
        list_var: str = "TTREV_PROXIES",
        file_var: str = "TTREV_PROXY_FILE",
        single_var: str = "TTREV_PROXY",
        policy: RotationPolicy = "round_robin",
        cooldown_seconds: float = 120.0,
    ) -> ProxyManager:
        items: list[str] = []
        file_path = os.environ.get(file_var)
        if file_path:
            lines = Path(file_path).expanduser().read_text(encoding="utf-8").splitlines()
            items.extend(ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#"))
        raw_list = os.environ.get(list_var, "")
        if raw_list:
            for chunk in raw_list.replace("\n", ",").split(","):
                if chunk.strip():
                    items.append(chunk.strip())
        single = os.environ.get(single_var)
        if single and single.strip():
            items.append(single.strip())
        return cls(items, policy=policy, cooldown_seconds=cooldown_seconds)

    def __len__(self) -> int:
        return len(self._entries)

    def __bool__(self) -> bool:
        return bool(self._entries)

    @property
    def active_count(self) -> int:
        now = time.monotonic()
        with self._lock:
            return sum(1 for p in self._entries if self._penalties.get(p, 0.0) <= now)

    def _select_locked(self, *, exclude: set[str] | None = None) -> str:
        if not self._entries:
            raise ValueError("proxy pool is empty")
        now = time.monotonic()
        skip = exclude or set()
        ready = [p for p in self._entries if p not in skip and self._penalties.get(p, 0.0) <= now]
        if not ready:
            fallback = [p for p in self._entries if p not in skip] or self._entries
            return min(fallback, key=lambda p: self._penalties.get(p, 0.0))

        if self._policy == "random":
            return random.choice(ready)

        n = len(self._entries)
        for _ in range(n):
            cand = self._entries[self._index % n]
            self._index = (self._index + 1) % n
            if cand in ready:
                return cand
        return ready[0]

    def next_proxy(self, *, exclude: Iterable[str] = ()) -> str:
        with self._lock:
            return self._select_locked(exclude=set(exclude))

    def bind(self, account_id: str) -> str:
        now = time.monotonic()
        with self._lock:
            cur = self._bindings.get(account_id)
            if cur is not None and self._penalties.get(cur, 0.0) <= now:
                return cur
            chosen = self._select_locked(exclude={cur} if cur else None)
            self._bindings[account_id] = chosen
            return chosen

    def rotate(
        self,
        account_id: str,
        *,
        penalize_previous: bool = True,
        current_proxy: str | None = None,
    ) -> str:
        norm_cur = parse_proxy_url(current_proxy) if current_proxy else None
        with self._lock:
            prev = self._bindings.pop(account_id, None) or norm_cur
            if prev is not None and penalize_previous and self._cooldown > 0:
                self._penalties[prev] = time.monotonic() + self._cooldown
            chosen = self._select_locked(exclude={prev} if prev else None)
            self._bindings[account_id] = chosen
            return chosen

    def mark_failed(self, proxy: str, *, cooldown_seconds: float | None = None) -> None:
        norm = parse_proxy_url(proxy)
        dur = self._cooldown if cooldown_seconds is None else max(0.0, cooldown_seconds)
        with self._lock:
            self._penalties[norm] = time.monotonic() + dur

    def mark_ok(self, proxy: str) -> None:
        norm = parse_proxy_url(proxy)
        with self._lock:
            self._penalties.pop(norm, None)
