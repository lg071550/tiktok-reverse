"""Configuration for the ttrev FastAPI server."""

from __future__ import annotations

import base64
import binascii
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..crypto import DEFAULT_BUILD_ID
from ..identity.registrar import JSON_REGISTER_URL
from ..proxies import RotationPolicy, parse_proxy_url


@dataclass(frozen=True)
class ServerSettings:
    api_key: str
    default_build_id: str = DEFAULT_BUILD_ID
    default_api_host: str = "https://api16-normal-useast5.tiktokv.us"
    default_core_host: str = "https://api16-core-useast5.tiktokv.us"
    default_proxy: str | None = None
    proxy_urls: tuple[str, ...] = ()
    proxy_policy: RotationPolicy = "round_robin"
    proxy_cooldown_seconds: float = 120.0
    randomize_devices: bool = True
    register_endpoint: str = JSON_REGISTER_URL
    attempt_ttl_seconds: int = 3600
    rate_limit_per_minute: int = 120
    max_body_bytes: int = 100_000_000
    enable_docs: bool = False
    solve_captchas: bool = True
    client_pool_size: int = 64
    extra_device: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.api_key:
            raise ValueError("api_key must not be empty")
        if self.attempt_ttl_seconds <= 0:
            raise ValueError("attempt_ttl_seconds must be positive")
        if self.rate_limit_per_minute <= 0:
            raise ValueError("rate_limit_per_minute must be positive")
        if self.max_body_bytes <= 0:
            raise ValueError("max_body_bytes must be positive")
        if self.client_pool_size <= 0:
            raise ValueError("client_pool_size must be positive")
        if self.proxy_cooldown_seconds < 0:
            raise ValueError("proxy_cooldown_seconds must be nonnegative")
        if self.default_proxy:
            parse_proxy_url(self.default_proxy)
        for p in self.proxy_urls:
            parse_proxy_url(p)


def _env_proxies() -> tuple[str, ...]:
    items: list[str] = []
    proxy_file = os.environ.get("TTREV_PROXY_FILE")
    if proxy_file:
        lines = Path(proxy_file).expanduser().read_text(encoding="utf-8").splitlines()
        items.extend(ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#"))
    raw = os.environ.get("TTREV_PROXIES", "")
    if raw:
        for chunk in raw.replace("\n", ",").split(","):
            if chunk.strip():
                items.append(chunk.strip())
    single = os.environ.get("TTREV_PROXY")
    if single and single.strip():
        items.append(single.strip())
    deduped: list[str] = []
    seen: set[str] = set()
    for item in items:
        norm = parse_proxy_url(item)
        if norm not in seen:
            seen.add(norm)
            deduped.append(norm)
    return tuple(deduped)


def settings_from_env() -> tuple[ServerSettings, Path, bytes]:
    api_key = os.environ.get("TTREV_API_KEY")
    if not api_key:
        raise RuntimeError("TTREV_API_KEY is required")

    raw_key = os.environ.get("TTREV_STORE_KEY") or os.environ.get("TTREV_VAULT_KEY")
    if not raw_key:
        raise RuntimeError("TTREV_STORE_KEY is required (32 bytes base64)")
    try:
        store_key = base64.b64decode(raw_key, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("TTREV_STORE_KEY must be valid base64") from exc
    if len(store_key) != 32:
        raise ValueError("TTREV_STORE_KEY must decode to 32 bytes")

    store_path = Path(
        os.environ.get("TTREV_STORE_PATH") or os.environ.get("TTREV_VAULT_PATH") or "~/.ttrev/state.sqlite"
    ).expanduser()
    dev_json = os.environ.get("TTREV_DEVICE_JSON")
    extra_device: dict[str, Any] = {}
    if dev_json:
        parsed = json.loads(dev_json)
        if not isinstance(parsed, dict):
            raise ValueError("TTREV_DEVICE_JSON must be a JSON object")
        extra_device = parsed

    pol_raw = os.environ.get("TTREV_PROXY_POLICY", "round_robin").strip().lower()
    policy: RotationPolicy = "random" if pol_raw == "random" else "round_robin"
    settings = ServerSettings(
        api_key=api_key,
        default_build_id=os.environ.get("TTREV_BUILD") or DEFAULT_BUILD_ID,
        default_api_host=os.environ.get("TTREV_API_HOST") or ServerSettings.default_api_host,
        default_core_host=os.environ.get("TTREV_CORE_HOST") or ServerSettings.default_core_host,
        default_proxy=os.environ.get("TTREV_PROXY") or None,
        proxy_urls=_env_proxies(),
        proxy_policy=policy,
        proxy_cooldown_seconds=float(os.environ.get("TTREV_PROXY_COOLDOWN_SECONDS", "120")),
        randomize_devices=os.environ.get("TTREV_RANDOMIZE_DEVICES", "true").lower()
        not in {"0", "false", "no"},
        register_endpoint=os.environ.get("TTREV_REGISTER_ENDPOINT") or JSON_REGISTER_URL,
        enable_docs=os.environ.get("TTREV_ENABLE_DOCS", "").lower() in {"1", "true", "yes"},
        solve_captchas=os.environ.get("TTREV_SOLVE_CAPTCHAS", "true").lower() not in {"0", "false", "no"},
        extra_device=extra_device,
    )
    return settings, store_path, store_key
