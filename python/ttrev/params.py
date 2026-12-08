"""Android User-Agent, common query parameters, and device-register header builders."""

from __future__ import annotations

import time
import uuid
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .crypto import get_build
from .types import DeviceProfile, LocaleConfig

_DPI_BUCKETS = (
    (120, "ldpi"),
    (160, "mdpi"),
    (240, "hdpi"),
    (320, "xhdpi"),
    (480, "xxhdpi"),
    (640, "xxxhdpi"),
)


def _parse_resolution(resolution: str) -> tuple[int, int]:
    parts = resolution.split("x")
    if len(parts) != 2:
        raise ValueError("device.resolution must be WIDTHxHEIGHT")
    try:
        w, h = int(parts[0]), int(parts[1])
    except ValueError as exc:
        raise ValueError("device.resolution must be WIDTHxHEIGHT") from exc
    if w <= 0 or h <= 0 or resolution != f"{w}x{h}":
        raise ValueError("device.resolution must be WIDTHxHEIGHT")
    return w, h


def compact_version_code(app_version: str) -> int:
    parts = app_version.split(".")
    if len(parts) != 3:
        raise ValueError("app_version must be MAJOR.MINOR.PATCH")
    try:
        major, minor, patch = (int(p) for p in parts)
    except ValueError as exc:
        raise ValueError("app_version must be MAJOR.MINOR.PATCH") from exc
    if min(major, minor, patch) < 0 or minor > 99 or patch > 99:
        raise ValueError("app_version must be MAJOR.MINOR.PATCH")
    return (major * 100 + minor) * 100 + patch


def density_label(dpi: int) -> str:
    _, label = min(_DPI_BUCKETS, key=lambda item: abs(item[0] - dpi))
    return label


def format_user_agent(
    device: DeviceProfile,
    locale: LocaleConfig | None = None,
    *,
    build: str | None = None,
) -> str:
    meta = get_build(build)
    loc = locale or LocaleConfig()
    vcode = device.version_code or meta["version_code"]
    return (
        f"{meta['package']}/{vcode} "
        f"(Linux; U; Android {device.android_release}; {loc.locale}; "
        f"{device.model}; Build/{device.build_id}; "
        f"Cronet/TTNetVersion:{meta['ttnet_version']} QuicVersion:{meta['quic_version']})"
    )


def default_query_params(
    device: DeviceProfile,
    locale: LocaleConfig | None = None,
    *,
    build: str | None = None,
    now_ms: int | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, str]:
    meta = get_build(build)
    loc = locale or LocaleConfig()
    ms = now_ms if now_ms is not None else time.time_ns() // 1_000_000
    if ms < 0:
        raise ValueError("now_ms must be nonnegative")

    app_ver = device.app_version or meta["app_version"]
    vcode = device.version_code or meta["version_code"]
    app_id = device.app_id or meta["app_id"]
    w, h = _parse_resolution(device.resolution)
    sec = ms // 1000
    install_ts = loc.last_install_time if loc.last_install_time is not None else sec - 3600

    params: dict[str, Any] = {
        "_rticket": ms,
        "ts": sec,
        "is_pad": 0,
        "host_abi": device.abi,
        "app_version": vcode,
        "ab_version": app_ver,
        "ac": "mobile",
        "ac2": "unknown",
        "aid": app_id,
        "app_name": "musical_ly",
        "app_type": "normal",
        "build_number": app_ver,
        "channel": device.channel,
        "device_brand": device.brand,
        "device_platform": "android",
        "device_type": device.model,
        "dpi": device.dpi,
        "manifest_version_code": vcode,
        "update_version_code": vcode,
        "os": "android",
        "os_api": loc.os_api,
        "os_version": device.android_release,
        "resolution": f"{w}*{h}",
        "ssmix": "a",
        "uoo": 0,
        "version_code": compact_version_code(app_ver),
        "version_name": app_ver,
        "app_language": loc.app_language,
        "language": loc.language,
        "locale": loc.locale,
        "region": loc.region,
        "sys_region": loc.sys_region,
        "current_region": loc.current_region,
        "op_region": loc.op_region,
        "residence": loc.residence,
        "carrier_region": loc.carrier_region,
        "carrier_region_v2": loc.carrier_region_v2,
        "mcc_mnc": loc.mcc_mnc,
        "timezone_name": loc.timezone_name,
        "timezone_offset": loc.timezone_offset,
        "last_install_time": install_ts,
    }
    if device.device_id:
        params["device_id"] = device.device_id
    if device.install_id:
        params["iid"] = device.install_id
    if device.openudid:
        params["openudid"] = device.openudid
    if device.cdid:
        params["cdid"] = device.cdid
    if extra:
        params.update(extra)
    return {k: str(v) for k, v in params.items() if v is not None and v != ""}


def append_query(url: str, params: Mapping[str, Any], *, replace: bool = False) -> str:
    if not params:
        return url
    parts = urlsplit(url)
    if replace and parts.query:
        kept = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in params]
        merged = kept + [(k, str(v)) for k, v in params.items() if v is not None]
        query = urlencode(merged)
    else:
        encoded = urlencode({k: str(v) for k, v in params.items() if v is not None})
        query = f"{parts.query}&{encoded}" if parts.query else encoded
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def registration_header_dict(
    device: DeviceProfile,
    locale: LocaleConfig | None = None,
    *,
    build: str | None = None,
    now_ms: int | None = None,
    overrides: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    meta = get_build(build)
    loc = locale or LocaleConfig()
    ms = now_ms if now_ms is not None else time.time_ns() // 1_000_000
    app_ver = device.app_version or meta["app_version"]
    vcode = device.version_code or meta["version_code"]
    app_id = device.app_id or meta["app_id"]
    w, h = _parse_resolution(device.resolution)

    hdr: dict[str, Any] = {
        "channel": device.channel,
        "not_request_sender": 1,
        "aid": app_id,
        "user_agent": format_user_agent(device, loc, build=build),
        "ab_version": app_ver,
        "app_language": loc.app_language,
        "package": meta["package"],
        "app_version": app_ver,
        "version_code": vcode,
        "update_version_code": vcode,
        "manifest_version_code": vcode,
        "device_platform": "android",
        "os": "Android",
        "os_version": device.android_release,
        "os_api": loc.os_api,
        "device_model": device.model,
        "device_brand": device.brand,
        "device_manufacturer": device.manufacturer,
        "cpu_abi": device.abi,
        "density_dpi": device.dpi,
        "display_density": density_label(device.dpi),
        "display_density_v2": device.dpi,
        "resolution": f"{h}x{w}",
        "rom": device.build_id,
        "rom_version": device.build_fingerprint,
        "language": loc.language,
        "region": loc.region,
        "timezone": loc.timezone_offset // 3600,
        "tz_name": loc.timezone_name,
        "tz_offset": loc.timezone_offset,
        "openudid": device.openudid or uuid.uuid4().hex[:16],
        "clientudid": device.clientudid or str(uuid.uuid4()),
        "cdid": device.cdid or str(uuid.uuid4()),
        "google_aid": device.google_aid or str(uuid.uuid4()),
        "req_id": str(uuid.uuid4()),
        "apk_first_install_time": ms,
        "sdk_version": "2.5.14.8",
        "sdk_target_version": 30,
        "sdk_flavor": "i18nInner",
        "git_hash": "e9b5c24",
    }
    if device.device_id:
        hdr["device_id"] = device.device_id
    if device.install_id:
        hdr["install_id"] = device.install_id
    if device.device_token:
        hdr["device_token"] = device.device_token
    if overrides:
        hdr.update(overrides)
    for key in ("device_id", "install_id", "bd_did", "ssid", "device_token"):
        if key in hdr and (hdr[key] is None or hdr[key] == ""):
            del hdr[key]
    return hdr
