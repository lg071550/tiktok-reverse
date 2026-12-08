"""Randomized Android hardware catalog, ID synthesis, and fresh `AccountState` factory."""

from __future__ import annotations

import random
import secrets
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .crypto import DEFAULT_BUILD_ID, guard_keygen
from .proxies import parse_proxy_url
from .types import AccountState, DeviceProfile, GuardCredentials, LocaleConfig


@dataclass(frozen=True)
class HandsetSpec:
    model: str
    codename: str
    brand: str
    manufacturer: str
    build_id: str
    android_release: str
    os_api: int
    security_patch: str
    build_fingerprint: str
    resolution: str
    dpi: int


@dataclass(frozen=True)
class NetworkPreset:
    country: str
    locale: str
    language: str
    carrier_region_v2: str
    mcc_mnc: str
    timezone_name: str
    timezone_offset: int
    api_host: str
    core_host: str


HANDSET_CATALOG: tuple[HandsetSpec, ...] = (
    HandsetSpec(
        model="Pixel 8",
        codename="shiba",
        brand="google",
        manufacturer="google",
        build_id="AP2A.240805.005",
        android_release="14",
        os_api=34,
        security_patch="2024-08-05",
        build_fingerprint="google/shiba/shiba:14/AP2A.240805.005/12025142:user/release-keys",
        resolution="1080x2400",
        dpi=420,
    ),
    HandsetSpec(
        model="Pixel 8 Pro",
        codename="husky",
        brand="google",
        manufacturer="google",
        build_id="AP2A.240905.003",
        android_release="14",
        os_api=34,
        security_patch="2024-09-05",
        build_fingerprint="google/husky/husky:14/AP2A.240905.003/12231197:user/release-keys",
        resolution="1344x2992",
        dpi=480,
    ),
    HandsetSpec(
        model="Pixel 8a",
        codename="akita",
        brand="google",
        manufacturer="google",
        build_id="AP2A.240805.005",
        android_release="14",
        os_api=34,
        security_patch="2024-08-05",
        build_fingerprint="google/akita/akita:14/AP2A.240805.005/12025142:user/release-keys",
        resolution="1080x2400",
        dpi=420,
    ),
    HandsetSpec(
        model="Pixel 9",
        codename="tokay",
        brand="google",
        manufacturer="google",
        build_id="AD1A.240905.004",
        android_release="14",
        os_api=34,
        security_patch="2024-09-05",
        build_fingerprint="google/tokay/tokay:14/AD1A.240905.004/12196292:user/release-keys",
        resolution="1080x2424",
        dpi=420,
    ),
    HandsetSpec(
        model="Pixel 6a",
        codename="bluejay",
        brand="google",
        manufacturer="google",
        build_id="AP1A.240505.004",
        android_release="14",
        os_api=34,
        security_patch="2024-05-05",
        build_fingerprint="google/bluejay/bluejay:14/AP1A.240505.004/11583682:user/release-keys",
        resolution="1080x2400",
        dpi=420,
    ),
    HandsetSpec(
        model="SM-S921U",
        codename="e1q",
        brand="samsung",
        manufacturer="samsung",
        build_id="UP1A.231005.007",
        android_release="14",
        os_api=34,
        security_patch="2024-08-01",
        build_fingerprint="samsung/e1qsqw/e1q:14/UP1A.231005.007/S921USQS3AXG8:user/release-keys",
        resolution="1080x2340",
        dpi=420,
    ),
    HandsetSpec(
        model="SM-S926U",
        codename="e2q",
        brand="samsung",
        manufacturer="samsung",
        build_id="UP1A.231005.007",
        android_release="14",
        os_api=34,
        security_patch="2024-07-01",
        build_fingerprint="samsung/e2qsqw/e2q:14/UP1A.231005.007/S926USQS3AXF4:user/release-keys",
        resolution="1440x3120",
        dpi=560,
    ),
    HandsetSpec(
        model="SM-S911U",
        codename="dm1q",
        brand="samsung",
        manufacturer="samsung",
        build_id="UP1A.231005.007",
        android_release="14",
        os_api=34,
        security_patch="2024-06-01",
        build_fingerprint="samsung/dm1qsqw/dm1q:14/UP1A.231005.007/S911USQS4CXE3:user/release-keys",
        resolution="1080x2340",
        dpi=420,
    ),
    HandsetSpec(
        model="SM-S918U",
        codename="dm3q",
        brand="samsung",
        manufacturer="samsung",
        build_id="UP1A.231005.007",
        android_release="14",
        os_api=34,
        security_patch="2024-07-01",
        build_fingerprint="samsung/dm3qsqw/dm3q:14/UP1A.231005.007/S918USQS4CXF2:user/release-keys",
        resolution="1440x3088",
        dpi=560,
    ),
    HandsetSpec(
        model="SM-A546U",
        codename="a54x",
        brand="samsung",
        manufacturer="samsung",
        build_id="UP1A.231005.007",
        android_release="14",
        os_api=34,
        security_patch="2024-06-01",
        build_fingerprint="samsung/a54xsqw/a54x:14/UP1A.231005.007/A546USQS7CXE1:user/release-keys",
        resolution="1080x2340",
        dpi=450,
    ),
    HandsetSpec(
        model="SM-A556B",
        codename="a55x",
        brand="samsung",
        manufacturer="samsung",
        build_id="UP1A.231005.007",
        android_release="14",
        os_api=34,
        security_patch="2024-08-01",
        build_fingerprint="samsung/a55xnsxx/a55x:14/UP1A.231005.007/A556BXXS4AXG1:user/release-keys",
        resolution="1080x2340",
        dpi=450,
    ),
    HandsetSpec(
        model="SM-S901U",
        codename="r0q",
        brand="samsung",
        manufacturer="samsung",
        build_id="TP1A.220624.014",
        android_release="13",
        os_api=33,
        security_patch="2023-11-01",
        build_fingerprint="samsung/r0qsqw/r0q:13/TP1A.220624.014/S901USQS3CWK1:user/release-keys",
        resolution="1080x2340",
        dpi=420,
    ),
    HandsetSpec(
        model="CPH2583",
        codename="OP5929L1",
        brand="OnePlus",
        manufacturer="OnePlus",
        build_id="UKQ1.230924.001",
        android_release="14",
        os_api=34,
        security_patch="2024-08-05",
        build_fingerprint="OnePlus/CPH2583/OP5929L1:14/UKQ1.230924.001/U.19d3e8f-1:user/release-keys",
        resolution="1440x3168",
        dpi=560,
    ),
    HandsetSpec(
        model="CPH2451",
        codename="OP594DL1",
        brand="OnePlus",
        manufacturer="OnePlus",
        build_id="UKQ1.230924.001",
        android_release="14",
        os_api=34,
        security_patch="2024-07-05",
        build_fingerprint="OnePlus/CPH2451/OP594DL1:14/UKQ1.230924.001/S.18c2a1b-1:user/release-keys",
        resolution="1440x3216",
        dpi=560,
    ),
    HandsetSpec(
        model="CPH2611",
        codename="OP5CF9L1",
        brand="OnePlus",
        manufacturer="OnePlus",
        build_id="UKQ1.230924.001",
        android_release="14",
        os_api=34,
        security_patch="2024-08-05",
        build_fingerprint="OnePlus/CPH2611/OP5CF9L1:14/UKQ1.230924.001/U.1a09f2c-1:user/release-keys",
        resolution="1264x2780",
        dpi=480,
    ),
    HandsetSpec(
        model="2311DRK48G",
        codename="duchamp",
        brand="Xiaomi",
        manufacturer="Xiaomi",
        build_id="UKQ1.230804.001",
        android_release="14",
        os_api=34,
        security_patch="2024-07-01",
        build_fingerprint="Xiaomi/duchamp_global/duchamp:14/UKQ1.230804.001/V816.0.9.0.UNLMIXM:user/release-keys",
        resolution="1220x2712",
        dpi=480,
    ),
    HandsetSpec(
        model="2312DRA50G",
        codename="garnet",
        brand="Redmi",
        manufacturer="Xiaomi",
        build_id="UKQ1.231003.002",
        android_release="14",
        os_api=34,
        security_patch="2024-08-01",
        build_fingerprint="Redmi/garnet_global/garnet:14/UKQ1.231003.002/V816.0.6.0.UNRMIXM:user/release-keys",
        resolution="1220x2712",
        dpi=480,
    ),
    HandsetSpec(
        model="moto g power 5G - 2024",
        codename="cancunf",
        brand="motorola",
        manufacturer="motorola",
        build_id="U1TFS34.100-35-4",
        android_release="14",
        os_api=34,
        security_patch="2024-07-01",
        build_fingerprint="motorola/cancunf_g/cancunf:14/U1TFS34.100-35-4/f2c91a:user/release-keys",
        resolution="1080x2400",
        dpi=400,
    ),
)

NETWORK_PRESETS: dict[str, tuple[NetworkPreset, ...]] = {
    "US": (
        NetworkPreset(
            "US", "en_US", "en", "310", "310260", "America/New_York", -18000,
            "https://api16-normal-useast5.tiktokv.us", "https://api16-core-useast5.tiktokv.us",
        ),
        NetworkPreset(
            "US", "en_US", "en", "310", "310410", "America/Chicago", -21600,
            "https://api16-normal-useast5.tiktokv.us", "https://api16-core-useast5.tiktokv.us",
        ),
        NetworkPreset(
            "US", "en_US", "en", "311", "311480", "America/Los_Angeles", -28800,
            "https://api16-normal-useast5.tiktokv.us", "https://api16-core-useast5.tiktokv.us",
        ),
        NetworkPreset(
            "US", "en_US", "en", "310", "310260", "America/Denver", -25200,
            "https://api16-normal-useast5.tiktokv.us", "https://api16-core-useast5.tiktokv.us",
        ),
    ),
    "CA": (
        NetworkPreset(
            "CA", "en_CA", "en", "302", "302720", "America/Toronto", -18000,
            "https://api22-normal-c-useast2a.tiktokv.com", "https://api22-normal-c-useast2a.tiktokv.com",
        ),
        NetworkPreset(
            "CA", "en_CA", "en", "302", "302610", "America/Vancouver", -28800,
            "https://api22-normal-c-useast2a.tiktokv.com", "https://api22-normal-c-useast2a.tiktokv.com",
        ),
    ),
    "GB": (
        NetworkPreset(
            "GB", "en_GB", "en", "234", "23415", "Europe/London", 0,
            "https://api22-normal-c-useast2a.tiktokv.com", "https://api22-normal-c-useast2a.tiktokv.com",
        ),
        NetworkPreset(
            "GB", "en_GB", "en", "234", "23430", "Europe/London", 0,
            "https://api22-normal-c-useast2a.tiktokv.com", "https://api22-normal-c-useast2a.tiktokv.com",
        ),
    ),
    "DE": (
        NetworkPreset(
            "DE", "de_DE", "de", "262", "26201", "Europe/Berlin", 3600,
            "https://api22-normal-c-useast2a.tiktokv.com", "https://api22-normal-c-useast2a.tiktokv.com",
        ),
    ),
    "AU": (
        NetworkPreset(
            "AU", "en_AU", "en", "505", "50501", "Australia/Sydney", 36000,
            "https://api22-normal-c-alisg.tiktokv.com", "https://api22-normal-c-alisg.tiktokv.com",
        ),
    ),
}


def _rng(seed: int | None) -> random.Random:
    return random.Random(seed) if seed is not None else random.Random(secrets.randbits(64))


def _uuid4(rng: random.Random) -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def _hex(rng: random.Random, nbytes: int) -> str:
    return rng.getrandbits(nbytes * 8).to_bytes(nbytes, "big").hex()


def synthesize_device_id(*, seed: int | None = None) -> str:
    """Generate a 19-digit Snowflake-shaped device ID for synthetic/offline signing."""
    rng = _rng(seed)
    ts_part = int(time.time()) & 0xFFFFFFFF
    val = ((ts_part << 32) | rng.getrandbits(32)) & 0x0FFF_FFFF_FFFF_FFFF
    return str(val | 0x6400_0000_0000_0000)


def synthesize_install_id(*, seed: int | None = None) -> str:
    """Generate a 19-digit Snowflake-shaped install ID for synthetic/offline signing."""
    return synthesize_device_id(seed=seed)


def random_device(
    *,
    allow_unregistered: bool = True,
    device_id: str | None = None,
    install_id: str | None = None,
    seed: int | None = None,
    handset: HandsetSpec | None = None,
    overrides: Mapping[str, Any] | None = None,
) -> DeviceProfile:
    """Create a randomized `DeviceProfile` with unique hardware and advertising IDs."""
    rng = _rng(seed)
    spec = handset or rng.choice(HANDSET_CATALOG)
    did = (
        device_id
        if device_id is not None
        else ("" if allow_unregistered else synthesize_device_id(seed=rng.getrandbits(64)))
    )
    iid = (
        install_id
        if install_id is not None
        else ("" if allow_unregistered else synthesize_install_id(seed=rng.getrandbits(64)))
    )
    data: dict[str, Any] = {
        "device_id": did,
        "install_id": iid,
        "allow_unregistered": allow_unregistered and (not did or not iid),
        "model": spec.model,
        "codename": spec.codename,
        "brand": spec.brand,
        "manufacturer": spec.manufacturer,
        "build_id": spec.build_id,
        "android_release": spec.android_release,
        "security_patch": spec.security_patch,
        "build_fingerprint": spec.build_fingerprint,
        "resolution": spec.resolution,
        "dpi": spec.dpi,
        "channel": "googleplay",
        "abi": "arm64-v8a",
        "openudid": _hex(rng, 8),
        "cdid": _uuid4(rng),
        "clientudid": _uuid4(rng),
        "google_aid": _uuid4(rng),
        "env_salt": rng.getrandbits(32),
        "latency_ms": rng.randint(1, 7),
        **dict(overrides or {}),
    }
    return DeviceProfile.model_validate(data)


def random_locale(
    country: str = "US",
    *,
    os_api: int = 34,
    seed: int | None = None,
    overrides: Mapping[str, Any] | None = None,
) -> LocaleConfig:
    """Create a `LocaleConfig` with randomized carrier, timezone, and install timestamp."""
    rng = _rng(seed)
    code = country.upper()
    presets = NETWORK_PRESETS.get(code)
    preset = (
        rng.choice(presets)
        if presets is not None
        else NetworkPreset(
            country=code,
            locale=f"en_{code}",
            language="en",
            carrier_region_v2="310",
            mcc_mnc="310260",
            timezone_name="UTC",
            timezone_offset=0,
            api_host="https://api22-normal-c-useast2a.tiktokv.com",
            core_host="https://api22-normal-c-useast2a.tiktokv.com",
        )
    )
    now_sec = int(time.time())
    data: dict[str, Any] = {
        "locale": preset.locale,
        "language": preset.language,
        "app_language": preset.language,
        "region": preset.country,
        "sys_region": preset.country,
        "current_region": preset.country,
        "op_region": preset.country,
        "residence": preset.country,
        "carrier_region": preset.country,
        "carrier_region_v2": preset.carrier_region_v2,
        "mcc_mnc": preset.mcc_mnc,
        "os_api": os_api,
        "timezone_name": preset.timezone_name,
        "timezone_offset": preset.timezone_offset,
        "last_install_time": now_sec - rng.randint(600, 14 * 86400),
        "api_host": preset.api_host,
        "core_host": preset.core_host,
        **dict(overrides or {}),
    }
    return LocaleConfig.model_validate(data)


def random_account(
    *,
    account_id: str | None = None,
    country: str = "US",
    build_id: str = DEFAULT_BUILD_ID,
    proxy: str | None = None,
    allow_unregistered: bool = True,
    seed: int | None = None,
    device_overrides: Mapping[str, Any] | None = None,
    locale_overrides: Mapping[str, Any] | None = None,
) -> AccountState:
    """Create a fresh randomized `AccountState` with matched handset, locale, and P-256 keypair."""
    rng = _rng(seed)
    spec = rng.choice(HANDSET_CATALOG)
    device = random_device(
        allow_unregistered=allow_unregistered,
        seed=rng.getrandbits(64),
        handset=spec,
        overrides=device_overrides,
    )
    locale = random_locale(
        country,
        os_api=spec.os_api,
        seed=rng.getrandbits(64),
        overrides=locale_overrides,
    )
    priv_hex, pub_b64 = guard_keygen()
    return AccountState(
        account_id=account_id or f"acct-{_hex(rng, 6)}",
        build_id=build_id,
        device=device,
        locale=locale,
        proxy_url=parse_proxy_url(proxy) if proxy else None,
        guard=GuardCredentials(private_hex=priv_hex, public_b64=pub_b64),
        status="unregistered" if allow_unregistered else "device_ready",
    )
