"""Typed Pydantic v2 data models for devices, sessions, signing, media, and engagement."""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .proxies import mask_proxy_url


class TaskEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    algorithm: int
    output_hex: str


class DeviceProfile(BaseModel):
    """Android device descriptor & signing parameters."""

    model_config = ConfigDict(extra="forbid")

    device_id: str = ""
    install_id: str = ""
    app_id: str | None = None
    license_id: int | None = None
    sdk_version: str | None = None
    sdk_version_code: int | None = None
    app_version: str | None = None
    version_code: str | None = None
    model: str = "Pixel 8"
    codename: str = "shiba"
    brand: str = "google"
    manufacturer: str = "google"
    build_id: str = "AP2A.240805.005"
    android_release: str = "14"
    security_patch: str = "2024-08-05"
    build_fingerprint: str = "google/shiba/shiba:14/AP2A.240805.005/12025142:user/release-keys"
    channel: str = "googleplay"
    resolution: str = "1080x2400"
    dpi: int = 420
    abi: str = "arm64-v8a"
    allow_unregistered: bool = False
    device_token: str | None = None
    challenge_seed: str | None = None
    challenge_version: int | None = None
    seed_flag: int | None = None
    session_blob_hex: str | None = None
    latency_ms: int = 2
    env_salt: int = 0x4002_0341
    meta_flags: list[int] | None = None
    extra_tasks: list[TaskEntry] | None = None
    salt_a: str | None = None
    salt_b: str | None = None
    salt_c: str | None = None

    # Device registration identifiers (not embedded into the Argus protobuf)
    openudid: str | None = None
    cdid: str | None = None
    clientudid: str | None = None
    google_aid: str | None = None

    def to_native_json(self) -> str:
        payload = self.model_dump(
            exclude_none=True,
            exclude={"openudid", "cdid", "clientudid", "google_aid"},
        )
        return json.dumps(payload, separators=(",", ":"))


class LocaleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    locale: str = "en_US"
    language: str = "en"
    app_language: str = "en"
    region: str = "US"
    sys_region: str = "US"
    current_region: str = "US"
    op_region: str = "US"
    residence: str = "US"
    carrier_region: str = "US"
    carrier_region_v2: str = "310"
    mcc_mnc: str = "310260"
    os_api: int = 34
    timezone_name: str = "America/New_York"
    timezone_offset: int = -18000
    last_install_time: int | None = None
    api_host: str = "https://api16-normal-useast5.tiktokv.us"
    core_host: str = "https://api16-core-useast5.tiktokv.us"


class GuardCredentials(BaseModel):
    model_config = ConfigDict(extra="forbid")

    private_hex: str | None = None
    public_b64: str | None = None
    ticket: str | None = None
    ts_sign: str = ""


class StoredCookie(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    value: str
    domain: str | None = None
    path: str | None = "/"
    max_age: float | None = None
    expires: str | None = None
    http_only: bool | None = None
    secure: bool | None = None
    same_site: Literal["lax", "strict"] | None = None
    url: str


SessionStatus = Literal[
    "unregistered",
    "device_ready",
    "needs_otp",
    "verified",
    "needs_challenge",
    "authenticated",
    "suspended",
]


class AccountState(BaseModel):
    """Durable TikTok device + account state persisted in the encrypted SQLite store."""

    model_config = ConfigDict(extra="forbid")

    account_id: str
    build_id: str = "android-48.1.3"
    device: DeviceProfile = Field(default_factory=lambda: DeviceProfile(allow_unregistered=True))
    locale: LocaleConfig = Field(default_factory=LocaleConfig)
    proxy_url: str | None = None
    session_token: str | None = None
    user_id: str | None = None
    sec_user_id: str | None = None
    handle: str | None = None
    nickname: str | None = None
    guard: GuardCredentials = Field(default_factory=GuardCredentials)
    cookies: list[StoredCookie] = Field(default_factory=list)
    status: SessionStatus = "unregistered"
    extra_headers: dict[str, str] = Field(default_factory=dict)

    def public_view(self) -> dict[str, Any]:
        """Scrubbed summary safe for API responses and logs."""
        return {
            "account_id": self.account_id,
            "build_id": self.build_id,
            "device_id": self.device.device_id,
            "install_id": self.device.install_id,
            "status": self.status,
            "user_id": self.user_id,
            "sec_user_id": self.sec_user_id,
            "handle": self.handle,
            "nickname": self.nickname,
            "region": self.locale.region,
            "model": self.device.model,
            "has_proxy": bool(self.proxy_url),
            "proxy": mask_proxy_url(self.proxy_url),
            "has_session_token": bool(self.session_token),
            "has_guard_ticket": bool(self.guard.ticket),
            "cookie_count": len(self.cookies),
        }


class SignedEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    headers: dict[str, str]
    method: str
    url: str
    body_b64: str
    build_id: str


class ExtractedTasks(BaseModel):
    model_config = ConfigDict(extra="forbid")

    challenge_seed: str
    challenge_version: int
    seed_flag: int
    nonce: int
    timestamp: int
    extra_tasks: list[TaskEntry]


class VodCredentials(BaseModel):
    model_config = ConfigDict(extra="allow")

    access_key_id: str
    secret_access_key: str
    session_token: str
    space_name: str
    upload_host: str
    region: str = "us-east-1"
    service: str = "vod"


class UploadedAsset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    vid: str
    session_key: str
    store_uri: str
    poster_uri: str | None = None
    width: int | None = None
    height: int | None = None
    duration_ms: int | None = None


class PostOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    caption: str = ""
    visibility: Literal["public", "private", "friends"] = "public"
    allow_comment: bool = True
    allow_duet: bool = True
    allow_stitch: bool = True
    cover_tsp: float = 0.0
    music_id: str | None = None
    poi_id: str | None = None
    schedule_time: int | None = None
    extra_fields: dict[str, str] = Field(default_factory=dict)


class PostReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    aweme_id: str
    share_url: str | None = None
    create_time: int | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class ActionReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ok: bool
    action: str
    target_id: str
    comment_id: str | None = None
    status_code: int = 0
    raw: dict[str, Any] = Field(default_factory=dict)
