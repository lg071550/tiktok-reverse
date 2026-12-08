"""Strict Pydantic request schemas (`extra='forbid'`) for the ttrev HTTP server."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ..types import GuardCredentials, PostOptions, StoredCookie


class StrictSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SignPayload(StrictSchema):
    url: str = Field(min_length=1)
    method: str = "GET"
    build: str | None = None
    device: dict[str, Any]
    headers: dict[str, str] = Field(default_factory=dict)
    body_b64: str = ""
    timestamp: int | None = None
    nonce: int | None = None
    salt_hex: str | None = None
    ladon_salt_hex: str | None = None
    prefix_hex: str | None = None
    suffix_hex: str | None = None
    mask_hex: str | None = None
    check_url_device: bool = True


class EnvelopeInspectPayload(StrictSchema):
    token: str = Field(min_length=1)
    build: str | None = None
    url: str | None = None
    body_b64: str = ""


class LogCryptoPayload(StrictSchema):
    operation: Literal["seal", "open", "seal_gzip", "open_gzip"]
    data_b64: str
    seed_b64: str | None = None


class DeviceRegisterPayload(StrictSchema):
    account_id: str | None = None
    build_id: str | None = None
    country: str = "US"
    randomize_device: bool = True
    mode: Literal["json", "ttencrypt"] = "ttencrypt"
    activate: bool = True
    endpoint: str | None = None
    proxy_url: str | None = None
    device_overrides: dict[str, Any] = Field(default_factory=dict)
    locale_overrides: dict[str, Any] = Field(default_factory=dict)


class BatchProvisionPayload(StrictSchema):
    count: int = Field(ge=1, le=500)
    concurrency: int = Field(default=4, ge=1, le=64)
    country: str = "US"
    build_id: str | None = None
    mode: Literal["json", "ttencrypt"] = "ttencrypt"
    endpoint: str | None = None
    activate: bool = True
    create_username: bool = False
    birthday: str | None = "1999-05-14"
    update_login_name: bool = False
    username_prefix: str = Field(default="u", min_length=1, max_length=12)
    account_prefix: str | None = None
    proxies: list[str] | None = None
    proxy_policy: Literal["round_robin", "random"] = "round_robin"
    max_retries: int = Field(default=2, ge=0, le=10)
    device_overrides: dict[str, Any] = Field(default_factory=dict)
    locale_overrides: dict[str, Any] = Field(default_factory=dict)


class ProxyRotatePayload(StrictSchema):
    proxy_url: str | None = None
    penalize_previous: bool = True


class CaptureImportPayload(StrictSchema):
    account_id: str = Field(min_length=1)
    device_id: str = Field(min_length=1)
    install_id: str = Field(min_length=1)
    build_id: str | None = None
    session_token: str | None = None
    proxy_url: str | None = None
    cookies: list[StoredCookie] = Field(default_factory=list)
    device_overrides: dict[str, Any] = Field(default_factory=dict)
    locale_overrides: dict[str, Any] = Field(default_factory=dict)
    guard: GuardCredentials | None = None


class CookieBootstrapPayload(StrictSchema):
    account_id: str = Field(min_length=1)
    cookies: dict[str, str]
    build_id: str | None = None
    register_mode: Literal["json", "ttencrypt"] = "ttencrypt"
    proxy_url: str | None = None
    locale_overrides: dict[str, Any] = Field(default_factory=dict)


class SignupInitPayload(StrictSchema):
    account_id: str = Field(min_length=1)
    method: Literal["email", "mobile"]
    code_type: int = 16
    email: str | None = Field(default=None, min_length=1)
    mobile: str | None = Field(default=None, min_length=1)
    password: str | None = None


class OtpSubmitPayload(StrictSchema):
    code: str = Field(min_length=1)


class SignupFinishPayload(StrictSchema):
    code: str | None = None
    password: str | None = None
    birthday: str | None = None
    carrier_region: str | None = None
    recaptcha_token: str | None = None
    captcha: str | None = None


class PasswordLoginPayload(StrictSchema):
    account_id: str = Field(min_length=1)
    email: str | None = None
    username: str | None = None
    mobile: str | None = None
    password: str = Field(min_length=1)


class UsernameRegisterPayload(StrictSchema):
    account_id: str = Field(min_length=1)
    username: str = Field(min_length=2)
    password: str = Field(min_length=8)
    birthday: str | None = None
    update_login_name: bool = False


class PublishPayload(StrictSchema):
    video_b64: str = Field(min_length=1)
    options: PostOptions = Field(default_factory=PostOptions)
    vod_scheme: Literal["http", "https"] = "https"
    post_url: str | None = None


class LikePayload(StrictSchema):
    aweme_id: str = Field(min_length=1)
    unlike: bool = False


class CommentPayload(StrictSchema):
    aweme_id: str = Field(min_length=1)
    text: str = Field(min_length=1)
    reply_id: str | None = None


class FollowPayload(StrictSchema):
    user_id: str | None = None
    sec_user_id: str | None = None
    unfollow: bool = False


class BookmarkPayload(StrictSchema):
    aweme_id: str = Field(min_length=1)
    active: bool = True
