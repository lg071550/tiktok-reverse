"""Identity, device registration, Passport auth, and local captcha resolution."""

from .accounts import AccountAuth
from .captcha import ChallengeAnswer, ChallengeInput, ChallengeResolver
from .registrar import (
    BINARY_REGISTER_URL,
    JSON_REGISTER_URL,
    DeviceRegistrar,
    RegisteredIds,
    RegisterMode,
    decode_register_response,
    session_from_capture,
)
from .shapes3d import match_3d_shapes
from .solver import CaptchaEngine
from .vision import crack_hashcash, drag_path, make_verify_fp, match_slide, match_whirl

__all__ = [
    "BINARY_REGISTER_URL",
    "JSON_REGISTER_URL",
    "AccountAuth",
    "CaptchaEngine",
    "ChallengeAnswer",
    "ChallengeInput",
    "ChallengeResolver",
    "DeviceRegistrar",
    "RegisterMode",
    "RegisteredIds",
    "crack_hashcash",
    "decode_register_response",
    "drag_path",
    "make_verify_fp",
    "match_3d_shapes",
    "match_slide",
    "match_whirl",
    "session_from_capture",
]
