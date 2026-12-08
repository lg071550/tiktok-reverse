"""Exception hierarchy for ttrev."""

from __future__ import annotations

from typing import Any


class TtrevError(Exception):
    """Base error for ttrev."""


class ConfigurationError(TtrevError):
    """Invalid settings, build specs, or missing optional dependencies."""


class HttpTransportError(TtrevError):
    """Network failure or non-2xx upstream HTTP status."""

    def __init__(self, message: str, *, status_code: int | None = None, body: str = "") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body


class DeviceRegistrationError(TtrevError):
    """Invalid or placeholder device registration response."""


class UpstreamApiError(TtrevError):
    """Structured error payload returned by TikTok endpoints."""

    def __init__(
        self,
        message: str,
        *,
        code: int | str | None = None,
        data: Any = None,
        next_step: str = "failed",
    ) -> None:
        super().__init__(message)
        self.code = code
        self.data = data
        self.next_step = next_step


class CaptchaChallengeError(UpstreamApiError):
    """TikTok risk response requiring captcha / verify_center resolution."""

    def __init__(
        self,
        message: str,
        *,
        code: int | str | None = None,
        data: Any = None,
        decision_conf: Any = None,
        shark_ticket: str | None = None,
    ) -> None:
        super().__init__(message, code=code, data=data, next_step="needs_challenge")
        self.decision_conf = decision_conf
        self.shark_ticket = shark_ticket


class AuthExpiredError(UpstreamApiError):
    """Account session token or cookie jar is no longer accepted upstream."""


class MediaUploadError(TtrevError):
    """VOD/ImageX upload or commit failure."""


class StoreError(TtrevError):
    """Base error for encrypted SQLite state store."""


class MissingRecordError(StoreError):
    """Requested record does not exist."""


class StateConflictError(StoreError):
    """Optimistic state transition conflict."""


class ExpiredRecordError(StoreError):
    """Record TTL has elapsed."""
