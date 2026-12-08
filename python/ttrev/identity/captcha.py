"""Pluggable captcha/challenge resolver protocol for TikTok risk responses."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class ChallengeInput:
    code: int | str | None
    message: str
    decision_conf: Any = None
    shark_ticket: str | None = None
    raw_data: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ChallengeAnswer:
    captcha: str | None = None
    recaptcha_token: str | None = None
    verify_ticket: str | None = None
    extra_fields: dict[str, str] = field(default_factory=dict)
    extra_headers: dict[str, str] = field(default_factory=dict)


class ChallengeResolver(Protocol):
    def resolve(self, challenge: ChallengeInput) -> ChallengeAnswer: ...
