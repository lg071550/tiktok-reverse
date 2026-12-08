"""Python facade over `ttrev._native` (Rust core)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from . import _native
from .types import DeviceProfile, ExtractedTasks, SignedEnvelope

VERSION: str = _native.VERSION
DEFAULT_BUILD_ID: str = _native.DEFAULT_BUILD_ID
CipherError = _native.CipherError
BadPaddingError = _native.BadPaddingError
DeviceMismatchError = _native.DeviceMismatchError


def list_builds() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = json.loads(_native.list_builds_json())
    return out


def get_build(build: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = json.loads(_native.get_build_json(build))
    return out


def sm3_digest(data: bytes) -> bytes:
    return _native.sm3_bytes(data)


def make_gorgon(
    query: str,
    timestamp: int,
    stub: bytes | None = None,
    *,
    build: str | None = None,
) -> str:
    return _native.make_gorgon(query, timestamp, stub, build)


def make_ladon(timestamp: int, license_id: int, app_id: int, salt: bytes) -> str:
    return _native.make_ladon(timestamp, license_id, app_id, salt)


def open_ladon(token_b64: str, app_id: int) -> bytes:
    return _native.open_ladon(token_b64, app_id)


def task_digest(version: int, query: bytes, stub: bytes, nonce: int) -> bytes:
    return _native.task_digest(version, query, stub, nonce)


def seal_argus(
    payload: bytes,
    *,
    build: str | None = None,
    prefix: bytes | None = None,
    mask: bytes | None = None,
    salt: bytes | None = None,
    suffix: bytes | None = None,
) -> str:
    return _native.seal_argus(payload, build, prefix, mask, salt, suffix)


def open_argus(token_b64: str, *, build: str | None = None) -> bytes:
    return _native.open_argus(token_b64, build)


def analyze_argus(token_b64: str, *, build: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = json.loads(_native.analyze_argus_json(token_b64, build))
    return out


def extract_tasks(
    token_b64: str,
    url: str,
    *,
    body: bytes = b"",
    build: str | None = None,
) -> ExtractedTasks:
    raw = json.loads(_native.extract_tasks_json(token_b64, url, body, build))
    return ExtractedTasks.model_validate(raw)


def verify_nonce(ticket: int, *, mid_mask: int = 0x6E, tail_mask: int = 0x84) -> bool:
    return _native.verify_nonce(ticket, mid_mask, tail_mask)


def generate_nonce(
    *,
    lead: int | None = None,
    delta: int | None = None,
    tail_bit: int = 0,
    mid_mask: int = 0x6E,
    tail_mask: int = 0x84,
) -> int:
    return _native.generate_nonce(lead, delta, tail_bit, mid_mask, tail_mask)


def encrypt_log(data: bytes, seed: bytes | None = None) -> bytes:
    return _native.encrypt_log(data, seed)


def decrypt_log(data: bytes) -> bytes:
    return _native.decrypt_log(data)


def encrypt_log_gzip(data: bytes, seed: bytes | None = None) -> bytes:
    return _native.encrypt_log_gzip(data, seed)


def decrypt_log_gzip(data: bytes) -> bytes:
    return _native.decrypt_log_gzip(data)


def xor_encode(value: str) -> str:
    return _native.xor_encode(value)


def xor_decode(encoded: str) -> str:
    return _native.xor_decode(encoded)


def guard_keygen(private_hex: str | None = None) -> tuple[str, str]:
    return _native.guard_keygen(private_hex)


def guard_sign(private_hex: str, message: bytes) -> str:
    return _native.guard_sign(private_hex, message)


def guard_verify(public_b64: str, message: bytes, sig_b64: str) -> bool:
    return _native.guard_verify(public_b64, message, sig_b64)


def guard_client_header(
    private_hex: str,
    ticket: str,
    ts_sign: str,
    path: str,
    timestamp: int,
) -> str:
    return _native.guard_client_header(private_hex, ticket, ts_sign, path, timestamp)


def guard_parse_server(header_b64: str) -> tuple[str, str] | None:
    return _native.guard_parse_server(header_b64)


def _as_device(device: DeviceProfile | Mapping[str, Any]) -> DeviceProfile:
    return device if isinstance(device, DeviceProfile) else DeviceProfile.model_validate(dict(device))


class RequestSigner:
    """Typed wrapper over Rust `SignerEngine`."""

    def __init__(
        self,
        device: DeviceProfile | Mapping[str, Any],
        *,
        build: str | None = None,
    ) -> None:
        self._device = _as_device(device)
        self._engine = _native.SignerEngine(self._device.to_native_json(), build)

    @property
    def build_id(self) -> str:
        return self._engine.build_id

    @property
    def device(self) -> DeviceProfile:
        return self._device

    def set_device(
        self,
        device: DeviceProfile | Mapping[str, Any] | None = None,
        **updates: Any,
    ) -> DeviceProfile:
        if device is not None:
            updated = _as_device(device)
        else:
            merged = self._device.model_dump()
            merged.update(updates)
            updated = DeviceProfile.model_validate(merged)
        self._engine.set_device(updated.to_native_json())
        self._device = updated
        return self._device

    def sign(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
        timestamp: int | None = None,
        nonce: int | None = None,
        salt_hex: str | None = None,
        ladon_salt_hex: str | None = None,
        prefix_hex: str | None = None,
        suffix_hex: str | None = None,
        mask_hex: str | None = None,
        check_url_device: bool = True,
    ) -> SignedEnvelope:
        raw = self._engine.sign_json(
            url,
            method,
            dict(headers) if headers else None,
            body,
            timestamp,
            nonce,
            salt_hex,
            ladon_salt_hex,
            prefix_hex,
            suffix_hex,
            mask_hex,
            check_url_device,
        )
        return SignedEnvelope.model_validate_json(raw)

    def headers_for(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
        **options: Any,
    ) -> dict[str, str]:
        return self.sign(url, method=method, headers=headers, body=body, **options).headers
