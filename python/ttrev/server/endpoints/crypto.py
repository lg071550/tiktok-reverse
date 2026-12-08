"""Offline signing, envelope inspection, and log crypto endpoints."""

from __future__ import annotations

import base64
from typing import Any

from fastapi import APIRouter, Depends

from ...crypto import (
    RequestSigner,
    analyze_argus,
    decrypt_log,
    decrypt_log_gzip,
    encrypt_log,
    encrypt_log_gzip,
    extract_tasks,
)
from ..payloads import EnvelopeInspectPayload, LogCryptoPayload, SignPayload
from ..runtime import get_settings
from ..settings import ServerSettings

router = APIRouter(prefix="/v1", tags=["crypto"])


@router.post("/sign")
def sign_request(
    body: SignPayload,
    cfg: ServerSettings = Depends(get_settings),
) -> dict[str, Any]:
    raw_body = base64.b64decode(body.body_b64, validate=True) if body.body_b64 else b""
    signer = RequestSigner(body.device, build=body.build or cfg.default_build_id)
    out = signer.sign(
        body.url,
        method=body.method,
        headers=body.headers,
        body=raw_body,
        timestamp=body.timestamp,
        nonce=body.nonce,
        salt_hex=body.salt_hex,
        ladon_salt_hex=body.ladon_salt_hex,
        prefix_hex=body.prefix_hex,
        suffix_hex=body.suffix_hex,
        mask_hex=body.mask_hex,
        check_url_device=body.check_url_device,
    )
    return out.model_dump()


@router.post("/envelope/inspect")
def inspect_envelope(
    body: EnvelopeInspectPayload,
    cfg: ServerSettings = Depends(get_settings),
) -> dict[str, Any]:
    build = body.build or cfg.default_build_id
    rep = analyze_argus(body.token, build=build)
    if body.url:
        raw_body = base64.b64decode(body.body_b64, validate=True) if body.body_b64 else b""
        try:
            rep["tasks"] = extract_tasks(body.token, body.url, body=raw_body, build=build).model_dump()
        except ValueError as exc:
            rep["tasks_error"] = str(exc)
    return rep


@router.post("/logcrypto")
def log_crypto(body: LogCryptoPayload) -> dict[str, str]:
    raw = base64.b64decode(body.data_b64, validate=True)
    seed = base64.b64decode(body.seed_b64, validate=True) if body.seed_b64 is not None else None
    if body.operation in {"open", "open_gzip"} and seed is not None:
        raise ValueError("seed_b64 is only valid for seal operations")

    if body.operation == "seal":
        out = encrypt_log(raw, seed)
    elif body.operation == "open":
        out = decrypt_log(raw)
    elif body.operation == "seal_gzip":
        out = encrypt_log_gzip(raw, seed)
    else:
        out = decrypt_log_gzip(raw)
    return {"data_b64": base64.b64encode(out).decode("ascii")}
