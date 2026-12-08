"""Idempotent video upload & publish endpoint."""

from __future__ import annotations

import base64
import contextlib
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Header

from ...content.publisher import VideoPublisher
from ...content.uploader import VodUploader
from ...exceptions import MissingRecordError, StateConflictError
from ...store.sqlite import StateStore
from ..payloads import PublishPayload
from ..runtime import ClientPool, get_clients, get_settings, get_store
from ..settings import ServerSettings

router = APIRouter(prefix="/v1/accounts", tags=["content"])


@router.post("/{account_id}/videos/publish")
def publish_video(
    account_id: str,
    body: PublishPayload,
    idempotency_key: str = Header(..., alias="X-Idempotency-Key", min_length=1, max_length=512),
    cfg: ServerSettings = Depends(get_settings),
    store: StateStore = Depends(get_store),
    clients: ClientPool = Depends(get_clients),
) -> dict[str, Any]:
    token = uuid.uuid4().hex
    rec = store.create(
        f"publish:{account_id}",
        {"token": token},
        idempotency_key=idempotency_key,
        ttl_seconds=cfg.attempt_ttl_seconds,
    )
    if rec.payload.get("token") != token:
        if "result" not in rec.payload:
            raise StateConflictError(rec.id)
        return dict(rec.payload["result"])

    try:
        video_bytes = base64.b64decode(body.video_b64, validate=True)
        client = clients.get(account_id)
        uploader = VodUploader(client, vod_scheme=body.vod_scheme)
        pub = VideoPublisher(client, uploader=uploader, post_url=body.post_url)
        asset, receipt = pub.upload_and_publish(video_bytes, options=body.options)
        clients.persist(client)
        result = {
            "id": rec.id,
            "vid": asset.vid,
            "aweme_id": receipt.aweme_id,
            "share_url": receipt.share_url,
            "create_time": receipt.create_time,
        }
    except Exception:
        with contextlib.suppress(MissingRecordError):
            store.delete(rec.id)
        raise

    store.update(rec.id, "completed", {"result": result}, expected_statuses={"pending"})
    return result
