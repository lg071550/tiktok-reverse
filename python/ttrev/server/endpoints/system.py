"""Health and build discovery endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from ...crypto import DEFAULT_BUILD_ID, VERSION, list_builds

router = APIRouter(tags=["system"])


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": VERSION, "default_build": DEFAULT_BUILD_ID}


@router.get("/v1/builds")
def get_builds() -> dict[str, Any]:
    return {"default": DEFAULT_BUILD_ID, "builds": list_builds()}
