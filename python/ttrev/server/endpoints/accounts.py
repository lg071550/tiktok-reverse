"""Signup and login endpoints."""

from __future__ import annotations

import contextlib
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Response

from ...exceptions import MissingRecordError, StateConflictError
from ...identity.accounts import AccountAuth
from ...store.sqlite import StateStore
from ..payloads import (
    OtpSubmitPayload,
    PasswordLoginPayload,
    SignupFinishPayload,
    SignupInitPayload,
    UsernameRegisterPayload,
)
from ..runtime import ClientPool, get_clients, get_settings, get_store
from ..settings import ServerSettings

router = APIRouter(prefix="/v1", tags=["accounts"])


def _fmt_signup(rec_id: str, status: str, public: dict[str, Any]) -> dict[str, Any]:
    out = dict(public)
    if status in {"cancelled", "expired", "failed"}:
        out["status"] = status
        out["next_step"] = status
    out["id"] = rec_id
    return out


@router.post("/signups")
def init_signup(
    body: SignupInitPayload,
    idempotency_key: str = Header(..., alias="X-Idempotency-Key", min_length=1, max_length=512),
    cfg: ServerSettings = Depends(get_settings),
    store: StateStore = Depends(get_store),
    clients: ClientPool = Depends(get_clients),
) -> dict[str, Any]:
    if body.method == "email" and not body.email:
        raise HTTPException(status_code=400, detail="email is required")
    if body.method == "mobile" and not body.mobile:
        raise HTTPException(status_code=400, detail="mobile is required")

    token = uuid.uuid4().hex
    rec = store.create(
        "signup",
        {"token": token, "account_id": body.account_id},
        idempotency_key=idempotency_key,
        ttl_seconds=cfg.attempt_ttl_seconds,
    )
    if rec.payload.get("token") != token:
        if "public" not in rec.payload:
            raise StateConflictError(rec.id)
        return _fmt_signup(rec.id, rec.status, rec.payload["public"])

    try:
        client = clients.get(body.account_id)
        auth = AccountAuth(client)
        if body.method == "email":
            public = auth.start_email_signup(body.email or "", body.code_type, password=body.password)
        else:
            public = auth.start_mobile_signup(body.mobile or "", body.code_type)
        clients.persist(client)
    except Exception:
        with contextlib.suppress(MissingRecordError):
            store.delete(rec.id)
        raise

    updated = store.update(
        rec.id,
        str(public.get("status", "needs_otp")),
        {"account_id": body.account_id, "flow_state": auth.state, "public": public},
        expected_statuses={"pending"},
    )
    return _fmt_signup(updated.id, updated.status, public)


@router.get("/signups/{attempt_id}")
def get_signup(attempt_id: str, store: StateStore = Depends(get_store)) -> dict[str, Any]:
    rec = store.get(attempt_id, kind="signup")
    return _fmt_signup(rec.id, rec.status, rec.payload.get("public") or {})


@router.post("/signups/{attempt_id}/otp")
def verify_otp(
    attempt_id: str,
    body: OtpSubmitPayload,
    store: StateStore = Depends(get_store),
    clients: ClientPool = Depends(get_clients),
) -> dict[str, Any]:
    rec = store.get(attempt_id, kind="signup")
    if rec.status in {"cancelled", "expired", "failed"}:
        raise StateConflictError(rec.id)
    account_id = str(rec.payload["account_id"])
    client = clients.get(account_id)
    auth = AccountAuth(client, flow_state=rec.payload["flow_state"])
    public = auth.submit_otp(body.code)
    clients.persist(client)
    updated = store.update(
        rec.id,
        str(public.get("status", rec.status)),
        {"account_id": account_id, "flow_state": auth.state, "public": public},
        expected_statuses={rec.status},
    )
    return _fmt_signup(updated.id, updated.status, public)


@router.post("/signups/{attempt_id}/complete")
def finish_signup(
    attempt_id: str,
    body: SignupFinishPayload,
    store: StateStore = Depends(get_store),
    clients: ClientPool = Depends(get_clients),
) -> dict[str, Any]:
    rec = store.get(attempt_id, kind="signup")
    if rec.status in {"cancelled", "expired", "failed"}:
        raise StateConflictError(rec.id)
    account_id = str(rec.payload["account_id"])
    client = clients.get(account_id)
    auth = AccountAuth(client, flow_state=rec.payload["flow_state"])
    if auth.state.get("method") == "email":
        public = auth.complete_email_signup(password=body.password, recaptcha_token=body.recaptcha_token)
    else:
        public = auth.complete_mobile_signup(
            body.code,
            birthday=body.birthday,
            carrier_region=body.carrier_region,
            captcha=body.captcha,
        )
    clients.persist(client)
    updated = store.update(
        rec.id,
        str(public.get("status", "completed")),
        {"account_id": account_id, "flow_state": auth.state, "public": public},
        expected_statuses={rec.status},
    )
    return _fmt_signup(updated.id, updated.status, public)


@router.post("/signups/{attempt_id}/cancel")
def cancel_signup(attempt_id: str, store: StateStore = Depends(get_store)) -> dict[str, Any]:
    rec = store.cancel(attempt_id)
    return _fmt_signup(rec.id, rec.status, rec.payload.get("public") or {})


@router.delete("/signups/{attempt_id}", status_code=204)
def delete_signup(attempt_id: str, store: StateStore = Depends(get_store)) -> Response:
    store.delete(attempt_id)
    return Response(status_code=204)


@router.post("/accounts/register-username")
def register_username(
    body: UsernameRegisterPayload,
    clients: ClientPool = Depends(get_clients),
) -> dict[str, Any]:
    client = clients.get(body.account_id)
    AccountAuth(client).register_username(
        body.username,
        body.password,
        birthday=body.birthday,
        update_login_name=body.update_login_name,
    )
    clients.persist(client)
    return client.account.public_view()


@router.post("/accounts/login")
def login_account(
    body: PasswordLoginPayload,
    clients: ClientPool = Depends(get_clients),
) -> dict[str, Any]:
    client = clients.get(body.account_id)
    AccountAuth(client).login_password(
        email=body.email,
        username=body.username,
        mobile=body.mobile,
        password=body.password,
    )
    clients.persist(client)
    return client.account.public_view()
