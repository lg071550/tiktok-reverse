"""Device registration, batch provisioning, proxy rotation, capture import, and probe routes."""

from __future__ import annotations

import contextlib
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Header

from ...client import MobileClient
from ...exceptions import MissingRecordError, StateConflictError
from ...handsets import random_account
from ...identity.accounts import AccountAuth
from ...identity.registrar import DeviceRegistrar, session_from_capture
from ...identity.solver import CaptchaEngine
from ...provisioner import AccountProvisioner
from ...proxies import ProxyManager, parse_proxy_url
from ...social.reader import FeedReader
from ...store.sqlite import StateStore
from ...types import AccountState, DeviceProfile, LocaleConfig
from ..payloads import (
    BatchProvisionPayload,
    CaptureImportPayload,
    CookieBootstrapPayload,
    DeviceRegisterPayload,
    ProxyRotatePayload,
)
from ..runtime import ClientPool, get_clients, get_proxies, get_settings, get_store
from ..settings import ServerSettings

router = APIRouter(prefix="/v1/devices", tags=["devices"])


def _choose_proxy(
    explicit: str | None,
    account_id: str,
    proxies: ProxyManager,
    cfg: ServerSettings,
) -> str | None:
    if explicit:
        return parse_proxy_url(explicit)
    if proxies:
        return proxies.bind(account_id)
    return parse_proxy_url(cfg.default_proxy) if cfg.default_proxy else None


@router.post("/register")
def register_device(
    body: DeviceRegisterPayload,
    idempotency_key: str = Header(..., alias="X-Idempotency-Key", min_length=1, max_length=512),
    cfg: ServerSettings = Depends(get_settings),
    store: StateStore = Depends(get_store),
    clients: ClientPool = Depends(get_clients),
    proxies: ProxyManager = Depends(get_proxies),
) -> dict[str, Any]:
    token = uuid.uuid4().hex
    rec = store.create(
        "device-register",
        {"token": token},
        idempotency_key=idempotency_key,
        ttl_seconds=cfg.attempt_ttl_seconds,
    )
    if rec.payload.get("token") != token:
        if "summary" not in rec.payload:
            raise StateConflictError(rec.id)
        return dict(rec.payload["summary"])

    account_id = body.account_id or f"acct-{uuid.uuid4().hex[:12]}"
    build_id = body.build_id or cfg.default_build_id
    proxy_url = _choose_proxy(body.proxy_url, account_id, proxies, cfg)
    default_hosts: dict[str, Any] = (
        {"api_host": cfg.default_api_host, "core_host": cfg.default_core_host}
        if body.country.upper() == "US"
        else {}
    )
    loc_overrides: dict[str, Any] = {**default_hosts, **body.locale_overrides}

    if body.randomize_device and cfg.randomize_devices:
        account = random_account(
            account_id=account_id,
            country=body.country,
            build_id=build_id,
            proxy=proxy_url,
            allow_unregistered=True,
            device_overrides={**cfg.extra_device, **body.device_overrides},
            locale_overrides=loc_overrides,
        )
    else:
        dev_data: dict[str, Any] = {
            "allow_unregistered": True,
            **cfg.extra_device,
            **body.device_overrides,
        }
        account = AccountState(
            account_id=account_id,
            build_id=build_id,
            device=DeviceProfile.model_validate(dev_data),
            locale=LocaleConfig.model_validate(loc_overrides),
            proxy_url=proxy_url,
        )

    resolver = CaptchaEngine(channel=account.device.channel, proxy=proxy_url) if cfg.solve_captchas else None
    try:
        with MobileClient(account, resolver=resolver) as client:
            reg = DeviceRegistrar(
                client,
                mode=body.mode,
                endpoint=body.endpoint or (cfg.register_endpoint if body.mode == "json" else None),
            )
            ids = reg.register()
            act = reg.activate() if body.activate else None
            store.save_account(client.account)
            clients.evict(account_id)
            if proxy_url and proxies:
                proxies.mark_ok(proxy_url)
            summary = {
                "id": rec.id,
                "account": client.account.public_view(),
                "identity": {
                    "device_id": ids.device_id,
                    "install_id": ids.install_id,
                    "new_user": ids.new_user,
                    "has_tnc": ids.has_tnc,
                },
                "activated": act is not None,
            }
    except Exception:
        if proxy_url and proxies:
            proxies.mark_failed(proxy_url)
        with contextlib.suppress(MissingRecordError):
            store.delete(rec.id)
        raise

    store.update(rec.id, "completed", {"summary": summary}, expected_statuses={"pending"})
    return summary


@router.post("/batch")
def batch_provision(
    body: BatchProvisionPayload,
    cfg: ServerSettings = Depends(get_settings),
    store: StateStore = Depends(get_store),
    clients: ClientPool = Depends(get_clients),
    proxies: ProxyManager = Depends(get_proxies),
) -> dict[str, Any]:
    active_proxies = (
        ProxyManager(
            body.proxies,
            policy=body.proxy_policy,
            cooldown_seconds=cfg.proxy_cooldown_seconds,
        )
        if body.proxies is not None
        else proxies
    )
    default_hosts: dict[str, Any] = (
        {"api_host": cfg.default_api_host, "core_host": cfg.default_core_host}
        if body.country.upper() == "US"
        else {}
    )
    loc_overrides: dict[str, Any] = {**default_hosts, **body.locale_overrides}
    prov = AccountProvisioner(
        proxies=active_proxies if active_proxies else None,
        store=store,
        build_id=body.build_id or cfg.default_build_id,
        country=body.country,
        register_mode=body.mode,
        register_endpoint=body.endpoint or (cfg.register_endpoint if body.mode == "json" else None),
        activate=body.activate,
        solve_captchas=cfg.solve_captchas,
        max_retries=body.max_retries,
        device_overrides={**cfg.extra_device, **body.device_overrides},
        locale_overrides=loc_overrides,
    )
    outcomes = prov.provision_many(
        body.count,
        concurrency=body.concurrency,
        create_username=body.create_username,
        birthday=body.birthday,
        update_login_name=body.update_login_name,
        username_prefix=body.username_prefix,
        account_prefix=body.account_prefix,
    )
    items: list[dict[str, Any]] = []
    ok_count = 0
    for res in outcomes:
        if res.ok and res.account is not None:
            ok_count += 1
            clients.evict(res.account.account_id)
            entry: dict[str, Any] = {
                "ok": True,
                "account": res.account.public_view(),
                "attempts": res.attempts,
            }
            if res.username is not None:
                entry["username"] = res.username
                entry["password"] = res.password
            items.append(entry)
        else:
            items.append(
                {
                    "ok": False,
                    "proxy": res.proxy_masked,
                    "attempts": res.attempts,
                    "error": res.error,
                }
            )
    return {
        "requested": body.count,
        "succeeded": ok_count,
        "failed": body.count - ok_count,
        "results": items,
    }


@router.post("/{account_id}/proxy/rotate")
def rotate_proxy(
    account_id: str,
    body: ProxyRotatePayload,
    store: StateStore = Depends(get_store),
    clients: ClientPool = Depends(get_clients),
    proxies: ProxyManager = Depends(get_proxies),
) -> dict[str, Any]:
    account = store.load_account(account_id)
    if body.proxy_url is not None:
        if body.penalize_previous and account.proxy_url and proxies:
            proxies.mark_failed(account.proxy_url)
        new_proxy = parse_proxy_url(body.proxy_url)
    else:
        if not proxies:
            raise ValueError("no proxies configured in pool; pass proxy_url explicitly")
        new_proxy = proxies.rotate(
            account_id,
            penalize_previous=body.penalize_previous,
            current_proxy=account.proxy_url,
        )
    account.proxy_url = new_proxy
    store.save_account(account)
    clients.evict(account_id)
    return account.public_view()


@router.post("/import")
def import_capture(
    body: CaptureImportPayload,
    cfg: ServerSettings = Depends(get_settings),
    store: StateStore = Depends(get_store),
    clients: ClientPool = Depends(get_clients),
    proxies: ProxyManager = Depends(get_proxies),
) -> dict[str, Any]:
    default_loc: dict[str, Any] = {
        "api_host": cfg.default_api_host,
        "core_host": cfg.default_core_host,
    }
    proxy_url = _choose_proxy(body.proxy_url, body.account_id, proxies, cfg)
    account = session_from_capture(
        account_id=body.account_id,
        device_id=body.device_id,
        install_id=body.install_id,
        build_id=body.build_id or cfg.default_build_id,
        session_token=body.session_token,
        cookies=body.cookies,
        device_overrides=body.device_overrides,
        locale_overrides={**default_loc, **body.locale_overrides},
        guard=body.guard,
        proxy_url=proxy_url,
    )
    store.save_account(account)
    clients.evict(account.account_id)
    return account.public_view()


@router.post("/import-cookies")
def bootstrap_cookies(
    body: CookieBootstrapPayload,
    cfg: ServerSettings = Depends(get_settings),
    store: StateStore = Depends(get_store),
    clients: ClientPool = Depends(get_clients),
    proxies: ProxyManager = Depends(get_proxies),
) -> dict[str, Any]:
    idc = body.cookies.get("store-idc", "useast5").lower()
    country = body.cookies.get("store-country-code", "US").upper()
    if idc in {"useast5", "useast8"}:
        api_host = f"https://api16-normal-{idc}.tiktokv.us"
        core_host = f"https://api16-core-{idc}.tiktokv.us"
    else:
        api_host = f"https://api22-normal-c-{idc}.tiktokv.com"
        core_host = api_host

    loc_data: dict[str, Any] = {
        "region": country,
        "sys_region": country,
        "current_region": country,
        "op_region": country,
        "residence": country,
        "carrier_region": country,
        "api_host": api_host,
        "core_host": core_host,
        **body.locale_overrides,
    }
    proxy_url = _choose_proxy(body.proxy_url, body.account_id, proxies, cfg)
    build_id = body.build_id or cfg.default_build_id
    if cfg.randomize_devices:
        account = random_account(
            account_id=body.account_id,
            country=country,
            build_id=build_id,
            proxy=proxy_url,
            allow_unregistered=True,
            device_overrides=cfg.extra_device,
            locale_overrides=loc_data,
        )
    else:
        account = AccountState(
            account_id=body.account_id,
            build_id=build_id,
            device=DeviceProfile(allow_unregistered=True, **cfg.extra_device),
            locale=LocaleConfig.model_validate(loc_data),
            proxy_url=proxy_url,
        )
    resolver = CaptchaEngine(channel=account.device.channel, proxy=proxy_url) if cfg.solve_captchas else None
    with MobileClient(account, resolver=resolver) as client:
        reg = DeviceRegistrar(client, mode=body.register_mode)
        reg.register()
        reg.activate()
        for origin in {
            api_host + "/",
            core_host + "/",
            f"https://api16-normal-c-{idc}.tiktokv.com/",
            "https://www.tiktok.com/",
        }:
            for cname, cval in body.cookies.items():
                client.transport.put_cookie(cname, cval, origin)

        auth = AccountAuth(client)
        auth.fetch_account_info(scene="boot")
        lr = client.last_response
        if lr and lr.headers.get("x-tt-token"):
            client.account.session_token = lr.headers["x-tt-token"]
        auth.token_beat(scene="boot", first_beat=True)
        lr = client.last_response
        if lr and lr.headers.get("x-tt-token"):
            client.account.session_token = lr.headers["x-tt-token"]
        client.account.status = "authenticated"
        client.sync_cookies()
        store.save_account(client.account)
        clients.evict(account.account_id)
        return client.account.public_view()


@router.get("")
def list_accounts(store: StateStore = Depends(get_store)) -> dict[str, Any]:
    return {"accounts": [acct.public_view() for acct in store.list_accounts()]}


@router.post("/{account_id}/probe")
def probe_account(
    account_id: str,
    sample_aweme_id: str | None = None,
    clients: ClientPool = Depends(get_clients),
) -> dict[str, Any]:
    return FeedReader(clients.get(account_id)).probe(sample_aweme_id=sample_aweme_id)
