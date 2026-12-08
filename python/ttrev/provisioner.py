"""Concurrent batch device & account provisioner with randomized handsets and proxy rotation."""

from __future__ import annotations

import secrets
import string
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any

from .client import MobileClient
from .crypto import DEFAULT_BUILD_ID
from .exceptions import HttpTransportError, UpstreamApiError
from .handsets import random_account
from .identity.accounts import AccountAuth
from .identity.registrar import DeviceRegistrar, RegisterMode
from .identity.solver import CaptchaEngine
from .proxies import ProxyManager, mask_proxy_url
from .store.sqlite import StateStore
from .types import AccountState

_USER_ALPHA = string.ascii_lowercase + string.digits
_PASS_ALPHA = string.ascii_letters + string.digits + "!@#$%"


def generate_credentials(*, prefix: str = "u", password_length: int = 14) -> tuple[str, str]:
    suffix = "".join(secrets.choice(_USER_ALPHA) for _ in range(9))
    chars = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice("!@#$%"),
    ]
    chars.extend(secrets.choice(_PASS_ALPHA) for _ in range(max(4, password_length - 4)))
    secrets.SystemRandom().shuffle(chars)
    return f"{prefix}{suffix}", "".join(chars)


@dataclass(frozen=True)
class ProvisionOutcome:
    ok: bool
    account: AccountState | None = None
    username: str | None = None
    password: str | None = None
    proxy_masked: str | None = None
    attempts: int = 1
    error: str | None = None


class AccountProvisioner:
    """Mass-generate randomized devices and optional accounts across a `ProxyManager`."""

    def __init__(
        self,
        *,
        proxies: ProxyManager | None = None,
        store: StateStore | None = None,
        build_id: str = DEFAULT_BUILD_ID,
        country: str = "US",
        register_mode: RegisterMode = "ttencrypt",
        register_endpoint: str | None = None,
        activate: bool = True,
        solve_captchas: bool = True,
        max_retries: int = 2,
        device_overrides: Mapping[str, Any] | None = None,
        locale_overrides: Mapping[str, Any] | None = None,
    ) -> None:
        if max_retries < 0:
            raise ValueError("max_retries must be nonnegative")
        self.proxies = proxies
        self.store = store
        self.build_id = build_id
        self.country = country
        self.register_mode: RegisterMode = register_mode
        self.register_endpoint = register_endpoint
        self.activate = activate
        self.solve_captchas = solve_captchas
        self.max_retries = max_retries
        self.device_overrides = dict(device_overrides or {})
        self.locale_overrides = dict(locale_overrides or {})

    def provision_one(
        self,
        *,
        account_id: str | None = None,
        create_username: bool = False,
        birthday: str | None = "1999-05-14",
        update_login_name: bool = False,
        username_prefix: str = "u",
        creds_fn: Callable[[], tuple[str, str]] | None = None,
    ) -> ProvisionOutcome:
        tried: set[str] = set()
        last_err: str | None = None
        last_proxy: str | None = None

        for attempt in range(1, self.max_retries + 2):
            proxy = self.proxies.next_proxy(exclude=tried) if self.proxies and len(self.proxies) > 0 else None
            if proxy:
                tried.add(proxy)
                last_proxy = proxy

            account = random_account(
                account_id=account_id,
                country=self.country,
                build_id=self.build_id,
                proxy=proxy,
                allow_unregistered=True,
                device_overrides=self.device_overrides,
                locale_overrides=self.locale_overrides,
            )
            resolver = (
                CaptchaEngine(channel=account.device.channel, proxy=proxy)
                if self.solve_captchas
                else None
            )
            try:
                with MobileClient(account, resolver=resolver) as client:
                    reg = DeviceRegistrar(
                        client,
                        mode=self.register_mode,
                        endpoint=self.register_endpoint,
                    )
                    reg.register()
                    if self.activate:
                        reg.activate()

                    username: str | None = None
                    password: str | None = None
                    if create_username:
                        username, password = (
                            creds_fn()
                            if creds_fn is not None
                            else generate_credentials(prefix=username_prefix)
                        )
                        AccountAuth(client).register_username(
                            username,
                            password,
                            birthday=birthday,
                            update_login_name=update_login_name,
                        )

                    client.sync_cookies()
                    if self.store is not None:
                        self.store.save_account(client.account)
                    if proxy and self.proxies is not None:
                        self.proxies.mark_ok(proxy)
                    return ProvisionOutcome(
                        ok=True,
                        account=client.account,
                        username=username,
                        password=password,
                        proxy_masked=mask_proxy_url(proxy),
                        attempts=attempt,
                    )
            except Exception as exc:
                last_err = str(exc)
                if proxy and self.proxies is not None and _penalize_proxy(exc):
                    self.proxies.mark_failed(proxy)

        return ProvisionOutcome(
            ok=False,
            proxy_masked=mask_proxy_url(last_proxy),
            attempts=self.max_retries + 1,
            error=last_err or "provisioning failed",
        )

    def provision_many(
        self,
        count: int,
        *,
        concurrency: int = 4,
        create_username: bool = False,
        birthday: str | None = "1999-05-14",
        update_login_name: bool = False,
        username_prefix: str = "u",
        account_prefix: str | None = None,
    ) -> list[ProvisionOutcome]:
        if count <= 0:
            raise ValueError("count must be positive")
        if concurrency <= 0:
            raise ValueError("concurrency must be positive")

        def _task(idx: int) -> ProvisionOutcome:
            aid = f"{account_prefix}-{idx + 1}" if account_prefix else None
            return self.provision_one(
                account_id=aid,
                create_username=create_username,
                birthday=birthday,
                update_login_name=update_login_name,
                username_prefix=username_prefix,
            )

        workers = min(count, concurrency)
        if workers == 1:
            return [_task(i) for i in range(count)]

        out: list[ProvisionOutcome | None] = [None] * count
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = {pool.submit(_task, i): i for i in range(count)}
            for f in as_completed(futs):
                out[futs[f]] = f.result()
        return [item for item in out if item is not None]


def _penalize_proxy(exc: Exception) -> bool:
    if isinstance(exc, HttpTransportError):
        return True
    return isinstance(exc, UpstreamApiError) and exc.code in {7, 1206, "7", "1206", "empty_body"}
