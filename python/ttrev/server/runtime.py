"""FastAPI dependencies: bearer auth, sliding-window rate limiter, and LRU client pool."""

from __future__ import annotations

import hmac
import threading
import time
from collections import OrderedDict, deque

from fastapi import Header, HTTPException, Request

from ..client import MobileClient
from ..identity.solver import CaptchaEngine
from ..proxies import ProxyManager
from ..store.sqlite import StateStore
from .settings import ServerSettings


class WindowLimiter:
    def __init__(self, limit_per_minute: int) -> None:
        self._limit = limit_per_minute
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            if len(self._hits) > 1024:
                stale = [k for k, dq in self._hits.items() if not dq or dq[-1] <= cutoff]
                for k in stale:
                    del self._hits[k]
            q = self._hits.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self._limit:
                return False
            q.append(now)
            return True


class ClientPool:
    """Thread-safe LRU pool of live `MobileClient` instances keyed by `account_id`."""

    def __init__(
        self,
        store: StateStore,
        max_size: int = 64,
        *,
        solve_captchas: bool = True,
    ) -> None:
        self._store = store
        self._max_size = max_size
        self._solve_captchas = solve_captchas
        self._lock = threading.Lock()
        self._clients: OrderedDict[str, MobileClient] = OrderedDict()

    def get(self, account_id: str) -> MobileClient:
        with self._lock:
            existing = self._clients.get(account_id)
            if existing is not None and not existing.transport.closed:
                self._clients.move_to_end(account_id)
                return existing

        account = self._store.load_account(account_id)
        resolver = (
            CaptchaEngine(
                device_id=account.device.device_id or "0",
                install_id=account.device.install_id or "0",
                channel=account.device.channel,
                proxy=account.proxy_url,
            )
            if self._solve_captchas
            else None
        )
        client = MobileClient(account, resolver=resolver)
        duplicate: MobileClient | None = None
        evicted_list: list[MobileClient] = []
        with self._lock:
            existing = self._clients.get(account_id)
            if existing is not None and not existing.transport.closed:
                self._clients.move_to_end(account_id)
                duplicate = client
                chosen = existing
            else:
                self._clients[account_id] = client
                self._clients.move_to_end(account_id)
                chosen = client
                while len(self._clients) > self._max_size:
                    _, evicted = self._clients.popitem(last=False)
                    evicted_list.append(evicted)
        if duplicate is not None:
            duplicate.close()
        for evicted in evicted_list:
            evicted.close()
        return chosen

    def persist(self, client: MobileClient) -> None:
        client.sync_cookies()
        self._store.save_account(client.account)

    def evict(self, account_id: str) -> None:
        with self._lock:
            client = self._clients.pop(account_id, None)
        if client is not None:
            client.close()

    def close_all(self) -> None:
        with self._lock:
            items = list(self._clients.values())
            self._clients.clear()
        for client in items:
            client.close()


def get_settings(request: Request) -> ServerSettings:
    val: ServerSettings = request.app.state.settings
    return val


def get_store(request: Request) -> StateStore:
    val: StateStore = request.app.state.store
    return val


def get_clients(request: Request) -> ClientPool:
    val: ClientPool = request.app.state.clients
    return val


def get_proxies(request: Request) -> ProxyManager:
    val: ProxyManager = request.app.state.proxies
    return val


async def require_auth(
    request: Request,
    authorization: str | None = Header(default=None),
) -> None:
    cfg: ServerSettings = request.app.state.settings
    expected = f"Bearer {cfg.api_key}".encode()
    supplied = (authorization or "").encode()
    if not hmac.compare_digest(supplied, expected):
        raise HTTPException(
            status_code=401,
            detail="invalid bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
