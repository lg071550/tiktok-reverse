"""FastAPI application factory."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from ..crypto import CipherError, DeviceMismatchError
from ..exceptions import (
    AuthExpiredError,
    CaptchaChallengeError,
    DeviceRegistrationError,
    ExpiredRecordError,
    HttpTransportError,
    MediaUploadError,
    MissingRecordError,
    StateConflictError,
    UpstreamApiError,
)
from ..proxies import ProxyManager
from ..store.sqlite import StateStore
from .endpoints import accounts, content, crypto, devices, social, system
from .runtime import ClientPool, WindowLimiter, require_auth
from .settings import ServerSettings, settings_from_env


def build_app(
    store: StateStore,
    settings: ServerSettings,
    *,
    close_store_on_shutdown: bool = False,
) -> FastAPI:
    limiter = WindowLimiter(settings.rate_limit_per_minute)
    clients = ClientPool(
        store,
        max_size=settings.client_pool_size,
        solve_captchas=settings.solve_captchas,
    )
    proxy_list = list(settings.proxy_urls)
    if settings.default_proxy:
        proxy_list.append(settings.default_proxy)
    proxies = ProxyManager(
        proxy_list,
        policy=settings.proxy_policy,
        cooldown_seconds=settings.proxy_cooldown_seconds,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            clients.close_all()
            if close_store_on_shutdown:
                store.close()

    app = FastAPI(
        title="ttrev server",
        lifespan=lifespan,
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url="/redoc" if settings.enable_docs else None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
        dependencies=[Depends(require_auth)],
    )
    app.state.store = store
    app.state.settings = settings
    app.state.clients = clients
    app.state.proxies = proxies

    def _err(status: int, detail: str, **extra: Any) -> JSONResponse:
        return JSONResponse(
            status_code=status,
            content={"detail": detail, **extra},
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(MissingRecordError)
    async def _not_found(_req: Request, _exc: MissingRecordError) -> JSONResponse:
        return _err(404, "resource not found")

    @app.exception_handler(StateConflictError)
    async def _conflict(_req: Request, _exc: StateConflictError) -> JSONResponse:
        return _err(409, "resource state conflict")

    @app.exception_handler(ExpiredRecordError)
    async def _expired(_req: Request, _exc: ExpiredRecordError) -> JSONResponse:
        return _err(410, "resource expired")

    @app.exception_handler(RequestValidationError)
    async def _validation(_req: Request, _exc: RequestValidationError) -> JSONResponse:
        return _err(400, "invalid request payload")

    @app.exception_handler(DeviceMismatchError)
    async def _mismatch(_req: Request, exc: DeviceMismatchError) -> JSONResponse:
        return _err(400, str(exc))

    @app.exception_handler(ValueError)
    async def _val_err(_req: Request, _exc: ValueError) -> JSONResponse:
        return _err(400, "invalid argument")

    @app.exception_handler(CipherError)
    async def _cipher_err(_req: Request, _exc: CipherError) -> JSONResponse:
        return _err(400, "cipher operation failed")

    @app.exception_handler(DeviceRegistrationError)
    async def _reg_err(_req: Request, _exc: DeviceRegistrationError) -> JSONResponse:
        return _err(502, "device registration failed")

    @app.exception_handler(MediaUploadError)
    async def _up_err(_req: Request, _exc: MediaUploadError) -> JSONResponse:
        return _err(502, "media upload failed")

    @app.exception_handler(HttpTransportError)
    async def _http_err(_req: Request, _exc: HttpTransportError) -> JSONResponse:
        return _err(502, "upstream transport failed")

    @app.exception_handler(CaptchaChallengeError)
    async def _challenge(_req: Request, exc: CaptchaChallengeError) -> JSONResponse:
        extra: dict[str, Any] = {"next_step": "needs_challenge"}
        if isinstance(exc.code, (str, int)) and not isinstance(exc.code, bool):
            extra["code"] = exc.code
        return _err(422, "upstream challenge required", **extra)

    @app.exception_handler(AuthExpiredError)
    async def _auth_exp(_req: Request, exc: AuthExpiredError) -> JSONResponse:
        extra: dict[str, Any] = {}
        if isinstance(exc.code, (str, int)) and not isinstance(exc.code, bool):
            extra["code"] = exc.code
        return _err(401, "upstream session expired", **extra)

    @app.exception_handler(UpstreamApiError)
    async def _api_err(_req: Request, exc: UpstreamApiError) -> JSONResponse:
        extra: dict[str, Any] = {"next_step": exc.next_step}
        if isinstance(exc.code, (str, int)) and not isinstance(exc.code, bool):
            extra["code"] = exc.code
        return _err(422, "upstream api error", **extra)

    @app.middleware("http")
    async def _guard(request: Request, call_next: Any) -> Response:
        cl = request.headers.get("content-length")
        if cl is not None:
            try:
                size = int(cl)
            except ValueError:
                return _err(400, "invalid content length")
            if size < 0:
                return _err(400, "invalid content length")
            if size > settings.max_body_bytes:
                return _err(413, "request body too large")

        host = request.client.host if request.client else "global"
        if not limiter.allow(host):
            return JSONResponse(
                status_code=429,
                content={"detail": "rate limit exceeded"},
                headers={"Cache-Control": "no-store", "Retry-After": "60"},
            )
        resp: Response = await call_next(request)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    for r in (
        system.router,
        crypto.router,
        devices.router,
        accounts.router,
        content.router,
        social.router,
    ):
        app.include_router(r)
    return app


def build_app_from_env() -> FastAPI:
    settings, store_path, store_key = settings_from_env()
    store = StateStore(store_path, store_key)
    return build_app(store, settings, close_store_on_shutdown=True)
