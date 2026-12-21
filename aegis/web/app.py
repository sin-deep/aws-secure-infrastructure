"""FastAPI application factory for the Aegis web console."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from aegis.auth import AuthService
from aegis.config import Settings
from aegis.controls import load_controls
from aegis.exceptions import load_waivers
from aegis.store import Store
from aegis.web import deps
from aegis.web.deps import STATIC_DIR, Forbidden, LoginRequired, error_page

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


def _install_headers(app: FastAPI) -> None:
    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        return response


def _install_errors(app: FastAPI) -> None:
    @app.exception_handler(LoginRequired)
    async def login_required(request: Request, _exc: LoginRequired) -> Response:
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": "sign in required"}, status_code=401)
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(Forbidden)
    async def forbidden(request: Request, exc: Forbidden) -> Response:
        return error_page(request, 403, "Not allowed", exc.message, _session_or_none(request))

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> Response:
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
        message = str(exc.detail) if exc.detail else "The page could not be shown."
        titles = {403: "Not allowed", 404: "Not found", 413: "File too large"}
        title = titles.get(exc.status_code, "Something went wrong")
        return error_page(request, exc.status_code, title, message, _session_or_none(request))

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, _exc: RequestValidationError) -> Response:
        return error_page(
            request,
            422,
            "Missing or invalid input",
            "A required field was missing or not valid. Go back and check the form.",
            _session_or_none(request),
        )


def _session_or_none(request: Request) -> object | None:
    try:
        return deps.current_session(request)
    except LoginRequired:
        return None


def create_app(settings: Settings | None = None, clock: Callable[[], float] = time.time) -> FastAPI:
    settings = settings or Settings.from_env()
    store = Store(settings.db_path)
    auth = AuthService(store, clock=clock)
    if settings.bootstrap_admin_password:
        auth.ensure_bootstrap_admin(settings.bootstrap_admin_user, settings.bootstrap_admin_password)

    app = FastAPI(title="Aegis console", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.store = store
    app.state.auth = auth
    app.state.clock = clock
    app.state.controls = load_controls(settings.controls_path)
    app.state.file_waivers = load_waivers(settings.exceptions_path)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    _install_headers(app)
    _install_errors(app)

    from aegis.web import routes_admin, routes_auth, routes_findings, routes_scans

    app.include_router(routes_auth.router)
    app.include_router(routes_scans.router)
    app.include_router(routes_findings.router)
    app.include_router(routes_admin.router)
    return app
