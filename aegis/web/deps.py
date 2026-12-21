"""Shared FastAPI dependencies: session lookup, permission checks, CSRF and page rendering."""

from __future__ import annotations

import hmac
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from aegis.auth import PERMISSIONS, AuthService, Session, has_permission

COOKIE_NAME = "aegis_session"
WEB_DIR = Path(__file__).resolve().parent
TEMPLATE_DIR = WEB_DIR / "templates"
STATIC_DIR = WEB_DIR / "static"
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))


def _utc(timestamp: float | int | None) -> str:
    if not timestamp:
        return "never"
    return datetime.fromtimestamp(float(timestamp), tz=UTC).strftime("%Y-%m-%d %H:%M UTC")


templates.env.filters["utc"] = _utc


class LoginRequired(Exception):
    """The request needs a signed-in session."""


class Forbidden(Exception):
    """The signed-in role may not use this page or action."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def auth_service(request: Request) -> AuthService:
    return request.app.state.auth


def current_session(request: Request) -> Session:
    session = auth_service(request).session_user(request.cookies.get(COOKIE_NAME))
    if session is None:
        raise LoginRequired()
    return session


def require(permission: str) -> Any:
    """Dependency factory: the signed-in role must hold ``permission``."""

    def dependency(session: Session = Depends(current_session)) -> Session:
        if not has_permission(session.role, permission):
            raise Forbidden(f"The {session.role} role cannot use this action ({permission}).")
        return session

    return dependency


def check_csrf(session: Session, submitted: str | None) -> None:
    if not submitted or not hmac.compare_digest(str(submitted), session.csrf):
        raise HTTPException(status_code=403, detail="The form token is missing or expired. Reload the page.")


def page(
    request: Request, template: str, session: Session, status: int = 200, **context: Any
) -> HTMLResponse:
    base = {
        "user": session,
        "csrf": session.csrf,
        "can": {name: has_permission(session.role, name) for name in PERMISSIONS},
        "notice": request.query_params.get("notice", ""),
        "error": request.query_params.get("error", ""),
    }
    base.update(context)
    return templates.TemplateResponse(request, template, base, status_code=status)


def error_page(
    request: Request, status: int, title: str, message: str, session: Session | None = None
) -> HTMLResponse:
    context = {
        "title": title,
        "message": message,
        "status": status,
        "user": session,
        "csrf": "",
        "can": {},
    }
    return templates.TemplateResponse(request, "error.html", context, status_code=status)
