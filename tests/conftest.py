"""Shared fixtures. Tests never reach AWS, Terraform, or any third-party service."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from aegis import auth
from aegis.config import Settings
from aegis.controls import load_controls
from aegis.exceptions import load_waivers
from aegis.web.app import create_app

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
CONTROLS = ROOT / "controls" / "controls.yaml"
EXCEPTIONS = ROOT / "policy" / "exceptions.yaml"
ADMIN_PASSWORD = "correct-horse-battery"
TODAY = date(2026, 12, 21)


class FakeClock:
    """A settable clock so lockout and expiry tests do not sleep."""

    def __init__(self, start: datetime | None = None) -> None:
        base = start or datetime(2026, 12, 21, 9, 0, tzinfo=UTC)
        self.now = base.timestamp()

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture(autouse=True)
def fast_hashing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep PBKDF2 cheap in tests. Production uses auth.PBKDF2_ITERATIONS."""
    monkeypatch.setattr(auth, "PBKDF2_ITERATIONS", 1000)


@pytest.fixture()
def controls() -> list[Any]:
    return load_controls(CONTROLS)


@pytest.fixture()
def waivers() -> list[Any]:
    return load_waivers(EXCEPTIONS)


@pytest.fixture()
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture()
def make_app(tmp_path: Path, clock: FakeClock) -> Callable[..., FastAPI]:
    def factory(
        *,
        bootstrap: bool = True,
        cookie_secure: bool = False,
        exceptions_path: Path = EXCEPTIONS,
        db_name: str = "aegis.sqlite3",
    ) -> FastAPI:
        settings = Settings(
            db_path=tmp_path / db_name,
            controls_path=CONTROLS,
            exceptions_path=exceptions_path,
            cookie_secure=cookie_secure,
            bootstrap_admin_user="admin",
            bootstrap_admin_password=ADMIN_PASSWORD if bootstrap else "",
        )
        return create_app(settings, clock=clock)

    return factory


@pytest.fixture()
def app(make_app: Callable[..., FastAPI]) -> FastAPI:
    return make_app()


@pytest.fixture()
def client(app: FastAPI) -> TestClient:
    return TestClient(app)


def sign_in(client: TestClient, username: str, password: str) -> None:
    response = client.post(
        "/login", data={"username": username, "password": password}, follow_redirects=False
    )
    assert response.status_code == 303, response.text


def csrf_for(client: TestClient) -> str:
    html = client.get("/settings").text
    match = re.search(r'name="csrf" value="([^"]+)"', html)
    assert match, "no csrf token on the settings page"
    return match.group(1)


def add_user(app: FastAPI, username: str, role: str, password: str = "another-long-password") -> None:
    app.state.auth.create_user(username, role, password, actor="test")


@pytest.fixture()
def plan_insecure_bytes() -> bytes:
    return (FIXTURES / "plan_insecure.json").read_bytes()


@pytest.fixture()
def plan_secure_bytes() -> bytes:
    return (FIXTURES / "plan_secure.json").read_bytes()
