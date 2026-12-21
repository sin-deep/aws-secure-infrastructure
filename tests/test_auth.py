"""Password hashing, login lockout, sessions and account rules (no HTTP involved)."""

from __future__ import annotations

import pytest

from aegis import auth
from aegis.auth import (
    LOCKOUT_SECONDS,
    SESSION_SECONDS,
    AuthService,
    hash_password,
    token_digest,
    verify_password,
)
from aegis.store import Store

from .conftest import FakeClock

PASSWORD = "a-long-enough-password"


@pytest.fixture()
def service(tmp_path, clock: FakeClock) -> AuthService:
    store = Store(tmp_path / "auth.sqlite3")
    svc = AuthService(store, clock=clock)
    svc.create_user("alice", "auditor", PASSWORD, actor="test")
    return svc


def test_hash_uses_pbkdf2_sha256_and_verifies() -> None:
    stored = hash_password(PASSWORD)
    algorithm, iterations, salt, digest = stored.split("$")
    assert algorithm == "pbkdf2_sha256"
    assert int(iterations) == auth.PBKDF2_ITERATIONS or int(iterations) == 1000
    assert len(bytes.fromhex(salt)) == 16 and len(bytes.fromhex(digest)) == 32
    assert verify_password(PASSWORD, stored)
    assert not verify_password("wrong password here", stored)


def test_each_hash_has_its_own_salt() -> None:
    assert hash_password(PASSWORD) != hash_password(PASSWORD)


@pytest.mark.parametrize("stored", ["", "plain", "md5$1$aa$bb", "pbkdf2_sha256$x$aa$bb"])
def test_malformed_stored_hash_never_verifies(stored: str) -> None:
    assert verify_password(PASSWORD, stored) is False


def test_five_failures_lock_the_account_for_fifteen_minutes(service: AuthService, clock: FakeClock) -> None:
    for attempt in range(4):
        result = service.login("alice", "wrong-password-1")
        assert result.reason == "invalid", attempt
    fifth = service.login("alice", "wrong-password-1")
    assert fifth.reason == "locked"
    # Locked: even the correct password is refused until the window passes.
    assert service.login("alice", PASSWORD).reason == "locked"
    clock.advance(LOCKOUT_SECONDS - 1)
    assert service.login("alice", PASSWORD).reason == "locked"
    clock.advance(2)
    assert service.login("alice", PASSWORD).ok


def test_four_failures_do_not_lock(service: AuthService) -> None:
    for _ in range(4):
        service.login("alice", "wrong-password-1")
    assert service.login("alice", PASSWORD).ok


def test_success_resets_the_failure_counter(service: AuthService) -> None:
    for _ in range(3):
        service.login("alice", "wrong-password-1")
    assert service.login("alice", PASSWORD).ok
    for _ in range(4):
        service.login("alice", "wrong-password-1")
    assert service.login("alice", PASSWORD).ok


def test_lockout_is_written_to_the_audit_log(service: AuthService) -> None:
    for _ in range(5):
        service.login("alice", "wrong-password-1")
    actions = [e["action"] for e in service.store.list_audit()]
    assert "account.locked" in actions
    assert "login.failed" in actions


def test_unknown_user_gets_the_same_generic_answer(service: AuthService) -> None:
    result = service.login("nobody", PASSWORD)
    assert result.ok is False and result.reason == "invalid"


def test_disabled_account_is_refused(service: AuthService) -> None:
    service.set_disabled("test", "alice", True)
    assert service.login("alice", PASSWORD).reason == "disabled"
    service.set_disabled("test", "alice", False)
    assert service.login("alice", PASSWORD).ok


def test_unlock_clears_an_active_lock(service: AuthService) -> None:
    for _ in range(5):
        service.login("alice", "wrong-password-1")
    service.unlock("admin", "alice")
    assert service.login("alice", PASSWORD).ok


def test_session_resolves_until_it_expires(service: AuthService, clock: FakeClock) -> None:
    token, csrf = service.create_session("alice")
    session = service.session_user(token)
    assert session is not None and session.role == "auditor" and session.csrf == csrf
    clock.advance(SESSION_SECONDS + 1)
    assert service.session_user(token) is None


def test_session_token_is_stored_only_as_digest(service: AuthService) -> None:
    token, _ = service.create_session("alice")
    rows = service.store._rows("SELECT token_hash FROM sessions")
    assert [r["token_hash"] for r in rows] == [token_digest(token)]
    assert token not in [r["token_hash"] for r in rows]


def test_logout_ends_the_session(service: AuthService) -> None:
    token, _ = service.create_session("alice")
    service.logout(token, "alice")
    assert service.session_user(token) is None


def test_disabling_a_user_ends_their_sessions(service: AuthService) -> None:
    token, _ = service.create_session("alice")
    service.set_disabled("admin", "alice", True)
    assert service.session_user(token) is None


def test_create_user_rules(service: AuthService) -> None:
    with pytest.raises(ValueError, match="at least"):
        service.create_user("bob", "viewer", "short", actor="test")
    with pytest.raises(ValueError, match="username"):
        service.create_user("b o", "viewer", PASSWORD, actor="test")
    with pytest.raises(ValueError, match="role"):
        service.create_user("bob", "root", PASSWORD, actor="test")
    with pytest.raises(ValueError, match="already exists"):
        service.create_user("alice", "viewer", PASSWORD, actor="test")


def test_change_password_needs_the_current_one(service: AuthService) -> None:
    with pytest.raises(ValueError, match="current password"):
        service.change_password("alice", "not-the-password", "another-long-password")
    service.change_password("alice", PASSWORD, "another-long-password")
    assert service.login("alice", "another-long-password").ok


def test_bootstrap_admin_is_created_only_once(tmp_path) -> None:
    store = Store(tmp_path / "boot.sqlite3")
    svc = AuthService(store)
    assert svc.ensure_bootstrap_admin("admin", PASSWORD) is True
    assert svc.ensure_bootstrap_admin("other", PASSWORD) is False
    assert [u["username"] for u in store.list_users()] == ["admin"]


def test_permission_matrix() -> None:
    assert auth.has_permission("viewer", "view")
    assert not auth.has_permission("viewer", "upload")
    assert auth.has_permission("auditor", "upload") and auth.has_permission("auditor", "audit")
    assert not auth.has_permission("auditor", "manage_users")
    assert auth.has_permission("admin", "manage_users")
    assert not auth.has_permission("admin", "unknown-permission")
