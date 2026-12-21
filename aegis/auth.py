"""Accounts, roles, password hashing, login lockout and sessions.

Passwords use hashlib.pbkdf2_hmac (SHA-256). The stored form is
"pbkdf2_sha256$<iterations>$<salt hex>$<digest hex>". Five failed logins lock
an account for 15 minutes. Session tokens are random and stored only as SHA-256
digests, together with a CSRF token.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass

from aegis.store import Store

ROLES = ("viewer", "auditor", "admin")
PERMISSIONS: dict[str, frozenset[str]] = {
    "view": frozenset(ROLES),
    "upload": frozenset({"auditor", "admin"}),
    "suppress": frozenset({"auditor", "admin"}),
    "audit": frozenset({"auditor", "admin"}),
    "manage_users": frozenset({"admin"}),
}
ALGORITHM = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 310_000
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 15 * 60
SESSION_SECONDS = 8 * 3600
MIN_PASSWORD_LENGTH = 12
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")

Clock = Callable[[], float]


def has_permission(role: str, permission: str) -> bool:
    return role in PERMISSIONS.get(permission, frozenset())


def hash_password(password: str) -> str:
    iterations = PBKDF2_ITERATIONS
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"{ALGORITHM}${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, iterations, salt_hex, digest_hex = stored.split("$")
        iteration_count = int(iterations)
        salt = bytes.fromhex(salt_hex)
    except ValueError:
        return False
    if algorithm != ALGORITHM:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iteration_count)
    return hmac.compare_digest(digest.hex(), digest_hex)


@functools.lru_cache(maxsize=1)
def _unknown_user_hash() -> str:
    """Spend the same time on an unknown username as on a real one."""
    return hash_password(secrets.token_urlsafe(16))


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class LoginResult:
    ok: bool
    reason: str = ""  # "", "invalid", "locked", "disabled"
    username: str = ""
    role: str = ""


@dataclass(frozen=True)
class Session:
    username: str
    role: str
    csrf: str


class AuthService:
    def __init__(self, store: Store, clock: Clock = time.time) -> None:
        self.store = store
        self.clock = clock

    def _audit(self, username: str, action: str, detail: str = "") -> None:
        self.store.add_audit(self.clock(), username or "anonymous", action, detail)

    # accounts --------------------------------------------------------------
    def create_user(self, username: str, role: str, password: str, actor: str) -> None:
        if not USERNAME_PATTERN.match(username):
            raise ValueError("username must be 3 to 64 letters, digits, dot, dash or underscore")
        if role not in ROLES:
            raise ValueError(f"role must be one of {', '.join(ROLES)}")
        if len(password) < MIN_PASSWORD_LENGTH:
            raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
        if self.store.get_user(username) is not None:
            raise ValueError(f"user {username} already exists")
        self.store.insert_user(username, hash_password(password), role, self.clock())
        self._audit(actor, "user.create", f"{username} as {role}")

    def ensure_bootstrap_admin(self, username: str, password: str) -> bool:
        """Create the first admin when the users table is empty. Returns True if created."""
        if self.store.count_users() > 0 or not password:
            return False
        self.create_user(username, "admin", password, actor="bootstrap")
        return True

    def change_password(self, username: str, current: str, new: str) -> None:
        user = self.store.get_user(username)
        if user is None or not verify_password(current, user["password_hash"]):
            self._audit(username, "password.change_failed", "current password wrong")
            raise ValueError("current password is wrong")
        if len(new) < MIN_PASSWORD_LENGTH:
            raise ValueError(f"new password must be at least {MIN_PASSWORD_LENGTH} characters")
        self.store.update_user(username, password_hash=hash_password(new))
        self._audit(username, "password.change", "own password")

    def set_role(self, actor: str, username: str, role: str) -> None:
        if role not in ROLES:
            raise ValueError("unknown role")
        self._require_user(username)
        self.store.update_user(username, role=role)
        self._audit(actor, "user.role", f"{username} -> {role}")

    def set_disabled(self, actor: str, username: str, disabled: bool) -> None:
        self._require_user(username)
        self.store.update_user(username, disabled=1 if disabled else 0)
        if disabled:
            self.store.delete_sessions_for(username)
        self._audit(actor, "user.disable" if disabled else "user.enable", username)

    def unlock(self, actor: str, username: str) -> None:
        self._require_user(username)
        self.store.update_user(username, failed_logins=0, locked_until=0)
        self._audit(actor, "user.unlock", username)

    def _require_user(self, username: str) -> None:
        if self.store.get_user(username) is None:
            raise ValueError(f"no such user: {username}")

    # login -----------------------------------------------------------------
    def login(self, username: str, password: str) -> LoginResult:
        now = self.clock()
        user = self.store.get_user(username)
        if user is None:
            verify_password(password, _unknown_user_hash())
            self._audit(username, "login.failed", "unknown user")
            return LoginResult(ok=False, reason="invalid")
        if user["disabled"]:
            self._audit(username, "login.refused", "account disabled")
            return LoginResult(ok=False, reason="disabled")
        if user["locked_until"] > now:
            self._audit(username, "login.refused", "account locked")
            return LoginResult(ok=False, reason="locked")
        if verify_password(password, user["password_hash"]):
            self.store.update_user(username, failed_logins=0, locked_until=0)
            self._audit(username, "login.ok", user["role"])
            return LoginResult(ok=True, username=username, role=user["role"])
        failures = int(user["failed_logins"]) + 1
        if failures >= MAX_FAILED_LOGINS:
            self.store.update_user(username, failed_logins=0, locked_until=now + LOCKOUT_SECONDS)
            self._audit(username, "account.locked", f"after {failures} failed logins")
            return LoginResult(ok=False, reason="locked")
        self.store.update_user(username, failed_logins=failures)
        self._audit(username, "login.failed", f"failure {failures} of {MAX_FAILED_LOGINS}")
        return LoginResult(ok=False, reason="invalid")

    # sessions --------------------------------------------------------------
    def create_session(self, username: str) -> tuple[str, str]:
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        self.store.put_session(token_digest(token), username, csrf, self.clock() + SESSION_SECONDS)
        return token, csrf

    def session_user(self, token: str | None) -> Session | None:
        if not token:
            return None
        digest = token_digest(token)
        row = self.store.get_session(digest)
        if row is None:
            return None
        if row["expires_at"] <= self.clock():
            self.store.delete_session(digest)
            return None
        user = self.store.get_user(row["username"])
        if user is None or user["disabled"]:
            self.store.delete_session(digest)
            return None
        return Session(username=user["username"], role=user["role"], csrf=row["csrf"])

    def logout(self, token: str | None, username: str) -> None:
        if token:
            self.store.delete_session(token_digest(token))
        self._audit(username, "logout", "")
