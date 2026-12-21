"""SQLite storage for users, sessions, scans, console exceptions and the audit log.

Every query runs under one lock on one connection, which is enough for a
single-process console. Passwords are stored only as PBKDF2 hashes, and session
tokens are stored only as SHA-256 digests.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'auditor', 'admin')),
    disabled INTEGER NOT NULL DEFAULT 0,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    csrf TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    created_at REAL NOT NULL,
    created_by TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    critical INTEGER NOT NULL,
    high INTEGER NOT NULL,
    medium INTEGER NOT NULL,
    low INTEGER NOT NULL,
    resource_count INTEGER NOT NULL,
    report_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS waivers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    control_id TEXT NOT NULL,
    resource_pattern TEXT NOT NULL,
    reason TEXT NOT NULL,
    owner TEXT NOT NULL,
    expires TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL
);
"""

USER_FIELDS = {"password_hash", "role", "disabled", "failed_logins", "locked_until"}


class Store:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(SCHEMA)

    def _rows(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def _one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        rows = self._rows(sql, params)
        return rows[0] if rows else None

    def _write(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # users -----------------------------------------------------------------
    def get_user(self, username: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM users WHERE username = ?", (username,))

    def list_users(self) -> list[dict[str, Any]]:
        return self._rows(
            "SELECT username, role, disabled, failed_logins, locked_until, created_at "
            "FROM users ORDER BY username"
        )

    def count_users(self) -> int:
        return int(self._one("SELECT COUNT(*) AS n FROM users")["n"])  # type: ignore[index]

    def insert_user(self, username: str, password_hash: str, role: str, now: float) -> None:
        self._write(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, password_hash, role, now),
        )

    def update_user(self, username: str, **fields: Any) -> None:
        bad = set(fields) - USER_FIELDS
        if bad:
            raise ValueError(f"cannot update user fields: {sorted(bad)}")
        assignments = ", ".join(f"{name} = ?" for name in fields)
        sql = f"UPDATE users SET {assignments} WHERE username = ?"  # noqa: S608 (names checked above)
        self._write(sql, (*fields.values(), username))

    # sessions --------------------------------------------------------------
    def put_session(self, token_hash: str, username: str, csrf: str, expires_at: float) -> None:
        self._write(
            "INSERT INTO sessions (token_hash, username, csrf, expires_at) VALUES (?, ?, ?, ?)",
            (token_hash, username, csrf, expires_at),
        )

    def get_session(self, token_hash: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM sessions WHERE token_hash = ?", (token_hash,))

    def delete_session(self, token_hash: str) -> None:
        self._write("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def delete_sessions_for(self, username: str) -> None:
        self._write("DELETE FROM sessions WHERE username = ?", (username,))

    # scans -----------------------------------------------------------------
    def insert_scan(self, report: dict[str, Any], created_by: str, now: float) -> int:
        summary = report["summary"]
        return self._write(
            "INSERT INTO scans (name, created_at, created_by, risk_score, verdict, critical, high, "
            "medium, low, "
            "resource_count, report_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                report["source"],
                now,
                created_by,
                report["risk_score"],
                report["verdict"],
                summary["critical"],
                summary["high"],
                summary["medium"],
                summary["low"],
                report["resource_count"],
                json.dumps(report),
            ),
        )

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        return self._rows(
            "SELECT id, name, created_at, created_by, risk_score, verdict, critical, high, "
            "medium, low, resource_count FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        )

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM scans WHERE id = ?", (scan_id,))
        if row is None:
            return None
        row["report"] = json.loads(row.pop("report_json"))
        return row

    def trend(self, limit: int = 20) -> list[dict[str, Any]]:
        rows = self._rows(
            "SELECT id, created_at, risk_score, verdict FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return list(reversed(rows))

    # console waivers -------------------------------------------------------
    def insert_waiver(
        self,
        control_id: str,
        pattern: str,
        reason: str,
        owner: str,
        expires: str,
        created_by: str,
        now: float,
    ) -> int:
        return self._write(
            "INSERT INTO waivers (control_id, resource_pattern, reason, owner, expires, created_by, "
            "created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (control_id, pattern, reason, owner, expires, created_by, now),
        )

    def list_waivers(self) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM waivers ORDER BY expires, id")

    # audit -----------------------------------------------------------------
    def add_audit(self, ts: float, username: str, action: str, detail: str) -> None:
        self._write(
            "INSERT INTO audit_log (ts, username, action, detail) VALUES (?, ?, ?, ?)",
            (ts, username, action, detail),
        )

    def list_audit(self, limit: int = 200) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
