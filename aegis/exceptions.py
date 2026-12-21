"""Time-limited exceptions (waivers) for failing controls.

A waiver names a control, an optional resource address pattern (fnmatch glob),
a reason, an owner and an expiry date. An active waiver turns a failing
evaluation into "excepted". An expired waiver never suppresses anything, and
any expired waiver in the policy file fails the scan.
"""

from __future__ import annotations

import fnmatch
from dataclasses import asdict, dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

import yaml

REQUIRED = ("control", "reason", "owner", "expires")


class WaiverError(ValueError):
    """Raised when the exceptions file is malformed."""


@dataclass(frozen=True)
class Waiver:
    id: str
    control: str
    resource: str
    reason: str
    owner: str
    expires: date
    source: str = "file"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["expires"] = self.expires.isoformat()
        return data


def parse_date(value: Any) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value))
    except ValueError as exc:
        raise WaiverError(f"expires must be an ISO date, got {value!r}") from exc


def parse_waivers(data: dict[str, Any], source: str = "file") -> list[Waiver]:
    items = data.get("exceptions") or []
    if not isinstance(items, list):
        raise WaiverError("exceptions must be a list")
    waivers = []
    for index, raw in enumerate(items, start=1):
        missing = [k for k in REQUIRED if not raw.get(k)]
        if missing:
            raise WaiverError(f"exception #{index} is missing: {', '.join(missing)}")
        waivers.append(
            Waiver(
                id=str(raw.get("id") or f"EXC-{index:03d}"),
                control=str(raw["control"]),
                resource=str(raw.get("resource") or "*"),
                reason=str(raw["reason"]),
                owner=str(raw["owner"]),
                expires=parse_date(raw["expires"]),
                source=source,
            )
        )
    return waivers


def load_waivers(path: Path) -> list[Waiver]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    return parse_waivers(data)


def is_expired(waiver: Waiver, today: date) -> bool:
    return waiver.expires < today


def days_remaining(waiver: Waiver, today: date) -> int:
    return (waiver.expires - today).days


def applies(waiver: Waiver, control_id: str, address: str) -> bool:
    if waiver.control not in (control_id, "*"):
        return False
    return fnmatch.fnmatchcase(address, waiver.resource)


def active_for(waivers: list[Waiver], control_id: str, address: str, today: date) -> Waiver | None:
    for waiver in waivers:
        if not is_expired(waiver, today) and applies(waiver, control_id, address):
            return waiver
    return None


def expired(waivers: list[Waiver], today: date) -> list[Waiver]:
    return [w for w in waivers if is_expired(w, today)]
