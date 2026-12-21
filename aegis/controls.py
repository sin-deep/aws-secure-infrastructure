"""Load and validate the control catalogue (controls/controls.yaml)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from aegis.operators import OPERATORS

SEVERITIES = ("critical", "high", "medium", "low")
REQUIRED_KEYS = ("id", "title", "cis", "resource_type", "condition", "severity", "remediation")


class ControlError(ValueError):
    """Raised when the control catalogue is malformed."""


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    cis: str
    resource_type: str
    attribute: str
    condition: str
    severity: str
    remediation: str
    expected: Any = None
    where: dict[str, Any] | None = None
    ports: tuple[int, ...] = field(default_factory=tuple)


def _check_control(raw: dict[str, Any], index: int) -> Control:
    missing = [k for k in REQUIRED_KEYS if k not in raw]
    if missing:
        raise ControlError(f"control #{index} is missing: {', '.join(missing)}")
    cid = str(raw["id"])
    condition = str(raw["condition"])
    severity = str(raw["severity"])
    if condition not in OPERATORS:
        raise ControlError(f"{cid}: unknown condition '{condition}'")
    if severity not in SEVERITIES:
        raise ControlError(f"{cid}: unknown severity '{severity}'")
    expected = raw.get("expected")
    if condition in {"gte", "lte"} and not isinstance(expected, (int, float)):
        raise ControlError(f"{cid}: {condition} needs a numeric expected value")
    if condition == "in" and not isinstance(expected, list):
        raise ControlError(f"{cid}: in needs a list for expected")
    where = raw.get("where")
    if where is not None:
        if not isinstance(where, dict) or "condition" not in where:
            raise ControlError(f"{cid}: where needs attribute, condition and expected")
        if where["condition"] not in OPERATORS:
            raise ControlError(f"{cid}: where uses unknown condition '{where['condition']}'")
    ports = tuple(int(p) for p in raw.get("ports", []) or [])
    return Control(
        id=cid,
        title=str(raw["title"]),
        cis=str(raw["cis"]),
        resource_type=str(raw["resource_type"]),
        attribute=str(raw.get("attribute", "") or ""),
        condition=condition,
        severity=severity,
        remediation=str(raw["remediation"]),
        expected=expected,
        where=where,
        ports=ports,
    )


def parse_controls(data: dict[str, Any]) -> list[Control]:
    items = data.get("controls")
    if not isinstance(items, list) or not items:
        raise ControlError("controls file must contain a non-empty 'controls' list")
    controls = [_check_control(raw, i) for i, raw in enumerate(items, start=1)]
    ids = [c.id for c in controls]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise ControlError(f"duplicate control ids: {', '.join(duplicates)}")
    return controls


def load_controls(path: Path) -> list[Control]:
    with path.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    return parse_controls(data)
