"""Read `terraform show -json` output into a flat list of managed resources."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class PlanError(ValueError):
    """Raised when a file is not a Terraform plan or state JSON document."""


@dataclass(frozen=True)
class Resource:
    address: str
    type: str
    name: str
    values: dict[str, Any]


def load_json(path: Path) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise PlanError(f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise PlanError(f"{path} is not a JSON object")
    return data


def _from_resource_changes(changes: list[dict[str, Any]]) -> list[Resource]:
    found: list[Resource] = []
    for change in changes:
        if change.get("mode", "managed") != "managed":
            continue
        actions = (change.get("change") or {}).get("actions") or []
        if actions == ["delete"]:
            continue
        after = (change.get("change") or {}).get("after") or {}
        if not isinstance(after, dict):
            continue
        found.append(
            Resource(
                address=str(change.get("address", "")),
                type=str(change.get("type", "")),
                name=str(change.get("name", "")),
                values=after,
            )
        )
    return found


def _walk_module(module: dict[str, Any]) -> list[Resource]:
    found: list[Resource] = []
    for res in module.get("resources", []) or []:
        if res.get("mode", "managed") != "managed":
            continue
        found.append(
            Resource(
                address=str(res.get("address", "")),
                type=str(res.get("type", "")),
                name=str(res.get("name", "")),
                values=res.get("values") or {},
            )
        )
    for child in module.get("child_modules", []) or []:
        found.extend(_walk_module(child))
    return found


def resources_from_plan(data: dict[str, Any]) -> list[Resource]:
    """Prefer resource_changes (planned after-state). Fall back to planned_values."""
    if "resource_changes" in data:
        return _from_resource_changes(data["resource_changes"] or [])
    planned = data.get("planned_values")
    if isinstance(planned, dict):
        return _walk_module(planned.get("root_module") or {})
    raise PlanError("document has neither resource_changes nor planned_values")


def load_resources(path: Path) -> list[Resource]:
    return resources_from_plan(load_json(path))
