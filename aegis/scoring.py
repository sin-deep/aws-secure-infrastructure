"""Risk score: the share of weighted checks that fail, scaled to 0-100.

Each applicable check (pass or fail) carries its severity weight. Excepted
checks are left out of both sides, so a waiver lowers the score only by
removing its own failure. A plan with no applicable checks scores 0.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

SEVERITY_WEIGHTS = {"critical": 10, "high": 6, "medium": 3, "low": 1}


def weight(severity: str) -> int:
    return SEVERITY_WEIGHTS.get(severity, 1)


def risk_score(evaluations: Iterable[dict[str, Any]]) -> int:
    total = 0
    failed = 0
    for item in evaluations:
        status = item.get("status")
        if status not in ("pass", "fail"):
            continue
        points = weight(str(item.get("severity", "")))
        total += points
        if status == "fail":
            failed += points
    if total == 0:
        return 0
    return min(100, round(100 * failed / total))


def risk_level(score: int) -> str:
    if score >= 60:
        return "high"
    if score >= 25:
        return "medium"
    return "low"
