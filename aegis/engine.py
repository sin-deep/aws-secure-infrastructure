"""Evaluate the control catalogue against plan resources and build a report."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date
from typing import Any

from aegis import __version__, exceptions
from aegis.controls import Control
from aegis.operators import evaluate, resolve, summarise
from aegis.plan import Resource
from aegis.scoring import risk_level, risk_score

REPORT_FORMAT = "aegis-report"
REPORT_VERSION = 1
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _applies(control: Control, resource: Resource) -> bool:
    if control.resource_type != resource.type:
        return False
    if control.where is None:
        return True
    matches = resolve(resource.values, str(control.where.get("attribute", "")))
    return evaluate(
        str(control.where["condition"]),
        matches,
        control.where.get("expected"),
    )


def _evaluate_one(
    control: Control,
    resource: Resource,
    waivers: Sequence[exceptions.Waiver],
    today: date,
) -> dict[str, Any]:
    matches = resolve(resource.values, control.attribute) if control.attribute else [resource.values]
    passed = evaluate(control.condition, matches, control.expected, list(control.ports))
    waiver = None if passed else exceptions.active_for(list(waivers), control.id, resource.address, today)
    if passed:
        status = "pass"
    elif waiver is not None:
        status = "excepted"
    else:
        status = "fail"
    return {
        "control_id": control.id,
        "title": control.title,
        "severity": control.severity,
        "cis": control.cis,
        "resource": resource.address,
        "resource_type": resource.type,
        "attribute": control.attribute,
        "condition": control.condition,
        "expected": control.expected,
        "actual": summarise(matches),
        "status": status,
        "waiver_id": waiver.id if waiver else None,
        "remediation": control.remediation,
    }


def _snapshot(controls: Sequence[Control], resources: Sequence[Resource]) -> dict[str, dict[str, Any]]:
    """Record the value of every attribute a control reads, per resource."""
    snapshots: dict[str, dict[str, Any]] = {}
    for resource in resources:
        attrs = {c.attribute for c in controls if c.resource_type == resource.type and c.attribute}
        if not attrs:
            continue
        snapshots[resource.address] = {
            attr: summarise(resolve(resource.values, attr)) for attr in sorted(attrs)
        }
    return snapshots


def _summary(evaluations: list[dict[str, Any]]) -> dict[str, int]:
    summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "passed": 0,
        "failed": 0,
        "excepted": 0,
    }
    for item in evaluations:
        if item["status"] == "pass":
            summary["passed"] += 1
        elif item["status"] == "excepted":
            summary["excepted"] += 1
        else:
            summary["failed"] += 1
            summary[item["severity"]] += 1
    return summary


def build_report(
    resources: Sequence[Resource],
    controls: Sequence[Control],
    waivers: Sequence[exceptions.Waiver],
    *,
    source: str,
    today: date,
) -> dict[str, Any]:
    """Run every applicable control and return the full report as a plain dict."""
    evaluations: list[dict[str, Any]] = []
    for control in controls:
        for resource in resources:
            if not _applies(control, resource):
                continue
            evaluations.append(_evaluate_one(control, resource, waivers, today))

    evaluations.sort(key=lambda e: (SEVERITY_ORDER[e["severity"]], e["control_id"], e["resource"]))
    findings = [e for e in evaluations if e["status"] == "fail"]
    excepted = [e for e in evaluations if e["status"] == "excepted"]
    expired = [w.to_dict() for w in exceptions.expired(list(waivers), today)]
    summary = _summary(evaluations)
    score = risk_score(evaluations)
    critical_failed = summary["critical"] > 0
    exit_code = 1 if critical_failed or expired else 0

    return {
        "format": REPORT_FORMAT,
        "version": REPORT_VERSION,
        "aegis_version": __version__,
        "source": source,
        "generated_on": today.isoformat(),
        "resource_count": len(resources),
        "control_count": len(controls),
        "evaluations": evaluations,
        "findings": findings,
        "excepted": excepted,
        "expired_waivers": expired,
        "summary": summary,
        "risk_score": score,
        "risk_level": risk_level(score),
        "verdict": "fail" if exit_code else "pass",
        "exit_code": exit_code,
        "snapshots": _snapshot(controls, resources),
    }
