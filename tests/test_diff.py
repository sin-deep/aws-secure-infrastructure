"""Security diff: new, resolved, changed findings and the risky attributes that moved."""

from __future__ import annotations

import copy

from aegis.diff import security_diff
from aegis.engine import build_report
from aegis.plan import load_resources
from aegis.render import render_table

from .conftest import FIXTURES, TODAY


def _report(name: str, controls: list, waivers: list) -> dict:
    return build_report(
        load_resources(FIXTURES / f"{name}.json"), controls, waivers, source=name, today=TODAY
    )


def test_insecure_to_secure_resolves_findings_and_adds_none(controls: list, waivers: list) -> None:
    old = _report("plan_insecure", controls, waivers)
    new = _report("plan_secure", controls, waivers)
    result = security_diff(old, new)
    assert result["new"] == []
    assert len(result["resolved"]) == old["summary"]["failed"]
    assert result["score"]["delta"] < 0
    assert result["summary"]["resolved"] == len(result["resolved"])


def test_drift_plan_reports_new_findings(controls: list, waivers: list) -> None:
    old = _report("plan_secure", controls, waivers)
    new = _report("plan_drift", controls, waivers)
    result = security_diff(old, new)
    new_ids = {(f["control_id"], f["resource"].rsplit(".", 1)[-1]) for f in result["new"]}
    assert ("NET-010", "bastion_ssh") in new_ids
    assert ("S3-006", "trail") in new_ids
    assert result["score"]["delta"] > 0


def test_risky_attribute_changes_name_the_attribute_and_controls(controls: list, waivers: list) -> None:
    old = _report("plan_secure", controls, waivers)
    new = _report("plan_drift", controls, waivers)
    changes = security_diff(old, new)["attribute_changes"]
    traffic = next(c for c in changes if c["attribute"] == "traffic_type")
    assert traffic["old"] == "ALL" and traffic["new"] == "ACCEPT"
    assert traffic["effect"] == "worse"
    assert "NET-002" in traffic["controls"]


def test_improvement_is_marked_better(controls: list, waivers: list) -> None:
    old = _report("plan_secure", controls, waivers)
    new = _report("plan_drift", controls, waivers)
    changes = security_diff(old, new)["attribute_changes"]
    protection = next(c for c in changes if c["attribute"] == "deletion_protection")
    assert protection["effect"] == "better"


def test_changed_finding_when_evidence_moves(controls: list, waivers: list) -> None:
    old = _report("plan_insecure", controls, waivers)
    new = copy.deepcopy(old)
    target = next(f for f in new["findings"] if f["control_id"] == "NET-002")
    target["actual"] = "REJECT-ONLY"
    result = security_diff(old, new)
    changed = {(c["control_id"], c["resource"]) for c in result["changed"]}
    assert (target["control_id"], target["resource"]) in changed
    assert result["new"] == [] and result["resolved"] == []


def test_identical_reports_have_empty_diff(controls: list, waivers: list) -> None:
    report = _report("plan_secure", controls, waivers)
    result = security_diff(report, copy.deepcopy(report))
    assert result["summary"] == {"new": 0, "resolved": 0, "changed": 0, "attribute_changes": 0}
    assert result["score"]["delta"] == 0


def test_added_and_removed_resources_are_listed(controls: list, waivers: list) -> None:
    old = _report("plan_secure", controls, waivers)
    new = copy.deepcopy(old)
    removed = next(iter(new["snapshots"]))
    del new["snapshots"][removed]
    result = security_diff(old, new)
    assert result["resources_removed"] == [removed]
    assert result["resources_added"] == []


def test_text_table_names_verdict_and_exit_code(controls: list, waivers: list) -> None:
    text = render_table(_report("plan_insecure", controls, waivers))
    assert "verdict=fail exit_code=1" in text
    assert "CONTROL" in text
