"""Security diff between two reports (or two plans).

The diff answers four questions:
  new       findings that appear in the newer plan
  resolved  findings that were open in the older plan and are gone now
  changed   findings open in both plans whose evidence or severity moved
  attribute_changes  each risky attribute whose value changed, with the controls
                     that read it and whether the change makes the posture worse,
                     better or neutral
"""

from __future__ import annotations

from typing import Any

from aegis.scoring import risk_score


def _key(item: dict[str, Any]) -> tuple[str, str]:
    return (str(item["control_id"]), str(item["resource"]))


def _statuses(report: dict[str, Any]) -> dict[tuple[str, str], str]:
    return {_key(e): str(e["status"]) for e in report.get("evaluations", [])}


def _attribute_effect(
    attribute: str,
    resource: str,
    old_status: dict[tuple[str, str], str],
    new_status: dict[tuple[str, str], str],
    evaluations_new: list[dict[str, Any]],
) -> tuple[list[str], str]:
    control_ids = sorted(
        {
            e["control_id"]
            for e in evaluations_new
            if e["resource"] == resource and e["attribute"] == attribute
        }
    )
    if not control_ids:
        return [], "neutral"
    rank = {"pass": 0, "excepted": 1, "fail": 2}
    effect = "neutral"
    for cid in control_ids:
        before = rank.get(old_status.get((cid, resource)) or "pass", 0)
        after = rank.get(new_status.get((cid, resource)) or "pass", 0)
        if after > before:
            return control_ids, "worse"
        if after < before:
            effect = "better"
    return control_ids, effect


def security_diff(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    old_findings = {_key(f): f for f in old.get("findings", [])}
    new_findings = {_key(f): f for f in new.get("findings", [])}

    added = [new_findings[k] for k in sorted(new_findings.keys() - old_findings.keys())]
    resolved = [old_findings[k] for k in sorted(old_findings.keys() - new_findings.keys())]

    changed = []
    for key in sorted(old_findings.keys() & new_findings.keys()):
        before, after = old_findings[key], new_findings[key]
        if before.get("actual") != after.get("actual") or before.get("severity") != after.get("severity"):
            changed.append(
                {
                    "control_id": key[0],
                    "resource": key[1],
                    "title": after.get("title"),
                    "severity": after.get("severity"),
                    "old_severity": before.get("severity"),
                    "old_actual": before.get("actual"),
                    "new_actual": after.get("actual"),
                }
            )

    old_snap = old.get("snapshots", {})
    new_snap = new.get("snapshots", {})
    old_status = _statuses(old)
    new_status = _statuses(new)
    attribute_changes = []
    for address in sorted(old_snap.keys() & new_snap.keys()):
        before_attrs, after_attrs = old_snap[address], new_snap[address]
        for attr in sorted(set(before_attrs) | set(after_attrs)):
            old_value = before_attrs.get(attr)
            new_value = after_attrs.get(attr)
            if old_value == new_value:
                continue
            controls, effect = _attribute_effect(
                attr, address, old_status, new_status, new.get("evaluations", [])
            )
            attribute_changes.append(
                {
                    "resource": address,
                    "attribute": attr,
                    "old": old_value,
                    "new": new_value,
                    "controls": controls,
                    "effect": effect,
                }
            )

    old_score = int(old.get("risk_score", risk_score(old.get("evaluations", []))))
    new_score = int(new.get("risk_score", risk_score(new.get("evaluations", []))))
    return {
        "new": added,
        "resolved": resolved,
        "changed": changed,
        "attribute_changes": attribute_changes,
        "resources_added": sorted(new_snap.keys() - old_snap.keys()),
        "resources_removed": sorted(old_snap.keys() - new_snap.keys()),
        "score": {"old": old_score, "new": new_score, "delta": new_score - old_score},
        "summary": {
            "new": len(added),
            "resolved": len(resolved),
            "changed": len(changed),
            "attribute_changes": len(attribute_changes),
        },
    }
