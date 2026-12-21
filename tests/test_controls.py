"""The control catalogue: size, required fields, and rejection of malformed entries."""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis.controls import ControlError, load_controls, parse_controls
from aegis.operators import OPERATORS

from .conftest import CONTROLS

SEVERITIES = {"critical", "high", "medium", "low"}


def _control(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": "T-001",
        "title": "test",
        "cis": "hand-mapped, not an official CIS id",
        "resource_type": "aws_s3_bucket",
        "attribute": "acl",
        "condition": "equals",
        "expected": "private",
        "severity": "high",
        "remediation": "Set acl to private.",
    }
    base.update(overrides)
    return base


def test_catalogue_has_at_least_thirty_controls_with_required_fields() -> None:
    controls = load_controls(CONTROLS)
    assert len(controls) >= 30
    assert len({c.id for c in controls}) == len(controls)
    for control in controls:
        assert control.title and control.remediation and control.cis
        assert control.severity in SEVERITIES
        assert control.condition in OPERATORS


def test_catalogue_covers_every_terraform_area() -> None:
    prefixes = {c.id.split("-")[0] for c in load_controls(CONTROLS)}
    assert {"NET", "KMS", "S3", "LOG", "ENC", "IAM", "APP", "DB"} <= prefixes


def test_every_condition_operator_is_used_at_least_once() -> None:
    used = {c.condition for c in load_controls(CONTROLS)}
    assert {"equals", "in", "present", "not_present", "cidr_not_open"} <= used


def test_valid_control_parses() -> None:
    controls = parse_controls({"controls": [_control()]})
    assert controls[0].id == "T-001"


def test_missing_field_is_rejected() -> None:
    bad = _control()
    del bad["remediation"]
    with pytest.raises(ControlError, match="remediation"):
        parse_controls({"controls": [bad]})


def test_unknown_condition_is_rejected() -> None:
    with pytest.raises(ControlError, match="unknown condition"):
        parse_controls({"controls": [_control(condition="matches")]})


def test_unknown_severity_is_rejected() -> None:
    with pytest.raises(ControlError, match="unknown severity"):
        parse_controls({"controls": [_control(severity="urgent")]})


def test_numeric_operator_needs_number() -> None:
    with pytest.raises(ControlError, match="numeric"):
        parse_controls({"controls": [_control(condition="gte", expected="14")]})


def test_duplicate_ids_are_rejected() -> None:
    with pytest.raises(ControlError, match="duplicate"):
        parse_controls({"controls": [_control(), _control()]})


def test_empty_catalogue_is_rejected(tmp_path: Path) -> None:
    empty = tmp_path / "empty.yaml"
    empty.write_text("controls: []\n", encoding="utf-8")
    with pytest.raises(ControlError, match="non-empty"):
        load_controls(empty)
