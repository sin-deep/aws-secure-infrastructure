"""The command line: scan output and exit codes, diff, errors and create-user."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis import cli
from aegis.auth import AuthService
from aegis.config import Settings
from aegis.store import Store

from .conftest import CONTROLS, EXCEPTIONS, FIXTURES


def _scan(plan: Path, out: Path, *extra: str) -> int:
    return cli.main(
        [
            "scan",
            str(plan),
            "--out",
            str(out),
            "--controls",
            str(CONTROLS),
            "--exceptions",
            str(EXCEPTIONS),
            "--date",
            "2026-12-21",
            *extra,
        ]
    )


def test_scan_writes_json_and_html_and_exits_zero_on_the_secure_plan(tmp_path: Path, capsys) -> None:
    code = _scan(FIXTURES / "plan_secure.json", tmp_path)
    out = capsys.readouterr().out
    assert code == 0
    assert "verdict=pass exit_code=0" in out
    report = json.loads((tmp_path / "plan_secure.report.json").read_text(encoding="utf-8"))
    assert report["format"] == "aegis-report" and report["exit_code"] == 0
    html = (tmp_path / "plan_secure.report.html").read_text(encoding="utf-8")
    assert html.startswith("<!doctype html>") and "Verdict PASS" in html


def test_scan_exits_one_when_a_critical_control_fails(tmp_path: Path, capsys) -> None:
    code = _scan(FIXTURES / "plan_insecure.json", tmp_path)
    out = capsys.readouterr().out
    assert code == 1
    assert "CONTROL" in out and "verdict=fail exit_code=1" in out


def test_quiet_flag_suppresses_the_table(tmp_path: Path, capsys) -> None:
    assert _scan(FIXTURES / "plan_insecure.json", tmp_path, "--quiet") == 1
    assert capsys.readouterr().out == ""


def test_diff_prints_sections_and_accepts_plans(capsys) -> None:
    code = cli.main(
        [
            "diff",
            str(FIXTURES / "plan_secure.json"),
            str(FIXTURES / "plan_drift.json"),
            "--controls",
            str(CONTROLS),
            "--exceptions",
            str(EXCEPTIONS),
            "--date",
            "2026-12-21",
        ]
    )
    out = capsys.readouterr().out
    assert code == 0
    for heading in (
        "Security diff",
        "NEW FINDINGS",
        "RESOLVED",
        "CHANGED",
        "ATTRIBUTE CHANGES",
    ):
        assert heading in out
    assert "NET-010" in out and "traffic_type" in out


def test_diff_json_output_is_machine_readable(capsys) -> None:
    cli.main(
        [
            "diff",
            str(FIXTURES / "plan_insecure.json"),
            str(FIXTURES / "plan_secure.json"),
            "--json",
            "--controls",
            str(CONTROLS),
            "--exceptions",
            str(EXCEPTIONS),
            "--date",
            "2026-12-21",
        ]
    )
    result = json.loads(capsys.readouterr().out)
    assert result["summary"]["resolved"] > 0 and result["summary"]["new"] == 0


def test_diff_accepts_report_files(tmp_path: Path, capsys) -> None:
    _scan(FIXTURES / "plan_secure.json", tmp_path, "--quiet")
    _scan(FIXTURES / "plan_drift.json", tmp_path, "--quiet")
    code = cli.main(
        [
            "diff",
            str(tmp_path / "plan_secure.report.json"),
            str(tmp_path / "plan_drift.report.json"),
            "--controls",
            str(CONTROLS),
            "--exceptions",
            str(EXCEPTIONS),
        ]
    )
    assert code == 0
    assert "NEW FINDINGS (" in capsys.readouterr().out


def test_invalid_json_is_a_usage_error(tmp_path: Path, capsys) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    code = _scan(bad, tmp_path)
    assert code == 2
    assert "cannot read" in capsys.readouterr().err


def test_document_that_is_not_a_plan_is_rejected(tmp_path: Path, capsys) -> None:
    other = tmp_path / "other.json"
    other.write_text('{"hello": 1}', encoding="utf-8")
    assert _scan(other, tmp_path) == 2
    assert "neither resource_changes nor planned_values" in capsys.readouterr().err


def test_missing_file_is_a_usage_error(tmp_path: Path, capsys) -> None:
    assert _scan(tmp_path / "missing.json", tmp_path) == 2
    err = capsys.readouterr().err
    assert "cannot read" in err or "file not found" in err


def test_version_flag(capsys) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert "aegis 0.1.0" in capsys.readouterr().out


def test_create_user_command_stores_a_hashed_account(tmp_path: Path, monkeypatch, capsys) -> None:
    db = tmp_path / "cli.sqlite3"
    monkeypatch.setenv("AEGIS_DB_PATH", str(db))
    answers = iter(["a-long-enough-password", "a-long-enough-password"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(answers))
    assert cli.main(["create-user", "carol", "--role", "auditor"]) == 0
    assert "created auditor user carol" in capsys.readouterr().out
    store = Store(db)
    assert store.get_user("carol")["role"] == "auditor"
    assert AuthService(store).login("carol", "a-long-enough-password").ok


def test_create_user_rejects_mismatched_passwords(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("AEGIS_DB_PATH", str(tmp_path / "cli.sqlite3"))
    answers = iter(["a-long-enough-password", "different-password-x"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(answers))
    assert cli.main(["create-user", "dave"]) == 2
    assert "do not match" in capsys.readouterr().err


def test_settings_default_paths_point_into_the_project() -> None:
    settings = Settings.from_env()
    assert settings.controls_path.name == "controls.yaml"
    assert settings.exceptions_path.parts[-2:] == ("policy", "exceptions.yaml")
