"""Command line interface: `aegis scan`, `aegis diff`, `aegis serve`, `aegis create-user`."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from datetime import date
from pathlib import Path
from typing import Any

from aegis import __version__
from aegis.config import Settings
from aegis.controls import ControlError, load_controls
from aegis.diff import security_diff
from aegis.engine import REPORT_FORMAT, build_report
from aegis.exceptions import WaiverError, load_waivers
from aegis.plan import PlanError, load_json, load_resources
from aegis.render import render_html, render_table

EXIT_USAGE = 2


def _parse_date(value: str | None) -> date:
    return date.fromisoformat(value) if value else date.today()


def _report_from_path(path: Path, controls_path: Path, exceptions_path: Path, today: date) -> dict[str, Any]:
    data = load_json(path)
    if data.get("format") == REPORT_FORMAT:
        return data
    controls = load_controls(controls_path)
    waivers = load_waivers(exceptions_path)
    return build_report(load_resources(path), controls, waivers, source=path.name, today=today)


def cmd_scan(args: argparse.Namespace) -> int:
    today = _parse_date(args.date)
    controls = load_controls(Path(args.controls))
    waivers = load_waivers(Path(args.exceptions))
    plan = Path(args.plan)
    report = build_report(load_resources(plan), controls, waivers, source=plan.name, today=today)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stem = plan.stem
    json_path = out / f"{stem}.report.json"
    html_path = out / f"{stem}.report.html"
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    html_path.write_text(render_html(report, title=f"Aegis scan: {plan.name}"), encoding="utf-8")
    if not args.quiet:
        print(render_table(report), end="")
        print(f"wrote {json_path}")
        print(f"wrote {html_path}")
    return int(report["exit_code"])


def format_diff(result: dict[str, Any]) -> str:
    lines = [
        "Security diff",
        f"risk score {result['score']['old']} -> {result['score']['new']} "
        f"(delta {result['score']['delta']:+d})",
        "",
        f"NEW FINDINGS ({len(result['new'])})",
    ]
    lines += [f"  + {f['severity']:<8} {f['control_id']:<8} {f['resource']}" for f in result["new"]]
    lines.append(f"RESOLVED ({len(result['resolved'])})")
    lines += [f"  - {f['severity']:<8} {f['control_id']:<8} {f['resource']}" for f in result["resolved"]]
    lines.append(f"CHANGED ({len(result['changed'])})")
    for item in result["changed"]:
        lines.append(f"  ~ {item['severity']:<8} {item['control_id']:<8} {item['resource']}")
        lines.append(f"      {item['old_actual']} -> {item['new_actual']}")
    lines.append(f"ATTRIBUTE CHANGES ({len(result['attribute_changes'])})")
    for change in result["attribute_changes"]:
        controls = ", ".join(change["controls"]) or "none"
        lines.append(f"  {change['effect']:<8} {change['resource']} :: {change['attribute']}")
        lines.append(f"      {change['old']} -> {change['new']} (controls: {controls})")
    if result["resources_added"]:
        lines.append("RESOURCES ADDED: " + ", ".join(result["resources_added"]))
    if result["resources_removed"]:
        lines.append("RESOURCES REMOVED: " + ", ".join(result["resources_removed"]))
    return "\n".join(lines) + "\n"


def cmd_diff(args: argparse.Namespace) -> int:
    today = _parse_date(args.date)
    controls_path, exceptions_path = Path(args.controls), Path(args.exceptions)
    old = _report_from_path(Path(args.old), controls_path, exceptions_path, today)
    new = _report_from_path(Path(args.new), controls_path, exceptions_path, today)
    result = security_diff(old, new)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(format_diff(result), end="")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from aegis.web.app import create_app

    app = create_app(Settings.from_env())
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def cmd_create_user(args: argparse.Namespace) -> int:
    from aegis.auth import AuthService
    from aegis.store import Store

    settings = Settings.from_env()
    store = Store(settings.db_path)
    auth = AuthService(store)
    password = getpass.getpass("Password (12 characters or more): ")
    if getpass.getpass("Repeat password: ") != password:
        print("error: passwords do not match", file=sys.stderr)
        return EXIT_USAGE
    try:
        auth.create_user(args.username, args.role, password, actor="cli")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(f"created {args.role} user {args.username}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis", description="Aegis AWS Baseline posture engine.")
    parser.add_argument("--version", action="version", version=f"aegis {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    default_controls = str(Settings.from_env().controls_path)
    default_exceptions = str(Settings.from_env().exceptions_path)

    scan = sub.add_parser("scan", help="evaluate a terraform show -json plan")
    scan.add_argument("plan", help="path to terraform show -json output")
    scan.add_argument("--out", default="data/reports", help="directory for JSON and HTML reports")
    scan.add_argument("--controls", default=default_controls)
    scan.add_argument("--exceptions", default=default_exceptions)
    scan.add_argument("--date", help="evaluate exceptions as of this ISO date (default: today)")
    scan.add_argument("--quiet", action="store_true", help="do not print the table")
    scan.set_defaults(func=cmd_scan)

    diff = sub.add_parser("diff", help="security diff between two plans or reports")
    diff.add_argument("old")
    diff.add_argument("new")
    diff.add_argument("--controls", default=default_controls)
    diff.add_argument("--exceptions", default=default_exceptions)
    diff.add_argument("--date")
    diff.add_argument("--json", action="store_true", help="print the diff as JSON")
    diff.set_defaults(func=cmd_diff)

    serve = sub.add_parser("serve", help="run the web console")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.set_defaults(func=cmd_serve)

    user = sub.add_parser("create-user", help="create a console user")
    user.add_argument("username")
    user.add_argument("--role", choices=["viewer", "auditor", "admin"], default="viewer")
    user.set_defaults(func=cmd_create_user)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (PlanError, ControlError, WaiverError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except FileNotFoundError as exc:
        print(f"error: file not found: {exc.filename}", file=sys.stderr)
        return EXIT_USAGE
