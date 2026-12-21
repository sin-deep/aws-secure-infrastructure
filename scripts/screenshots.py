"""Capture the README screenshots with Playwright and the Chrome already installed here.

The script seeds a throwaway SQLite database with three scans, serves the console
on 127.0.0.1, and writes PNG files to docs/screenshots/. It also prints the
browser checks that the README quotes (the "/" shortcut, theme memory, and
horizontal overflow at phone width). Nothing leaves the machine.

Usage: python scripts/screenshots.py [--chrome /usr/bin/google-chrome]
"""

from __future__ import annotations

import argparse
import json
import socket
import tempfile
import threading
import time
from datetime import UTC, date, datetime
from pathlib import Path

import uvicorn
from playwright.sync_api import sync_playwright

from aegis.config import Settings
from aegis.controls import load_controls
from aegis.engine import build_report
from aegis.exceptions import load_waivers
from aegis.plan import load_resources
from aegis.web.app import create_app

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "screenshots"
FIXTURES = ROOT / "tests" / "fixtures"
DEMO_PASSWORD = "demo-only-password-2026"  # noqa: S105 - seeds a throwaway database
TODAY = date(2026, 12, 21)
SEEDS = [
    ("baseline-2026-12-01", "plan_secure.json", datetime(2026, 12, 1, 9, tzinfo=UTC)),
    ("dev-2026-12-10", "plan_insecure.json", datetime(2026, 12, 10, 9, tzinfo=UTC)),
    ("dev-2026-12-21", "plan_drift.json", datetime(2026, 12, 21, 9, tzinfo=UTC)),
]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def seed(app) -> None:  # type: ignore[no-untyped-def]
    controls = load_controls(ROOT / "controls" / "controls.yaml")
    waivers = load_waivers(ROOT / "policy" / "exceptions.yaml")
    store = app.state.store
    for name, plan, when in SEEDS:
        resources = load_resources(FIXTURES / plan)
        report = build_report(resources, controls, waivers, source=name, today=TODAY)
        store.insert_scan(report, "admin", when.timestamp())


def start_server(app, port: int) -> uvicorn.Server:  # type: ignore[no-untyped-def]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    deadline = time.time() + 15
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    if not server.started:
        raise RuntimeError("the console did not start")
    return server


def sign_in(page, base: str) -> None:  # type: ignore[no-untyped-def]
    page.goto(f"{base}/login")
    page.fill("#username", "admin")
    page.fill("#password", DEMO_PASSWORD)
    page.click("button[type=submit]")
    page.wait_for_selector("h1:has-text('Overview')")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--chrome", default="/usr/bin/google-chrome")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)

    work = Path(tempfile.mkdtemp(prefix="aegis-shots-"))
    fixed_now = datetime(2026, 12, 21, 9, 0, tzinfo=UTC).timestamp()
    settings = Settings(
        db_path=work / "demo.sqlite3",
        controls_path=ROOT / "controls" / "controls.yaml",
        exceptions_path=ROOT / "policy" / "exceptions.yaml",
        cookie_secure=False,
        bootstrap_admin_user="admin",
        bootstrap_admin_password=DEMO_PASSWORD,
    )
    app = create_app(settings, clock=lambda: fixed_now)
    seed(app)
    port = free_port()
    server = start_server(app, port)
    base = f"http://127.0.0.1:{port}"
    checks: dict[str, object] = {}
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=args.chrome, args=["--no-sandbox"])
            desktop = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=2)
            page = desktop.new_page()
            sign_in(page, base)
            page.wait_for_selector("#gauge svg")
            page.wait_for_timeout(300)
            page.screenshot(path=str(OUT / "overview-desktop.png"))
            page.goto(f"{base}/findings?status=fail")
            page.wait_for_selector("table")
            page.screenshot(path=str(OUT / "findings-desktop.png"))

            page.goto(f"{base}/")
            page.keyboard.press("/")
            checks["slash_focuses"] = page.evaluate("document.activeElement && document.activeElement.id")
            page.click("[data-theme-toggle]")
            checks["theme_after_toggle"] = page.evaluate("localStorage.getItem('aegis-theme')")
            page.reload()
            checks["theme_after_reload"] = page.evaluate(
                "document.documentElement.getAttribute('data-theme')"
            )
            desktop.close()

            phone = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2)
            mobile = phone.new_page()
            sign_in(mobile, base)
            mobile.wait_for_selector("#gauge svg")
            mobile.wait_for_timeout(300)
            mobile.screenshot(path=str(OUT / "overview-phone.png"))
            checks["phone_overflow_overview"] = mobile.evaluate(
                "document.documentElement.scrollWidth > document.documentElement.clientWidth"
            )
            mobile.goto(f"{base}/findings")
            checks["phone_overflow_findings"] = mobile.evaluate(
                "document.documentElement.scrollWidth > document.documentElement.clientWidth"
            )
            browser.close()
    finally:
        server.should_exit = True
    print(json.dumps({"screenshots": sorted(p.name for p in OUT.glob("*.png")), "checks": checks}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
