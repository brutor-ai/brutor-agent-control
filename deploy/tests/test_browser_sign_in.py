# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The administrator signs in to a running package's Admin Console in a real
browser, at the address the package prints (http://localhost:3002).

The case (v0.11.33, Chrome, the Community package on a second Mac): the
sign-in answered 200 and the console said "You signed in, but this browser
did not keep the session cookie". The session token held the role's whole
permission list, the cookie was 4.6 kB, and every browser drops a cookie
whose name and value pass 4096 bytes. The Control Plane's tests passed: their
HTTP client keeps a cookie of any size. Only a browser shows it, so this test
signs in with one, in each engine the machine has:

  * chromium (Playwright's) and chrome (the installed Google Chrome, where
    Google makes one: not on Linux arm64): the session holds;
  * webkit (Safari's engine): the session holds without `Secure` on
    http://localhost (Safari before 27 keeps no `Secure` cookie there);
  * firefox: the session holds;
  * the console opened at http://127.0.0.1:<port> instead: the form says to
    open http://localhost:<port>, and never "gateway server".

Input: BRUTOR_SIGN_IN_PACKAGE, the folder of a package started with
./docker-start.sh (its .env holds the ports and the administrator's
password, which this test passes to the browser in the environment only).
Without it, or without a browser engine, the test is skipped and says so
(BRUTOR_TEST_SIBLINGS=required makes that a failure). Playwright's own
engines come from `npx playwright install chromium webkit firefox` (and Chrome from
`npx playwright install chrome` where Google makes it). The release runs it
on the packaged Community stack before tagging.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from siblings import absent

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "browser_sign_in.mjs"
REPO = HERE.parent.parent


def chrome_is_made_for_this_machine() -> bool:
    """Google publishes Chrome for Windows, macOS and Linux on x86-64, and for no other Linux:
    on Linux arm64 (an arm64 Mac's containers, ci-local) there is no Chrome to install, and
    Playwright refuses its chrome channel there ('not supported on Linux Arm64')."""
    return not (sys.platform.startswith("linux") and platform.machine().lower() in ("aarch64", "arm64"))


# Every engine this machine can have: Chrome only where Google makes it (Playwright's chromium
# is the same engine everywhere else).
ENGINES = ("chromium",) + (("chrome",) if chrome_is_made_for_this_machine() else ()) + ("webkit", "firefox")


def _package() -> Path:
    folder = os.environ.get("BRUTOR_SIGN_IN_PACKAGE", "").strip()
    if not folder:
        absent("BRUTOR_SIGN_IN_PACKAGE does not name a running package's folder")
    path = Path(folder)
    if not (path / ".env").is_file():
        absent(f"{path} holds no .env: not a package folder")
    return path


def _env(package: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in (package / ".env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    return values


def _sign_in(engine: str, console_url: str, env: dict[str, str]) -> dict:
    if shutil.which("node") is None:
        absent("node is not installed")
    if not (REPO / "node_modules" / "playwright").is_dir():
        absent("playwright is not installed: npm ci at the repository root")
    done = subprocess.run(
        ["node", str(SCRIPT), engine, console_url],
        capture_output=True,
        text=True,
        timeout=180,
        env={
            **os.environ,
            "BRUTOR_SIGN_IN_USERNAME": env.get("BRUTOR_DEFAULT_TENANT_ADMIN_USERNAME") or "admin",
            "BRUTOR_SIGN_IN_PASSWORD": env.get("BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD", ""),
        },
    )
    if done.returncode != 0:
        missing = "Executable doesn't exist" in done.stderr or "is not found at" in done.stderr
        if missing or "Chromium distribution 'chrome' is not found" in done.stderr:
            absent(f"the browser engine {engine} is not installed on this machine")
        pytest.fail(f"the browser run failed:\n{done.stderr[-2000:]}")
    return json.loads(done.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("engine", ENGINES)
def test_the_administrator_signs_in_at_the_address_the_package_prints(engine):
    package = _package()
    env = _env(package)
    port = env.get("BRUTOR_ADMIN_CONSOLE_PORT") or "3002"
    result = _sign_in(engine, f"http://localhost:{port}", env)
    assert result["error"] == "", result["error"]
    assert result["reached"], "the sign-in form is still shown"
    session = [c for c in result["cookies"] if c["name"].endswith("brutor_admin_session")]
    assert len(session) == 1, result["cookies"]
    assert session[0]["httpOnly"] and session[0]["sameSite"] == "Strict"
    assert session[0]["size"] <= 4096


@pytest.mark.parametrize("engine", ENGINES)
def test_the_console_opened_at_127_0_0_1_says_which_address_to_open(engine):
    package = _package()
    env = _env(package)
    port = env.get("BRUTOR_ADMIN_CONSOLE_PORT") or "3002"
    if "127.0.0.1" in env.get("BRUTOR_CORS_ORIGINS", ""):
        absent("this package lists http://127.0.0.1 in BRUTOR_CORS_ORIGINS")
    result = _sign_in(engine, f"http://127.0.0.1:{port}", env)
    assert not result["reached"]
    assert f"Open http://localhost:{port} instead" in result["error"], result["error"]
    assert "Control Plane" in result["error"]
    assert "gateway server" not in result["error"].lower()
