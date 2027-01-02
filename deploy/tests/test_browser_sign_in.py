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
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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


#: The authenticator app of the administrator this test plays: one for the
#: package, whichever engine signs in first (e2e/person.py reads it).
KEEP = ".sign-in-test-authenticator"


def _second_factor(package: Path) -> dict[str, str]:
    """For the browser: where the app's secret is kept, and a fresh code once there is one."""
    sys.path.insert(0, str(REPO / "deploy" / "e2e"))
    import person

    keep = package / KEEP
    code = {"BRUTOR_SIGN_IN_CODE": person.fresh_code(str(keep))} if keep.exists() else {}
    return {"BRUTOR_SIGN_IN_KEEP": str(keep), **code}


def _sign_in(engine: str, console_url: str, env: dict[str, str], factor: dict[str, str] | None = None) -> dict:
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
            **(factor or {}),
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
    result = _sign_in(engine, f"http://localhost:{port}", env, _second_factor(package))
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

# --- the run itself waits for the answer to the second step ---
#
# The password field goes away with the first step. A run that took that for "signed in" read the
# cookies while the code was still being checked, and said that the browser had dropped the session.
# A page that answers after two seconds stands in for the console here, so the fault shows on every
# machine. These two need no package, only a browser.

SLOW_S = 2.0
PAGE = b"""<!doctype html><title>Sign in</title><div id="root"><form id="first">
<input id="username"><input id="password" type="password"><button type="submit">Sign in</button></form></div>
<script>
const root = document.getElementById('root');
document.getElementById('first').onsubmit = (e) => { e.preventDefault();
  root.innerHTML = '<form><label for="code">Code</label><input id="code"><p class="text-red-700" hidden></p>'
    + '<button type="button">Verify and sign in</button></form>';
  root.querySelector('button').onclick = async () => {
    const answer = await fetch('/verify?code=' + root.querySelector('#code').value);
    if (answer.ok) { root.textContent = 'Signed in'; return; }
    const error = root.querySelector('p'); error.textContent = 'Wrong code'; error.hidden = false; }; };
</script>"""


class Console(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if not self.path.startswith("/verify"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(PAGE)
            return
        time.sleep(SLOW_S)
        right = self.path.endswith("code=123456")
        self.send_response(200 if right else 401)
        if right:
            self.send_header("Set-Cookie", "brutor_admin_session=kept; HttpOnly; Path=/")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


@pytest.fixture
def console():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Console)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://localhost:{server.server_port}"
    server.shutdown()


def _run(url: str, code: str, tmp_path: Path) -> dict:
    if shutil.which("node") is None:
        absent("node is not installed")
    if not (REPO / "node_modules" / "playwright").is_dir():
        absent("playwright is not installed: npm ci at the repository root")
    done = subprocess.run(
        ["node", str(SCRIPT), "chromium", url],
        capture_output=True,
        text=True,
        timeout=120,
        env={
            **os.environ,
            "BRUTOR_SIGN_IN_USERNAME": "admin",
            "BRUTOR_SIGN_IN_PASSWORD": "a page of this test",
            "BRUTOR_SIGN_IN_KEEP": str(tmp_path / "keep"),
            "BRUTOR_SIGN_IN_CODE": code,
        },
    )
    if "Executable doesn't exist" in done.stderr:
        absent("the browser engine chromium is not installed on this machine")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_it_waits_until_the_session_is_there(console, tmp_path):
    result = _run(console, "123456", tmp_path)
    assert [c["name"] for c in result["cookies"]] == ["brutor_admin_session"]
    assert result["reached"] and result["error"] == ""


def test_it_waits_for_the_error_of_a_wrong_code(console, tmp_path):
    result = _run(console, "000000", tmp_path)
    assert result["error"] == "Wrong code"
    assert result["cookies"] == []
