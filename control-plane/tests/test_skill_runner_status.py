# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The skill runner's state in the Admin Console.

The first run of the Community package on a Docker Desktop whose kernel had
no Landlock: the skill runner's sandbox self-test failed, and the only place
that said so was the runner's own log. The core gateway now starts beside a
runner that cannot run skills, refuses the scripts (`sandbox_unavailable`),
and answers the runner's state on its health detail; the control plane reads
it there (the only service that reaches the runner is the gateway) and shows
it:

* `GET /v1/admin/agent-skills/runner-status`, for the Agent Skills page;
* the System Operations overview's `skill_runner` card.

A gateway that does not answer is `unknown` (never a guess, never the
exception's text), and the answer is kept ten seconds.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.core.logging_system import BrutorLogger
from app.services import skill_runner_status as runner_status
from app.services.system_ops import overview
from tests.admin_endpoint_harness import build_admin_harness
from tests.test_verify_token_route import CORE, SERVICE_KEY, StubCore

ROUTE = "/v1/admin/agent-skills/runner-status"

NO_LANDLOCK = (
    "landlock, seccomp: the self-test reported nothing (exit 125): sandbox confinement failed: "
    "landlock: this kernel has no Landlock (or it is not enabled: add landlock to the lsm= boot "
    "parameter), below the native backend's floor of ABI 3 (Linux 6.2): without it truncate(2) "
    "is not confined and a script could truncate another run's or tenant's files; run the "
    "runner on Linux 6.2 or later, or use the gvisor backend "
    "(BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor)"
)
REFUSED = (
    "Agent Skill scripts are refused (sandbox_unavailable) until the runner's sandbox self-test "
    "passes; LLM, MCP and A2A traffic is governed as usual."
)


def _health(runner):
    return {"status": "healthy", "criticals": [], "components": {"database": "up", "skill_runner": runner}}


UNAVAILABLE = {
    "state": "unavailable",
    "detail": NO_LANDLOCK,
    "effect": REFUSED,
    "backend": "native",
    "failed_checks": {"landlock": "fail: x", "seccomp": "fail: x"},
    "checked_at": "2026-12-02T10:00:00Z",
    "scanners": [],
}
BROKEN = {
    "id": "cisco-skill-scanner", "state": "broken", "checked_at": "2026-12-02T10:00:20Z",
    "detail": "It does not work on the machine the skill runner is on: it ends without a report.",
}
WORKS = {"id": "skillspector", "state": "works", "detail": "It scanned the runner's test skill.", "checked_at": None}
READY = {
    "state": "ready",
    "detail": "every sandbox check passed (native backend)",
    "effect": "Agent Skill scripts run.",
    "backend": "native",
    "checked_at": "2026-12-02T10:00:00Z",
}


@pytest.fixture()
def core(monkeypatch):
    stub = StubCore()
    monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", CORE)
    monkeypatch.setenv("BRUTOR_GATEWAY_SERVICE_API_KEY", SERVICE_KEY)
    monkeypatch.setattr(runner_status, "_TRANSPORT", httpx.MockTransport(stub))
    runner_status.forget()
    yield stub
    runner_status.forget()


@pytest.fixture(scope="module")
def h():
    harness = build_admin_harness([create_agent_skills_admin_router(logger=BrutorLogger("test-runner-status"))])
    yield harness
    harness.close()


def test_the_state_is_the_gateway_s_read_with_the_platform_key(core):
    core.answer = _health(UNAVAILABLE)
    status = runner_status.skill_runner_status()
    assert status == UNAVAILABLE
    (request,) = core.requests
    assert request.method == "GET" and request.url.path == "/health"
    assert request.headers["authorization"] == f"Bearer {SERVICE_KEY}"


def test_the_answer_is_kept_ten_seconds(core, monkeypatch):
    core.answer = _health(READY)
    now = [1000.0]
    monkeypatch.setattr(runner_status.time, "monotonic", lambda: now[0])
    assert runner_status.skill_runner_status()["state"] == "ready"
    core.answer = _health(UNAVAILABLE)
    now[0] += 9.0
    assert runner_status.skill_runner_status()["state"] == "ready"
    now[0] += 2.0
    assert runner_status.skill_runner_status()["state"] == "unavailable"
    assert len(core.requests) == 2


@pytest.mark.parametrize(
    "setup, expected",
    [
        (lambda c: setattr(c, "raises", httpx.ConnectError("core.internal:8100 refused")),
         "the Core Gateway could not be reached (ConnectError)"),
        (lambda c: setattr(c, "status", 401), "the Core Gateway answered 401"),
        (lambda c: setattr(c, "raw", b"<html>"), "the Core Gateway's answer is not JSON"),
        (lambda c: setattr(c, "answer", {"status": "healthy", "components": {}}),
         "the Core Gateway's health detail has no skill runner state"),
        (lambda c: setattr(c, "answer", _health({"state": "sideways", "detail": "", "effect": ""})),
         "the Core Gateway's skill runner state cannot be read"),
    ],
)
def test_a_gateway_that_cannot_say_is_unknown_and_names_no_address(core, setup, expected):
    setup(core)
    status = runner_status.skill_runner_status()
    assert status["state"] == "unknown"
    assert status["detail"] == expected
    assert "core.internal" not in str(status)


def test_no_gateway_address_or_key_is_unknown(monkeypatch):
    runner_status.forget()
    monkeypatch.delenv("BRUTOR_GATEWAY_SERVICE_API_KEY", raising=False)
    monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", CORE)
    assert runner_status.skill_runner_status()["detail"] == "BRUTOR_GATEWAY_SERVICE_API_KEY is not set"
    runner_status.forget()


@pytest.mark.parametrize(
    "state, card_status",
    [("ready", "healthy"), ("unavailable", "down"), ("unreachable", "down"),
     ("not_configured", "disabled"), ("unknown", "unknown")],
)
def test_the_overview_card_says_what_it_means_then_why(state, card_status):
    card = overview.skill_runner_card(dict(UNAVAILABLE, state=state))
    assert card["kind"] == "skill_runner" and card["id"] == "skill_runner"
    assert card["status"] == card_status
    assert card["target_route"] == "agent-skills"
    if state == "ready":
        assert card["detail"] == NO_LANDLOCK
    else:
        assert card["detail"] == f"{REFUSED} Cause: {NO_LANDLOCK}"


def test_the_overview_carries_the_runner_card(core):
    core.answer = _health(UNAVAILABLE)
    card = asyncio.run(overview._probe_skill_runner())
    assert card["status"] == "down"
    assert card["detail"].endswith("(BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor)")


def test_the_route_answers_the_state_to_a_skill_reader(h, core):
    core.answer = _health(UNAVAILABLE)
    r = h.client.get(ROUTE, headers=h.headers())
    assert r.status_code == 200, r.text
    assert r.json() == UNAVAILABLE


def test_the_route_is_not_a_skill_id(h, core):
    """`/runner-status` is declared before `/{skill_id}`: it is never read as
    a skill's id."""
    core.answer = _health(READY)
    r = h.client.get(ROUTE, headers=h.headers())
    assert r.status_code == 200 and r.json()["state"] == "ready", r.text


def test_the_route_needs_a_credential(h, core):
    core.answer = _health(READY)
    assert h.client.get(ROUTE).status_code in (401, 403)


def test_the_route_says_which_scanner_does_not_work(h, core):
    core.answer = _health({**READY, "scanners": [
        BROKEN, WORKS, {"id": "x", "state": "sideways", "detail": ""}, {"id": 7, "state": "works", "detail": ""}, "no",
    ]})
    r = h.client.get(ROUTE, headers=h.headers())
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "ready"
    assert r.json()["scanners"] == [BROKEN, WORKS]


def test_a_broken_scanner_degrades_the_card_of_a_ready_runner_only():
    card = overview.skill_runner_card({**READY, "scanners": [WORKS]})
    assert (card["status"], card["detail"]) == ("healthy", READY["detail"])
    card = overview.skill_runner_card({**READY, "scanners": [BROKEN, WORKS]})
    assert card["status"] == "degraded"
    assert card["detail"] == f"Scanner cisco-skill-scanner: {BROKEN['detail']}"
    card = overview.skill_runner_card({**UNAVAILABLE, "scanners": [BROKEN]})
    assert card["status"] == "down" and card["detail"].startswith(REFUSED)
