# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The admin guardrail Test is the gateway's verdict, never the control
plane's own.

`POST /v1/admin/guardrails/test` sends the saved configuration's id, the
surface and the content to the gateway's orchestrator
(`POST /v1/internal/guardrails/test`) and reports what it answers. The
control plane once evaluated a Python copy of the checks: a Bedrock entry
and any provider it did not know answered "allow", so a test told the
operator a check worked that production could not run. Here:

  * the gateway is asked, with the service key and the tenant, and nothing
    else is evaluated;
  * its verdict (violations, the redacted content, the notes) is reported;
  * a configuration naming a provider the gateway does not have is refused
    by name before anything is sent;
  * a gateway that is unreachable or answers what cannot be read is a 503,
    never a pass; its coded refusals are handed on.
"""

from __future__ import annotations

import json

import httpx
import pytest

from app.api.v1.endpoints.admin.guardrails import create_guardrails_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.guardrail_config import GuardrailConfig
from app.services.guardrails import core_test
from tests.admin_endpoint_harness import build_admin_harness

TEST_URL = "/v1/admin/guardrails/test"
CORE = "http://core.test:8100"
SERVICE_KEY = "sk_brutor_api_" + "test" * 10
CONTENT = "Reach me at jane.doe@example.com please"


class StubCore:
    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.status = 200
        self.answer: object = {
            "action": "allow", "violations": [], "redacted_content": None, "notes": [], "duration_ms": 1.5,
        }
        self.raises: Exception | None = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.raises is not None:
            raise self.raises
        if isinstance(self.answer, bytes):
            return httpx.Response(self.status, content=self.answer)
        return httpx.Response(self.status, json=self.answer)


@pytest.fixture(scope="module")
def h():
    harness = build_admin_harness([create_guardrails_router(BrutorLogger("test-guardrail-test"))])
    yield harness
    harness.close()


@pytest.fixture()
def core(monkeypatch):
    stub = StubCore()
    monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", CORE)
    monkeypatch.setenv("BRUTOR_GATEWAY_SERVICE_API_KEY", SERVICE_KEY)
    monkeypatch.setattr(core_test, "_TRANSPORT", httpx.MockTransport(stub))
    return stub


_n = {"i": 0}


def _config(h, tenant: str = "t1", **over) -> str:
    _n["i"] += 1
    cid = f"gr-test-{_n['i']}"

    def seed(s):
        s.add(GuardrailConfig(id=cid, tenant_id=tenant, name=f"cfg {cid}", **{"enabled": True, **over}))

    h.seed(seed)
    return cid


def _test(h, cid, *, content=CONTENT, surface="chat_input", tenant="t1", headers=None):
    return h.client.post(
        TEST_URL, json={"content": content, "surface": surface, "config_id": cid}, headers=headers or h.headers(tenant)
    )


def _code(r) -> str:
    return r.json()["detail"]["code"]


class TestTheGatewayIsAsked:
    def test_the_request_carries_the_config_the_surface_and_the_content(self, h, core):
        cid = _config(h)
        r = _test(h, cid, surface="mcp_output")
        assert r.status_code == 200, r.text
        assert len(core.requests) == 1
        sent = core.requests[0]
        assert str(sent.url) == f"{CORE}{core_test.TEST_PATH}"
        assert sent.headers["Authorization"] == f"Bearer {SERVICE_KEY}"
        assert sent.headers["X-Tenant-ID"] == "t1"
        assert json.loads(sent.content) == {"config_id": cid, "surface": "mcp_output", "content": CONTENT}

    def test_a_bedrock_configuration_gets_the_gateways_verdict(self, h, core):
        cid = _config(h, providers=[{"provider": "bedrock", "enabled": True, "config": {"region": "eu-west-1"}}])
        core.answer = {
            "action": "block",
            "violations": [{
                "config_id": cid, "config_name": f"cfg {cid}", "check": "bedrock", "action": "block",
                "message": "Bedrock guardrail intervened: PROMPT_ATTACK", "surface": "chat_input",
            }],
            "redacted_content": None,
            "notes": [],
            "duration_ms": 212.0,
        }
        r = _test(h, cid)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["action"] == "block" and body["blocked"] is True
        assert body["violations"][0]["check"] == "bedrock"
        assert body["violations"][0]["message"].startswith("Bedrock guardrail intervened")
        assert body["config_id"] == cid and body["config_name"] == f"cfg {cid}"

    def test_a_redaction_reports_the_content_as_forwarded_and_the_notes(self, h, core):
        cid = _config(h)
        core.answer = {
            "action": "redact",
            "violations": [{"check": "pii", "action": "redact", "message": "email", "config_id": cid}],
            "redacted_content": "Reach me at [REDACTED-EMAIL] please",
            "notes": [{"kind": "skipped", "check": "toxic_content", "message": "provider timed out; fail_open"}],
            "duration_ms": 3,
        }
        body = _test(h, cid).json()
        assert body["action"] == "redact"
        assert body["redacted_content"] == "Reach me at [REDACTED-EMAIL] please"
        assert body["notes"] == [{"kind": "skipped", "check": "toxic_content", "message": "provider timed out; fail_open"}]

    def test_a_surface_the_configuration_does_not_cover_is_reported(self, h, core):
        cid = _config(h)
        core.answer = {
            "action": "allow", "violations": [], "redacted_content": None,
            "notes": [{"kind": "surface_off", "check": None, "message": "chat_input is off in this configuration"}],
            "duration_ms": 0.1,
        }
        body = _test(h, cid).json()
        assert body["action"] == "allow"
        assert body["notes"][0]["kind"] == "surface_off"


class TestNothingPassesUnchecked:
    def test_an_unknown_provider_is_refused_by_name_and_the_gateway_not_asked(self, h, core):
        cid = _config(h, providers=[{"provider": "acme_guard", "enabled": False}], pii_provider="regexotron")
        r = _test(h, cid)
        assert r.status_code == 422, r.text
        assert _code(r) == "guardrail_provider_unknown"
        assert r.json()["detail"]["providers"] == [
            {"where": "providers[0].provider", "provider": "acme_guard"},
            {"where": "pii_provider", "provider": "regexotron"},
        ]
        assert core.requests == []

    def test_an_unknown_per_surface_provider_is_refused(self, h, core):
        cid = _config(h, prompt_injection_per_surface={"chat_input": {"provider": "mystery"}})
        r = _test(h, cid)
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["providers"] == [
            {"where": "prompt_injection_per_surface.chat_input.provider", "provider": "mystery"},
        ]

    @pytest.mark.parametrize(
        "stub",
        [
            lambda c: setattr(c, "raises", httpx.ConnectError("refused")),
            lambda c: setattr(c, "status", 500),
            lambda c: setattr(c, "answer", b"not json"),
            lambda c: setattr(c, "answer", {"action": "maybe", "violations": [], "notes": []}),
            lambda c: setattr(c, "answer", {"action": "redact", "violations": [], "notes": [], "redacted_content": None}),
            lambda c: setattr(c, "answer", {"action": "allow", "violations": [{"check": "pii"}], "notes": []}),
        ],
        ids=["unreachable", "500", "not-json", "unknown-action", "redact-without-content", "unreadable-violation"],
    )
    def test_a_gateway_that_cannot_answer_is_a_503_never_a_pass(self, h, core, stub):
        cid = _config(h)
        stub(core)
        r = _test(h, cid)
        assert r.status_code == 503, r.text
        assert _code(r) == "guardrail_test_unavailable"
        assert CONTENT not in r.text

    def test_the_gateways_coded_refusal_is_handed_on(self, h, core):
        cid = _config(h)
        core.status = 422
        core.answer = {"error": {"code": "guardrail_provider_unknown", "message": "no such provider: x", "providers": ["x"]}}
        r = _test(h, cid)
        assert r.status_code == 422, r.text
        assert r.json()["detail"] == {"code": "guardrail_provider_unknown", "message": "no such provider: x", "providers": ["x"]}


class TestTheRequest:
    def test_a_config_is_required(self, h, core):
        r = h.client.post(TEST_URL, json={"content": CONTENT, "surface": "chat_input"}, headers=h.headers())
        assert r.status_code == 422, r.text
        assert core.requests == []

    @pytest.mark.parametrize("surface", ["mcp", "skill", "chat", "mcp_registration"])
    def test_the_surface_is_a_check_surface(self, h, core, surface):
        r = _test(h, _config(h), surface=surface)
        assert r.status_code == 422, r.text
        assert core.requests == []

    def test_another_tenants_config_is_not_found(self, h, core):
        cid = _config(h, tenant="t2")
        r = _test(h, cid, tenant="t1")
        assert r.status_code == 404, r.text
        assert _code(r) == "guardrail_config_not_found"
        assert core.requests == []

    def test_the_test_needs_the_test_permission(self, h, core):
        cid = _config(h)
        limited = h.limited_headers("t1", [Permission.GUARDRAIL_READ])
        r = _test(h, cid, headers=limited)
        assert r.status_code == 403, r.text
        assert core.requests == []
