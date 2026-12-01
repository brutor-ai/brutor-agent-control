# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`POST /v1/admin/idps/{idp_id}/verify-token`: the control plane asks the core
(`POST /v1/internal/identity/verify-token`) and returns its answer unchanged.

The core is a stub here (an `httpx.MockTransport` answering what the core's
route answers), so these tests hold the control plane's half: what it sends,
what it returns, what it refuses, and that the token it is handed is a
credential it never keeps: no log record at DEBUG, no row of any table, no
response header carries it.
"""

from __future__ import annotations

import json
import logging

import httpx
import pytest
from sqlalchemy import select

from app.api.v1.endpoints.admin.idp_servers import create_idp_admin_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database import Base
from app.database.models.admin import TenantAdminAuditLog
from app.services import core_identity_client
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

IDPS = "/v1/admin/idps"
CORE = "http://core.internal:8100"
SERVICE_KEY = "sk_brutor_api_" + "test" * 10
# A marker no other value in the run contains.
MARKER = "eyJhbGciOiJFUzI1NiJ9.TOKEN-MARKER-7f3a9c.c2ln"

CHECKS = [
    "format", "idp", "issuer", "key", "algorithm", "signature", "audience", "expiry",
    "not_before", "issued_at", "lifetime", "subject", "agent", "required_claims",
    "acting_group", "policy",
]


def core_answer(verified: bool = True, failing: tuple = ()) -> dict:
    """An answer of the core's route, as its contract has it."""
    checks = []
    failed = False
    for name in CHECKS:
        if failed:
            checks.append({"check": name, "status": "skipped", "detail": None})
        elif name in failing:
            checks.append({"check": name, "status": "fail", "detail": f"{name} did not hold"})
            failed = True
        else:
            checks.append({"check": name, "status": "pass", "detail": "ok"})
    return {
        "verified": verified,
        "usable_on": "governed_routes" if verified else None,
        "checks": checks,
        "claims": {
            "iss": "https://spire.example", "sub": "spiffe://example.org/w", "aud": ["brutor"],
            "iat": 1795003200, "exp": 1795003500, "nbf": None, "kid": "k1", "alg": "ES256",
        },
        "agent": {"id": "agent-1", "name": "screener", "stands": True} if verified else None,
        "acting_group": {"id": "rg-1", "name": "Loans"} if verified else None,
        "level": "workload" if verified else None,
        "verdict": {"outcome": "met", "reason": None, "required": "workload", "ai_system_id": "rg-1"} if verified else None,
    }


class StubCore:
    """Answers the core's verify route; records what it was sent."""

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.answer = core_answer()
        self.status = 200
        self.raises: Exception | None = None
        self.raw: bytes | None = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.raises is not None:
            raise self.raises
        if self.raw is not None:
            return httpx.Response(self.status, content=self.raw)
        return httpx.Response(self.status, json=self.answer)


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("p2_s4_verify"):
        harness = build_admin_harness([create_idp_admin_router(BrutorLogger("test-verify-token"))], database_url=url)
        yield harness
        harness.close()


@pytest.fixture()
def core(monkeypatch):
    stub = StubCore()
    monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", CORE)
    monkeypatch.setenv("BRUTOR_GATEWAY_SERVICE_API_KEY", SERVICE_KEY)
    monkeypatch.setattr(core_identity_client, "_TRANSPORT", httpx.MockTransport(stub))
    return stub


_n = {"n": 0}


def _idp(h, tenant="t1") -> str:
    _n["n"] += 1
    n = _n["n"]
    r = h.client.post(
        IDPS,
        json={
            "name": f"SPIRE {n}", "issuer": f"https://spire{n}.example", "type": "manual",
            "jwks_uri": f"https://spire{n}.example/keys", "enabled": True, "workload_audiences": ["brutor"],
            "workload_kind": "spiffe", "spiffe_trust_domain": f"v{n}.example",
        },
        headers=h.headers(tenant),
    )
    assert r.status_code == 201, r.text
    return r.json()["idp"]["id"]


def _verify(h, idp_id, token=MARKER, tenant="t1", headers=None, **body):
    return h.client.post(
        f"{IDPS}/{idp_id}/verify-token", json={"token": token, **body}, headers=headers or h.headers(tenant)
    )


class TestForwarding:
    def test_it_asks_the_core_with_the_platform_key_and_the_tenant(self, h, core):
        idp_id = _idp(h)
        r = _verify(h, idp_id, resource_group_id="rg-1")
        assert r.status_code == 200, r.text
        (sent,) = core.requests
        assert str(sent.url) == f"{CORE}/v1/internal/identity/verify-token"
        assert sent.method == "POST"
        assert sent.headers["X-Tenant-ID"] == "t1"
        assert sent.headers["Authorization"] == f"Bearer {SERVICE_KEY}"
        assert json.loads(sent.content) == {"idp_server_id": idp_id, "token": MARKER, "resource_group_id": "rg-1"}

    def test_the_core_answer_comes_back_unchanged(self, h, core):
        core.answer = core_answer()
        r = _verify(h, _idp(h))
        assert r.status_code == 200
        assert r.json() == core.answer

    def test_a_failed_verification_is_an_answer_not_an_error(self, h, core):
        core.answer = core_answer(verified=False, failing=("signature",))
        r = _verify(h, _idp(h))
        assert r.status_code == 200
        assert r.json() == core.answer


#: An answer of the core's route as it is (an aws_iam provider, before the
#: route reached STS): every listed check, a skipped one with an empty detail.
CORE_AWS_REPORT = json.loads(
    '''{"acting_group":null,"agent":null,"checks":[{"check":"format","detail":"","status":"skipped"},{"check":"idp","detail":"","status":"skipped"},{"check":"issuer","detail":"","status":"skipped"},{"check":"key","detail":"","status":"skipped"},{"check":"algorithm","detail":"","status":"skipped"},{"check":"signature","detail":"","status":"skipped"},{"check":"audience","detail":"","status":"skipped"},{"check":"expiry","detail":"","status":"skipped"},{"check":"not_before","detail":"","status":"skipped"},{"check":"issued_at","detail":"","status":"skipped"},{"check":"lifetime","detail":"","status":"skipped"},{"check":"subject","detail":"","status":"skipped"},{"check":"aws_request","detail":"signed AWS requests are verified only by the token exchange here","status":"fail"},{"check":"aws_sts","detail":"","status":"skipped"},{"check":"aws_principal","detail":"","status":"skipped"},{"check":"agent","detail":"","status":"skipped"},{"check":"required_claims","detail":"","status":"skipped"},{"check":"acting_group","detail":"","status":"skipped"},{"check":"policy","detail":"","status":"skipped"}],"claims":null,"level":null,"usable_on":null,"verdict":null,"verified":false}'''
)


class TestTheCoresAnswerAsItIs:
    """Shapes the core's route answers that a stricter reading would turn
    into a 503: the core is the authority on its report."""

    def test_a_report_of_the_core_is_answered(self, h, core):
        core.answer = CORE_AWS_REPORT
        r = _verify(h, _idp(h))
        assert r.status_code == 200, r.text
        assert r.json()["checks"] == CORE_AWS_REPORT["checks"]

    def test_an_acting_group_without_a_name_is_answered(self, h, core):
        # The core reads the group's name and answers null when it has none.
        core.answer = {**core_answer(), "acting_group": {"id": "rg-1", "name": None}}
        r = _verify(h, _idp(h))
        assert r.status_code == 200, r.text
        assert r.json()["acting_group"] == {"id": "rg-1", "name": None}

    def test_a_check_this_plane_does_not_know_is_answered_not_refused(self, h, core):
        core.answer = {**core_answer(), "checks": [*core_answer()["checks"], {"check": "made_up", "status": "pass", "detail": ""}]}
        r = _verify(h, _idp(h))
        assert r.status_code == 200, r.text
        assert r.json()["checks"][-1] == {"check": "made_up", "status": "pass", "detail": ""}


class TestRefusals:
    def test_another_tenants_idp_is_404_and_the_core_is_not_asked(self, h, core):
        other = _idp(h, "t2")
        assert _verify(h, other).status_code == 404
        assert core.requests == []

    def test_an_unknown_idp_is_404(self, h, core):
        assert _verify(h, "idp-nope").status_code == 404

    def test_it_needs_the_idp_test_permission(self, h, core):
        idp_id = _idp(h)
        held = [Permission.IDP_SERVER_READ, Permission.IDP_SERVER_UPDATE]
        r = _verify(h, idp_id, headers=h.limited_headers("t1", held))
        assert r.status_code == 403
        assert core.requests == []
        r = _verify(h, idp_id, headers=h.limited_headers("t1", [Permission.IDP_SERVER_TEST]))
        assert r.status_code == 200, r.text

    @pytest.mark.parametrize("token", ["", "x" * (16 * 1024 + 1)])
    def test_an_empty_or_oversized_token_is_422_without_echoing_it(self, h, core, token):
        r = _verify(h, _idp(h), token=token)
        assert r.status_code == 422
        assert r.json()["detail"]["code"] == "verify_token_invalid"
        if token:
            assert token not in r.text
        assert core.requests == []

    def test_a_token_of_16_kib_is_accepted(self, h, core):
        assert _verify(h, _idp(h), token="x" * (16 * 1024)).status_code == 200

    @pytest.mark.parametrize(
        "setup",
        [
            lambda c: setattr(c, "raises", httpx.ConnectError("refused")),
            lambda c: setattr(c, "raises", httpx.ReadTimeout("slow")),
            lambda c: setattr(c, "status", 500),
            lambda c: setattr(c, "status", 401),
            lambda c: setattr(c, "raw", b"not json"),
            lambda c: setattr(c, "answer", {"verified": True}),
        ],
        ids=["unreachable", "timeout", "500", "401", "not-json", "not-a-result"],
    )
    def test_no_usable_answer_is_503(self, h, core, setup):
        setup(core)
        r = _verify(h, _idp(h))
        assert r.status_code == 503, r.text
        assert r.json()["detail"]["code"] == "verify_token_core_unavailable"
        assert MARKER not in r.text


class TestTheTokenIsNeverKept:
    def test_no_log_record_row_or_header_holds_it(self, h, core, caplog):
        caplog.set_level(logging.DEBUG)
        idp_id = _idp(h)
        responses = [_verify(h, idp_id)]
        core.answer = core_answer(verified=False, failing=("expiry",))
        responses.append(_verify(h, idp_id))
        core.raises = httpx.ConnectError("refused")
        responses.append(_verify(h, idp_id))

        assert [r.status_code for r in responses] == [200, 200, 503]
        for r in responses:
            assert not [k for k, v in r.headers.items() if MARKER in v or MARKER in k]
        assert not [rec for rec in caplog.records if MARKER in rec.getMessage() or MARKER in repr(rec.__dict__)]
        assert MARKER not in caplog.text

        s = h.Factory()
        try:
            holding = []
            for table in Base.metadata.sorted_tables:
                for row in s.execute(select(table)).all():
                    if MARKER in repr(tuple(row)):
                        holding.append(table.name)
            assert holding == []
        finally:
            s.close()

    def test_the_audit_entry_names_the_provider_the_outcome_and_the_failed_checks(self, h, core):
        idp_id = _idp(h)
        core.answer = core_answer(verified=False, failing=("audience",))
        assert _verify(h, idp_id).status_code == 200
        s = h.Factory()
        try:
            rows = (
                s.query(TenantAdminAuditLog)
                .filter(TenantAdminAuditLog.action == "idp_verify_token", TenantAdminAuditLog.resource_id == idp_id)
                .all()
            )
        finally:
            s.close()
        assert len(rows) == 1
        assert rows[0].details == {
            "idp_server_id": idp_id, "verified": False, "failed_checks": ["audience"],
            "request_id": None, "outcome": "succeeded",
        }
        assert rows[0].success is True
