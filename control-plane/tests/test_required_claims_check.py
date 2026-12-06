# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The check of a set of pinned claims answers what a save would say: the same
rules, from the same code. The contract allows an empty string as a pinned
value; the check says so, and so does a save.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.agent_identities import create_agent_identities_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.idp_server import IdPServer
from tests.admin_endpoint_harness import build_admin_harness

CHECK = "/v1/admin/agent-identities/required-claims/check"
AGENTS = "/v1/admin/agent-identities"


@pytest.fixture()
def h(monkeypatch):
    from app.api.v1.endpoints.admin import agent_identities

    async def _quiet(*_args, **_kwargs):
        return None

    monkeypatch.setattr(agent_identities, "invalidate_proxy_cache", _quiet)
    harness = build_admin_harness(
        [create_agent_identities_router(BrutorLogger("claims-check"))],
        logger_name="claims-check",
    )
    harness.seed(lambda s: s.add_all([
        IdPServer(id="idp-gh", tenant_id="t1", name="GitHub", issuer="https://token.actions.githubusercontent.com",
                  protocol="oidc", type="manual", workload_kind="github_actions"),
        IdPServer(id="idp-t2", tenant_id="t2", name="Other", issuer="https://other.test", protocol="oidc", type="manual"),
    ]))
    yield harness
    harness.close()


CASES = [
    # (required_claims, valid)
    ({"environment": ""}, True),
    ({"repository": "acme/x", "n": 1, "b": False}, True),
    ({"repository": "acme/x", "f": 1.5}, False),
    ({"n": 1.0}, False),  # a decimal never equals a token's integer: write 1
    (None, True),
    ({}, False),
    ({"exp": 1}, False),
    ({"": "v"}, False),
    ({"x" * 129: "v"}, False),
    ({"a": "x" * 1025}, False),
    ({"a": "x" * 1024}, True),
    ({f"c{i}": "v" for i in range(21)}, False),
    ({f"c{i}": "v" for i in range(20)}, True),
    ({"a": {"nested": 1}}, False),
    ({"a": [1]}, False),
    ({"a": None}, False),
]


@pytest.mark.parametrize("claims, valid", CASES)
def test_the_check_answers_what_a_save_says(h, claims, valid):
    r = h.client.post(CHECK, json={"required_claims": claims}, headers=h.headers())
    assert r.status_code == 200, r.text
    answer = r.json()
    assert answer["valid"] is valid, answer
    assert (answer["problems"] == []) is valid
    saved = h.client.post(AGENTS, json={"name": f"agent-{len(str(claims))}-{valid}", "required_claims": claims}, headers=h.headers())
    assert (saved.status_code == 201) is valid, saved.text
    if not valid:
        detail = saved.json()["detail"]
        assert detail["code"] == "required_claims_invalid"
        assert detail["problems"] == answer["problems"]


def test_an_empty_string_is_a_value(h):
    r = h.client.post(CHECK, json={"required_claims": {"environment": "", "repository": ""}, "idp_server_id": "idp-gh"}, headers=h.headers())
    assert r.json() == {"valid": True, "problems": [], "preset_problem": None}


def test_the_issuer_s_preset_says_what_it_needs_pinned(h):
    r = h.client.post(CHECK, json={"required_claims": {"repository": "acme/x"}, "idp_server_id": "idp-gh"}, headers=h.headers())
    answer = r.json()
    assert answer["valid"] is False and answer["problems"] == []
    assert answer["preset_problem"] == "required_claims must pin environment or job_workflow_ref"
    r = h.client.post(CHECK, json={"required_claims": None, "idp_server_id": "idp-gh"}, headers=h.headers())
    assert r.json()["preset_problem"] == "required_claims must pin repository or repository_id and environment or job_workflow_ref"


def test_an_issuer_of_another_tenant_is_not_found(h):
    r = h.client.post(CHECK, json={"required_claims": None, "idp_server_id": "idp-t2"}, headers=h.headers())
    assert r.status_code == 404
    assert r.json()["detail"]["code"] == "idp_not_found"


def test_it_reads_and_stores_nothing(h):
    reader = h.limited_headers("t1", [Permission.AGENT_IDENTITY_READ])
    assert h.client.post(CHECK, json={"required_claims": {"a": "b"}}, headers=reader).status_code == 200
    assert h.client.get(AGENTS, headers=h.headers()).json()["agents"] == []
    nobody = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ])
    assert h.client.post(CHECK, json={"required_claims": {"a": "b"}}, headers=nobody).status_code == 403
