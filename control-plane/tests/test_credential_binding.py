# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An agent identity's `credential_binding` (`any`, `token`, `mtls`, `pop`):
which credential forms authenticate it.

* Create and PATCH take it (default `any`); GET and the list answer it, by
  the one response model (`AgentIdentityResponse`), with the live
  certificate denials' count computed in one grouped query (the list's
  query count does not grow with its length).
* `mtls` needs a SPIFFE issuer with a trust bundle source
  (`credential_binding_unavailable`, `no_trust_bundle`), is refused for an
  exchange-only issuer (`exchange_only_issuer`) and with pinned claims
  (`credential_binding_conflicts_with_required_claims`); the check runs on
  the identity as a PATCH leaves it.
* The audit entry of an update names the binding before and after.
"""

from __future__ import annotations

import pytest
from sqlalchemy import event

from app.api.v1.models.admin.agent_identity import AgentIdentityListResponse, AgentIdentityResponse
from app.database.models.agent_identity import AgentIdentity
from tests.pop_admin_harness import AGENTS, IDPS, agent, audit_rows, harness_fixture, pem_source, refusal, spiffe_idp, unique


@pytest.fixture(scope="module")
def h():
    yield from harness_fixture("p5_t4_binding")


def _bundle_issuer(h, tenant="t1"):
    idp = spiffe_idp(h, tenant)
    pem_source(h, idp["id"], tenant=tenant)
    return idp


def _subject(idp):
    return f"spiffe://{idp['spiffe_trust_domain']}/w{unique()}"


def _unavailable(r, reason):
    assert r.status_code == 422, r.text
    assert (refusal(r)["code"], refusal(r)["reason"], refusal(r)["binding"]) == ("credential_binding_unavailable", reason, "mtls")


class TestTheField:
    def test_the_default_is_any(self, h):
        assert agent(h)["credential_binding"] == "any"

    @pytest.mark.parametrize("binding", ["any", "token", "pop"])
    def test_create_takes_it(self, h, binding):
        a = agent(h, credential_binding=binding)
        assert a["credential_binding"] == binding
        got = h.client.get(f"{AGENTS}/{a['id']}", headers=h.headers()).json()
        assert got["credential_binding"] == binding and got["certificate_denial_count"] == 0

    def test_an_unknown_binding_is_refused(self, h):
        r = h.client.post(AGENTS, json={"name": f"a{unique()}", "credential_binding": "bearer"}, headers=h.headers())
        assert r.status_code == 422

    def test_get_and_list_share_the_response(self, h):
        list_field = AgentIdentityListResponse.model_fields["agents"].annotation
        assert list_field == list[AgentIdentityResponse] or getattr(list_field, "__args__", ())[0] is AgentIdentityResponse
        for field in ("credential_binding", "certificate_denial_count"):
            assert field in AgentIdentityResponse.model_fields

    def test_patch_changes_it_and_audits_before_and_after(self, h):
        a = agent(h)
        r = h.client.patch(f"{AGENTS}/{a['id']}", json={"credential_binding": "pop"}, headers=h.headers())
        assert r.status_code == 200 and r.json()["credential_binding"] == "pop"
        entry = [e for e in audit_rows(h, "t1", "agent_identity_update") if e.resource_id == a["id"]][-1]
        assert entry.details["changes"]["credential_binding"] == {"before": "any", "after": "pop"}

    def test_null_keeps_it(self, h):
        a = agent(h, credential_binding="token")
        r = h.client.patch(f"{AGENTS}/{a['id']}", json={"credential_binding": None}, headers=h.headers())
        assert r.status_code == 200 and r.json()["credential_binding"] == "token"


class TestMtls:
    def test_a_spiffe_issuer_with_a_trust_bundle_source(self, h):
        idp = _bundle_issuer(h)
        a = agent(h, idp_server_id=idp["id"], idp_subject=_subject(idp), credential_binding="mtls")
        assert a["credential_binding"] == "mtls"

    def test_no_issuer(self, h):
        _unavailable(h.client.post(AGENTS, json={"name": f"a{unique()}", "credential_binding": "mtls"},
                                   headers=h.headers()), "no_trust_bundle")

    def test_a_spiffe_issuer_without_a_source(self, h):
        idp = spiffe_idp(h)
        _unavailable(h.client.post(AGENTS, json={"name": f"a{unique()}", "idp_server_id": idp["id"],
                                                 "idp_subject": _subject(idp), "credential_binding": "mtls"},
                                   headers=h.headers()), "no_trust_bundle")

    def test_an_issuer_that_is_not_spiffe(self, h):
        r = h.client.post(IDPS, json={"name": "k", "issuer": f"https://k{unique()}.example", "type": "manual",
                                      "enabled": True, "workload_kind": "kubernetes",
                                      "jwks_uri": "https://k.example/keys", "workload_audiences": ["b"]},
                          headers=h.headers())
        idp = r.json()["idp"]
        _unavailable(h.client.post(AGENTS, json={"name": f"a{unique()}", "idp_server_id": idp["id"],
                                                 "idp_subject": "system:serviceaccount:ns:sa",
                                                 "credential_binding": "mtls"}, headers=h.headers()),
                     "no_trust_bundle")

    def test_an_exchange_only_issuer(self, h):
        r = h.client.post(IDPS, json={"name": "aws", "enabled": True, "workload_kind": "aws_iam",
                                      "aws_server_id": f"srv-{unique()}"}, headers=h.headers())
        assert r.status_code == 201, r.text
        idp = r.json()["idp"]
        _unavailable(h.client.post(AGENTS, json={"name": f"a{unique()}", "idp_server_id": idp["id"],
                                                 "idp_subject": "arn:aws:iam::123456789012:role/r",
                                                 "credential_binding": "mtls"}, headers=h.headers()),
                     "exchange_only_issuer")

    def test_pinned_claims_conflict(self, h):
        idp = _bundle_issuer(h)
        r = h.client.post(AGENTS, json={"name": f"a{unique()}", "idp_server_id": idp["id"],
                                        "idp_subject": _subject(idp), "credential_binding": "mtls",
                                        "required_claims": {"team": "x"}}, headers=h.headers())
        assert r.status_code == 422 and refusal(r)["code"] == "credential_binding_conflicts_with_required_claims"

    def test_a_patch_is_checked_as_it_leaves_the_identity(self, h):
        idp = _bundle_issuer(h)
        a = agent(h, idp_server_id=idp["id"], idp_subject=_subject(idp), credential_binding="mtls")
        r = h.client.patch(f"{AGENTS}/{a['id']}", json={"required_claims": {"team": "x"}}, headers=h.headers())
        assert r.status_code == 422 and refusal(r)["code"] == "credential_binding_conflicts_with_required_claims"
        r = h.client.patch(f"{AGENTS}/{a['id']}", json={"idp_server_id": None}, headers=h.headers())
        _unavailable(r, "no_trust_bundle")
        b = agent(h)
        _unavailable(h.client.patch(f"{AGENTS}/{b['id']}", json={"credential_binding": "mtls"}, headers=h.headers()),
                     "no_trust_bundle")
        s = h.Factory()
        try:
            assert s.get(AgentIdentity, b["id"]).credential_binding == "any"
        finally:
            s.close()

    def test_another_tenants_issuer_is_not_one(self, h):
        idp = _bundle_issuer(h, "t2")
        r = h.client.post(AGENTS, json={"name": f"a{unique()}", "idp_server_id": idp["id"],
                                        "idp_subject": _subject(idp), "credential_binding": "mtls"},
                          headers=h.headers("t1"))
        assert r.status_code in (404, 422), r.text


@pytest.mark.parametrize("binding", ["mtls", "pop"])
def test_an_agent_with_a_live_api_key_cannot_be_bound_to_refuse_bearer_secrets(h, binding):
    """A key bound to the agent is a bearer secret, which `mtls` and `pop`
    refuse: the binding is refused while one is bound (revoke or unbind it
    first), so the key is no way around it."""
    from app.database.models.api_key import APIKey

    a = agent(h, credential_binding="token")
    s = h.Factory()
    try:
        s.add(APIKey(id=f"key-{unique()}", tenant_id="t1", key_hash=f"hash-{unique()}", key_prefix="brk_test",
                     name=f"k{unique()}", scope="global", agent_id=a["id"]))
        s.commit()
    finally:
        s.close()
    body = {"credential_binding": binding}
    if binding == "mtls":
        idp = _bundle_issuer(h)
        body.update(idp_server_id=idp["id"], idp_subject=_subject(idp))
    r = h.client.patch(f"{AGENTS}/{a['id']}", json=body, headers=h.headers())
    assert r.status_code == 409, r.text
    assert refusal(r)["code"] == "credential_binding_refuses_api_key", r.text
    s = h.Factory()
    try:
        s.query(APIKey).filter(APIKey.agent_id == a["id"]).update({"revoked": True, "enabled": False})
        s.commit()
    finally:
        s.close()
    r = h.client.patch(f"{AGENTS}/{a['id']}", json=body, headers=h.headers())
    assert r.status_code == 200, r.text


def test_the_lists_denial_count_is_one_query_whatever_its_length(h):
    def statements(n_agents: int) -> int:
        tenant = "t2"
        for _ in range(n_agents):
            a = agent(h, tenant)
            h.client.post(f"{AGENTS}/{a['id']}/certificate-denials",
                          json={"x5t_s256": (unique() + "Z" * 43)[:43], "reason": "x"}, headers=h.headers(tenant))
        count = {"n": 0}

        def on(*_a, **_k):
            count["n"] += 1

        event.listen(h.engine, "before_cursor_execute", on)
        try:
            r = h.client.get(AGENTS, headers=h.headers(tenant))
        finally:
            event.remove(h.engine, "before_cursor_execute", on)
        assert r.status_code == 200
        return count["n"]

    few = statements(1)
    many = statements(6)
    assert many == few


def test_the_model_serializes_the_binding():
    # One serializer: the row's own `to_dict()` carries the binding.
    assert AgentIdentity(id="a", tenant_id="t", name="a", credential_binding="pop").to_dict()["credential_binding"] == "pop"
