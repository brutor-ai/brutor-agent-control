# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The proof-of-possession credential forms, and what makes a high-risk AI
System's floor (`workload_pop`) satisfiable.

* The registry holds eight forms: the four bearer and key forms, and a
  DPoP-bound Brutor token, an X.509-SVID over mutual TLS, a workload token
  and a Brutor token on a verified mutual-TLS connection.
* `offer`: the DPoP form while the token exchange signs for the tenant (and
  the gateway, when it answers, can check DPoP); the certificate forms while
  the gateway reports `certificate_forms_available`
  (`GET /v1/internal/identity/pop-capabilities`, kept 30 seconds); a gateway
  that cannot be asked offers no certificate form. Every reason is a code.
* `presentable`: every form returns the codes of why an agent cannot
  present it (binding × issuer × bundle × claims), one list of codes.
* `GET /v1/admin/ai-systems/{id}/identity/credential-forms` answers the
  forms, the capabilities and each agent's verdicts; the lifecycle gate's
  unable agents carry the same verdicts.
* End to end, with the gateway's recorded answers: a high-risk system whose
  agent is bound to mutual TLS goes `active` at `workload_pop` once the
  gateway runs its mTLS listener, and one bound to proof of possession once
  the token exchange signs (DPoP); both refused before.
"""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest

from app.core.admin_user.permissions import Permission
from app.database.models.agent_identity import AgentIdentity, ResourceGroupAgentMember
from app.database.models.ai_system_lifecycle_event import AISystemLifecycleEvent
from app.database.models.ai_system_liveness import AISystemLivenessExpectation
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services import ai_system_lifecycle_gate as gate
from app.services import core_identity_client
from app.services import credential_forms as forms
from tests.pop_admin_harness import (
    core,  # noqa: F401 — fixture
    harness_fixture,
    no_core,  # noqa: F401 — fixture
    pem_source,
    refusal,
    spiffe_idp,
    unique,
)

CAPS = "/v1/internal/identity/pop-capabilities"

#: The gateway's answer as its route builds it (`pop_capabilities_of`), which
#: names no replica.
RECORDED_MTLS = {
    "dpop": True, "mtls_listener": True, "mtls_public_url": "https://gw.example.com:8443", "proxy_listener": False,
    "forwarded_client_cert": "off", "forwarded_self_test": "not_applicable", "certificate_forms_available": True,
}
RECORDED_NO_LISTENER = {**RECORDED_MTLS, "mtls_listener": False, "mtls_public_url": None,
                        "certificate_forms_available": False}


@pytest.fixture(scope="module")
def h():
    yield from harness_fixture("p5_t4_forms")


# ---------------------------------------------------------------------------
# The registry
# ---------------------------------------------------------------------------


def test_the_eight_forms():
    assert [(f.id, f.level, f.credential_kind) for f in forms.registered()] == [
        ("api_key", "key", "api_key"),
        ("network_bound_key", "bound_key", "api_key"),
        ("brutor_token", "workload", "brutor_token"),
        ("workload_token", "workload", "workload_token"),
        ("brutor_token_on_mtls", "workload_pop", "brutor_token"),
        ("dpop_brutor_token", "workload_pop", "brutor_token"),
        ("workload_token_on_mtls", "workload_pop", "workload_token"),
        ("x509_svid", "workload_pop", "x509_svid"),
    ]
    assert all(f.judged_by_issuer for f in forms.registered() if f.level == "workload_pop")


def test_the_one_list_of_codes():
    assert forms.AGENT_REASONS == (
        "no_api_key", "no_network_bound_key", "no_workload_issuer", "exchange_only_issuer", "no_audiences",
        "issuer_not_spiffe", "no_trust_bundle_source", "trust_bundle_distrusted", "subject_not_spiffe_id",
        "required_claims_present", "binding_excludes_form", "issuer_not_allowed", "form_not_offered", "check_failed",
    )
    assert forms.NOT_OFFERED_REASONS == (
        "token_exchange_not_signing", "dpop_unavailable", "no_certificate_listener", "forwarded_self_test",
        "core_unreachable", "offer_check_failed",
    )


# ---------------------------------------------------------------------------
# The gateway's capabilities
# ---------------------------------------------------------------------------


class TestCapabilities:
    def test_kept_thirty_seconds_per_tenant(self, core, monkeypatch):
        core.set(CAPS, RECORDED_MTLS)
        clock = {"t": 1000.0}
        monkeypatch.setattr(core_identity_client.time, "monotonic", lambda: clock["t"])
        first = core_identity_client.pop_capabilities("t1")
        assert first["certificate_forms_available"] is True and first["replica_id"] is None
        core_identity_client.pop_capabilities("t1")
        assert len(core.received) == 1 and core.received[0]["tenant"] == "t1"
        core_identity_client.pop_capabilities("t2")
        assert len(core.received) == 2
        clock["t"] += 30
        core_identity_client.pop_capabilities("t1")
        assert len(core.received) == 3

    def test_a_failure_is_kept_too_and_never_an_assumption(self, core, monkeypatch):
        clock = {"t": 0.0}
        monkeypatch.setattr(core_identity_client.time, "monotonic", lambda: clock["t"])
        core.raises = httpx.ConnectError("down")
        for _ in range(3):
            with pytest.raises(core_identity_client.CoreUnavailable):
                core_identity_client.pop_capabilities("t1")
        assert len(core.received) == 1

    @pytest.mark.parametrize("answer", [{"dpop": True}, {**RECORDED_MTLS, "certificate_forms_available": "yes"},
                                        "not json", ["a list"]])
    def test_an_unreadable_answer_is_unavailable(self, core, answer):
        core.set(CAPS, answer)
        with pytest.raises(core_identity_client.CoreUnavailable):
            core_identity_client.pop_capabilities("t1")

    def test_no_gateway_url(self, no_core, monkeypatch):
        def unset():
            raise ValueError("BRUTOR_GATEWAY_INTERNAL_URL is required")

        monkeypatch.setattr(core_identity_client, "proxy_internal_url", unset)
        with pytest.raises(core_identity_client.CoreUnavailable, match="not set"):
            core_identity_client.pop_capabilities("t1")

    def test_the_suites_dead_gateway_is_unreachable(self, no_core):
        with pytest.raises(core_identity_client.CoreUnavailable, match="could not be reached"):
            core_identity_client.pop_capabilities("t1")


# ---------------------------------------------------------------------------
# What the installation offers
# ---------------------------------------------------------------------------


def _signing_key(h, tenant="t1"):
    from app.database.models.brutor_token_key import BrutorTokenKey

    h.seed(lambda s: s.add(BrutorTokenKey(
        id=f"btk-{unique()}", tenant_id=tenant, kid=f"kid-{unique()}", algorithm="ES256",
        public_jwk={"kty": "EC"}, private_key_encrypted="ct", status="active")))


def _offers(h, tenant):
    s = h.Factory()
    try:
        return {f.id: reason for f, reason in forms.offers(forms.Installation(db=s, tenant_id=tenant))}
    finally:
        s.close()


class TestOffer:
    def test_the_certificate_forms_follow_the_gateway(self, h, core):
        core.set(CAPS, RECORDED_MTLS)
        offers = _offers(h, "t1")
        assert offers["x509_svid"] is None and offers["workload_token_on_mtls"] is None
        core_identity_client.forget_pop_capabilities()
        core.set(CAPS, RECORDED_NO_LISTENER)
        offers = _offers(h, "t1")
        assert offers["x509_svid"] == offers["workload_token_on_mtls"] == "no_certificate_listener"

    def test_a_forwarded_certificate_needs_its_self_test(self, h, core):
        core.set(CAPS, {**RECORDED_NO_LISTENER, "forwarded_client_cert": "envoy", "forwarded_self_test": "failed"})
        assert _offers(h, "t1")["x509_svid"] == "forwarded_self_test"
        core_identity_client.forget_pop_capabilities()
        core.set(CAPS, {**RECORDED_NO_LISTENER, "forwarded_client_cert": "envoy", "forwarded_self_test": "passed",
                        "proxy_listener": True, "certificate_forms_available": True})
        assert _offers(h, "t1")["x509_svid"] is None

    def test_a_gateway_that_cannot_be_asked_offers_no_certificate_form(self, h, no_core):
        offers = _offers(h, "t1")
        for form in ("x509_svid", "workload_token_on_mtls", "brutor_token_on_mtls"):
            assert offers[form] == "core_unreachable"

    def test_the_dpop_form_follows_the_token_exchange(self, h, no_core):
        tenant = "t2"
        assert _offers(h, tenant)["dpop_brutor_token"] == "token_exchange_not_signing"
        _signing_key(h, tenant)
        offers = _offers(h, tenant)
        assert offers["dpop_brutor_token"] is None and offers["brutor_token"] is None
        assert offers["brutor_token_on_mtls"] == "core_unreachable"

    def test_a_gateway_that_cannot_check_dpop_does_not_offer_it(self, h, core):
        core.set(CAPS, {**RECORDED_MTLS, "dpop": False})
        _signing_key(h, "t1")
        offers = _offers(h, "t1")
        assert offers["dpop_brutor_token"] == "dpop_unavailable"
        assert offers["brutor_token_on_mtls"] is None


# ---------------------------------------------------------------------------
# What an agent is configured for
# ---------------------------------------------------------------------------


def _creds(*, binding="any", kind="spiffe", sources=1, distrusted=False, subject="spiffe://td.example/w", claims=None,
           jwks=None, audiences=("brutor",), protocol="oidc", enabled=True, idp=True):
    idp_row = SimpleNamespace(
        id="idp-1", enabled=enabled, workload_kind=kind, protocol=protocol, workload_audiences=list(audiences),
        jwks_uri=jwks, spiffe_trust_domain="td.example" if kind == "spiffe" else None,
        trust_bundle_distrusted_at=datetime.now(timezone.utc) if distrusted else None,
    ) if idp else None
    agent = SimpleNamespace(id="a", name="a", idp_server_id="idp-1" if idp else None, idp_subject=subject,
                            required_claims=claims, credential_binding=binding)
    return forms.AgentCredentials(agent=agent, idp=idp_row, keys=(), trust_bundle_sources=sources)


_EFFECTIVE = {"allowed_issuers": None, "allow_user_keys": False, "min_assurance": "workload_pop"}


def _floor(**effective):
    return forms.Floor(effective={**_EFFECTIVE, **effective}, lowered=False, min_prefix={},
                       now=datetime.now(timezone.utc))


def _reasons(form_id, creds, *, offered=True, floor=None):
    floor = floor or _floor()
    form = next(f for f in forms.registered() if f.id == form_id)
    return list(forms.form_verdict(creds, floor, form, offered=offered).reasons)


class TestPresentable:
    @pytest.mark.parametrize("binding,dpop,x509,bearer_on_mtls,bearer", [
        ("any", True, True, True, True),
        ("token", True, False, True, True),
        ("mtls", False, True, True, False),
        ("pop", True, True, True, False),
    ])
    def test_the_binding(self, binding, dpop, x509, bearer_on_mtls, bearer):
        creds = _creds(binding=binding)
        for form, able in (("dpop_brutor_token", dpop), ("x509_svid", x509), ("workload_token_on_mtls", bearer_on_mtls),
                           ("brutor_token_on_mtls", bearer_on_mtls), ("workload_token", bearer),
                           ("brutor_token", bearer)):
            assert (_reasons(form, creds) == []) is able, (binding, form)
            if not able:
                assert _reasons(form, creds) == ["binding_excludes_form"]

    def test_the_issuer(self):
        assert _reasons("x509_svid", _creds(idp=False)) == ["no_workload_issuer"]
        assert _reasons("x509_svid", _creds(enabled=False)) == ["no_workload_issuer"]
        assert _reasons("x509_svid", _creds(subject=None)) == ["no_workload_issuer"]
        assert _reasons("x509_svid", _creds(kind="kubernetes", jwks="https://k/keys",
                                            subject="system:serviceaccount:a:b")) == ["issuer_not_spiffe"]
        entra = _creds(kind="entra", jwks="https://e/keys", subject="oid")
        assert _reasons("workload_token", entra) == ["exchange_only_issuer"]
        assert _reasons("dpop_brutor_token", entra) == []
        aws = _creds(kind="aws_iam", protocol="aws_iam", audiences=(), subject="arn:aws:iam::1:role/r")
        assert _reasons("dpop_brutor_token", aws) == []
        assert _reasons("workload_token", _creds(audiences=())) == ["no_audiences"]

    def test_the_bundle(self):
        assert _reasons("x509_svid", _creds(sources=0)) == ["no_trust_bundle_source"]
        assert _reasons("x509_svid", _creds(distrusted=True)) == ["trust_bundle_distrusted"]
        # A JWT-SVID of a bundle issuer is verified against its bundles.
        assert _reasons("workload_token", _creds(sources=0)) == ["no_trust_bundle_source"]
        assert _reasons("workload_token", _creds(distrusted=True)) == ["trust_bundle_distrusted"]
        assert _reasons("workload_token", _creds(sources=0, jwks="https://oidc/keys")) == []

    def test_the_subject_and_the_claims(self):
        assert _reasons("x509_svid", _creds(subject="spiffe://other.example/w")) == ["subject_not_spiffe_id"]
        assert _reasons("x509_svid", _creds(subject="spiffe://td.example")) == ["subject_not_spiffe_id"]
        assert _reasons("x509_svid", _creds(claims={"team": "a"})) == ["required_claims_present"]
        assert _reasons("dpop_brutor_token", _creds(claims={"team": "a"})) == []

    def test_every_reason_at_once_in_the_lists_order(self):
        creds = _creds(binding="token", sources=0, subject="spiffe://td.example", claims={"x": 1})
        floor = _floor(allowed_issuers=["other"])
        assert _reasons("x509_svid", creds, offered=False, floor=floor) == [
            "no_trust_bundle_source", "subject_not_spiffe_id", "required_claims_present", "binding_excludes_form",
            "issuer_not_allowed", "form_not_offered",
        ]

    def test_the_deny_list_does_not_enter(self):
        # A denial is per certificate: the agent's next SVID is another one.
        assert "denied" not in " ".join(forms.AGENT_REASONS)


# ---------------------------------------------------------------------------
# The route and the gate agree
# ---------------------------------------------------------------------------


def _system(h, *, tier="high", stage="approved"):
    sid = f"sys-{unique()}"
    h.seed(lambda s: s.add(ResourceGroup(
        id=sid, tenant_id="t1", name=f"fraud-{sid}", hierarchy_level=0, inherit_resources=True, is_active=True,
        is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent", lifecycle_stage=stage,
        eu_ai_act_risk_tier=tier)))
    return sid


def _member(h, sid, idp, *, binding):
    aid = f"agent-{unique()}"

    def fn(s):
        s.add(AgentIdentity(id=aid, tenant_id="t1", name=f"screener-{aid}", idp_server_id=idp["id"],
                            idp_subject=f"spiffe://{idp['spiffe_trust_domain']}/fraud-screener",
                            credential_binding=binding))
        s.flush()
        s.add(ResourceGroupAgentMember(tenant_id="t1", agent_id=aid, group_id=sid))

    h.seed(fn)
    return aid


def _bundle_issuer(h):
    idp = spiffe_idp(h)
    pem_source(h, idp["id"])
    return idp


class TestTheRoute:
    def test_its_shape(self, h, core):
        core.set(CAPS, RECORDED_NO_LISTENER)
        sid = _system(h)
        idp = _bundle_issuer(h)
        aid = _member(h, sid, idp, binding="mtls")
        r = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/credential-forms", headers=h.headers())
        assert r.status_code == 200, r.text
        body = r.json()
        assert (body["required"], body["stage"], body["total"], body["limit"], body["offset"]) == (
            "workload_pop", "active", 1, 100, 0)
        offers = {f["form"]: f for f in body["forms"]}
        assert offers["x509_svid"] == {"form": "x509_svid", "level": "workload_pop", "credential_kind": "x509_svid",
                                       "label": "X.509-SVID over mutual TLS", "offered": False,
                                       "not_offered_reason": "no_certificate_listener"}
        assert body["capabilities"]["mtls_listener"] is False and body["capabilities"]["replica_id"] is None
        [a] = body["agents"]
        assert (a["agent_id"], a["credential_binding"], a["idp_server_id"]) == (aid, "mtls", idp["id"])
        verdicts = {v["form"]: v for v in a["forms"]}
        assert verdicts["x509_svid"] == {"form": "x509_svid", "presentable": False, "reasons": ["form_not_offered"]}
        assert verdicts["workload_token"]["reasons"] == ["no_audiences", "binding_excludes_form"]
        assert [v["form"] for v in a["forms"]] == [f.id for f in forms.registered()]

    def test_every_agent_is_reachable_page_by_page(self, h, core):
        from tests.page_walk import refuses_out_of_range, walk

        core.set(CAPS, RECORDED_NO_LISTENER)
        sid = _system(h)
        for _ in range(5):
            # One subject per issuer: each agent its own.
            _member(h, sid, _bundle_issuer(h), binding="mtls")
        url = f"/v1/admin/ai-systems/{sid}/identity/credential-forms"
        keys, total = walk(h.client, url, h.headers(), items="agents", limit=2, key=lambda a: a["agent_id"])
        assert total == 5
        refuses_out_of_range(h.client, url, h.headers(), max_limit=500)

    def test_no_gateway_means_null_capabilities(self, h, no_core):
        sid = _system(h)
        body = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/credential-forms", headers=h.headers()).json()
        assert body["capabilities"] is None
        assert {f["form"]: f["not_offered_reason"] for f in body["forms"]}["x509_svid"] == "core_unreachable"

    def test_the_gate_names_the_same_verdicts(self, h, core):
        core.set(CAPS, RECORDED_NO_LISTENER)
        sid = _system(h)
        idp = _bundle_issuer(h)
        aid = _member(h, sid, idp, binding="mtls")
        route = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/credential-forms", headers=h.headers()).json()
        lifecycle = h.client.get(f"/v1/admin/ai-systems/{sid}/lifecycle", headers=h.headers()).json()
        to_active = next(t for t in lifecycle["transitions"] if t["to_stage"] == "active")
        identity = next(r for r in to_active["requirements"] if r["key"] == gate.REQ_WORKLOAD_IDENTITY)
        [unable] = identity["presentability"]["agents_unable"]
        assert unable["agent_id"] == aid
        assert unable["form_verdicts"] == route["agents"][0]["forms"]

    def test_another_tenants_system_is_404(self, h, no_core):
        sid = _system(h)
        assert h.client.get(f"/v1/admin/ai-systems/{sid}/identity/credential-forms",
                            headers=h.headers("t2")).status_code == 404

    def test_it_needs_the_identity_read_permission(self, h, no_core):
        sid = _system(h)
        limited = h.limited_headers("t1", [Permission.AGENT_IDENTITY_READ])
        assert h.client.get(f"/v1/admin/ai-systems/{sid}/identity/credential-forms", headers=limited).status_code == 403
        allowed = h.limited_headers("t1", [Permission.IDENTITY_POLICY_READ])
        assert h.client.get(f"/v1/admin/ai-systems/{sid}/identity/credential-forms", headers=allowed).status_code == 200


# ---------------------------------------------------------------------------
# End to end: a high-risk system goes active at workload_pop
# ---------------------------------------------------------------------------


def _ready_for_promotion(h, sid):
    """Everything approved → active needs but the identity floor: a minted,
    approved contract and a liveness decision."""
    r = h.client.post(f"/v1/admin/ai-systems/{sid}/contracts", headers=h.headers())
    assert r.status_code in (200, 201), r.text
    cid = r.json()["contract"]["id"]
    assert h.client.post(f"/v1/admin/contracts/{cid}/approve", headers=h.second_person_headers(), json={}).status_code == 200
    h.seed(lambda s: s.add(AISystemLivenessExpectation(id=f"live-{sid}", tenant_id="t1", ai_system_id=sid,
                                                       enabled=False)))


def _promote(h, sid):
    return h.client.post(f"/v1/admin/ai-systems/{sid}/lifecycle", json={"to_stage": "active"}, headers=h.headers())


def _floor_recorded(h, sid):
    s = h.Factory()
    try:
        event = s.query(AISystemLifecycleEvent).filter(AISystemLifecycleEvent.ai_system_id == sid,
                                                       AISystemLifecycleEvent.to_stage == "active").one()
        return event.details["identity_floor"]
    finally:
        s.close()


class TestEndToEnd:
    def test_an_mtls_bound_agent_once_the_gateway_runs_its_listener(self, h, core):
        sid = _system(h)
        _member(h, sid, _bundle_issuer(h), binding="mtls")
        _ready_for_promotion(h, sid)
        core.set(CAPS, RECORDED_NO_LISTENER)
        r = _promote(h, sid)
        assert r.status_code == 409, r.text
        identity = next(u for u in refusal(r)["decision"]["unmet"] if u["key"] == gate.REQ_WORKLOAD_IDENTITY)
        assert identity["unmet_reasons"] == ["required_level_not_presentable"]
        assert identity["detail"].endswith(gate.PROOF_OF_POSSESSION_DETAIL)
        core_identity_client.forget_pop_capabilities()
        core.set(CAPS, RECORDED_MTLS)
        r = _promote(h, sid)
        assert r.status_code == 200, r.text
        assert _floor_recorded(h, sid) == {"required": "workload_pop", "lowered_by": [], "window_days": 7}

    def test_a_pop_bound_agent_once_the_token_exchange_signs(self, h, core):
        core.set(CAPS, RECORDED_NO_LISTENER)
        tenant_has_key = _offers(h, "t1")["dpop_brutor_token"] is None
        sid = _system(h)
        _member(h, sid, spiffe_idp(h, jwks=True), binding="pop")
        _ready_for_promotion(h, sid)
        if not tenant_has_key:
            assert _promote(h, sid).status_code == 409
            _signing_key(h, "t1")
        r = _promote(h, sid)
        assert r.status_code == 200, r.text
        assert _floor_recorded(h, sid)["required"] == "workload_pop"

    def test_a_distrusted_trust_domain_holds_it_again(self, h, core):
        core.set(CAPS, RECORDED_MTLS)
        sid = _system(h)
        idp = _bundle_issuer(h)
        _member(h, sid, idp, binding="mtls")
        _ready_for_promotion(h, sid)
        assert h.client.post(f"/v1/admin/idps/{idp['id']}/trust-bundle/distrust", json={"reason": "leak"},
                             headers=h.headers()).status_code == 200
        r = _promote(h, sid)
        assert r.status_code == 409
        identity = next(u for u in refusal(r)["decision"]["unmet"] if u["key"] == gate.REQ_WORKLOAD_IDENTITY)
        [unable] = identity["presentability"]["agents_unable"]
        x509 = next(v for v in unable["form_verdicts"] if v["form"] == "x509_svid")
        assert x509["reasons"] == ["trust_bundle_distrusted"]
