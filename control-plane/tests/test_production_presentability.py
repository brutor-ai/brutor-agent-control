# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
No AI System enters service at a credential level nobody can present.

The lifecycle gate's identity floor (`workload_identity_enforced`) used to
look only at the last 7 days of traffic: a high-risk system with no recent
calls could be promoted to `active`, where its floor is proof of
possession, and then every call was refused. Now, whatever the traffic, the
level the system needs at the stage it moves to must be presentable:

  * by the **installation**: some credential form it offers yields the
    level (the forms are a registry; proof of possession is offered once
    its forms register, never hard-coded as absent);
  * by **every agent identity of the system**, at the floor of the group it
    acts in: its issuer and the issuer's kind, the policy's allowed
    issuers, its network-bound keys under a lowered floor.

What is defended here:

  * **Zero traffic** no longer passes a high-risk promotion; the refusal
    is coded (`required_level_not_presentable`) and names the level, the
    forms offered and the agents.
  * **No path around the lifecycle route**: a write that puts a system
    into service is refused at the table (a flush guard).
  * **A lowered floor** is judged at the lowered level (bound keys present
    it); a high-risk floor is never lowered.
  * **Mixed agents**: one agent that cannot present the level refuses the
    move, and only that agent is named.
  * **A system already in service** that loses what it needs gets a
    critical Inbox finding, is never demoted, and the finding clears when
    the level can be presented again.
"""

from __future__ import annotations

import os
import re
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.api.v1.endpoints.admin.ai_system_contracts import create_ai_system_contracts_router
from app.core.logging_system import BrutorLogger
from app.database.models.agent_identity import AgentIdentity, ResourceGroupAgentMember
from app.database.models.api_key import APIKey
from app.database.models.assurance_inbox import AssuranceInboxItem
from app.database.models.idp_server import IdPServer
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.tenant import Tenant
from app.services import ai_system_lifecycle_gate as gate
from app.services import credential_forms as forms
from app.services import production_presentability as pp
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

REASON = "required_level_not_presentable"


def _now() -> datetime:
    return datetime.now(timezone.utc)


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    def build(url=None):
        log = BrutorLogger("test-presentability")
        return build_admin_harness([create_ai_system_contracts_router(log)], logger_name="test-presentability",
                                   database_url=url)

    if request.param == "sqlite":
        harness = build()
        yield harness
        harness.close()
        return
    if os.environ.get("BRUTOR_PG_TESTS") != "1":
        pytest.skip("needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)")
    database = throwaway_pg_database("fx_pop_gate")
    url = next(database)
    harness = build(url)
    try:
        yield harness
    finally:
        harness.close()
        next(database, None)


# ---------------------------------------------------------------------------
# Seeds
# ---------------------------------------------------------------------------


def _policy(**members):
    """A stored identity policy: the development default with `members`."""
    return {"mode": "audit", "min_assurance": "key", "allow_user_keys": True, "allowed_issuers": None,
            "max_token_lifetime_s": 3600, "max_key_ttl_days": None,
            "network_findings_include_workload": False, "key_refused_network_classes": [], **members}


def _system(h, sid, *, stage="approved", tier=None, parent=None, ai_system=True, policy=None):
    def fn(s):
        s.add(ResourceGroup(
            id=sid, tenant_id="t1", name=f"name-{sid}", parent_group_id=parent,
            hierarchy_level=0 if parent is None else 1, inherit_resources=True, is_active=True,
            is_system=False, group_type=GroupType.AI_SYSTEM if ai_system else GroupType.TEAM,
            system_kind="agent" if ai_system else None, lifecycle_stage=stage, eu_ai_act_risk_tier=tier,
            identity_policy=policy,
        ))

    h.seed(fn)
    return sid


def _idp(h, iid, *, kind="spiffe", enabled=True, audiences=("brutor",), protocol="oidc"):
    def fn(s):
        s.add(IdPServer(
            id=iid, tenant_id="t1", name=iid, issuer=f"https://{iid}.example", type="manual",
            protocol=protocol, enabled=enabled, workload_kind=kind, workload_audiences=list(audiences),
            jwks_uri=None if kind == "aws_iam" else f"https://{iid}.example/keys",
            spiffe_trust_domain="borealis.example" if kind == "spiffe" else None,
            aws_server_id="brutor-gateway" if kind == "aws_iam" else None,
        ))

    h.seed(fn)
    return iid


def _agent(h, aid, group, *, idp=None, subject=None, revoked=False, status="active", enabled=True):
    def fn(s):
        s.add(AgentIdentity(
            id=aid, tenant_id="t1", name=aid, idp_server_id=idp,
            idp_subject=subject or (f"spiffe://borealis.example/{aid}" if idp else None),
            revoked_at=_now() if revoked else None, status=status, enabled=enabled,
        ))
        s.flush()
        if group is not None:
            s.add(ResourceGroupAgentMember(tenant_id="t1", agent_id=aid, group_id=group))

    h.seed(fn)
    return aid


def _key(h, kid, *, group, agent=None, cidrs=None, expires_in_days=None, scope="global"):
    def fn(s):
        s.add(APIKey(
            id=kid, tenant_id="t1", name=kid, key_hash=uuid.uuid4().hex, key_prefix="sk_x", scope=scope,
            group_id=group, agent_id=agent, allowed_cidrs=cidrs,
            expires_at=None if expires_in_days is None else _now() + timedelta(days=expires_in_days),
        ))

    h.seed(fn)
    return kid


def _signing_key(h):
    from app.database.models.brutor_token_key import BrutorTokenKey

    h.seed(lambda s: s.add(BrutorTokenKey(
        id="btk-1", tenant_id="t1", kid="kid-1", algorithm="ES256", public_jwk={"kty": "EC"},
        private_key_encrypted="ct", status="active",
    )))


def _gate_exception(h, sid, *, expires_in_days=30):
    from app.database.models.ai_system_gate_exception import AISystemGateException

    h.seed(lambda s: s.add(AISystemGateException(
        id=f"gex-{sid}", tenant_id="t1", ai_system_id=sid, requirement="workload_identity_enforced",
        granted_level="bound_key", justification="A partner network without workload identity yet",
        granted_by="admin_t1", granted_at=_now() - timedelta(days=1),
        expires_at=_now() + timedelta(days=expires_in_days),
    )))


def _tenant_setting(h):
    def fn(s):
        s.get(Tenant, "t1").network_bound_keys_in_production = {
            "min_ipv4_prefix_length": 28, "min_ipv6_prefix_length": 64,
            "enabled_at": "2026-11-19T09:00:00+00:00", "enabled_by": "admin_t1",
        }

    h.seed(fn)


def _load(s, sid):
    return s.query(ResourceGroup).filter(ResourceGroup.id == sid).one()


def _identity(h, sid, to_stage="active"):
    s = h.Factory()
    try:
        decision = gate.evaluate(s, _load(s, sid), to_stage)
    finally:
        s.close()
    (req,) = [r for r in decision.requirements if r.key == gate.REQ_WORKLOAD_IDENTITY]
    return req


def _stage(h, sid):
    s = h.Factory()
    try:
        return _load(s, sid).lifecycle_stage
    finally:
        s.close()


@contextmanager
def _pop_form(available):
    """A proof-of-possession form registered the way the forms that ship
    with proof of possession will be: offered while `available["on"]`,
    presentable by an agent of a SPIFFE issuer."""
    form = forms.CredentialForm(
        id="test_pop", level="workload_pop", credential_kind="x509_svid", label="test proof of possession",
        offer=lambda _i: None if available["on"] else "no_certificate_listener",
        presentable=lambda c, _f: (
            [] if c.idp is not None and c.idp.workload_kind == "spiffe" and c.idp.enabled else ["issuer_not_spiffe"]
        ),
        judged_by_issuer=True,
    )
    forms.register(form)
    try:
        yield form
    finally:
        forms.unregister(form.id)


# ---------------------------------------------------------------------------
# The registry
# ---------------------------------------------------------------------------


class TestRegistry:
    def test_the_forms_of_this_release(self):
        assert [(f.id, f.level) for f in forms.registered()] == [
            ("api_key", "key"), ("network_bound_key", "bound_key"),
            ("brutor_token", "workload"), ("workload_token", "workload"),
            ("brutor_token_on_mtls", "workload_pop"), ("dpop_brutor_token", "workload_pop"),
            ("workload_token_on_mtls", "workload_pop"), ("x509_svid", "workload_pop"),
        ]

    def test_without_a_gateway_or_a_signing_key_no_proof_of_possession_is_offered(self, h):
        # The test environment names no gateway, and the tenant's token
        # exchange has no signing key (tests/test_pop_forms.py offers them).
        s = h.Factory()
        try:
            offered = forms.offered_forms(forms.Installation(db=s, tenant_id="t1"))
        finally:
            s.close()
        assert not [f for f in offered if f.level == "workload_pop"]

    def test_a_registered_form_offers_its_level(self):
        state = {"on": True}
        with _pop_form(state):
            assert "test_pop" in [f.id for f in forms.registered()]
        assert "test_pop" not in [f.id for f in forms.registered()]

    def test_an_unknown_level_is_refused(self):
        with pytest.raises(ValueError):
            forms.CredentialForm(id="x", level="workload_plus", credential_kind="x", label="x",
                                 offer=lambda _i: None, presentable=lambda _c, _f: [])

    def test_a_check_that_fails_is_not_an_offer(self, h):
        broken = forms.CredentialForm(id="broken", level="workload_pop", credential_kind="x509_svid", label="b",
                                      offer=lambda _i: 1 / 0, presentable=lambda _c, _f: [])
        forms.register(broken)
        try:
            s = h.Factory()
            try:
                offered = forms.offered_forms(forms.Installation(db=s, tenant_id="t1"))
            finally:
                s.close()
            assert "broken" not in [f.id for f in offered]
        finally:
            forms.unregister("broken")


# ---------------------------------------------------------------------------
# Zero traffic
# ---------------------------------------------------------------------------


class TestZeroTraffic:
    def test_a_high_risk_promotion_with_no_calls_is_refused(self, h):
        sid = _system(h, "sys-hr", tier="high")
        _agent(h, "screener", sid, idp=_idp(h, "spire"))
        req = _identity(h, sid)
        assert not req.satisfied
        assert req.unmet_reasons == [REASON]
        assert req.offending_credentials is None
        p = req.presentability
        assert p["required"] == "workload_pop" and p["stage"] == "active"
        assert p["installation_offers_level"] is False
        assert p["forms_at_level"] == []
        assert [f["form"] for f in p["offered_forms"]] == ["api_key", "network_bound_key", "workload_token"]
        (unable,) = p["agents_unable"]
        assert unable["agent_id"] == "screener"
        # Configured for proof of possession (a SPIFFE issuer, binding any),
        # which this installation does not offer: no gateway answers, the
        # token exchange has no signing key.
        assert unable["reason"] == "form_not_offered"
        assert unable["forms_not_offered"] == ["dpop_brutor_token"]
        assert unable["reaches"] == "workload"
        assert unable["forms"] == ["workload_token"]
        assert p["agents_unable_total"] == 1 and p["agents_total"] == 1
        assert req.detail.startswith("In active this system requires workload_pop, and it cannot be presented: ")
        assert "this installation offers no credential form at workload_pop" in req.detail
        assert "screener (configured for dpop_brutor_token, which this installation does not offer)" in req.detail

    def test_a_high_risk_system_with_no_agent_is_refused_by_the_installation(self, h):
        sid = _system(h, "sys-hr-empty", tier="unacceptable")
        req = _identity(h, sid)
        assert req.unmet_reasons == [REASON]
        assert req.presentability["agents_total"] == 0
        assert req.presentability["installation_offers_level"] is False

    def test_back_from_deprecated_is_held_too(self, h):
        sid = _system(h, "sys-hr-dep", tier="high", stage="deprecated")
        req = _identity(h, sid)
        assert req.unmet_reasons == [REASON]

    def test_a_standard_system_whose_agents_present_workload_passes(self, h):
        sid = _system(h, "sys-std")
        _agent(h, "agent-ok", sid, idp=_idp(h, "spire"))
        assert _identity(h, sid).satisfied

    def test_both_reasons_are_reported_together(self, h):
        from app.database.models.proxy_log import ProxyLog

        sid = _system(h, "sys-both", tier="high")
        _agent(h, "screener", sid, idp=_idp(h, "spire"))
        h.seed(lambda s: s.add(ProxyLog(
            id=str(uuid.uuid4()), tenant_id="t1", timestamp=_now() - timedelta(days=1), proxy_type="llm",
            request_id=str(uuid.uuid4()), end_user_session_id="sess", http_method="POST", endpoint="/v1/x",
            success=True, resource_group_id=sid, credential_kind="workload_token", credential_assurance="workload",
            credential_ref="token:spire:spiffe://borealis.example/screener", credential_policy_outcome="met",
            actor_agent_id="screener",
        )))
        req = _identity(h, sid)
        assert req.unmet_reasons == [REASON, "credentials_below_level"]
        assert req.offending_total == 1
        assert "cannot be presented" in req.detail and "reached this system below workload_pop" in req.detail

    def test_over_http_the_refusal_is_coded_and_the_stage_holds(self, h):
        sid = _system(h, "sys-http", tier="high", stage="deprecated")
        _agent(h, "screener", sid, idp=_idp(h, "spire"))
        options = h.client.get(f"/v1/admin/ai-systems/{sid}/lifecycle", headers=h.headers()).json()
        (to_active,) = [t for t in options["transitions"] if t["to_stage"] == "active"]
        (unmet,) = [r for r in to_active["unmet"] if r["key"] == gate.REQ_WORKLOAD_IDENTITY]
        assert unmet["unmet_reasons"] == [REASON]
        assert unmet["presentability"]["required"] == "workload_pop"
        assert unmet["presentability"]["agents_unable"][0]["name"] == "screener"

        r = h.client.post(f"/v1/admin/ai-systems/{sid}/lifecycle", json={"to_stage": "active"}, headers=h.headers())
        assert r.status_code == 409, r.text
        (refused,) = [q for q in r.json()["detail"]["decision"]["unmet"] if q["key"] == gate.REQ_WORKLOAD_IDENTITY]
        assert refused["unmet_reasons"] == [REASON]
        assert refused["presentability"]["installation_offers_level"] is False
        assert _stage(h, sid) == "deprecated"


# ---------------------------------------------------------------------------
# Paths around the lifecycle route
# ---------------------------------------------------------------------------


class TestNoPathAround:
    def _write_stage(self, h, sid, stage):
        s = h.Factory()
        try:
            _load(s, sid).lifecycle_stage = stage
            s.commit()
        finally:
            s.close()

    def test_a_direct_write_into_active_is_refused(self, h):
        sid = _system(h, "sys-direct", tier="high")
        _agent(h, "screener", sid, idp=_idp(h, "spire"))
        with pytest.raises(pp.ProductionEntryRefused) as caught:
            self._write_stage(h, sid, "active")
        assert caught.value.code == REASON
        assert caught.value.detail()["presentability"]["required"] == "workload_pop"
        assert _stage(h, sid) == "approved"

    @pytest.mark.parametrize("old,new", [("proposed", "deprecated"), ("approved", "retired"), ("deprecated", "active")])
    def test_every_way_into_service_is_held(self, h, old, new):
        sid = _system(h, f"sys-{old}-{new}", tier="high", stage=old)
        with pytest.raises(pp.ProductionEntryRefused):
            self._write_stage(h, sid, new)
        assert _stage(h, sid) == old

    def test_a_group_turned_into_an_ai_system_in_production_is_held(self, h):
        gid = _system(h, "rg-team", tier="high", stage="active", ai_system=False)
        s = h.Factory()
        try:
            group = _load(s, gid)
            group.group_type = GroupType.AI_SYSTEM
            group.system_kind = "agent"
            with pytest.raises(pp.ProductionEntryRefused):
                s.commit()
        finally:
            s.close()

    @pytest.mark.parametrize("old,new", [("active", "deprecated"), ("deprecated", "retired"), ("retired", "deprecated"),
                                         ("active", "approved")])
    def test_leaving_service_is_never_held(self, h, old, new):
        sid = _system(h, f"sys-out-{old}-{new}", tier="high", stage=old)
        self._write_stage(h, sid, new)
        assert _stage(h, sid) == new

    def test_a_presentable_system_may_be_written_into_service(self, h):
        sid = _system(h, "sys-direct-ok")
        _agent(h, "agent-ok", sid, idp=_idp(h, "spire"))
        self._write_stage(h, sid, "active")
        assert _stage(h, sid) == "active"

    def test_the_route_refuses_when_the_table_does(self, h, monkeypatch):
        sid = _system(h, "sys-race", tier="high", stage="deprecated")
        real = gate.evaluate

        def stale(*args, **kwargs):
            decision = real(*args, **kwargs)
            decision.allowed = True  # what the gate saw a moment earlier
            return decision

        monkeypatch.setattr(gate, "evaluate", stale)
        r = h.client.post(f"/v1/admin/ai-systems/{sid}/lifecycle", json={"to_stage": "active"}, headers=h.headers())
        assert r.status_code == 409, r.text
        body = r.json()["detail"]
        # The gate's refusal, so the console reads it as one; the reason names the table's.
        assert body["code"] == "lifecycle_gate_refused" and body["reason"] == REASON
        assert body["decision"]["allowed"] is False
        (held,) = [q for q in body["decision"]["unmet"] if q["key"] == gate.REQ_WORKLOAD_IDENTITY]
        assert held["unmet_reasons"] == [REASON]
        assert held["presentability"]["required"] == "workload_pop"
        assert _stage(h, sid) == "deprecated"

    def test_a_dry_run_is_held_by_the_table_too(self, h, monkeypatch):
        # The check a release runs (`?dry_run=true`) meets the same guard the
        # move does: a gate that would say yes is not the last word.
        sid = _system(h, "sys-race-check", tier="high", stage="deprecated")
        real = gate.evaluate

        def stale(*args, **kwargs):
            decision = real(*args, **kwargs)
            decision.allowed = True
            return decision

        monkeypatch.setattr(gate, "evaluate", stale)
        r = h.client.post(
            f"/v1/admin/ai-systems/{sid}/lifecycle?dry_run=true", json={"to_stage": "active"}, headers=h.headers()
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["dry_run"] is True and body["decision"]["allowed"] is False
        (held,) = [q for q in body["decision"]["unmet"] if q["key"] == gate.REQ_WORKLOAD_IDENTITY]
        assert held["unmet_reasons"] == [REASON]
        assert _stage(h, sid) == "deprecated"

    def test_promoting_a_contract_moves_no_stage(self):
        # Contract promotion records the stage it happened in and changes
        # none; were it ever to, the flush guard above holds it.
        src = Path(gate.__file__).parent.joinpath("ai_system_contract_service.py").read_text()
        body = src[src.index("def promote("):src.index("def catalogue_change_epochs(")]
        assert "lifecycle_stage_at_promotion = lifecycle_stage" in body
        assert re.search(r"\.lifecycle_stage\s*=", body) is None

    def test_no_raw_sql_writes_a_stage(self):
        # The flush guard sees ORM writes only: no statement may set an AI
        # System's stage behind it.
        root = Path(gate.__file__).resolve().parents[2]
        pattern = re.compile(r"UPDATE\s+resource_groups\b[^;]*\blifecycle_stage\b", re.IGNORECASE | re.DOTALL)
        offenders = []
        for base in (root / "app", root / "enterprise"):
            for path in base.rglob("*.py"):
                if "tests" in path.parts:
                    continue
                if pattern.search(path.read_text(encoding="utf-8")):
                    offenders.append(str(path.relative_to(root)))
        assert offenders == []


# ---------------------------------------------------------------------------
# A lowered floor
# ---------------------------------------------------------------------------


class TestLoweredFloor:
    @pytest.mark.parametrize("lowering", ["gate_exception", "tenant_setting"])
    def test_a_bound_key_presents_a_lowered_floor(self, h, lowering):
        sid = _system(h, f"sys-low-{lowering}")
        _gate_exception(h, sid) if lowering == "gate_exception" else _tenant_setting(h)
        aid = _agent(h, "partner", sid)
        _key(h, "k-bound", group=sid, agent=aid, cidrs=["203.0.113.16/28"], expires_in_days=30)
        req = _identity(h, sid)
        assert req.satisfied, req.detail
        assert req.evidence["lowered_by"] == [lowering]

    def test_a_plain_key_does_not(self, h):
        sid = _system(h, "sys-low-plain")
        _gate_exception(h, sid)
        aid = _agent(h, "partner", sid)
        _key(h, "k-plain", group=sid, agent=aid, expires_in_days=30)
        req = _identity(h, sid)
        assert req.unmet_reasons == [REASON]
        p = req.presentability
        assert p["required"] == "bound_key" and p["lowered_by"] == ["gate_exception"]
        assert p["installation_offers_level"] is True
        (unable,) = p["agents_unable"]
        assert unable["reason"] == "below_level" and unable["reaches"] == "key"
        assert "requires bound_key (lowered by gate exception)" in req.detail

    def test_a_range_wider_than_the_minimum_does_not(self, h):
        sid = _system(h, "sys-low-wide")
        _tenant_setting(h)
        aid = _agent(h, "partner", sid)
        _key(h, "k-wide", group=sid, agent=aid, cidrs=["203.0.113.0/24"], expires_in_days=30)
        assert _identity(h, sid).presentability["agents_unable"][0]["reaches"] == "key"

    def test_a_key_living_past_the_lowered_ceiling_does_not(self, h):
        sid = _system(h, "sys-low-long")
        _gate_exception(h, sid)
        aid = _agent(h, "partner", sid)
        _key(h, "k-long", group=sid, agent=aid, cidrs=["203.0.113.16/28"], expires_in_days=200)
        assert not _identity(h, sid).satisfied

    def test_workload_identity_meets_a_lowered_floor(self, h):
        sid = _system(h, "sys-low-wl")
        _gate_exception(h, sid)
        _agent(h, "agent-ok", sid, idp=_idp(h, "spire"))
        assert _identity(h, sid).satisfied

    def test_a_high_risk_floor_is_never_lowered(self, h):
        sid = _system(h, "sys-low-hr", tier="high")
        _tenant_setting(h)
        aid = _agent(h, "partner", sid)
        _key(h, "k-bound", group=sid, agent=aid, cidrs=["203.0.113.16/28"], expires_in_days=30)
        req = _identity(h, sid)
        assert req.presentability["required"] == "workload_pop"
        assert req.presentability["lowered_by"] == []
        assert req.presentability["installation_offers_level"] is False

    def test_a_lapsed_exception_is_judged_at_workload_again(self, h):
        sid = _system(h, "sys-low-lapsed")
        _gate_exception(h, sid, expires_in_days=-1)
        aid = _agent(h, "partner", sid)
        _key(h, "k-bound", group=sid, agent=aid, cidrs=["203.0.113.16/28"], expires_in_days=30)
        req = _identity(h, sid)
        assert req.presentability["required"] == "workload"
        assert req.presentability["agents_unable"][0]["reaches"] == "bound_key"


# ---------------------------------------------------------------------------
# Mixed agents
# ---------------------------------------------------------------------------


class TestMixedAgents:
    def test_one_agent_that_cannot_present_it_refuses_and_only_it_is_named(self, h):
        sid = _system(h, "sys-mixed")
        _agent(h, "agent-spiffe", sid, idp=_idp(h, "spire"))
        legacy = _agent(h, "agent-legacy", sid)
        _key(h, "k-legacy", group=sid, agent=legacy)
        req = _identity(h, sid)
        assert req.unmet_reasons == [REASON]
        p = req.presentability
        assert p["installation_offers_level"] is True
        assert p["agents_total"] == 2
        assert [a["agent_id"] for a in p["agents_unable"]] == ["agent-legacy"]
        assert p["agents_unable"][0]["reaches"] == "key"
        assert "1 of the system's 2 agent(s) cannot present it: agent-legacy" in req.detail

    def test_an_agent_with_no_credential_is_named_so(self, h):
        sid = _system(h, "sys-nocred")
        _agent(h, "agent-spiffe", sid, idp=_idp(h, "spire"))
        _agent(h, "agent-bare", sid)
        (unable,) = _identity(h, sid).presentability["agents_unable"]
        assert unable["agent_id"] == "agent-bare" and unable["reason"] == "no_credential"

    def test_an_issuer_the_policy_does_not_allow(self, h):
        spire, other = _idp(h, "spire"), _idp(h, "k8s", kind="kubernetes")
        sid = _system(h, "sys-issuers", policy=_policy(allowed_issuers=[spire]))
        _agent(h, "agent-spiffe", sid, idp=spire)
        _agent(h, "agent-k8s", sid, idp=other, subject="system:serviceaccount:loans:screener")
        (unable,) = _identity(h, sid).presentability["agents_unable"]
        assert unable["agent_id"] == "agent-k8s" and unable["reason"] == "issuer_not_allowed"

    @pytest.mark.parametrize("problem", ["disabled", "not_a_workload_issuer", "no_audience"])
    def test_an_issuer_that_authenticates_no_workload(self, h, problem):
        idp = _idp(h, "spire", enabled=problem != "disabled", kind=None if problem == "not_a_workload_issuer" else "spiffe",
                   audiences=() if problem == "no_audience" else ("brutor",))
        sid = _system(h, f"sys-{problem}")
        _agent(h, "agent-x", sid, idp=idp)
        assert _identity(h, sid).presentability["agents_unable"][0]["reason"] == "no_credential"

    def test_an_exchange_only_issuer_needs_the_token_exchange(self, h):
        sid = _system(h, "sys-entra")
        _agent(h, "agent-entra", sid, idp=_idp(h, "entra", kind="entra"), subject="oid-1")
        (unable,) = _identity(h, sid).presentability["agents_unable"]
        assert unable["reason"] == "form_not_offered"
        # A Brutor token from the exchange, bearer or DPoP-bound: neither is
        # offered while the token exchange has no signing key.
        assert unable["forms_not_offered"] == ["brutor_token", "dpop_brutor_token"]
        _signing_key(h)
        assert _identity(h, sid).satisfied

    def test_an_agent_of_a_stricter_group_below_is_judged_there(self, h):
        sid = _system(h, "sys-parent")
        child = _system(h, "rg-strict", parent=sid, ai_system=False, stage=None,
                        policy=_policy(mode="enforce", min_assurance="workload_pop"))
        _agent(h, "agent-top", sid, idp=_idp(h, "spire"))
        _agent(h, "agent-deep", child, idp="spire")
        (unable,) = _identity(h, sid).presentability["agents_unable"]
        assert unable["agent_id"] == "agent-deep"
        assert unable["group_id"] == child and unable["required"] == "workload_pop"
        assert unable["required_differs"] is True

    def test_a_revoked_agent_does_not_count_and_a_suspended_one_does(self, h):
        sid = _system(h, "sys-life")
        _agent(h, "agent-ok", sid, idp=_idp(h, "spire"))
        _agent(h, "agent-gone", sid, revoked=True)
        assert _identity(h, sid).satisfied
        _agent(h, "agent-paused", sid, status="suspended")
        (unable,) = _identity(h, sid).presentability["agents_unable"]
        assert unable["agent_id"] == "agent-paused"

    def test_an_agent_known_by_its_key_alone_counts(self, h):
        sid = _system(h, "sys-keyonly")
        _agent(h, "agent-ok", sid, idp=_idp(h, "spire"))
        stray = _agent(h, "agent-stray", None)
        _key(h, "k-stray", group=sid, agent=stray)
        assert [a["agent_id"] for a in _identity(h, sid).presentability["agents_unable"]] == ["agent-stray"]


# ---------------------------------------------------------------------------
# A system already in service that loses what it needs
# ---------------------------------------------------------------------------


def _items(h, sid):
    s = h.Factory()
    try:
        return [
            (i.state, i.severity, i.occurrence_count, i.evidence)
            for i in s.query(AssuranceInboxItem).filter(AssuranceInboxItem.fingerprint == pp.fingerprint(sid))
            .order_by(AssuranceInboxItem.first_seen_at)
        ]
    finally:
        s.close()


def _sweep(h):
    s = h.Factory()
    try:
        totals = pp.sweep(s)
        s.commit()
        return totals
    finally:
        s.close()


class TestLosingAForm:
    def test_a_form_the_installation_stops_offering_raises_a_finding_and_demotes_nothing(self, h):
        available = {"on": True}
        with _pop_form(available):
            sid = _system(h, "sys-pop", tier="high", stage="deprecated")
            _agent(h, "screener", sid, idp=_idp(h, "spire"))
            # Offered: the high-risk system may go back into service.
            req = _identity(h, sid)
            assert req.satisfied, req.detail
            r = h.client.post(f"/v1/admin/ai-systems/{sid}/lifecycle", json={"to_stage": "active"},
                              headers=h.headers())
            assert r.status_code == 200, r.text
            assert _sweep(h)["raised"] == 0
            assert _items(h, sid) == []

            # The installation stops offering it (a configuration change).
            available["on"] = False
            assert _sweep(h)["raised"] == 1
            ((state, severity, count, evidence),) = _items(h, sid)
            assert (state, severity, count) == ("open", "critical", 1)
            assert evidence["required"] == "workload_pop"
            assert evidence["installation_offers_level"] is False
            # The SPIFFE agent could present the certificate forms and the
            # DPoP-bound token too, none of them offered without a gateway
            # that answers and a signing key.
            assert "test_pop" in evidence["agents_unable"][0]["forms_not_offered"]
            assert evidence["actions"][0]["console"] == f"groups:{sid}:governance:identity"
            assert _stage(h, sid) == "active"

            # A second tick refreshes the same finding.
            _sweep(h)
            ((state, _, count, _),) = _items(h, sid)
            assert (state, count) == ("open", 2)

            # The re-evaluation names the form the installation stopped offering.
            req = _identity(h, sid)
            assert req.unmet_reasons == [REASON]
            assert req.presentability["agents_unable"][0]["reason"] == "form_not_offered"
            assert "test_pop" in req.detail and "which this installation does not offer" in req.detail

            # Offered again: the finding clears itself.
            available["on"] = True
            assert _sweep(h)["cleared"] == 1
            ((state, _, _, _),) = _items(h, sid)
            assert state == "resolved"
            assert _stage(h, sid) == "active"

    def test_an_issuer_disabled_under_a_system_in_service(self, h):
        sid = _system(h, "sys-idp-off", stage="active")
        idp = _idp(h, "spire")
        _agent(h, "screener", sid, idp=idp)
        assert _sweep(h)["raised"] == 0

        def disable(s):
            s.get(IdPServer, idp).enabled = False

        h.seed(disable)
        _sweep(h)
        ((state, severity, _, evidence),) = _items(h, sid)
        assert (state, severity) == ("open", "critical")
        assert evidence["agents_unable"][0]["reason"] == "no_credential"
        assert _stage(h, sid) == "active"

    def test_a_lapsed_exception_under_a_system_in_service(self, h):
        sid = _system(h, "sys-lapse", stage="active")
        _gate_exception(h, sid, expires_in_days=-1)
        aid = _agent(h, "partner", sid)
        _key(h, "k-bound", group=sid, agent=aid, cidrs=["203.0.113.16/28"], expires_in_days=30)
        _sweep(h)
        ((state, _, _, evidence),) = _items(h, sid)
        assert state == "open" and evidence["required"] == "workload"

    def test_a_system_that_leaves_service_has_its_finding_cleared(self, h):
        sid = _system(h, "sys-leaves", tier="high", stage="active")
        _sweep(h)
        assert _items(h, sid)[0][0] == "open"

        def retire(s):
            _load(s, sid).lifecycle_stage = "retired"

        h.seed(retire)
        assert _sweep(h)["cleared"] == 1
        assert _items(h, sid)[0][0] == "resolved"

    def test_the_sweep_rides_the_assurance_tick_under_its_own_lease(self):
        src = Path(gate.__file__).parent.joinpath("ai_system_response", "assurance_scheduler.py").read_text()
        assert "production_presentability.LEASE_NAME" in src
        assert pp.LEASE_NAME == "production_presentability"
