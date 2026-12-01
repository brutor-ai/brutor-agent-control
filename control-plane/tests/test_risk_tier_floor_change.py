# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A write that raises the credential floor of an AI System in production.

Making a group high risk (its EU AI Act tier, or a profile's classification
the shared high-risk rule reads: Korea's `high_impact`), or moving a group
under an AI System in production, raises the floor at once. The write is
applied and answers `identity_floor_change` (the floor before and after, the
credentials refused from now on); an Assurance Inbox item names them. Each
such write takes `?dry_run=true`: the same validation, the same answer, and
nothing written, audited, sealed, notified, invalidated or raised.

The last test enumerates the inputs of the high-risk rule and every write of
them in the Community code, and holds each write path to the dry run.
"""

from __future__ import annotations

import ast
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.api.v1.endpoints.admin import resource_groups as rg_routes
from app.api.v1.endpoints.admin.compliance_registry import create_compliance_registry_router
from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.constants import risk_tier
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.agent_identity import AgentIdentity
from app.database.models.ai_system_compliance_profile import AISystemComplianceProfile
from app.database.models.assurance_inbox import AssuranceInboxItem
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.seed_compliance_frameworks import seed_compliance_frameworks
from app.services.usage_limit_enforcer import UsageLimitEnforcer
from tests.compliance_offered import offer
from tests.pop_admin_harness import harness_fixture, unique

GROUPS = "/v1/admin/resource-groups"
PROFILE = "/v1/admin/compliance/ai-systems/{}/profile"


class _Enforcer(UsageLimitEnforcer):
    invalidated: list = []

    def __init__(self):
        super().__init__(logger=BrutorLogger("test-floor-enforcer"))

    def invalidate_group(self, tenant_id, group_id):
        _Enforcer.invalidated.append((tenant_id, group_id))


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-floor")
    for harness in harness_fixture(
        "p5_t4_floor",
        extra=lambda: (create_resource_groups_router(_Enforcer(), log), create_compliance_registry_router(log)),
    ):
        harness.seed(seed_compliance_frameworks)
        yield harness


@pytest.fixture(autouse=True)
def _offered(monkeypatch):
    offer(monkeypatch, "korea")


@pytest.fixture
def seals(monkeypatch):
    calls = []

    def fake_seal(tenant_id, records, **_kw):
        calls.append(tenant_id)
        return {"sealed": [{"record_id": f"{len(calls):064x}", "log_id": "l", "seq": len(calls)}]}

    monkeypatch.setattr("app.services.evidence.core_client.seal", fake_seal)
    return calls


@pytest.fixture
def notified(monkeypatch):
    events = []

    async def record(request, resource_type, tenant_id, resource_id, action="update"):
        events.append((resource_type, tenant_id, resource_id, action))
        return True

    monkeypatch.setattr(rg_routes, "invalidate_proxy_cache", record)
    from app.api.v1.endpoints.admin import compliance_registry

    monkeypatch.setattr(compliance_registry, "invalidate_proxy_cache", record)
    _Enforcer.invalidated.clear()
    return events


def _group(h, *, stage=None, parent=None, ai_system=False, tier=None):
    gid = f"g-{unique()}"
    h.seed(lambda s: s.add(ResourceGroup(
        id=gid, tenant_id="t1", name=gid, parent_group_id=parent, hierarchy_level=0 if parent is None else 1,
        inherit_resources=True, is_active=True, is_system=False,
        group_type=GroupType.AI_SYSTEM if ai_system else GroupType.TEAM, system_kind="agent" if ai_system else None,
        lifecycle_stage=stage, eu_ai_act_risk_tier=tier)))
    return gid


def _call(h, group, *, kind="workload_token", level="workload", days_ago=1.0, binding="any"):
    aid = f"agent-{unique()}"
    ref = f"token:idp-1:spiffe://td.example/{aid}"

    def fn(s):
        s.add(AgentIdentity(id=aid, tenant_id="t1", name=aid, credential_binding=binding))
        s.flush()
        s.add(ProxyLog(
            id=str(uuid.uuid4()), tenant_id="t1", timestamp=datetime.now(timezone.utc) - timedelta(days=days_ago),
            proxy_type="llm", request_id=str(uuid.uuid4()), end_user_session_id="sess", http_method="POST",
            endpoint="/v1/chat/completions", success=True, resource_group_id=group, credential_kind=kind,
            credential_assurance=level, credential_ref=ref, credential_policy_outcome="met", actor_agent_id=aid))

    h.seed(fn)
    return ref


def _row(h, gid):
    s = h.Factory()
    try:
        g = s.get(ResourceGroup, gid)
        return g.eu_ai_act_risk_tier, g.parent_group_id
    finally:
        s.close()


def _count(h, model, *criteria):
    s = h.Factory()
    try:
        return s.query(model).filter(*criteria).count()
    finally:
        s.close()


def _items(h, sid):
    return _count(h, AssuranceInboxItem, AssuranceInboxItem.fingerprint == f"identity:floor_raised:{sid}")


def _audits(h):
    return _count(h, TenantAdminAuditLog, TenantAdminAuditLog.tenant_id == "t1")


class TestTheRiskTier:
    def test_a_group_made_high_risk_under_a_system_in_production(self, h, notified):
        sid = _group(h, stage="active", ai_system=True)
        team = _group(h, parent=sid)
        ref = _call(h, team)
        outside = _call(h, sid)
        r = h.client.patch(f"{GROUPS}/{team}", json={"eu_ai_act_risk_tier": "high"}, headers=h.headers())
        assert r.status_code == 200, r.text
        [change] = r.json()["identity_floor_change"]
        assert (change["ai_system_id"], change["min_assurance_before"], change["min_assurance_after"]) == (
            sid, "workload", "workload_pop")
        assert change["total"] == 1
        [row] = change["credentials_refused_from_now"]
        assert (row["credential_ref"], row["kind"], row["assurance"], row["calls"]) == (ref, "workload_token",
                                                                                       "workload", 1)
        assert outside not in str(change)
        assert "identity_floor_changes" not in r.json()
        assert _items(h, sid) == 1
        assert _row(h, team)[0] == "high"
        assert ("resource_group", "t1", team, "update") in notified

    @pytest.mark.parametrize("tier", ["high", "unacceptable"])
    def test_the_system_itself(self, h, notified, tier):
        sid = _group(h, stage="deprecated", ai_system=True)
        _call(h, sid)
        [change] = h.client.patch(f"{GROUPS}/{sid}", json={"eu_ai_act_risk_tier": tier},
                                  headers=h.headers()).json()["identity_floor_change"]
        assert change["min_assurance_after"] == "workload_pop" and change["total"] == 1

    def test_a_system_not_in_production_raises_nothing(self, h, notified):
        sid = _group(h, stage="approved", ai_system=True)
        _call(h, sid)
        body = h.client.patch(f"{GROUPS}/{sid}", json={"eu_ai_act_risk_tier": "high"}, headers=h.headers()).json()
        assert body["identity_floor_change"] == []
        assert _items(h, sid) == 0

    def test_a_rise_with_no_live_credential_raises_no_item(self, h, notified):
        sid = _group(h, stage="active", ai_system=True)
        _call(h, sid, binding="pop")  # that agent can no longer authenticate below workload_pop
        [change] = h.client.patch(f"{GROUPS}/{sid}", json={"eu_ai_act_risk_tier": "high"},
                                  headers=h.headers()).json()["identity_floor_change"]
        assert change["total"] == 0 and change["credentials_refused_from_now"] == []
        assert _items(h, sid) == 0

    def test_a_lowered_tier_raises_nothing(self, h, notified):
        sid = _group(h, stage="active", ai_system=True, tier="high")
        body = h.client.patch(f"{GROUPS}/{sid}", json={"eu_ai_act_risk_tier": "minimal"}, headers=h.headers()).json()
        assert body["identity_floor_change"] == []


class TestSeveralSystems:
    def test_a_parent_made_high_risk_raises_every_system_below_it_own_first(self, h, notified):
        top = _group(h, stage="active", ai_system=True)
        nested_a = _group(h, stage="active", ai_system=True, parent=top)
        nested_b = _group(h, stage="deprecated", ai_system=True, parent=top)
        not_in_production = _group(h, stage="approved", ai_system=True, parent=top)
        for gid in (top, nested_a, nested_b, not_in_production):
            _call(h, gid)
        r = h.client.patch(f"{GROUPS}/{top}", json={"eu_ai_act_risk_tier": "high"}, headers=h.headers())
        assert r.status_code == 200, r.text
        changes = r.json()["identity_floor_change"]
        assert changes[0]["ai_system_id"] == top
        assert {c["ai_system_id"] for c in changes} == {top, nested_a, nested_b}
        assert all(c["min_assurance_after"] == "workload_pop" and c["total"] == 1 for c in changes)
        for sid in (top, nested_a, nested_b):
            assert _items(h, sid) == 1
        assert _items(h, not_in_production) == 0

    def test_the_dry_run_lists_the_same_systems(self, h, notified):
        top = _group(h, stage="active", ai_system=True)
        nested = _group(h, stage="active", ai_system=True, parent=top)
        _call(h, nested)
        preview = h.client.patch(f"{GROUPS}/{top}?dry_run=true", json={"eu_ai_act_risk_tier": "high"},
                                 headers=h.headers()).json()["identity_floor_change"]
        assert [c["ai_system_id"] for c in preview] == [top, nested]
        assert [c["total"] for c in preview] == [0, 1]
        assert _items(h, nested) == 0


class TestAMove:
    def test_a_group_moved_under_a_system_in_production(self, h, notified):
        sid = _group(h, stage="active", ai_system=True)
        loose = _group(h)
        ref = _call(h, loose, kind="api_key", level="key")
        # An API key's call counts while the key is live: give it one.
        from app.database.models.api_key import APIKey

        kid = f"key-{unique()}"

        def fn(s):
            s.add(APIKey(id=kid, tenant_id="t1", name=kid, key_hash=uuid.uuid4().hex, key_prefix="sk_x", scope="global"))
            s.query(ProxyLog).filter(ProxyLog.credential_ref == ref).update(
                {ProxyLog.api_key_id: kid, ProxyLog.actor_agent_id: None}, synchronize_session=False)

        h.seed(fn)
        r = h.client.patch(f"{GROUPS}/{loose}", json={"parent_group_id": sid}, headers=h.headers())
        assert r.status_code == 200, r.text
        [change] = r.json()["identity_floor_change"]
        assert (change["ai_system_id"], change["min_assurance_before"], change["min_assurance_after"]) == (
            sid, "key", "workload")
        assert change["credentials_refused_from_now"][0]["credential_ref"] == ref

    def test_a_move_under_a_high_risk_system(self, h, notified):
        sid = _group(h, stage="active", ai_system=True, tier="high")
        team = _group(h, parent=_group(h, stage="active", ai_system=True))
        _call(h, team)
        [change] = h.client.patch(f"{GROUPS}/{team}", json={"parent_group_id": sid},
                                  headers=h.headers()).json()["identity_floor_change"]
        assert (change["ai_system_id"], change["min_assurance_after"]) == (sid, "workload_pop")


class TestTheDryRun:
    def test_the_same_answer_and_nothing_else(self, h, notified):
        sid = _group(h, stage="active", ai_system=True)
        team = _group(h, parent=sid)
        _call(h, team)
        audits = _audits(h)
        r = h.client.patch(f"{GROUPS}/{team}?dry_run=true", json={"eu_ai_act_risk_tier": "high", "name": "renamed"},
                           headers=h.headers())
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["dry_run"] is True and set(body) == {"identity_floor_change", "dry_run"}
        preview = body["identity_floor_change"]
        assert [c["total"] for c in preview] == [1]
        assert _row(h, team) == (None, sid)
        assert _audits(h) == audits and _items(h, sid) == 0
        assert notified == [] and _Enforcer.invalidated == []
        real = h.client.patch(f"{GROUPS}/{team}", json={"eu_ai_act_risk_tier": "high", "name": "renamed"},
                              headers=h.headers()).json()["identity_floor_change"]
        assert real == preview

    def test_a_move_dry_run(self, h, notified):
        sid = _group(h, stage="active", ai_system=True)
        loose = _group(h)
        body = h.client.patch(f"{GROUPS}/{loose}?dry_run=true", json={"parent_group_id": sid},
                              headers=h.headers()).json()
        assert body["dry_run"] is True and _row(h, loose) == (None, None)

    def test_a_dry_run_is_validated_as_the_update(self, h, notified):
        team = _group(h)
        r = h.client.patch(f"{GROUPS}/{team}?dry_run=true", json={"parent_group_id": "g-nowhere"}, headers=h.headers())
        assert r.status_code == 404
        r = h.client.patch(f"{GROUPS}/{team}?dry_run=true", json={"eu_ai_act_risk_tier": "extreme"}, headers=h.headers())
        assert r.status_code == 422

    def test_a_dry_run_that_raises_nothing_answers_null(self, h, notified):
        team = _group(h)
        body = h.client.patch(f"{GROUPS}/{team}?dry_run=true", json={"name": "n"}, headers=h.headers()).json()
        assert body == {"identity_floor_change": [], "dry_run": True}

    def test_another_tenant_cannot_preview(self, h, notified):
        team = _group(h)
        assert h.client.patch(f"{GROUPS}/{team}?dry_run=true", json={"name": "n"},
                              headers=h.headers("t2")).status_code == 404


class TestTheProfile:
    def _put(self, h, sid, frameworks, dry_run=False):
        url = PROFILE.format(sid) + ("?dry_run=true" if dry_run else "")
        return h.client.put(url, json={"core": {}, "frameworks": frameworks}, headers=h.headers())

    def test_the_eu_tier_written_through(self, h, seals, notified):
        sid = _group(h, stage="active", ai_system=True)
        _call(h, sid)
        r = self._put(h, sid, {"eu-ai-act": {"risk_tier": "high"}})
        assert r.status_code == 200, r.text
        [change] = r.json()["identity_floor_change"]
        assert (change["ai_system_id"], change["min_assurance_after"], change["total"]) == (sid, "workload_pop", 1)
        assert _items(h, sid) == 1 and _row(h, sid)[0] == "high"

    def test_koreas_high_impact_classification(self, h, seals, notified):
        sid = _group(h, stage="active", ai_system=True)
        _call(h, sid)
        r = self._put(h, sid, {"korea": {"classification": "high_impact"}})
        assert r.status_code == 200, r.text
        assert [c["min_assurance_after"] for c in r.json()["identity_floor_change"]] == ["workload_pop"]

    @pytest.mark.parametrize("frameworks", [{"eu-ai-act": {"risk_tier": "high"}},
                                            {"korea": {"classification": "high_impact"}}])
    def test_the_dry_run(self, h, seals, notified, frameworks):
        sid = _group(h, stage="active", ai_system=True)
        _call(h, sid)
        audits = _audits(h)
        r = self._put(h, sid, frameworks, dry_run=True)
        assert r.status_code == 200, r.text
        assert r.json()["dry_run"] is True and [c["total"] for c in r.json()["identity_floor_change"]] == [1]
        assert _count(h, AISystemComplianceProfile, AISystemComplianceProfile.ai_system_id == sid) == 0
        assert _row(h, sid)[0] is None
        assert seals == [] and notified == [] and _audits(h) == audits and _items(h, sid) == 0

    def test_the_dry_run_is_validated_as_a_save(self, h, seals, notified):
        sid = _group(h, stage="active", ai_system=True)
        assert self._put(h, sid, {"eu-ai-act": {"risk_tier": "extreme"}}, dry_run=True).status_code == 422
        assert self._put(h, sid, {"nowhere": {}}, dry_run=True).status_code == 422

    def test_a_declaration_that_raises_nothing(self, h, seals, notified):
        sid = _group(h, stage="active", ai_system=True)
        body = self._put(h, sid, {"eu-ai-act": {"risk_tier": "limited"}}).json()
        assert body["identity_floor_change"] == [] and body["sealed"] is True


# ---------------------------------------------------------------------------
# Every input of the high-risk rule, every write of it
# ---------------------------------------------------------------------------

#: The inputs the shared high-risk rule reads (`app/constants/risk_tier.py`)
#: and the chain the floor is resolved over, as the attributes their writes
#: assign.
INPUTS = {
    "eu_ai_act_risk_tier": "the EU AI Act tier (resource_groups.eu_ai_act_risk_tier)",
    "frameworks": "the profile's framework blocks (Korea's classification and every other HIGH_RISK_CLASSIFICATIONS)",
    "parent_group_id": "the chain a group's floor is resolved over",
}

#: Every function that assigns one of them to a stored row, and the write
#: path (with its dry run) it serves.
WRITERS = {
    ("app/api/v1/endpoints/admin/resource_groups.py", "update_resource_group"): ("PATCH", "/v1/admin/resource-groups/{group_id}"),
    ("app/services/compliance/profile.py", "stage"): ("PUT", "/v1/admin/compliance/ai-systems/{ai_system_id}/profile"),
}

#: The Enterprise Edition's writers: Policy-as-Code sets a resource group's
#: EU AI Act tier from a bundle. Its plan (`POST .../dry-run`, the preview in
#: a rolled-back savepoint) and its apply answer the floor change.
ENTERPRISE_WRITERS = {
    ("enterprise/brutor_enterprise/policy_as_code/services/policy/policy_engine.py", "_apply_resource_group"),
    ("enterprise/brutor_enterprise/policy_as_code/services/policy/policy_engine.py", "_floor_change_preview"),
}


def _assignments(root: Path):
    """(file, innermost function, attribute) of every assignment of an input
    to an attribute (a stored row's column)."""
    def walk(node, function):
        for child in ast.iter_child_nodes(node):
            inner = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else function
            targets = child.targets if isinstance(child, ast.Assign) else (
                [child.target] if isinstance(child, (ast.AugAssign, ast.AnnAssign)) else [])
            for target in targets:
                if isinstance(target, ast.Attribute) and target.attr in INPUTS:
                    yield inner, target.attr
            yield from walk(child, inner)

    base = root.parent if root.name == "app" else root.parent.parent
    for path in sorted(root.rglob("*.py")):
        if "tests" in path.parts:
            continue
        for function, attr in walk(ast.parse(path.read_text(encoding="utf-8")), None):
            yield str(path.relative_to(base)), function, attr


def test_the_inputs_are_the_rules():
    assert risk_tier.HIGH_RISK_TIERS == ("high", "unacceptable")
    assert dict(risk_tier.HIGH_RISK_CLASSIFICATIONS) == {"korea": ("classification", ("high_impact",))}


def test_every_write_of_an_input_supports_the_dry_run():
    from tests.admin_route_walk import admin_routes
    from tests.app_factory import create_app

    root = Path(__file__).resolve().parents[1] / "app"
    found = {(path, fn) for path, fn, _attr in _assignments(root)}
    assert found == set(WRITERS), (
        "A function writes an input of the high-risk rule (" + ", ".join(INPUTS) + "): its write path must "
        "answer identity_floor_change and take ?dry_run=true, and be listed here: " + str(sorted(found - set(WRITERS)))
    )
    routes = {(method, path): route for method, path, route in admin_routes(create_app())}
    for method, path in WRITERS.values():
        route = routes[(method, path)]
        assert "dry_run" in {p.name for p in route.dependant.query_params}, (method, path)


def test_every_enterprise_write_of_an_input_answers_the_floor_change():
    root = Path(__file__).resolve().parents[1] / "enterprise" / "brutor_enterprise"
    if not root.is_dir():
        pytest.skip("the Enterprise Edition is not here")
    found = {(path, fn) for path, fn, _attr in _assignments(root)}
    assert found == ENTERPRISE_WRITERS, sorted(found ^ ENTERPRISE_WRITERS)
    from brutor_enterprise.policy_as_code.models.policy import ApplyResult, DryRunResult

    assert "identity_floor_change" in DryRunResult.model_fields and "identity_floor_change" in ApplyResult.model_fields
