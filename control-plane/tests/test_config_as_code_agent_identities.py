# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `AgentIdentity` kind over the Declarative Configuration API
(`/v1/admin/config`):

* the round trip (plan, apply, the second apply empty, export then plan
  empty): memberships of AI Systems and groups, the credential binding with
  its issuer and owner by name, grants as a set keyed by action type and
  target, the release declaration (versions and builds as sets, with the
  approval history), names and never ids in an export;
* the apply order (after the AI Systems and groups it is a member of);
* one write path: the admin API and the configuration path write the same
  rows (an identity made with the admin API is adopted unchanged; both audit
  alike), and the admin API takes `approved_builds`;
* the plan refuses what a save refuses: an mtls or pop binding while a live
  API key is bound, claims a preset or binding refuses, pinned registered
  claims, more than 20 claims, unknown constraint keys, an Enterprise action
  type, bad versions and builds, a taken subject, dangling and cross-tenant
  references, duplicates in a set;
* what files do not manage stays (a built-in group's membership, a revoked
  status), shown under `unmanaged`;
* a prune is a tombstone delete with its counts in the plan, refused while a
  run of the identity is in flight;
* the contract closure carries the approved builds, and a change to them is
  a contract change (widened or narrowed);
* the permissions per change.

With `BRUTOR_PG_TESTS=1` the module runs on an empty Postgres database.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from app.api.v1.endpoints.admin.agent_identities import create_agent_identities_router
from app.api.v1.endpoints.admin.config import create_config_router
from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.agent_identity import AgentGrant, AgentIdentity, ResourceGroupAgentMember
from app.database.models.agent_identity_approval_history import AgentIdentityApprovalHistory
from app.database.models.agent_skill import AgentSkill
from app.database.models.api_key import APIKey
from app.database.models.end_user import EndUser
from app.database.models.mcp_server import MCPServer
from app.database.models.idp_server import IdPServer
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import ResourceGroup
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/config"
API = "/v1/admin/agent-identities"
BUILD_A = "sha256:" + "a" * 64
BUILD_B = "sha256:" + "b" * 64
_n = {"i": 0}


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-config-agent-identities")
    for url in throwaway_pg_database("config_as_code_f21e_ai"):
        harness = build_admin_harness([
            create_config_router(log),
            create_resource_groups_router(MagicMock(), log),
            create_agent_identities_router(log),
        ], database_url=url)

        def seed(s):
            for tenant in ("t1", "t2"):
                s.add(IdPServer(id=f"idp-{tenant}", tenant_id=tenant, name="corp-oidc", type="oidc_discoverable",
                                issuer=f"https://idp.{tenant}.example", enabled=True))
                s.add(EndUser(tenant_id=tenant, username=f"owner-{tenant}", email=f"owner@{tenant}.example",
                              password_hash="!unusable"))
            s.add(ResourceGroup(id="rg-t2-ops", tenant_id="t2", name="t2-ops"))
            # The MCP servers the grants name, by name; the apply stores their ids.
            for server in ("payments", "srv"):
                s.add(MCPServer(id=f"mcp-{server}-t1", tenant_id="t1", name=server, base_url="https://mcp.example.com"))
            # The skill a skill_exec grant names, by name.
            s.add(AgentSkill(id="skill-refunds-t1", tenant_id="t1", name="refunds", version="1.0.0", description="d",
                             skill_md_content="# r", skill_md_hash="h", status="draft"))

        harness.seed(seed)
        yield harness
        harness.close()


def _stack() -> str:
    _n["i"] += 1
    return f"f21e-ai-{_n['i']}"


def _doc(kind: str, name: str, spec: dict) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": kind, "metadata": {"name": name}, "spec": spec}


def _system(name: str) -> dict:
    return _doc("AISystem", name, {"systemKind": "agent"})


def _group(name: str) -> dict:
    return _doc("ResourceGroup", name, {"groupType": "team"})


def _agent(name: str, **spec) -> dict:
    return _doc("AgentIdentity", name, spec)


def _post(h, what, docs, stack, headers=None, **extra):
    return h.client.post(f"{BASE}/{what}", json={"documents": docs, "stack": stack, **extra},
                         headers=headers or h.headers("t1"))


def _plan(h, docs, stack, **kw):
    return _post(h, "plan", docs, stack, **kw)


def _apply(h, docs, stack, **kw):
    return _post(h, "apply", docs, stack, **kw)


def _ok(r):
    assert r.status_code == 200, r.text
    return r.json()


def _actions(plan: dict) -> dict:
    return {f"{r['kind']}/{r['name']}": r["action"] for r in plan["resources"]}


def _problems(r) -> list:
    return [(p["document"], p["path"], p["code"]) for p in r.json()["detail"]["problems"]]


def _export(h, *kinds, stack=None):
    params = [("kind", k) for k in kinds] + ([("stack", stack)] if stack else [])
    return _ok(h.client.get(f"{BASE}/export", params=params, headers=h.headers("t1")))["documents"]


def _identity(h, name, tenant="t1"):
    with h.Factory() as s:
        row = s.query(AgentIdentity).filter_by(tenant_id=tenant, name=name, deleted_at=None).first()
        if row is not None:
            s.expunge(row)
        return row


def _grants(h, agent_id):
    with h.Factory() as s:
        return sorted((g.action_type, g.target, g.effect, json.dumps(g.constraints, sort_keys=True))
                      for g in s.query(AgentGrant).filter_by(agent_id=agent_id).all())


def _members(h, agent_id):
    with h.Factory() as s:
        names = dict(s.query(ResourceGroup.id, ResourceGroup.name).all())
        return sorted((names[m.group_id], m.role) for m in s.query(ResourceGroupAgentMember).filter_by(agent_id=agent_id))


FULL = dict(
    credential={"binding": "token", "issuerRef": {"name": "corp-oidc"}, "subject": "refund-bot",
                "requiredClaims": {"azp": "refund-bot"}},
    grants=[{"actionType": "mcp_tool", "target": "payments/issue_refund", "effect": "approval_required"},
            {"actionType": "llm_call", "target": "*", "effect": "allow"},
            {"actionType": "skill_exec", "target": "refunds", "effect": "deny",
             "expiresAt": "2030-01-01T00:00:00+00:00"}],
    implementationName="Refund-Bot",
    approvedVersions=["2.4.*", "2.3.1", "2.4.*"],
    approvedBuilds=[BUILD_B, BUILD_A],
    requireRelease=True,
    defaultDeny=True,
    enforcementMode="dry_run",
    expiresAt="2031-06-30T12:00:00Z",
    owner={"userRef": {"name": "owner-t1"}, "label": "Payments team"},
)


# ── The round trip ──────────────────────────────────────────────────────────


class TestRoundTrip:
    def test_plan_apply_idempotent_export_and_order(self, h):
        stack = _stack()
        system, team, bot = f"refunds-{stack}", f"support-{stack}", f"bot-{stack}"
        docs = [_agent(bot, memberOf=[{"groupRef": {"name": team}}, {"systemRef": {"name": system}, "role": "worker"}],
                       **FULL), _system(system), _group(team)]
        plan = _ok(_plan(h, docs, stack))
        kinds = [r["kind"] for r in plan["resources"]]
        assert kinds.index("AgentIdentity") > kinds.index("AISystem") and kinds.index("AgentIdentity") > kinds.index("ResourceGroup")
        _ok(_apply(h, docs, stack))
        row = _identity(h, bot)
        assert (row.idp_server_id, row.idp_subject, row.credential_binding, row.required_claims) == (
            "idp-t1", "refund-bot", "token", {"azp": "refund-bot"})
        assert (row.implementation_name, row.approved_versions, row.approved_builds, row.require_release) == (
            "refund-bot", ["2.3.1", "2.4.*"], [BUILD_A, BUILD_B], True)
        assert (row.enforcement_mode, row.owner_label, row.source, row.status) == ("dry_run", "Payments team", "manual", "active")
        assert _members(h, row.id) == [(system, "worker"), (team, None)]
        assert [g[:3] for g in _grants(h, row.id)] == [("llm_call", "*", "allow"),
                                                       ("mcp_tool", "mcp-payments-t1/issue_refund", "approval_required"),
                                                       ("skill_exec", "refunds", "deny")]
        assert _apply(h, docs, stack).json()["committed"] is False
        exported = _export(h, "AgentIdentity", stack=stack)
        (doc,) = exported
        assert doc["spec"]["credential"]["issuerRef"] == {"name": "corp-oidc"}
        assert doc["spec"]["owner"] == {"userRef": {"name": "owner-t1"}, "label": "Payments team"}
        assert doc["spec"]["memberOf"] == [{"groupRef": {"name": team}}, {"systemRef": {"name": system}, "role": "worker"}]
        assert doc["spec"]["approvedBuilds"] == [BUILD_A, BUILD_B]
        assert doc["spec"]["expiresAt"] == "2031-06-30T12:00:00Z"
        text = json.dumps(exported)
        assert row.id not in text and "idp-t1" not in text and "mcp-payments-t1" not in text
        replan = _ok(_plan(h, exported + [_system(system), _group(team)], stack))
        assert set(_actions(replan).values()) == {"noop"}, replan["resources"]

    def test_sets_change_in_place_and_what_is_left_out_goes(self, h):
        stack = _stack()
        system, other, bot = f"sys-{stack}", f"other-{stack}", f"bot-{stack}"
        base = [_system(system), _system(other)]
        docs = base + [_agent(bot, memberOf=[{"systemRef": {"name": system}}],
                              grants=[{"actionType": "llm_call", "target": "*", "effect": "allow"},
                                      {"actionType": "mcp_tool", "target": "srv/a", "effect": "allow"}])]
        _ok(_apply(h, docs, stack))
        row = _identity(h, bot)
        with h.Factory() as s:
            before = {g.target: (g.id, g.revision) for g in s.query(AgentGrant).filter_by(agent_id=row.id)}
        docs = base + [_agent(bot, memberOf=[{"systemRef": {"name": system}, "role": "lead"},
                                             {"systemRef": {"name": other}}],
                              grants=[{"actionType": "llm_call", "target": "*", "effect": "deny"}])]
        _ok(_apply(h, docs, stack))
        assert _members(h, row.id) == [(other, None), (system, "lead")]
        with h.Factory() as s:
            after = {g.target: (g.id, g.revision, g.effect) for g in s.query(AgentGrant).filter_by(agent_id=row.id)}
        # Changed in place (same grant, a new revision), the one left out removed.
        assert after == {"*": (before["*"][0], before["*"][1] + 1, "deny")}
        assert _apply(h, docs, stack).json()["committed"] is False

    def test_versions_and_builds_keep_the_approval_history(self, h):
        stack = _stack()
        bot = f"bot-{stack}"
        _ok(_apply(h, [_agent(bot, approvedVersions=["1.0.0"])], stack))
        _ok(_apply(h, [_agent(bot, approvedVersions=["1.0.0"], approvedBuilds=[BUILD_A])], stack))
        row = _identity(h, bot)
        with h.Factory() as s:
            periods = [(p.approved_versions, p.approved_builds, p.valid_to is None)
                       for p in s.query(AgentIdentityApprovalHistory).filter_by(agent_id=row.id)
                       .order_by(AgentIdentityApprovalHistory.valid_from)]
        assert periods[-1] == (["1.0.0"], [BUILD_A], True) and len(periods) == 2

    def test_enabled_false_is_stated_and_kept(self, h):
        stack = _stack()
        bot = f"bot-{stack}"
        _ok(_apply(h, [_agent(bot, enabled=False)], stack))
        assert _identity(h, bot).enabled is False
        assert _apply(h, [_agent(bot, enabled=False)], stack).json()["committed"] is False


# ── One write path ──────────────────────────────────────────────────────────


class TestOneWritePath:
    def test_an_identity_made_with_the_admin_api_is_adopted_unchanged(self, h):
        stack = _stack()
        bot = f"api-{stack}"
        r = h.client.post(API, json={"name": bot, "credential_binding": "token", "idp_server_id": "idp-t1",
                                     "idp_subject": bot, "approved_versions": ["3.*"], "approved_builds": [BUILD_A],
                                     "owner_label": "Ops"}, headers=h.headers("t1"))
        assert r.status_code == 201, r.text
        assert r.json()["approved_builds"] == [BUILD_A]
        aid = r.json()["id"]
        assert h.client.post(f"{API}/{aid}/grants", json={"action_type": "llm_call", "effect": "allow"},
                             headers=h.headers("t1")).status_code == 201
        doc = _agent(bot, credential={"binding": "token", "issuerRef": {"name": "corp-oidc"}, "subject": bot},
                     grants=[{"actionType": "llm_call", "target": "*", "effect": "allow"}],
                     approvedVersions=["3.*"], approvedBuilds=[BUILD_A], owner={"label": "Ops"})
        plan = _ok(_plan(h, [doc], stack, adopt=True))
        assert _actions(plan) == {f"AgentIdentity/{bot}": "adopt"} and plan["resources"][0]["changes"] == []
        _ok(_apply(h, [doc], stack, adopt=True))

    def test_both_paths_audit_alike(self, h):
        stack = _stack()
        bot = f"aud-{stack}"
        _ok(_apply(h, [_agent(bot, grants=[{"actionType": "llm_call", "target": "*", "effect": "allow"}])], stack))
        with h.Factory() as s:
            actions = {r.action for r in s.query(TenantAdminAuditLog).filter_by(tenant_id="t1").all()}
        assert {"agent_identity_create", "agent_grant_create"} <= actions

    def test_the_admin_api_patches_and_validates_approved_builds(self, h):
        bot = f"patch-{_stack()}"
        aid = h.client.post(API, json={"name": bot}, headers=h.headers("t1")).json()["id"]
        r = h.client.patch(f"{API}/{aid}", json={"approved_builds": [BUILD_B, BUILD_A, BUILD_A]}, headers=h.headers("t1"))
        assert r.status_code == 200 and r.json()["approved_builds"] == [BUILD_A, BUILD_B]
        # null is "not sent"; [] clears.
        assert h.client.patch(f"{API}/{aid}", json={"approved_builds": None},
                              headers=h.headers("t1")).json()["approved_builds"] == [BUILD_A, BUILD_B]
        assert h.client.patch(f"{API}/{aid}", json={"approved_builds": []},
                              headers=h.headers("t1")).json()["approved_builds"] == []
        for bad in (["sha256:" + "A" * 64], ["md5:abc"], ["sha256:" + "a" * 63], [f"sha256:{i:064x}" for i in range(65)]):
            r = h.client.patch(f"{API}/{aid}", json={"approved_builds": bad}, headers=h.headers("t1"))
            assert r.status_code == 422, (bad[:1], r.text)


# ── The plan refuses what a save refuses ────────────────────────────────────


class TestRefusals:
    def _refused(self, h, doc, path, code, stack=None):
        r = _plan(h, [doc] if isinstance(doc, dict) else doc, stack or _stack())
        assert r.status_code in (409, 422), r.text
        assert (f"AgentIdentity/{doc['metadata']['name'] if isinstance(doc, dict) else doc[-1]['metadata']['name']}",
                path, code) in _problems(r), _problems(r)

    def test_a_binding_an_api_key_cannot_satisfy_while_a_key_is_live(self, h):
        stack = _stack()
        bot = f"key-{stack}"
        _ok(_apply(h, [_agent(bot)], stack))
        with h.Factory() as s:
            s.add(APIKey(id=f"key-{stack}", tenant_id="t1", name=f"k-{stack}", key_hash=f"h-{stack}",
                         key_prefix="bk_", agent_id=_identity(h, bot).id))
            s.commit()
        for binding in ("pop", "mtls"):
            r = _plan(h, [_agent(bot, credential={"binding": binding})], stack)
            assert r.status_code in (409, 422)
        r = _plan(h, [_agent(bot, credential={"binding": "pop"})], stack)
        assert (f"AgentIdentity/{bot}", "spec.credential", "credential_binding_refuses_api_key") in _problems(r)

    def test_claims_the_checks_refuse(self, h):
        bot = f"claims-{_stack()}"
        # The claim set's own check, at the claim it refuses.
        r = _plan(h, [_agent(bot, credential={"requiredClaims": {"iss": "x"}})], _stack())
        assert r.status_code == 422 and _problems(r)[0][1:] == ("spec.credential.requiredClaims.iss",
                                                                "required_claims_invalid")
        r = _plan(h, [_agent(bot, credential={"requiredClaims": {f"c{i}": "v" for i in range(21)}})], _stack())
        assert r.status_code == 422 and _problems(r)[0][1:] == ("spec.credential.requiredClaims",
                                                                "required_claims_invalid")
        r = _plan(h, [_agent(bot, credential={"requiredClaims": {"run_attempt": 1.0}})], _stack())
        assert r.status_code == 422 and _problems(r)[0][1] == "spec.credential.requiredClaims.run_attempt"
        # mtls with pinned claims, and without a SPIFFE issuer with a trust bundle.
        r = _plan(h, [_agent(bot, credential={"binding": "mtls", "issuerRef": {"name": "corp-oidc"}})], _stack())
        assert r.status_code == 422 and _problems(r)[0][2] == "credential_binding_unavailable"

    def test_grants_the_checks_refuse(self, h):
        bot = f"grants-{_stack()}"
        r = _plan(h, [_agent(bot, grants=[{"actionType": "mcp_tool", "target": "srv/x", "effect": "allow",
                                           "constraints": {"noSuchKey": 1}}])], _stack())
        assert r.status_code == 422 and _problems(r)[0][1] == "spec.grants[0].constraints.noSuchKey"
        # Only the Community action types; a second grant of one key.
        r = _plan(h, [_agent(bot, grants=[{"actionType": "kb_query", "target": "*", "effect": "allow"}])], _stack())
        assert r.status_code == 422
        r = _plan(h, [_agent(bot, grants=[{"actionType": "llm_call", "effect": "allow"},
                                          {"actionType": "llm_call", "target": "*", "effect": "deny"}])], _stack())
        assert r.status_code == 422 and (f"AgentIdentity/{bot}", "spec.grants[1]", "invalid") in _problems(r)

    def test_a_grants_constraints_are_camel_case_and_round_trip(self, h):
        stack = _stack()
        bot = f"constrained-{stack}"
        constraints = {"denyToolRisk": ["destructive"], "rate": {"max": 20, "window": "day"},
                       "timeWindow": {"days": [1, 2, 3], "start": "08:00", "end": "18:00"}, "maxDelegationDepth": 2}
        docs = [_agent(bot, grants=[{"actionType": "mcp_tool", "target": "payments/issue_refund", "effect": "allow",
                                     "constraints": constraints}])]
        assert _apply(h, docs, stack).status_code == 200
        (grant,) = _grants(h, _identity(h, bot).id)
        assert json.loads(grant[3]) == {"deny_tool_risk": ["destructive"], "rate": {"max": 20, "window": "day"},
                                        "time_window": {"days": [1, 2, 3], "start": "08:00", "end": "18:00"},
                                        "max_delegation_depth": 2}
        (doc,) = _export(h, "AgentIdentity", stack=stack)
        assert doc["spec"]["grants"][0]["constraints"] == constraints
        assert {r["action"] for r in _ok(_plan(h, [doc], stack))["resources"]} == {"noop"}

    @pytest.mark.parametrize("action, constraints, path", [
        ("mcp_tool", {"deny_tool_risk": ["destructive"]}, "spec.grants[0].constraints.deny_tool_risk"),
        ("llm_call", {"denyToolRisk": ["destructive"]}, "spec.grants[0].constraints.denyToolRisk"),
        ("mcp_tool", {"rate": {"max": 0}}, "spec.grants[0].constraints.rate.max"),
        ("mcp_tool", {"rate": {"max": 5, "window": "week"}}, "spec.grants[0].constraints.rate.window"),
        ("skill_exec", {"timeWindow": {"days": [1, 1]}}, "spec.grants[0].constraints.timeWindow.days"),
        ("a2a_call", {"timeWindow": {"start": "25:00"}}, "spec.grants[0].constraints.timeWindow.start"),
        ("a2a_call", {"maxDepth": 3}, "spec.grants[0].constraints.maxDepth"),
        ("mcp_tool", {"riskClasses": ["write"]}, "spec.grants[0].constraints.riskClasses"),
    ])
    def test_constraints_outside_the_action_types_schema_are_refused_at_their_path(self, h, action, constraints,
                                                                                   path):
        r = _plan(h, [_agent(f"c-{_stack()}", grants=[{"actionType": action, "target": "*", "effect": "allow",
                                                         "constraints": constraints}])], _stack())
        assert r.status_code == 422 and path in [p for _, p, _ in _problems(r)], r.text

    def test_the_declaration_the_checks_refuse(self, h):
        bot = f"decl-{_stack()}"
        for spec in ({"approvedVersions": ["1.*.2"]}, {"approvedBuilds": ["sha256:short"]},
                     {"implementationName": "Not Valid!"}, {"expiresAt": "tomorrow"}):
            r = _plan(h, [_agent(bot, **spec)], _stack())
            assert r.status_code == 422, (spec, r.text)

    def test_a_taken_subject_and_a_duplicate_membership(self, h):
        stack = _stack()
        a, b, system = f"a-{stack}", f"b-{stack}", f"sys-{stack}"
        cred = {"issuerRef": {"name": "corp-oidc"}, "subject": f"sub-{stack}"}
        _ok(_apply(h, [_agent(a, credential=cred)], stack))
        r = _plan(h, [_agent(a, credential=cred), _agent(b, credential=cred)], stack)
        assert r.status_code == 422 and (f"AgentIdentity/{b}", "spec.credential.subject", "subject_taken") in _problems(r)
        r = _plan(h, [_system(system), _agent(b, memberOf=[{"systemRef": {"name": system}},
                                                           {"systemRef": {"name": system}, "role": "x"}])], stack)
        assert r.status_code == 422 and (f"AgentIdentity/{b}", "spec.memberOf[1]", "invalid") in _problems(r)
        r = _plan(h, [_agent(b, memberOf=[{"systemRef": {"name": system}, "groupRef": {"name": system}}])], stack)
        assert r.status_code == 422

    def test_dangling_and_cross_tenant_references(self, h):
        stack = _stack()
        bot = f"refs-{stack}"
        for spec, path in (({"memberOf": [{"systemRef": {"name": "nowhere"}}]}, "spec.memberOf[0].systemRef"),
                           ({"memberOf": [{"groupRef": {"name": "t2-ops"}}]}, "spec.memberOf[0].groupRef"),
                           ({"credential": {"issuerRef": {"name": "no-idp"}}}, "spec.credential.issuerRef"),
                           ({"owner": {"userRef": {"name": "owner-t2"}}}, "spec.owner.userRef")):
            r = _plan(h, [_agent(bot, **spec)], stack)
            assert r.status_code == 422 and (f"AgentIdentity/{bot}", path, "reference_unresolved") in _problems(r), spec
        # The ids of another tenant never appear in a file, and never resolve.
        r = _plan(h, [_agent(bot, credential={"issuerRef": {"name": "idp-t2"}})], stack)
        assert r.status_code == 422

    def test_ids_status_and_counters_are_not_in_the_spec(self, h):
        bot = f"spec-{_stack()}"
        for spec in ({"id": "agent-x"}, {"status": "active"}, {"autonomyLevel": 2}, {"source": "idp"},
                     {"apiKeys": []}):
            assert _plan(h, [_agent(bot, **spec)], _stack()).status_code == 422, spec


# ── What files do not manage ────────────────────────────────────────────────


class TestUnmanaged:
    def test_a_built_in_group_membership_and_a_revoked_status_stay(self, h):
        stack = _stack()
        bot = f"keep-{stack}"
        _ok(_apply(h, [_agent(bot)], stack))
        row = _identity(h, bot)
        with h.Factory() as s:
            default = s.query(ResourceGroup).filter_by(tenant_id="t1", is_system=True).first()
            if default is None:
                default = ResourceGroup(id=f"rg-default-{stack}", tenant_id="t1", name="Default", is_system=True)
                s.add(default)
                s.flush()
            s.add(ResourceGroupAgentMember(tenant_id="t1", agent_id=row.id, group_id=default.id))
            s.commit()
            default_name = default.name
        assert h.client.post(f"{API}/{row.id}/revoke", headers=h.headers("t1")).status_code == 200
        plan = _ok(_plan(h, [_agent(bot)], stack))
        (res,) = plan["resources"]
        unmanaged = {u["path"]: u["value"] for u in res["unmanaged"]}
        assert unmanaged["spec.memberOf"] == [{"groupRef": {"name": default_name}}]
        assert unmanaged["spec.status"] == "suspended"
        # The document states enabled: true; the apply re-enables but never re-activates, and keeps Default.
        _ok(_apply(h, [_agent(bot)], stack))
        assert _members(h, row.id) == [(default_name, None)]
        assert _identity(h, bot).status == "suspended"


# ── Prune ───────────────────────────────────────────────────────────────────


class TestPrune:
    def test_a_prune_is_a_tombstone_with_counts_in_the_plan(self, h):
        stack = _stack()
        system, bot = f"sys-{stack}", f"gone-{stack}"
        docs = [_system(system), _agent(bot, memberOf=[{"systemRef": {"name": system}}],
                                        grants=[{"actionType": "llm_call", "target": "*", "effect": "allow"}])]
        _ok(_apply(h, docs, stack))
        aid = _identity(h, bot).id
        plan = _ok(_plan(h, [_system(system)], stack, prune=True))
        (res,) = [r for r in plan["resources"] if r["action"] == "delete"]
        assert res["kind"] == "AgentIdentity"
        assert res["effects"] == ["kept as a tombstone: removes 1 grant(s) and 1 membership(s), revokes 0 API key(s)"]
        _ok(_apply(h, [_system(system)], stack, prune=True))
        with h.Factory() as s:
            row = s.get(AgentIdentity, aid)
            assert (row.status, row.deleted_at is not None) == ("deleted", True)
            assert s.query(AgentGrant).filter_by(agent_id=aid).count() == 0
        # The name is free again: a new identity, a new id.
        _ok(_apply(h, docs, stack))
        assert _identity(h, bot).id != aid

    def test_a_run_in_flight_refuses_the_prune(self, h):
        stack = _stack()
        bot = f"busy-{stack}"
        _ok(_apply(h, [_agent(bot)], stack))
        with h.Factory() as s:
            s.add(ProxyLog(id=f"plog-{stack}", tenant_id="t1", proxy_type="llm", timestamp=datetime.now(timezone.utc),
                           root_task_id=f"task-{stack}", actor_agent_id=_identity(h, bot).id, endpoint="/v1/proxy/llm",
                           success=True, end_user_session_id="sess", http_method="POST"))
            s.commit()
        r = _apply(h, [], stack, prune=True)
        assert r.status_code == 409, r.text
        assert _identity(h, bot).status == "active"


# ── The contract closure ────────────────────────────────────────────────────


class TestContract:
    def test_the_closure_entry_carries_the_builds_and_the_diff_names_them(self):
        from types import SimpleNamespace

        from app.services.ai_system_closure import _agent_entry

        agent = SimpleNamespace(id="agent-1", name="bot", enabled=True, status="active", default_deny=True,
                                autonomy_level=None, implementation_name=None, approved_versions=[],
                                approved_builds=[BUILD_B, BUILD_A], require_release=False)
        member = SimpleNamespace(agent_id="agent-1", role=None, group_id="g")
        entry = _agent_entry(member, agent)
        assert entry["approved_builds"] == [BUILD_A, BUILD_B]
        # An identity that pins no build keeps the system's canonical JSON.
        assert "approved_builds" not in _agent_entry(member, SimpleNamespace(**{**vars(agent), "approved_builds": []}))
        from app.services.ai_system_contract_service import diff_closures

        def closure(builds):
            entry = {"id": "agent-1", "name": "bot"}
            if builds:
                entry["approved_builds"] = builds
            return {"composition": {"agent_identities": [entry]}}

        d = diff_closures(closure([]), closure([BUILD_A]))
        assert any(c["field"] == "approved_builds" for c in d["narrowed"])
        d = diff_closures(closure([BUILD_A]), closure([BUILD_A, BUILD_B]))
        assert [c["build"] for c in d["widened"] if c["field"] == "approved_builds"] == [BUILD_B]
        d = diff_closures(closure([BUILD_A, BUILD_B]), closure([BUILD_B]))
        assert [c["build"] for c in d["narrowed"] if c["field"] == "approved_builds"] == [BUILD_A]
        d = diff_closures(closure([BUILD_A]), closure([]))
        assert any(c["field"] == "approved_builds" for c in d["widened"])


# ── The schema and the permissions ──────────────────────────────────────────


class TestSchemaAndPermissions:
    def test_the_schema(self, h):
        kind = _ok(h.client.get(f"{BASE}/schema", params={"kind": "AgentIdentity"}, headers=h.headers("t1")))["kinds"]["AgentIdentity"]
        props = kind["properties"]["spec"]["properties"]
        assert {"memberOf", "credential", "grants", "implementationName", "approvedVersions", "approvedBuilds",
                "requireRelease", "defaultDeny", "enforcementMode", "enabled", "expiresAt", "owner"} == set(props)
        assert set(kind["x-brutor-unmanaged"]) == {"spec.memberOf", "spec.grants", "spec.status"}

    def test_an_identity_needs_the_identity_permissions(self, h):
        stack = _stack()
        reader = h.limited_headers("t1", [Permission.AGENT_IDENTITY_READ])
        plan = _ok(_plan(h, [_agent(f"p-{stack}")], stack, headers=reader))
        assert plan["missing_permissions"] == [Permission.AGENT_IDENTITY_WRITE.value]
        writer = h.limited_headers("t1", [Permission.AGENT_IDENTITY_READ, Permission.AGENT_IDENTITY_WRITE])
        _ok(_apply(h, [_agent(f"p-{stack}")], stack, headers=writer))
        plan = _ok(_plan(h, [], stack, prune=True, headers=writer))
        assert plan["missing_permissions"] == [Permission.AGENT_IDENTITY_DELETE.value]
