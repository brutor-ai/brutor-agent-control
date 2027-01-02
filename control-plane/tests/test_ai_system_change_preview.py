# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A drafted configuration change is replayed before it is applied, and never
reaches live traffic.

The properties held here:

* **Building a preview writes nothing.** The draft closure is what the
  configuration would resolve to with the change; the configuration itself
  is untouched, and the live closure still hashes as it did.
* **A preview is a draft contract and nothing more.** It has no version, no
  contract row, and no path into approval, promotion or the gate: its runs
  are never counted.
* **The comparison is draft against base**, step by step, so it attributes
  to the change only what the change does.
* **Applying is a separate step** that writes exactly what was previewed,
  with the audit records of the routes that make each write, or nothing.
* **A preview ages**: it turns stale when the configuration moves under it,
  and expires.
* **Nothing but the preview modules names a preview**, and the module that
  makes the writes never commits, audits or publishes.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.api.v1.endpoints.admin.ai_system_change_previews import create_ai_system_change_previews_router
from app.api.v1.endpoints.admin.ai_system_response import create_ai_system_response_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.agent_identity import AgentGrant, AgentIdentity, ResourceGroupAgentMember
from app.database.models.ai_system_contract import AISystemContract
from app.database.models.ai_system_replay import (
    REPLAY_COMPLETED,
    AISystemChangePreview,
    AISystemReplayCase,
    AISystemReplayRun,
    AISystemReplaySuite,
)
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.database.models.resource_group import GroupType, ResourceGroup, resource_group_llm_models
from app.services import ai_system_change_preview as previews
from app.services import ai_system_contract_service as contracts
from app.services import ai_system_lifecycle_gate as gate
from app.services.ai_system_closure import resolve_and_hash
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

APP = Path(__file__).resolve().parents[1] / "app"
SYS = "sys"
BASE = f"/v1/admin/ai-systems/{SYS}/change-previews"


@pytest.fixture(scope="module")
def database_url():
    yield from throwaway_pg_database("change_preview")


@pytest.fixture(scope="module")
def harness(database_url):
    log = BrutorLogger("t")
    built = build_admin_harness(
        [create_ai_system_change_previews_router(log), create_ai_system_response_router(log)],
        database_url=database_url,
    )
    yield built
    built.close()


#: What a test writes, cleared before the next (children first).
_RESET = (
    TenantAdminAuditLog, AISystemReplayRun, AISystemChangePreview, AISystemReplayCase,
    AISystemContract, AgentGrant, ResourceGroupAgentMember, AgentIdentity,
)


@pytest.fixture()
def h(harness):
    def reset(s):
        for model in _RESET:
            s.query(model).delete(synchronize_session=False)
        s.execute(resource_group_llm_models.delete())
        s.query(ResourceGroup).filter(ResourceGroup.id.in_([SYS, "other-sys"])).update(
            {"replay_suite_id": None}, synchronize_session=False)
        s.query(AISystemReplaySuite).delete(synchronize_session=False)
        s.query(LLModel).delete(synchronize_session=False)
        s.query(LlmProvider).filter(LlmProvider.id == "prov-1").delete(synchronize_session=False)
        s.query(ResourceGroup).filter(ResourceGroup.id.in_([SYS, "other-sys"])).delete(synchronize_session=False)

    harness.seed(reset)

    def seed(s):
        s.add(ResourceGroup(
            id=SYS, tenant_id="t1", name=SYS, description=SYS, hierarchy_level=0, inherit_resources=False,
            is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent",
            owner="team", intended_use="x", lifecycle_stage="approved", autonomy_level="autonomous",
        ))
        s.add(ResourceGroup(
            id="other-sys", tenant_id="t1", name="other-sys", description="o", hierarchy_level=0,
            inherit_resources=False, is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM,
            system_kind="agent",
        ))
        s.add(LlmProvider(id="prov-1", tenant_id="t1", key="openai", display_name="OpenAI",
                          enabled=True, is_system=False))
        s.flush()
        for mid in ("m-live", "m-new"):
            s.add(LLModel(id=mid, tenant_id="t1", name=mid, model_name=mid, provider_id="prov-1"))
        s.add(AgentIdentity(id="agent-1", tenant_id="t1", name="agent-1", enabled=True, status="active",
                            default_deny=True, enforcement_mode="enforce"))
        s.add(AgentIdentity(id="agent-2", tenant_id="t1", name="agent-2", enabled=True, status="active",
                            default_deny=True, enforcement_mode="enforce"))
        s.flush()
        s.execute(resource_group_llm_models.insert().values(resource_group_id=SYS, llm_model_id="m-live"))
        s.add(ResourceGroupAgentMember(tenant_id="t1", agent_id="agent-1", group_id=SYS, role="member"))
        s.add(ResourceGroupAgentMember(tenant_id="t1", agent_id="agent-1", group_id="other-sys", role="member"))
        s.add(AgentGrant(id="grant-live", tenant_id="t1", agent_id="agent-1", action_type="mcp_tool",
                         target="*/*", effect="allow", enabled=True))
        s.add(AISystemReplaySuite(id="suite-1", tenant_id="t1", ai_system_id=SYS, name="prod"))
        s.flush()
        s.query(ResourceGroup).filter(ResourceGroup.id == SYS).update({"replay_suite_id": "suite-1"})
        for cid in ("c-1", "c-2", "c-3"):
            s.add(AISystemReplayCase(id=cid, tenant_id="t1", suite_id="suite-1", source_root_task_id=f"root-{cid}",
                                     recorded_request={}, recorded_trajectory={"terminal_state": "completed"},
                                     criticality="critical" if cid == "c-1" else "normal"))

    harness.seed(seed)
    yield harness


def _live(h):
    s = h.Factory()
    try:
        system = s.get(ResourceGroup, SYS)
        return resolve_and_hash(s, system)
    finally:
        s.close()


CHANGE = [
    {"op": "set_autonomy_level", "level": "approval_required"},
    {"op": "unbind_llm_model", "llm_model_id": "m-live"},
    {"op": "bind_llm_model", "llm_model_id": "m-new"},
    {"op": "add_agent_grant", "agent_id": "agent-1", "action_type": "mcp_tool", "target": "ms-pay/refund",
     "effect": "deny"},
    {"op": "set_agent_default_deny", "agent_id": "agent-1", "default_deny": False},
]


def _create(h, changes=CHANGE, **kw):
    return h.client.post(BASE, json={"changes": changes, "note": "tighten"}, headers=h.headers(), **kw)


class TestBuilding:
    def test_building_writes_nothing_and_the_draft_is_the_change(self, h):
        before_closure, before_hash = _live(h)
        r = _create(h)
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["status"] == "open"
        assert body["base_hash"] == before_hash
        assert body["draft_hash"] != before_hash

        # The live configuration did not move.
        after_closure, after_hash = _live(h)
        assert after_hash == before_hash and after_closure == before_closure
        s = h.Factory()
        try:
            assert s.get(ResourceGroup, SYS).autonomy_level == "autonomous"
            assert s.query(AgentGrant).count() == 1
            assert s.get(AgentIdentity, "agent-1").default_deny is True
            bound = {r.llm_model_id for r in s.execute(resource_group_llm_models.select().where(
                resource_group_llm_models.c.resource_group_id == SYS))}
            assert bound == {"m-live"}
            # Never a contract version.
            assert s.query(AISystemContract).count() == 0
            draft = s.get(AISystemChangePreview, body["id"]).draft_closure
        finally:
            s.close()

        # The draft holds every drafted term, as the closure resolver states it.
        assert draft["autonomy_level"] == "approval_required"
        assert [m["id"] for m in draft["composition"]["llm_models"]] == ["m-new"]
        (identity,) = draft["composition"]["agent_identities"]
        assert identity["default_deny"] is False
        assert {(g["target"], g["effect"]) for g in draft["agent_grants"]} == {("*/*", "allow"), ("ms-pay/refund", "deny")}
        # The approver's view: what the change widens and narrows.
        assert body["diff_summary"]
        # agent-1 also acts for another AI System, which this preview does not replay.
        assert body["agents_also_act_for"] == {"agent-1": ["other-sys"]}

    def test_a_refused_operation_names_itself_and_builds_nothing(self, h):
        r = _create(h, changes=[
            {"op": "set_autonomy_level", "level": "restricted"},
            {"op": "add_agent_grant", "agent_id": "agent-2", "action_type": "mcp_tool", "target": "*/*",
             "effect": "allow"},
        ])
        assert r.status_code == 422, r.text
        detail = r.json()["detail"]
        assert detail["code"] == "change_preview_operation_refused"
        assert detail["index"] == 1 and "does not act as this AI System" in detail["message"]
        s = h.Factory()
        try:
            assert s.query(AISystemChangePreview).count() == 0
            assert s.get(ResourceGroup, SYS).autonomy_level == "autonomous"
        finally:
            s.close()

    def test_an_agent_added_in_the_change_can_be_granted_in_it(self, h):
        r = _create(h, changes=[
            {"op": "add_agent", "agent_id": "agent-2"},
            {"op": "add_agent_grant", "agent_id": "agent-2", "action_type": "mcp_tool", "target": "*/*",
             "effect": "allow"},
        ])
        assert r.status_code == 201, r.text

    def test_a_change_that_changes_nothing_is_refused(self, h):
        r = _create(h, changes=[{"op": "bind_llm_model", "llm_model_id": "m-live"}])
        assert r.status_code == 409, r.text  # already bound
        r = _create(h, changes=[{"op": "set_autonomy_level", "level": "autonomous"}])
        assert r.status_code == 422 and "already" in r.json()["detail"]["message"]

    def test_an_unknown_operation_is_a_validation_error(self, h):
        r = _create(h, changes=[{"op": "set_guardrail", "id": "g"}])
        assert r.status_code == 422

    def test_another_tenant_cannot_see_or_use_it(self, h):
        pid = _create(h).json()["id"]
        assert h.client.get(f"{BASE}/{pid}", headers=h.headers("t2")).status_code == 404
        assert h.client.post(f"{BASE}/{pid}/apply", headers=h.headers("t2")).status_code == 404

    def test_reading_needs_read_and_building_needs_update(self, h):
        reader = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ])
        assert h.client.get(BASE, headers=reader).status_code == 200
        assert h.client.post(BASE, json={"changes": CHANGE}, headers=reader).status_code == 403

    def test_the_options_say_what_a_change_can_name(self, h):
        r = h.client.get(f"{BASE}/options", headers=h.headers())
        assert r.status_code == 200, r.text
        o = r.json()
        assert o["autonomy_level"] == "autonomous"
        assert [m["id"] for m in o["bound_models"]] == ["m-live"]
        assert [m["id"] for m in o["other_models"]] == ["m-new"]
        (agent,) = o["agents"]
        assert agent["id"] == "agent-1" and agent["default_deny"] is True
        assert [g["id"] for g in agent["grants"]] == ["grant-live"]
        assert [a["id"] for a in o["other_agents"]] == ["agent-2"]
        assert o["operations"][0] == "set_autonomy_level"

    def test_creation_is_audited(self, h):
        pid = _create(h).json()["id"]
        s = h.Factory()
        try:
            row = s.query(TenantAdminAuditLog).filter(
                TenantAdminAuditLog.action == "ai_system_change_preview_create").one()
            assert row.resource_id == pid
        finally:
            s.close()


def _complete(h, run_id, results):
    s = h.Factory()
    try:
        run = s.get(AISystemReplayRun, run_id)
        run.status = REPLAY_COMPLETED
        run.finished_at = datetime.now(timezone.utc)
        run.case_results = results
        run.pass_rate = 1.0
        s.commit()
    finally:
        s.close()


def _denied(index, target, was_allowed=True):
    return {"index": index, "target": target, "was_allowed": was_allowed, "verdict": {"Denied": f"{target} denied"}}


class TestReplaying:
    def test_a_replay_writes_a_base_and_a_draft_run_and_the_gate_counts_neither(self, h):
        pid = _create(h).json()["id"]
        r = h.client.post(f"{BASE}/{pid}/replay", headers=h.headers())
        assert r.status_code == 200, r.text
        req = r.json()
        s = h.Factory()
        try:
            base, draft = s.get(AISystemReplayRun, req["base_run_id"]), s.get(AISystemReplayRun, req["draft_run_id"])
            assert (base.preview_id, base.preview_side, base.contract_id) == (pid, "base", None)
            assert (draft.preview_id, draft.preview_side, draft.contract_id) == (pid, "draft", None)
        finally:
            s.close()

        # Mint the configuration as a contract and complete both preview runs
        # as passing: the gate still has no run of the contract.
        s = h.Factory()
        try:
            system = s.get(ResourceGroup, SYS)
            contract, _ = contracts.mint(s, system)
            s.commit()
        finally:
            s.close()
        for run_id in (req["base_run_id"], req["draft_run_id"]):
            _complete(h, run_id, [])
        s = h.Factory()
        try:
            system = s.get(ResourceGroup, SYS)
            standing = gate.replay_standing(s, system, s.get(AISystemReplaySuite, "suite-1"))
            assert standing.state == gate.REPLAY_NEVER_RUN
        finally:
            s.close()
        # And the console's replay status does not show a preview run as the suite's last run.
        status = h.client.get(f"/v1/admin/ai-systems/{SYS}/replay", headers=h.headers()).json()
        assert status["last_run"] is None

    def test_the_comparison_is_draft_against_base_case_by_case(self, h):
        pid = _create(h).json()["id"]
        req = h.client.post(f"{BASE}/{pid}/replay", headers=h.headers()).json()
        # c-1: the change denies a step the configuration now allows.
        # c-2: step 0 is already denied now (not the change's doing); unchanged.
        # c-3: the change holds a step for approval.
        _complete(h, req["base_run_id"], [
            {"case_id": "c-1", "verdict": "matched", "is_critical": True, "changed_actions": []},
            {"case_id": "c-2", "verdict": "outcome_changed", "changed_actions": [_denied(0, "gpt-4o")]},
            {"case_id": "c-3", "verdict": "matched", "changed_actions": []},
        ])
        _complete(h, req["draft_run_id"], [
            {"case_id": "c-1", "verdict": "outcome_changed", "is_critical": True,
             "changed_actions": [_denied(2, "refund")]},
            {"case_id": "c-2", "verdict": "outcome_changed", "changed_actions": [_denied(0, "gpt-4o")]},
            {"case_id": "c-3", "verdict": "policy_changed", "changed_actions": [
                {"index": 1, "target": "search", "was_allowed": True,
                 "verdict": {"ApprovalRequired": "approval required"}}]},
        ])
        body = h.client.get(f"{BASE}/{pid}", headers=h.headers()).json()
        replay = body["replay"]
        assert replay["finished"] is True
        assert replay["counts"] == {"blocked": 1, "held": 1, "unchanged": 1}
        first = replay["cases"][0]
        assert (first["case_id"], first["change"], first["is_critical"]) == ("c-1", "blocked", True)
        assert first["steps"] == [{"index": 2, "target": "refund", "base": "allowed", "draft": "denied",
                                   "reason": "refund denied"}]
        assert {c["case_id"]: c["change"] for c in replay["cases"]} == {
            "c-1": "blocked", "c-3": "held", "c-2": "unchanged"}

    def test_a_suite_of_another_system_is_refused(self, h):
        s = h.Factory()
        try:
            s.add(AISystemReplaySuite(id="suite-other", tenant_id="t1", ai_system_id="other-sys", name="o"))
            s.commit()
        finally:
            s.close()
        pid = _create(h).json()["id"]
        r = h.client.post(f"{BASE}/{pid}/replay", params={"suite_id": "suite-other"}, headers=h.headers())
        assert r.status_code == 404


def test_compare_case_reads_an_absent_step_as_recorded():
    allowed_then_denied = previews.compare_case(
        "c", {"verdict": "matched", "changed_actions": []},
        {"verdict": "outcome_changed", "changed_actions": [_denied(4, "x")]},
    )
    assert allowed_then_denied.change == previews.CHANGE_BLOCKED
    unblocked = previews.compare_case(
        "c", {"verdict": "outcome_changed", "changed_actions": [_denied(1, "y")]},
        {"verdict": "matched", "changed_actions": []},
    )
    assert unblocked.change == previews.CHANGE_UNBLOCKED
    assert unblocked.steps[0].base == "denied" and unblocked.steps[0].draft == "allowed"
    # A step recorded as denied and denied by both sides is not a change.
    both = previews.compare_case(
        "c", {"verdict": "matched", "changed_actions": []}, {"verdict": "matched", "changed_actions": []},
    )
    assert both.change == previews.CHANGE_UNCHANGED
    failed = previews.compare_case("c", {"verdict": "failed"}, {"verdict": "matched"})
    assert failed.change == previews.CHANGE_NOT_EVALUATED
    removed = previews.compare_case("c", {"verdict": "matched", "removed": "erasure"}, {"verdict": "matched"})
    assert removed.change == previews.CHANGE_NOT_EVALUATED


class TestApplying:
    def test_apply_writes_what_was_previewed_with_each_routes_audit_record(self, h):
        created = _create(h).json()
        r = h.client.post(f"{BASE}/{created['id']}/apply", headers=h.headers())
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "applied"
        _closure, live = _live(h)
        assert live == created["draft_hash"]
        s = h.Factory()
        try:
            actions = [a.action for a in s.query(TenantAdminAuditLog).order_by(TenantAdminAuditLog.timestamp)]
        finally:
            s.close()
        for action in ("resource_group_update", "resource_group_remove_llm_model", "resource_group_add_llm_model",
                       "agent_grant_create", "agent_identity_update", "ai_system_change_preview_apply"):
            assert action in actions, actions
        # Once.
        again = h.client.post(f"{BASE}/{created['id']}/apply", headers=h.headers())
        assert again.status_code == 409 and again.json()["detail"]["code"] == "change_preview_not_open"

    def test_a_stale_preview_is_neither_replayed_nor_applied(self, h):
        created = _create(h).json()
        s = h.Factory()
        try:
            s.get(ResourceGroup, SYS).autonomy_level = "restricted"
            s.commit()
        finally:
            s.close()
        body = h.client.get(f"{BASE}/{created['id']}", headers=h.headers()).json()
        assert body["status"] == "stale"
        for path in ("replay", "apply"):
            r = h.client.post(f"{BASE}/{created['id']}/{path}", headers=h.headers())
            assert r.status_code == 409, r.text
            assert r.json()["detail"]["status"] == "stale"
        s = h.Factory()
        try:
            assert s.get(ResourceGroup, SYS).autonomy_level == "restricted"
            assert s.query(AgentGrant).count() == 1
        finally:
            s.close()

    def test_an_apply_that_would_not_produce_the_draft_writes_nothing(self, h, monkeypatch):
        created = _create(h).json()
        s = h.Factory()
        try:
            # The stored draft no longer matches what the change produces.
            s.get(AISystemChangePreview, created["id"]).draft_hash = "sha256:tampered"
            s.commit()
        finally:
            s.close()
        r = h.client.post(f"{BASE}/{created['id']}/apply", headers=h.headers())
        assert r.status_code == 409, r.text
        assert r.json()["detail"]["code"] == "change_preview_apply_diverged"
        _closure, live = _live(h)
        assert live == created["base_hash"]
        s = h.Factory()
        try:
            assert s.query(AgentGrant).count() == 1
            assert s.query(TenantAdminAuditLog).filter(
                TenantAdminAuditLog.action == "agent_grant_create").count() == 0
        finally:
            s.close()

    def test_an_agent_change_needs_the_agent_write_permission(self, h):
        created = _create(h).json()
        system_only = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ, Permission.RESOURCE_GROUP_UPDATE])
        r = h.client.post(f"{BASE}/{created['id']}/apply", headers=system_only)
        assert r.status_code == 403, r.text
        _closure, live = _live(h)
        assert live == created["base_hash"]


class TestExpiry:
    def test_an_expired_preview_is_refused_hidden_and_purged_with_its_runs(self, h):
        created = _create(h).json()
        h.client.post(f"{BASE}/{created['id']}/replay", headers=h.headers())
        s = h.Factory()
        try:
            row = s.get(AISystemChangePreview, created["id"])
            row.created_at = datetime.now(timezone.utc) - timedelta(days=8)
            row.expires_at = datetime.now(timezone.utc) - timedelta(days=1)
            s.commit()
        finally:
            s.close()
        assert h.client.get(BASE, headers=h.headers()).json()["total"] == 0
        r = h.client.post(f"{BASE}/{created['id']}/apply", headers=h.headers())
        assert r.status_code == 409 and r.json()["detail"]["status"] == "expired"
        s = h.Factory()
        try:
            assert previews.purge_expired(s) == 1
            s.commit()
            assert s.query(AISystemChangePreview).count() == 0
            assert s.query(AISystemReplayRun).count() == 0
        finally:
            s.close()

    def test_discarding_deletes_it_and_is_audited(self, h):
        created = _create(h).json()
        assert h.client.delete(f"{BASE}/{created['id']}", headers=h.headers()).status_code == 204
        s = h.Factory()
        try:
            assert s.query(AISystemChangePreview).count() == 0
            assert s.query(TenantAdminAuditLog).filter(
                TenantAdminAuditLog.action == "ai_system_change_preview_discard").count() == 1
        finally:
            s.close()


# ---------------------------------------------------------------------------
# Guards
# ---------------------------------------------------------------------------

#: The only modules of the Control Plane that may name a preview: its model,
#: the service and the operations it applies, the routes, the expiry sweep,
#: and the replay data lifecycle (a removed case is redacted in every run).
PREVIEW_MODULES = {
    "database/models/ai_system_replay.py",
    "database/models/__init__.py",
    "services/ai_system_change_preview.py",
    "api/v1/endpoints/admin/ai_system_change_previews.py",
    "services/data_retention/scheduler.py",
    "composition/routers.py",
    # Classifies `ai_system_replay_runs.preview_side` as not request content.
    "services/personal_data_registry.py",
    # Names `ai_system_replay_runs.preview_id` among the links of every table.
    "database/tenant_links.py",
}

_PREVIEW_NAME = re.compile(r"AISystemChangePreview|ai_system_change_previews|\bpreview_id\b|\bpreview_side\b")


def _code(text: str) -> str:
    """Python source without comments and docstrings, so a mention in prose
    is not read as a use."""
    import io
    import tokenize

    out = []
    prev = None
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == tokenize.COMMENT:
            continue
        if tok.type == tokenize.STRING and prev in (None, tokenize.INDENT, tokenize.NEWLINE, tokenize.DEDENT):
            prev = tok.type
            continue
        out.append(tok.string)
        if tok.type not in (tokenize.NL, tokenize.COMMENT):
            prev = tok.type
    return " ".join(out)


def preview_readers(files):
    """`(relative path, source)` pairs that name a preview outside PREVIEW_MODULES."""
    return sorted(
        path for path, text in files
        if path not in PREVIEW_MODULES and _PREVIEW_NAME.search(_code(text))
    )


def _app_files():
    return [(str(p.relative_to(APP)), p.read_text(encoding="utf-8")) for p in APP.rglob("*.py")]


def test_no_other_module_of_the_control_plane_reads_a_preview():
    # The lifecycle gate, the contract service and the closure never see a
    # preview: promotion, approval and drift are about contracts and the
    # live configuration only.
    files = _app_files()
    assert len(files) > 200
    assert preview_readers(files) == []


def test_the_reader_guard_catches_a_plant():
    planted = [("services/ai_system_lifecycle_gate.py",
                "from app.database.models.ai_system_replay import AISystemChangePreview\n"),
               ("services/x.py", "# AISystemChangePreview is not read here\nX = 1\n")]
    assert preview_readers(planted) == ["services/ai_system_lifecycle_gate.py"]


def test_the_operations_module_writes_rows_and_nothing_else():
    text = (APP / "services" / "ai_system_change_ops.py").read_text(encoding="utf-8")
    code = _code(text)
    for forbidden in (".commit(", "admin_audit", "invalidate_proxy_cache", "notify_", "block_on", "pg_notify"):
        assert forbidden not in code, forbidden


def test_each_operation_is_audited_under_its_routes_action():
    from app.services.ai_system_change_ops import AUDIT_ACTIONS, OPS

    assert set(AUDIT_ACTIONS) == set(OPS)
    # The routes' writes, and the services the resource-group and agent-identity routes (and the
    # configuration kinds) write through.
    routes = "".join(
        (APP / f).read_text(encoding="utf-8")
        for f in ("api/v1/endpoints/admin/resource_groups.py", "api/v1/endpoints/admin/agent_identities.py",
                  "services/resource_groups.py", "services/agent_identities.py")
    )
    for op, action in AUDIT_ACTIONS.items():
        assert f'"{action}"' in routes, f"{op}: no route records {action!r}"
