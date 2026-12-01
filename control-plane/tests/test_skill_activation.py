# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Skill activations (BEH-01) and skill-scoped policy (BEH-02) on the Control Plane.

* `GET`/`PUT /v1/admin/ai-systems/{id}/skill-activation`: `required` only
  with run continuity `required`, audited, part of the closure; lowering run
  continuity under `required` is refused.
* The run-policy grammar takes `during` on every kind and the `confines`
  kind, as the gateway does (`run_policy::scoped`).
* A change of `during` or of a `confines` allow-list is reported as a
  widening or a narrowing.
* An argument policy's `during_skill`.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.ai_system_contracts import create_ai_system_contracts_router
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services import run_policies
from app.services.run_policy_widening import diff_policy
from tests.admin_endpoint_harness import build_admin_harness

BASE = "/v1/admin/ai-systems"
HASH = "ab" * 32


def _group(sid, *, continuity="optional", tenant="t1"):
    return ResourceGroup(
        id=sid, tenant_id=tenant, name=sid, description=sid, hierarchy_level=0, parent_group_id=None,
        inherit_resources=True, is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM,
        system_kind="agent", owner="team", intended_use="x", lifecycle_stage="proposed",
        run_continuity=continuity,
    )


@pytest.fixture()
def h():
    harness = build_admin_harness([create_ai_system_contracts_router(BrutorLogger("t"))])

    def seed(s):
        s.add(_group("sys-open"))
        s.add(_group("sys-strict", continuity="required"))

    harness.seed(seed)
    yield harness
    harness.close()


def _audit(h, action):
    s = h.Factory()
    try:
        return [r.details for r in s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.action == action).all()]
    finally:
        s.close()


def test_the_defaults_are_optional_and_thirty_minutes(h):
    r = h.client.get(f"{BASE}/sys-open/skill-activation", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["skill_activation"], body["ttl_secs"], body["run_continuity"]) == ("optional", 1800, "optional")


def test_required_needs_run_continuity_required(h):
    r = h.client.put(f"{BASE}/sys-open/skill-activation", json={"skill_activation": "required"},
                     headers=h.headers("t1"))
    assert r.status_code == 422, r.text
    assert r.json()["detail"]["code"] == "skill_activation_needs_run_continuity"
    assert _audit(h, "ai_system_skill_activation_update") == []
    ok = h.client.put(f"{BASE}/sys-strict/skill-activation",
                      json={"skill_activation": "required", "ttl_secs": 600}, headers=h.headers("t1"))
    assert ok.status_code == 200, ok.text
    assert (ok.json()["skill_activation"], ok.json()["ttl_secs"]) == ("required", 600)
    [details] = _audit(h, "ai_system_skill_activation_update")
    assert details["before"] == {"skill_activation": "optional", "ttl_secs": 1800}
    assert details["after"] == {"skill_activation": "required", "ttl_secs": 600}
    # Run continuity cannot be lowered under it.
    lowered = h.client.put(f"{BASE}/sys-strict/run-continuity", json={"run_continuity": "optional"},
                           headers=h.headers("t1"))
    assert lowered.status_code == 422, lowered.text
    assert lowered.json()["detail"]["code"] == "run_continuity_needed_by_skill_activation"


@pytest.mark.parametrize("body", [
    {"skill_activation": "always"},
    {"skill_activation": "optional", "ttl_secs": 59},
    {"skill_activation": "optional", "ttl_secs": 86401},
    {"skill_activation": "optional", "extra": 1},
    {},
])
def test_a_body_that_does_not_validate_is_refused(h, body):
    r = h.client.put(f"{BASE}/sys-strict/skill-activation", json=body, headers=h.headers("t1"))
    assert r.status_code == 422, r.text


def test_the_closure_carries_the_settings_only_when_they_are_not_the_defaults():
    from app.services.ai_system_contract_service import _diff_skill_activation

    widened, narrowed = [], []
    _diff_skill_activation({"skill_activation": {"mode": "required", "ttl_secs": 600}}, {}, widened, narrowed)
    kinds = sorted(i["kind"] for i in widened)
    assert kinds == ["skill_activation_loosened", "skill_activation_ttl_raised"] and narrowed == []
    widened, narrowed = [], []
    _diff_skill_activation({}, {"skill_activation": {"mode": "required", "ttl_secs": 1800}}, widened, narrowed)
    assert [i["kind"] for i in narrowed] == ["skill_activation_tightened"] and widened == []
    widened, narrowed = [], []
    _diff_skill_activation({}, {}, widened, narrowed)
    assert widened == narrowed == []


# -- the grammar ---------------------------------------------------------------

def _ctx():
    return run_policies.ValidationContext(path_id=None, policy_count=0)


def _problems(rule):
    with pytest.raises(run_policies.RunPolicyRefusal) as e:
        run_policies.validate_rule(rule, _ctx())
    return {(p["path"], p["problem"]) for p in e.value.problems}


def _confines(**kw):
    rule = {"id": "crm-confines", "kind": "confines", "applies_to": {"action": "*"},
            "during": {"skill": "crm-*"}, "allow": ["mcp:crm/read_*", "system:skills__run_script"],
            "effect": "deny", "mode": "enforce"}
    rule.update(kw)
    return {k: v for k, v in rule.items() if v is not None}


def test_a_confines_is_valid_with_its_selector_and_allow_list():
    stored = run_policies.validate_rule(_confines(), _ctx())
    assert stored["kind"] == "confines" and stored["mode"] == "enforce"


def test_a_confines_needs_its_selector():
    assert ("/during", run_policies.PROBLEMS["during_required"]) in _problems(_confines(during=None))


@pytest.mark.parametrize("allow, path", [
    ([], "/allow"),
    (["Bash"], "/allow/0"),
    (["mcp:crm/read", "mcp:crm/read"], "/allow/1"),
    ("mcp:crm/read", "/allow"),
])
def test_a_confines_allow_list_is_one_to_64_distinct_actions(allow, path):
    assert path in {p for p, _ in _problems(_confines(allow=allow))}


def test_a_confines_takes_no_condition():
    assert ("/condition", run_policies.PROBLEMS["unknown_member"]) in _problems(_confines(condition="true"))


@pytest.mark.parametrize("during, path, problem", [
    ({"skill": "CRM"}, "/during/skill", "skill_glob"),
    ({"skill": "crm", "content_hash": "sha256:" + HASH}, "/during/content_hash", "content_hash"),
    ({"skill": "crm", "extra": 1}, "/during/extra", "unknown_member"),
    ({}, "/during/skill", "required"),
    ("crm", "/during", "during"),
])
def test_during_is_validated_on_every_kind(during, path, problem):
    rule = {"id": "two-writes", "kind": "at_most", "applies_to": {"action": "mcp:crm/write"},
            "event": {"action": "mcp:crm/write", "phase": "request"}, "n": 2, "during": during,
            "effect": "deny"}
    assert (path, run_policies.PROBLEMS[problem]) in _problems(rule)


def test_during_with_a_version_pin_is_valid():
    rule = {"id": "two-writes", "kind": "at_most", "applies_to": {"action": "mcp:crm/write"},
            "event": {"action": "mcp:crm/write", "phase": "request"}, "n": 2,
            "during": {"skill": "crm", "content_hash": HASH}, "effect": "deny"}
    assert run_policies.validate_rule(rule, _ctx())["during"]["content_hash"] == HASH


# -- widening ----------------------------------------------------------------

def _at_most(during=None):
    rule = {"id": "two-writes", "kind": "at_most", "applies_to": {"action": "mcp:crm/write"},
            "event": {"action": "mcp:crm/write", "phase": "request"}, "n": 2, "effect": "deny",
            "mode": "enforce"}
    if during is not None:
        rule["during"] = during
    return rule


def test_scoping_a_policy_is_a_widening_and_unscoping_a_narrowing():
    widened, narrowed, _ = diff_policy(_at_most(), _at_most({"skill": "crm"}))
    assert "during_added" in widened and narrowed == []
    widened, narrowed, _ = diff_policy(_at_most({"skill": "crm"}), _at_most())
    assert "during_removed" in narrowed and widened == []
    widened, _, _ = diff_policy(_at_most({"skill": "crm"}), _at_most({"skill": "crm", "content_hash": HASH}))
    assert "during_version_changed" in widened
    widened, narrowed, _ = diff_policy(_at_most({"skill": "crm-export"}), _at_most({"skill": "crm-*"}))
    assert "during_skill_changed" in narrowed and widened == []
    widened, narrowed, _ = diff_policy(_at_most({"skill": "crm-*"}), _at_most({"skill": "crm-export"}))
    assert "during_skill_changed" in widened


def test_removing_a_scoped_policy_is_a_widening():
    widened, _, _ = diff_policy(_confines(), None)
    assert widened == ["policy_removed"]


def test_an_allowed_action_added_is_a_widening():
    before = _confines()
    after = _confines(allow=before["allow"] + ["mcp:crm/delete"])
    widened, narrowed, _ = diff_policy(before, after)
    assert "allow_added" in widened and narrowed == []
    widened, narrowed, _ = diff_policy(after, before)
    assert "allow_removed" in narrowed


# -- argument policies -------------------------------------------------------

def test_an_argument_policys_skill_is_a_name_or_a_glob():
    from pydantic import ValidationError

    from app.api.v1.models.admin.argument_policy import ArgumentPolicyCreateRequest

    base = dict(name="p", surface="mcp_input", target="srv-1/*", argument_key="*", analyzer="json", rules=[])
    assert ArgumentPolicyCreateRequest(**base, during_skill="crm-*").during_skill == "crm-*"
    assert ArgumentPolicyCreateRequest(**base).during_skill is None
    for bad in ["CRM", "crm export", "x" * 129]:
        with pytest.raises(ValidationError):
            ArgumentPolicyCreateRequest(**base, during_skill=bad)


def test_a_baseline_argument_policy_keeps_its_content_fingerprint():
    from app.database.models.argument_policy import ArgumentPolicy

    p = ArgumentPolicy(id="ap", tenant_id="t1", name="p", surface="mcp_input", target="*",
                       argument_key="*", analyzer="json", rules=[], enabled=True, severity="deny",
                       revision=1)
    assert "during_skill" not in p.to_dict()
    p.during_skill = "crm"
    assert p.to_dict()["during_skill"] == "crm"
