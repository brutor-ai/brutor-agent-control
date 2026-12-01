# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Run policies in run continuity: an enforce rule, and the actions it protects.

* An enabled `enforce` policy with the effect `deny` or `approval_required`
  is an enforce rule; `warn`, `audit` and disabled policies are not.
* Such a policy protects the actions its `applies_to` matches (globs
  included); a `model:` action is never protected, and an `llm:` rule
  protects the model calls it names.
* Every row of the shared fixture's run-policy protection cases.
* The database helpers read only the system's own policies.
"""

from __future__ import annotations

import json

import pytest

from app.database.models.run_policy import RunPolicy
from app.services.run_policy_protection import (
    KIND_ACTION,
    KIND_MODEL_CALL,
    has_enforce_run_policy,
    run_policy_protected_actions,
    run_policy_protects,
    system_has_enforce_run_policy,
)
from tests.test_ai_system_contract_services import make_system, open_db


def _cases():
    from tests.core_repo import core_repo_path

    path = core_repo_path() / "tests" / "fixtures" / "run_policy_cases.json"
    if not path.exists():
        pytest.fail(f"{path} is not in the core: the run policy fixture is required")
    return json.loads(path.read_text())["protected_cases_run_policy"]


def test_every_case_of_the_fixture():
    cases = _cases()
    assert len(cases) >= 20
    for case in cases:
        expect = case["expect"]
        rules = case["run_policies"]
        assert has_enforce_run_policy(rules) is expect["has_enforce_rule"], case["name"]
        assert run_policy_protects(rules, case["kind"], case["action"]) is expect["protected"], case["name"]


def _rule(action, effect="deny", mode="enforce", enabled=True):
    return {"applies_to": {"action": action}, "effect": effect, "mode": mode, "enabled": enabled}


@pytest.mark.parametrize(("rule", "kind", "action", "protected"), [
    (_rule("mcp:crm/*"), KIND_ACTION, "mcp:crm/export", True),
    (_rule("mcp:crm/export_?"), KIND_ACTION, "mcp:crm/export_1", True),
    (_rule("mcp:crm/export_?"), KIND_ACTION, "mcp:crm/export_12", False),
    (_rule("mcp:crm/*"), KIND_ACTION, None, False),
    (_rule("mcp:crm/*", effect="warn"), KIND_ACTION, "mcp:crm/export", False),
    (_rule("mcp:crm/*", mode="audit"), KIND_ACTION, "mcp:crm/export", False),
    (_rule("mcp:crm/*", enabled=False), KIND_ACTION, "mcp:crm/export", False),
    (_rule("model:*"), KIND_ACTION, "model:transfer", False),
    (_rule("llm:gpt-*"), KIND_MODEL_CALL, "llm:gpt-4o", True),
    (_rule("llm:gpt-*"), KIND_ACTION, "llm:gpt-4o", True),
    (_rule("mcp:crm/*"), KIND_MODEL_CALL, "mcp:crm/export", False),
    ({"effect": "deny", "mode": "enforce"}, KIND_ACTION, "mcp:crm/export", False),
])
def test_protection(rule, kind, action, protected):
    assert run_policy_protects([rule], kind, action) is protected


def test_a_model_rule_is_still_an_enforce_rule():
    assert has_enforce_run_policy([_rule("model:transfer")]) is True
    assert has_enforce_run_policy([]) is False


@pytest.fixture()
def db():
    yield from open_db()


def _policy(db, pid, group, action, **over):
    db.add(RunPolicy(tenant_id="t1", group_id=group, id=pid, kind="requires",
                     definition={"applies_to": {"action": action},
                                 "event": {"action": "mcp:a/b", "phase": "response"}},
                     effect=over.get("effect", "deny"), mode=over.get("mode", "enforce"),
                     enabled=over.get("enabled", True)))
    db.flush()


def test_the_system_helpers(db):
    make_system(db, "sys")
    make_system(db, "other")
    assert system_has_enforce_run_policy(db, "t1", "sys") is False
    assert run_policy_protected_actions(db, "t1", "sys") == []
    _policy(db, "p-zeta", "sys", "mcp:crm/*")
    _policy(db, "p-alpha", "sys", "mcp:bureau/get_report", effect="approval_required")
    _policy(db, "p-dup", "sys", "mcp:crm/*")
    _policy(db, "p-model", "sys", "model:transfer")
    _policy(db, "p-audit", "sys", "mcp:audit/x", mode="audit")
    _policy(db, "p-other", "other", "mcp:other/x")
    assert system_has_enforce_run_policy(db, "t1", "sys") is True
    assert run_policy_protected_actions(db, "t1", "sys") == [
        {"action": "mcp:bureau/get_report", "source": "run_policy"},
        {"action": "mcp:crm/*", "source": "run_policy"},
    ]
