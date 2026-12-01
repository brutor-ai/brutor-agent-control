# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What run policies add to run continuity: an enforce rule, and the actions it
protects.

An AI System has an **enforce rule** when one of its run policies is enabled,
in `enforce` mode, with the effect `deny` or `approval_required` (a `warn`
refuses nothing). Such a policy **protects** the actions its `applies_to`
matches: a step of a protected action needs a run the gateway can prove
(a run handle or a delegation chain) wherever the system's continuity is
`required_for_protected`. A `model:` action is never protected, whatever
rule names it: the agent runs that tool itself, and the gateway sees it only
inside a model's response. A model call is protected by a rule whose
`applies_to` is an `llm:` action, so a chat client then needs a handle for
that model.

Run continuity (`has_enforce_rule`, `protected_actions`) ORs these in beside
the data scope's: `has_enforce_run_policy` and `run_policy_protects` are
pure; `system_has_enforce_run_policy` and `run_policy_protected_actions` read
the system's policies.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional

from sqlalchemy.orm import Session

from app.services.run_policy_grammar import byte_order, glob_match, is_model_action

#: The source a run policy's protected action is reported with.
PROTECTED_BY_RUN_POLICY = "run_policy"
#: The step kinds of run continuity: a governed action, and a model call.
KIND_ACTION = "action"
KIND_MODEL_CALL = "model_call"
#: The effects that refuse or hold a step.
ACTING_EFFECTS = ("deny", "approval_required")


def _pattern(rule: Mapping[str, Any]) -> Optional[str]:
    applies_to = rule.get("applies_to")
    if isinstance(applies_to, Mapping):
        action = applies_to.get("action")
        return action if isinstance(action, str) else None
    return None


def is_enforce_rule(rule: Mapping[str, Any]) -> bool:
    """An enabled `enforce` policy whose effect refuses or holds."""
    return (
        bool(rule.get("enabled", True))
        and rule.get("mode", "audit") == "enforce"
        and rule.get("effect") in ACTING_EFFECTS
    )


def has_enforce_run_policy(rules: Iterable[Mapping[str, Any]]) -> bool:
    return any(is_enforce_rule(r) for r in rules)


def run_policy_protects(rules: Iterable[Mapping[str, Any]], kind: str, action: Optional[str]) -> bool:
    """Whether a step of `kind` (`action` or `model_call`) on `action` is
    protected by one of `rules`."""
    if not isinstance(action, str):
        return False
    if kind == KIND_MODEL_CALL:
        if not action.startswith("llm:"):
            return False
    elif is_model_action(action):
        return False
    for rule in rules:
        pattern = _pattern(rule)
        if pattern is None or not is_enforce_rule(rule) or is_model_action(pattern):
            continue
        if glob_match(pattern, action):
            return True
    return False


def _rules_of(db: Session, tenant_id: str, system_id: str) -> List[Dict[str, Any]]:
    from app.database.models.run_policy import RunPolicy

    rows = (
        db.query(RunPolicy)
        .filter(RunPolicy.tenant_id == tenant_id, RunPolicy.group_id == system_id)
        .all()
    )
    return [
        {**(r.definition or {}), "id": r.id, "kind": r.kind, "effect": r.effect, "mode": r.mode,
         "enabled": bool(r.enabled)}
        for r in rows
    ]


def system_has_enforce_run_policy(db: Session, tenant_id: str, system_id: str) -> bool:
    return has_enforce_run_policy(_rules_of(db, tenant_id, system_id))


def run_policy_protected_actions(db: Session, tenant_id: str, system_id: str) -> List[Dict[str, str]]:
    """The action patterns the system's enforce run policies protect,
    `[{"action": pattern, "source": "run_policy"}]`, distinct and in byte
    order. `model:` patterns protect nothing and are not listed."""
    patterns = {
        pattern
        for rule in _rules_of(db, tenant_id, system_id)
        if is_enforce_rule(rule) and (pattern := _pattern(rule)) and not is_model_action(pattern)
    }
    return [{"action": p, "source": PROTECTED_BY_RUN_POLICY} for p in sorted(patterns, key=byte_order)]


__all__ = [
    "ACTING_EFFECTS",
    "KIND_ACTION",
    "KIND_MODEL_CALL",
    "PROTECTED_BY_RUN_POLICY",
    "has_enforce_run_policy",
    "is_enforce_rule",
    "run_policy_protected_actions",
    "run_policy_protects",
    "system_has_enforce_run_policy",
]
