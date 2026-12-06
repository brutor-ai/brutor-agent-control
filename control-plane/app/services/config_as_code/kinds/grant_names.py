# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A `skill_exec`, an `a2a_call` and an `llm_call` grant in a document: named
by the skill's, the agent card's and the model's NAME.

An id never appears in a file (`kinds/references.py`); a grant's target is a
reference like any other, to a document of the same apply or a live
resource: an unknown name is a plan problem (`reference_unresolved`) and
nothing is written, and a plan that prunes what a document's grant names is
refused (`reference_deleted`). `*` (any) is written as it is; any other
pattern is refused, since a pattern over names cannot be stored as one over
ids.

* `skill_exec`: `<skill name>`, or `<skill name>/<script>` for one script.
  A skill's identity across its versions is its name (the `Skill` kind's
  own resource id), and the gateway matches a grant that names the skill by
  its name against every version of it, a version added later included
  (`agent_authz::with_skill_versions`). It is stored as the name; the
  version a group reaches stays a separate control (pins, assignments).
* `a2a_call`: `<card name>`, stored as the card's id (what the gateway
  matches) and exported as its name.
* `llm_call`: `<model name>` (a `Model`'s name), stored as the name: the
  gateway matches an `llm_call` grant against the model's name as well as
  the provider's model name it calls (`agent_authz::with_model_names`), so
  a grant on one Model never reaches another Model that calls the same
  provider model.

A stored target a document cannot write (a version's id or a pattern over
ids written through the admin API, a deleted card) is exported as stored,
with a warning: a plan of that document refuses it until it names a skill
or a card.
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional

from app.services.config_as_code.kinds.base import Context, Reference

SKILL_EXEC = "skill_exec"
A2A_CALL = "a2a_call"
LLM_CALL = "llm_call"
#: The kind each action type's target refers to.
KINDS = {SKILL_EXEC: "Skill", A2A_CALL: "AgentCard", LLM_CALL: "Model"}
ANY = "*"


def _subject(action_type: str, target: str) -> str:
    """The part of `target` that names the skill or the card."""
    return target.split("/", 1)[0] if action_type == SKILL_EXEC else target


def problem(action_type: str, target: str) -> Optional[str]:
    """Why `target` cannot be a document's target of an `action_type` grant
    (None when it can, or the action type names nothing). Names no value."""
    if action_type not in KINDS or target == ANY:
        return None
    subject = _subject(action_type, target)
    if action_type == SKILL_EXEC:
        form = "a skill_exec target names the skill by its name: <skill name> or <skill name>/<script>, or *"
        if not subject or ("/" in target and not target.split("/", 1)[1]):
            return form
    elif action_type == A2A_CALL:
        form = "an a2a_call target names the agent card by its name, or *"
    else:
        form = "an llm_call target names the Model by its name, or *"
    if "*" in subject or "?" in subject:
        return form + ", never a pattern"
    return None


def reference(action_type: str, target: str, path: str) -> List[Reference]:
    """The reference a grant's target makes (none for `*`)."""
    if action_type not in KINDS or target == ANY:
        return []
    return [Reference(KINDS[action_type], _subject(action_type, target), path)]


def to_stored(ctx: Context, action_type: str, target: str, path: str) -> str:
    """The stored form: a card's name resolved to its id (created earlier in
    this apply, or live); a skill's name as it is (its identity across its
    versions)."""
    from app.services.config_as_code.kinds import references

    if action_type != A2A_CALL or target == ANY:
        return target
    return references.resolve_id(ctx, KINDS[A2A_CALL], target, path)


def card_names(ctx: Context, stored: Iterable[str]) -> Dict[str, str]:
    """`{card id: name}` of the tenant's cards the stored targets name."""
    from app.database.models.agent_card import AgentCard

    ids = sorted({t for t in stored if t != ANY})
    if not ids:
        return {}
    return dict(ctx.db.query(AgentCard.id, AgentCard.name)
                .filter(AgentCard.tenant_id == ctx.tenant_id, AgentCard.id.in_(ids)).all())


def skill_names(ctx: Context) -> set:
    """The tenant's skill names."""
    from app.services import agent_skill_admin

    return set(agent_skill_admin.names(ctx.db, ctx.tenant_id))


def model_names(ctx: Context) -> set:
    """The tenant's model names."""
    from app.database.models.llm_model import LLModel

    return {n for (n,) in ctx.db.query(LLModel.name).filter(LLModel.tenant_id == ctx.tenant_id).all()}


def to_document(action_type: str, stored: str, cards: Dict[str, str], skills: set, where: str,
                warnings: List[str], models: Optional[set] = None) -> str:
    """The document form of a stored target: a card's id as its name; a
    skill's name as it is. One a document cannot write is kept, with a
    warning."""
    if action_type not in KINDS or stored == ANY:
        return stored
    if action_type == A2A_CALL:
        name = cards.get(stored)
        if name is not None and problem(A2A_CALL, name) is None:
            return name
    elif action_type == SKILL_EXEC:
        if _subject(SKILL_EXEC, stored) in skills and problem(SKILL_EXEC, stored) is None:
            return stored
    elif stored in (models or set()) and problem(LLM_CALL, stored) is None:
        return stored
    warnings.append(f"{where}: {stored!r} names no {KINDS[action_type]} of this installation by a name a document "
                    "can write: it is exported as stored, and a plan of it refuses it until it names one")
    return stored
