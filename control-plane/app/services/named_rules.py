# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The rules that name an MCP server, a skill, an agent card or a model, and
the refusal to rename or delete one of them while a rule names it.

A rule names what it governs either by the object's id (an `mcp_tool` or
`a2a_call` grant, an `mcp_input` argument policy, a data-scope rule on an
MCP tool, a `skill_exec` grant on one version) or by its name (a run
policy's or a fact extractor's action, an envelope's per-action term, a
data-scope rule on a skill or a card, a `skill_exec` grant by the skill's
name, a `skill_input` argument policy, an `llm_call` grant by the model's
name). A rule whose object went away, or that names an old name, would
match nothing at the gateway: a deny, a limit or a hold would no longer
apply (fail open). So a rename is refused while a rule names the object by
its name, and a delete while a rule names it either way: 409 `in_use`,
naming every rule (`used_by`), from every write path (the admin API, the
console, configuration as code), the same service.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional

from sqlalchemy.orm import Session

#: The `used_by` kinds of the refusal.
GRANTS = "agent_grants"
ARGUMENT_POLICIES = "argument_policies"
DATA_SCOPES = "data_scopes"
RUN_POLICIES = "run_policies"
FACT_EXTRACTORS = "fact_extractors"
ENVELOPES = "envelopes"


@dataclass(frozen=True)
class NamingRule:
    """A rule that names the object: its id and how a person reads it."""

    id: str
    name: str


def _part(text: str) -> str:
    return (text or "").split("/", 1)[0]


def _systems(db: Session, tenant_id: str) -> Dict[str, str]:
    from app.database.models.resource_group import ResourceGroup

    return dict(db.query(ResourceGroup.id, ResourceGroup.name).filter(ResourceGroup.tenant_id == tenant_id).all())


def _grants(db: Session, tenant_id: str, action_type: str, covers) -> List[NamingRule]:
    from app.database.models.agent_identity import AgentGrant, AgentIdentity

    rows = (db.query(AgentGrant, AgentIdentity.name)
            .join(AgentIdentity, AgentIdentity.id == AgentGrant.agent_id)
            .filter(AgentGrant.tenant_id == tenant_id, AgentGrant.action_type == action_type,
                    AgentIdentity.deleted_at.is_(None))
            .all())
    return [NamingRule(g.id, f"{agent}: {action_type} {g.target}") for g, agent in rows if covers(g.target)]


def _argument_policies(db: Session, tenant_id: str, surface: str, covers) -> List[NamingRule]:
    from app.database.models.argument_policy import ArgumentPolicy

    rows = db.query(ArgumentPolicy).filter(ArgumentPolicy.tenant_id == tenant_id, ArgumentPolicy.surface == surface)
    return [NamingRule(p.id, f"{p.name}: {surface} {p.target}") for p in rows if covers(p.target)]


def _data_scopes(db: Session, tenant_id: str, covers) -> List[NamingRule]:
    from app.database.models.ai_system_data_scope import AISystemDataScope

    systems = _systems(db, tenant_id)
    out = []
    for row in db.query(AISystemDataScope).filter(AISystemDataScope.tenant_id == tenant_id):
        names = [r.get("tool") for r in row.rules or []] + list(row.unscoped_tools or [])
        hits = sorted({n for n in names if isinstance(n, str) and covers(n)})
        if hits:
            out.append(NamingRule(row.id, f"{systems.get(row.ai_system_id, row.ai_system_id)}: data scope "
                                          f"{', '.join(hits)}"))
    return out


def _actions(db: Session, tenant_id: str, names_it) -> Dict[str, List[NamingRule]]:
    """The run policies, fact extractors and envelope terms whose actions
    `names_it` (an action or action pattern as written)."""
    from app.database.models.resource_group import ResourceGroup
    from app.database.models.run_fact_extractor import RunFactExtractor
    from app.database.models.run_policy import RunPolicy
    from app.services.ai_system_envelope import TERM_MAX_CALLS_PER_ACTION_PER_RUN
    from app.services.run_policies import referenced_patterns, rule_of

    systems = _systems(db, tenant_id)
    policies = []
    for p in db.query(RunPolicy).filter(RunPolicy.tenant_id == tenant_id):
        hits = [a for a in referenced_patterns([rule_of(p)]) if names_it(a)]
        if hits:
            policies.append(NamingRule(p.id, f"{systems.get(p.group_id, p.group_id)}/{p.id}: {', '.join(hits)}"))
    extractors = [NamingRule(x.id, f"{systems.get(x.group_id, x.group_id)}/{x.name}: {x.action}")
                  for x in db.query(RunFactExtractor).filter(RunFactExtractor.tenant_id == tenant_id)
                  if names_it(x.action)]
    envelopes = []
    for g in db.query(ResourceGroup).filter(ResourceGroup.tenant_id == tenant_id,
                                            ResourceGroup.operating_envelope.isnot(None)):
        terms = (g.operating_envelope or {}).get(TERM_MAX_CALLS_PER_ACTION_PER_RUN) or {}
        hits = sorted(a for a in terms if isinstance(terms, dict) and names_it(a))
        if hits:
            envelopes.append(NamingRule(g.id, f"{g.name}: {TERM_MAX_CALLS_PER_ACTION_PER_RUN} {', '.join(hits)}"))
    return {RUN_POLICIES: policies, FACT_EXTRACTORS: extractors, ENVELOPES: envelopes}


def _prefixed(prefix: str, name: str, *, then_slash: bool):
    """Whether an action names `name` after `prefix` (`mcp:<name>/...`, or
    `skill:<name>` exactly)."""
    full = f"{prefix}{name}"
    return (lambda a: isinstance(a, str) and a.startswith(full + "/")) if then_slash else (lambda a: a == full)


def mcp_server(db: Session, tenant_id: str, server_id: str, name: str, *, by_id: bool) -> Dict[str, List[NamingRule]]:
    """The rules naming the MCP server: by its name always, by its id when
    `by_id` (a delete)."""
    out = _actions(db, tenant_id, _prefixed("mcp:", name, then_slash=True))
    if by_id:
        out[GRANTS] = _grants(db, tenant_id, "mcp_tool", lambda t: _part(t) == server_id)
        out[ARGUMENT_POLICIES] = _argument_policies(db, tenant_id, "mcp_input", lambda t: _part(t) == server_id)
        out[DATA_SCOPES] = _data_scopes(db, tenant_id, lambda n: ":" not in _part(n) and _part(n) == server_id)
    return out


def skill(db: Session, tenant_id: str, name: str, version_id: Optional[str], *, last_version: bool
          ) -> Dict[str, List[NamingRule]]:
    """The rules naming one version of the skill by its id, and, when it is
    the name's last version, the rules naming the skill by its name."""
    out: Dict[str, List[NamingRule]] = {}
    ids = {version_id} if version_id else set()
    names = {name} if last_version else set()
    if not ids and not names:
        return out
    out[GRANTS] = _grants(db, tenant_id, "skill_exec", lambda t: _part(t) in ids | names)
    if names:
        out.update(_actions(db, tenant_id, _prefixed("skill:", name, then_slash=False)))
        out[DATA_SCOPES] = _data_scopes(db, tenant_id, lambda n: n == f"skill:{name}")
        out[ARGUMENT_POLICIES] = _argument_policies(db, tenant_id, "skill_input", lambda t: _part(t) == name)
    return out


def agent_card(db: Session, tenant_id: str, card_id: str, name: str, *, by_id: bool) -> Dict[str, List[NamingRule]]:
    """The rules naming the agent card: by its name always, by its id when
    `by_id` (a delete)."""
    out = _actions(db, tenant_id, _prefixed("a2a:", name, then_slash=False))
    out[DATA_SCOPES] = _data_scopes(db, tenant_id, lambda n: n == f"a2a:{name}")
    if by_id:
        out[GRANTS] = _grants(db, tenant_id, "a2a_call", lambda t: t == card_id)
    return out


def model(db: Session, tenant_id: str, name: str) -> Dict[str, List[NamingRule]]:
    """The rules naming the model by its name: `llm_call` grants."""
    return {GRANTS: _grants(db, tenant_id, "llm_call", lambda t: t == name)}


def refuse_if_named(what: str, change: str, used: Dict[str, Iterable[NamingRule]]) -> None:
    """409 `in_use` when a rule names the object; the sentence names every
    rule, and `used_by` lists them by kind."""
    from app.api.v1.models.admin.in_use import in_use

    used = {kind: list(rows) for kind, rows in used.items() if rows}
    if not used:
        return
    listed = "; ".join(r.name for rows in used.values() for r in rows)
    raise in_use(f"Cannot {change} {what}: these rules name it and would match nothing at the gateway: {listed}. "
                 "Change or remove them first.", **used)


def tables() -> list:
    """The tables the rules are read from: what a store that renames or
    deletes these objects must hold."""
    from app.database.models.agent_identity import AgentGrant, AgentIdentity
    from app.database.models.ai_system_data_scope import AISystemDataScope
    from app.database.models.argument_policy import ArgumentPolicy
    from app.database.models.resource_group import ResourceGroup
    from app.database.models.run_fact_extractor import RunFactExtractor
    from app.database.models.run_policy import RunPolicy

    return [m.__table__ for m in (ResourceGroup, AgentIdentity, AgentGrant, ArgumentPolicy, AISystemDataScope,
                                  RunPolicy, RunFactExtractor)]


__all__ = ["NamingRule", "agent_card", "mcp_server", "model", "refuse_if_named", "skill", "tables"]
