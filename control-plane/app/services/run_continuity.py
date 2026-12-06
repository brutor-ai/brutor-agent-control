# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Run continuity: how strictly an AI System asks its callers to keep their
steps in one gateway run.

A step joins its run in one of four ways: it echoes the **run handle** the
gateway issued to the same principal, it arrives with a **verified
delegation chain**, it **asserts** a run id of its own, or it carries
nothing the gateway accepts and a run is **minted** for it. Only the first
two prove the step belongs to the run. An AI System says how much proof it
asks for:

* `optional`: none; every step is recorded with how it joined.
* `required_for_protected`: a **protected action** (a tool, skill or agent
  an enforced data-scope rule names) is refused without a handle or a chain.
* `required`: every governed step is, model calls included.

## The effective value

The value that binds a step is the strictest over the AI Systems of the
acting group's chain, root first. Each AI System's value is its stored
setting or its production default, whichever is stricter: an AI System in
production (`active` or `deprecated`) with an enforced data-scope rule
defaults to `required_for_protected`. An explicit `optional` therefore never
relaxes the production default, and a parent's `required` binds every
descendant. A plain group's stored value is never read.

The gateway computes the same value for every step
(`run_identity.rs`); the shared run-identity cases (`continuity_cases`) pin
the two implementations to one answer.

## Principal ceilings

The gateway always bounds what one principal may start and hold open in an
AI System, whatever its run continuity: 200 new runs an hour and 50 open
runs unless the operating envelope declares otherwise. A declared term
wins, higher or lower (`ceiling_cases`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from sqlalchemy.orm import Session

from app.database.models.ai_asset import LIFECYCLE_ACTIVE, LIFECYCLE_DEPRECATED
from app.database.models.resource_group import (
    RUN_CONTINUITY_LEVELS,
    RUN_CONTINUITY_OPTIONAL,
    RUN_CONTINUITY_REQUIRED,
    RUN_CONTINUITY_REQUIRED_FOR_PROTECTED,
    GroupType,
    ResourceGroup,
)
from app.services.ai_system_envelope import (
    DEFAULT_NEW_RUNS_WINDOW_SECONDS,
    TERM_MAX_NEW_RUNS_PER_WINDOW,
    TERM_MAX_OPEN_RUNS_PER_PRINCIPAL,
    TERM_NEW_RUNS_WINDOW_SECONDS,
)
from app.core.sync_bridge import block_on
from app.services import admin_audit
from app.services.cache_invalidation import invalidate_proxy_cache

#: The values, loosest first: a stricter value wins wherever two meet.
LEVELS: Tuple[str, ...] = RUN_CONTINUITY_LEVELS
_RANK = {value: i for i, value in enumerate(LEVELS)}

#: The stages whose systems default to `required_for_protected` when an
#: enforced data-scope rule protects something. `retired` is not one: a
#: retired system takes no traffic to protect.
PRODUCTION_STAGES: Tuple[str, ...] = (LIFECYCLE_ACTIVE, LIFECYCLE_DEPRECATED)

#: Where the effective value comes from.
SOURCE_SETTING = "setting"
SOURCE_PRODUCTION_DEFAULT = "production_default"

#: The principal ceilings the gateway applies where the envelope declares
#: nothing, whatever the run continuity.
DEFAULT_MAX_NEW_RUNS_PER_WINDOW = 200
DEFAULT_NEW_RUNS_WINDOW = DEFAULT_NEW_RUNS_WINDOW_SECONDS
DEFAULT_MAX_OPEN_RUNS_PER_PRINCIPAL = 50

#: Where each principal ceiling comes from.
CEILING_ENVELOPE = "envelope"
CEILING_DEFAULT = "default"
CEILING_TERMS: Tuple[str, ...] = (
    TERM_MAX_NEW_RUNS_PER_WINDOW,
    TERM_NEW_RUNS_WINDOW_SECONDS,
    TERM_MAX_OPEN_RUNS_PER_PRINCIPAL,
)

#: How a step joined its run (`trace_continuity` → continuity).
CONTINUITY_HANDLE = "handle"
CONTINUITY_CHAIN = "chain"
CONTINUITY_ASSERTED = "asserted"
CONTINUITY_MINTED = "minted"
CONTINUITY_KINDS: Tuple[str, ...] = (
    CONTINUITY_HANDLE, CONTINUITY_CHAIN, CONTINUITY_ASSERTED, CONTINUITY_MINTED,
)
#: The `trace_continuity` values that prove a step belongs to its run.
PROVEN_TRACE_CONTINUITY: Tuple[str, ...] = ("handle", "verified")
_TRACE_TO_CONTINUITY = {
    "handle": CONTINUITY_HANDLE,
    "verified": CONTINUITY_CHAIN,
    "client_asserted": CONTINUITY_ASSERTED,
}

#: Where a protected action comes from (run policies add their own later).
PROTECTED_BY_DATA_SCOPE = "data_scope"
#: The data-scope rule prefix of a tool call a model asks for: it protects
#: nothing at the gateway, where the inference request is not the call.
_MODEL_RULE_PREFIX = "model:"

#: Why a step is refused for continuity.
REFUSE_PROTECTED_ACTION = "protected_action"
REFUSE_CONTINUITY_REQUIRED = "continuity_required"

#: The kinds of governed step (`run_controls::StepKind`).
STEP_ACTION = "action"
STEP_MODEL_CALL = "model_call"
STEP_PART_OF_ACTION = "part_of_action"


def rank(value: Optional[str]) -> int:
    """The strictness of a value. One this code does not know is read as
    `required`: a value nobody can interpret must not loosen anything."""
    return _RANK.get(value or "", _RANK[RUN_CONTINUITY_REQUIRED])


def known(value: Optional[str]) -> str:
    """`value`, or `required` for one this code does not know."""
    return value if value in _RANK else RUN_CONTINUITY_REQUIRED


def stricter(a: str, b: str) -> str:
    """The stricter of two values (`a` on a tie); an unknown one is read as
    `required`."""
    a, b = known(a), known(b)
    return b if rank(b) > rank(a) else a


def continuity_of(trace_continuity: Optional[str]) -> str:
    """How a recorded step joined its run, from its sealed
    `trace_continuity`: a handle, a verified chain, an asserted id, or
    nothing the gateway accepted (every other value)."""
    return _TRACE_TO_CONTINUITY.get(trace_continuity or "", CONTINUITY_MINTED)


# ---------------------------------------------------------------------------
# The effective value (pure)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChainNode:
    """One group of the acting group's chain, as the rule reads it."""

    id: str
    is_ai_system: bool
    stage: Optional[str]
    stored: str
    has_enforce_rule: bool


@dataclass(frozen=True)
class Effective:
    value: str
    #: `setting` or `production_default`; None when the value is `optional`.
    source_kind: Optional[str] = None
    #: The AI System whose value it is.
    source_group_id: Optional[str] = None

    def source(self) -> Optional[Dict[str, str]]:
        if self.source_kind is None:
            return None
        return {"kind": self.source_kind, "group_id": self.source_group_id}


def production_default(stage: Optional[str], has_enforce_rule: bool) -> str:
    """What an AI System at `stage` asks for when it declares nothing."""
    if stage in PRODUCTION_STAGES and has_enforce_rule:
        return RUN_CONTINUITY_REQUIRED_FOR_PROTECTED
    return RUN_CONTINUITY_OPTIONAL


def effective(chain: Sequence[ChainNode]) -> Effective:
    """The value that binds a step acting in the last group of `chain`
    (root first): the strictest AI System value, the first node on a tie."""
    best: Optional[Tuple[str, str, str]] = None
    for node in chain:
        if not node.is_ai_system:
            continue
        default = production_default(node.stage, node.has_enforce_rule)
        value = stricter(node.stored, default)
        kind = SOURCE_SETTING if rank(node.stored) > rank(default) else SOURCE_PRODUCTION_DEFAULT
        if best is None or rank(value) > rank(best[0]):
            best = (value, kind, node.id)
    if best is None or best[0] == RUN_CONTINUITY_OPTIONAL:
        return Effective(RUN_CONTINUITY_OPTIONAL)
    return Effective(best[0], best[1], best[2])


# ---------------------------------------------------------------------------
# Principal ceilings (pure)
# ---------------------------------------------------------------------------


def _declared(envelope: Optional[Mapping[str, Any]], term: str) -> Optional[int]:
    """A declared, positive whole term; anything else is undeclared (the
    gateway's reading: a malformed bound is never a cap of zero)."""
    value = (envelope or {}).get(term)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return None
    return int(value)


def principal_ceilings(envelope: Optional[Mapping[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """What the gateway bounds one principal by in this AI System: each
    ceiling's value and where it comes from (`envelope`, else `default`).
    Always on: the run continuity changes none of them."""

    def ceiling(term: str, default: int) -> Dict[str, Any]:
        declared = _declared(envelope, term)
        if declared is not None:
            return {"value": declared, "source": CEILING_ENVELOPE}
        return {"value": default, "source": CEILING_DEFAULT}

    return {
        TERM_MAX_NEW_RUNS_PER_WINDOW: ceiling(TERM_MAX_NEW_RUNS_PER_WINDOW, DEFAULT_MAX_NEW_RUNS_PER_WINDOW),
        TERM_NEW_RUNS_WINDOW_SECONDS: ceiling(TERM_NEW_RUNS_WINDOW_SECONDS, DEFAULT_NEW_RUNS_WINDOW),
        TERM_MAX_OPEN_RUNS_PER_PRINCIPAL: ceiling(
            TERM_MAX_OPEN_RUNS_PER_PRINCIPAL, DEFAULT_MAX_OPEN_RUNS_PER_PRINCIPAL
        ),
    }


# ---------------------------------------------------------------------------
# Protected actions (pure)
# ---------------------------------------------------------------------------


def _rule_tools(config: Optional[Mapping[str, Any]]) -> List[str]:
    tools: List[str] = []
    for rule in (config or {}).get("rules") or []:
        tool = rule.get("tool") if isinstance(rule, Mapping) else rule
        if isinstance(tool, str) and tool:
            tools.append(tool)
    return tools


def has_enforce_rule(config: Optional[Mapping[str, Any]]) -> bool:
    """Whether a data-scope config enforces at least one rule."""
    return bool(config) and config.get("mode") == "enforce" and bool(_rule_tools(config))


def protected_names(config: Optional[Mapping[str, Any]]) -> List[str]:
    """The data-scope names an enforced config protects, in rule order, each
    once: an MCP tool's `<server id>/<tool>`, `skill:<name>`, `a2a:<card
    name>`. A `model:` rule protects nothing at the gateway. A stored rule
    that names no server is listed as what the gateway reads it as
    (`*/<tool>`: the tool on every server)."""
    from app.database.models.ai_system_data_scope import unreadable_reading

    if not config or config.get("mode") != "enforce":
        return []
    out: List[str] = []
    for tool in _rule_tools(config):
        if tool.startswith(_MODEL_RULE_PREFIX):
            continue
        name = unreadable_reading(tool) or tool
        if name not in out:
            out.append(name)
    return out


def is_protected(config: Optional[Mapping[str, Any]], kind: str, data_scope_name: Optional[str]) -> bool:
    """Whether a step is a protected action, as the gateway decides it
    (`data_scope::names`): an action that an enforced rule governs (a surface
    name exactly; an MCP name on its server and its tool, case-sensitive),
    or one the rules cannot judge (a name or a stored rule naming no server:
    fail closed)."""
    from app.database.models.ai_system_data_scope import rule_covers, stored_entries, unjudgeable

    if kind != STEP_ACTION or data_scope_name is None:
        return False
    if not config or config.get("mode") != "enforce" or data_scope_name.startswith(_MODEL_RULE_PREFIX):
        return False
    if any(rule_covers(tool, data_scope_name) for tool in _rule_tools(config)):
        return True
    entries = stored_entries(config.get("rules"), config.get("unscoped_tools"))
    return unjudgeable(entries, data_scope_name) is not None


def judge(
    effective_value: str,
    config: Optional[Mapping[str, Any]],
    kind: str,
    data_scope_name: Optional[str],
    continuity: str,
    principal_ref: Optional[str],
) -> Tuple[bool, Optional[str]]:
    """`(protected, refusal)`: what the effective value asks of one step.
    A caller without a principal (a platform service) is never judged: it
    cannot hold a handle. A handle or a verified chain always passes."""
    protected = is_protected(config, kind, data_scope_name)
    if principal_ref is None or continuity in (CONTINUITY_HANDLE, CONTINUITY_CHAIN):
        return protected, None
    if effective_value == RUN_CONTINUITY_REQUIRED:
        return protected, REFUSE_CONTINUITY_REQUIRED
    if effective_value == RUN_CONTINUITY_REQUIRED_FOR_PROTECTED and protected:
        return protected, REFUSE_PROTECTED_ACTION
    return protected, None


# ---------------------------------------------------------------------------
# From the database
# ---------------------------------------------------------------------------


def data_scope_configs(db: Session, tenant_id: str, system_ids: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    """The data-scope config of each AI System that has one: `mode`, the
    rule tools and the unscoped entries."""
    from app.database.models.ai_system_data_scope import AISystemDataScope

    ids = list(dict.fromkeys(system_ids))
    if not ids:
        return {}
    rows = (
        db.query(AISystemDataScope)
        .filter(AISystemDataScope.tenant_id == tenant_id, AISystemDataScope.ai_system_id.in_(ids))
        .all()
    )
    return {
        r.ai_system_id: {
            "mode": r.mode,
            "rules": list(r.rules or []),
            "unscoped_tools": list(r.unscoped_tools or []),
        }
        for r in rows
    }


def chain_nodes(
    db: Session, group: ResourceGroup, *, stages: Optional[Mapping[str, str]] = None
) -> List[ChainNode]:
    """`group`'s chain, root first, as the rule reads it. `stages` replaces
    the stage of the groups it names (the gate judges a system at the stage
    it is moving to)."""
    chain = group.get_ancestors(include_self=True)
    systems = [g.id for g in chain if g.group_type == GroupType.AI_SYSTEM]
    configs = data_scope_configs(db, group.tenant_id, systems)
    stages = stages or {}
    return [
        ChainNode(
            id=g.id,
            is_ai_system=g.group_type == GroupType.AI_SYSTEM,
            stage=stages.get(g.id, g.lifecycle_stage),
            stored=g.run_continuity or RUN_CONTINUITY_OPTIONAL,
            has_enforce_rule=has_enforce_rule(configs.get(g.id)),
        )
        for g in chain
    ]


def resolve(db: Session, group: ResourceGroup, *, stages: Optional[Mapping[str, str]] = None) -> Effective:
    """The value that binds a step acting in `group`."""
    return effective(chain_nodes(db, group, stages=stages))


def system_config(db: Session, system: ResourceGroup) -> Optional[Dict[str, Any]]:
    """The AI System's own data-scope config, or None."""
    return data_scope_configs(db, system.tenant_id, [system.id]).get(system.id)


def protected_actions(db: Session, system: ResourceGroup) -> List[Dict[str, str]]:
    """The actions this AI System protects, for the console: what an
    enforced data-scope rule of its own names."""
    return [
        {"action": name, "source": PROTECTED_BY_DATA_SCOPE}
        for name in protected_names(system_config(db, system))
    ]


def continuity_counts(db: Session, tenant_id: str, root_task_id: str) -> Optional[Dict[str, int]]:
    """How a run's steps joined it: one count per kind, over its steps (its
    opening is not one); None when no step of it is on record."""
    from sqlalchemy import func

    from app.constants.proxy import NOT_A_CALL_PROXY_TYPES
    from app.database.models.proxy_log import ProxyLog

    rows = (
        db.query(ProxyLog.trace_continuity, func.count(ProxyLog.id))
        .filter(ProxyLog.tenant_id == tenant_id, ProxyLog.root_task_id == root_task_id,
                ProxyLog.proxy_type.notin_(NOT_A_CALL_PROXY_TYPES))
        .group_by(ProxyLog.trace_continuity)
        .all()
    )
    if not rows:
        return None
    counts = {kind: 0 for kind in CONTINUITY_KINDS}
    for sealed, n in rows:
        counts[continuity_of(sealed)] += int(n)
    return counts


def settings(db: Session, system: ResourceGroup) -> Dict[str, Any]:
    """The run-continuity answer of an AI System: its stored value, what
    binds its steps and why, what it protects, and the principal ceilings."""
    from app.services import ai_system_contract_service as contracts

    eff = resolve(db, system)
    return {
        "ai_system_id": system.id,
        "run_continuity": system.run_continuity or RUN_CONTINUITY_OPTIONAL,
        "effective": eff.value,
        "effective_source": eff.source(),
        "protected_actions": protected_actions(db, system),
        "principal_ceilings": principal_ceilings(system.operating_envelope),
        "config_drifted": contracts.is_config_drifted(db, system),
    }


# --- the writes (the REST endpoints' and configuration as code's) -------------


def check_run_continuity(value: Any, skill_activation: Optional[str]) -> None:
    """The save-time checks of a run continuity against the system's skill
    activation (as it is, or as it will be): 422 refusals."""
    from app.core.refusal import Refusal
    from app.database.models.resource_group import (
        RUN_CONTINUITY_LEVELS,
        RUN_CONTINUITY_REQUIRED,
        SKILL_ACTIVATION_REQUIRED,
    )

    if value not in RUN_CONTINUITY_LEVELS:
        raise Refusal(
            422,
            "run_continuity_invalid",
            f"{value!r} is not a run continuity; use one of {', '.join(RUN_CONTINUITY_LEVELS)}",
            allowed=list(RUN_CONTINUITY_LEVELS),
        )
    if skill_activation == SKILL_ACTIVATION_REQUIRED and value != RUN_CONTINUITY_REQUIRED:
        raise Refusal(
            422,
            "run_continuity_needed_by_skill_activation",
            "The AI System requires skill activation handles, which needs run_continuity "
            "'required'; set skill_activation to 'optional' first",
        )


def check_skill_activation(skill_activation: Any, run_continuity: Optional[str]) -> None:
    """The save-time check of a skill activation against the system's run
    continuity (as it is, or as it will be)."""
    from app.core.refusal import Refusal
    from app.database.models.resource_group import RUN_CONTINUITY_REQUIRED, SKILL_ACTIVATION_REQUIRED

    if skill_activation == SKILL_ACTIVATION_REQUIRED and run_continuity != RUN_CONTINUITY_REQUIRED:
        raise Refusal(
            422,
            "skill_activation_needs_run_continuity",
            "skill_activation 'required' needs run_continuity 'required': a handle is bound to its run",
            run_continuity=run_continuity,
        )


def put_run_continuity(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str,
                       system: ResourceGroup, run_continuity: str, logger: Any) -> str:
    """Declare the AI System's run continuity (full replace), audited, the
    gateway told at the commit. The caller commits."""

    check_run_continuity(run_continuity, system.skill_activation)
    before = {"run_continuity": system.run_continuity}
    system.run_continuity = run_continuity
    admin_audit.record(request, db, admin, admin_type, action="ai_system_run_continuity_update",
                       resource_type="ai_system", resource_id=system.id, tenant_id=tenant_id,
                       before=before, after={"run_continuity": run_continuity})
    db.flush()
    # The gateway reads the value with the cached group chain; a
    # resource_group message drops the tenant's groups, so every group
    # below this system (which inherits the value) is read again too.
    block_on(invalidate_proxy_cache(request, "resource_group", tenant_id, system.id, "update"))
    logger.info(
        "AI System run continuity updated",
        extra={"tenant_id": tenant_id, "ai_system_id": system.id, "run_continuity": run_continuity,
               "actor": getattr(admin, "username", None)},
    )
    return run_continuity


def put_skill_activation(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str,
                         system: ResourceGroup, skill_activation: str, ttl_secs: Optional[int],
                         logger: Any) -> Dict[str, Any]:
    """Declare whether the AI System's calls must present their skill
    activation handle, and its TTL (full replace), audited, the gateway told
    at the commit. The caller commits. Answers `{skill_activation, ttl_secs}`."""

    check_skill_activation(skill_activation, system.run_continuity)
    before = {"skill_activation": system.skill_activation, "ttl_secs": system.skill_activation_ttl_secs}
    system.skill_activation = skill_activation
    system.skill_activation_ttl_secs = ttl_secs
    after = {"skill_activation": skill_activation, "ttl_secs": ttl_secs}
    admin_audit.record(request, db, admin, admin_type, action="ai_system_skill_activation_update",
                       resource_type="ai_system", resource_id=system.id, tenant_id=tenant_id,
                       before=before, after=after)
    db.flush()
    # The gateway reads the settings with the cached group chain.
    block_on(invalidate_proxy_cache(request, "resource_group", tenant_id, system.id, "update"))
    logger.info(
        "AI System skill activation updated",
        extra={"tenant_id": tenant_id, "ai_system_id": system.id, **after,
               "actor": getattr(admin, "username", None)},
    )
    return after

__all__ = [
    "check_run_continuity",
    "check_skill_activation",
    "put_run_continuity",
    "put_skill_activation",
    "LEVELS",
    "PRODUCTION_STAGES",
    "ChainNode",
    "Effective",
    "effective",
    "production_default",
    "principal_ceilings",
    "has_enforce_rule",
    "protected_names",
    "is_protected",
    "judge",
    "continuity_of",
    "continuity_counts",
    "chain_nodes",
    "resolve",
    "protected_actions",
    "settings",
]
