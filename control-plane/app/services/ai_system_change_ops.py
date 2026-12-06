# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The changes a preview can draft, and the one code that makes them

A change preview drafts a configuration change for an AI System and replays
it before anything is saved (`app/services/ai_system_change_preview.py`).
The change is a list of typed operations, each a write an administrator can
make through the Admin API today, on the terms a replay evaluates (the
contract closure's `autonomy_level`, bound models and MCP servers, agent
identities and their grants):

| `op` | the write it drafts | the route that makes it today |
|---|---|---|
| `set_autonomy_level` | the AI System's own autonomy level | `PATCH /v1/admin/resource-groups/{id}` |
| `bind_llm_model`, `unbind_llm_model` | a model bound to the AI System itself | `POST`/`DELETE .../resource-groups/{id}/llm-models` |
| `bind_server_config`, `unbind_server_config` | an MCP server config bound to it | `POST`/`DELETE .../resource-groups/{id}/server-configs` |
| `add_agent`, `remove_agent` | an agent identity acting as the AI System | `POST`/`DELETE .../agent-identities/{id}/memberships` |
| `set_agent_default_deny` | whether an action no grant matches is denied | `PATCH .../agent-identities/{id}` |
| `add_agent_grant`, `remove_agent_grant` | a grant of one of its agents | `POST`/`DELETE .../agent-identities/{id}/grants` |

[`apply_changes`] makes the writes, with the checks those routes make, and
returns what each write must be followed by (the admin-audit record and the
cache invalidation the route would publish). It is called twice for a
preview and in the same way both times:

* to **build** the draft, inside a savepoint that is always rolled back, so
  the closure resolver reads the configuration as it would be (one resolver,
  no second model of the closure) and nothing reaches the database;
* to **apply** it, in the request's transaction, followed by the effects.

So the draft is exactly what the apply writes; the apply checks that the
live closure then hashes to the previewed draft, and refuses otherwise.

This module writes rows and nothing else: it never commits, publishes an
invalidation, records an audit entry or notifies anyone
(`tests/test_ai_system_change_preview.py` holds that). Its callers do, and the
build path does none of it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Annotated, Any, Dict, List, Literal, Optional, Union

from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session
from ulid import ULID

from app.core.refusal import Refusal
from app.database.models.agent_identity import (
    AgentGrant,
    AgentIdentity,
    ResourceGroupAgentMember,
)
from app.database.models.ai_system_contract import AUTONOMY_LEVELS
from app.database.models.llm_model import LLModel
from app.database.models.resource_group import (
    ResourceGroup,
    resource_group_llm_models,
    resource_group_server_configs,
)
from app.database.models.server_config import ServerConfig

#: The code of every refusal of a change.
REFUSED = "change_preview_operation_refused"


# ---------------------------------------------------------------------------
# The operations
# ---------------------------------------------------------------------------


class _Op(BrutorModel):
    model_config = ConfigDict(extra="forbid")


class SetAutonomyLevel(_Op):
    op: Literal["set_autonomy_level"]
    level: Optional[str] = Field(
        None, description="autonomous | approval_required | restricted | suspended; null inherits"
    )


class BindLlmModel(_Op):
    op: Literal["bind_llm_model"]
    llm_model_id: str


class UnbindLlmModel(_Op):
    op: Literal["unbind_llm_model"]
    llm_model_id: str


class BindServerConfig(_Op):
    op: Literal["bind_server_config"]
    server_config_id: str


class UnbindServerConfig(_Op):
    op: Literal["unbind_server_config"]
    server_config_id: str


class AddAgent(_Op):
    op: Literal["add_agent"]
    agent_id: str
    role: str = "member"


class RemoveAgent(_Op):
    op: Literal["remove_agent"]
    agent_id: str


class SetAgentDefaultDeny(_Op):
    op: Literal["set_agent_default_deny"]
    agent_id: str
    default_deny: bool


class AddAgentGrant(_Op):
    op: Literal["add_agent_grant"]
    agent_id: str
    action_type: str = Field(..., description="llm_call | mcp_tool | a2a_call | skill_exec")
    target: str = "*"
    effect: str = Field(..., description="allow | deny | approval_required")
    constraints: Optional[Dict[str, Any]] = None
    expires_at: Optional[str] = None
    grant_id: Optional[str] = Field(
        None,
        description=(
            "Assigned when the preview is built, never by the caller: a grant's id is a term "
            "of the contract (its rate is counted per grant), so the applied grant is the "
            "previewed one."
        ),
    )


class RemoveAgentGrant(_Op):
    op: Literal["remove_agent_grant"]
    grant_id: str


ChangeOp = Annotated[
    Union[
        SetAutonomyLevel,
        BindLlmModel,
        UnbindLlmModel,
        BindServerConfig,
        UnbindServerConfig,
        AddAgent,
        RemoveAgent,
        SetAgentDefaultDeny,
        AddAgentGrant,
        RemoveAgentGrant,
    ],
    Field(discriminator="op"),
]

#: Every `op`, in the order of the table above.
OPS = (
    "set_autonomy_level",
    "bind_llm_model",
    "unbind_llm_model",
    "bind_server_config",
    "unbind_server_config",
    "add_agent",
    "remove_agent",
    "set_agent_default_deny",
    "add_agent_grant",
    "remove_agent_grant",
)

#: The operations on an agent identity, which need the permission the agent
#: routes need. The others need the AI System's.
AGENT_OPS = frozenset({"add_agent", "remove_agent", "set_agent_default_deny", "add_agent_grant", "remove_agent_grant"})

#: The audit action each operation is recorded under when applied: the one
#: the route that makes the write today records.
AUDIT_ACTIONS = {
    "set_autonomy_level": "resource_group_update",
    "bind_llm_model": "resource_group_add_llm_model",
    "unbind_llm_model": "resource_group_remove_llm_model",
    "bind_server_config": "resource_group_add_server_config",
    "unbind_server_config": "resource_group_remove_server_config",
    "add_agent": "agent_membership_create",
    "remove_agent": "agent_membership_delete",
    "set_agent_default_deny": "agent_identity_update",
    "add_agent_grant": "agent_grant_create",
    "remove_agent_grant": "agent_grant_delete",
}


# ---------------------------------------------------------------------------
# Effects
# ---------------------------------------------------------------------------


@dataclass
class Effect:
    """What one applied write must be followed by."""

    index: int
    op: str
    audit_action: str
    resource_type: str
    resource_id: str
    before: Optional[Dict[str, Any]] = None
    after: Optional[Dict[str, Any]] = None
    #: `(kind, id)` cache invalidations, as the route publishes them.
    invalidations: List[tuple] = field(default_factory=list)
    #: Agent ids whose identity, memberships or grants changed.
    agents: List[str] = field(default_factory=list)


def _refuse(index: int, op: str, message: str, status: int = 422) -> Refusal:
    return Refusal(status, REFUSED, f"Change {index + 1} ({op}): {message}", index=index, op=op)


def _parse_expiry(index: int, op: str, value: Optional[str]):
    if not value:
        return None
    from datetime import datetime

    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        raise _refuse(index, op, f"expires_at {value!r} is not a date and time") from None


# ---------------------------------------------------------------------------
# Applying
# ---------------------------------------------------------------------------


def _agent(db: Session, system: ResourceGroup, index: int, op: str, agent_id: str) -> AgentIdentity:
    from app.api.v1.endpoints.admin.agent_identity_deletion import refuse_if_deleted

    agent = (
        db.query(AgentIdentity)
        .filter(AgentIdentity.tenant_id == system.tenant_id, AgentIdentity.id == agent_id)
        .first()
    )
    if agent is None:
        raise _refuse(index, op, f"agent identity {agent_id!r} does not exist", 404)
    refuse_if_deleted(agent)
    return agent


def _member(db: Session, system: ResourceGroup, agent_id: str) -> Optional[ResourceGroupAgentMember]:
    return (
        db.query(ResourceGroupAgentMember)
        .filter(
            ResourceGroupAgentMember.tenant_id == system.tenant_id,
            ResourceGroupAgentMember.group_id == system.id,
            ResourceGroupAgentMember.agent_id == agent_id,
        )
        .first()
    )


def _own_agent(db: Session, system: ResourceGroup, index: int, op: str, agent_id: str) -> AgentIdentity:
    """An agent of this AI System: a preview drafts a change to the system, so
    an agent op reaches only an identity that acts as it."""
    agent = _agent(db, system, index, op, agent_id)
    if _member(db, system, agent_id) is None:
        raise _refuse(
            index, op,
            f"agent identity {agent.name!r} does not act as this AI System; add it first (add_agent)",
        )
    return agent


def apply_changes(db: Session, system: ResourceGroup, ops: List[Any], *, actor: Optional[str]) -> List[Effect]:
    """Make each write of `ops`, in order, with the checks its route makes.

    Raises `Refusal` (code `change_preview_operation_refused`, the operation's
    `index`) on the first that cannot be made. Flushes; never commits.
    """
    from app.services import grant_constraints, mcp_targets

    effects: List[Effect] = []
    for index, op in enumerate(ops):
        name = op.op
        effect = Effect(
            index=index, op=name, audit_action=AUDIT_ACTIONS[name],
            resource_type="resource_group", resource_id=system.id,
        )
        if name == "set_autonomy_level":
            if op.level is not None and op.level not in AUTONOMY_LEVELS:
                raise _refuse(index, name, f"autonomy level {op.level!r} is not one of {sorted(AUTONOMY_LEVELS)}")
            if (system.autonomy_level or None) == op.level:
                raise _refuse(index, name, f"the AI System's autonomy level is already {op.level!r}")
            effect.before = {"autonomy_level": system.autonomy_level}
            system.autonomy_level = op.level
            effect.after = {"autonomy_level": op.level}
            effect.invalidations = [("resource_group", system.id)]

        elif name == "bind_llm_model":
            from app.services.model_binding_defaults import portal_visible_for

            model = (
                db.query(LLModel)
                .filter(LLModel.id == op.llm_model_id, LLModel.tenant_id == system.tenant_id)
                .first()
            )
            if model is None:
                raise _refuse(index, name, f"LLM model {op.llm_model_id!r} does not exist", 404)
            from app.services import routing_group_bindings

            where = (
                (resource_group_llm_models.c.resource_group_id == system.id)
                & (resource_group_llm_models.c.llm_model_id == op.llm_model_id)
            )
            present = db.execute(resource_group_llm_models.select().where(where)).first()
            if present is not None and present.bound_via_routing_group_id is None:
                raise _refuse(index, name, f"model {model.name!r} is already bound to this AI System", 409)
            if present is not None:
                # Bound so far through a routing group: now directly.
                db.execute(resource_group_llm_models.update().where(where).values(
                    bound_via_routing_group_id=None, created_by=actor,
                    portal_visible=portal_visible_for(db, system, model)))
            else:
                db.execute(
                    resource_group_llm_models.insert().values(
                        resource_group_id=system.id,
                        llm_model_id=op.llm_model_id,
                        created_by=actor,
                        portal_visible=portal_visible_for(db, system, model),
                    )
                )
            routing_group_bindings.sync(db, system.tenant_id, actor=actor)
            effect.after = {"model_id": model.id, "model_name": model.name}
            effect.invalidations = [("model", model.id), ("resource_group", system.id)]

        elif name == "unbind_llm_model":
            where = (
                (resource_group_llm_models.c.resource_group_id == system.id)
                & (resource_group_llm_models.c.llm_model_id == op.llm_model_id)
            )
            present = db.execute(resource_group_llm_models.select().where(where)).first()
            if not present:
                raise _refuse(
                    index, name,
                    f"model {op.llm_model_id!r} is not bound to this AI System itself "
                    "(an inherited binding is removed where it is made)",
                    404,
                )
            if present.bound_via_routing_group_id is not None:
                raise _refuse(index, name, f"model {op.llm_model_id!r} is bound through routing group "
                              f"{present.bound_via_routing_group_id!r}, which the AI System binds: unbind the "
                              "routing group", 409)
            db.execute(resource_group_llm_models.delete().where(where))
            from app.services import routing_group_bindings

            routing_group_bindings.sync(db, system.tenant_id, actor=actor)
            effect.before = {"model_id": op.llm_model_id}
            effect.invalidations = [("model", op.llm_model_id), ("resource_group", system.id)]

        elif name == "bind_server_config":
            config = (
                db.query(ServerConfig)
                .filter(ServerConfig.id == op.server_config_id, ServerConfig.tenant_id == system.tenant_id)
                .first()
            )
            if config is None:
                raise _refuse(index, name, f"server config {op.server_config_id!r} does not exist", 404)
            if db.execute(
                resource_group_server_configs.select().where(
                    resource_group_server_configs.c.resource_group_id == system.id,
                    resource_group_server_configs.c.server_config_id == op.server_config_id,
                )
            ).first():
                raise _refuse(index, name, f"server config {config.name!r} is already bound to this AI System", 409)
            db.execute(
                resource_group_server_configs.insert().values(
                    resource_group_id=system.id, server_config_id=op.server_config_id, created_by=actor,
                )
            )
            effect.after = {"server_config_id": config.id, "server_name": config.name}
            effect.invalidations = [("mcp_server", config.id), ("resource_group", system.id)]

        elif name == "unbind_server_config":
            where = (
                (resource_group_server_configs.c.resource_group_id == system.id)
                & (resource_group_server_configs.c.server_config_id == op.server_config_id)
            )
            if not db.execute(resource_group_server_configs.select().where(where)).first():
                raise _refuse(
                    index, name,
                    f"server config {op.server_config_id!r} is not bound to this AI System itself "
                    "(an inherited binding is removed where it is made)",
                    404,
                )
            db.execute(resource_group_server_configs.delete().where(where))
            effect.before = {"server_config_id": op.server_config_id}
            effect.invalidations = [("mcp_server", op.server_config_id), ("resource_group", system.id)]

        elif name == "add_agent":
            agent = _agent(db, system, index, name, op.agent_id)
            if _member(db, system, op.agent_id) is not None:
                raise _refuse(index, name, f"agent identity {agent.name!r} already acts as this AI System", 409)
            row = ResourceGroupAgentMember(
                tenant_id=system.tenant_id, agent_id=agent.id, group_id=system.id,
                role=op.role, added_by=actor,
            )
            db.add(row)
            effect.resource_type, effect.resource_id = "agent_membership", agent.id
            effect.after = {"agent_id": agent.id, "group_id": system.id, "role": op.role}
            effect.agents = [agent.id]

        elif name == "remove_agent":
            agent = _agent(db, system, index, name, op.agent_id)
            row = _member(db, system, op.agent_id)
            if row is None:
                raise _refuse(index, name, f"agent identity {agent.name!r} does not act as this AI System", 404)
            effect.before = {"agent_id": agent.id, "group_id": system.id, "role": row.role}
            db.delete(row)
            effect.resource_type, effect.resource_id = "agent_membership", agent.id
            effect.agents = [agent.id]

        elif name == "set_agent_default_deny":
            agent = _own_agent(db, system, index, name, op.agent_id)
            if bool(agent.default_deny) == op.default_deny:
                raise _refuse(index, name, f"agent identity {agent.name!r} already has default_deny={op.default_deny}")
            effect.before = {"default_deny": bool(agent.default_deny)}
            agent.default_deny = op.default_deny
            effect.after = {"default_deny": op.default_deny}
            effect.resource_type, effect.resource_id = "agent_identity", agent.id
            effect.invalidations = [("agent_identity", agent.id)]
            effect.agents = [agent.id]

        elif name == "add_agent_grant":
            agent = _own_agent(db, system, index, name, op.agent_id)
            mcp_targets.refuse_grant_target(op.action_type, op.target)
            problems = grant_constraints.validate(op.action_type, op.constraints)
            if problems:
                raise grant_constraints.refusal(problems)
            try:
                grant = AgentGrant(
                    id=op.grant_id or f"grant-{ULID()}",
                    tenant_id=system.tenant_id,
                    agent_id=agent.id,
                    action_type=op.action_type,
                    target=op.target,
                    effect=op.effect,
                    constraints=op.constraints,
                    enabled=True,
                    expires_at=_parse_expiry(index, name, op.expires_at),
                    created_by=actor,
                )
            except ValueError as e:
                raise _refuse(index, name, str(e)) from None
            db.add(grant)
            effect.resource_type, effect.resource_id = "agent_grant", grant.id
            effect.after = {
                "agent_id": agent.id, "action_type": op.action_type, "target": op.target,
                "effect": op.effect, "constraints": op.constraints, "expires_at": op.expires_at,
            }
            effect.agents = [agent.id]

        elif name == "remove_agent_grant":
            grant = (
                db.query(AgentGrant)
                .filter(AgentGrant.tenant_id == system.tenant_id, AgentGrant.id == op.grant_id)
                .first()
            )
            if grant is None:
                raise _refuse(index, name, f"grant {op.grant_id!r} does not exist", 404)
            _own_agent(db, system, index, name, grant.agent_id)
            effect.before = {
                "agent_id": grant.agent_id, "action_type": grant.action_type, "target": grant.target,
                "effect": grant.effect,
            }
            db.delete(grant)
            effect.resource_type, effect.resource_id = "agent_grant", grant.id
            effect.agents = [grant.agent_id]

        else:  # pragma: no cover - the union admits nothing else
            raise _refuse(index, name, "is not an operation a preview can draft")
        db.flush()
        effects.append(effect)
    return effects


__all__ = [
    "AGENT_OPS",
    "AUDIT_ACTIONS",
    "ChangeOp",
    "Effect",
    "OPS",
    "REFUSED",
    "apply_changes",
]
