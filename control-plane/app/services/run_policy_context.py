# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a `consumes` policy is validated against, read from the database.

A `consumes` policy names a dependency edge of the AI System, an outcome of
the delegate's catalogue and the arguments of the tool it guards, so saving
one needs three things the rule does not carry (`ValidationContext`):

* the system's dependency edges (`{id, type, card, expected_outcomes}`):
  `type` is the edge's role, `card` the name of the delegate's agent card;
* the delegate's active outcome catalogue, by card name: the catalogue the
  delegate system declares now, which is the one its outcomes are judged
  against;
* the input properties of the tool the policy guards, from the MCP server's
  stored capabilities. A tool whose schema is not known (a skill, a server
  not yet discovered) is `None`: the pointers are then warned about, never
  refused.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.database.models.agent_card import AgentCard
from app.database.models.ai_system_dependency import AISystemDependency
from app.database.models.mcp_server import MCPServer
from app.database.models.resource_group import ResourceGroup
from app.services.ai_system_outcome_catalogue import validate_catalogue


def dependency_edges(db: Session, tenant_id: str, system_id: str) -> List[Dict[str, Any]]:
    """The system's dependency edges the way a policy names them."""
    rows = (
        db.query(AISystemDependency)
        .filter(AISystemDependency.tenant_id == tenant_id, AISystemDependency.ai_system_id == system_id)
        .all()
    )
    cards = {}
    card_ids = [r.agent_card_id for r in rows if r.agent_card_id]
    if card_ids:
        cards = {
            c.id: c.name
            for c in db.query(AgentCard).filter(AgentCard.tenant_id == tenant_id, AgentCard.id.in_(card_ids)).all()
        }
    return [
        {
            "id": r.id,
            "type": r.role,
            "card": cards.get(r.agent_card_id),
            "delegate_system_id": r.depends_on_system_id,
            "expected_outcomes": list(r.expected_outcomes or []),
        }
        for r in rows
    ]


def delegate_catalogue(db: Session, tenant_id: str, system_id: Optional[str]) -> List[Dict[str, Any]]:
    """The outcome catalogue a delegate system declares now (normalised)."""
    if not system_id:
        return []
    delegate = (
        db.query(ResourceGroup).filter(ResourceGroup.id == system_id, ResourceGroup.tenant_id == tenant_id).first()
    )
    if delegate is None:
        return []
    try:
        return validate_catalogue(delegate.declared_outcomes) or []
    except ValueError:
        return []


def input_properties(db: Session, tenant_id: str, action: str) -> Optional[List[str]]:
    """The property names of a tool's input schema, or None when no schema
    is known for the action."""
    if not action.startswith("mcp:"):
        return None
    server_name, _, tool_name = action[len("mcp:"):].partition("/")
    server = db.query(MCPServer).filter(MCPServer.tenant_id == tenant_id, MCPServer.name == server_name).first()
    capabilities = server.capabilities if server is not None else None
    tools = (capabilities or {}).get("tools") if isinstance(capabilities, dict) else None
    for tool in tools or ():
        if isinstance(tool, dict) and tool.get("name") == tool_name:
            schema = tool.get("inputSchema")
            if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                return sorted(schema["properties"])
            return None
    return None


def fill_consumes_context(db: Session, tenant_id: str, system_id: str, rule: Dict[str, Any], ctx: Any) -> None:
    """Fill `ctx` (a `ValidationContext`) for validating `rule`, a `consumes`
    policy: only what it names is read."""
    ctx.dependencies = dependency_edges(db, tenant_id, system_id)
    outcome = rule.get("outcome")
    edge_id = outcome.get("dependency") if isinstance(outcome, dict) else None
    for edge in ctx.dependencies:
        if edge["id"] == edge_id and edge["type"] == "shared_service" and edge["card"]:
            ctx.catalogues[edge["card"]] = delegate_catalogue(db, tenant_id, edge["delegate_system_id"])
    applies = rule.get("applies_to")
    action = applies.get("action") if isinstance(applies, dict) else None
    if isinstance(action, str):
        ctx.schemas[action] = input_properties(db, tenant_id, action)
