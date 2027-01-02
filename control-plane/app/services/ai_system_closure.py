# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Resolving an AI System's closure

The contract is a **serialization of an existing computation**, not new
policy logic. An AI System is a resource group (Design Note 002), so "everything
that governs this system" is the resolved closure of that group, and both
composition rules already exist in the platform:

  * **Resources compose additively up the parent chain, gated by
    `inherit_from_parent`.** The walk stops at the first group that does
    not inherit — that group's own bindings still count, its ancestors' do
    not. This mirrors `resolve_effective_groups` in
    `brutor-gateway-core/src/routes/portal_common.rs`, including its
    10-level bound, because a contract that describes different resources
    from the ones the proxy will actually grant is worse than no contract.

  * **Limits and governance compose restrictively, min-wins.** A parent
    cannot be loosened by a child.

## Why this module produces a plain dict

The output is hashed. Every value in it therefore has to be JSON-native,
ordered deterministically, and free of anything incidental — timestamps of
when the resolution ran, database row ids that change on reseed, Python
set ordering. Two resolutions of an unchanged configuration must produce
byte-identical output or the hash means nothing and every sweep looks like
a config change.

That is also why nothing here is a Pydantic model: Pydantic strips
undeclared fields, and a field silently dropped from a *contract* is a
control that quietly stops being on the record.

## What is deliberately excluded

  * **Secrets and credentials.** A contract is shown to auditors. It names
    which API key binding applies, never the key.
  * **Anything mutable that is not a control** — descriptions, icons,
    colours, `updated_at`. Including them would make a cosmetic edit
    produce a new contract version and a "config changed" alert, which is
    the fastest way to teach an operator to ignore contract diffs.
"""

from __future__ import annotations

import copy
import hashlib
import json

from typing import Any, Dict, List, Optional, Set

from sqlalchemy.orm import Session

from app.database.models.agent_identity import (
    AgentGrant,
    AgentIdentity,
    ResourceGroupAgentMember,
)
from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills
from app.database.models.kb_collection import KbCollection, resource_group_kb_collections
from app.database.models.ai_system_runtime_hooks import MODE_OFF, AISystemRuntimeHooks
from app.database.models.ai_system_contract import (
    DEFAULT_AUTONOMY_LEVEL,
    hash_closure,
    resolve_autonomy,
)
from app.database.models.llm_model import LLModel
from app.database.models.resource_group import (
    RUN_CONTINUITY_OPTIONAL,
    ResourceGroup,
    resource_group_llm_models,
    resource_group_mcp_capabilities,
    resource_group_server_configs,
)
from app.database.models.server_config import ServerConfig

#: Bump when the *shape* changes in a way that makes old hashes
#: incomparable. Stored inside the closure so a contract minted by an older
#: version is self-describing rather than silently mis-diffed.
#: Bumped to 2 when `lifecycle_stage` was removed from the closure. A
#: contract is a snapshot of the *controls* that govern a system; the
#: lifecycle stage is the system's position in its own promotion workflow,
#: and promoting a contract is exactly what advances it. Including it meant
#: every contract invalidated itself the moment it was promoted — the live
#: closure no longer matched the one that had just been signed, so every
#: system reported "running configuration nobody approved" forever. The
#: stage at promotion is still recorded, on `contracts.lifecycle_stage_at_promotion`.
#: Bumped to 3 when `intended_clients` became the typed pair
#: `intended_client_labels` / `intended_client_systems`. Renaming a hashed key
#: changes every closure's canonical JSON, so contracts minted at v2 are not
#: hash-comparable with v3 closures — the version says so.
#: Bumped to 4 when the closure began to state every term a replay evaluates
#: (the Core Gateway's `services/replay/contract.rs`; the shared statement is
#: `core-gateway/tests/fixtures/replay_contract_terms.json`): each bound
#: model's `model_name`, each bound server's `mcp_server_id` and
#: `virtual_server_id`, each identity's `default_deny`, and each grant's
#: `id`. A replay evaluates the contract it names and nothing live, so a term
#: the contract does not state is a decision it cannot take; it refuses a
#: contract below this version.
#: Bumped to 5 when each bound skill began to declare its `version` and
#: `content_hash` (the digest of the version's content manifest): the
#: identity the Core Gateway checks the skill it resolved against
#: (`services/skill_contract.rs`), so a version the contract does not name is
#: detected. Every skill entry gained two hashed keys, so v4 closures are not
#: hash-comparable with v5 ones.
CLOSURE_SCHEMA_VERSION = 5

#: Matches the Rust walk's bound. A cycle in `parent_group_id` should be
#: impossible, but "should be" is not a reason to write an unbounded loop
#: in something that runs on promotion.
MAX_HIERARCHY_DEPTH = 10

#: Governance/limit blobs on the resource group, in the order they appear
#: in the contract.
_LIMIT_FIELDS = (
    ("llm", "llm_global_limits"),
    ("mcp", "mcp_global_limits"),
    ("skill", "skill_global_limits"),
    ("media", "media_global_limits"),
)
_GOVERNANCE_FIELDS = (
    ("llm", "llm_global_governance"),
    ("mcp", "mcp_global_governance"),
    ("skill", "skill_global_governance"),
    ("media", "media_global_governance"),
)


# ---------------------------------------------------------------------------
# Hierarchy
# ---------------------------------------------------------------------------


def inheritance_chain(system: ResourceGroup) -> List[ResourceGroup]:
    """The groups whose resources this system can reach, nearest first.

    Always includes the system itself. Walks up while each group inherits,
    and stops at the first that does not — that group is included (its own
    bindings apply), its ancestors are not.
    """
    chain: List[ResourceGroup] = [system]
    current = system
    for _ in range(MAX_HIERARCHY_DEPTH):
        if not current.inherit_resources:
            break
        parent = current.parent_group
        if parent is None:
            break
        chain.append(parent)
        current = parent
    return chain


# ---------------------------------------------------------------------------
# Restrictive merge
# ---------------------------------------------------------------------------


def merge_restrictive(blobs: List[Optional[Dict[str, Any]]]) -> Dict[str, Any]:
    """Min-wins merge of limit/governance blobs, nearest-first order.

    Numbers take the minimum, booleans take `True` (the restrictive value),
    nested dicts recurse. A key present in only one layer survives — a
    parent that sets a cap the child never mentions still caps the child.
    """
    merged: Dict[str, Any] = {}
    for blob in blobs:
        if not isinstance(blob, dict):
            continue
        for key, value in blob.items():
            if key not in merged:
                merged[key] = value
                continue
            merged[key] = _strictest(merged[key], value)
    return merged


def _strictest(existing: Any, incoming: Any) -> Any:
    if isinstance(existing, dict) and isinstance(incoming, dict):
        return merge_restrictive([existing, incoming])
    if existing is None:
        return incoming
    if incoming is None:
        return existing
    # bool before int: bool is a subclass of int in Python, and `min` over
    # two bools would silently answer the wrong question.
    if isinstance(existing, bool) or isinstance(incoming, bool):
        return bool(existing) or bool(incoming)
    if isinstance(existing, (int, float)) and isinstance(incoming, (int, float)):
        return min(existing, incoming)
    # Non-comparable (strings, lists): the nearer layer already won by
    # being first, so keep it rather than letting an ancestor override.
    return existing


# ---------------------------------------------------------------------------
# Composition
# ---------------------------------------------------------------------------


def _binding_rows(db: Session, table, group_ids: List[str], id_column: str):
    return (
        db.query(table)
        .filter(table.c.resource_group_id.in_(group_ids))
        .order_by(table.c.resource_group_id, getattr(table.c, id_column))
        .all()
    )


# The four resolvers below keep to the group's own tenant: the link tables do
# not (single-column keys), and the gateway serves a group nothing of another
# tenant, so a row that crosses tenants is no part of what governs the system.


def _llm_models(db: Session, chain: List[ResourceGroup]) -> List[Dict[str, Any]]:
    ids = [g.id for g in chain]
    rows = _binding_rows(db, resource_group_llm_models, ids, "llm_model_id")
    if not rows:
        return []
    models = {
        m.id: m
        for m in db.query(LLModel).filter(
            LLModel.id.in_({r.llm_model_id for r in rows}),
            LLModel.tenant_id == chain[0].tenant_id,
        )
    }
    rows = [r for r in rows if r.llm_model_id in models]
    out = []
    for r in rows:
        model = models.get(r.llm_model_id)
        out.append(
            {
                "id": r.llm_model_id,
                "name": getattr(model, "name", None),
                # What a call asks for: a recorded completion names the model
                # by `name` or by its provider model name.
                "model_name": getattr(model, "model_name", None),
                "provider_id": getattr(model, "provider_id", None),
                "bound_via": r.resource_group_id,
                "inherited": r.resource_group_id != chain[0].id,
                "portal_visible": bool(r.portal_visible),
                "auto_bound": bool(getattr(r, "auto_bound", False)),
                # Bound because the group binds this routing group and the
                # model is a member of it ("yes, via routing group G").
                "via_routing_group": getattr(r, "bound_via_routing_group_id", None),
                "limits": r.limits or {},
            }
        )
    return _dedupe_nearest_first(out, chain)


def _mcp_servers(db: Session, chain: List[ResourceGroup]) -> List[Dict[str, Any]]:
    ids = [g.id for g in chain]
    rows = _binding_rows(db, resource_group_server_configs, ids, "server_config_id")
    if not rows:
        return []
    configs = {
        c.id: c
        for c in db.query(ServerConfig).filter(
            ServerConfig.id.in_({r.server_config_id for r in rows}),
            ServerConfig.tenant_id == chain[0].tenant_id,
        )
    }
    rows = [r for r in rows if r.server_config_id in configs]
    prices = _server_prices(db, chain[0].tenant_id, configs.values())
    out = []
    for r in rows:
        cfg = configs.get(r.server_config_id)
        out.append(
            {
                "id": r.server_config_id,
                "name": getattr(cfg, "name", None),
                # The server a call reaches through this binding (a recorded
                # MCP step names it, not the binding's config).
                "mcp_server_id": getattr(cfg, "mcp_server_id", None),
                "virtual_server_id": getattr(cfg, "virtual_server_id", None),
                "bound_via": r.resource_group_id,
                "inherited": r.resource_group_id != chain[0].id,
                "limits": r.limits or {},
                **prices.get(r.server_config_id, {}),
            }
        )
    out = _dedupe_nearest_first(out, chain)
    _mark_server_fact_trust(db, chain[0].tenant_id, out)
    return out


def _mark_server_fact_trust(db: Session, tenant_id: str, entries: List[Dict[str, Any]]) -> None:
    """Whether run policies may rely on each server's results, on its entry.

    Only when it says something: `trusted_fact_source` when the server is a
    trusted fact source, `tool_fact_trust` (by tool) when it has per-tool
    overrides, and then the server's name, which a fact source's action
    names. A server with neither keeps its entry, and its system its hash.
    """
    from app.database.models.mcp_server import MCPServer
    from app.database.models.mcp_server_tool_fact_trust import MCPServerToolFactTrust

    ids = {e["mcp_server_id"] for e in entries if e.get("mcp_server_id")}
    if not ids:
        return
    servers = {
        s.id: s for s in db.query(MCPServer).filter(
            MCPServer.tenant_id == tenant_id, MCPServer.id.in_(ids))
    }
    overrides: Dict[str, List[Dict[str, Any]]] = {}
    for row in (
        db.query(MCPServerToolFactTrust)
        .filter(MCPServerToolFactTrust.tenant_id == tenant_id, MCPServerToolFactTrust.mcp_server_id.in_(ids))
        .all()
    ):
        overrides.setdefault(row.mcp_server_id, []).append(
            {"tool_name": row.tool_name, "trusted": bool(row.trusted)}
        )
    for entry in entries:
        server = servers.get(entry.get("mcp_server_id"))
        if server is None:
            continue
        tools = sorted(overrides.get(server.id, []), key=lambda t: t["tool_name"].encode())
        if not server.trusted_fact_source and not tools:
            continue
        entry["mcp_server_name"] = server.name
        if server.trusted_fact_source:
            entry["trusted_fact_source"] = True
        if tools:
            entry["tool_fact_trust"] = tools


def _server_prices(db: Session, tenant_id: str, configs) -> Dict[str, Dict[str, Any]]:
    """`{server config id: its price terms}`, only for configs that have any.

    A declared price is a contract term: lowering one lets more calls fit
    under the same cost ceiling. A config of an MCP server with a price table
    carries it as `tool_pricing`; a virtual server's config carries, per
    backing server with a table, what the virtual server maps of it as
    `backing_tool_pricing` (a virtual call is priced by its backing server).
    Conditional, so a system bound to no priced server keeps its canonical
    JSON and hash.
    """
    from app.database.models.mcp_server import MCPServer
    from app.database.models.virtual_server import VirtualServer
    from app.services.pricing import mcp_pricing

    configs = list(configs)
    virtual_ids = {c.virtual_server_id for c in configs if getattr(c, "virtual_server_id", None)}
    virtuals = (
        {v.id: v for v in db.query(VirtualServer).filter(
            VirtualServer.tenant_id == tenant_id, VirtualServer.id.in_(virtual_ids))}
        if virtual_ids else {}
    )
    # What each virtual server maps, per backing server and kind.
    mapped: Dict[str, Dict[str, Dict[str, set]]] = {}
    for vid, virtual in virtuals.items():
        caps = virtual.capabilities or {}
        per_backing: Dict[str, Dict[str, set]] = {}
        for kind in ("tools", "resources", "prompts"):
            for ref in caps.get(kind) or []:
                if isinstance(ref, dict) and ref.get("server_id") and ref.get("capability_name"):
                    per_backing.setdefault(ref["server_id"], {}).setdefault(kind, set()).add(
                        ref["capability_name"]
                    )
        mapped[vid] = per_backing
    server_ids = {c.mcp_server_id for c in configs if getattr(c, "mcp_server_id", None)}
    for per_backing in mapped.values():
        server_ids.update(per_backing)
    tables = (
        {
            sid: table
            for sid, table in db.query(MCPServer.id, MCPServer.tool_pricing).filter(
                MCPServer.tenant_id == tenant_id, MCPServer.id.in_(server_ids)
            )
        }
        if server_ids else {}
    )
    out: Dict[str, Dict[str, Any]] = {}
    for cfg in configs:
        if getattr(cfg, "mcp_server_id", None):
            form = mcp_pricing.closure_form(tables.get(cfg.mcp_server_id))
            if form is not None:
                out[cfg.id] = {"tool_pricing": form}
        elif getattr(cfg, "virtual_server_id", None):
            backing: Dict[str, Any] = {}
            for sid, kinds in sorted(mapped.get(cfg.virtual_server_id, {}).items()):
                form = mcp_pricing.closure_form(
                    tables.get(sid),
                    only_tools=sorted(kinds.get("tools", ())),
                    only_prompts=sorted(kinds.get("prompts", ())),
                    with_resources=bool(kinds.get("resources")),
                )
                if form is not None:
                    backing[sid] = form
            if backing:
                out[cfg.id] = {"backing_tool_pricing": backing}
    return out


def _skills(db: Session, chain: List[ResourceGroup]) -> List[Dict[str, Any]]:
    ids = [g.id for g in chain]
    rows = _binding_rows(db, resource_group_agent_skills, ids, "agent_skill_id")
    if not rows:
        return []
    skills = {
        s.id: s
        for s in db.query(AgentSkill).filter(
            AgentSkill.id.in_({r.agent_skill_id for r in rows}),
            AgentSkill.tenant_id == chain[0].tenant_id,
        )
    }
    rows = [r for r in rows if r.agent_skill_id in skills]
    out = []
    for r in rows:
        skill = skills.get(r.agent_skill_id)
        out.append(
            {
                "id": r.agent_skill_id,
                "name": getattr(skill, "name", None),
                # The exact content approved: the version and the SHA-256 of
                # its content manifest (None for a draft, whose content has
                # no identity yet: the gateway reads that as undeclared).
                "version": getattr(skill, "version", None),
                "content_hash": getattr(skill, "content_hash", None),
                "bound_via": r.resource_group_id,
                "inherited": r.resource_group_id != chain[0].id,
                "limits": r.limits or {},
                "governance": r.governance or {},
                # The skill's own default: enforced by the core
                # (`determine_approval_required`), so an approver signs it.
                # Conditional, so a skill without one keeps its canonical JSON.
                **({"approval_required": True} if skill and skill.is_approval_required() else {}),
                # The skill's declared price per invocation: a contract term
                # (lowering it lets more invocations fit under a cost
                # ceiling). Conditional, so an unpriced skill keeps its JSON.
                **_skill_price(skill),
                # Whether run policies may rely on its outputs. Conditional,
                # so an untrusted skill keeps its canonical JSON.
                **({"trusted_fact_source": True} if skill and skill.trusted_fact_source else {}),
            }
        )
    return _dedupe_nearest_first(out, chain)


def _skill_price(skill: Optional[AgentSkill]) -> Dict[str, Any]:
    from app.services.pricing import skill_pricing

    form = skill_pricing.closure_form(getattr(skill, "pricing", None)) if skill else None
    return {"pricing": form} if form is not None else {}


def _card_prices(db: Session, tenant_id: str, card_ids) -> Dict[str, Dict[str, Any]]:
    """`{agent card id: its task prices in the closure's form}` for the cards
    that have a table. A card's task price is what a delegation to it costs
    the run, so it is a term of every system that delegates to the card."""
    from app.database.models.agent_card import AgentCard
    from app.services.pricing import task_pricing

    ids = {c for c in card_ids if c}
    if not ids:
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for cid, table in db.query(AgentCard.id, AgentCard.task_pricing).filter(
        AgentCard.tenant_id == tenant_id, AgentCard.id.in_(ids)
    ):
        form = task_pricing.closure_form(table)
        if form is not None:
            out[cid] = form
    return out


def _mcp_capability_gates(db: Session, system: ResourceGroup) -> List[Dict[str, Any]]:
    """MCP capabilities a person must approve, per server.

    Walked over self + ancestors with max strictness per capability, as the
    core resolves them: one group's `disabled` beats another's
    `approval_required`, and that capability is then refused, not held. The
    window is the smallest any group in the walk states.
    """
    groups = [system, *system.get_ancestors()]
    rows = (
        db.query(resource_group_mcp_capabilities)
        .filter(resource_group_mcp_capabilities.c.tenant_id == system.tenant_id,
                resource_group_mcp_capabilities.c.resource_group_id.in_([g.id for g in groups]))
        .all()
    )
    strictness = {"enabled": 0, "approval_required": 1, "disabled": 2}
    merged: Dict[tuple, Dict[str, Any]] = {}
    for r in rows:
        key = (r.server_config_id, r.capability_type, r.capability_name)
        entry = merged.setdefault(key, {"access": "enabled", "window": None})
        if strictness.get(r.access, 0) > strictness[entry["access"]]:
            entry["access"] = r.access
        if r.approval_timeout_seconds and (
            entry["window"] is None or r.approval_timeout_seconds < entry["window"]
        ):
            entry["window"] = r.approval_timeout_seconds
    return [
        {
            "server_config_id": key[0],
            "capability_type": key[1],
            "capability_name": key[2],
            "approval_timeout_seconds": merged[key]["window"],
        }
        for key in sorted(merged)
        if merged[key]["access"] == "approval_required"
    ]


def _knowledge_bases(db: Session, chain: List[ResourceGroup]) -> List[Dict[str, Any]]:
    """KB collections the system can retrieve from.

    Bound to resource groups like every other resource and inherited the
    same way, but missing from the closure until now — so attaching a
    knowledge base (new content the system answers from) never drifted a
    contract. Same chain walk and nearest-first dedupe as the others.
    """
    ids = [g.id for g in chain]
    rows = _binding_rows(db, resource_group_kb_collections, ids, "kb_collection_id")
    if not rows:
        return []
    collections = {
        c.id: c
        for c in db.query(KbCollection).filter(
            KbCollection.id.in_({r.kb_collection_id for r in rows}),
            KbCollection.tenant_id == chain[0].tenant_id,
        )
    }
    rows = [r for r in rows if r.kb_collection_id in collections]
    out = []
    for r in rows:
        col = collections.get(r.kb_collection_id)
        out.append(
            {
                "id": r.kb_collection_id,
                "name": getattr(col, "name", None),
                "enabled": bool(getattr(col, "enabled", True)),
                "bound_via": r.resource_group_id,
                "inherited": r.resource_group_id != chain[0].id,
            }
        )
    return _dedupe_nearest_first(out, chain)


def _agent_identities(db: Session, system: ResourceGroup) -> List[Dict[str, Any]]:
    # Agents are members of *this* system, not inherited: an agent belongs
    # to the system it acts as, and inheriting them would attribute one
    # team's agents to another team's contract.
    rows = (
        db.query(ResourceGroupAgentMember)
        .filter(
            ResourceGroupAgentMember.tenant_id == system.tenant_id,
            ResourceGroupAgentMember.group_id == system.id,
        )
        .order_by(ResourceGroupAgentMember.agent_id)
        .all()
    )
    if not rows:
        return []
    agents = {
        a.id: a
        for a in db.query(AgentIdentity).filter(
            AgentIdentity.tenant_id == system.tenant_id, AgentIdentity.id.in_({r.agent_id for r in rows})
        )
    }
    return [_agent_entry(r, agents.get(r.agent_id)) for r in rows]


def _agent_entry(member: ResourceGroupAgentMember, agent: Optional[AgentIdentity]) -> Dict[str, Any]:
    entry: Dict[str, Any] = {
        "id": member.agent_id,
        "name": getattr(agent, "name", None),
        "role": member.role,
        "enforcement_mode": getattr(agent, "enforcement_mode", None),
        "autonomy_level": getattr(agent, "autonomy_level", None),
        # Whether an action no grant matches is denied: as much a term of
        # what the agent may do as any grant. An identity row that cannot be
        # read is the restrictive value, as the column defaults.
        "default_deny": bool(getattr(agent, "default_deny", True)) if agent is not None else True,
    }
    # The implementation declaration is part of what an
    # approver signs: which software this identity must be, which of its
    # releases are accepted, and whether a run without a release is a
    # finding. Conditional keys (the envelope's reason): an identity that
    # declares nothing keeps the system's canonical JSON; declaring drifts
    # the contract once, and changing the approved versions drifts it again.
    if agent is not None:
        if agent.implementation_name:
            entry["implementation_name"] = agent.implementation_name
        approved = sorted(agent.approved_versions or [])
        if approved:
            entry["approved_versions"] = approved
        builds = sorted(getattr(agent, "approved_builds", None) or [])
        if builds:
            entry["approved_builds"] = builds
        if agent.require_release:
            entry["require_release"] = True
    return entry


def _agent_grants(db: Session, system: ResourceGroup) -> List[Dict[str, Any]]:
    """What the agents in this system are actually allowed to *do*.

    The identity list above answers "who acts as this system"; this answers
    "and what may they do", which is the question the contract exists for.
    Without it a contract could claim to be the resolved closure of
    everything governing a system while the allow/deny/approval decisions
    on every one of its actions sat outside the hash — an operator could
    widen an agent from `approval_required` to `allow` and nothing would
    drift, mint, or need re-approving.

    Two deliberate choices:

    * **Only `enabled` grants**, because disabling one is an operator act
      that genuinely narrows the agent and should mint a new version.
    * **Expired grants are still listed, carrying their `expires_at`**
      rather than filtered out. Filtering on `now()` would make the hash a
      function of the clock: a grant lapsing overnight would flip a system
      to config-drifted with nobody having touched anything, and no action
      an operator could take to explain it. The expiry is a *term of the
      contract*, so it belongs in the contract text.

    Sorted, so two identical configurations always hash identically.
    """
    grants = agent_grants_for_systems(db, system.tenant_id, [system.id]).get(system.id, [])
    # An `a2a_call` grant names the card a delegation reaches: the card's
    # task price is what each task created there costs the run, so the
    # entry carries it (conditional: an unpriced card keeps the entry's JSON).
    prices = _card_prices(
        db, system.tenant_id,
        [g["target"] for g in grants if g.get("action_type") == "a2a_call"],
    )
    for g in grants:
        if g.get("action_type") == "a2a_call" and g.get("target") in prices:
            g["task_pricing"] = prices[g["target"]]
    return grants


def agent_grants_for_systems(
    db: Session, tenant_id: str, system_ids: List[str]
) -> Dict[str, List[Dict[str, Any]]]:
    """`{system id: its closure agent_grants}` for many systems in two queries.

    The ONE serialization of "what this system's agents may do": the closure
    (one system) and the composition checks (every system in a tenant, the
    grant/edge checks) both read it, so a grant the contract
    covers is exactly a grant the checks see.
    """
    if not system_ids:
        return {}
    members = (
        db.query(ResourceGroupAgentMember.group_id, ResourceGroupAgentMember.agent_id)
        .filter(
            ResourceGroupAgentMember.tenant_id == tenant_id,
            ResourceGroupAgentMember.group_id.in_(system_ids),
        )
        .all()
    )
    if not members:
        return {}
    systems_of: Dict[str, List[str]] = {}
    for group_id, agent_id in members:
        systems_of.setdefault(agent_id, []).append(group_id)
    names = {
        a.id: a.name
        for a in db.query(AgentIdentity).filter(
            AgentIdentity.tenant_id == tenant_id, AgentIdentity.id.in_(list(systems_of)))
    }
    grants = (
        db.query(AgentGrant)
        .filter(
            AgentGrant.tenant_id == tenant_id,
            AgentGrant.agent_id.in_(list(systems_of)),
            AgentGrant.enabled.is_(True),
        )
        .all()
    )
    out: Dict[str, List[Dict[str, Any]]] = {}
    for g in grants:
        entry = {
            # The id is a term: a grant's rate is counted per grant, so a
            # grant deleted and re-created starts its count again.
            "id": g.id,
            "agent_id": g.agent_id,
            "agent_name": names.get(g.agent_id),
            "action_type": g.action_type,
            "target": g.target,
            "effect": g.effect,
            "constraints": g.constraints or None,
            "expires_at": g.expires_at.isoformat() if g.expires_at else None,
        }
        for sid in systems_of.get(g.agent_id, []):
            out.setdefault(sid, []).append(dict(entry))
    for entries in out.values():
        entries.sort(
            key=lambda g: (
                g["agent_id"] or "",
                g["action_type"] or "",
                g["target"] or "",
                g["effect"] or "",
            )
        )
    return out


def a2a_call_targets(grants: List[Dict[str, Any]]) -> List[str]:
    """Agent cards the `a2a_call` grants reach: enabled (already filtered),
    not deny, and naming a card (a `*` wildcard names none). Sorted."""
    return sorted(
        {
            g["target"]
            for g in grants or []
            if g.get("action_type") == "a2a_call"
            and g.get("effect") != "deny"
            and g.get("target")
            and g.get("target") != "*"
        }
    )


def _dedupe_nearest_first(
    entries: List[Dict[str, Any]], chain: List[ResourceGroup]
) -> List[Dict[str, Any]]:
    """One entry per resource, keeping the nearest binding.

    A resource bound at both the system and an ancestor is one grant, not
    two, and the nearer binding carries the limits that actually apply.
    Sorted by id at the end so the hash does not depend on row order.
    """
    rank = {g.id: i for i, g in enumerate(chain)}
    best: Dict[str, Dict[str, Any]] = {}
    for entry in entries:
        key = entry["id"]
        if key not in best or rank.get(entry["bound_via"], 99) < rank.get(
            best[key]["bound_via"], 99
        ):
            best[key] = entry
    return sorted(best.values(), key=lambda e: e["id"])


def _related_ids(relationship, attr: str = "id") -> List[str]:
    """Ids from a `lazy='dynamic'` relationship, sorted."""
    try:
        return sorted(str(getattr(o, attr)) for o in relationship)
    except Exception:  # pragma: no cover - relationship not configured in tests
        return []


# ---------------------------------------------------------------------------
# The closure
# ---------------------------------------------------------------------------


# Volatile bookkeeping that must not move a contract hash: WHO touched a row,
# WHEN, and how many times (a row's `revision`, which every save raises)
# says nothing about what the control does.
_AUDIT_KEYS = frozenset(
    {"created_at", "updated_at", "created_by", "updated_by", "last_used_at", "revision"}
)


def _content_fingerprint(obj: Any) -> Optional[str]:
    """A short, stable hash of a governance object's semantic content.

    This is the difference between a contract that names its guardrails and
    one that *pins* them. An id list stays identical while an operator turns
    PII redaction off inside the config — the most safety-relevant class of
    change there is, previously invisible to `config_drifted` and to every
    diff an approver read. Hashing the content (minus audit bookkeeping)
    makes any semantic edit change the closure, and therefore the hash,
    and therefore the gate's answer.
    """
    try:
        d = obj.to_dict()
    except Exception:
        return None
    clean = {k: v for k, v in d.items() if k not in _AUDIT_KEYS}
    return hashlib.sha256(
        json.dumps(clean, sort_keys=True, default=str).encode()
    ).hexdigest()[:16]


def _governance_objects(system: ResourceGroup, attr: str) -> List[Dict[str, Any]]:
    """Chain-walked, content-fingerprinted snapshot of bound governance
    objects (guardrails / argument policies / cache configs).

    Walked over self + ancestors because governance flows down uncondition-
    ally — a guardrail attached to the parent org governs this system at
    runtime, and a contract that omits it would certify less than what is
    actually enforced.
    """
    seen: Dict[str, Dict[str, Any]] = {}
    for group in [system, *system.get_ancestors()]:
        for obj in getattr(group, attr, []) or []:
            oid = str(obj.id)
            if oid in seen:
                continue
            seen[oid] = {
                "id": oid,
                "name": getattr(obj, "name", None),
                "enabled": bool(getattr(obj, "enabled", True)),
                "bound_via": group.id,
                "inherited": group.id != system.id,
                "content_sha256": _content_fingerprint(obj),
            }
    return sorted(seen.values(), key=lambda o: o["id"])


def _response_policies(db: Session, system: ResourceGroup) -> List[Dict[str, Any]]:
    """Response policies in scope — they are part of the contract.

    Arming an automatic actuator is among the most consequential controls a
    system carries; a contract that does not cover it certifies a system
    while staying silent about what may restrict it unattended.
    """
    from app.services.ai_system_response.actuator import policies_in_scope

    return [
        {
            "id": pol.id,
            "name": pol.name,
            "enabled": bool(pol.enabled),
            "attached_to": pol.ai_system_id,
            "inherited": pol.ai_system_id != system.id,
            "signal_kind": pol.signal_kind,
            "drift_class": pol.drift_class,
            "severity_at_least": pol.severity_at_least,
            "actions": pol.actions or [],
            "allow_suspend": bool(pol.allow_suspend),
            "require_human_to_restore": bool(pol.require_human_to_restore),
            "response_cooldown_seconds": pol.response_cooldown_seconds,
        }
        for pol in sorted(
            policies_in_scope(db, system, enabled_only=False), key=lambda p: p.id
        )
    ]


def dependency_contract(
    db: Session, tenant_id: str, target_system_id: Optional[str], pin: Optional[str]
) -> Optional[Dict[str, Any]]:
    """The contract a shared-service edge runs against: `{id, version, hash}`.

    The target's ACTIVE contract when the edge follows it (`pin` NULL), else
    the pinned one (any status — a pin names a version, and a superseded
    version is still the one the caller approved against). `None` when the
    target has no such contract. The closure and the Composition view both
    read this, so what an approver signs is what the tab shows.
    """
    from app.database.models.ai_system_contract import AISystemContract, CONTRACT_ACTIVE

    if not target_system_id:
        return None
    q = db.query(AISystemContract).filter(
        AISystemContract.tenant_id == tenant_id,
        AISystemContract.ai_system_id == target_system_id,
    )
    row = (
        q.filter(AISystemContract.id == pin).first()
        if pin
        else q.filter(AISystemContract.status == CONTRACT_ACTIVE).first()
    )
    if row is None:
        return None
    return {"id": row.id, "version": row.version, "hash": row.contract_hash}


def _dependencies(db: Session, system: ResourceGroup) -> List[Dict[str, Any]]:
    """The declared dependency edges, as contract terms.

    For a shared service the entry carries the target's contract `{id,
    version, hash}` — the active one when the edge follows it, the pinned
    one otherwise. That is the whole mechanism of dependency drift: a
    service promoting a new contract changes every FOLLOWING caller's
    closure hash, so the caller is config-drifted and its approver sees the
    service's change in the diff. A pinned caller's hash does not move; the
    composition check `dependency_pin_stale` says the pin is behind instead.

    No row ids (they change on reseed) and no names (cosmetic; a rename of
    the service reaches the caller through the service's own contract).
    Sorted, so identical edge sets hash identically.
    """
    from app.database.models.ai_system_dependency import (
        ROLE_SHARED_SERVICE,
        AISystemDependency,
    )

    edges = (
        db.query(AISystemDependency)
        .filter(
            AISystemDependency.tenant_id == system.tenant_id,
            AISystemDependency.ai_system_id == system.id,
        )
        .all()
    )
    card_prices = _card_prices(db, system.tenant_id, [e.agent_card_id for e in edges])
    out: List[Dict[str, Any]] = []
    for e in edges:
        entry: Dict[str, Any] = {
            "role": e.role,
            "depends_on_system_id": e.depends_on_system_id,
            "agent_card_id": e.agent_card_id,
            "criticality": e.criticality,
            "contributes_to_decision": bool(e.contributes_to_decision),
            "fallback": e.fallback,
            "separability_rationale": e.separability_rationale,
            "assumptions": e.assumptions or {},
        }
        if e.role == ROLE_SHARED_SERVICE:
            entry["contract_pin"] = e.contract_pin
            entry["contract"] = dependency_contract(
                db, system.tenant_id, e.depends_on_system_id, e.contract_pin
            )
        # Who supplies the dependency is a term the
        # approver signs (it decides the Art 25(4) supplier obligation).
        # Conditional: an edge without one keeps its canonical JSON. The
        # separability record id is NOT a term — it evidences the rationale,
        # which already is one.
        if e.supplier_legal_entity:
            entry["supplier_legal_entity"] = e.supplier_legal_entity
        # The delegate outcomes the caller is built to handle
        # are a term the approver signs. Conditional (sorted): an edge
        # without them keeps its canonical JSON.
        if e.expected_outcomes is not None:
            entry["expected_outcomes"] = sorted(e.expected_outcomes)
        # The delegate's task price: what each task created at its card
        # costs this system's runs. Conditional: an unpriced card keeps the
        # edge's canonical JSON.
        if e.agent_card_id in card_prices:
            entry["task_pricing"] = card_prices[e.agent_card_id]
        out.append(entry)
    out.sort(
        key=lambda d: (
            d["role"] or "",
            d["depends_on_system_id"] or "",
            d["agent_card_id"] or "",
        )
    )
    return out


def _runtime_hooks(db: Session, system: ResourceGroup) -> Optional[Dict[str, Any]]:
    """The system's runtime hook settings: how its agents' in-process
    actions are decided (the mode), the host tools it declares and what it
    requires of their coverage. The system's own row (one per AI System, not
    inherited). None when there is no row, or the row declares nothing (mode
    `off`, no tools, no coverage policy).

    Only the runtime hooks feature writes the table; in the Community
    Edition it is empty and this is always None. Read here, in the one
    closure of both editions, so that declaring hooks drifts the contract
    and the frozen contract a replay evaluates carries them.
    """
    row = (
        db.query(AISystemRuntimeHooks)
        .filter(
            AISystemRuntimeHooks.tenant_id == system.tenant_id,
            AISystemRuntimeHooks.group_id == system.id,
        )
        .one_or_none()
    )
    if row is None:
        return None
    tools = copy.deepcopy(row.declared_host_tools) or []
    coverage = copy.deepcopy(row.coverage_policy) or None
    if row.mode == MODE_OFF and not tools and not coverage:
        return None
    # A set of tools: the hash must not depend on the order they were
    # declared in.
    tools = sorted(
        tools,
        key=lambda t: (str(t.get("name")) if isinstance(t, dict) else "", json.dumps(t, sort_keys=True)),
    )
    return {"mode": row.mode, "declared_host_tools": tools, "coverage_policy": coverage}


def resolve_closure(db: Session, system: ResourceGroup) -> Dict[str, Any]:
    """Everything that governs this AI System, as hashable JSON."""
    from app.services.ai_system_envelope import validate_envelope

    chain = inheritance_chain(system)

    # Included only when declared: adding the key unconditionally would
    # change the canonical JSON of every existing system and mark the whole
    # fleet config-drifted the day this ships. A system that *sets* an
    # envelope drifts from its active contract — which is exactly right,
    # because the new terms need approving.
    envelope = validate_envelope(system.operating_envelope)

    closure: Dict[str, Any] = {
        "schema_version": CLOSURE_SCHEMA_VERSION,
        "ai_system": {
            "id": system.id,
            "name": system.name,
            "system_kind": system.system_kind,
            # Deliberately NOT lifecycle_stage — see CLOSURE_SCHEMA_VERSION.
            "owner": system.owner,
            "intended_use": system.intended_use,
            "intended_client_labels": system.intended_client_labels,
            # Sorted: a set of callers, and the hash must not depend on the
            # order an operator ticked them in.
            "intended_client_systems": (
                sorted(system.intended_client_systems)
                if system.intended_client_systems is not None
                else None
            ),
            "eu_ai_act_risk_tier": system.eu_ai_act_risk_tier,
            "phi_resource": bool(system.phi_resource),
            "baseline_opt_out": bool(system.baseline_opt_out),
            "run_idle_timeout_seconds": system.run_idle_timeout_seconds,
        },
        # The identity policy the contract was minted under: the system's
        # STORED policy (normalised at write), null when unset. Not the
        # effective policy: that tightens with the lifecycle stage, so
        # promoting a contract would read as drift (the reason the stage
        # itself is not here either).
        "identity_policy": copy.deepcopy(system.identity_policy),
        # Nearest first, so a reader can see where an inherited control
        # came from without re-deriving the hierarchy.
        "inheritance_chain": [g.id for g in chain],
        "inherits_from_parent": bool(system.inherit_resources),
        "autonomy_level": resolve_autonomy(*[g.autonomy_level for g in chain]),
        "composition": {
            "llm_models": _llm_models(db, chain),
            "mcp_servers": _mcp_servers(db, chain),
            "skills": _skills(db, chain),
            "agent_identities": _agent_identities(db, system),
            "guardrails": _governance_objects(system, "guardrail_configs"),
            "argument_policies": _governance_objects(system, "argument_policies"),
            "cache_configs": _governance_objects(system, "cache_configs"),
        },
        "response_policies": _response_policies(db, system),
        "limits": {
            name: merge_restrictive([getattr(g, field, None) for g in chain])
            for name, field in _LIMIT_FIELDS
        },
        "governance": {
            name: merge_restrictive([getattr(g, field, None) for g in chain])
            for name, field in _GOVERNANCE_FIELDS
        },
    }
    if envelope:
        closure["operating_envelope"] = envelope
    # How strictly the system's steps must prove they belong to their run:
    # the STORED value (the production default follows the stage, which is
    # not here either, and a replay derives it from the stage it evaluates).
    # Conditional (the envelope's reason): a system that declares nothing
    # beyond `optional` keeps its canonical JSON and its hash; declaring a
    # stricter value drifts the contract once.
    if system.run_continuity and system.run_continuity != RUN_CONTINUITY_OPTIONAL:
        closure["run_continuity"] = system.run_continuity
    # Whether its calls must present their skill activation handle, and how
    # long an activation stays usable. Conditional for the same reason: the
    # defaults keep the canonical JSON and the hash.
    from app.database.models.resource_group import (
        SKILL_ACTIVATION_OPTIONAL,
        SKILL_ACTIVATION_TTL_DEFAULT_SECS,
    )

    activation = system.skill_activation or SKILL_ACTIVATION_OPTIONAL
    activation_ttl = system.skill_activation_ttl_secs or SKILL_ACTIVATION_TTL_DEFAULT_SECS
    if activation != SKILL_ACTIVATION_OPTIONAL or activation_ttl != SKILL_ACTIVATION_TTL_DEFAULT_SECS:
        closure["skill_activation"] = {"mode": activation, "ttl_secs": activation_ttl}
    # The outcome catalogue: how a run may end and which ends
    # count toward the baseline. Normalised (sorted by id, variants sorted)
    # so identical catalogues hash identically. Conditional for the
    # envelope's reason; migration `a203_declared_outcomes` seeds every existing AI System with the
    # starter catalogue, so each drifts once and its next approved contract
    # carries the catalogue the core judges outcomes against.
    from app.services.ai_system_outcome_catalogue import validate_catalogue

    outcomes = validate_catalogue(system.declared_outcomes)
    if outcomes:
        closure["outcomes"] = outcomes
    # The EU AI Act role (provider / deployer / …) is part of what an
    # approver signs, next to the risk tier. Conditional for the same
    # reason as the envelope: an unconditional key would re-hash every
    # existing contract; a system that declares a role drifts once, and
    # the next version carries it.
    if system.eu_ai_act_role:
        closure["ai_system"]["eu_ai_act_role"] = system.eu_ai_act_role
    # Whether the service REFUSES callers outside
    # intended_client_systems is part of what its approver signs.
    # Conditional (the envelope's reason): a service that does not enforce
    # keeps its canonical JSON; turning enforcement on drifts it once.
    if system.enforce_accepted_callers:
        closure["ai_system"]["enforce_accepted_callers"] = True
    # Whether the gateway REFUSES a skill version this contract does not
    # declare (otherwise it flags it). Signed with the contract, so the
    # gateway enforces what was approved. Conditional: off keeps the
    # canonical JSON.
    if system.enforce_declared_skills:
        closure["ai_system"]["enforce_declared_skills"] = True
    # How long a human has to decide a hold this system raises (the
    # group chain's min-wins window; the tenant / platform fallback is not
    # the system's declaration). Conditional (the envelope's reason): a
    # system whose chain states no window keeps its canonical JSON; stating
    # or changing one drifts the contract once — an approver signs how long
    # oversight may take.
    from app.services.approval_window import chain_min

    approval_window = chain_min(system)
    if approval_window is not None:
        closure["approval_window_seconds"] = approval_window
    # When its pending holds remind their approvers and escalate to its
    # owner: the chain's earliest stated shares (0 = none). Conditional for
    # the same reason: a chain that states neither keeps its canonical
    # JSON; stating one drifts the contract once, since an approver signs
    # how oversight is chased as well as how long it may take.
    from app.constants.approval_window import chain_percent

    oversight_chain = [system, *reversed(system.get_ancestors())]
    reminders = {
        key: chain_percent((g.id, getattr(g, column)) for g in oversight_chain)[0]
        for key, column in (("reminder_percent", "approval_reminder_percent"),
                            ("escalation_percent", "approval_escalation_percent"))
    }
    if any(v is not None for v in reminders.values()):
        closure["approval_reminders"] = reminders

    # How long a dispatched A2A step waits for its task's terminal state
    # before its event is final error: it decides when a run policy may stop
    # treating the step as pending. Present only when set, so a system on the
    # platform default keeps its hash.
    if system.a2a_pending_timeout_seconds is not None:
        closure["a2a_pending_timeout_seconds"] = system.a2a_pending_timeout_seconds

    # Same conditional treatment as the envelope above, for the same reason:
    # adding this key unconditionally would rewrite the canonical JSON of
    # every existing contract and mark the entire fleet config-drifted on
    # the day it ships. A system whose agents actually *hold* grants does
    # drift once — correctly, because terms that were never covered are now
    # part of what an approver signs.
    agent_grants = _agent_grants(db, system)
    if agent_grants:
        closure["agent_grants"] = agent_grants

    # Which MCP capabilities a person must approve sat outside the
    # hash: relaxing one to `enabled` removed a human from the loop and nothing
    # drifted. Conditional like `agent_grants`: a system with none keeps its
    # canonical JSON; one with gates drifts once and the next version covers
    # them.
    capability_gates = _mcp_capability_gates(db, system)
    if capability_gates:
        closure["mcp_capability_gates"] = capability_gates

    # Knowledge bases, conditional for the same reason as
    # `agent_grants`: a system with no KB keeps its canonical JSON; one that
    # retrieves from a KB drifts once and the next version covers it.
    knowledge_bases = _knowledge_bases(db, chain)
    if knowledge_bases:
        closure["composition"]["knowledge_bases"] = knowledge_bases

    # Declared dependency edges. Conditional like
    # `agent_grants`: a system that declares none keeps its canonical JSON;
    # one that does drifts once and the next version covers its edges.
    dependencies = _dependencies(db, system)
    if dependencies:
        closure["dependencies"] = dependencies

    # Which records a run may touch and how many one
    # requester may reach. Conditional like `agent_grants`: a system without a
    # data scope keeps its canonical JSON; setting one drifts it once.
    data_scope = _data_scope(db, system)
    if data_scope:
        closure["data_scope"] = data_scope

    # The rules over what happened earlier in a run, the facts they read and
    # the agent cards trusted to provide them. Conditional like
    # `data_scope`: a system without them keeps its canonical JSON.
    run_policies = _run_policies(db, system)
    if run_policies:
        closure["run_policies"] = run_policies
    fact_extractors = _fact_extractors(db, system)
    if fact_extractors:
        closure["fact_extractors"] = fact_extractors
    trusted_cards = _trusted_agent_cards(db, system, agent_grants, fact_extractors, run_policies)
    if trusted_cards:
        closure["trusted_agent_cards"] = trusted_cards
    # Runtime hooks, conditional like `agent_grants`: a system that declares
    # none (every Community system) keeps its canonical JSON; declaring a
    # mode, host tools or a coverage policy drifts it once, and the next
    # version covers them.
    runtime_hooks = _runtime_hooks(db, system)
    if runtime_hooks:
        closure["runtime_hooks"] = runtime_hooks
    return closure


#: The members of a stored run policy the closure normalises. A corrupt one
#: is named by one of these and never by its value.
RUN_POLICY_CLOSURE_MEMBERS = (
    "id", "kind", "effect", "mode", "enabled", "applies_to", "event", "invalidated_by", "n", "sum", "max", "sides",
    "per", "outcome", "match", "max_age_seconds", "correlate", "within", "message", "allow", "during", "condition",
)


class RunPolicyCorrupt(ValueError):
    """A stored run policy the closure cannot normalise whole: a required
    member missing, or one of the wrong shape. The closure fails closed: a
    digest that left the rule out would cover terms the gateway does not
    enforce as shown. The message names the member from
    `RUN_POLICY_CLOSURE_MEMBERS` and never carries a stored value;
    `policy_id` (set by the resolver) says which row to repair."""

    code = "run_policy_corrupt"

    def __init__(self, member: str, policy_id: Optional[str] = None):
        if member not in RUN_POLICY_CLOSURE_MEMBERS:
            raise ValueError("run_policy_corrupt: the member is outside the closed vocabulary")
        self.member = member
        self.policy_id = policy_id
        super().__init__(
            f"{self.code}: a stored run policy has no well-formed {member}; no contract can cover it"
        )


def _is_text(value: Any) -> bool:
    return isinstance(value, str)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _pairs_ok(value: Any) -> bool:
    """A `correlate`: one pair or a non-empty list of pairs."""
    pairs = value if isinstance(value, list) else [value]
    return bool(pairs) and all(isinstance(pair, dict) for pair in pairs)


def _condition_ok(value: Any) -> bool:
    from app.services.run_policy_conditions import text_ok

    return text_ok(value)


def _matcher_ok(matcher: Any, *, correlate: bool = False) -> bool:
    """The shape `_normal_matcher` reads: an action and a phase, a non-empty
    list of provenances (an empty one is not the default), non-empty `where`
    conditions (each an object, an `in` a list), its condition text and, for
    `invalidated_by`, its pairs. A null where a value belongs is not the
    member left out."""
    if not isinstance(matcher, dict) or not _is_text(matcher.get("action")) or not _is_text(matcher.get("phase")):
        return False
    if "provenance" in matcher and not (
        isinstance(matcher["provenance"], list) and matcher["provenance"]
        and all(_is_text(v) for v in matcher["provenance"])
    ):
        return False
    if "where" in matcher:
        conds = matcher["where"] if isinstance(matcher["where"], list) else [matcher["where"]]
        if not conds or not all(isinstance(c, dict) and ("in" not in c or isinstance(c["in"], list)) for c in conds):
            return False
    if "condition" in matcher and not _condition_ok(matcher["condition"]):
        return False
    return not (correlate and "correlate" in matcher and not _pairs_ok(matcher["correlate"]))


def _during_ok(value: Any) -> bool:
    """The skill selector as the grammar writes it: a skill name or a glob of
    one, and an optional version content hash; nothing else."""
    from app.services.run_policies import CONTENT_HASH_PATTERN, SKILL_GLOB_PATTERN

    return (
        isinstance(value, dict) and set(value) <= {"skill", "content_hash"}
        and _is_text(value.get("skill")) and SKILL_GLOB_PATTERN.fullmatch(value["skill"]) is not None
        and ("content_hash" not in value
             or (_is_text(value["content_hash"]) and CONTENT_HASH_PATTERN.fullmatch(value["content_hash"]) is not None))
    )


def _allow_ok(value: Any) -> bool:
    """A `confines` allow-list: 1 to 64 distinct canonical actions or globs."""
    from app.services.run_policies import CONFINES_ALLOW_MAX
    from app.services.run_policy_grammar import is_action_glob

    return (
        isinstance(value, list) and 1 <= len(value) <= CONFINES_ALLOW_MAX
        and all(is_action_glob(a) for a in value) and len(set(value)) == len(value)
    )


def _sorted_scalars(values: List[Any]) -> List[Any]:
    from app.services.run_policy_grammar import jcs

    return sorted(values, key=lambda v: jcs(v).encode())


def _normal_matcher(matcher: Dict[str, Any], *, correlate: bool = False) -> Dict[str, Any]:
    """An event matcher in its one form: the default provenance written out
    and sorted, `where` a list with its `in` values sorted, the freshness
    members kept, and (`invalidated_by`) `correlate` a list."""
    from app.services.run_policy_grammar import as_list

    out: Dict[str, Any] = {
        "action": matcher["action"],
        "phase": matcher["phase"],
        "provenance": sorted(matcher.get("provenance") or ["gateway_observed"], key=lambda s: s.encode()),
    }
    if "where" in matcher:
        conds = []
        for cond in as_list(matcher["where"]):
            cond = dict(cond)
            if "in" in cond:
                cond["in"] = _sorted_scalars(cond["in"])
            conds.append(cond)
        out["where"] = conds
    for key in ("fresh_until", "max_age", "condition"):
        if key in matcher:
            out[key] = matcher[key]
    if correlate and "correlate" in matcher:
        out["correlate"] = [dict(pair) for pair in as_list(matcher["correlate"])]
    return out


def run_policy_entry(rule: Dict[str, Any]) -> Dict[str, Any]:
    """The closure entry `{id, kind, effect, mode, enabled, definition}` of a
    run policy, in the one normal form of all eight kinds: absent optionals
    omitted (never null), the default provenance and the mode written out,
    `correlate` and `where` lists, `in` values, ruleset patterns and a
    `confines`' allow-list sorted, `max` a canonical decimal string and
    `within` in its largest units. Every member the gateway compiles is in
    it: a `confines`' `allow`, the `during` skill selector of any kind, the
    rule's `condition` and each matcher's, byte for byte. Two saves of the
    same rule hash identically; a change to any of them moves the digest."""
    from app.services.run_policies import REQUIRED_MEMBERS, canonical_max
    from app.services.run_policy_grammar import as_list, within_seconds

    kind = rule.get("kind")
    if not _is_text(kind) or kind not in REQUIRED_MEMBERS:
        raise RunPolicyCorrupt("kind")
    # A stored rule was validated whole when it was written. One that is not
    # (a member missing or of another shape) fails the closure: it is never
    # left out of the digest, which would then not cover it.
    # A `confines` applies only while a skill is active: without `during`
    # the gateway compiles it as unreadable.
    for member in ("id", "effect") + REQUIRED_MEMBERS[kind] + (("during",) if kind == "confines" else ()):
        if member not in rule:
            raise RunPolicyCorrupt(member)
    # Members the gateway refuses on the kind (an allow-list outside a
    # `confines`; a condition on one, judged on the step alone): stored,
    # the gateway compiles the rule as unreadable, so no digest covers it.
    if "allow" in rule and kind != "confines":
        raise RunPolicyCorrupt("allow")
    if "condition" in rule and kind == "confines":
        raise RunPolicyCorrupt("condition")
    for member, ok in (("id", _is_text), ("effect", _is_text), ("mode", _is_text),
                       ("enabled", lambda v: isinstance(v, bool)), ("message", _is_text),
                       ("correlate", _pairs_ok), ("max_age_seconds", _is_int), ("n", _is_int), ("sum", _is_text),
                       ("applies_to", lambda v: isinstance(v, dict) and _is_text(v.get("action"))),
                       ("event", _matcher_ok), ("per", _matcher_ok),
                       ("invalidated_by", lambda v: _matcher_ok(v, correlate=True)),
                       ("sides", lambda v: isinstance(v, list) and len(v) == 2 and all(_matcher_ok(x) for x in v)),
                       ("outcome", lambda v: isinstance(v, dict) and _is_text(v.get("dependency"))
                        and _is_text(v.get("id"))),
                       ("within", lambda v: within_seconds(v) is not None),
                       ("max", lambda v: canonical_max(v) is not None),
                       ("allow", _allow_ok), ("during", _during_ok), ("condition", _condition_ok)):
        if member in rule and not ok(rule[member]):
            raise RunPolicyCorrupt(member)
    if "match" in rule:
        match = rule["match"]
        record = match.get("record") if isinstance(match, dict) else None
        if not (
            isinstance(record, dict) and _is_text(record.get("kind")) and _is_text(record.get("action_arg"))
            and ("version_arg" not in record or _is_text(record["version_arg"]))
            and ("ruleset" not in match or (isinstance(match["ruleset"], list) and match["ruleset"]
                                            and all(_is_text(v) for v in match["ruleset"])))
        ):
            raise RunPolicyCorrupt("match")

    definition: Dict[str, Any] = {}
    if "applies_to" in rule:
        definition["applies_to"] = {"action": rule["applies_to"]["action"]}
    if "during" in rule:
        definition["during"] = {k: rule["during"][k] for k in ("skill", "content_hash") if k in rule["during"]}
    if kind == "confines":
        # A set: a step must match one of its patterns, in any order.
        definition["allow"] = sorted(rule["allow"], key=lambda s: s.encode())
    if "condition" in rule:
        definition["condition"] = rule["condition"]
    if kind in ("requires", "forbids_after", "at_most", "sum_at_most"):
        definition["event"] = _normal_matcher(rule["event"])
    if kind == "requires" and "invalidated_by" in rule:
        definition["invalidated_by"] = _normal_matcher(rule["invalidated_by"], correlate=True)
    if kind == "at_most":
        definition["n"] = rule["n"]
    elif kind == "sum_at_most":
        definition["sum"] = rule["sum"]
        definition["max"] = canonical_max(rule["max"])
    elif kind == "exclusive":
        definition["sides"] = [_normal_matcher(side) for side in rule["sides"]]
    elif kind == "once_per":
        definition["per"] = _normal_matcher(rule["per"])
    elif kind == "consumes":
        definition["outcome"] = {"dependency": rule["outcome"]["dependency"], "id": rule["outcome"]["id"]}
        record = {k: rule["match"]["record"][k] for k in ("kind", "action_arg", "version_arg")
                  if k in rule["match"]["record"]}
        normal: Dict[str, Any] = {"record": record}
        if "ruleset" in rule["match"]:
            normal["ruleset"] = sorted(rule["match"]["ruleset"], key=lambda s: s.encode())
        definition["match"] = normal
        if "max_age_seconds" in rule:
            definition["max_age_seconds"] = rule["max_age_seconds"]
    if "correlate" in rule:
        definition["correlate"] = [dict(pair) for pair in as_list(rule["correlate"])]
    if "within" in rule:
        seconds = within_seconds(rule["within"])
        hours, rest = divmod(seconds, 3600)
        minutes, secs = divmod(rest, 60)
        definition["within"] = "PT" + (f"{hours}H" if hours else "") + (f"{minutes}M" if minutes else "") + (
            f"{secs}S" if secs else "")
    if "message" in rule:
        definition["message"] = rule["message"]
    return {
        "id": rule["id"], "kind": kind, "effect": rule["effect"], "mode": rule.get("mode", "audit"),
        "enabled": rule.get("enabled", True), "definition": json.loads(_jcs(definition)),
    }


def _jcs(value: Any) -> str:
    from app.services.run_policy_grammar import jcs

    return jcs(value)


def _run_policies(db: Session, system: ResourceGroup) -> List[Dict[str, Any]]:
    """The system's run policies by id in their one normal form: what each
    decides, never its version or a time (a version moves with every write, a
    term only with a change)."""
    from app.database.models.run_policy import RunPolicy
    from app.services.run_policies import rule_of

    rows = (
        db.query(RunPolicy)
        .filter(RunPolicy.tenant_id == system.tenant_id, RunPolicy.group_id == system.id)
        .all()
    )
    entries = []
    for r in sorted(rows, key=lambda r: r.id.encode()):
        try:
            entries.append(run_policy_entry({**rule_of(r), "enabled": bool(r.enabled)}))
        except RunPolicyCorrupt as exc:
            exc.policy_id = r.id
            raise
    return entries


def _fact_extractors(db: Session, system: ResourceGroup) -> List[Dict[str, Any]]:
    """The facts the system reads from results, by action and phase."""
    from app.database.models.run_fact_extractor import RunFactExtractor

    rows = (
        db.query(RunFactExtractor)
        .filter(
            RunFactExtractor.tenant_id == system.tenant_id,
            RunFactExtractor.group_id == system.id,
        )
        .all()
    )
    return [
        {"action": r.action, "phase": r.phase, "facts": copy.deepcopy(list(r.facts or []))}
        for r in sorted(rows, key=lambda r: (r.action.encode(), r.phase.encode()))
    ]


def _trusted_agent_cards(
    db: Session,
    system: ResourceGroup,
    agent_grants: List[Dict[str, Any]],
    fact_extractors: List[Dict[str, Any]],
    run_policies: List[Dict[str, Any]],
) -> List[str]:
    """The agent cards this system calls or reads facts from (its `a2a_call`
    grants, its `a2a:` extractors and policy actions) that are trusted fact
    sources, sorted by name."""
    from sqlalchemy import or_

    from app.database.models.agent_card import AgentCard

    # An a2a_call grant names the card by its id; an action names it by name.
    card_ids = set(a2a_call_targets(agent_grants))
    names: Set[str] = set()
    actions = [e["action"] for e in fact_extractors]
    for policy in run_policies:
        definition = policy.get("definition") or {}
        for member in ("applies_to", "event", "invalidated_by"):
            action = (definition.get(member) or {}).get("action")
            if isinstance(action, str):
                actions.append(action)
    for action in actions:
        if action.startswith("a2a:") and "*" not in action and "?" not in action:
            names.add(action[len("a2a:"):])
    if not names and not card_ids:
        return []
    rows = (
        db.query(AgentCard.name)
        .filter(
            AgentCard.tenant_id == system.tenant_id,
            or_(AgentCard.id.in_(card_ids), AgentCard.name.in_(names)),
            AgentCard.trusted_fact_source.is_(True),
        )
        .all()
    )
    return sorted({r.name for r in rows}, key=lambda n: n.encode())


def _data_scope(db: Session, system: ResourceGroup) -> Optional[Dict[str, Any]]:
    from app.database.models.ai_system_data_scope import (
        AISystemDataScope,
        AISystemReachRule,
    )

    row = (
        db.query(AISystemDataScope)
        .filter(
            AISystemDataScope.tenant_id == system.tenant_id,
            AISystemDataScope.ai_system_id == system.id,
        )
        .first()
    )
    rules = (
        db.query(AISystemReachRule)
        .filter(
            AISystemReachRule.tenant_id == system.tenant_id,
            AISystemReachRule.ai_system_id == system.id,
        )
        .order_by(AISystemReachRule.id)
        .all()
    )
    if row is None and not rules:
        return None
    out: Dict[str, Any] = {}
    if row is not None:
        out.update(
            {
                "mode": row.mode,
                "on_unbound": row.on_unbound,
                "keys": sorted(row.keys or [], key=lambda k: k.get("key", "")),
                "rules": sorted(
                    row.rules or [],
                    key=lambda r: (r.get("tool", ""), r.get("argument", ""), r.get("key", "")),
                ),
                "unscoped_tools": sorted(row.unscoped_tools or []),
            }
        )
    if rules:
        out["reach_rules"] = [
            {
                "id": r.id,
                "scope_key": r.scope_key,
                "group_by": r.group_by,
                "window_hours": r.window_hours,
                "max_distinct": r.max_distinct,
                "severity": r.severity,
                "enabled": bool(r.enabled),
            }
            for r in rules
        ]
    return out


def resolve_and_hash(db: Session, system: ResourceGroup) -> tuple[Dict[str, Any], str]:
    closure = resolve_closure(db, system)
    return closure, hash_closure(closure)


__all__ = [
    "CLOSURE_SCHEMA_VERSION",
    "RUN_POLICY_CLOSURE_MEMBERS",
    "RunPolicyCorrupt",
    "DEFAULT_AUTONOMY_LEVEL",
    "MAX_HIERARCHY_DEPTH",
    "a2a_call_targets",
    "agent_grants_for_systems",
    "dependency_contract",
    "inheritance_chain",
    "merge_restrictive",
    "resolve_and_hash",
    "resolve_closure",
]
