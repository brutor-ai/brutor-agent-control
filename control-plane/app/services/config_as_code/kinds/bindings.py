# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a kind whose resource is bound to resource groups (a configuration
that serves groups, by name) and to MCP server configurations shares:

* `GroupRef` (`{name, kind}`: a `ResourceGroup`, or an `AISystem`) for the
  groups, and a `defaultGroup` flag for the tenant's Default group (a
  system group no kind names);
* the live side: the bindings as names (`bound_groups`), the Default group
  (`default_group`), the ids a write binds (`resolve_groups`);
* a set of documents that bind one group twice (`duplicate_bindings`);
* an MCP server configuration by server and configuration name, as a
  group's `mcpServers` binding names it (`server_config_of`,
  `server_ref_of`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from fastapi import HTTPException

from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.server_config import ServerConfig
from app.services.config_as_code.kinds import references
from app.services.config_as_code.kinds.base import Context, Problem
from app.services.config_as_code.kinds.groups import GroupRef

#: How a document names the tenant's Default group.
DEFAULT_GROUP_PATH = "spec.defaultGroup"


@dataclass(frozen=True)
class BoundGroup:
    kind: str
    name: str


def group_kind(group: ResourceGroup) -> str:
    return "AISystem" if group.group_type == GroupType.AI_SYSTEM else "ResourceGroup"


def default_group(ctx: Context) -> Optional[ResourceGroup]:
    """The tenant's Default group (its system group)."""
    return (ctx.db.query(ResourceGroup)
            .filter(ResourceGroup.tenant_id == ctx.tenant_id, ResourceGroup.is_system.is_(True)).first())


def live_group(ctx: Context, kind: str, name: str) -> Optional[ResourceGroup]:
    """The live group `kind`/`name` (a group this apply created too)."""
    created = ctx.created.get((kind, name))
    q = ctx.db.query(ResourceGroup).filter(ResourceGroup.tenant_id == ctx.tenant_id,
                                           ResourceGroup.is_system.is_(False))
    if created is not None:
        return q.filter(ResourceGroup.id == created).first()
    q = q.filter(ResourceGroup.name == name)
    q = (q.filter(ResourceGroup.group_type == GroupType.AI_SYSTEM) if kind == "AISystem"
         else q.filter(ResourceGroup.group_type != GroupType.AI_SYSTEM))
    return q.first()


def bound_groups(groups: Iterable[ResourceGroup]) -> Tuple[List[BoundGroup], bool]:
    """The bindings as a document states them: the named groups, in one
    order, and whether the Default group is among them."""
    named = sorted({BoundGroup(group_kind(g), g.name) for g in groups if not g.is_system},
                   key=lambda g: (g.kind, g.name))
    return named, any(g.is_system for g in groups)


def resolve_groups(ctx: Context, refs: List[GroupRef], default: bool, path: str = "spec.groupRefs") -> List[str]:
    """The ids of the groups a write binds."""
    ids = [references.resolve_id(ctx, r.kind, r.name, f"{path}[{i}]") for i, r in enumerate(refs)]
    if default:
        group = default_group(ctx)
        if group is None:
            raise HTTPException(422, f"{DEFAULT_GROUP_PATH}: the tenant has no Default group")
        ids.append(group.id)
    return ids


def duplicate_bindings(kind: str, documents: List[Tuple[str, Any]],
                       keys: Callable[[Any], List[Tuple[str, Any]]], what: str, code: str) -> List[Problem]:
    """The bindings two documents of `kind` (or one twice) make where one is
    allowed: `keys(spec)` answers `(path, key)` for each binding."""
    seen: Dict[Any, str] = {}
    out: List[Problem] = []
    for name, spec in documents:
        for path, key in keys(spec):
            if key in seen:
                other = seen[key]
                out.append(Problem(f"{kind}/{name}", path, (f"{other} binds {what} already: one is allowed"
                                   if other != name else f"this document binds {what} twice"), code))
            else:
                seen[key] = name
    return out


def server_config_of(ctx: Context, server: str, config: Optional[str], document: str, path: str,
                     problems: Optional[List[Problem]]) -> Optional[ServerConfig]:
    """The MCP server configuration `config` of `server` (omitted: its
    default configuration, or its only one), among the server's
    configurations as the apply leaves them. At plan time (`problems`) a
    missing one is a problem and a configuration this plan creates is None;
    at a write, it is refused unless it exists."""
    from app.composition.config_kinds import CONFIG_KINDS
    from app.services.config_as_code.kinds.groups import MCPServerBinding

    groups = CONFIG_KINDS.handler("ResourceGroup")
    binding = MCPServerBinding.model_validate({"serverRef": {"name": server}, "config": config})
    if problems is not None:
        bound = groups._server_config(ctx, binding, document, path, problems)
        return None if bound is None else bound.row
    return groups._written_config(ctx, binding, document, path)


def server_ref_of(ctx: Context, server_config_id: Optional[str]) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    """`({name: server}, config)` of a live server configuration, `config`
    None when it is the server's default (or only) one; `(None, None)` for
    no id or one that is gone."""
    from app.services.config_as_code.kinds.groups import _default_config

    if server_config_id is None:
        return None, None
    row = ctx.db.query(ServerConfig).filter(ServerConfig.tenant_id == ctx.tenant_id,
                                            ServerConfig.id == server_config_id).first()
    if row is None or row.mcp_server is None:
        return None, None
    return {"name": row.mcp_server.name}, (None if _default_config(ctx.db, row) else row.name)


__all__ = [
    "BoundGroup", "DEFAULT_GROUP_PATH", "GroupRef", "bound_groups", "default_group", "duplicate_bindings",
    "group_kind", "live_group", "resolve_groups", "server_config_of", "server_ref_of",
]
