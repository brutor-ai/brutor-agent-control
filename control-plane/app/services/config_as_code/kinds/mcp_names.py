# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An MCP server's tool in a document: named by the server's NAME.

The product stores, and the gateway matches, an MCP tool by its server's id:
`<server id>/<tool>` (`app/services/mcp_targets.py`), so a rule on one
server's tool never governs a tool of the same name on another. A document
names the server the way every reference in a file does, by its name
(`crm/issue_refund`): an id never appears in a file, so a stack is the same
on every installation. Three places name one:

* an `mcp_tool` grant's target (`AgentIdentity`): the server's name or `*`
  (any server), then the tool, a name or a glob of one;
* an `mcp_input` argument policy's target (`ArgumentPolicy`): the server's
  name or `*`, then the tool's name or `*`;
* a data-scope rule's tool and an unscoped entry on an MCP tool
  (`AISystem.dataScope`): the server's name, then the tool's name.

The server part is everything before the first `/` and is a reference to
the `MCPServer` of that name: a document of the same apply or a live server
(the configuration API's own reference check; an unknown name is a plan
problem, `reference_unresolved`, and nothing is written). It is resolved to
the server's id when the apply writes, and an export writes the name back.
A server part is never a pattern: `*` is "any server" where the kind allows
it, any other `*` or `?` is refused. A stored target whose server is not one
of the installation's (a deleted server, an id pattern written through the
admin API) is exported as it is stored, with a warning: a plan of that
document refuses it until it names a server.
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Tuple

from app.services.config_as_code.kinds.base import Context, Reference

#: The kind a server part refers to.
KIND = "MCPServer"
#: Any server: a grant's or a policy's server part.
ANY = "*"


def split(text: str) -> Optional[Tuple[str, str]]:
    """`(server, tool)` at the first `/`, both non-empty, else None."""
    server, sep, tool = (text or "").partition("/")
    if not sep or not server or not tool:
        return None
    return server, tool


def server_name(text: str) -> Optional[str]:
    """The name of the server `text` refers to, or None (no server part, or
    `*`)."""
    parts = split(text)
    if parts is None or parts[0] == ANY:
        return None
    return parts[0]


def problem(text: str, *, any_server: bool, what: str) -> Optional[str]:
    """Why `text` cannot name an MCP tool in a document, or None. `what` is
    the sentence's subject (`an mcp_tool target`). Names no value."""
    parts = split(text)
    form = "<server name>/<tool>" + (", the server a name or *" if any_server else "")
    if parts is None:
        return f"{what} names the MCP server by its name: {form}"
    server = parts[0]
    if server == ANY:
        return None if any_server else f"{what} names one MCP server by its name: {form}"
    if "*" in server or "?" in server:
        return f"{what} names the MCP server by its name, never a pattern: {form}"
    return None


def reference(text: str, path: str) -> List[Reference]:
    """The reference `text` makes, at `path` (none for `*` or no server)."""
    name = server_name(text)
    return [] if name is None else [Reference(KIND, name, path)]


def stand_in(text: str, names: Dict[str, str]) -> str:
    """`text` with its server's name replaced by a stand-in id (one per
    distinct name, collected in `names`), for the product's checks at plan
    time: they check the stored form, and a name need not be one (a space).
    `*` and a text that names no server are kept."""
    name = server_name(text)
    if name is None:
        return text
    return f"{names.setdefault(name, f'mcp-planned-{len(names)}')}/{split(text)[1]}"


def to_stored(ctx: Context, text: str, path: str) -> str:
    """The stored form of `text`: its server's name replaced by the id of the
    server of that name (created earlier in this apply, or live). The plan
    checked the reference; one that no longer resolves refuses the write."""
    from app.services.config_as_code.kinds import references

    name = server_name(text)
    if name is None:
        return text
    return f"{references.resolve_id(ctx, KIND, name, path)}/{split(text)[1]}"


def server_names(ctx: Context, stored: Iterable[str]) -> Dict[str, str]:
    """`{server id: name}` of the tenant's servers the stored texts name."""
    from app.database.models.mcp_server import MCPServer

    ids = {parts[0] for parts in map(split, stored) if parts is not None and parts[0] != ANY}
    if not ids:
        return {}
    return dict(ctx.db.query(MCPServer.id, MCPServer.name)
                .filter(MCPServer.tenant_id == ctx.tenant_id, MCPServer.id.in_(sorted(ids))).all())


def to_document(stored: str, names: Dict[str, str], where: str, warnings: List[str]) -> str:
    """The document form of the stored `stored`: its server's id replaced by
    the server's name (`names`, from [`server_names`]). One whose server is
    not the installation's, or whose name holds a `/`, is written as stored,
    with a warning (a plan of it refuses it until it names a server)."""
    parts = split(stored)
    if parts is None or parts[0] == ANY:
        return stored
    name = names.get(parts[0])
    if name is None or "/" in name or problem(f"{name}/{parts[1]}", any_server=False, what="") is not None:
        warnings.append(f"{where}: {stored!r} names no MCP server of this installation by a name a document can "
                        "write: it is exported as stored, and a plan of it refuses it until it names a server")
        return stored
    return f"{name}/{parts[1]}"
