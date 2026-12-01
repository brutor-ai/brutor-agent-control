# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What an `mcp_tool` grant and an `mcp_input` argument policy govern: one
server's tool, never a tool of the same name on another server.

A target names its server: `<server id>/<tool>`. The server id is the MCP
server's own (`mcp-<ULID>` for a server you add, `<system server>-<tenant>`
for a built-in one) and has no `/`, so the first `/` separates the two parts;
the tool part may hold more (a resource URI).

- An `mcp_tool` grant's parts are each a glob of their own part (`*` any run,
  `?` one character that is not `/`, the gateway's one glob): `mcp-01/read_*`,
  `mcp-01/*`, `*/search__web`, `*/*`.
- An `mcp_input` policy's parts are each a name or `*`, as the gateway
  matches a policy target (no other glob): `mcp-01/transfer_funds`,
  `mcp-01/*`, `*/transfer_funds`.

A target that does not name its server is refused at save (422, from every
write path), and the schema refuses it besides (`ck_agent_grants_mcp_target`,
`ck_argument_policies_mcp_target`). A stored one cannot say which server it
governs: the gateway reads such a grant as a denial of the tool on every
server, and such a policy as refusing every call of the tool on every server
(fail closed).

The sentences are the gateway's, word for word
(`agent_authz::MCP_TARGET_UNQUALIFIED`, `argument_policy::policy::
MCP_POLICY_TARGET_UNQUALIFIED`); `tests/test_mcp_targets.py` pins them.
"""

from __future__ import annotations

from typing import Optional, Tuple

from app.core.refusal import Refusal

#: The grant action type and the argument-policy surface this governs.
MCP_TOOL = "mcp_tool"
MCP_INPUT = "mcp_input"

#: Why an `mcp_tool` grant target cannot be saved. Names no value.
MCP_TARGET_UNQUALIFIED = (
    "an mcp_tool target names its server: <server id>/<tool>, each part a name or a glob of one"
)
#: Why an `mcp_input` policy target cannot be saved. Names no value.
MCP_POLICY_TARGET_UNQUALIFIED = (
    "an mcp_input policy target names its server: <server id>/<tool>, each part a name or *"
)

#: The refusal codes.
GRANT_TARGET_CODE = "grant_target_invalid"
POLICY_TARGET_CODE = "argument_policy_target_invalid"

#: The SQL of the schema's checks (the same rule: a server part and a tool
#: part, neither empty, split at the first `/`).
GRANT_TARGET_CHECK = "action_type <> 'mcp_tool' OR target ~ '^[^/]+/.+$'"
POLICY_TARGET_CHECK = "surface <> 'mcp_input' OR target ~ '^[^/]+/.+$'"


def mcp_target(server_id: str, tool: str) -> str:
    """The target naming `tool` of the server `server_id`."""
    return f"{server_id}/{tool}"


def mcp_parts(target: str) -> Optional[Tuple[str, str]]:
    """`(server, tool)` of a server-qualified target, else None."""
    server, sep, tool = (target or "").partition("/")
    if not sep or not server or not tool:
        return None
    return server, tool


def grant_target_problem(action_type: str, target: Optional[str]) -> Optional[str]:
    """Why `target` cannot be the target of a grant of `action_type`."""
    if action_type == MCP_TOOL and mcp_parts(target or "") is None:
        return MCP_TARGET_UNQUALIFIED
    return None


def _name_or_any(part: str) -> bool:
    return part == "*" or ("*" not in part and "?" not in part)


def policy_target_problem(surface: Optional[str], target: Optional[str]) -> Optional[str]:
    """Why `target` cannot be the target of a policy on `surface`."""
    if surface != MCP_INPUT:
        return None
    parts = mcp_parts(target or "")
    if parts is None or not all(_name_or_any(p) for p in parts):
        return MCP_POLICY_TARGET_UNQUALIFIED
    return None


def refuse_grant_target(action_type: str, target: Optional[str]) -> None:
    """Raise the 422 for a grant target that cannot be saved."""
    problem = grant_target_problem(action_type, target)
    if problem:
        raise Refusal(422, GRANT_TARGET_CODE, f"The grant's target cannot be saved: {problem}.")


def refuse_policy_target(surface: Optional[str], target: Optional[str]) -> None:
    """Raise the 422 for a policy target that cannot be saved."""
    problem = policy_target_problem(surface, target)
    if problem:
        raise Refusal(422, POLICY_TARGET_CODE, f"The policy's target cannot be saved: {problem}.")


def grant_covers(pattern: str, server_id: str, tool: str) -> bool:
    """Whether an `mcp_tool` grant on `pattern` covers `tool` of the server
    `server_id`, as the gateway decides it (`agent_authz::grant_covers`):
    each part a glob of its own part; a pattern that names no server covers
    nothing here (the gateway reads such a stored grant as a denial,
    [`unreadable_reading`])."""
    from app.services.run_policy_grammar import glob_match

    parts = mcp_parts(pattern)
    if parts is None:
        return False
    return glob_match(parts[0], server_id) and glob_match(parts[1], tool)


def unreadable_reading(pattern: str) -> str:
    """The qualified pattern a stored grant that names no server is read as
    by the gateway (`Grant::unreadable_target`): what it states, with every
    part it does not state any. It denies there."""
    server, sep, tool = (pattern or "").partition("/")
    if not sep:
        return mcp_target("*", server or "*")
    return mcp_target(server or "*", tool or "*")


def policy_covers(target: str, server_id: str, tool: str) -> bool:
    """Whether an `mcp_input` policy on `target` judges `tool` of the server
    `server_id`, as the gateway matches it (each part equal, or `*`)."""
    parts = mcp_parts(target)
    if parts is None:
        return False
    return parts[0] in ("*", server_id) and parts[1] in ("*", tool)


def tool_servers(db, tenant_id: str) -> list:
    """The tenant's MCP servers with the tools each reports, for a picker of
    `<server id>/<tool>`: `[{server_id, server_name, system, tools: [{name,
    description}]}]`, by server name. A server's tools are its discovered
    capabilities (what the gateway's tool risk reads first)."""
    from app.constants.system_server import SYSTEM_SERVER_URL_PREFIX
    from app.database.models.mcp_server import MCPServer

    out = []
    rows = (
        db.query(MCPServer.id, MCPServer.name, MCPServer.base_url, MCPServer.capabilities)
        .filter(MCPServer.tenant_id == tenant_id)
        .order_by(MCPServer.name, MCPServer.id)
        .all()
    )
    for server_id, name, base_url, capabilities in rows:
        tools = capabilities.get("tools") if isinstance(capabilities, dict) else None
        out.append({
            "server_id": server_id,
            "server_name": name,
            "system": bool(base_url and base_url.startswith(SYSTEM_SERVER_URL_PREFIX)),
            "tools": sorted(
                (
                    {"name": t["name"], "description": t.get("description") or ""}
                    for t in tools or []
                    if isinstance(t, dict) and isinstance(t.get("name"), str)
                ),
                key=lambda t: t["name"],
            ),
        })
    return out
