# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Trusted fact sources: who may change one, how a change is recorded, and an
MCP server's per-tool overrides.

A run policy can rely only on facts read from a result of a source the
operator trusts: an MCP server (`mcp_servers.trusted_fact_source`, with
per-tool overrides in `mcp_server_tool_fact_trust`), a skill or an A2A agent
card (each its own flag). Trust changes what enforce rules rest on, so
setting or clearing it needs the source's own update permission **and**
`run_policy:manage` (403 naming the one missing), and every change is one
audit record `fact_source_trust_changed` with the source kind (`mcp`,
`mcp_tool`, `skill`, `a2a`), the source, the tool when there is one, and the
values before and after. The core learns of it through the source's own
invalidation and the `run_policy` message.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.constants.run_policies import TOOL_FACT_TRUST_MAX
from app.core.admin_user.permissions import Permission
from app.core.refusal import Refusal
from app.database.models.mcp_server import MCPServer
from app.database.models.mcp_server_tool_fact_trust import MCPServerToolFactTrust
from app.services import admin_audit
from app.services.cache_invalidation import INVALIDATION_RUN_POLICY, invalidate_proxy_cache

SOURCE_MCP = "mcp"
SOURCE_MCP_TOOL = "mcp_tool"
SOURCE_SKILL = "skill"
SOURCE_A2A = "a2a"
AUDIT_ACTION = "fact_source_trust_changed"
#: The `run_policy` message of a trust change names no single AI System:
#: every system whose rules read the source must drop its set.
ALL_SYSTEMS = "*"


def _holds(admin: Any, permission: Permission) -> bool:
    check = getattr(admin, "has_permission", None)
    return bool(check and check(permission.value))


def require_trust_permission(admin: Any, source_permission: Permission) -> None:
    """403 unless the administrator holds both the source's update
    permission and `run_policy:manage`; the refusal names the missing one."""
    for needed in (source_permission, Permission.RUN_POLICY_MANAGE):
        if not _holds(admin, needed):
            raise Refusal(
                403, "permission_denied",
                f"Changing whether a source is a trusted fact source needs {needed.value}",
                permission=needed.value,
            )


def record_change(request: Any, db: Session, admin: Any, admin_type: Any, *, source_kind: str, source_id: str,
                  before: Any, after: Any, tool: Optional[str] = None, tenant_id: Optional[str] = None) -> None:
    # The values before and after are the record's own before/after states.
    details: Dict[str, Any] = {"source_kind": source_kind, "source_id": source_id}
    if tool is not None:
        details["tool"] = tool
    resource_id = f"{source_id}/{tool}" if tool is not None else source_id
    admin_audit.record(
        request, db, admin, admin_type, action=AUDIT_ACTION, resource_type="fact_source", resource_id=resource_id,
        before={"trusted": before}, after={"trusted": after}, details=details, tenant_id=tenant_id,
    )


async def publish(request: Any, tenant_id: str) -> None:
    """Tell the core that a source's trust changed (after the commit)."""
    await invalidate_proxy_cache(request, INVALIDATION_RUN_POLICY, tenant_id, ALL_SYSTEMS, "update")


def overrides_of(db: Session, tenant_id: str, server_id: str) -> List[MCPServerToolFactTrust]:
    rows = (
        db.query(MCPServerToolFactTrust)
        .filter(MCPServerToolFactTrust.tenant_id == tenant_id, MCPServerToolFactTrust.mcp_server_id == server_id)
        .all()
    )
    return sorted(rows, key=lambda r: r.tool_name.encode("utf-8"))


def validate_overrides(overrides: Iterable[Tuple[str, bool]]) -> Dict[str, bool]:
    wanted: Dict[str, bool] = {}
    problems: List[Tuple[str, str]] = []
    items = list(overrides)
    if len(items) > TOOL_FACT_TRUST_MAX:
        raise Refusal(422, "tool_fact_trust_limit",
                      f"A server has at most {TOOL_FACT_TRUST_MAX} tool overrides.")
    for i, (tool, trusted) in enumerate(items):
        if not isinstance(tool, str) or not 1 <= len(tool) <= 255 or any(c in tool for c in "*?"):
            problems.append((f"/overrides/{i}/tool_name", "must be an exact MCP tool name of 1 to 255 characters"))
        elif tool in wanted:
            problems.append((f"/overrides/{i}/tool_name", "duplicate tool"))
        else:
            wanted[tool] = bool(trusted)
    if problems:
        raise Refusal(422, "tool_fact_trust_invalid", "The tool overrides are not valid.",
                      problems=[{"path": p, "problem": t} for p, t in sorted(problems)])
    return wanted


def replace_overrides(db: Session, tenant_id: str, server: MCPServer,
                      wanted: Dict[str, bool]) -> List[Tuple[str, Optional[bool], Optional[bool]]]:
    """Make the server's overrides `wanted`; returns `(tool, before, after)`
    for every tool that changed (None: no override)."""
    existing = {r.tool_name: r for r in overrides_of(db, tenant_id, server.id)}
    changes: List[Tuple[str, Optional[bool], Optional[bool]]] = []
    now = datetime.now(timezone.utc)
    for tool in sorted(set(existing) | set(wanted), key=lambda t: t.encode("utf-8")):
        row = existing.get(tool)
        before = None if row is None else bool(row.trusted)
        after = wanted.get(tool)
        if before == after:
            continue
        if after is None:
            db.delete(row)
        elif row is None:
            db.add(MCPServerToolFactTrust(tenant_id=tenant_id, mcp_server_id=server.id, tool_name=tool,
                                          trusted=after, created_at=now, updated_at=now))
        else:
            row.trusted = after
            row.updated_at = now
        changes.append((tool, before, after))
    db.flush()
    return changes


__all__ = [
    "ALL_SYSTEMS", "AUDIT_ACTION", "SOURCE_A2A", "SOURCE_MCP", "SOURCE_MCP_TOOL", "SOURCE_SKILL", "overrides_of",
    "publish", "record_change", "replace_overrides", "require_trust_permission", "validate_overrides",
]
