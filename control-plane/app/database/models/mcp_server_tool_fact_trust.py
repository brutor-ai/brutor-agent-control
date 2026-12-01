# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Per-tool overrides of an MCP server's `trusted_fact_source`.

`trusted = true`: this tool's results are facts run policies may rely on even
when the server is not trusted; `false`: never, even when it is. At most 256
per server (validated by the Control Plane).
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    PrimaryKeyConstraint,
    String,
    func,
)

from app.database import Base
from app.database.models.resource_mixins import ResourceAuthorshipMixin


class MCPServerToolFactTrust(ResourceAuthorshipMixin, Base):
    __tablename__ = "mcp_server_tool_fact_trust"

    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, comment="Tenant",
    )
    mcp_server_id = Column(
        String(255), ForeignKey("mcp_servers.id", ondelete="CASCADE"), nullable=False,
        comment="The MCP server",
    )
    tool_name = Column(String(255), nullable=False, comment="The exact MCP tool name (no glob)")
    trusted = Column(
        Boolean, nullable=False,
        comment="true: the tool's results are facts even on an untrusted server; false: never, even on a trusted one",
    )
    created_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), comment="When the override was set",
    )
    updated_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), comment="When the override last changed",
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "mcp_server_id", "tool_name", name="pk_mcp_server_tool_fact_trust"),
        CheckConstraint("length(tool_name) BETWEEN 1 AND 255", name="ck_mcp_server_tool_fact_trust_tool"),
        {"comment": "Per-tool overrides of an MCP server's trusted_fact_source"},
    )

    def to_dict(self) -> Dict[str, Any]:
        return {"tool_name": self.tool_name, "trusted": bool(self.trusted), **self.authorship_dict()}


__all__ = ["MCPServerToolFactTrust"]
