# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The service token the gateway holds for an MCP server.

A server with `auth_type = 'oauth_client_credentials'` is called with a
token the gateway itself obtains from the identity provider, with the
server's OAuth App Client and the client credentials grant. The gateway
keeps one token per server here, sealed on the keyring for its row (table
`mcp_service_tokens`, column `encrypted_access_token`, the server's id, the
tenant), and renews it before it expires.

**Written only by the core gateway.** The control plane never obtains, opens
or answers a token: the re-encryption job walks the column
(`app/services/keyring/columns.py`), and an administrator's change of the
server's client removes the row.

`client_fingerprint` is the hex SHA-256 the gateway computes over the client
configuration the token was obtained with: a token whose fingerprint is not
that of the client's current configuration is stale and is not sent.
"""

from sqlalchemy import Column, DateTime, ForeignKey, Index, String, Text
from sqlalchemy.sql import func

from app.database import Base


class MCPServiceToken(Base):
    """The one service token of one MCP server."""

    __tablename__ = "mcp_service_tokens"

    mcp_server_id = Column(
        String(255), ForeignKey("mcp_servers.id", ondelete="CASCADE"), primary_key=True,
        comment="The MCP server the token is for.",
    )
    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False,
        comment="Tenant this record belongs to",
    )
    oauth_client_id = Column(
        String(255), ForeignKey("oauth_app_clients.id", ondelete="CASCADE"), nullable=False,
        comment="The OAuth App Client the token was obtained with.",
    )
    client_fingerprint = Column(
        String(64), nullable=False,
        comment=(
            "Hex SHA-256 the gateway computes over the client configuration the token was "
            "obtained with; a different one makes the token stale."
        ),
    )
    encrypted_access_token = Column(
        Text, nullable=False,
        comment=(
            "The access token, sealed on the keyring for this row (table mcp_service_tokens, "
            "column encrypted_access_token, the server id, the tenant)."
        ),
    )
    token_type = Column(
        String(32), nullable=False, server_default="Bearer",
        comment="The token type the identity provider answered (Bearer).",
    )
    scope = Column(Text, nullable=True, comment="The scope the identity provider granted, as it answered it.")
    expires_at = Column(DateTime(timezone=True), nullable=False, comment="When the access token expires.")
    obtained_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(),
        comment="When the gateway obtained the token.",
    )

    __table_args__ = (
        Index("ix_mcp_service_tokens_tenant_id", "tenant_id"),
        {
            "comment": (
                "The service token the gateway holds for an MCP server with auth_type "
                "oauth_client_credentials: one row per server, written by the core gateway only."
            )
        },
    )
