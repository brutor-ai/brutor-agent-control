# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Clients that registered themselves through an MCP server's OAuth facade.

A client that registers at the facade (`POST /v1/proxy/oauth/{mcp_server_id}/
{idp_id}/register`) is registered at the identity provider by the gateway,
with the facade's callback as its only redirect URI: every authorization
response passes through the gateway, which checks the provider's issuer and
names its own (the defence against mix-up attacks). The redirect URIs the
client asked for are kept here; the facade's authorize step sends the user
back only to one of them.

**Written only by the core** (`routes/oauth.rs`). No secret is stored: a
client secret the provider issues goes to the client, which presents it at
the facade's token endpoint.
"""

from sqlalchemy import JSON, Column, DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.sql import func

from app.database import Base


class OAuthFacadeClient(Base):
    """One client of an identity provider registered through the facade."""

    __tablename__ = "oauth_facade_clients"

    id = Column(String(255), primary_key=True)  # fc-<random>
    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    idp_id = Column(String(255), ForeignKey("idp_servers.id", ondelete="CASCADE"), nullable=False)
    # The client id the provider issued, which the client presents.
    client_id = Column(String(512), nullable=False)
    # The redirect URIs the client registered (where the facade may send the user).
    redirect_uris = Column(JSON, nullable=False)
    # `none` for a public client (PKCE required), else how it authenticates.
    token_endpoint_auth_method = Column(String(64), nullable=False)
    client_name = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        UniqueConstraint("tenant_id", "idp_id", "client_id", name="uq_oauth_facade_clients_scope"),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idp_id": self.idp_id,
            "client_id": self.client_id,
            "redirect_uris": self.redirect_uris,
            "token_endpoint_auth_method": self.token_endpoint_auth_method,
            "client_name": self.client_name,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
