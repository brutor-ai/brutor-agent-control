# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The clients registered through an MCP server's OAuth facade.

`oauth_facade_clients` keeps, per tenant and identity provider, the client id
the provider issued to a client that registered at the facade, and the
redirect URIs that client registered. The provider itself is given the
facade's callback only, so every authorization response passes through the
gateway. No secret is stored. Nothing is migrated.

Revision ID: fxb_mcp_facade_clients
Revises: fxb_webc_portal_mfa_resets
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "fxb_mcp_facade_clients"
down_revision: Union[str, None] = "fxb_webc_portal_mfa_resets"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "oauth_facade_clients",
        sa.Column("id", sa.String(255), primary_key=True),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("idp_id", sa.String(255), sa.ForeignKey("idp_servers.id", ondelete="CASCADE"), nullable=False),
        sa.Column("client_id", sa.String(512), nullable=False),
        sa.Column("redirect_uris", sa.JSON(), nullable=False),
        sa.Column("token_endpoint_auth_method", sa.String(64), nullable=False),
        sa.Column("client_name", sa.String(255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("tenant_id", "idp_id", "client_id", name="uq_oauth_facade_clients_scope"),
    )
    op.create_index("ix_oauth_facade_clients_tenant_id", "oauth_facade_clients", ["tenant_id"])


def downgrade() -> None:
    op.drop_index("ix_oauth_facade_clients_tenant_id", table_name="oauth_facade_clients")
    op.drop_table("oauth_facade_clients")
