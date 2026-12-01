# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The service token of an MCP server that authenticates with the OAuth
client credentials grant.

* `mcp_servers.service_oauth_client_id`: the OAuth App Client the gateway
  obtains the server's token with. Required for the auth type
  `oauth_client_credentials`, refused for every other one; a client a server
  uses cannot be deleted.
* `oauth_app_clients.token_audience`: the `resource` the gateway sends with
  the grant.
* `mcp_service_tokens`: the one token the gateway holds for a server, sealed
  on the keyring for its row. Written by the core gateway only.

Nothing is migrated.

Revision ID: fxb_mcp_service_tokens
Revises: fxb_mcp_facade_clients
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "fxb_mcp_service_tokens"
down_revision: Union[str, None] = "fxb_mcp_facade_clients"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_SERVERS = "mcp_servers"
_CLIENTS = "oauth_app_clients"
_TOKENS = "mcp_service_tokens"

SERVICE_CLIENT_COMMENT = (
    "The OAuth App Client the gateway obtains this server's service token with "
    "(client credentials grant). Required for auth_type oauth_client_credentials, "
    "NULL for every other auth type."
)
TOKEN_AUDIENCE_COMMENT = (
    "The resource indicator (RFC 8707 resource) the gateway sends with the client "
    "credentials grant; NULL or empty sends none."
)
TABLE_COMMENT = (
    "The service token the gateway holds for an MCP server with auth_type "
    "oauth_client_credentials: one row per server, written by the core gateway only."
)
COLUMN_COMMENTS = {
    "mcp_server_id": "The MCP server the token is for.",
    "tenant_id": "Tenant this record belongs to",
    "oauth_client_id": "The OAuth App Client the token was obtained with.",
    "client_fingerprint": (
        "Hex SHA-256 the gateway computes over the client configuration the token was "
        "obtained with; a different one makes the token stale."
    ),
    "encrypted_access_token": (
        "The access token, sealed on the keyring for this row (table mcp_service_tokens, "
        "column encrypted_access_token, the server id, the tenant)."
    ),
    "token_type": "The token type the identity provider answered (Bearer).",
    "scope": "The scope the identity provider granted, as it answered it.",
    "expires_at": "When the access token expires.",
    "obtained_at": "When the gateway obtained the token.",
}


def upgrade() -> None:
    op.add_column(_SERVERS, sa.Column("service_oauth_client_id", sa.String(255), nullable=True,
                                      comment=SERVICE_CLIENT_COMMENT))
    op.create_foreign_key("mcp_servers_service_oauth_client_id_fkey", _SERVERS, _CLIENTS, ["service_oauth_client_id"], ["id"], ondelete="RESTRICT")
    op.create_index("ix_mcp_servers_service_oauth_client", _SERVERS, ["service_oauth_client_id"])
    op.create_check_constraint(
        "ck_mcp_servers_service_oauth_client", _SERVERS,
        "(COALESCE(auth_type, 'none') = 'oauth_client_credentials') = (service_oauth_client_id IS NOT NULL)",
    )
    op.add_column(_CLIENTS, sa.Column("token_audience", sa.Text(), nullable=True, comment=TOKEN_AUDIENCE_COMMENT))

    c = COLUMN_COMMENTS
    op.create_table(
        _TOKENS,
        sa.Column("mcp_server_id", sa.String(255), sa.ForeignKey("mcp_servers.id", ondelete="CASCADE"),
                  primary_key=True, comment=c["mcp_server_id"]),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"),
                  nullable=False, comment=c["tenant_id"]),
        sa.Column("oauth_client_id", sa.String(255), sa.ForeignKey("oauth_app_clients.id", ondelete="CASCADE"),
                  nullable=False, comment=c["oauth_client_id"]),
        sa.Column("client_fingerprint", sa.String(64), nullable=False, comment=c["client_fingerprint"]),
        sa.Column("encrypted_access_token", sa.Text(), nullable=False, comment=c["encrypted_access_token"]),
        sa.Column("token_type", sa.String(32), nullable=False, server_default="Bearer", comment=c["token_type"]),
        sa.Column("scope", sa.Text(), nullable=True, comment=c["scope"]),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, comment=c["expires_at"]),
        sa.Column("obtained_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now(),
                  comment=c["obtained_at"]),
        comment=TABLE_COMMENT,
    )
    op.create_index("ix_mcp_service_tokens_tenant_id", _TOKENS, ["tenant_id"])


def downgrade() -> None:
    op.drop_index("ix_mcp_service_tokens_tenant_id", table_name=_TOKENS)
    op.drop_table(_TOKENS)
    op.drop_column(_CLIENTS, "token_audience")
    op.drop_constraint("ck_mcp_servers_service_oauth_client", _SERVERS, type_="check")
    op.drop_index("ix_mcp_servers_service_oauth_client", table_name=_SERVERS)
    op.drop_constraint("mcp_servers_service_oauth_client_id_fkey", _SERVERS, type_="foreignkey")
    op.drop_column(_SERVERS, "service_oauth_client_id")
