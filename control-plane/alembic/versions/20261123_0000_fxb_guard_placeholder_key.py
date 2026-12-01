# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Keyed PII placeholders cite their key version; tool metadata reviews; registration scanning has no switch.

* `proxy_logs.pii_placeholder_kids` (JSONB array of key ids, NULL when none):
  the keyring versions the keyed PII placeholders of a row's stored bodies
  name (`[REDACTED-<CAT>:<kid>:<mac>]`), written by the gateway. A version is
  not retired while a row cites it (`keyring/citations.py`), so the column
  has a GIN index (`jsonb_path_ops`) for the containment the count uses.
* `tool_metadata_reviews`: an administrator's audited acceptance, with a
  reason, of tool metadata that breaks the built-in injection baseline,
  bound to the SHA-256 of exactly the metadata reviewed.
* `guardrail_configs.mcp_registration_enabled` is dropped: an upstream
  server's tool metadata is checked against the baseline on every
  discovery, with no switch.

Revision ID: fxb_guard_placeholder_key
Revises: fxb_sc94_issuer_keys
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "fxb_guard_placeholder_key"
down_revision: Union[str, None] = "fxb_sc94_issuer_keys"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "proxy_logs",
        sa.Column(
            "pii_placeholder_kids",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
            comment=(
                "The keyring versions the PII placeholders in the stored bodies "
                "name ([REDACTED-<CAT>:<kid>:<mac>]), as a JSON array of key ids. "
                "A version is not retired while a row cites it: the placeholders "
                "stay matchable only under the key that made them."
            ),
        ),
    )
    op.create_index(
        "ix_proxy_logs_pii_placeholder_kids",
        "proxy_logs",
        ["pii_placeholder_kids"],
        postgresql_using="gin",
        postgresql_ops={"pii_placeholder_kids": "jsonb_path_ops"},
        postgresql_where=sa.text("pii_placeholder_kids IS NOT NULL"),
    )

    op.create_table(
        "tool_metadata_reviews",
        sa.Column("id", sa.String(255), primary_key=True),
        sa.Column(
            "tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("resource_type", sa.String(32), nullable=False, comment="mcp_server or virtual_server"),
        sa.Column("resource_id", sa.String(255), nullable=False, comment="The server whose catalog was reviewed"),
        sa.Column(
            "metadata_hash",
            sa.String(64),
            nullable=False,
            comment="SHA-256 (hex) of the reviewed metadata: every scanned name, title and description",
        ),
        sa.Column("findings", sa.JSON(), nullable=False, comment="The findings the administrator accepted"),
        sa.Column("reason", sa.Text(), nullable=False, comment="Why the findings were accepted. Required."),
        sa.Column("reviewed_by", sa.String(255), nullable=False, comment="The administrator's id"),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint(
            "tenant_id", "resource_type", "resource_id", "metadata_hash",
            name="uq_tool_metadata_reviews_metadata",
        ),
    )
    op.create_index(
        "ix_tool_metadata_reviews_resource",
        "tool_metadata_reviews",
        ["tenant_id", "resource_type", "resource_id"],
    )

    op.drop_column("guardrail_configs", "mcp_registration_enabled")


def downgrade() -> None:
    op.add_column(
        "guardrail_configs",
        sa.Column(
            "mcp_registration_enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False,
            comment=(
                "Scan tool descriptions from MCP servers' tools/list responses for prompt-injection payloads at "
                "server registration and on every catalog refresh. Triggers a system_alert "
                "(resource_type=mcp_server, error_code=mcp_tool_description_poisoned) when a description matches "
                "the prompt-injection detector."
            ),
        ),
    )
    op.drop_index("ix_tool_metadata_reviews_resource", table_name="tool_metadata_reviews")
    op.drop_table("tool_metadata_reviews")
    op.drop_index("ix_proxy_logs_pii_placeholder_kids", table_name="proxy_logs")
    op.drop_column("proxy_logs", "pii_placeholder_kids")
