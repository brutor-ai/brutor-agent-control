# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""CLI sessions, device sign-in and contract separation of duty.

* Both admin session tables: `kind` (NOT NULL, `console` or `cli`), `scope`
  (the permissions the session may use; null: every one the person holds),
  `client` and `host_label` (self-reported at sign-in).
* `admin_device_authorizations`: the device authorization flow's requests
  (RFC 8628). Neither code is stored, only its SHA-256; one pending request
  per user code.
* `ai_system_contracts`: who minted and who approved a contract, as
  principal and id, for separation of duty.

No data is migrated: an installation starts from scratch.

Revision ID: cli1_cli_sessions_device_sod
Revises: cfg1_config_ownership
Create Date: 2026-11-26
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "cli1_cli_sessions_device_sod"
down_revision: Union[str, None] = "cfg1_config_ownership"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Written out: a revision is a fixed record, not a reader of today's code
# (`tests/test_cli1_cli_sessions_migration.py` holds them equal).
KINDS = ("cli", "console")
DEVICE_KINDS = ("cli",)
DEVICE_STATUSES = ("approved", "denied", "expired", "issued", "pending")
MAX_CLIENT_LEN = 128
MAX_HOST_LABEL_LEN = 128

KIND_COMMENT = (
    "The session's kind, chosen at sign-in: console (the session JWT) or cli (an opaque bcs_ token, "
    "8 hours idle, 30 days absolute, step-up on decisions)"
)
SCOPE_COMMENT = (
    "The permissions the session may use, granted at sign-in and never wider than the person's; "
    "null: every permission the person holds"
)
SESSION_CLIENT_COMMENT = "Self-reported: the client's label (X-Brutor-Client) at sign-in, bounded"
HOST_LABEL_COMMENT = "Self-reported: the host label the client gave at sign-in, bounded"

SESSION_TABLES = ("tenant_admin_sessions", "system_admin_sessions")


def _in(column: str, values) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in sorted(values))})"


def upgrade() -> None:
    for table in SESSION_TABLES:
        op.add_column(table, sa.Column("kind", sa.String(16), nullable=False, server_default="console",
                                       comment=KIND_COMMENT))
        op.add_column(table, sa.Column("scope", sa.JSON(), nullable=True, comment=SCOPE_COMMENT))
        op.add_column(table, sa.Column("client", sa.String(MAX_CLIENT_LEN), nullable=True,
                                       comment=SESSION_CLIENT_COMMENT))
        op.add_column(table, sa.Column("host_label", sa.String(MAX_HOST_LABEL_LEN), nullable=True,
                                       comment=HOST_LABEL_COMMENT))
        op.create_check_constraint(f"ck_{table}_kind", table, _in("kind", KINDS))

    op.create_table(
        "admin_device_authorizations",
        sa.Column("id", sa.String(50), primary_key=True),
        sa.Column("device_code_sha256", sa.String(64), nullable=False, unique=True,
                  comment="SHA-256 of the device code (the client's polling secret), in hex. The code is not stored."),
        sa.Column("user_code_sha256", sa.String(64), nullable=False,
                  comment="SHA-256 of the normalised user code (the person's), in hex. The code is not stored."),
        sa.Column("client_kind", sa.String(16), nullable=False, comment="The kind of session the client asks for."),
        sa.Column("client", sa.String(MAX_CLIENT_LEN), nullable=True,
                  comment="Self-reported: the client's label (X-Brutor-Client), bounded."),
        sa.Column("host_label", sa.String(MAX_HOST_LABEL_LEN), nullable=True,
                  comment="Self-reported: the host label the client gave (its machine's name), bounded."),
        sa.Column("ip_address", sa.String(45), nullable=True, comment="The address the client started from."),
        sa.Column("user_agent", sa.Text(), nullable=True, comment="Self-reported: the client's User-Agent, bounded."),
        sa.Column("requested_scope", sa.JSON(), nullable=True,
                  comment="The permissions the client asked for; null: every permission the approver holds."),
        sa.Column("read_only", sa.Boolean(), nullable=False,
                  comment="The client asked for the approver's read-only permissions only."),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("interval_seconds", sa.Integer(), nullable=False,
                  comment="The fewest seconds between two polls; raised by 5 at each poll that came sooner (slow_down)."),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_polled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approver_admin_type", sa.String(32), nullable=True, comment="The approver's principal."),
        sa.Column("approver_admin_id", sa.String(50), nullable=True),
        sa.Column("approver_tenant_id", sa.String(255), nullable=True),
        sa.Column("granted_scope", sa.JSON(), nullable=True,
                  comment="The permissions granted: the request's, within the approver's; null: every one the approver holds."),
        sa.Column("session_id", sa.String(50), nullable=True, comment="The session the approval issued, once taken."),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(_in("status", DEVICE_STATUSES), name="ck_admin_device_authorizations_status"),
        sa.CheckConstraint(_in("client_kind", DEVICE_KINDS), name="ck_admin_device_authorizations_client_kind"),
        sa.CheckConstraint("interval_seconds > 0", name="ck_admin_device_authorizations_interval"),
        comment="Device authorizations (RFC 8628): a CLI asks for a session, a person in the Admin Console grants it.",
    )
    op.create_index(
        "uix_admin_device_authorizations_pending_user_code", "admin_device_authorizations", ["user_code_sha256"],
        unique=True, postgresql_where=sa.text("status = 'pending'"),
    )
    op.create_index("ix_admin_device_authorizations_expires_at", "admin_device_authorizations", ["expires_at"])

    op.add_column("ai_system_contracts", sa.Column(
        "created_by_principal", sa.String(32), nullable=True,
        comment="The principal that minted the draft (tenant, system, service_account): separation of duty"))
    op.add_column("ai_system_contracts", sa.Column(
        "created_by_id", sa.String(64), nullable=True,
        comment="The id of the administrator or service account that minted the draft"))
    op.add_column("ai_system_contracts", sa.Column(
        "approved_by_principal", sa.String(32), nullable=True, comment="The principal of the approver"))
    op.add_column("ai_system_contracts", sa.Column(
        "approved_by_id", sa.String(64), nullable=True, comment="The id of the approver"))


def downgrade() -> None:
    for column in ("approved_by_id", "approved_by_principal", "created_by_id", "created_by_principal"):
        op.drop_column("ai_system_contracts", column)
    op.drop_index("ix_admin_device_authorizations_expires_at", table_name="admin_device_authorizations")
    op.drop_index("uix_admin_device_authorizations_pending_user_code", table_name="admin_device_authorizations")
    op.drop_table("admin_device_authorizations")
    for table in SESSION_TABLES:
        op.drop_constraint(f"ck_{table}_kind", table, type_="check")
        for column in ("host_label", "client", "scope", "kind"):
            op.drop_column(table, column)
