# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Administrators' authentication: no lock by wrong answers, recovery codes,
second-factor resets, service accounts, case-blind names, and dynamic client
registration that is off until opened.

* `tenant_admins`, `system_admins`: `is_locked` and `locked_until` go (wrong
  answers no longer lock an account, a backoff and a proof of work protect
  it, and deactivation is the one state that stops an account), and so does
  `backup_codes` (recovery codes are rows of `admin_recovery_codes`).
  User names and addresses become unique without regard to case: the unique
  constraints on the values are replaced by unique indexes on their
  lower-cased values, under the same names; the plain lookup indexes on the
  values go.
* `admin_recovery_codes`: hashed, each good once.
* `admin_mfa_resets`: requests, approvals and break-glass records of
  second-factor resets.
* `service_accounts`, `service_account_tokens`: automation's principal for
  the admin API and its hashed, expiring tokens.
* `idp_servers.dcr_mode` (`disabled` by default), `dcr_initial_access_tokens`,
  and on `oauth_app_clients` the registration access token's hash, the
  registered metadata (RFC 7592), and `ck_oauth_app_clients_redirect_uri`: an
  http(s) redirect URI or a native application's private-use one (RFC 8252
  §7.1).

No data is migrated.

Revision ID: a007_admin_auth_hardening
Revises: a006_portal_self_registration
Create Date: 2026-11-20
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a007_admin_auth_hardening"
down_revision: Union[str, None] = "a006_portal_self_registration"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # One state stops an account: deactivated. Wrong answers no longer lock,
    # and nothing else set the lock.
    op.drop_index("ix_tenant_admins_tenant_locked", table_name="tenant_admins")
    op.drop_index("ix_system_admins_locked", table_name="system_admins")
    for table in ("tenant_admins", "system_admins"):
        op.drop_column(table, "is_locked")
        op.drop_column(table, "locked_until")
        op.drop_column(table, "backup_codes")
        op.alter_column(
            table, "failed_login_attempts",
            comment="Consecutive failed sign-ins, shown to administrators; decides nothing",
            existing_type=sa.Integer(), existing_nullable=False,
        )
    # Unique without regard to case: the constraints on the values become
    # unique indexes on the lower-cased values, under the same names.
    op.drop_constraint("uix_tenant_admins_tenant_username", "tenant_admins", type_="unique")
    op.drop_constraint("uix_tenant_admins_tenant_email", "tenant_admins", type_="unique")
    op.create_index(
        "uix_tenant_admins_tenant_username", "tenant_admins", ["tenant_id", sa.text("lower(username)")], unique=True
    )
    op.create_index(
        "uix_tenant_admins_tenant_email", "tenant_admins", ["tenant_id", sa.text("lower(email)")], unique=True
    )
    op.drop_index("ix_tenant_admins_tenant_username", table_name="tenant_admins")
    op.drop_index("ix_tenant_admins_tenant_email", table_name="tenant_admins")
    op.drop_constraint("uix_system_admins_username", "system_admins", type_="unique")
    op.drop_constraint("uix_system_admins_email", "system_admins", type_="unique")
    op.create_index("uix_system_admins_username", "system_admins", [sa.text("lower(username)")], unique=True)
    op.create_index("uix_system_admins_email", "system_admins", [sa.text("lower(email)")], unique=True)
    op.drop_index("ix_system_admins_username", table_name="system_admins")
    op.drop_index("ix_system_admins_email", table_name="system_admins")

    op.create_table(
        "admin_recovery_codes",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("principal", sa.String(length=32), nullable=False, comment="tenant | system: whose administrator"),
        sa.Column("admin_id", sa.String(length=50), nullable=False, comment="The administrator the code is for"),
        sa.Column(
            "code_sha256", sa.String(length=64), nullable=False,
            comment="SHA-256 (hex) of the administrator and the code; the code is never stored",
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True, comment="When it was used; a used code is spent"),
        sa.CheckConstraint("code_sha256 ~ '^[0-9a-f]{64}$'", name="ck_admin_recovery_codes_sha256"),
        sa.PrimaryKeyConstraint("id"),
        comment="Administrators' 2FA recovery codes, hashed, each good once",
    )
    op.create_index(
        "uix_admin_recovery_codes_code", "admin_recovery_codes", ["principal", "admin_id", "code_sha256"], unique=True
    )
    op.create_index("ix_admin_recovery_codes_admin", "admin_recovery_codes", ["principal", "admin_id"])

    op.create_table(
        "admin_mfa_resets",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("principal", sa.String(length=32), nullable=False, comment="tenant | system: the target's principal"),
        sa.Column("target_admin_id", sa.String(length=50), nullable=False),
        sa.Column("target_username", sa.String(length=100), nullable=False),
        sa.Column(
            "tenant_id", sa.String(length=255), nullable=True,
            comment="The target's tenant (null for a system administrator)",
        ),
        sa.Column("reason", sa.Text(), nullable=False, comment="Why: what the requester was told and checked"),
        sa.Column("via", sa.String(length=32), nullable=False, comment="api | break_glass"),
        sa.Column("status", sa.String(length=16), nullable=False, comment="pending | completed | cancelled | expired"),
        sa.Column("requested_by_principal", sa.String(length=32), nullable=True, comment="Null for the break-glass command"),
        sa.Column("requested_by_id", sa.String(length=50), nullable=True),
        sa.Column(
            "requested_by_name", sa.String(length=255), nullable=False,
            comment="The requester (for break glass: the operator)",
        ),
        sa.Column("requested_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column(
            "expires_at", sa.DateTime(timezone=True), nullable=False, comment="A pending request ends unapproved then"
        ),
        sa.Column("approved_by_principal", sa.String(length=32), nullable=True),
        sa.Column("approved_by_id", sa.String(length=50), nullable=True),
        sa.Column(
            "approved_by_name", sa.String(length=255), nullable=True,
            comment="The approver (for break glass: the witness named on the command line)",
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancelled_by_name", sa.String(length=255), nullable=True),
        sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('pending','completed','cancelled','expired')", name="ck_admin_mfa_resets_status"
        ),
        sa.CheckConstraint("via IN ('api','break_glass')", name="ck_admin_mfa_resets_via"),
        sa.CheckConstraint(
            "(status = 'completed') = (completed_at IS NOT NULL)", name="ck_admin_mfa_resets_completed"
        ),
        sa.PrimaryKeyConstraint("id"),
        comment="Second-factor resets of administrators: requests, approvals, break-glass records",
    )
    op.create_index(
        "uix_admin_mfa_resets_pending", "admin_mfa_resets", ["principal", "target_admin_id"], unique=True,
        postgresql_where=sa.text("status = 'pending'"),
    )
    op.create_index("ix_admin_mfa_resets_tenant", "admin_mfa_resets", ["tenant_id", "requested_at"])

    op.create_table(
        "service_accounts",
        sa.Column("id", sa.String(length=50), nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column(
            "name", sa.String(length=100), nullable=False, comment="Unique within the tenant without regard to case"
        ),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("permissions", sa.JSON(), nullable=False, comment="The permissions the account holds"),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_by", sa.String(length=255), nullable=False, comment="The administrator who created it"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        comment="Service accounts: automation's principal for the admin API",
    )
    op.create_index(
        "uix_service_accounts_tenant_name", "service_accounts", ["tenant_id", sa.text("lower(name)")], unique=True
    )
    op.create_table(
        "service_account_tokens",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("service_account_id", sa.String(length=50), nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False, comment="What the token is for"),
        sa.Column(
            "token_prefix", sa.String(length=16), nullable=False,
            comment="The first characters of the token, to recognise it",
        ),
        sa.Column(
            "token_sha256", sa.String(length=64), nullable=False,
            comment="SHA-256 (hex) of the token; the token is never stored",
        ),
        sa.Column("permissions", sa.JSON(), nullable=True, comment="Narrower than the account's; null: the account's"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_ip", sa.String(length=45), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.String(length=255), nullable=True),
        sa.CheckConstraint("expires_at > created_at", name="ck_service_account_tokens_expiry"),
        sa.ForeignKeyConstraint(["service_account_id"], ["service_accounts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        comment="Admin API tokens of service accounts, hashed, expiring",
    )
    op.create_index("uix_service_account_tokens_sha256", "service_account_tokens", ["token_sha256"], unique=True)
    op.create_index("ix_service_account_tokens_account", "service_account_tokens", ["service_account_id"])

    op.add_column(
        "idp_servers",
        sa.Column(
            "dcr_mode", sa.String(length=32), server_default="disabled", nullable=False,
            comment="Dynamic client registration: disabled | initial_access_token | open",
        ),
    )
    op.create_check_constraint(
        "ck_idp_servers_dcr_mode", "idp_servers", "dcr_mode IN ('disabled', 'initial_access_token', 'open')"
    )
    op.create_table(
        "dcr_initial_access_tokens",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("idp_id", sa.String(length=255), nullable=False),
        sa.Column(
            "label", sa.String(length=255), nullable=False,
            comment="What the token is for, as the administrator wrote it",
        ),
        sa.Column(
            "token_sha256", sa.String(length=64), nullable=False,
            comment="SHA-256 (hex) of the token; the token is never stored",
        ),
        sa.Column("max_uses", sa.Integer(), nullable=False, comment="How many clients the token may register"),
        sa.Column("uses", sa.Integer(), server_default="0", nullable=False, comment="How many it has registered"),
        sa.Column("created_by", sa.String(length=255), nullable=False, comment="The administrator who issued it"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "max_uses >= 1 AND uses >= 0 AND uses <= max_uses", name="ck_dcr_initial_access_tokens_uses"
        ),
        sa.CheckConstraint("expires_at > created_at", name="ck_dcr_initial_access_tokens_expiry"),
        sa.ForeignKeyConstraint(["idp_id"], ["idp_servers.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        comment="Initial access tokens for dynamic client registration (RFC 7591 §3.1), hashed",
    )
    op.create_index(
        "uix_dcr_initial_access_tokens_sha256", "dcr_initial_access_tokens", ["token_sha256"], unique=True
    )
    op.create_index("ix_dcr_initial_access_tokens_idp", "dcr_initial_access_tokens", ["tenant_id", "idp_id"])
    op.add_column(
        "oauth_app_clients",
        sa.Column(
            "registration_access_token_sha256", sa.String(length=64), nullable=True,
            comment="SHA-256 (hex) of the registration access token (RFC 7592) of a registered client; never the token",
        ),
    )
    op.create_check_constraint(
        "ck_oauth_app_clients_redirect_uri",
        "oauth_app_clients",
        "redirect_uri !~ '[#[:space:]]' AND ("
        "redirect_uri ~ '^https?://[^/?]+' OR "
        "redirect_uri ~ '^[a-z][a-z0-9+-]*(\\.[a-z0-9][a-z0-9+-]*)+:/([^/]|$)')",
    )
    op.add_column(
        "oauth_app_clients",
        sa.Column(
            "registration_metadata", sa.JSON(), nullable=True,
            comment="The client metadata (RFC 7591 §2) the registration accepted, as answered",
        ),
    )


def downgrade() -> None:
    op.drop_column("oauth_app_clients", "registration_metadata")
    op.drop_constraint("ck_oauth_app_clients_redirect_uri", "oauth_app_clients", type_="check")
    op.drop_column("oauth_app_clients", "registration_access_token_sha256")
    op.drop_index("ix_dcr_initial_access_tokens_idp", table_name="dcr_initial_access_tokens")
    op.drop_index("uix_dcr_initial_access_tokens_sha256", table_name="dcr_initial_access_tokens")
    op.drop_table("dcr_initial_access_tokens")
    op.drop_constraint("ck_idp_servers_dcr_mode", "idp_servers", type_="check")
    op.drop_column("idp_servers", "dcr_mode")
    op.drop_index("ix_service_account_tokens_account", table_name="service_account_tokens")
    op.drop_index("uix_service_account_tokens_sha256", table_name="service_account_tokens")
    op.drop_table("service_account_tokens")
    op.drop_index("uix_service_accounts_tenant_name", table_name="service_accounts")
    op.drop_table("service_accounts")
    op.drop_index("ix_admin_mfa_resets_tenant", table_name="admin_mfa_resets")
    op.drop_index("uix_admin_mfa_resets_pending", table_name="admin_mfa_resets")
    op.drop_table("admin_mfa_resets")
    op.drop_index("ix_admin_recovery_codes_admin", table_name="admin_recovery_codes")
    op.drop_index("uix_admin_recovery_codes_code", table_name="admin_recovery_codes")
    op.drop_table("admin_recovery_codes")
    for table, scoped, names in (
        ("tenant_admins", True, ("uix_tenant_admins_tenant_username", "uix_tenant_admins_tenant_email")),
        ("system_admins", False, ("uix_system_admins_username", "uix_system_admins_email")),
    ):
        prefix = ["tenant_id"] if scoped else []
        for name, column in zip(names, ("username", "email")):
            op.drop_index(name, table_name=table)
            op.create_unique_constraint(name, table, prefix + [column])
            op.create_index(name.replace("uix_", "ix_"), table, prefix + [column])
        op.add_column(table, sa.Column("backup_codes", sa.JSON(), nullable=True, comment="Hashed one-time backup codes"))
        op.add_column(table, sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True))
        op.add_column(table, sa.Column("is_locked", sa.Boolean(), server_default=sa.text("false"), nullable=False))
    op.create_index("ix_tenant_admins_tenant_locked", "tenant_admins", ["tenant_id", "is_locked"])
    op.create_index("ix_system_admins_locked", "system_admins", ["is_locked"])
