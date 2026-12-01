# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Portal self-registration: the tenant setting, sign-up tokens, the e-mail outbox, case-blind uniqueness.

* `tenants.portal_self_registration` (`off`, `invite`, `verified_domain`,
  `open`; `off` by default) and `tenants.portal_registration_domains`, the
  allow-list `verified_domain` admits.
* `portal_signup_tokens`: single-use, expiring sign-up links (a mailed
  address check or an administrator's invitation), stored as SHA-256 only;
  an invitation names the groups, and the role in each, the account joins.
* `portal_email_outbox`: what the Core Gateway asks the Control Plane to mail.
* `end_users`: the per-tenant uniqueness of the username and the e-mail
  address becomes case-blind (unique indexes on the lower-cased values),
  replacing the two case-sensitive unique constraints.

No data is migrated.

Revision ID: a006_portal_self_registration
Revises: a005_agent_identity_tombstones
Create Date: 2026-11-20
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a006_portal_self_registration"
down_revision: Union[str, None] = "a005_agent_identity_tombstones"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # --- tenants ----------------------------------------------------------------
    op.add_column(
        "tenants",
        sa.Column(
            "portal_self_registration",
            sa.String(length=20),
            nullable=False,
            server_default="off",
            comment="Portal self-registration: off, invite, verified_domain, open",
        ),
    )
    op.add_column(
        "tenants",
        sa.Column(
            "portal_registration_domains",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'"),
            comment="Lower-case e-mail domains that may self-register under verified_domain",
        ),
    )
    op.create_check_constraint(
        "ck_tenants_portal_self_registration",
        "tenants",
        "portal_self_registration IN ('off', 'invite', 'verified_domain', 'open')",
    )
    op.create_check_constraint(
        "ck_tenants_portal_registration_domains",
        "tenants",
        "jsonb_typeof(portal_registration_domains) = 'array' AND "
        "(portal_self_registration <> 'verified_domain' "
        "OR jsonb_array_length(portal_registration_domains) > 0)",
    )

    # --- end_users: case-blind uniqueness --------------------------------------
    op.drop_constraint("uix_end_users_tenant_username", "end_users", type_="unique")
    op.drop_constraint("uix_end_users_tenant_email", "end_users", type_="unique")
    op.create_index(
        "uq_end_users_tenant_username_ci",
        "end_users",
        ["tenant_id", sa.text("lower(username)")],
        unique=True,
    )
    op.create_index(
        "uq_end_users_tenant_email_ci",
        "end_users",
        ["tenant_id", sa.text("lower(email)")],
        unique=True,
        postgresql_where=sa.text("email IS NOT NULL"),
    )
    op.alter_column(
        "end_users",
        "source",
        existing_type=sa.String(length=16),
        existing_nullable=False,
        existing_server_default="manual",
        comment="manual | saml | scim | import | portal_signup",
        existing_comment="manual | saml | scim | import",
    )

    # --- portal_signup_tokens ---------------------------------------------------
    op.create_table(
        "portal_signup_tokens",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column(
            "tenant_id",
            sa.String(length=255),
            nullable=False,
            comment="The tenant the account is created in; the token opens no other",
        ),
        sa.Column("purpose", sa.String(length=16), nullable=False, comment="verify_email | invite"),
        sa.Column(
            "token_sha256",
            sa.String(length=64),
            nullable=False,
            comment="SHA-256 (hex) of the token; the token is never stored",
        ),
        sa.Column(
            "email",
            sa.String(length=255),
            nullable=False,
            comment="The address the token was sent to, as it was typed",
        ),
        sa.Column(
            "invited_by",
            sa.String(length=255),
            nullable=True,
            comment="The administrator who sent the invitation (invite only)",
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True, comment="When the account was created"),
        sa.Column(
            "revoked_at", sa.DateTime(timezone=True), nullable=True, comment="When an administrator withdrew it"
        ),
        sa.Column("end_user_id", sa.Integer(), nullable=True, comment="The account created with it"),
        sa.Column(
            "grants",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            server_default=sa.text("'[]'"),
            nullable=False,
            comment=(
                "What an invitation gives the account it creates: [{group_id, role, added_by}], "
                "applied with the account; empty for a mailed link"
            ),
        ),
        sa.CheckConstraint("purpose IN ('verify_email', 'invite')", name="ck_portal_signup_tokens_purpose"),
        sa.CheckConstraint(
            "(purpose = 'invite') = (invited_by IS NOT NULL)", name="ck_portal_signup_tokens_invited_by"
        ),
        sa.CheckConstraint("expires_at > created_at", name="ck_portal_signup_tokens_expiry"),
        sa.CheckConstraint(
            "jsonb_typeof(grants) = 'array' AND (purpose = 'invite' OR jsonb_array_length(grants) = 0)",
            name="ck_portal_signup_tokens_grants",
        ),
        sa.CheckConstraint("token_sha256 ~ '^[0-9a-f]{64}$'", name="ck_portal_signup_tokens_sha256"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["end_user_id"], ["end_users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        comment="Single-use links that let a person create their own Portal account",
    )
    op.create_index("uq_portal_signup_tokens_sha256", "portal_signup_tokens", ["token_sha256"], unique=True)
    op.create_index(
        "uq_portal_signup_tokens_open_invite",
        "portal_signup_tokens",
        ["tenant_id", sa.text("lower(email)")],
        unique=True,
        postgresql_where=sa.text("purpose = 'invite' AND consumed_at IS NULL AND revoked_at IS NULL"),
    )
    op.create_index(
        "ix_portal_signup_tokens_tenant_purpose",
        "portal_signup_tokens",
        ["tenant_id", "purpose", "created_at"],
        unique=False,
    )
    op.create_index("ix_portal_signup_tokens_expires", "portal_signup_tokens", ["expires_at"], unique=False)

    # --- portal_email_outbox ----------------------------------------------------
    op.create_table(
        "portal_email_outbox",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False, comment="verify_email | account_exists"),
        sa.Column("to_email", sa.String(length=255), nullable=False),
        sa.Column(
            "sealed_token",
            sa.Text(),
            nullable=True,
            comment="The link token sealed with ENCRYPTION_KEY; cleared when sent or given up",
        ),
        sa.Column(
            "token_expires_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When the link stops working (verify_email)",
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("failed_at", sa.DateTime(timezone=True), nullable=True, comment="When delivery was given up"),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.CheckConstraint("kind IN ('verify_email', 'account_exists')", name="ck_portal_email_outbox_kind"),
        sa.CheckConstraint(
            "(kind = 'verify_email') = (token_expires_at IS NOT NULL)", name="ck_portal_email_outbox_link_expiry"
        ),
        sa.CheckConstraint(
            "kind = 'verify_email' OR sealed_token IS NULL", name="ck_portal_email_outbox_token_only_for_links"
        ),
        sa.CheckConstraint(
            "sealed_token IS NULL OR (sent_at IS NULL AND failed_at IS NULL)",
            name="ck_portal_email_outbox_token_cleared",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        comment="Sign-up e-mail the Core Gateway asked for; delivered by the Control Plane",
    )
    op.create_index(
        "ix_portal_email_outbox_pending",
        "portal_email_outbox",
        ["created_at"],
        unique=False,
        postgresql_where=sa.text("sent_at IS NULL AND failed_at IS NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_portal_email_outbox_pending", table_name="portal_email_outbox")
    op.drop_table("portal_email_outbox")
    op.drop_index("ix_portal_signup_tokens_expires", table_name="portal_signup_tokens")
    op.drop_index("ix_portal_signup_tokens_tenant_purpose", table_name="portal_signup_tokens")
    op.drop_index("uq_portal_signup_tokens_open_invite", table_name="portal_signup_tokens")
    op.drop_index("uq_portal_signup_tokens_sha256", table_name="portal_signup_tokens")
    op.drop_table("portal_signup_tokens")

    op.alter_column(
        "end_users",
        "source",
        existing_type=sa.String(length=16),
        existing_nullable=False,
        existing_server_default="manual",
        comment="manual | saml | scim | import",
        existing_comment="manual | saml | scim | import | portal_signup",
    )
    op.drop_index("uq_end_users_tenant_email_ci", table_name="end_users")
    op.drop_index("uq_end_users_tenant_username_ci", table_name="end_users")
    op.create_unique_constraint("uix_end_users_tenant_email", "end_users", ["tenant_id", "email"])
    op.create_unique_constraint("uix_end_users_tenant_username", "end_users", ["tenant_id", "username"])

    op.drop_constraint("ck_tenants_portal_registration_domains", "tenants", type_="check")
    op.drop_constraint("ck_tenants_portal_self_registration", "tenants", type_="check")
    op.drop_column("tenants", "portal_registration_domains")
    op.drop_column("tenants", "portal_self_registration")
