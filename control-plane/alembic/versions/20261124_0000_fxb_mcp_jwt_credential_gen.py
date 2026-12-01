# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The facade's MCP access tokens as credentials of their own route.

* `oauth_tokens.credential_generation`: a random value every token the
  gateway's OAuth facade issues for the stored credential carries. The
  trigger `trg_oauth_tokens_credential_generation` replaces it whenever the
  row is revoked, by whichever writer revokes it, so every token issued
  before a revocation is refused for good, even after the person authorizes
  again.
* `proxy_logs.credential_kind` takes `mcp_oauth_token`: a call authenticated
  with such a token.
* `end_user_idp_links`: the federation links, the identity provider subjects
  each person is. A person links several identity providers, one subject
  each (`uq_end_user_idp_links_person_idp`); one person per subject
  (`uq_end_user_idp_links_tenant_idp_subject`). Made by the person in the
  Portal or by an administrator (`linked_by`). Both foreign keys carry the
  tenant (`uq_end_users_tenant_id` is the person's tenant-scoped key), so a
  link never crosses tenants; deleting the person or the provider deletes
  their links.
* `end_users.idp_server_id` and `idp_subject` are dropped: the links replace
  them.

Nothing is migrated.

Revision ID: fxb_mcp_jwt_credential_gen
Revises: a013_identity_pop
Create Date: 2026-11-24
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "fxb_mcp_jwt_credential_gen"
down_revision: Union[str, None] = "a013_identity_pop"
branch_labels: Union[str, Sequence[str], None] = None
# The links' foreign key to the identity provider names it by its
# tenant-scoped key, `uq_idp_servers_tenant_id`, which that revision makes.
depends_on: Union[str, Sequence[str], None] = None

GENERATION_COMMENT = (
    "A random value every MCP access and refresh token the OAuth facade issues for "
    "this credential carries; replaced on every revocation "
    "(trg_oauth_tokens_credential_generation), which refuses every earlier token."
)

_KINDS_BEFORE = (
    "'api_key', 'workload_token', 'x509_svid', 'brutor_token', "
    "'human_session', 'platform_service', 'anonymous'"
)
_KINDS = (
    "'api_key', 'workload_token', 'x509_svid', 'brutor_token', "
    "'human_session', 'mcp_oauth_token', 'platform_service', 'anonymous'"
)


LINKS_COMMENT = "Federation links: the identity provider subjects each person is"


def upgrade() -> None:
    op.drop_column("end_users", "idp_subject")
    op.drop_column("end_users", "idp_server_id")
    op.create_unique_constraint("uq_end_users_tenant_id", "end_users", ["tenant_id", "id"])
    op.create_table(
        "end_user_idp_links",
        sa.Column("id", sa.String(length=36), nullable=False, comment="Link id (a UUID)"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Tenant this record belongs to"),
        sa.Column("end_user_id", sa.Integer(), nullable=False, comment="The person the subject is"),
        sa.Column("idp_server_id", sa.String(length=255), nullable=False,
                  comment="The identity provider that knows the subject"),
        sa.Column("idp_subject", sa.String(length=500), nullable=False,
                  comment="The subject (sub) the identity provider knows the person as"),
        sa.Column("linked_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False,
                  comment="When the link was made"),
        sa.Column("linked_by", sa.String(length=16), nullable=False,
                  comment="Who made the link: person (connecting an MCP server in the Portal) or administrator"),
        sa.Column("linked_by_admin", sa.String(length=255), nullable=True,
                  comment="The administrator who made the link (their user name); null when the person made it"),
        sa.CheckConstraint("trim(idp_subject) <> ''", name="ck_end_user_idp_links_subject"),
        sa.CheckConstraint("linked_by IN ('person', 'administrator')", name="ck_end_user_idp_links_linked_by"),
        sa.CheckConstraint(
            "(linked_by = 'administrator') = (linked_by_admin IS NOT NULL)", name="ck_end_user_idp_links_admin"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "end_user_id"], ["end_users.tenant_id", "end_users.id"],
            name="fk_end_user_idp_links_person", ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "idp_server_id"], ["idp_servers.tenant_id", "idp_servers.id"],
            name="fk_end_user_idp_links_idp", ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "idp_server_id", "idp_subject",
                            name="uq_end_user_idp_links_tenant_idp_subject"),
        sa.UniqueConstraint("end_user_id", "idp_server_id", name="uq_end_user_idp_links_person_idp"),
        comment=LINKS_COMMENT,
    )
    op.create_index("ix_end_user_idp_links_idp", "end_user_idp_links", ["idp_server_id"])
    op.add_column(
        "oauth_tokens",
        sa.Column(
            "credential_generation",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
            comment=GENERATION_COMMENT,
        ),
    )
    op.execute(
        """
        CREATE FUNCTION oauth_tokens_new_credential_generation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.revoked IS TRUE AND OLD.revoked IS NOT TRUE THEN
                NEW.credential_generation := gen_random_uuid();
            END IF;
            RETURN NEW;
        END
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_oauth_tokens_credential_generation
        BEFORE UPDATE OF revoked ON oauth_tokens
        FOR EACH ROW EXECUTE FUNCTION oauth_tokens_new_credential_generation()
        """
    )
    op.drop_constraint("ck_proxy_logs_credential_kind", "proxy_logs", type_="check")
    op.create_check_constraint(
        "ck_proxy_logs_credential_kind",
        "proxy_logs",
        f"credential_kind IS NULL OR credential_kind IN ({_KINDS})",
    )


def downgrade() -> None:
    op.drop_index("ix_end_user_idp_links_idp", table_name="end_user_idp_links")
    op.drop_table("end_user_idp_links")
    op.drop_constraint("uq_end_users_tenant_id", "end_users", type_="unique")
    op.add_column(
        "end_users",
        sa.Column("idp_server_id", sa.String(length=255), nullable=True,
                  comment="IdP that provisioned this user (null = password auth)"),
    )
    op.add_column(
        "end_users",
        sa.Column("idp_subject", sa.String(length=500), nullable=True,
                  comment="External NameID (SAML) or sub claim (OIDC)"),
    )
    op.create_foreign_key(
        "end_users_idp_server_id_fkey", "end_users", "idp_servers", ["idp_server_id"], ["id"], ondelete="SET NULL"
    )
    op.drop_constraint("ck_proxy_logs_credential_kind", "proxy_logs", type_="check")
    op.create_check_constraint(
        "ck_proxy_logs_credential_kind",
        "proxy_logs",
        f"credential_kind IS NULL OR credential_kind IN ({_KINDS_BEFORE})",
    )
    op.execute("DROP TRIGGER trg_oauth_tokens_credential_generation ON oauth_tokens")
    op.execute("DROP FUNCTION oauth_tokens_new_credential_generation()")
    op.drop_column("oauth_tokens", "credential_generation")
