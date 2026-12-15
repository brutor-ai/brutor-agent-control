# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The SAML, SCIM and SSO-derive schema leftovers are dropped.

The first release switched SAML single sign-on and SCIM provisioning off and
removed the derivation of knowledge-base principals from a sign-in's e-mail.
Their objects stayed in the schema with nothing reading or writing them. This
revision drops them:

* the table `scim_tokens` (its indexes and foreign keys with it);
* `idp_servers`: every `saml_*` column, `trust_saml_email_unverified` and
  `target_user_type`;
* `tenant_admins.idp_last_login`, `end_users.idp_last_login`;
* `tenants.kb_oidc_auto_derive_enabled`, `kb_connectors.auto_derive_from_oidc`;
* the mapping sources `scim` and `oidc_claim` of
  `kb_connector_identity_mappings` (`ck_kb_identity_mapping_source` keeps
  `manual` and `self_link`, the two the product writes). A row of either
  source is deleted: such a row grants knowledge-base access no product path
  gave, so removing it is the fail-closed direction.

`tenant_admins.idp_server_id`, `tenant_admins.idp_subject` and the index
`ix_tenant_admins_idp_lookup` stay: nothing writes them, but the Core
Gateway's approval separation of duties reads them
(`services/agent_approval.rs`, `APPROVER_STANDING_SQL`), and a column with a
reader is not dropped here.

`idp_servers.protocol` becomes total: a NULL is set to
`oidc`, then the column is NOT NULL with the server default `oidc` and the
check `ck_idp_servers_protocol` (`oidc` or `aws_iam`, the two protocols the
Community package registers). A row of any other protocol is refused, not
deleted: an identity provider has dependants, and the operator decides.

Before dropping, one log line per object gives the count of values that are
not NULL and not the column's default (counts, never values). A non-zero count
does not stop the drop: no first-release code path writes these objects, so a
value there was written outside the product, and the log line is the record
of it. SAML single sign-on, when it comes, adds `saml_*` tables of its own;
nothing dropped here comes back by name or by meaning.

The downgrade gives back the schema of `cfg6_config_stacks` (the table, the
columns with their defaults and comments, the wider checks, a nullable
protocol), empty: the dropped values and the deleted mappings are not restored,
and it says so in the log. It is structure only, so that the revisions before
it can still be downgraded and upgraded again; it is not a way back for data
(that is the pre-upgrade backup).

Revision ID: r31_saml_scim_leftovers
Revises: cfg6_config_stacks
Create Date: 2026-12-07
"""

import logging
from typing import Optional, Sequence, Tuple, Union

import sqlalchemy as sa
from alembic import op

revision: str = "r31_saml_scim_leftovers"
down_revision: Union[str, None] = "cfg6_config_stacks"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

log = logging.getLogger("alembic.r31_saml_scim_leftovers")

# (table, column, default): a value counts when it is not NULL and differs
# from the default the column was written with (None: no default). Written
# out: a revision is a fixed record, not a reader of today's code.
DROPPED_COLUMNS: Tuple[Tuple[str, str, Optional[str]], ...] = (
    ("idp_servers", "saml_metadata_url", None),
    ("idp_servers", "saml_metadata_xml", None),
    ("idp_servers", "saml_idp_entity_id", None),
    ("idp_servers", "saml_idp_sso_url", None),
    ("idp_servers", "saml_idp_certificate", None),
    ("idp_servers", "saml_sp_entity_id", None),
    ("idp_servers", "saml_attribute_mapping", None),
    ("idp_servers", "saml_group_attribute", None),
    ("idp_servers", "saml_group_to_role_mapping", None),
    ("idp_servers", "saml_group_to_end_user_group_mapping", None),
    ("idp_servers", "saml_force_authn", "false"),
    ("idp_servers", "saml_want_assertions_signed", "true"),
    ("idp_servers", "saml_last_metadata_refresh", None),
    ("idp_servers", "trust_saml_email_unverified", "false"),
    ("idp_servers", "target_user_type", "'end_user'"),
    ("tenant_admins", "idp_last_login", None),
    ("end_users", "idp_last_login", None),
    ("tenants", "kb_oidc_auto_derive_enabled", "true"),
    ("kb_connectors", "auto_derive_from_oidc", "false"),
)

#: The protocols an `idp_servers` row may hold (`app/composition/identity.py`).
PROTOCOLS = ("oidc", "aws_iam")
#: The mapping sources the product writes: an administrator, the Portal's self-link.
MAPPING_SOURCES = ("manual", "self_link")
DROPPED_MAPPING_SOURCES = ("scim", "oidc_claim")
#: The check before this revision (for the downgrade).
MAPPING_SOURCES_BEFORE = ("scim", "oidc_claim", "manual", "self_link")


def _quoted(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _count(conn, sql: str) -> int:
    return int(conn.execute(sa.text(sql)).scalar() or 0)


def _log_count(obj: str, count: int, what: str, done: str = "dropped") -> None:
    (log.warning if count else log.info)("r31: %s holds %d %s; %s", obj, count, what, done)


def upgrade() -> None:
    conn = op.get_bind()

    # 1. What is about to go, counted.
    _log_count("scim_tokens", _count(conn, "SELECT count(*) FROM scim_tokens"), "row(s)")
    for table, column, default in DROPPED_COLUMNS:
        condition = f'"{column}" IS NOT NULL'
        if default is not None:
            condition += f' AND "{column}" IS DISTINCT FROM {default}'
        count = _count(conn, f'SELECT count(*) FROM "{table}" WHERE {condition}')
        _log_count(f"{table}.{column}", count, "value(s) other than NULL or the default")

    # 2. The drops.
    op.drop_table("scim_tokens")
    for table, column, _default in DROPPED_COLUMNS:
        op.drop_column(table, column)

    # 3. The SCIM and SSO-derive mapping sources.
    deleted = conn.execute(sa.text(
        "DELETE FROM kb_connector_identity_mappings "
        f"WHERE mapping_source IN ({_quoted(DROPPED_MAPPING_SOURCES)})"
    )).rowcount or 0
    _log_count("kb_connector_identity_mappings (mapping_source scim, oidc_claim)", deleted, "row(s)", "deleted")
    op.drop_constraint("ck_kb_identity_mapping_source", "kb_connector_identity_mappings", type_="check")
    op.create_check_constraint(
        "ck_kb_identity_mapping_source", "kb_connector_identity_mappings",
        f"mapping_source IN ({_quoted(MAPPING_SOURCES)})",
    )

    # 4. `idp_servers.protocol` is total.
    other = _count(
        conn,
        f"SELECT count(*) FROM idp_servers WHERE protocol IS NOT NULL AND protocol NOT IN ({_quoted(PROTOCOLS)})",
    )
    if other:
        raise RuntimeError(
            f"r31_saml_scim_leftovers refused: {other} identity provider(s) in idp_servers have a protocol "
            f"other than {', '.join(PROTOCOLS)} (no release has written one). Such a provider cannot be used "
            "or changed; delete it (SELECT id, tenant_id, name, protocol FROM idp_servers WHERE protocol NOT IN "
            f"({_quoted(PROTOCOLS)})) and start again."
        )
    nulls = conn.execute(sa.text("UPDATE idp_servers SET protocol = 'oidc' WHERE protocol IS NULL")).rowcount or 0
    (log.warning if nulls else log.info)("r31: idp_servers.protocol: %d NULL value(s) set to 'oidc'", nulls)
    op.alter_column(
        "idp_servers", "protocol",
        existing_type=sa.String(20),
        nullable=False,
        server_default="oidc",
        comment="Identity protocol: 'oidc' (OIDC and plain OAuth 2.0) or 'aws_iam' (an AWS IAM workload issuer)",
        existing_comment="Identity protocol: 'oidc' (default) or 'saml'",
    )
    op.create_check_constraint("ck_idp_servers_protocol", "idp_servers", f"protocol IN ({_quoted(PROTOCOLS)})")

    # 5. Comments that named SAML, SCIM or their reconciler.
    for table, column, kwargs, new, old in COMMENTS:
        op.alter_column(table, column, comment=new, existing_comment=old, **kwargs)


#: (table, column, the column's alter_column facts, comment at this revision, comment before it).
COMMENTS = (
    ("end_users", "source",
     {"existing_type": sa.String(16), "existing_nullable": False, "existing_server_default": "manual"},
     "manual | import | portal_signup",
     "manual | saml | scim | import | portal_signup"),
    ("end_user_groups", "source",
     {"existing_type": sa.String(16), "existing_nullable": False, "existing_server_default": "manual"},
     "'manual': an administrator created the group.",
     "'manual' | 'saml' | 'scim' — how the group was created."),
    ("end_user_group_members", "source",
     {"existing_type": sa.String(16), "existing_nullable": False, "existing_server_default": "manual"},
     "'manual': an administrator added the member.",
     "'manual' (admin added), 'saml' (JIT reconciler), or 'scim' (SCIM PATCH op). Lets the reconciler "
     "tell apart rows it should manage from rows it must leave alone."),
    ("end_user_groups", "name",
     {"existing_type": sa.String(255), "existing_nullable": False},
     "Machine-friendly name (slug). UNIQUE per tenant.",
     "Machine-friendly name (slug). Used by the SAML/SCIM reconciler as the lookup key after "
     "source_external_id fails. UNIQUE per tenant."),
    ("kb_connector_identity_mappings", "verified_at",
     {"existing_type": sa.DateTime(timezone=True), "existing_nullable": True},
     "When the source system last confirmed this principal belongs to the user — set by the "
     "Portal's self-link OAuth callback.",
     "When the source system last confirmed this principal belongs to the user — set by "
     "self-link OAuth callback or SCIM sync."),
)


def _columns_before():
    """The dropped columns as `cfg6_config_stacks` had them (baseline definitions), in order."""
    return (
        ("idp_servers", sa.Column("saml_metadata_url", sa.Text(), nullable=True)),
        ("idp_servers", sa.Column("saml_metadata_xml", sa.Text(), nullable=True)),
        ("idp_servers", sa.Column("saml_idp_entity_id", sa.Text(), nullable=True)),
        ("idp_servers", sa.Column("saml_idp_sso_url", sa.Text(), nullable=True)),
        ("idp_servers", sa.Column("saml_idp_certificate", sa.Text(), nullable=True)),
        ("idp_servers", sa.Column("saml_sp_entity_id", sa.Text(), nullable=True)),
        ("idp_servers", sa.Column("saml_attribute_mapping", sa.JSON(), nullable=True)),
        ("idp_servers", sa.Column("saml_group_attribute", sa.String(length=255), nullable=True)),
        ("idp_servers", sa.Column("saml_group_to_role_mapping", sa.JSON(), nullable=True)),
        ("idp_servers", sa.Column("saml_force_authn", sa.Boolean(), nullable=True)),
        ("idp_servers", sa.Column("saml_want_assertions_signed", sa.Boolean(), nullable=True)),
        ("idp_servers", sa.Column(
            "trust_saml_email_unverified", sa.Boolean(), server_default="false", nullable=False,
            comment="When TRUE, the KB OIDC-derivation hook trusts the email claim from this IdP as verified, even "
                    "though SAML doesn't carry an explicit email_verified flag. Set by tenant admin during IdP "
                    "registration.")),
        ("idp_servers", sa.Column("saml_last_metadata_refresh", sa.DateTime(timezone=True), nullable=True)),
        ("idp_servers", sa.Column(
            "target_user_type", sa.String(length=20), nullable=True,
            comment="'end_user' (default) or 'tenant_admin'. Discriminates which user table SAML JIT writes to. "
                    "One IdP entry = one audience; create two IdP entries for dual-audience tenants.")),
        ("idp_servers", sa.Column(
            "saml_group_to_end_user_group_mapping", sa.JSON(), nullable=True,
            comment="IdP-group → EndUserGroup-name mapping for resource access. Only used when "
                    "target_user_type='end_user'. Example: {\"okta-engineers\": \"engineering-team\"}.")),
        ("tenant_admins", sa.Column(
            "idp_last_login", sa.DateTime(timezone=True), nullable=True,
            comment="When this admin last completed SAML SSO.")),
        ("end_users", sa.Column(
            "idp_last_login", sa.DateTime(timezone=True), nullable=True,
            comment="Most recent SSO completion (distinct from last_login)")),
        ("tenants", sa.Column(
            "kb_oidc_auto_derive_enabled", sa.Boolean(), server_default="true", nullable=False,
            comment="Tenant-wide kill switch for OIDC/SAML claim-driven auto-creation of "
                    "kb_connector_identity_mappings rows.")),
        ("kb_connectors", sa.Column(
            "auto_derive_from_oidc", sa.Boolean(), server_default="false", nullable=False,
            comment="Opt in this connector to OIDC-claim auto-derive. Only enable when the connector stamps "
                    "email-keyed ACLs (today: Google Drive).")),
    )


def downgrade() -> None:
    log.warning(
        "r31: downgrade gives back the schema only; the dropped values, SCIM tokens and deleted mappings are "
        "not restored (restore the backup taken before the upgrade for them)"
    )
    for table, column, kwargs, new, old in COMMENTS:
        op.alter_column(table, column, comment=old, existing_comment=new, **kwargs)
    op.drop_constraint("ck_idp_servers_protocol", "idp_servers", type_="check")
    op.alter_column(
        "idp_servers", "protocol",
        existing_type=sa.String(20),
        nullable=True,
        server_default=None,
        comment="Identity protocol: 'oidc' (default) or 'saml'",
        existing_comment="Identity protocol: 'oidc' (OIDC and plain OAuth 2.0) or 'aws_iam' (an AWS IAM workload issuer)",
    )
    op.drop_constraint("ck_kb_identity_mapping_source", "kb_connector_identity_mappings", type_="check")
    op.create_check_constraint(
        "ck_kb_identity_mapping_source", "kb_connector_identity_mappings",
        f"mapping_source IN ({_quoted(MAPPING_SOURCES_BEFORE)})",
    )
    for table, column in _columns_before():
        op.add_column(table, column)
    op.create_table(
        "scim_tokens",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("token_hash", sa.String(length=128), nullable=False),
        sa.Column("token_prefix", sa.String(length=16), nullable=False),
        sa.Column("idp_server_id", sa.String(length=255), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(["idp_server_id"], ["idp_servers.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scim_tokens_hash", "scim_tokens", ["token_hash"], unique=False)
    op.create_index("ix_scim_tokens_tenant_active", "scim_tokens", ["tenant_id", "revoked_at"], unique=False)
    op.create_index("ix_scim_tokens_tenant_id", "scim_tokens", ["tenant_id"], unique=False)
