# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Proof of possession: trust bundle sources, certificate revocation and denial, credential binding.

* `idp_servers` gains, for a SPIFFE identity provider's trust domain: the
  grace of an endpoint source's last good bundle after a failed refresh, the
  quorum of serving sources an authority needs, the certificate revocation
  mode, and the distrust state (all three of distrusted at / by / reason, or
  none) with the last re-trust.
* `idp_trust_bundle_sources`: where a trust domain's X.509 authorities come
  from: a SPIFFE bundle endpoint (`https_web`, `https_spiffe`) or a static
  PEM, each in its own shape.
* `idp_trust_bundle_snapshots`: the last good bundle of an endpoint source,
  written by the core (runtime state, not configuration).
* `agent_certificate_denials`: certificates an administrator denied, by the
  RFC 8705 `x5t#S256` thumbprint of the leaf, once per tenant.
* `agent_identities.credential_binding`: which credential forms authenticate
  the agent: `any`, `token`, `mtls` or `pop`.

A row and the row it belongs to are in one tenant, in the schema: the
parents gain a unique `(tenant_id, id)`, and each child's key to its
parent names the tenant with the parent's id (a source to its identity
provider, a snapshot to its source, a denial to its agent identity). A row
that claims another tenant's parent is refused, whatever writes it.

No data is migrated.

Revision ID: a013_identity_pop
Revises: fxb_kb_connector_auth_acl_spaces
Create Date: 2026-11-22
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a013_identity_pop"
down_revision: Union[str, None] = "fxb_kb_connector_auth_acl_spaces"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# The rules, written out: a revision does not change when the code does.
_SPIFFE_ID = "'^spiffe://[a-z0-9._-]{1,255}/[^\\s?#]+$'"


def _pem_rule(column: str) -> str:
    return (
        f"{column} IS NULL OR (char_length({column}) BETWEEN 1 AND 262144"
        f" AND position('-----BEGIN CERTIFICATE-----' in {column}) > 0"
        f" AND position('PRIVATE KEY' in {column}) = 0)"
    )


def upgrade() -> None:
    # ── idp_servers ──────────────────────────────────────────────────────
    op.add_column("idp_servers", sa.Column(
        "trust_bundle_grace_s", sa.Integer(), server_default=sa.text("14400"), nullable=False,
        comment="Seconds an endpoint source's last good bundle stays usable after its first failed refresh; "
                "0 fails closed at once",
    ))
    op.add_column("idp_servers", sa.Column(
        "trust_bundle_quorum", sa.SmallInteger(), server_default=sa.text("1"), nullable=False,
        comment="How many serving sources must publish an authority before it is trusted",
    ))
    op.add_column("idp_servers", sa.Column(
        "certificate_revocation_mode", sa.String(length=16), server_default="if_published", nullable=False,
        comment="if_published: a certificate that names a revocation source needs a fresh good status; "
                "require: every certificate of the chain must have one",
    ))
    op.add_column("idp_servers", sa.Column(
        "trust_bundle_distrusted_at", sa.DateTime(timezone=True), nullable=True,
        comment="When an administrator distrusted this trust domain; set = every credential of it is refused",
    ))
    op.add_column("idp_servers", sa.Column(
        "trust_bundle_distrusted_by", sa.String(length=255), nullable=True,
        comment="The administrator who distrusted it (admin audit actor reference)",
    ))
    op.add_column("idp_servers", sa.Column(
        "trust_bundle_distrust_reason", sa.String(length=500), nullable=True,
        comment="The reason the administrator gave",
    ))
    op.add_column("idp_servers", sa.Column(
        "trust_bundle_retrusted_at", sa.DateTime(timezone=True), nullable=True,
        comment="The last re-trust; only bundles loaded at or after it are used",
    ))
    op.create_check_constraint(
        "ck_idp_servers_trust_bundle_grace", "idp_servers", "trust_bundle_grace_s BETWEEN 0 AND 86400"
    )
    op.create_check_constraint(
        "ck_idp_servers_trust_bundle_quorum", "idp_servers", "trust_bundle_quorum BETWEEN 1 AND 8"
    )
    op.create_check_constraint(
        "ck_idp_servers_certificate_revocation_mode", "idp_servers",
        "certificate_revocation_mode IN ('if_published', 'require')",
    )
    op.create_check_constraint(
        "ck_idp_servers_trust_bundle_distrust", "idp_servers",
        "(trust_bundle_distrusted_at IS NULL AND trust_bundle_distrusted_by IS NULL"
        " AND trust_bundle_distrust_reason IS NULL)"
        " OR (trust_bundle_distrusted_at IS NOT NULL AND trust_bundle_distrusted_by IS NOT NULL"
        " AND trust_bundle_distrust_reason IS NOT NULL"
        " AND char_length(trust_bundle_distrust_reason) BETWEEN 1 AND 500)",
    )

    # ── agent_identities ─────────────────────────────────────────────────
    op.add_column("agent_identities", sa.Column(
        "credential_binding", sa.String(length=16), server_default="any", nullable=False,
        comment="Which credential forms authenticate this agent: any | token | mtls | pop",
    ))
    op.create_check_constraint(
        "ck_agent_identities_credential_binding", "agent_identities",
        "credential_binding IN ('any', 'token', 'mtls', 'pop')",
    )

    # ── The tenant keys the children's foreign keys refer to ────────────
    op.create_unique_constraint("uq_idp_servers_tenant_id", "idp_servers", ["tenant_id", "id"])
    op.create_unique_constraint("uq_agent_identities_tenant_id", "agent_identities", ["tenant_id", "id"])

    # ── idp_trust_bundle_sources ─────────────────────────────────────────
    op.create_table(
        "idp_trust_bundle_sources",
        sa.Column("id", sa.String(length=64), nullable=False, comment="Source id"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Tenant this record belongs to"),
        sa.Column("idp_server_id", sa.String(length=255), nullable=False,
                  comment="The spiffe identity provider whose trust domain this source publishes"),
        sa.Column("kind", sa.String(length=16), nullable=False, comment="https_web | https_spiffe | pem"),
        sa.Column("label", sa.String(length=100), nullable=False, comment="What an administrator calls this source"),
        sa.Column("url", sa.Text(), nullable=True,
                  comment="The SPIFFE bundle endpoint (https_web, https_spiffe)"),
        sa.Column("endpoint_spiffe_id", sa.String(length=2048), nullable=True,
                  comment="The SPIFFE ID the endpoint must present (https_spiffe)"),
        sa.Column("bootstrap_pem", sa.Text(), nullable=True,
                  comment="The authorities that verify the endpoint until its first bundle "
                          "(https_spiffe in the IdP's own trust domain)"),
        sa.Column("pem", sa.Text(), nullable=True, comment="The trust domain's X.509 authorities as PEM (pem)"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False,
                  comment="When the source was added"),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False,
                  comment="When the source last changed"),
        sa.CheckConstraint("kind IN ('https_web', 'https_spiffe', 'pem')", name="ck_idp_trust_bundle_sources_kind"),
        sa.CheckConstraint(
            "(kind = 'https_web' AND url IS NOT NULL AND endpoint_spiffe_id IS NULL"
            " AND bootstrap_pem IS NULL AND pem IS NULL)"
            " OR (kind = 'https_spiffe' AND url IS NOT NULL AND endpoint_spiffe_id IS NOT NULL AND pem IS NULL)"
            " OR (kind = 'pem' AND pem IS NOT NULL AND url IS NULL AND endpoint_spiffe_id IS NULL"
            " AND bootstrap_pem IS NULL)",
            name="ck_idp_trust_bundle_sources_shape",
        ),
        sa.CheckConstraint("char_length(label) BETWEEN 1 AND 100", name="ck_idp_trust_bundle_sources_label"),
        sa.CheckConstraint(
            "url IS NULL OR (char_length(url) <= 2048 AND url ~ '^https://[^\\s?#@]+$')",
            name="ck_idp_trust_bundle_sources_url",
        ),
        sa.CheckConstraint(
            f"endpoint_spiffe_id IS NULL OR endpoint_spiffe_id ~ {_SPIFFE_ID}",
            name="ck_idp_trust_bundle_sources_endpoint_id",
        ),
        sa.CheckConstraint(_pem_rule("pem"), name="ck_idp_trust_bundle_sources_pem"),
        sa.CheckConstraint(_pem_rule("bootstrap_pem"), name="ck_idp_trust_bundle_sources_bootstrap_pem"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "idp_server_id"], ["idp_servers.tenant_id", "idp_servers.id"],
            name="fk_idp_trust_bundle_sources_idp", ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_idp_trust_bundle_sources_tenant_id"),
        comment="Where a SPIFFE trust domain's X.509 authorities come from: bundle endpoints and static PEM",
    )
    op.create_index(
        "uq_idp_trust_bundle_sources_url", "idp_trust_bundle_sources", ["idp_server_id", "url"],
        unique=True, postgresql_where=sa.text("url IS NOT NULL"),
    )
    op.create_index("ix_idp_trust_bundle_sources_idp", "idp_trust_bundle_sources", ["idp_server_id"])

    # ── idp_trust_bundle_snapshots ───────────────────────────────────────
    op.create_table(
        "idp_trust_bundle_snapshots",
        sa.Column("source_id", sa.String(length=64), nullable=False,
                  comment="The endpoint source this is the last good bundle of"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Tenant this record belongs to"),
        sa.Column("bundle_document", sa.Text(), nullable=False,
                  comment="The bundle document as fetched and validated (a SPIFFE bundle, a JWK Set)"),
        sa.Column("sequence", sa.BigInteger(), nullable=True, comment="Its spiffe_sequence"),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False,
                  comment="When a gateway instance fetched and validated it"),
        sa.Column("instance_id", sa.String(length=255), nullable=False, comment="The gateway instance that wrote it"),
        sa.CheckConstraint(
            "char_length(bundle_document) BETWEEN 2 AND 1048576", name="ck_idp_trust_bundle_snapshots_document"
        ),
        sa.CheckConstraint("sequence IS NULL OR sequence >= 0", name="ck_idp_trust_bundle_snapshots_sequence"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_id"], ["idp_trust_bundle_sources.tenant_id", "idp_trust_bundle_sources.id"],
            name="fk_idp_trust_bundle_snapshots_source", ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("source_id"),
        comment="The last good bundle of each endpoint trust bundle source, written by the core",
    )

    # ── agent_certificate_denials ────────────────────────────────────────
    op.create_table(
        "agent_certificate_denials",
        sa.Column("id", sa.String(length=64), nullable=False, comment="Denial id"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Tenant this record belongs to"),
        sa.Column("agent_id", sa.String(length=255), nullable=False,
                  comment="The agent identity the certificate was issued to"),
        sa.Column("x5t_s256", sa.CHAR(length=43), nullable=False,
                  comment="base64url (no padding) SHA-256 of the leaf certificate's DER (RFC 8705 x5t#S256)"),
        sa.Column("spiffe_id", sa.String(length=2048), nullable=True,
                  comment="The certificate's SPIFFE ID, when the denial was made from the certificate"),
        sa.Column("not_after", sa.DateTime(timezone=True), nullable=True,
                  comment="The certificate's notAfter, when the denial was made from the certificate"),
        sa.Column("reason", sa.String(length=500), nullable=False, comment="Why the administrator denied it"),
        sa.Column("created_by", sa.String(length=255), nullable=False,
                  comment="The administrator (admin audit actor reference)"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False,
                  comment="When the certificate was denied"),
        sa.CheckConstraint("x5t_s256 ~ '^[A-Za-z0-9_-]{43}$'", name="ck_agent_certificate_denials_x5t"),
        sa.CheckConstraint("char_length(reason) BETWEEN 1 AND 500", name="ck_agent_certificate_denials_reason"),
        sa.CheckConstraint(
            f"spiffe_id IS NULL OR spiffe_id ~ {_SPIFFE_ID}", name="ck_agent_certificate_denials_spiffe_id"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "agent_id"], ["agent_identities.tenant_id", "agent_identities.id"],
            name="fk_agent_certificate_denials_agent", ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "x5t_s256", name="uq_agent_certificate_denials_x5t"),
        comment="Agent certificates an administrator denied, by the thumbprint of the leaf",
    )
    op.create_index("ix_agent_certificate_denials_agent", "agent_certificate_denials", ["agent_id"])


def downgrade() -> None:
    op.drop_index("ix_agent_certificate_denials_agent", table_name="agent_certificate_denials")
    op.drop_table("agent_certificate_denials")
    op.drop_table("idp_trust_bundle_snapshots")
    op.drop_index("ix_idp_trust_bundle_sources_idp", table_name="idp_trust_bundle_sources")
    op.drop_index("uq_idp_trust_bundle_sources_url", table_name="idp_trust_bundle_sources")
    op.drop_table("idp_trust_bundle_sources")
    op.drop_constraint("uq_agent_identities_tenant_id", "agent_identities", type_="unique")
    op.drop_constraint("uq_idp_servers_tenant_id", "idp_servers", type_="unique")
    op.drop_constraint("ck_agent_identities_credential_binding", "agent_identities", type_="check")
    op.drop_column("agent_identities", "credential_binding")
    op.drop_constraint("ck_idp_servers_trust_bundle_distrust", "idp_servers", type_="check")
    op.drop_constraint("ck_idp_servers_certificate_revocation_mode", "idp_servers", type_="check")
    op.drop_constraint("ck_idp_servers_trust_bundle_quorum", "idp_servers", type_="check")
    op.drop_constraint("ck_idp_servers_trust_bundle_grace", "idp_servers", type_="check")
    op.drop_column("idp_servers", "trust_bundle_retrusted_at")
    op.drop_column("idp_servers", "trust_bundle_distrust_reason")
    op.drop_column("idp_servers", "trust_bundle_distrusted_by")
    op.drop_column("idp_servers", "trust_bundle_distrusted_at")
    op.drop_column("idp_servers", "certificate_revocation_mode")
    op.drop_column("idp_servers", "trust_bundle_quorum")
    op.drop_column("idp_servers", "trust_bundle_grace_s")
