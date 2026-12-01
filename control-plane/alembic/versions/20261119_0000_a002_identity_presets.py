# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Identity presets: workload issuer kinds, pinned claims, bound and rotated keys, gate exceptions, token keys.

* `idp_servers.workload_kind`, `spiffe_trust_domain`, `max_token_lifetime_s`,
  `aws_server_id`: which kind of workload issuer a row is (NULL: not a
  workload issuer), the SPIFFE trust domain it vouches for, its ceiling on a
  token's lifetime, and the server id an AWS IAM caller signs.
* `agent_identities.required_claims`: claims a workload token must carry,
  exactly, to authenticate as the agent.
* `api_keys.allowed_cidrs`, `rotated_from_id`, `rotation_overlap_until`,
  `last_used_ip`, `last_used_network`: the networks a key may be used from,
  the key it succeeded and the end of the predecessor's overlap, and where it
  was last used from.
* `tenants.network_bound_keys_in_production`: the tenant's setting that
  accepts network-bound keys in production.
* `ai_system_gate_exceptions`: time-boxed exceptions to the workload-identity
  requirement, kept as evidence after they are revoked or lapse.
* `brutor_token_keys`: the per-tenant keys that sign the tokens the token
  exchange issues.

No data is migrated.

Revision ID: a002_identity_presets
Revises: a001_identity_floor
Create Date: 2026-11-19
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a002_identity_presets"
down_revision: Union[str, None] = "a001_identity_floor"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_WORKLOAD_KINDS = "'spiffe', 'kubernetes', 'github_actions', 'gcp', 'entra', 'aws_iam', 'generic_oidc'"


def upgrade() -> None:
    # --- idp_servers ----------------------------------------------------------
    op.add_column(
        "idp_servers",
        sa.Column(
            "workload_kind",
            sa.String(length=32),
            nullable=True,
            comment="Workload issuer preset; NULL = not a workload issuer (authenticates no agent)",
        ),
    )
    op.add_column(
        "idp_servers",
        sa.Column(
            "spiffe_trust_domain",
            sa.String(length=255),
            nullable=True,
            comment="The SPIFFE trust domain this issuer vouches for; set exactly for workload_kind spiffe",
        ),
    )
    op.add_column(
        "idp_servers",
        sa.Column(
            "max_token_lifetime_s",
            sa.Integer(),
            nullable=True,
            comment="This issuer's ceiling on a token's exp - iat, in seconds; NULL = the global 3600",
        ),
    )
    op.add_column(
        "idp_servers",
        sa.Column(
            "aws_server_id",
            sa.String(length=255),
            nullable=True,
            comment="The X-Brutor-Server-Id an AWS IAM caller signs; set exactly for workload_kind aws_iam",
        ),
    )
    op.create_check_constraint(
        "ck_idp_servers_workload_kind",
        "idp_servers",
        f"workload_kind IS NULL OR workload_kind IN ({_WORKLOAD_KINDS})",
    )
    op.create_check_constraint(
        "ck_idp_servers_spiffe_trust_domain",
        "idp_servers",
        "COALESCE(workload_kind = 'spiffe', false) = (spiffe_trust_domain IS NOT NULL) "
        "AND (spiffe_trust_domain IS NULL OR spiffe_trust_domain ~ '^[a-z0-9._-]{1,255}$')",
    )
    op.create_check_constraint(
        "ck_idp_servers_aws_server_id",
        "idp_servers",
        "COALESCE(workload_kind = 'aws_iam', false) = (aws_server_id IS NOT NULL) "
        "AND COALESCE(workload_kind = 'aws_iam', false) = COALESCE(protocol = 'aws_iam', false) "
        "AND (aws_server_id IS NULL OR aws_server_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{2,254}$')",
    )
    op.create_check_constraint(
        "ck_idp_servers_max_token_lifetime",
        "idp_servers",
        "max_token_lifetime_s IS NULL OR (workload_kind IS DISTINCT FROM 'aws_iam' "
        "AND (max_token_lifetime_s BETWEEN 60 AND 3600 "
        "OR (workload_kind = 'entra' AND max_token_lifetime_s BETWEEN 60 AND 86400)))",
    )
    op.create_index(
        "uq_idp_servers_tenant_aws_server_id",
        "idp_servers",
        ["tenant_id", "aws_server_id"],
        unique=True,
        postgresql_where=sa.text("aws_server_id IS NOT NULL"),
    )
    op.create_index(
        "uq_idp_servers_tenant_trust_domain",
        "idp_servers",
        ["tenant_id", "spiffe_trust_domain"],
        unique=True,
        postgresql_where=sa.text("spiffe_trust_domain IS NOT NULL"),
    )

    # --- agent_identities -----------------------------------------------------
    op.add_column(
        "agent_identities",
        sa.Column(
            "required_claims",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
            comment="Claims a workload token must carry, exactly, at its top level; NULL = no claim constraint",
        ),
    )
    op.create_check_constraint(
        "ck_agent_identities_required_claims",
        "agent_identities",
        "required_claims IS NULL OR jsonb_typeof(required_claims) = 'object'",
    )

    # --- api_keys -------------------------------------------------------------
    op.add_column(
        "api_keys",
        sa.Column(
            "allowed_cidrs",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
            comment="The networks (1-20 CIDRs) the key may be used from; NULL = not network-bound",
        ),
    )
    op.add_column(
        "api_keys",
        sa.Column(
            "rotated_from_id",
            sa.String(length=255),
            nullable=True,
            comment="The key this one succeeded by rotation",
        ),
    )
    op.add_column(
        "api_keys",
        sa.Column(
            "rotation_overlap_until",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="Set on a rotated key: the end of the overlap with its successor",
        ),
    )
    op.add_column(
        "api_keys",
        sa.Column(
            "last_used_ip",
            sa.String(length=45),
            nullable=True,
            comment="The client IP of the key's last authenticated call",
        ),
    )
    op.add_column(
        "api_keys",
        sa.Column(
            "last_used_network",
            sa.String(length=64),
            nullable=True,
            comment="The /24 (IPv4) or /48 (IPv6) network of the key's last authenticated call",
        ),
    )
    op.create_foreign_key(
        "fk_api_keys_rotated_from_id",
        "api_keys",
        "api_keys",
        ["rotated_from_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_check_constraint(
        "ck_api_keys_allowed_cidrs",
        "api_keys",
        "allowed_cidrs IS NULL OR (jsonb_typeof(allowed_cidrs) = 'array' "
        "AND jsonb_array_length(allowed_cidrs) BETWEEN 1 AND 20)",
    )
    op.create_check_constraint(
        "ck_api_keys_not_own_successor",
        "api_keys",
        "rotated_from_id IS NULL OR rotated_from_id <> id",
    )
    op.create_index(
        "uq_api_keys_rotated_from",
        "api_keys",
        ["rotated_from_id"],
        unique=True,
        postgresql_where=sa.text("rotated_from_id IS NOT NULL"),
    )

    # --- tenants --------------------------------------------------------------
    op.add_column(
        "tenants",
        sa.Column(
            "network_bound_keys_in_production",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
            comment=(
                "Network-bound keys accepted in production: the minimum prefix lengths, "
                "enabled_at and enabled_by. NULL = off"
            ),
        ),
    )
    op.create_check_constraint(
        "ck_tenants_network_bound_keys",
        "tenants",
        "network_bound_keys_in_production IS NULL "
        "OR jsonb_typeof(network_bound_keys_in_production) = 'object'",
    )

    # --- ai_system_gate_exceptions --------------------------------------------
    op.create_table(
        "ai_system_gate_exceptions",
        sa.Column("id", sa.String(length=64), nullable=False, comment="Exception id"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Tenant this record belongs to"),
        sa.Column("ai_system_id", sa.String(length=255), nullable=False, comment="The AI System the exception is for"),
        sa.Column("requirement", sa.String(length=64), nullable=False, comment="The gate requirement it lowers"),
        sa.Column("granted_level", sa.String(length=16), nullable=False, comment="The level it accepts instead"),
        sa.Column("justification", sa.Text(), nullable=False, comment="Why the exception was granted"),
        sa.Column("granted_by", sa.String(length=255), nullable=False, comment="The administrator's user name"),
        sa.Column("granted_by_id", sa.String(length=255), nullable=True, comment="The administrator's id"),
        sa.Column(
            "granted_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
            comment="When the exception was granted",
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, comment="When it lapses"),
        sa.Column(
            "revoked_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When it was revoked; the row stays as evidence",
        ),
        sa.Column("revoked_by", sa.String(length=255), nullable=True, comment="Who revoked it"),
        sa.Column(
            "reminded_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When the expiry reminder was raised",
        ),
        sa.CheckConstraint("requirement = 'workload_identity_enforced'", name="ck_gate_exceptions_requirement"),
        sa.CheckConstraint("granted_level = 'bound_key'", name="ck_gate_exceptions_level"),
        sa.CheckConstraint(
            "char_length(justification) BETWEEN 20 AND 4000", name="ck_gate_exceptions_justification"
        ),
        sa.CheckConstraint(
            "expires_at > granted_at AND expires_at <= granted_at + interval '180 days'",
            name="ck_gate_exceptions_window",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["ai_system_id"], ["resource_groups.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        comment="Time-boxed exceptions to an AI System's workload-identity gate requirement",
    )
    op.create_index(
        "ix_gate_exceptions_system",
        "ai_system_gate_exceptions",
        ["tenant_id", "ai_system_id", "expires_at"],
        unique=False,
    )

    # --- brutor_token_keys ----------------------------------------------------
    op.create_table(
        "brutor_token_keys",
        sa.Column("id", sa.String(length=64), nullable=False, comment="Key row id"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Tenant this record belongs to"),
        sa.Column(
            "kid",
            sa.String(length=64),
            nullable=False,
            comment="The JWK thumbprint (SHA-256, base64url) of public_jwk",
        ),
        sa.Column("algorithm", sa.String(length=8), nullable=False, comment="Signature algorithm"),
        sa.Column(
            "public_jwk",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            comment="The public key as a JWK",
        ),
        sa.Column(
            "private_key_encrypted",
            sa.Text(),
            nullable=False,
            comment="PKCS#8 PEM private key, Fernet-encrypted with ENCRYPTION_KEY",
        ),
        sa.Column("status", sa.String(length=16), nullable=False, comment="active | retiring | retired"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
            comment="When the key was generated",
        ),
        sa.Column(
            "retire_after",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="Set when the key becomes retiring: it verifies no token after this",
        ),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True, comment="When the key was retired"),
        sa.CheckConstraint("algorithm IN ('ES256', 'EdDSA')", name="ck_brutor_token_keys_algorithm"),
        sa.CheckConstraint(
            "status IN ('active', 'retiring', 'retired') AND (status <> 'retiring' OR retire_after IS NOT NULL)",
            name="ck_brutor_token_keys_status",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "kid", name="uq_brutor_token_keys_kid"),
        comment="Per-tenant keys that sign the tokens the token exchange issues",
    )
    op.create_index(
        "uq_brutor_token_keys_active",
        "brutor_token_keys",
        ["tenant_id"],
        unique=True,
        postgresql_where=sa.text("status = 'active'"),
    )


def downgrade() -> None:
    op.drop_index("uq_brutor_token_keys_active", table_name="brutor_token_keys")
    op.drop_table("brutor_token_keys")

    op.drop_index("ix_gate_exceptions_system", table_name="ai_system_gate_exceptions")
    op.drop_table("ai_system_gate_exceptions")

    op.drop_constraint("ck_tenants_network_bound_keys", "tenants", type_="check")
    op.drop_column("tenants", "network_bound_keys_in_production")

    op.drop_index("uq_api_keys_rotated_from", table_name="api_keys")
    op.drop_constraint("ck_api_keys_not_own_successor", "api_keys", type_="check")
    op.drop_constraint("ck_api_keys_allowed_cidrs", "api_keys", type_="check")
    op.drop_constraint("fk_api_keys_rotated_from_id", "api_keys", type_="foreignkey")
    op.drop_column("api_keys", "last_used_network")
    op.drop_column("api_keys", "last_used_ip")
    op.drop_column("api_keys", "rotation_overlap_until")
    op.drop_column("api_keys", "rotated_from_id")
    op.drop_column("api_keys", "allowed_cidrs")

    op.drop_constraint("ck_agent_identities_required_claims", "agent_identities", type_="check")
    op.drop_column("agent_identities", "required_claims")

    op.drop_index("uq_idp_servers_tenant_trust_domain", table_name="idp_servers")
    op.drop_index("uq_idp_servers_tenant_aws_server_id", table_name="idp_servers")
    op.drop_constraint("ck_idp_servers_max_token_lifetime", "idp_servers", type_="check")
    op.drop_constraint("ck_idp_servers_aws_server_id", "idp_servers", type_="check")
    op.drop_constraint("ck_idp_servers_spiffe_trust_domain", "idp_servers", type_="check")
    op.drop_constraint("ck_idp_servers_workload_kind", "idp_servers", type_="check")
    op.drop_column("idp_servers", "aws_server_id")
    op.drop_column("idp_servers", "max_token_lifetime_s")
    op.drop_column("idp_servers", "spiffe_trust_domain")
    op.drop_column("idp_servers", "workload_kind")
