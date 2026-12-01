# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Card signing keys that rotate, card trust settings, and the caller of each A2A task.

* `a2a_card_signing_keys` replaces `tenant_a2a_keys`: ES256 key pairs per
  tenant and key id, the private half sealed with the installation keyring
  for the purpose `card-signing-key` and bound to its row. States staged,
  active, retiring, retired; at most one staged and one active key per
  tenant; a retired key keeps no private half.
* `tenant_a2a_settings`: a tenant's `require_signed_cards`.
* `agent_cards`: the flat `signature` and `signature_algorithm` columns and the
  unused `signatures` column give way to `signed_card_json` (the card exactly
  as it was signed and is published, its JWS signatures included),
  `signature_kid`, `require_signed_cards` (the card's own rule, NULL: the
  tenant's) and `partner_jwks_url` (where a partner's keys are read).
* `agent_card_capabilities.risk_classes`: the risk classes a capability
  declares (NULL: not declared; otherwise a JSON list drawn only from
  destructive, idempotent, open_world, read_only), held to that shape by
  `ck_agent_card_capabilities_risk_classes`; `agent_cards.
  capability_risk_overrides`: an administrator's declaration for a
  capability the card declares none for.
* `a2a_tasks`: the caller of each task (`api_key_id`, `gateway_user_id`,
  `idp_user_id`, `subject_id`, `actor_agent_id`), indexed for erasure.

No data is migrated: every tenant gets its first card key when it is
provisioned, and installations start from scratch.

Revision ID: fxb_cards_signing
Revises: fxb_llm_batch_prices_claims
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "fxb_cards_signing"
down_revision: Union[str, None] = "fxb_llm_batch_prices_claims"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_STATUS = (
    "(status = 'staged' AND activate_at IS NOT NULL AND retire_after IS NULL AND retired_at IS NULL"
    " AND private_key_encrypted IS NOT NULL)"
    " OR (status = 'active' AND retired_at IS NULL AND private_key_encrypted IS NOT NULL)"
    " OR (status = 'retiring' AND retire_after IS NOT NULL AND retired_at IS NULL"
    " AND private_key_encrypted IS NOT NULL)"
    " OR (status = 'retired' AND retired_at IS NOT NULL AND private_key_encrypted IS NULL)"
)

_RISK_CLASSES = (
    "risk_classes IS NULL OR (jsonb_typeof(risk_classes) = 'array' AND risk_classes <@ "
    "'[\"destructive\", \"idempotent\", \"open_world\", \"read_only\"]'::jsonb)"
)

#: The caller columns of `a2a_tasks`, each indexed with the tenant.
_TASK_CALLER = (
    ("api_key_id", "The API key the task was created with"),
    ("gateway_user_id", "The gateway user the call resolved to"),
    ("idp_user_id", "The identity provider subject the call resolved to"),
    ("subject_id", "The person an agent acted for (the API key's user)"),
    ("actor_agent_id", "The agent identity that made the call"),
)


def upgrade() -> None:
    op.drop_table("tenant_a2a_keys")
    op.create_table(
        "a2a_card_signing_keys",
        sa.Column("id", sa.String(length=64), nullable=False, comment="Key row id"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False,
                  comment="The tenant whose cards the key signs"),
        sa.Column("kid", sa.String(length=64), nullable=False,
                  comment="The JWK thumbprint (SHA-256 of its required members, base64url) of public_jwk"),
        sa.Column("algorithm", sa.String(length=8), nullable=False, comment="Signature algorithm (ES256)"),
        sa.Column("public_jwk", postgresql.JSONB(astext_type=sa.Text()), nullable=False,
                  comment="The public key as a JWK, as the tenant's JWK Set publishes it"),
        sa.Column("private_key_encrypted", sa.Text(), nullable=True,
                  comment="PKCS#8 PEM private key, sealed with the keyring for its row (purpose card-signing-key); "
                          "NULL once retired (erased)"),
        sa.Column("status", sa.String(length=16), nullable=False, comment="staged | active | retiring | retired"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False,
                  comment="When the key was generated"),
        sa.Column("created_by", sa.String(length=255), nullable=False,
                  comment="Who generated it: an administrator, or the tenant's provisioning"),
        sa.Column("activate_at", sa.DateTime(timezone=True), nullable=True,
                  comment="A staged key's activation: it signs from this time on"),
        sa.Column("retire_after", sa.DateTime(timezone=True), nullable=True,
                  comment="The end of the key's overlap, set when its successor is staged: it is not "
                          "published from this time on"),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True, comment="When the key was retired"),
        sa.CheckConstraint("algorithm = 'ES256'", name="ck_a2a_card_signing_keys_algorithm"),
        sa.CheckConstraint(_STATUS, name="ck_a2a_card_signing_keys_status"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "kid", name="uq_a2a_card_signing_keys_kid"),
        comment="The keys each tenant signs its Agent Cards and MCP catalog entries with",
    )
    op.create_index(
        "uq_a2a_card_signing_keys_active", "a2a_card_signing_keys", ["tenant_id"], unique=True,
        postgresql_where=sa.text("status = 'active'"),
    )
    op.create_index(
        "uq_a2a_card_signing_keys_staged", "a2a_card_signing_keys", ["tenant_id"], unique=True,
        postgresql_where=sa.text("status = 'staged'"),
    )

    op.create_table(
        "tenant_a2a_settings",
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("require_signed_cards", sa.Boolean(), server_default=sa.text("false"), nullable=False,
                  comment="The gateway publishes and routes to no card without a verified signature "
                          "(a card may override it: agent_cards.require_signed_cards)"),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_by", sa.String(length=255), nullable=True,
                  comment="The administrator who last changed the settings"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("tenant_id"),
    )

    op.drop_column("agent_cards", "signature")
    op.drop_column("agent_cards", "signature_algorithm")
    op.drop_column("agent_cards", "signatures")
    op.add_column("agent_cards", sa.Column(
        "signed_card_json", postgresql.JSONB(astext_type=sa.Text()), nullable=True,
        comment="The card exactly as it was signed and is published (A2A v1.0, signatures[] included); "
                "NULL: unsigned",
    ))
    op.add_column("agent_cards", sa.Column(
        "signature_kid", sa.String(length=255), nullable=True,
        comment="The key id the card's signature verified with: the tenant's key, or the partner's",
    ))
    op.add_column("agent_cards", sa.Column(
        "require_signed_cards", sa.Boolean(), nullable=True,
        comment="The card's own rule for an unsigned card; NULL: the tenant's (tenant_a2a_settings)",
    ))
    op.add_column("agent_cards", sa.Column(
        "partner_jwks_url", sa.String(length=2048), nullable=True,
        comment="The HTTPS JWK Set a partner card's signature is verified with, pinned by an administrator",
    ))

    op.add_column("agent_card_capabilities", sa.Column(
        "risk_classes", postgresql.JSONB(astext_type=sa.Text()), nullable=True,
        comment="Declared risk classes (destructive | idempotent | open_world | read_only); NULL: not declared",
    ))
    op.create_check_constraint("ck_agent_card_capabilities_risk_classes", "agent_card_capabilities", _RISK_CLASSES)
    op.add_column("agent_cards", sa.Column(
        "capability_risk_overrides", sa.JSON(none_as_null=True), nullable=True,
        comment="Administrator-declared risk classes per capability the card itself declares none for",
    ))

    for column, comment in _TASK_CALLER:
        op.add_column("a2a_tasks", sa.Column(column, sa.String(length=255), nullable=True, comment=comment))
        op.create_index(f"ix_a2a_tasks_tenant_{column}", "a2a_tasks", ["tenant_id", column], unique=False)


def downgrade() -> None:
    for column, _ in reversed(_TASK_CALLER):
        op.drop_index(f"ix_a2a_tasks_tenant_{column}", table_name="a2a_tasks")
        op.drop_column("a2a_tasks", column)
    op.drop_column("agent_cards", "capability_risk_overrides")
    op.drop_constraint("ck_agent_card_capabilities_risk_classes", "agent_card_capabilities", type_="check")
    op.drop_column("agent_card_capabilities", "risk_classes")
    op.drop_column("agent_cards", "partner_jwks_url")
    op.drop_column("agent_cards", "require_signed_cards")
    op.drop_column("agent_cards", "signature_kid")
    op.drop_column("agent_cards", "signed_card_json")
    op.add_column("agent_cards", sa.Column(
        "signatures", postgresql.JSONB(astext_type=sa.Text()), nullable=True,
        comment="A2A v1.0 AgentCardSignature[] — ordered JWS flattened-serialization objects.",
    ))
    op.add_column("agent_cards", sa.Column("signature_algorithm", sa.String(length=32), nullable=True))
    op.add_column("agent_cards", sa.Column("signature", sa.Text(), nullable=True))
    op.drop_table("tenant_a2a_settings")
    op.drop_index("uq_a2a_card_signing_keys_staged", table_name="a2a_card_signing_keys")
    op.drop_index("uq_a2a_card_signing_keys_active", table_name="a2a_card_signing_keys")
    op.drop_table("a2a_card_signing_keys")
    op.create_table(
        "tenant_a2a_keys",
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("public_key", sa.Text(), nullable=False, comment="Ed25519 public key, base64url-encoded"),
        sa.Column("private_key_encrypted", sa.Text(), nullable=False,
                  comment="Ed25519 private key, sealed with the installation keyring"),
        sa.Column("key_algorithm", sa.String(length=32), server_default="ed25519", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("tenant_id"),
    )
