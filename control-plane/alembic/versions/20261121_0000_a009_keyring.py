# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The installation keyring: the key table and the re-encryption job's report.

* `keyring_versions`: one row per version of the installation's root key,
  its state and its root as a key backend wrapped it. The control plane and
  the core gateway read their keyring from it. No row: the bootstrap
  version, derived from `ENCRYPTION_KEY`.
* `keyring_reencryption_status`: the last re-encryption pass per sealed
  column, what is left under each key id.
* The comments of the sealed columns that named the retired Fernet format
  say what they hold now: keyring envelopes.
* `oauth_tokens.encrypted_access_token` takes NULL: a revoked token keeps no
  secret, and a sealed column holds an envelope or NULL, nothing else.
* `policy_templates.category` is one of four: compliance, security, cost,
  development (`ck_policy_templates_category`).

No data is migrated.

Revision ID: a009_keyring
Revises: a008_network_findings
Create Date: 2026-11-20
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a009_keyring"
down_revision: Union[str, None] = "a008_network_findings"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


#: (table, column, nullable, the comment before, the comment now)
_COMMENTS = (
    ("brutor_token_keys", "private_key_encrypted", False,
     "PKCS#8 PEM private key, Fernet-encrypted with ENCRYPTION_KEY",
     "PKCS#8 PEM private key, sealed with the keyring for its row (purpose token-signing-key)"),
    ("evidence_signing_keys", "encrypted_seed", False,
     "Fernet(ENCRYPTION_KEY) — never exposed",
     "Sealed with the installation keyring (bk1) — never exposed"),
    ("llm_providers", "import_credentials_encrypted", True,
     "Fernet-encrypted admin/analytics API key (write-only)",
     "Admin/analytics API key, sealed with the installation keyring (write-only)"),
    ("tenant_a2a_keys", "private_key_encrypted", False,
     "Fernet-encrypted Ed25519 private key",
     "Ed25519 private key, sealed with the installation keyring"),
)


# The categories of `app.constants.policy.PolicyTemplateCategory`, written
# out: a revision does not change when the code does.
_TEMPLATE_CATEGORY_CHECK = "category IN ('compliance', 'security', 'cost', 'development')"


def upgrade() -> None:
    op.create_check_constraint(
        "ck_policy_templates_category", "policy_templates", _TEMPLATE_CATEGORY_CHECK
    )
    op.alter_column("oauth_tokens", "encrypted_access_token", existing_type=sa.Text(), nullable=True,
                    comment="Encrypted OAuth access token; NULL once the token is revoked",
                    existing_comment="Encrypted OAuth access token")
    for table, column, nullable, before, now in _COMMENTS:
        op.alter_column(table, column, existing_type=sa.Text(), existing_nullable=nullable,
                        comment=now, existing_comment=before)

    op.create_table(
        "keyring_versions",
        sa.Column("kid", sa.String(length=48), nullable=False,
                  comment="Key id, written into every envelope and derived-key use"),
        sa.Column("state", sa.String(length=16), nullable=False, comment="staged | active | decrypt_only | retired"),
        sa.Column("origin", sa.String(length=16), nullable=False,
                  comment="wrapped (a random root a backend wraps) | bootstrap | destroyed (a retired version's root, erased)"),
        sa.Column("backend", sa.String(length=32), nullable=True,
                  comment="The key backend that wrapped the root; NULL for bootstrap"),
        sa.Column("key_ref", sa.String(length=512), nullable=False,
                  comment="The backend's key (local: a fingerprint of the master)"),
        sa.Column("wrapped_root", sa.LargeBinary(), nullable=True,
                  comment="The backend's ciphertext of the root; NULL for bootstrap and once retired (destroyed)"),
        sa.Column("salt", sa.LargeBinary(), nullable=False,
                  comment="HKDF salt of every key derived from this version (32 bytes)"),
        sa.Column("check_value", sa.LargeBinary(), nullable=False, comment="Check value of the root (16 bytes)"),
        sa.Column("created_at", sa.BigInteger(), nullable=False,
                  comment="When the version was created (epoch seconds)"),
        sa.Column("activate_at", sa.BigInteger(), nullable=True,
                  comment="A staged version's activation time (epoch seconds)"),
        sa.Column("deactivated_at", sa.BigInteger(), nullable=True,
                  comment="When it stopped being the encrypting version (epoch seconds); set from decrypt_only on"),
        sa.Column("retired_at", sa.BigInteger(), nullable=True, comment="When it was retired (epoch seconds)"),
        sa.Column("created_by", sa.String(length=255), nullable=True,
                  comment="Who staged it (an administrator, or the operator CLI)"),
        sa.CheckConstraint("kid ~ '^[a-z][a-z0-9-]{2,47}$'", name="ck_keyring_versions_kid"),
        sa.CheckConstraint("state IN ('staged', 'active', 'decrypt_only', 'retired')",
                           name="ck_keyring_versions_state"),
        sa.CheckConstraint(
            "(origin = 'wrapped' AND backend IS NOT NULL AND wrapped_root IS NOT NULL)"
            " OR (origin = 'bootstrap' AND backend IS NULL AND wrapped_root IS NULL AND kid LIKE 'boot-%')"
            " OR (origin = 'destroyed' AND backend IS NULL AND wrapped_root IS NULL AND state = 'retired')",
            name="ck_keyring_versions_root",
        ),
        sa.CheckConstraint("length(salt) = 32 AND length(check_value) = 16", name="ck_keyring_versions_lengths"),
        sa.CheckConstraint("(state = 'staged') = (activate_at IS NOT NULL)", name="ck_keyring_versions_activate_at"),
        sa.CheckConstraint("(state = 'retired') = (retired_at IS NOT NULL)", name="ck_keyring_versions_retired_at"),
        sa.CheckConstraint("(state IN ('decrypt_only', 'retired')) = (deactivated_at IS NOT NULL)",
                           name="ck_keyring_versions_deactivated_at"),
        sa.PrimaryKeyConstraint("kid"),
        comment="The installation keyring: one row per key version, no clear key material",
    )
    for name, column, value in (
        ("uq_keyring_versions_one_active", "state", "active"),
        ("uq_keyring_versions_one_staged", "state", "staged"),
        ("uq_keyring_versions_one_bootstrap", "origin", "bootstrap"),
    ):
        op.create_index(name, "keyring_versions", [column], unique=True,
                        postgresql_where=sa.text(f"{column} = '{value}'"))

    op.create_table(
        "keyring_reencryption_status",
        sa.Column("store", sa.String(length=255), nullable=False, comment="table.column"),
        sa.Column("encrypting_kid", sa.String(length=48), nullable=False,
                  comment="The encrypting version the pass moved values to"),
        sa.Column("finished_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False,
                  comment="When the pass finished"),
        sa.Column("scanned", sa.Integer(), nullable=False, comment="Values read"),
        sa.Column("rewrapped", sa.Integer(), nullable=False, comment="Values re-encrypted"),
        sa.Column("conflicts", sa.Integer(), nullable=False,
                  comment="Values a writer changed during the pass, left to it"),
        sa.Column("failed", sa.Integer(), nullable=False, comment="Values that did not open, left as they are"),
        sa.Column("remaining", postgresql.JSONB(astext_type=sa.Text()), nullable=False,
                  comment="Values not under the encrypting version, by key id"),
        sa.CheckConstraint("scanned >= 0 AND rewrapped >= 0 AND conflicts >= 0 AND failed >= 0",
                           name="ck_keyring_reencryption_status_counts"),
        sa.PrimaryKeyConstraint("store"),
        comment="The re-encryption job's last report per sealed column",
    )


def downgrade() -> None:
    op.drop_constraint("ck_policy_templates_category", "policy_templates", type_="check")
    op.alter_column("oauth_tokens", "encrypted_access_token", existing_type=sa.Text(), nullable=False,
                    comment="Encrypted OAuth access token",
                    existing_comment="Encrypted OAuth access token; NULL once the token is revoked")
    for table, column, nullable, before, now in _COMMENTS:
        op.alter_column(table, column, existing_type=sa.Text(), existing_nullable=nullable,
                        comment=before, existing_comment=now)
    op.drop_table("keyring_reencryption_status")
    for name in ("uq_keyring_versions_one_bootstrap", "uq_keyring_versions_one_staged",
                 "uq_keyring_versions_one_active"):
        op.drop_index(name, table_name="keyring_versions")
    op.drop_table("keyring_versions")
