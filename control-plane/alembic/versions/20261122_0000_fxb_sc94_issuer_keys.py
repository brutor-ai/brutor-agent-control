# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The control plane's token issuers sign with keys of their own: one table.

* `issuer_signing_keys`: one ES256 key pair per issuer (`admin-session`,
  `sign-in`, and in the Enterprise Edition `portal-session`) and key id, the
  private half sealed with the installation keyring for the purpose
  `issuer-signing-key` and bound to its row. Every row carries its issuer's
  binding (`jose_typ`, `session_typ`, `max_token_lifetime_secs`), held to
  one per issuer by `ck_issuer_signing_keys_binding`: the rule the control
  plane and the Core Gateway both read. States staged, active, retiring,
  retired; at most one staged and one active key per issuer (partial unique
  indexes); a retired key keeps no private half.

No data is migrated: the control plane generates each issuer's first key
when it starts.

Revision ID: fxb_sc94_issuer_keys
Revises: a012_change_previews
Create Date: 2026-11-22
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "fxb_sc94_issuer_keys"
down_revision: Union[str, None] = "a012_change_previews"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_BINDING = (
    "(issuer = 'admin-session' AND jose_typ = 'brutor-admin+jwt' AND session_typ = 'admin'"
    " AND max_token_lifetime_secs = 28800)"
    " OR (issuer = 'sign-in' AND jose_typ = 'brutor-sign-in+jwt' AND session_typ IS NULL"
    " AND max_token_lifetime_secs = 600)"
    " OR (issuer = 'portal-session' AND jose_typ = 'brutor-portal+jwt' AND session_typ = 'portal'"
    " AND max_token_lifetime_secs = 86400)"
)

_STATUS = (
    "(status = 'staged' AND activate_at IS NOT NULL AND retire_after IS NULL AND retired_at IS NULL"
    " AND private_key_encrypted IS NOT NULL)"
    " OR (status = 'active' AND retired_at IS NULL AND private_key_encrypted IS NOT NULL)"
    " OR (status = 'retiring' AND retire_after IS NOT NULL AND retired_at IS NULL"
    " AND private_key_encrypted IS NOT NULL)"
    " OR (status = 'retired' AND retired_at IS NOT NULL AND private_key_encrypted IS NULL)"
)


def upgrade() -> None:
    op.create_table(
        "issuer_signing_keys",
        sa.Column("id", sa.String(length=64), nullable=False, comment="Key row id"),
        sa.Column("issuer", sa.String(length=32), nullable=False,
                  comment="The issuer the key signs for: admin-session | sign-in | portal-session"),
        sa.Column("jose_typ", sa.String(length=32), nullable=False,
                  comment="The JOSE typ of every token of the issuer"),
        sa.Column("session_typ", sa.String(length=16), nullable=True,
                  comment="The typ claim of the session the issuer's tokens are; NULL: no session anywhere"),
        sa.Column("max_token_lifetime_secs", sa.Integer(), nullable=False,
                  comment="The longest a token of the issuer lives (exp - iat), in seconds"),
        sa.Column("kid", sa.String(length=64), nullable=False,
                  comment="The JWK thumbprint (SHA-256 of its required members, base64url) of public_jwk"),
        sa.Column("algorithm", sa.String(length=8), nullable=False, comment="Signature algorithm (ES256)"),
        sa.Column("public_jwk", postgresql.JSONB(astext_type=sa.Text()), nullable=False,
                  comment="The public key as a JWK, as the issuer's JWK Set publishes it"),
        sa.Column("private_key_encrypted", sa.Text(), nullable=True,
                  comment="PKCS#8 PEM private key, sealed with the keyring for its row (purpose issuer-signing-key); "
                          "NULL once retired (erased)"),
        sa.Column("status", sa.String(length=16), nullable=False, comment="staged | active | retiring | retired"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False,
                  comment="When the key was generated"),
        sa.Column("created_by", sa.String(length=255), nullable=False,
                  comment="Who generated it: an administrator, the command line, or the start bootstrap"),
        sa.Column("activate_at", sa.DateTime(timezone=True), nullable=True,
                  comment="A staged key's activation: it signs, and verifies, from this time on"),
        sa.Column("retire_after", sa.DateTime(timezone=True), nullable=True,
                  comment="The end of the key's overlap, set when its successor is staged: it verifies "
                          "no token from this time on"),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True, comment="When the key was retired"),
        sa.CheckConstraint(_BINDING, name="ck_issuer_signing_keys_binding"),
        sa.CheckConstraint("algorithm = 'ES256'", name="ck_issuer_signing_keys_algorithm"),
        sa.CheckConstraint(_STATUS, name="ck_issuer_signing_keys_status"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("issuer", "kid", name="uq_issuer_signing_keys_kid"),
        comment="The keys the control plane's token issuers sign with, and the binding of each issuer",
    )
    op.create_index(
        "uq_issuer_signing_keys_active", "issuer_signing_keys", ["issuer"], unique=True,
        postgresql_where=sa.text("status = 'active'"),
    )
    op.create_index(
        "uq_issuer_signing_keys_staged", "issuer_signing_keys", ["issuer"], unique=True,
        postgresql_where=sa.text("status = 'staged'"),
    )


def downgrade() -> None:
    op.drop_index("uq_issuer_signing_keys_staged", table_name="issuer_signing_keys")
    op.drop_index("uq_issuer_signing_keys_active", table_name="issuer_signing_keys")
    op.drop_table("issuer_signing_keys")
