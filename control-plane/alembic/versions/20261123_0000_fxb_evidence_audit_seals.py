# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Prune records are sealed with the audit key, and the audit key may be ECDSA P-256.

* `audit_chain_prunes.signature` and `audit_chain_prunes.public_key`: the
  Core Gateway's seal over the record (the removed runs with their tail
  hashes, the count, the reason, the actor and the time). The chain
  verifier accepts a prune record only under a seal by a trusted audit key.
  A record without one declares nothing, and a record whose seal fails makes
  the chain's verdict `forged`. Both columns are NULL only when no audit
  signing key is configured.
* `audit_chain_checkpoints.public_key` and `audit_chain_prunes.public_key`
  hold either form of the audit key: an Ed25519 key (64 hexadecimal
  characters) or the DER SubjectPublicKeyInfo of a P-256 key held by a key
  backend (182 hexadecimal characters).

Revision ID: fxb_evidence_audit_seals
Revises: fxb_evidence_judged_seal
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "fxb_evidence_audit_seals"
down_revision: Union[str, None] = "fxb_evidence_judged_seal"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_KEY_COMMENT = (
    "Audit public key, hex: Ed25519 (64 characters) or the DER "
    "SubjectPublicKeyInfo of a P-256 key (182 characters)."
)


def upgrade() -> None:
    op.alter_column(
        "audit_chain_checkpoints",
        "public_key",
        type_=sa.String(182),
        existing_type=sa.String(64),
        existing_nullable=False,
        comment=_KEY_COMMENT + " Per checkpoint, so a retired key still verifies what it signed.",
    )
    op.alter_column(
        "audit_chain_checkpoints",
        "signature",
        existing_type=sa.String(128),
        existing_nullable=False,
        comment="Signature over the canonical checkpoint bytes (64 bytes: Ed25519, or ECDSA P-256 r||s), hex.",
    )
    op.add_column(
        "audit_chain_prunes",
        sa.Column(
            "signature",
            sa.String(128),
            nullable=True,
            comment="The Core Gateway's seal over the record's canonical bytes (64 bytes, hex).",
        ),
    )
    op.add_column(
        "audit_chain_prunes",
        sa.Column("public_key", sa.String(182), nullable=True, comment=_KEY_COMMENT),
    )
    op.create_check_constraint(
        "ck_audit_chain_prunes_seal_complete",
        "audit_chain_prunes",
        "(signature IS NULL) = (public_key IS NULL)",
    )


def downgrade() -> None:
    op.drop_constraint("ck_audit_chain_prunes_seal_complete", "audit_chain_prunes", type_="check")
    op.drop_column("audit_chain_prunes", "public_key")
    op.drop_column("audit_chain_prunes", "signature")
    op.alter_column(
        "audit_chain_checkpoints",
        "public_key",
        type_=sa.String(64),
        existing_type=sa.String(182),
        existing_nullable=False,
        comment="Verifying key, hex. Per checkpoint so a rotated-out key still verifies what it signed.",
    )
    op.alter_column(
        "audit_chain_checkpoints",
        "signature",
        existing_type=sa.String(128),
        existing_nullable=False,
        comment="Ed25519 signature over the canonical checkpoint bytes, hex.",
    )
