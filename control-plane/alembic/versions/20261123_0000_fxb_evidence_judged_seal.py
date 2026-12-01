# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Judged evidence keeps the retry state of its seals.

A judged result (sealed as an `ai.brutor.assessment` record), a frozen rubric
(`ai.brutor.rubric`) and a graded review (`ai.brutor.adjudication`) each get
the same five columns, so that a seal the core could not make is retried by
the compliance scheduler with exponential backoff instead of being lost:

* `seal_state`: sealed | pending | exhausted | refused; NULL when no seal was
  attempted (the results the core writes for deterministic checks, a review
  not yet graded);
* `seal_attempts`, `seal_next_attempt_at` (set exactly on a pending row),
  `seal_error`, `seal_detail` (the last failure).

Each table gets the two checks and an index on its due rows; the results
table also an index on what is left unsealed per check. `action_records`
gets an index on (tenant_id, record->>'action_id'): the Core Gateway seals one
record per action, and looks the action up under the tenant's log lock before
it seals (a late seal of a record already held returns that record).
`action_records.kid` and `evidence_logs.kid` widen to 182 characters: an
evidence key held by a KMS or an HSM may be a P-256 key, whose kid is its DER
SubjectPublicKeyInfo in hex.

`evidence_signing_keys` (the per-tenant evidence keys) gets the key's custody:
`sealed` (a seed sealed with the installation keyring, as before), `created`
(a key the Core Gateway created on the keyring's key backend) or `referenced`
(a backend key the operator named). A backend key has its reference and its
backend's name and no seed; a sealed key has a seed and neither. A created key
that was retired gets `disabled_at` once its backend disabled it. Its `kid`
widens to 182 characters as well. No data is migrated.

Revision ID: fxb_evidence_judged_seal
Revises: fxb_cards_signing
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "fxb_evidence_judged_seal"
down_revision: Union[str, None] = "fxb_cards_signing"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_STATE_COMMENT = (
    "Seal of this row's evidence record: sealed | pending (a retry is scheduled) | exhausted "
    "(retries used up; re-armed when a seal for the tenant succeeds) | refused (the core refused "
    "the record; never retried). NULL: no seal attempted"
)
_ATTEMPTS_COMMENT = "Seal attempts made (an in-call retry series counts as one)"
_NEXT_COMMENT = "When the retry pass seals this row again; set exactly when seal_state is pending"
_ERROR_COMMENT = "Error code of the last failed seal attempt; NULL once sealed"
_DETAIL_COMMENT = "Detail of the last failed seal attempt (bounded); NULL once sealed"

_STATE_CHECK = "seal_state IN ('sealed','pending','exhausted','refused')"
_DUE_CHECK = (
    "CASE WHEN seal_state = 'pending' THEN seal_next_attempt_at IS NOT NULL "
    "ELSE seal_next_attempt_at IS NULL END"
)
_DUE_WHERE = "seal_state = 'pending'"
_BACKLOG_WHERE = "seal_state IN ('pending','exhausted','refused')"

# table -> (constraint prefix, due-row index)
_TABLES = {
    "assurance_check_results": ("ckr", "ix_ckr_seal_due"),
    "assurance_check_rubrics": ("rubric", "ix_assurance_check_rubrics_seal_due"),
    "assurance_check_reviews": ("review", "ix_assurance_check_reviews_seal_due"),
}


def _columns() -> list:
    return [
        sa.Column("seal_state", sa.String(length=16), nullable=True, comment=_STATE_COMMENT),
        sa.Column("seal_attempts", sa.Integer(), server_default="0", nullable=False, comment=_ATTEMPTS_COMMENT),
        sa.Column("seal_next_attempt_at", sa.DateTime(timezone=True), nullable=True, comment=_NEXT_COMMENT),
        sa.Column("seal_error", sa.String(length=32), nullable=True, comment=_ERROR_COMMENT),
        sa.Column("seal_detail", sa.String(length=300), nullable=True, comment=_DETAIL_COMMENT),
    ]


def upgrade() -> None:
    for table, (short, due_index) in _TABLES.items():
        for column in _columns():
            op.add_column(table, column)
        op.create_check_constraint(f"ck_{short}_seal_state", table, _STATE_CHECK)
        op.create_check_constraint(f"ck_{short}_seal_due", table, _DUE_CHECK)
        op.create_index(
            due_index, table, ["seal_next_attempt_at"], unique=False,
            postgresql_where=sa.text(_DUE_WHERE), sqlite_where=sa.text(_DUE_WHERE),
        )
    op.create_index(
        "ix_ckr_seal_backlog", "assurance_check_results", ["check_id", "seal_state"], unique=False,
        postgresql_where=sa.text(_BACKLOG_WHERE), sqlite_where=sa.text(_BACKLOG_WHERE),
    )
    for table in ("action_records", "evidence_logs"):
        op.alter_column(table, "kid", type_=sa.String(length=182), existing_type=sa.String(length=64))
    _upgrade_signing_keys()
    op.create_index(
        "ix_action_records_action_id", "action_records", ["tenant_id", sa.text("(record ->> 'action_id')")],
        unique=False,
    )


_CUSTODY_CHECK = "custody IN ('sealed','created','referenced')"
_CUSTODY_SHAPE_CHECK = (
    "CASE WHEN custody = 'sealed' "
    "THEN encrypted_seed IS NOT NULL AND key_ref IS NULL AND backend IS NULL "
    "ELSE encrypted_seed IS NULL AND key_ref IS NOT NULL AND backend IS NOT NULL END"
)
_DISABLED_CHECK = "disabled_at IS NULL OR (custody = 'created' AND status = 'retired')"


def _upgrade_signing_keys() -> None:
    t = "evidence_signing_keys"
    op.alter_column(t, "kid", type_=sa.String(length=182), existing_type=sa.String(length=64),
                    comment="The key in its normal form, hex: an Ed25519 key's 32 bytes, a P-256 key's DER "
                            "SubjectPublicKeyInfo")
    op.alter_column(t, "encrypted_seed", nullable=True, existing_type=sa.Text(),
                    comment="The seed of a sealed key, sealed with the installation keyring; NULL for a "
                            "backend key. Never exposed")
    op.add_column(t, sa.Column(
        "custody", sa.String(length=16), server_default="sealed", nullable=False,
        comment="sealed (a seed under the keyring) | created (created by the core on the key backend) | "
                "referenced (a backend key the operator named)"))
    op.add_column(t, sa.Column(
        "key_ref", sa.Text(), nullable=True,
        comment="The backend key's reference (a KMS key ARN, a key version, a PKCS#11 URI); NULL when sealed"))
    op.add_column(t, sa.Column(
        "backend", sa.String(length=32), nullable=True,
        comment="The key backend holding the key (aws_kms, gcp_kms, azure_key_vault, vault_transit, pkcs11)"))
    op.add_column(t, sa.Column(
        "disabled_at", sa.DateTime(timezone=True), nullable=True,
        comment="When the backend disabled this retired created key (it signs nothing more)"))
    op.create_check_constraint("ck_evidence_signing_keys_custody", t, _CUSTODY_CHECK)
    op.create_check_constraint("ck_evidence_signing_keys_custody_shape", t, _CUSTODY_SHAPE_CHECK)
    op.create_check_constraint("ck_evidence_signing_keys_disabled", t, _DISABLED_CHECK)


def _downgrade_signing_keys() -> None:
    t = "evidence_signing_keys"
    for name in ("ck_evidence_signing_keys_disabled", "ck_evidence_signing_keys_custody_shape",
                 "ck_evidence_signing_keys_custody"):
        op.drop_constraint(name, t, type_="check")
    for column in ("disabled_at", "backend", "key_ref", "custody"):
        op.drop_column(t, column)
    op.alter_column(t, "encrypted_seed", nullable=False, existing_type=sa.Text(),
                    comment="Sealed with the installation keyring (bk1) — never exposed")
    op.alter_column(t, "kid", type_=sa.String(length=64), existing_type=sa.String(length=182),
                    comment="hex SHA-256 key id")


def downgrade() -> None:
    op.drop_index("ix_action_records_action_id", table_name="action_records")
    _downgrade_signing_keys()
    for table in ("action_records", "evidence_logs"):
        op.alter_column(table, "kid", type_=sa.String(length=64), existing_type=sa.String(length=182))
    op.drop_index("ix_ckr_seal_backlog", table_name="assurance_check_results")
    for table, (short, due_index) in _TABLES.items():
        op.drop_index(due_index, table_name=table)
        op.drop_constraint(f"ck_{short}_seal_due", table, type_="check")
        op.drop_constraint(f"ck_{short}_seal_state", table, type_="check")
        for column in reversed(_columns()):
            op.drop_column(table, column.name)
