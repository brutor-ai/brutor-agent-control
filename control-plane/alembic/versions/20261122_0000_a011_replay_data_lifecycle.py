# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A replay case never outlives the production data it copies.

* `ai_system_replay_cases` gains when its source request was made
  (`recorded_at`, the start of the body window of the copied request), when
  that body was removed (`request_body_pruned_at`), and the pseudonymous keys
  of who made it (`subject_gateway_user_id`, `subject_idp_user_id`,
  `subject_id`, `subject_email_sha256`), so a data subject erasure reaches
  the case whatever has been pruned since.
* `ai_system_replay_suites` gains what the removal of a case leaves behind:
  how many were removed (`cases_removed`), since when the suite is stale and
  why (`stale_since`, `stale_reason`), and who accepted the smaller suite
  and when (`case_set_accepted_at`, `case_set_accepted_by`).

No data is migrated: installs start from scratch.

Revision ID: a011_replay_data_lifecycle
Revises: a010_replay_run_contract
Create Date: 2026-11-22
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a011_replay_data_lifecycle"
down_revision: Union[str, None] = "a010_replay_run_contract"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_CASES = "ai_system_replay_cases"
_SUITES = "ai_system_replay_suites"

_SOURCE_RUN_COMMENT = (
    "The run this case was frozen from. Retention removes the case with its run "
    "(app/services/replay_data.py); SET NULL only keeps a deletion by any other "
    "path from failing."
)
_OLD_SOURCE_RUN_COMMENT = (
    "The run this case was frozen from. SET NULL rather than CASCADE: the run may "
    "be pruned by retention, but the case is a frozen copy and outlives it. Losing "
    "the case when the run ages out would silently shrink every suite over time."
)
_REQUEST_COMMENT = (
    "The root request: method, endpoint and body, as sent. The body is removed "
    "when the source request's body would be (body_days)."
)
_OLD_REQUEST_COMMENT = "The root request: method, endpoint and body, as sent."


def upgrade() -> None:
    op.add_column(
        _CASES,
        sa.Column(
            "recorded_at", sa.DateTime(timezone=True), server_default=sa.text("now()"),
            nullable=False,
            comment=(
                "When the source request was made: the body window (body_days) of the "
                "copied request runs from here."
            ),
        ),
    )
    op.add_column(_CASES, sa.Column("request_body_pruned_at", sa.DateTime(timezone=True), nullable=True))
    for name, length in (
        ("subject_gateway_user_id", 255),
        ("subject_idp_user_id", 255),
        ("subject_id", 255),
        ("subject_email_sha256", 64),
    ):
        op.add_column(_CASES, sa.Column(name, sa.String(length=length), nullable=True))
    op.alter_column(
        _CASES, "source_run_id", existing_type=sa.String(length=64), existing_nullable=True,
        comment=_SOURCE_RUN_COMMENT, existing_comment=_OLD_SOURCE_RUN_COMMENT,
    )
    op.alter_column(
        _CASES, "recorded_request", existing_type=postgresql.JSONB(),
        existing_nullable=False, comment=_REQUEST_COMMENT, existing_comment=_OLD_REQUEST_COMMENT,
    )

    op.add_column(
        _SUITES,
        sa.Column(
            "cases_removed", sa.Integer(), server_default="0", nullable=False,
            comment=(
                "Cases removed since the suite was built, because their subject was "
                "erased or their source data reached its retention window."
            ),
        ),
    )
    op.add_column(
        _SUITES,
        sa.Column(
            "stale_since", sa.DateTime(timezone=True), nullable=True,
            comment=(
                "Set when a case is removed. The lifecycle gate refuses a stale suite "
                "until it is rebuilt or the smaller suite is accepted."
            ),
        ),
    )
    op.add_column(_SUITES, sa.Column("stale_reason", sa.Text(), nullable=True))
    op.add_column(
        _SUITES,
        sa.Column(
            "case_set_accepted_at", sa.DateTime(timezone=True), nullable=True,
            comment=(
                "When an operator accepted the suite without its removed cases. The "
                "gate counts only a run that started after it."
            ),
        ),
    )
    op.add_column(_SUITES, sa.Column("case_set_accepted_by", sa.String(length=255), nullable=True))


def downgrade() -> None:
    for name in ("case_set_accepted_by", "case_set_accepted_at", "stale_reason", "stale_since", "cases_removed"):
        op.drop_column(_SUITES, name)
    op.alter_column(
        _CASES, "recorded_request", existing_type=postgresql.JSONB(),
        existing_nullable=False, comment=_OLD_REQUEST_COMMENT, existing_comment=_REQUEST_COMMENT,
    )
    op.alter_column(
        _CASES, "source_run_id", existing_type=sa.String(length=64), existing_nullable=True,
        comment=_OLD_SOURCE_RUN_COMMENT, existing_comment=_SOURCE_RUN_COMMENT,
    )
    for name in (
        "subject_email_sha256", "subject_id", "subject_idp_user_id",
        "subject_gateway_user_id", "request_body_pruned_at", "recorded_at",
    ):
        op.drop_column(_CASES, name)
