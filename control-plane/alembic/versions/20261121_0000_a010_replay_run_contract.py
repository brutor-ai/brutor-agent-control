# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A replay run names the contract it evaluates; the columns of a replay that sends traffic are gone.

* `ai_system_replay_runs.contract_id` is required and refers to
  `ai_system_contracts` (CASCADE: a run is evidence about one contract and
  means nothing without it), with an index for the lifecycle gate, which
  counts only runs of the contract being promoted.
* The comments of the replay tables say what replay does: it re-decides the
  recorded steps under the named contract and sends nothing.
* `ai_system_runs.is_replay` is dropped: replay writes no run, so no run is
  one. `ai_system_contracts.replay_run_id` is dropped: nothing wrote it.
* `ai_system_replay_runs.shape_changed` is dropped: replay re-decides the
  recorded steps, so the route is always the recorded one and that verdict
  can never be produced.

A run stored without a contract, or naming one that does not exist,
evaluated the live configuration rather than any contract: it is evidence
about nothing and is deleted. No other data is migrated.

Revision ID: a010_replay_run_contract
Revises: a009_keyring
Create Date: 2026-11-21
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a010_replay_run_contract"
down_revision: Union[str, None] = "a009_keyring"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_RUNS = "ai_system_replay_runs"
_FK = "ai_system_replay_runs_contract_id_fkey"
_INDEX = "ix_replay_runs_contract"

_CONTRACT_COMMENT = (
    "The contract this run evaluates: every recorded step is re-decided under its "
    "frozen closure, never the live configuration. The lifecycle gate counts only "
    "runs of the contract being promoted."
)
_RUNS_COMMENT = "One execution of a replay suite against the contract it names."
_REPLAYABLE_COMMENT = (
    "False when the operator states the recorded steps are not evidence for this "
    "system (with not_replayable_reason). The gate reports 'not replayable' rather "
    "than passing: an un-runnable suite that reads as a pass is worse than no suite."
)
_TRAJECTORY_COMMENT = (
    "What a replay diffs against: the terminal state and the counts of policy "
    "denials and approval requests (the run's other recorded facts ride along)."
)

_OLD_CONTRACT_COMMENT = "The candidate contract this run exercised, if any."
_OLD_RUNS_COMMENT = "One execution of a replay suite against a candidate contract."
_OLD_REPLAYABLE_COMMENT = (
    "False for systems whose behaviour depends on external memory the gateway does "
    "not control — re-running the request tests something other than what was "
    "recorded. The gate reports 'not replayable' rather than passing: an "
    "un-runnable suite that reads as a pass is worse than no suite."
)
_OLD_TRAJECTORY_COMMENT = (
    "The shape to diff against: step sequence, tool set, terminal state, policy "
    "outcomes, cost."
)


def upgrade() -> None:
    op.drop_column("ai_system_runs", "is_replay")
    op.drop_column("ai_system_contracts", "replay_run_id")
    op.drop_column(_RUNS, "shape_changed")
    op.execute(
        "DELETE FROM ai_system_replay_runs WHERE contract_id IS NULL "
        "OR contract_id NOT IN (SELECT id FROM ai_system_contracts)"
    )
    op.alter_column(
        _RUNS,
        "contract_id",
        existing_type=sa.String(length=64),
        nullable=False,
        comment=_CONTRACT_COMMENT,
        existing_comment=_OLD_CONTRACT_COMMENT,
    )
    op.create_foreign_key(
        _FK, _RUNS, "ai_system_contracts", ["contract_id"], ["id"], ondelete="CASCADE"
    )
    op.create_index(_INDEX, _RUNS, ["tenant_id", "contract_id", "started_at"])
    op.create_table_comment(_RUNS, _RUNS_COMMENT, existing_comment=_OLD_RUNS_COMMENT)
    op.alter_column(
        "ai_system_replay_suites",
        "replayable",
        existing_type=sa.Boolean(),
        existing_nullable=False,
        existing_server_default=sa.text("true"),
        comment=_REPLAYABLE_COMMENT,
        existing_comment=_OLD_REPLAYABLE_COMMENT,
    )
    op.alter_column(
        "ai_system_replay_cases",
        "recorded_trajectory",
        existing_type=postgresql.JSONB(),
        existing_nullable=False,
        comment=_TRAJECTORY_COMMENT,
        existing_comment=_OLD_TRAJECTORY_COMMENT,
    )


def downgrade() -> None:
    op.alter_column(
        "ai_system_replay_cases",
        "recorded_trajectory",
        existing_type=postgresql.JSONB(),
        existing_nullable=False,
        comment=_OLD_TRAJECTORY_COMMENT,
        existing_comment=_TRAJECTORY_COMMENT,
    )
    op.alter_column(
        "ai_system_replay_suites",
        "replayable",
        existing_type=sa.Boolean(),
        existing_nullable=False,
        existing_server_default=sa.text("true"),
        comment=_OLD_REPLAYABLE_COMMENT,
        existing_comment=_REPLAYABLE_COMMENT,
    )
    op.create_table_comment(_RUNS, _OLD_RUNS_COMMENT, existing_comment=_RUNS_COMMENT)
    op.drop_index(_INDEX, table_name=_RUNS)
    op.drop_constraint(_FK, _RUNS, type_="foreignkey")
    op.alter_column(
        _RUNS,
        "contract_id",
        existing_type=sa.String(length=64),
        nullable=True,
        comment=_OLD_CONTRACT_COMMENT,
        existing_comment=_CONTRACT_COMMENT,
    )
    op.add_column(
        "ai_system_contracts",
        sa.Column(
            "replay_run_id", sa.String(length=64), nullable=True,
            comment="The replay suite run that gated promotion (no foreign key).",
        ),
    )
    op.add_column(
        _RUNS,
        sa.Column("shape_changed", sa.Integer(), server_default="0", nullable=False),
    )
    op.add_column(
        "ai_system_runs",
        sa.Column(
            "is_replay", sa.Boolean(), server_default="false", nullable=False,
            comment="Replay runs are excluded from baselines",
        ),
    )
