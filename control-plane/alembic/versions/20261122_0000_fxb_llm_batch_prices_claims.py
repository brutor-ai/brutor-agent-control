# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Batch prices on models and catalog entries; a video job is claimed by one replica at a time
and its submission is recorded before it is sent.

* `llm_model.batch_cost_per_input_token` / `batch_cost_per_output_token` and the same two
  columns on `llm_catalog`: the provider's batch price for the model, USD per million
  tokens. A batch job is costed at them, and at the model's standard prices where they are
  not set.
* `video_generation_jobs.claimed_by` / `claim_expires_at`: the gateway replica that holds
  the row while it submits, polls or cancels it, and until when. Another replica does not
  take the row before the claim expires, so a job is never sent to the provider twice.
* `video_generation_jobs.submit_started_at` / `submit_input`: recorded before the gateway
  sends a job. A replica that stops after the provider accepted the job but before it
  recorded the provider's id leaves them behind, and the job is then found in the
  provider's list of requests rather than sent again.

No data is migrated.

Revision ID: fxb_llm_batch_prices_claims
Revises: fxb_mcp_service_tokens
Create Date: 2026-11-22
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "fxb_llm_batch_prices_claims"
down_revision: Union[str, None] = "fxb_mcp_service_tokens"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "llm_model",
        sa.Column(
            "batch_cost_per_input_token",
            sa.Float(),
            nullable=True,
            comment="USD per 1M input tokens in a batch job",
        ),
    )
    op.add_column(
        "llm_model",
        sa.Column(
            "batch_cost_per_output_token",
            sa.Float(),
            nullable=True,
            comment="USD per 1M output tokens in a batch job",
        ),
    )
    op.add_column("llm_catalog", sa.Column("batch_cost_per_input_token", sa.Float(), nullable=True))
    op.add_column("llm_catalog", sa.Column("batch_cost_per_output_token", sa.Float(), nullable=True))
    op.add_column(
        "video_generation_jobs",
        sa.Column(
            "claimed_by",
            sa.String(64),
            nullable=True,
            comment="The gateway replica that holds the row (submit, poll, cancel).",
        ),
    )
    op.add_column(
        "video_generation_jobs",
        sa.Column(
            "claim_expires_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="Until when claimed_by holds the row; after it, any replica may claim it.",
        ),
    )


    op.add_column(
        "video_generation_jobs",
        sa.Column(
            "submit_started_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When the gateway began sending the job to the provider (set before the call).",
        ),
    )
    op.add_column(
        "video_generation_jobs",
        sa.Column(
            "submit_input",
            postgresql.JSONB(),
            nullable=True,
            comment="The body sent to the provider, to find the job in its list after a crash.",
        ),
    )


def downgrade() -> None:
    op.drop_column("video_generation_jobs", "submit_input")
    op.drop_column("video_generation_jobs", "submit_started_at")
    op.drop_column("video_generation_jobs", "claim_expires_at")
    op.drop_column("video_generation_jobs", "claimed_by")
    op.drop_column("llm_catalog", "batch_cost_per_output_token")
    op.drop_column("llm_catalog", "batch_cost_per_input_token")
    op.drop_column("llm_model", "batch_cost_per_output_token")
    op.drop_column("llm_model", "batch_cost_per_input_token")
