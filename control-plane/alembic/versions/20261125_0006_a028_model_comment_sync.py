# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Two column comments the models describe more exactly than the revisions did.

`run_event_facts.provenance` (the host report is the Enterprise Edition's) and
`semantic_cache_configs.max_entries` (the bound is per resource group, and the
oldest entries go first) were reworded in the models; no revision followed, so
a database built by the revisions described them differently
(`tests/test_alembic_head_is_the_models_schema.py`). Comment-only: no data and
no column change. The downgrade restores the earlier wording.

Revision ID: a028_model_comment_sync
Revises: a027_discovery_key_expiry
Create Date: 2026-11-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a028_model_comment_sync"
down_revision: Union[str, None] = "a027_discovery_key_expiry"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_COMMENTS = (
    (
        "run_event_facts", "provenance",
        "Who saw the event: gateway_observed, delegate_reported (the delegate's outcome) or host_reported",
        "Who saw the event: gateway_observed, delegate_reported (the delegate's outcome), "
        "or the Enterprise Edition's host report",
    ),
    (
        "semantic_cache_configs", "max_entries",
        "Maximum number of cached entries per resource group in Qdrant",
        "Most semantic entries each resource group using this configuration keeps in "
        "Qdrant (its own, not the shared pool); the oldest go first. NULL: no count bound",
    ),
)


def _set(table: str, column: str, comment: str) -> None:
    op.execute(
        sa.text(f'COMMENT ON COLUMN "{table}"."{column}" IS :comment').bindparams(comment=comment)
    )


def upgrade() -> None:
    for table, column, _old, new in _COMMENTS:
        _set(table, column, new)


def downgrade() -> None:
    for table, column, old, _new in _COMMENTS:
        _set(table, column, old)
