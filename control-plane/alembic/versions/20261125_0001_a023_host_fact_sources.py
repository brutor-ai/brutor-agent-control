# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A host tool can be a fact source.

`ck_run_fact_extractors_action` holds a host tool's action (`host:<tool>`)
beside the Community fact sources (an MCP tool, a skill, an A2A agent).
`host:` is shared vocabulary: the one schema holds it, the Community
validators refuse it, and only the Enterprise runtime hooks register the
host fact source, for a tool an AI System declares a trusted fact source
(the Enterprise fact-source contract).

No data is migrated: an installation starts from scratch. The downgrade
fails while a host tool's extractor exists (it deletes nothing to pass).

Revision ID: a023_host_fact_sources
Revises: a022_totp_last_step
Create Date: 2026-11-25
"""
from typing import Sequence, Union

from alembic import op

revision: str = "a023_host_fact_sources"
down_revision: Union[str, None] = "a022_totp_last_step"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CHECK = "ck_run_fact_extractors_action"
TABLE = "run_fact_extractors"
PATTERN = "^(mcp:[^/]+/.+|skill:.+|a2a:.+|host:.+)$"
PREVIOUS_PATTERN = "^(mcp:[^/]+/.+|skill:.+|a2a:.+)$"


def upgrade() -> None:
    op.drop_constraint(CHECK, TABLE, type_="check")
    op.create_check_constraint(CHECK, TABLE, f"action ~ '{PATTERN}'")


def downgrade() -> None:
    op.drop_constraint(CHECK, TABLE, type_="check")
    op.create_check_constraint(CHECK, TABLE, f"action ~ '{PREVIOUS_PATTERN}'")
