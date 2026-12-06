# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent identities approve builds (content digests) beside versions.

* `agent_identities.approved_builds` (new): the builds an approver accepts,
  each `sha256:` and 64 lower-case hex digits, at most 64, stored sorted and
  de-duplicated; `[]` = builds not pinned (only versions are checked).
* `agent_identity_approval_history.approved_builds` (new): the builds of
  each declared period, so a run is judged by the declaration in effect when
  it ran.

No data is migrated: an installation starts from scratch.

Revision ID: aid1_approved_builds
Revises: pb1_policy_bundle_versions
Create Date: 2026-11-27
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "aid1_approved_builds"
down_revision: Union[str, None] = "pb1_policy_bundle_versions"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None



def upgrade() -> None:
    op.add_column("agent_identities", sa.Column(
        "approved_builds", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'"),
        comment="Approved builds (sha256:<64 hex>, at most 64); empty = builds not pinned"))
    op.create_check_constraint(
        "ck_agent_identities_approved_builds", "agent_identities",
        "jsonb_typeof(approved_builds) = 'array' AND jsonb_array_length(approved_builds) <= 64 "
        "AND NOT jsonb_path_exists(approved_builds, '$[*] ? (!(@ like_regex \"^sha256:[0-9a-f]{64}$\"))')")
    op.add_column("agent_identity_approval_history", sa.Column(
        "approved_builds", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'"),
        comment="Sorted approved builds in effect; [] = builds not pinned"))


def downgrade() -> None:
    op.drop_column("agent_identity_approval_history", "approved_builds")
    op.drop_constraint("ck_agent_identities_approved_builds", "agent_identities", type_="check")
    op.drop_column("agent_identities", "approved_builds")
