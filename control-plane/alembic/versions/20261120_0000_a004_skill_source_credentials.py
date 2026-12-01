# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Skill source credentials: the tenant's own GitHub token on each source.

* `skill_sources.github_token_secret_ref` is dropped: nothing read it.
* `skill_sources.credential_ciphertext`, `credential_ref`,
  `credential_status`, `credential_scope`, `credential_checked_at`,
  `credential_error`: the source's credential, encrypted by the
  installation's encryption service, with its reference (new at every
  save), its state, and what GitHub said of it when it was last tested.
* `skill_sources.last_sync_credential_ref`: the reference of the credential
  the last sync read with.

No data is migrated.

Revision ID: a004_skill_source_credentials
Revises: a003_ecs_services
Create Date: 2026-11-20
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "a004_skill_source_credentials"
down_revision: Union[str, None] = "a003_ecs_services"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_column("skill_sources", "github_token_secret_ref")
    op.add_column("skill_sources", sa.Column("credential_ciphertext", sa.Text(), nullable=True))
    op.add_column("skill_sources", sa.Column("credential_ref", sa.String(length=64), nullable=True))
    op.add_column("skill_sources", sa.Column("credential_status", sa.String(length=16), nullable=True))
    op.add_column("skill_sources", sa.Column("credential_scope", sa.JSON(), nullable=True))
    op.add_column(
        "skill_sources", sa.Column("credential_checked_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("skill_sources", sa.Column("credential_error", sa.Text(), nullable=True))
    op.add_column("skill_sources", sa.Column("last_sync_credential_ref", sa.String(length=64), nullable=True))
    op.create_check_constraint(
        "ck_skill_sources_credential_status",
        "skill_sources",
        "credential_status IS NULL OR credential_status IN ('valid', 'invalid')",
    )
    op.create_check_constraint(
        "ck_skill_sources_credential_ref",
        "skill_sources",
        "(credential_ciphertext IS NULL) = (credential_ref IS NULL)",
    )


def downgrade() -> None:
    op.drop_constraint("ck_skill_sources_credential_ref", "skill_sources", type_="check")
    op.drop_constraint("ck_skill_sources_credential_status", "skill_sources", type_="check")
    for column in (
        "last_sync_credential_ref",
        "credential_error",
        "credential_checked_at",
        "credential_scope",
        "credential_status",
        "credential_ref",
        "credential_ciphertext",
    ):
        op.drop_column("skill_sources", column)
    op.add_column("skill_sources", sa.Column("github_token_secret_ref", sa.String(length=512), nullable=True))
