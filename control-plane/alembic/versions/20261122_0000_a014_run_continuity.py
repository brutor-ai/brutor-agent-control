# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Run continuity: what an AI System asks for, the principal an abort holds, the identity serving a card.

* `resource_groups.run_continuity` (`optional` by default,
  `required_for_protected`, `required`; CHECKed): the run continuity an AI
  System asks of its callers. Only an AI System's value is read.
* `run_interventions.hold_principal`, `held_principal_ref`,
  `principal_restored_at`, `principal_restored_by`: an abort can also hold
  the run's principal until a person restores it. One CHECK keeps the four
  coherent; a partial index finds the principals held now.
* `agent_cards.serving_agent_id`: the agent identity that serves the card's
  agent, the principal a delegation to it is bound to. Deleting the
  identity clears it (ON DELETE SET NULL).

No data is migrated: every existing group reads `optional`, every existing
intervention holds nothing, every existing card names no serving identity.

Revision ID: a014_run_continuity
Revises: fxb_mcp_jwt_credential_gen
Create Date: 2026-11-22
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "a014_run_continuity"
down_revision: Union[str, None] = "fxb_mcp_jwt_credential_gen"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_HOLD_CHECK = (
    "hold_principal = (held_principal_ref IS NOT NULL) "
    "AND (principal_restored_at IS NULL OR hold_principal) "
    "AND ((principal_restored_at IS NULL) = (principal_restored_by IS NULL))"
)


def upgrade() -> None:
    op.add_column(
        "resource_groups",
        sa.Column(
            "run_continuity",
            sa.String(length=32),
            nullable=False,
            server_default="optional",
            comment=(
                "Run continuity this AI System asks for: optional, required_for_protected, "
                "required. A floor the lifecycle default can only tighten"
            ),
        ),
    )
    op.create_check_constraint(
        "ck_resource_groups_run_continuity",
        "resource_groups",
        "run_continuity IN ('optional','required_for_protected','required')",
    )

    op.add_column(
        "run_interventions",
        sa.Column(
            "hold_principal",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
            comment=(
                "The abort also held the run's principal: its side-effecting steps are "
                "refused until a person restores it"
            ),
        ),
    )
    op.add_column(
        "run_interventions",
        sa.Column(
            "held_principal_ref",
            sa.String(length=512),
            nullable=True,
            comment="The principal held (principal_ref of the run's first step)",
        ),
    )
    op.add_column(
        "run_interventions",
        sa.Column(
            "principal_restored_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When a person restored the held principal",
        ),
    )
    op.add_column(
        "run_interventions",
        sa.Column(
            "principal_restored_by",
            sa.String(length=255),
            nullable=True,
            comment="Who restored it (administrator user name)",
        ),
    )
    op.create_check_constraint(
        "ck_run_interventions_hold_principal", "run_interventions", _HOLD_CHECK
    )
    op.create_index(
        "ix_run_interventions_held_principal",
        "run_interventions",
        ["tenant_id", "held_principal_ref"],
        postgresql_where=sa.text("hold_principal AND principal_restored_at IS NULL"),
    )

    op.add_column(
        "agent_cards",
        sa.Column(
            "serving_agent_id",
            sa.String(length=255),
            nullable=True,
            comment=(
                "The agent identity that serves this card's agent: the principal a "
                "delegation to it is bound to"
            ),
        ),
    )
    op.create_foreign_key(
        "agent_cards_serving_agent_id_fkey",
        "agent_cards",
        "agent_identities",
        ["serving_agent_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(
        "ix_agent_cards_serving_agent", "agent_cards", ["tenant_id", "serving_agent_id"]
    )


def downgrade() -> None:
    op.drop_index("ix_agent_cards_serving_agent", table_name="agent_cards")
    op.drop_constraint("agent_cards_serving_agent_id_fkey", "agent_cards", type_="foreignkey")
    op.drop_column("agent_cards", "serving_agent_id")

    op.drop_index("ix_run_interventions_held_principal", table_name="run_interventions")
    op.drop_constraint("ck_run_interventions_hold_principal", "run_interventions", type_="check")
    op.drop_column("run_interventions", "principal_restored_by")
    op.drop_column("run_interventions", "principal_restored_at")
    op.drop_column("run_interventions", "held_principal_ref")
    op.drop_column("run_interventions", "hold_principal")

    op.drop_constraint("ck_resource_groups_run_continuity", "resource_groups", type_="check")
    op.drop_column("resource_groups", "run_continuity")
