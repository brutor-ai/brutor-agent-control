# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""An agent card's gateway settings beside the card, never in it.

The card the gateway publishes (unauthenticated discovery, the extended card)
is exactly an A2A v1.0 AgentCard. The gateway's own settings of a card were
members of its body: each skill's handler binding, timeout, rate, data
classification and risk classes, and a root `region`. They are now the
administrator's record:

* `agent_cards.skill_settings` (jsonb object, keyed by the card's skill id),
  from which the capability rows are derived;
* `agent_cards.region`, read by the residency check of an outbound call.

`agent_cards.capability_risk_overrides` (risk classes per capability the card
did not declare) goes: a card declares none now, and the risk classes are
`skill_settings`.

No data migration (no backwards compatibility): an installation starts from
scratch.

Revision ID: crd1_card_skill_settings
Revises: dsc1_data_scope_mcp_names
Create Date: 2026-11-28
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "crd1_card_skill_settings"
down_revision: Union[str, None] = "dsc1_data_scope_mcp_names"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "agent_cards",
        sa.Column(
            "skill_settings", postgresql.JSONB(), nullable=True,
            comment="The gateway's settings of the card's skills, keyed by skill id; never in the published card",
        ),
    )
    op.create_check_constraint(
        "ck_agent_cards_skill_settings", "agent_cards",
        "skill_settings IS NULL OR jsonb_typeof(skill_settings) = 'object'",
    )
    op.add_column(
        "agent_cards",
        sa.Column(
            "region", sa.String(32), nullable=True,
            comment="Where the agent is hosted (residency); NULL: unspecified; never in the published card",
        ),
    )
    op.drop_column("agent_cards", "capability_risk_overrides")


def downgrade() -> None:
    op.add_column(
        "agent_cards",
        sa.Column(
            "capability_risk_overrides", sa.JSON(), nullable=True,
            comment="Administrator-declared risk classes per capability the card itself declares none for",
        ),
    )
    op.drop_column("agent_cards", "region")
    op.drop_constraint("ck_agent_cards_skill_settings", "agent_cards", type_="check")
    op.drop_column("agent_cards", "skill_settings")
