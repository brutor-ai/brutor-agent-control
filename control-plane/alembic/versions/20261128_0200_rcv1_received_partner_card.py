# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A signed partner card is published exactly as it was received.

An imported partner card that carries its own signatures was published
through the discovery translator, which adds the Brutor delegation extension
and so changed what the partner signed: the signatures no longer verified
for anyone checking them. `agent_cards.received_card` keeps such a card
exactly as it was received (the response body's bytes); the Core Gateway
publishes those bytes. `card_json` stays the administrator's record.

A card is published as one signed document: the partner's as received or
the tenant's own (`signed_card_json`), never both
(`ck_agent_cards_one_signed_document`).

No data migration (no backwards compatibility): an installation starts from
scratch.

Revision ID: rcv1_received_partner_card
Revises: crd1_card_skill_settings
Create Date: 2026-11-28
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "rcv1_received_partner_card"
down_revision: Union[str, None] = "crd1_card_skill_settings"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "agent_cards",
        sa.Column(
            "received_card", sa.LargeBinary(), nullable=True,
            comment="A signed partner card exactly as received (bytes), published so; NULL: published in its "
                    "A2A v1.0 form",
        ),
    )
    op.create_check_constraint(
        "ck_agent_cards_one_signed_document", "agent_cards",
        "received_card IS NULL OR signed_card_json IS NULL",
    )


def downgrade() -> None:
    op.drop_constraint("ck_agent_cards_one_signed_document", "agent_cards", type_="check")
    op.drop_column("agent_cards", "received_card")
