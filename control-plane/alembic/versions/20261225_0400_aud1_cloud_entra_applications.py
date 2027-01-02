# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Which tenant an application of Microsoft Entra belongs to.

`cloud_entra_applications`: see `app/database/models/cloud.py`. One new table,
empty until a provisioned tenant names an application, so the release before
runs on the changed schema.

Revision ID: aud1_cloud_entra_applications
Revises: sup1_support_grants
Create Date: 2026-12-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "aud1_cloud_entra_applications"
down_revision: Union[str, None] = "sup1_support_grants"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "cloud_entra_applications",
        sa.Column("application", sa.String(500), primary_key=True, comment="The audience without `api://`, in lower case"),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        comment="Which provisioned tenant a token of Microsoft Entra is made for; empty elsewhere",
    )
    op.create_index("ix_cloud_entra_applications_tenant", "cloud_entra_applications", ["tenant_id"])


def downgrade() -> None:
    op.drop_table("cloud_entra_applications")
