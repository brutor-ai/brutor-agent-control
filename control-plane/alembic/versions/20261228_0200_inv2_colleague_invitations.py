# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""An administrator invites a colleague: a third kind of `admin_invitations`.

Four new columns say who is invited, as what, and by whom; the other kinds
leave them empty. A tenant still has one open invitation of the first
administrator or of a lost one, and now also any number of colleagues', one
for each address. No row is changed, and the release before runs on the
changed schema.

Revision ID: inv2_colleague_invitations
Revises: pvc1_bridge_connections
Create Date: 2026-12-28
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "inv2_colleague_invitations"
down_revision: Union[str, None] = "pvc1_bridge_connections"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLE = "admin_invitations"


def _kinds(condition: str, comment: str, before: str) -> None:
    op.drop_constraint("ck_admin_invitations_kind", _TABLE, type_="check")
    op.create_check_constraint("ck_admin_invitations_kind", _TABLE, condition)
    op.alter_column(_TABLE, "kind", existing_type=sa.String(20), existing_nullable=False, comment=comment, existing_comment=before)


def _one_open(where: str) -> None:
    op.drop_index("uq_admin_invitations_open", table_name=_TABLE)
    op.create_index("uq_admin_invitations_open", _TABLE, ["tenant_id"], unique=True, postgresql_where=sa.text(where))


def upgrade() -> None:
    for column in (
        sa.Column("full_name", sa.String(200), nullable=True, comment="Of a colleague: the name the inviter gave"),
        sa.Column("role_id", sa.String(50), nullable=True, comment="Of a colleague: the role they will have"),
        sa.Column("invited_by", sa.String(50), nullable=True,
                  comment="Of a colleague: the administrator who invited, or sent it again"),
        sa.Column("invited_by_name", sa.String(255), nullable=True, comment="Its name then: the account may be gone"),
    ):
        op.add_column(_TABLE, column)
    _kinds("kind IN ('first', 'recovery', 'colleague')", "first, recovery, or colleague", "first, or recovery")
    op.create_check_constraint(
        "ck_admin_invitations_colleague", _TABLE,
        "(kind = 'colleague') = (role_id IS NOT NULL AND invited_by IS NOT NULL AND invited_by_name IS NOT NULL)")
    _one_open("ended_at IS NULL AND kind <> 'colleague'")
    op.create_index("uq_admin_invitations_colleague", _TABLE, ["tenant_id", sa.text("lower(email)")], unique=True,
                    postgresql_where=sa.text("ended_at IS NULL AND kind = 'colleague'"))


def downgrade() -> None:
    op.execute("DELETE FROM admin_invitations WHERE kind = 'colleague'")
    op.drop_index("uq_admin_invitations_colleague", table_name=_TABLE)
    _one_open("ended_at IS NULL")
    op.drop_constraint("ck_admin_invitations_colleague", _TABLE, type_="check")
    _kinds("kind IN ('first', 'recovery')", "first, or recovery", "first, recovery, or colleague")
    for column in ("invited_by_name", "invited_by", "role_id", "full_name"):
        op.drop_column(_TABLE, column)
