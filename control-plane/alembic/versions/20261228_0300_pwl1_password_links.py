# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A link with which an administrator chooses a new password: a fourth kind of
`admin_invitations`.

One new column says whose password it is; the other kinds leave it empty. An
account has one open link at a time, beside whatever invitations its tenant
has. No row is changed, and the release before runs on the changed schema.

Revision ID: pwl1_password_links
Revises: inv2_colleague_invitations
Create Date: 2026-12-28
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "pwl1_password_links"
down_revision: Union[str, None] = "inv2_colleague_invitations"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLE = "admin_invitations"
_KIND = ("first, recovery, or colleague", "first, recovery, colleague, or password")
_EMAIL = ("The person invited", "The person invited, or whose password it is")
_BY = ("Of a colleague: the administrator who invited, or sent it again",
       "Of a colleague and a password: the administrator who asked for it last")


def _comments(new: int) -> None:
    for column, length, words, nullable in (("kind", 20, _KIND, False), ("email", 254, _EMAIL, False), ("invited_by", 50, _BY, True)):
        op.alter_column(_TABLE, column, existing_type=sa.String(length), existing_nullable=nullable, comment=words[new],
                        existing_comment=words[1 - new])


def _kinds(condition: str) -> None:
    op.drop_constraint("ck_admin_invitations_kind", _TABLE, type_="check")
    op.create_check_constraint("ck_admin_invitations_kind", _TABLE, condition)


def _one_open(where: str) -> None:
    op.drop_index("uq_admin_invitations_open", table_name=_TABLE)
    op.create_index("uq_admin_invitations_open", _TABLE, ["tenant_id"], unique=True, postgresql_where=sa.text(where))


def upgrade() -> None:
    op.add_column(_TABLE, sa.Column(
        "account_id", sa.String(50), nullable=True, comment="Of a password: the administrator who chooses a new one"))
    _comments(1)
    _kinds("kind IN ('first', 'recovery', 'colleague', 'password')")
    op.create_check_constraint(
        "ck_admin_invitations_password", _TABLE,
        "(kind = 'password') = (account_id IS NOT NULL) AND "
        "(kind <> 'password' OR (invited_by IS NOT NULL AND invited_by_name IS NOT NULL))")
    _one_open("ended_at IS NULL AND kind IN ('first', 'recovery')")
    op.create_index("uq_admin_invitations_password", _TABLE, ["account_id"], unique=True,
                    postgresql_where=sa.text("ended_at IS NULL AND kind = 'password'"))


def downgrade() -> None:
    op.execute("DELETE FROM admin_invitations WHERE kind = 'password'")
    op.drop_index("uq_admin_invitations_password", table_name=_TABLE)
    _one_open("ended_at IS NULL AND kind <> 'colleague'")
    op.drop_constraint("ck_admin_invitations_password", _TABLE, type_="check")
    _kinds("kind IN ('first', 'recovery', 'colleague')")
    _comments(0)
    op.drop_column(_TABLE, "account_id")
