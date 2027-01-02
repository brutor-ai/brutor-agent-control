# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A link for a new password that somebody asked for at the sign-in: a fifth
kind of `admin_invitations`, `forgotten`.

It has no asker, and only it. Until the account is looked up its row has what
was typed, encrypted, in place of an address. An account can have several, and
beside them the one that a colleague asked for. No row is changed, and the
release before runs on the changed schema.

Revision ID: frg1_forgotten_passwords
Revises: pwl1_password_links
Create Date: 2026-12-29
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "frg1_forgotten_passwords"
down_revision: Union[str, None] = "pwl1_password_links"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLE = "admin_invitations"
_KIND = ("first, recovery, colleague, or password", "first, recovery, colleague, password, or forgotten")
_EMAIL = ("The person invited, or whose password it is", "The person invited, or whose password it is. NULL: not looked up yet")
_ACCOUNT = ("Of a password: the administrator who chooses a new one",
            "Of a password, also a forgotten one: the administrator who chooses a new one")
_KINDS = ("'first', 'recovery', 'colleague', 'password'", "'first', 'recovery', 'colleague', 'password', 'forgotten'")
_ENDS = ("'accepted', 'replaced', 'withdrawn', 'state', 'administrator', 'refused', 'stopped', 'expired'",
         "'accepted', 'replaced', 'withdrawn', 'state', 'administrator', 'refused', 'stopped', 'expired', 'no_factor'")
_PASSWORD = (
    "(kind = 'password') = (account_id IS NOT NULL) AND "
    "(kind <> 'password' OR (invited_by IS NOT NULL AND invited_by_name IS NOT NULL))",
    "(kind = 'password' OR (kind = 'forgotten' AND sealed_name IS NULL)) = (account_id IS NOT NULL) AND "
    "(kind <> 'password' OR (invited_by IS NOT NULL AND invited_by_name IS NOT NULL)) AND "
    "(kind <> 'forgotten' OR (invited_by IS NULL AND invited_by_name IS NULL))")


def _checks(new: int) -> None:
    for name, condition in (("kind", f"kind IN ({_KINDS[new]})"), ("end_reason", f"end_reason IS NULL OR end_reason IN ({_ENDS[new]})"),
                            ("password", _PASSWORD[new])):
        op.drop_constraint(f"ck_admin_invitations_{name}", _TABLE, type_="check")
        op.create_check_constraint(f"ck_admin_invitations_{name}", _TABLE, condition)


def _comments(new: int) -> None:
    for column, length, words, nullable in (("kind", 20, _KIND, False), ("account_id", 50, _ACCOUNT, True)):
        op.alter_column(_TABLE, column, existing_type=sa.String(length), existing_nullable=nullable, comment=words[new],
                        existing_comment=words[1 - new])
    op.alter_column(_TABLE, "email", existing_type=sa.String(254), nullable=bool(new), comment=_EMAIL[new], existing_comment=_EMAIL[1 - new])


def upgrade() -> None:
    op.add_column(_TABLE, sa.Column(
        "sealed_name", sa.Text(), nullable=True,
        comment="Of a forgotten password: what was typed, encrypted, until the account is looked up"))
    _comments(1)
    _checks(1)
    op.create_check_constraint(
        "ck_admin_invitations_name", _TABLE,
        "(sealed_name IS NULL) = (email IS NOT NULL) AND (sealed_name IS NULL OR kind = 'forgotten')")


def downgrade() -> None:
    op.execute("DELETE FROM admin_invitations WHERE kind = 'forgotten'")
    op.drop_constraint("ck_admin_invitations_name", _TABLE, type_="check")
    _checks(0)
    _comments(0)
    op.drop_column(_TABLE, "sealed_name")
