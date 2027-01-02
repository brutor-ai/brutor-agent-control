# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Passkeys of administrators, and who has to have a second factor.

* `admin_passkeys`, `admin_passkey_challenges`: see
  `app/database/models/admin_passkey.py`.
* `tenant_admin_sessions.second_factor`, `system_admin_sessions.second_factor`:
  what the sign-in proved beside the password. NULL: nothing, or a session from
  before this revision.
* `tenants.passkeys_only_app_until`: NULL unless the tenant takes passkeys
  only; then until when password and app still let a person add the first one.
* `platform_settings.system_admin_second_factor_required`: NULL reads as "not
  required", so an existing installation keeps what it has. A new one is seeded
  with true.

Only adds: the release before runs on the changed schema.

Revision ID: psk1_admin_passkeys
Revises: cnt1_call_counts
Create Date: 2026-12-26
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "psk1_admin_passkeys"
down_revision: Union[str, None] = "cnt1_call_counts"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SESSIONS = ("tenant_admin_sessions", "system_admin_sessions")
SECOND_FACTOR = "What the sign-in proved beside the password: passkey, totp, recovery_code; NULL: nothing"
APP_UNTIL = (
    "NULL: administrators may use an authenticator app. Set: passkeys only, and until this moment password and "
    "app still let an administrator add the first passkey"
)
SYSTEM_REQUIRED = "Whether system administrators must have a second factor; NULL: no (an installation from before the rule)"


def upgrade() -> None:
    op.create_table(
        "admin_passkeys",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("principal", sa.String(32), nullable=False, comment="tenant | system: whose administrator"),
        sa.Column("admin_id", sa.String(50), nullable=False, comment="The administrator it signs in"),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=True,
                  comment="The administrator's tenant (null for a system administrator)"),
        sa.Column("rp_id", sa.String(255), nullable=False,
                  comment="The host it was made at; it works there and nowhere else"),
        sa.Column("credential_id", sa.LargeBinary(), nullable=False, comment="The device's name for it"),
        sa.Column("public_key", sa.LargeBinary(), nullable=False,
                  comment="COSE public key; the secret half stays on the device"),
        sa.Column("sign_count", sa.BigInteger(), nullable=False, server_default="0",
                  comment="The device's count of uses; 0 where it does not count"),
        sa.Column("backup_eligible", sa.Boolean(), nullable=False,
                  comment="May be synchronised between devices; never changes"),
        sa.Column("backed_up", sa.Boolean(), nullable=False, comment="Was synchronised at its last use"),
        sa.Column("transports", sa.JSON(), nullable=False, comment="How a browser reaches it (internal, hybrid, usb, ...)"),
        sa.Column("name", sa.String(60), nullable=False, comment="The person's own name for it"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        comment="Administrators' passkeys: public keys, one row each",
    )
    op.create_index("uix_admin_passkeys_credential", "admin_passkeys", ["rp_id", "credential_id"], unique=True)
    op.create_index("ix_admin_passkeys_admin", "admin_passkeys", ["principal", "admin_id"])
    op.create_index("ix_admin_passkeys_tenant", "admin_passkeys", ["tenant_id"])
    op.create_table(
        "admin_passkey_challenges",
        sa.Column("sha256", sa.String(64), primary_key=True,
                  comment="SHA-256 (hex) of the challenge; the challenge is never stored"),
        sa.Column("ends_at", sa.DateTime(timezone=True), nullable=False,
                  comment="When it would have ended; the row goes after that"),
        comment="Passkey challenges that were answered, so that none is taken twice",
    )
    op.create_index("ix_admin_passkey_challenges_ends", "admin_passkey_challenges", ["ends_at"])
    for table in SESSIONS:
        op.add_column(table, sa.Column("second_factor", sa.String(16), nullable=True, comment=SECOND_FACTOR))
    op.add_column("tenants", sa.Column("passkeys_only_app_until", sa.DateTime(timezone=True), nullable=True, comment=APP_UNTIL))
    op.add_column("platform_settings",
                  sa.Column("system_admin_second_factor_required", sa.Boolean(), nullable=True, comment=SYSTEM_REQUIRED))


def downgrade() -> None:
    op.drop_column("platform_settings", "system_admin_second_factor_required")
    op.drop_column("tenants", "passkeys_only_app_until")
    for table in SESSIONS:
        op.drop_column(table, "second_factor")
    op.drop_table("admin_passkey_challenges")
    op.drop_table("admin_passkeys")
