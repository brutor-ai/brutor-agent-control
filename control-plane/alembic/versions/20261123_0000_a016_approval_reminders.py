# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Reminders and escalation of a pending approval hold.

* `resource_groups.approval_reminder_percent`, `approval_escalation_percent`:
  when a pending hold raised for the group reminds the people who can decide
  it, and when it escalates to the AI System's owner and the tenant's
  approvers, as a percent of the hold's window (1-99; 0 = none; NULL = not
  stated here). CHECKed, and an escalation stated with a reminder comes
  after it.
* `tenants.default_approval_reminder_percent`,
  `default_approval_escalation_percent`: the same, where no group of the
  chain states it.
* `tool_approval_requests.reminded_at`, `escalated_at`: when the reminder
  and the escalation of a hold were raised, so each is raised once.

No data is migrated: every existing group and tenant states nothing (the
platform's shares apply), and no existing hold has been reminded.

Revision ID: a016_approval_reminders
Revises: a015_runtime_hooks
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "a016_approval_reminders"
down_revision: Union[str, None] = "a015_runtime_hooks"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_REMINDER_COMMENT = (
    "Share of a pending hold's window (percent, 1-99) after which its approvers "
    "are reminded; 0 = no reminder; NULL = not stated here"
)
_ESCALATION_COMMENT = (
    "Share of a pending hold's window (percent, 1-99) after which it escalates to "
    "the system's owner and the tenant's approvers; 0 = no escalation; NULL = not stated here"
)
_TENANT_REMINDER_COMMENT = (
    "When a pending hold reminds its approvers if no group in the chain states it "
    "(percent of its window, 1-99; 0 = no reminder). NULL = the platform default"
)
_TENANT_ESCALATION_COMMENT = (
    "When a pending hold escalates to the system's owner and the approvers if no group "
    "in the chain states it (percent of its window, 1-99; 0 = no escalation). "
    "NULL = the platform default"
)


def _range(column: str) -> str:
    return f"{column} IS NULL OR ({column} >= 0 AND {column} <= 99)"


def _after(reminder: str, escalation: str) -> str:
    return (
        f"{reminder} IS NULL OR {escalation} IS NULL OR {reminder} = 0 OR {escalation} = 0 "
        f"OR {escalation} > {reminder}"
    )


def upgrade() -> None:
    op.add_column("resource_groups", sa.Column(
        "approval_reminder_percent", sa.SmallInteger(), nullable=True, comment=_REMINDER_COMMENT))
    op.add_column("resource_groups", sa.Column(
        "approval_escalation_percent", sa.SmallInteger(), nullable=True, comment=_ESCALATION_COMMENT))
    op.create_check_constraint(
        "ck_resource_groups_approval_reminder", "resource_groups", _range("approval_reminder_percent"))
    op.create_check_constraint(
        "ck_resource_groups_approval_escalation", "resource_groups", _range("approval_escalation_percent"))
    op.create_check_constraint(
        "ck_resource_groups_approval_escalation_after_reminder", "resource_groups",
        _after("approval_reminder_percent", "approval_escalation_percent"))

    op.add_column("tenants", sa.Column(
        "default_approval_reminder_percent", sa.SmallInteger(), nullable=True, comment=_TENANT_REMINDER_COMMENT))
    op.add_column("tenants", sa.Column(
        "default_approval_escalation_percent", sa.SmallInteger(), nullable=True,
        comment=_TENANT_ESCALATION_COMMENT))
    op.create_check_constraint(
        "ck_tenants_default_approval_reminder", "tenants", _range("default_approval_reminder_percent"))
    op.create_check_constraint(
        "ck_tenants_default_approval_escalation", "tenants", _range("default_approval_escalation_percent"))
    op.create_check_constraint(
        "ck_tenants_default_approval_escalation_after_reminder", "tenants",
        _after("default_approval_reminder_percent", "default_approval_escalation_percent"))

    op.add_column("tool_approval_requests", sa.Column(
        "reminded_at", sa.DateTime(timezone=True), nullable=True,
        comment="When the approvers were reminded of this pending hold"))
    op.add_column("tool_approval_requests", sa.Column(
        "escalated_at", sa.DateTime(timezone=True), nullable=True,
        comment="When this pending hold escalated to the system's owner and the approvers"))


def downgrade() -> None:
    op.drop_column("tool_approval_requests", "escalated_at")
    op.drop_column("tool_approval_requests", "reminded_at")

    op.drop_constraint("ck_tenants_default_approval_escalation_after_reminder", "tenants", type_="check")
    op.drop_constraint("ck_tenants_default_approval_escalation", "tenants", type_="check")
    op.drop_constraint("ck_tenants_default_approval_reminder", "tenants", type_="check")
    op.drop_column("tenants", "default_approval_escalation_percent")
    op.drop_column("tenants", "default_approval_reminder_percent")

    op.drop_constraint("ck_resource_groups_approval_escalation_after_reminder", "resource_groups", type_="check")
    op.drop_constraint("ck_resource_groups_approval_escalation", "resource_groups", type_="check")
    op.drop_constraint("ck_resource_groups_approval_reminder", "resource_groups", type_="check")
    op.drop_column("resource_groups", "approval_escalation_percent")
    op.drop_column("resource_groups", "approval_reminder_percent")
