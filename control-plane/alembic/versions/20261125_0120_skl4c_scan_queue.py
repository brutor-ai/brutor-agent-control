# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The scan queue: the Core Gateway scans, the Control Plane asks.

* `agent_skill_scan_requests`: one queued scan of one version's exact
  content hash by one scanner. The Control Plane inserts it; the Core
  Gateway's scan worker claims it under a lease, has the skill runner scan
  the content and settles it (done, failed, timeout). At most one pending
  request per version, content hash and scanner.
* `agent_skill_scan_evidence.scan_request_id`: each evidence row settles
  exactly one request, and names exactly what it asked (a composite key).
* The database's guarantees (`app/database/skill_scan_queue_ddl.py`): a
  request names a version of its tenant and its current content hash; what
  it asks never changes; its status moves only forward; a settled request is
  fixed.

No data is migrated: an installation starts from scratch, so evidence has
no rows without a request.

Revision ID: skl4c_scan_queue
Revises: skl4b_inventory
Create Date: 2026-11-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from app.database import skill_scan_queue_ddl

revision: str = "skl4c_scan_queue"
down_revision: Union[str, None] = "skl4b_inventory"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_PENDING = sa.text("status IN ('queued','running')")


def upgrade() -> None:
    op.create_table(
        "agent_skill_scan_requests",
        sa.Column("id", sa.String(255), primary_key=True, comment="sq-<ULID>"),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("skill_id", sa.String(255), sa.ForeignKey("agent_skills.id", ondelete="CASCADE"), nullable=False,
                  comment="The version (skill row) to scan; the database holds it to the tenant"),
        sa.Column("content_hash", sa.String(64), nullable=False,
                  comment="The version's content hash when queued (the database holds it to the version's): "
                          "the scan and its evidence bind to it"),
        sa.Column("scanner_id", sa.String(64), nullable=False),
        sa.Column("scanner_version", sa.String(64), nullable=False,
                  comment="The scanner version the images pin: an answer of another is an error"),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("trigger", sa.String(16), nullable=False),
        sa.Column("requested_by", sa.String(255), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False, comment="Claims so far (the Core Gateway's worker)"),
        sa.Column("lease_owner", sa.String(64), nullable=True, comment="The worker that holds a running request"),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True,
                  comment="Past it, a running request is claimed again (a worker that stopped)"),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False,
                  comment="A queued request is not claimed before it (a retry's backoff)"),
        sa.Column("deadline_at", sa.DateTime(timezone=True), nullable=False,
                  comment="Past it, the request is timeout, never clean"),
        sa.Column("error_code", sa.String(64), nullable=True,
                  comment="The last attempt's failure, or why the request failed: a code, never text"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True, comment="Its first claim"),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("status IN ('queued','running','done','failed','timeout')",
                           name="ck_skill_scan_request_status"),
        sa.CheckConstraint("attempts >= 0", name="ck_skill_scan_request_attempts"),
        sa.CheckConstraint("(status = 'running') = (lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL)",
                           name="ck_skill_scan_request_lease"),
        sa.CheckConstraint("(status IN ('done','failed','timeout')) = (completed_at IS NOT NULL)",
                           name="ck_skill_scan_request_completed"),
        sa.CheckConstraint("deadline_at > created_at", name="ck_skill_scan_request_deadline"),
        sa.UniqueConstraint("id", "tenant_id", "skill_id", "content_hash", "scanner_id",
                            name="uq_skill_scan_request_binding"),
    )
    op.create_index("uq_skill_scan_request_pending", "agent_skill_scan_requests",
                    ["tenant_id", "skill_id", "content_hash", "scanner_id"], unique=True,
                    postgresql_where=_PENDING, sqlite_where=_PENDING)
    op.create_index("ix_skill_scan_request_claim", "agent_skill_scan_requests", ["status", "next_attempt_at"])
    op.create_index("ix_skill_scan_request_lookup", "agent_skill_scan_requests",
                    ["tenant_id", "skill_id", "content_hash", "scanner_id", "created_at"])

    op.add_column("agent_skill_scan_evidence", sa.Column(
        "scan_request_id", sa.String(255), nullable=False,
        comment="The scan request this settles (agent_skill_scan_requests): one each"))
    op.create_foreign_key(
        "fk_skill_scan_evidence_request", "agent_skill_scan_evidence", "agent_skill_scan_requests",
        ["scan_request_id", "tenant_id", "skill_id", "content_hash", "scanner_id"],
        ["id", "tenant_id", "skill_id", "content_hash", "scanner_id"], ondelete="CASCADE")
    op.create_unique_constraint("uq_skill_scan_evidence_request", "agent_skill_scan_evidence", ["scan_request_id"])

    for statement in skill_scan_queue_ddl.INSTALL:
        op.execute(statement)


def downgrade() -> None:
    for statement in skill_scan_queue_ddl.UNINSTALL:
        op.execute(statement)
    op.drop_constraint("uq_skill_scan_evidence_request", "agent_skill_scan_evidence", type_="unique")
    op.drop_constraint("fk_skill_scan_evidence_request", "agent_skill_scan_evidence", type_="foreignkey")
    op.drop_column("agent_skill_scan_evidence", "scan_request_id")
    op.drop_index("ix_skill_scan_request_lookup", table_name="agent_skill_scan_requests")
    op.drop_index("ix_skill_scan_request_claim", table_name="agent_skill_scan_requests")
    op.drop_index("uq_skill_scan_request_pending", table_name="agent_skill_scan_requests")
    op.drop_table("agent_skill_scan_requests")
