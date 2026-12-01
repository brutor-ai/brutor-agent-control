# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""UsageLogDeadLetter: a usage record the database kept refusing.

The Core Gateway writes usage records to `usage_logs`. A record the database
refuses (a data error, not an outage) waits on the gateway's dead list in
Redis and is retried with a growing interval. One still refused after its
last try, or older than `BRUTOR_USAGE_DEAD_LETTER_TTL_SECS`, is written here,
as it was, with the last refusal, and raised in its tenant's Inbox
(`capture_gap`). Nothing in the ledger reads this table: it is the record of
usage that is not in the ledger, for an operator to correct and re-insert
(System -> Usage Dead Letters, `/v1/admin/system/usage-dead-letters`). The id
is derived from the record, so the gateway recording the same record twice
leaves one row. A re-insert resolves the row (`resolution`); one the database
refuses leaves it open with the refusal.
"""

from sqlalchemy import CheckConstraint, Column, DateTime, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func

from app.database import Base


class UsageLogDeadLetter(Base):
    __tablename__ = "usage_log_dead_letters"

    id = Column(String(64), primary_key=True, comment="'udl-' and a digest of the record: one record per usage row.")
    tenant_id = Column(
        String(255), nullable=True,
        comment="The record's tenant; NULL when the record no longer decodes far enough to say.",
    )
    request_id = Column(String(255), nullable=True, comment="The record's request_id, when it has one.")
    usage_row = Column(
        JSONB, nullable=False,
        comment="The usage record as the gateway spooled it (a JSON string when it no longer decoded).",
    )
    error = Column(Text, nullable=False, comment="The database's last refusal.")
    attempts = Column(Integer, nullable=False, comment="Inserts the database refused.")
    first_failed_at = Column(DateTime(timezone=True), nullable=False, comment="The first refusal.")
    recorded_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), comment="When it was set aside here."
    )
    resolution = Column(
        String(32), nullable=True,
        comment="'reinserted' or 'already_in_ledger'; NULL while the record is open.",
    )
    resolved_at = Column(DateTime(timezone=True), nullable=True, comment="When it was resolved.")
    resolved_by = Column(String(255), nullable=True, comment="The administrator who resolved it.")
    resolved_row = Column(JSONB, nullable=True, comment="The usage record as re-inserted, corrections applied.")
    last_reinsert_error = Column(
        Text, nullable=True, comment="The database's refusal of the last re-insert, while the record is open."
    )
    last_reinsert_at = Column(DateTime(timezone=True), nullable=True, comment="When a re-insert was last tried.")

    __table_args__ = (
        Index("ix_usage_log_dead_letters_tenant", "tenant_id", "recorded_at"),
        CheckConstraint(
            "resolution IS NULL OR resolution IN ('reinserted', 'already_in_ledger')",
            name="ck_usage_log_dead_letters_resolution",
        ),
    )

    def __repr__(self) -> str:
        return f"<UsageLogDeadLetter {self.id} tenant={self.tenant_id} request={self.request_id}>"
