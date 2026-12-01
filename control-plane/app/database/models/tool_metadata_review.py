# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An administrator's acceptance of tool metadata that breaks the built-in
injection baseline.

A catalog whose names, titles or descriptions break the baseline is not
stored (`app.services.guardrails.metadata_review`). An administrator who has
read the findings may accept them, with a reason, for exactly the metadata
reviewed: the row binds to the SHA-256 of that metadata. Saving the same
metadata again needs nothing more; any change is a new hash, scanned again,
and a hit needs a new review. Rows are never updated: each acceptance is its
own record, and every acceptance is also in the administrators' audit log.
"""

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.sql import func

from app.database import Base

#: What a review can be of.
RESOURCE_TYPES = ("mcp_server", "virtual_server")


class ToolMetadataReview(Base):
    """One accepted review of a catalog's metadata."""

    __tablename__ = "tool_metadata_reviews"

    id = Column(String(255), primary_key=True)  # tmr-<ULID>
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    resource_type = Column(String(32), nullable=False, comment="mcp_server or virtual_server")
    resource_id = Column(String(255), nullable=False, comment="The server whose catalog was reviewed")
    metadata_hash = Column(
        String(64),
        nullable=False,
        comment="SHA-256 (hex) of the reviewed metadata: every scanned name, title and description",
    )
    findings = Column(JSON, nullable=False, comment="The findings the administrator accepted")
    reason = Column(Text, nullable=False, comment="Why the findings were accepted. Required.")
    reviewed_by = Column(String(255), nullable=False, comment="The administrator's id")
    reviewed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "resource_type", "resource_id", "metadata_hash",
            name="uq_tool_metadata_reviews_metadata",
        ),
        Index("ix_tool_metadata_reviews_resource", "tenant_id", "resource_type", "resource_id"),
    )
