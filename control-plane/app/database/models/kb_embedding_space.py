# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Knowledge Base embedding spaces.

An embedding space is one vector collection of a tenant's Knowledge Base in
the vector store, with the embedding model (and so the vector space and the
dimension) every vector in it was made with. Retrieval reads only the
tenant's `active` space and embeds the question with that space's model,
whatever the tenant's default embedding model is now.

Switching models is a managed re-embedding: a `building` space is filled
from the documents' stored text (`kb_reembed_items` tracks each document)
while the active one keeps answering, and the cut-over is one transaction
that retires the old space and activates the new one. The old collection is
dropped a few minutes later, once no search in flight can still read it.

States: building → active → retired; building → cancelled | failed.
"""

from typing import Any, Dict

from sqlalchemy import (
    CheckConstraint, Column, DateTime, ForeignKey, Index, Integer, PrimaryKeyConstraint,
    String, Text, text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func

from app.database import Base

SPACE_BUILDING = "building"
SPACE_ACTIVE = "active"
SPACE_RETIRED = "retired"
SPACE_CANCELLED = "cancelled"
SPACE_FAILED = "failed"
SPACE_STATES = (SPACE_BUILDING, SPACE_ACTIVE, SPACE_RETIRED, SPACE_CANCELLED, SPACE_FAILED)
# The spaces whose vector collection may still hold vectors: a delete acts on
# every one of them.
SPACES_WITH_VECTORS = (SPACE_ACTIVE, SPACE_BUILDING, SPACE_RETIRED)

ITEM_PENDING = "pending"
ITEM_DONE = "done"
ITEM_SKIPPED = "skipped"
ITEM_FAILED = "failed"
ITEM_STATUSES = (ITEM_PENDING, ITEM_DONE, ITEM_SKIPPED, ITEM_FAILED)


def qdrant_collection_name(tenant_id: str, generation: int) -> str:
    """The vector collection of a tenant's space of this generation."""
    return f"brutor_kb_{tenant_id}_g{generation}"


def _in(values) -> str:
    return "(" + ",".join(f"'{v}'" for v in values) + ")"


class KbEmbeddingSpace(Base):
    """One vector collection of a tenant's Knowledge Base and the model of its vectors."""

    __tablename__ = "kb_embedding_spaces"

    id = Column(String(64), primary_key=True, comment="'kbspace-' + ULID")
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    generation = Column(Integer, nullable=False, comment="1 for a tenant's first space, then one more per re-embedding")
    qdrant_collection = Column(
        String(255), nullable=False, unique=True,
        comment="Vector collection: brutor_kb_<tenant>_g<generation>",
    )
    embedding_model_id = Column(
        String(255), ForeignKey("llm_model.id", ondelete="SET NULL"), nullable=True,
        comment="Catalog row of the model the vectors were made with (NULL once that row is deleted)",
    )
    model_name = Column(
        String(255), nullable=False,
        comment="Model name the vectors were made with; retrieval embeds the question with it",
    )
    dimension = Column(Integer, nullable=True, comment="Vector length; set by the first vector written")
    distance = Column(String(16), nullable=False, server_default="cosine", default="cosine")
    state = Column(String(16), nullable=False, comment="building, active, retired, cancelled or failed")
    documents_total = Column(
        Integer, nullable=False, server_default="0", default=0,
        comment="Documents queued when the space started building",
    )
    failure_reason = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    created_by = Column(String(255), nullable=True)
    activated_at = Column(DateTime(timezone=True), nullable=True)
    retired_at = Column(DateTime(timezone=True), nullable=True)
    vectors_dropped_at = Column(
        DateTime(timezone=True), nullable=True,
        comment="When the vector collection of a retired, cancelled or failed space was dropped",
    )

    __table_args__ = (
        CheckConstraint("state IN " + _in(SPACE_STATES), name="ck_kb_embedding_spaces_state"),
        CheckConstraint("generation >= 1", name="ck_kb_embedding_spaces_generation"),
        CheckConstraint(
            "qdrant_collection = 'brutor_kb_' || tenant_id || '_g' || generation",
            name="ck_kb_embedding_spaces_collection",
        ),
        Index("uq_kb_embedding_spaces_generation", "tenant_id", "generation", unique=True),
        Index(
            "uq_kb_embedding_spaces_active", "tenant_id", unique=True,
            postgresql_where=text("state = 'active'"),
            sqlite_where=text("state = 'active'"),
        ),
        Index(
            "uq_kb_embedding_spaces_building", "tenant_id", unique=True,
            postgresql_where=text("state = 'building'"),
            sqlite_where=text("state = 'building'"),
        ),
        {"comment": "Vector collections of a tenant's Knowledge Base and the embedding model of each"},
    )

    def to_dict(self) -> Dict[str, Any]:
        def iso(value):
            return value.isoformat() if value else None

        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "generation": self.generation,
            "qdrant_collection": self.qdrant_collection,
            "embedding_model_id": self.embedding_model_id,
            "model_name": self.model_name,
            "dimension": self.dimension,
            "distance": self.distance,
            "state": self.state,
            "documents_total": self.documents_total,
            "failure_reason": self.failure_reason,
            "created_at": iso(self.created_at),
            "created_by": self.created_by,
            "activated_at": iso(self.activated_at),
            "retired_at": iso(self.retired_at),
            "vectors_dropped_at": iso(self.vectors_dropped_at),
        }


class KbReembedItem(Base):
    """One document to embed into a building space."""

    __tablename__ = "kb_reembed_items"

    space_id = Column(String(64), ForeignKey("kb_embedding_spaces.id", ondelete="CASCADE"), nullable=False)
    document_id = Column(String(255), ForeignKey("kb_documents.id", ondelete="CASCADE"), nullable=False)
    tenant_id = Column(String(255), nullable=False)
    status = Column(String(16), nullable=False, server_default=ITEM_PENDING, default=ITEM_PENDING)
    attempts = Column(Integer, nullable=False, server_default="0", default=0)
    last_error = Column(Text, nullable=True)
    document_updated_at = Column(
        DateTime(timezone=True), nullable=True,
        comment="The document's updated_at the vectors were made from",
    )
    lease_token = Column(UUID(as_uuid=False), nullable=True)
    lease_expires_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        PrimaryKeyConstraint("space_id", "document_id", name="pk_kb_reembed_items"),
        CheckConstraint("status IN " + _in(ITEM_STATUSES), name="ck_kb_reembed_items_status"),
        Index("ix_kb_reembed_items_space_status", "space_id", "status"),
        Index("ix_kb_reembed_items_document", "document_id"),
        {"comment": "Documents a building embedding space still needs, and the ones it has"},
    )
