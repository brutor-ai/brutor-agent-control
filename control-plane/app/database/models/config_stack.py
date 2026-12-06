# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A stack of configuration as code, as its `Stack` document states it.

A stack is the unit of ownership of configuration as code
(`config_ownership`). The `Stack` kind stores what a stack's own document
says of it (`app/services/config_as_code/kinds/stack.py`), one row per
stack that a `Stack` document was applied for:

* `description` and `labels`: the document's metadata (not the reserved
  labels);
* `prune`: whether an apply of the stack deletes what it owns and the
  documents no longer name, when the apply itself does not say;
* `generated_by`: the `ai.brutor/generated-by` label of the document. A
  stack with one is **generated**: a tool (a configuration provider's
  expansion) keeps it, and a plan of it is refused unless every document
  carries the same generator (409 `stack_generated`), so a hand-written
  document never lands in, or prunes, a provider's stack.

The client-only `spec.include` of a `Stack` document is never stored. A row
is written only by an apply of the stack's `Stack` document and deleted only
by releasing the stack (`DELETE /v1/admin/config/stacks/{name}`), which
deletes none of the resources the stack owned.
"""

from __future__ import annotations

from sqlalchemy import Boolean, CheckConstraint, Column, DateTime, ForeignKey, String, Text, UniqueConstraint, false
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func

from app.database import Base
from app.database.models.config_ownership import GENERATED_BY_MAX_LEN, STACK_MAX_LEN, STACK_PATTERN

#: The longest description a Stack document may carry.
DESCRIPTION_MAX_LEN = 1024


class ConfigStack(Base):
    """One stack of configuration as code, as its Stack document states it."""

    __tablename__ = "config_stacks"

    id = Column(String(64), primary_key=True)  # cfgstk-<ULID>
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    name = Column(String(STACK_MAX_LEN), nullable=False, comment="The stack's name (a DNS label)")
    description = Column(Text, nullable=True, comment="The Stack document's metadata.description")
    labels = Column(JSONB(none_as_null=True), nullable=True, comment="The document's labels (not the reserved ones)")
    prune = Column(Boolean, nullable=False, server_default=false(),
                   comment="Whether an apply prunes by default (when the apply does not say)")
    generated_by = Column(String(GENERATED_BY_MAX_LEN), nullable=True,
                          comment="The ai.brutor/generated-by label: the tool that keeps the stack (a generated stack)")
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_config_stacks_tenant_name"),
        CheckConstraint(f"length(name) BETWEEN 1 AND {STACK_MAX_LEN}", name="ck_config_stacks_name_length"),
        CheckConstraint(f"description IS NULL OR length(description) <= {DESCRIPTION_MAX_LEN}",
                        name="ck_config_stacks_description_length"),
        # Postgres only (`~`); the in-process test database has no regular expressions.
        CheckConstraint(f"name ~ '{STACK_PATTERN}'", name="ck_config_stacks_name").ddl_if(dialect="postgresql"),
        {"comment": "The stacks of configuration as code, as their Stack documents state them"},
    )
