# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Which stack of configuration as code owns a resource.

`POST /v1/admin/config/apply` records here every resource it created,
updated or adopted (`app/services/config_as_code/`). A row names the
resource by kind and id (the id is the resource's own; there is no foreign
key, the kinds live in many tables), the stack that owns it and what was
applied:

* `applied_digest`: the digest of the resource's normalized document as it
  was after the apply. A plan whose live digest differs says the resource
  was `changed_outside` (someone edited it in the Admin Console).
* `plan_digest`: the digest of the plan the apply carried out.
* `fingerprint_kid`: the key version the secret fingerprints of
  `applied_digest` were made under, so the digest is recomputed under the
  same version when the keyring has moved on.
* `labels`: the document's labels; `generated_by` the reserved
  `ai.brutor/generated-by` label (the tool that generated the document), kept
  apart so an export can keep or leave out generated documents.
* `applied_at`, `applied_by`, `channel`: when, by whom and through which
  channel (`app/core/audit_attribution.py`).

A resource with no row is owned by no stack: a plan offers to adopt it, an
apply touches it only when asked to. Releasing a stack deletes its rows and
nothing else. A row whose resource was deleted outside configuration as code
is removed by the next apply of its stack.
"""

from __future__ import annotations

from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Index, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func

from app.core import audit_attribution
from app.database import Base

#: A stack's name: a DNS label (lower-case letters, digits and `-`, 1 to 63
#: characters, starting and ending with a letter or digit).
STACK_PATTERN = r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"
STACK_MAX_LEN = 63
KIND_MAX_LEN = 64
DIGEST_LEN = 71  # "sha256:" + 64 hex
GENERATED_BY_MAX_LEN = 128

# The channel of an apply: one the server decides (never `unrecorded`, which
# only an upgraded installation's earlier audit rows hold).
_CHANNELS = ", ".join(f"'{c}'" for c in sorted(audit_attribution.RECORDED_CHANNELS))


class ConfigOwnership(Base):
    """One resource owned by one stack of configuration as code."""

    __tablename__ = "config_ownership"

    id = Column(String(64), primary_key=True)  # cfgown-<ULID>
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    kind = Column(String(KIND_MAX_LEN), nullable=False, comment="The document kind (Guardrail, ArgumentPolicy, ...)")
    resource_id = Column(String(255), nullable=False, comment="The resource's own id in its kind's table")
    name = Column(String(255), nullable=False, comment="The resource's name (natural key) when it was last applied")
    stack = Column(String(STACK_MAX_LEN), nullable=False, comment="The stack that owns the resource")
    applied_digest = Column(String(DIGEST_LEN), nullable=False,
                            comment="Digest of the normalized document after the last apply")
    plan_digest = Column(String(DIGEST_LEN), nullable=False, comment="Digest of the plan the last apply carried out")
    fingerprint_kid = Column(String(16), nullable=True,
                             comment="Key version of the secret fingerprints in applied_digest")
    labels = Column(JSONB(none_as_null=True), nullable=True, comment="The document's labels (not the reserved ones)")
    generated_by = Column(String(GENERATED_BY_MAX_LEN), nullable=True,
                          comment="The ai.brutor/generated-by label: the tool that generated the document")
    applied_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    applied_by = Column(String(255), nullable=False, comment="The administrator who applied it")
    channel = Column(String(20), nullable=False, comment="The channel the apply came through")

    __table_args__ = (
        UniqueConstraint("tenant_id", "kind", "resource_id", name="uq_config_ownership_resource"),
        Index("ix_config_ownership_tenant_stack", "tenant_id", "stack"),
        CheckConstraint(f"channel IN ({_CHANNELS})", name="ck_config_ownership_channel"),
        CheckConstraint(f"length(stack) BETWEEN 1 AND {STACK_MAX_LEN}", name="ck_config_ownership_stack_length"),
        # Postgres only (`~`); the in-process test database has no regular expressions.
        CheckConstraint(f"stack ~ '{STACK_PATTERN}'", name="ck_config_ownership_stack").ddl_if(dialect="postgresql"),
        {"comment": "Which stack of configuration as code owns each resource it applied"},
    )
