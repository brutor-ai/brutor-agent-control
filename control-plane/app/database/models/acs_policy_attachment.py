# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
ACS policy attachments of an AI System (migration `pde_03_acs_attachments`).

An attachment is one customer Agent Control Specification manifest (merged,
with its Rego modules and data, and the entities and schema its Cedar
policies name) attached to one AI System. The gateway evaluates it as-is,
beside Brutor's own decision, at the points the manifest binds: on the
actions an agent reports through runtime hooks, on the gateway's own tool
and model traffic, or both (`scope`).

The manifest is stored exactly as the gateway's validation returned it (its
canonical JSON form); a manifest that fails validation is never stored.
`annotator_bindings` names, for each annotator the manifest declares, the
Brutor guardrail config that serves it: the gateway never calls an
annotator's own endpoint or model.

An Enterprise-only table: the runtime hooks feature writes it, and no
Community module reads or writes it. A Community start refuses a database
where it holds a row (`app/services/edition/guard.py`).
"""

from datetime import datetime, timezone
from typing import Any, Dict
import re

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import validates

from app.database import Base
from app.database.models.hook_decision import RUNTIME_HOOK_POINTS
from app.database.models.resource_mixins import ResourceAuthorshipMixin

#: How an attachment's verdict counts: `enforce` decides, `evaluate_only`
#: records what it would have decided.
ACS_MODE_ENFORCE = "enforce"
ACS_MODE_EVALUATE_ONLY = "evaluate_only"
ACS_MODES = (ACS_MODE_ENFORCE, ACS_MODE_EVALUATE_ONLY)

#: Where an attachment is evaluated: on hooked actions and gateway traffic,
#: on hooked actions only, or on gateway traffic only.
ACS_SCOPE_ALL = "all"
ACS_SCOPE_HOOKS = "hooks"
ACS_SCOPE_GATEWAY = "gateway"
ACS_SCOPES = (ACS_SCOPE_ALL, ACS_SCOPE_HOOKS, ACS_SCOPE_GATEWAY)

#: The manifest contract versions the gateway's engine accepts.
ACS_SPEC_VERSIONS = ("0.4.0-alpha.1", "0.5.0-alpha.1")

#: What an annotator bound to a guardrail config reads: the policy target,
#: or all the text of the snapshot at the point.
ACS_ANNOTATOR_INPUTS = ("target", "snapshot_text")

#: An attachment's name: what the operator calls it.
ACS_NAME_MAX = 128

_MODES_SQL = ",".join(f"'{m}'" for m in ACS_MODES)
_SCOPES_SQL = ",".join(f"'{s}'" for s in ACS_SCOPES)
_SPECS_SQL = ",".join(f"'{v}'" for v in ACS_SPEC_VERSIONS)

#: The CHECK texts, shared with the revision (its test compares them).
CK_MODE = f"mode IN ({_MODES_SQL})"
CK_SCOPE = f"scope IN ({_SCOPES_SQL})"
CK_SPEC = f"spec_version IN ({_SPECS_SQL})"
CK_SHA = "manifest_sha256 ~ '^[0-9a-f]{64}$'"
CK_JSON = (
    "jsonb_typeof(manifest) = 'object' "
    "AND (rego_bundles IS NULL OR jsonb_typeof(rego_bundles) = 'object') "
    "AND (cedar_documents IS NULL OR jsonb_typeof(cedar_documents) = 'object') "
    "AND jsonb_typeof(bound_points) = 'array' "
    "AND jsonb_typeof(annotator_bindings) = 'object'"
)
CK_COUNTS = "position >= 0 AND version >= 1"
CK_ACKNOWLEDGEMENT = "gateway_acknowledgement IS NULL OR jsonb_typeof(gateway_acknowledgement) = 'object'"

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SHA = re.compile(r"^[0-9a-f]{64}$")


def valid_name(value: Any) -> bool:
    """1 to 128 bytes (UTF-8), none of them a control character."""
    return (
        isinstance(value, str)
        and 1 <= len(value.encode("utf-8")) <= ACS_NAME_MAX
        and not _CONTROL.search(value)
    )


class AcsPolicyAttachment(Base, ResourceAuthorshipMixin):
    """One ACS manifest attached to one AI System."""

    __tablename__ = "acs_policy_attachments"

    id = Column(String(64), primary_key=True, comment="Attachment id (ULID)")
    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, comment="Owning tenant"
    )
    group_id = Column(
        String(255),
        ForeignKey("resource_groups.id", ondelete="CASCADE"),
        nullable=False,
        comment="The AI System (resource group) the manifest is attached to",
    )
    name = Column(String(ACS_NAME_MAX), nullable=False, comment="The operator's name for the attachment")
    position = Column(Integer, nullable=False, comment="Evaluation order within the AI System, from 0")
    mode = Column(
        String(16),
        nullable=False,
        default=ACS_MODE_ENFORCE,
        server_default=ACS_MODE_ENFORCE,
        comment="enforce (its verdict decides) or evaluate_only (its verdict is recorded)",
    )
    scope = Column(
        String(16),
        nullable=False,
        default=ACS_SCOPE_ALL,
        server_default=ACS_SCOPE_ALL,
        comment="Where it is evaluated: all (hooked actions and gateway traffic), hooks, gateway",
    )
    enabled = Column(Boolean, nullable=False, default=True, server_default=text("true"), comment="Evaluated when true")
    spec_version = Column(String(32), nullable=False, comment="The manifest's specification version")
    engine_version = Column(String(32), nullable=False, comment="The ACS engine version that validated it")
    manifest = Column(JSONB, nullable=False, comment="The merged manifest in the engine's canonical JSON form")
    rego_bundles = Column(
        JSONB(none_as_null=True),
        nullable=True,
        comment="Per Rego policy: its modules ({file name: source}) and data documents ([{mount, document}])",
    )
    cedar_documents = Column(
        JSONB(none_as_null=True),
        nullable=True,
        comment="Per Cedar policy: the entities (array) and schema (object) its entities_path and schema_path name",
    )
    manifest_sha256 = Column(
        String(64),
        nullable=False,
        comment="SHA-256 (hex) of the canonical JSON of the manifest, the Rego bundles and the Cedar documents",
    )
    bound_points = Column(JSONB, nullable=False, comment="The intervention points the manifest binds")
    annotator_bindings = Column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'"),
        comment="Per annotator the manifest declares: the guardrail config serving it, a detector subset, its input",
    )
    gateway_acknowledgement = Column(
        JSONB(none_as_null=True),
        nullable=True,
        comment="What the operator acknowledged the attachment refuses on gateway traffic: refused tools, held streams, by, at",
    )
    version = Column(
        Integer,
        nullable=False,
        default=1,
        server_default=text("1"),
        comment="Raised by one on every change of content, mode or scope",
    )
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )

    __table_args__ = (
        UniqueConstraint("tenant_id", "group_id", "name", name="uq_acs_policy_attachments_name"),
        # Deferred on Postgres, so a reorder moves every position in one
        # transaction; SQLite has no deferrable unique constraint.
        UniqueConstraint(
            "tenant_id", "group_id", "position", name="uq_acs_policy_attachments_position",
            deferrable=True, initially="DEFERRED",
        ).ddl_if(dialect="postgresql"),
        UniqueConstraint(
            "tenant_id", "group_id", "position", name="uq_acs_policy_attachments_position",
        ).ddl_if(dialect="sqlite"),
        CheckConstraint(CK_MODE, name="ck_acs_policy_attachments_mode"),
        CheckConstraint(CK_SCOPE, name="ck_acs_policy_attachments_scope"),
        CheckConstraint(CK_SPEC, name="ck_acs_policy_attachments_spec"),
        CheckConstraint(CK_SHA, name="ck_acs_policy_attachments_sha").ddl_if(dialect="postgresql"),
        CheckConstraint(CK_JSON, name="ck_acs_policy_attachments_json").ddl_if(dialect="postgresql"),
        CheckConstraint(CK_COUNTS, name="ck_acs_policy_attachments_counts"),
        CheckConstraint(CK_ACKNOWLEDGEMENT, name="ck_acs_policy_attachments_acknowledgement").ddl_if(
            dialect="postgresql"
        ),
        Index(
            "ix_acs_policy_attachments_bindings",
            "annotator_bindings",
            postgresql_using="gin",
            postgresql_ops={"annotator_bindings": "jsonb_path_ops"},
        ).ddl_if(dialect="postgresql"),
        Index("ix_acs_policy_attachments_group", "tenant_id", "group_id", "enabled", "position"),
        {"comment": "ACS policy attachments: customer Agent Control Specification manifests attached to AI Systems"},
    )

    @validates("name")
    def _v_name(self, _key, value):
        if not valid_name(value):
            raise ValueError(f"name must be 1 to {ACS_NAME_MAX} bytes without control characters")
        return value

    @validates("mode")
    def _v_mode(self, _key, value):
        if value not in ACS_MODES:
            raise ValueError(f"Invalid mode {value!r}; expected one of {list(ACS_MODES)}")
        return value

    @validates("scope")
    def _v_scope(self, _key, value):
        if value not in ACS_SCOPES:
            raise ValueError(f"Invalid scope {value!r}; expected one of {list(ACS_SCOPES)}")
        return value

    @validates("spec_version")
    def _v_spec(self, _key, value):
        if value not in ACS_SPEC_VERSIONS:
            raise ValueError(f"Invalid spec_version {value!r}; expected one of {list(ACS_SPEC_VERSIONS)}")
        return value

    @validates("manifest_sha256")
    def _v_sha(self, _key, value):
        if not isinstance(value, str) or not _SHA.match(value):
            raise ValueError("manifest_sha256 must be 64 lower-case hex characters")
        return value

    @validates("position")
    def _v_position(self, _key, value):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError("position must be an integer from 0")
        return value

    @validates("manifest")
    def _v_manifest(self, _key, value):
        if not isinstance(value, dict):
            raise ValueError("manifest must be an object")
        return value

    @validates("rego_bundles", "cedar_documents")
    def _v_documents(self, key, value):
        if value is not None and not isinstance(value, dict):
            raise ValueError(f"{key} must be an object or null")
        return value

    @validates("gateway_acknowledgement")
    def _v_acknowledgement(self, _key, value):
        if value is not None and not isinstance(value, dict):
            raise ValueError("gateway_acknowledgement must be an object or null")
        return value

    @validates("bound_points")
    def _v_points(self, _key, value):
        if not isinstance(value, list) or any(p not in RUNTIME_HOOK_POINTS for p in value) or len(set(value)) != len(value):
            raise ValueError(f"bound_points must be distinct points of {list(RUNTIME_HOOK_POINTS)}")
        return value

    @validates("annotator_bindings")
    def _v_bindings(self, _key, value):
        if not isinstance(value, dict):
            raise ValueError("annotator_bindings must be an object")
        for name, binding in value.items():
            if not isinstance(binding, dict) or not isinstance(binding.get("guardrail_config_id"), str):
                raise ValueError(f"annotator_bindings[{name!r}] must name a guardrail_config_id")
            if set(binding) - {"guardrail_config_id", "detectors", "input"}:
                raise ValueError(f"annotator_bindings[{name!r}] holds an unknown member")
            detectors = binding.get("detectors")
            if detectors is not None and (
                not isinstance(detectors, list) or not all(isinstance(d, str) for d in detectors)
            ):
                raise ValueError(f"annotator_bindings[{name!r}].detectors must be a list of detector keys")
            if binding.get("input", "target") not in ACS_ANNOTATOR_INPUTS:
                raise ValueError(f"annotator_bindings[{name!r}].input must be one of {list(ACS_ANNOTATOR_INPUTS)}")
        return value

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "group_id": self.group_id,
            "name": self.name,
            "position": self.position,
            "mode": self.mode,
            "scope": self.scope,
            "enabled": self.enabled,
            "spec_version": self.spec_version,
            "engine_version": self.engine_version,
            "manifest": self.manifest,
            "rego_bundles": self.rego_bundles,
            "cedar_documents": self.cedar_documents,
            "manifest_sha256": self.manifest_sha256,
            "bound_points": self.bound_points,
            "annotator_bindings": self.annotator_bindings,
            "gateway_acknowledgement": self.gateway_acknowledgement,
            "version": self.version,
            **self.authorship_dict(),
        }
