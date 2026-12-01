# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Argument Policy Database Model

AST-aware argument policies for tool/skill invocations. Where a
guardrail asks "does this *text* contain something bad", an
argument policy asks "does this *structured argument* do
something bad" — e.g. is the SQL a write, is the URL a private
IP, is the shell command outside the allowlist.

Defined once under Governance, assigned many-to-many to
Resource Groups (same pattern as guardrails, LLM models, MCP
servers, skills).

The runtime evaluator lives in the Rust proxy
(`services/argument_policy/`); this module is the control-plane
shape only.
"""

from sqlalchemy import (
    text,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Table,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship, validates
from sqlalchemy.sql import func

from app.composition.edition import schema_values_check
from app.composition.hooks import ARGUMENT_POLICY_SURFACES, vocabulary
from app.database import Base
from app.services.policy_revisions import CK_REVISION
from app.services.mcp_targets import POLICY_TARGET_CHECK


# Surfaces — keep in sync with the analyzer wires in
# brutor-gateway-core (llm_governance.rs, routes/mcp.rs, routes/skills.rs)
# and the CHECK constraint `ck_argument_policies_surface` below.
SURFACE_LLM_TOOL_CALLS = "llm_output_tool_calls"
SURFACE_MCP_INPUT = "mcp_input"
SURFACE_SKILL_INPUT = "skill_input"
ALLOWED_SURFACES = (
    SURFACE_LLM_TOOL_CALLS,
    SURFACE_MCP_INPUT,
    SURFACE_SKILL_INPUT,
)

# Analyzers — registry of parsers shipped with the proxy.
ANALYZER_SQL = "sql"
ANALYZER_URL = "url"
ANALYZER_SHELL = "shell"
ANALYZER_PATH = "path"
ANALYZER_JSON = "json"
ALLOWED_ANALYZERS = (
    ANALYZER_SQL,
    ANALYZER_URL,
    ANALYZER_SHELL,
    ANALYZER_PATH,
    ANALYZER_JSON,
)

#: How hard a tripped rule bites.
#:
#: `approval_required` is the band between the other two:
#: the call is neither allowed nor refused, it is held for a human through
#: the existing approval queue. Without it a threshold policy has
#: to be a hard block, which kills the agent above the threshold rather than
#: supervising it.
#:
#: Mirrored by the Rust `Severity` enum in
#: `services/argument_policy/policy.rs` and by the CHECK constraint widened
#: in migration `a175_arg_policy_approval`. All three must agree.
SEVERITY_DENY = "deny"
SEVERITY_APPROVAL_REQUIRED = "approval_required"
SEVERITY_WARN = "warn"

ALLOWED_SEVERITIES = (SEVERITY_DENY, SEVERITY_APPROVAL_REQUIRED, SEVERITY_WARN)


# =============================================================================
# Many-to-many join (mirrors resource_group_guardrails)
# =============================================================================

resource_group_argument_policies = Table(
    "resource_group_argument_policies",
    Base.metadata,
    Column(
        "resource_group_id",
        String(255),
        ForeignKey("resource_groups.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "argument_policy_id",
        String(255),
        ForeignKey("argument_policies.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "created_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    ),
    # Reverse-lookup by policy, the same index the migration creates.
    Index("ix_rg_argpolicies_policy", "argument_policy_id"),
    comment="Associates argument policies with resource groups",
)


#: A skill name or a glob of one: the characters of a skill name and the two
#: wildcards (the gateway's `run_policy::scoped::skill_glob_ok`).
DURING_SKILL_PATTERN = r"^[a-z0-9*?-]{1,128}$"
DURING_SKILL_CHECK = f"during_skill IS NULL OR during_skill ~ '{DURING_SKILL_PATTERN}'"


class ArgumentPolicy(Base):
    """Single source of truth for one AST-aware argument policy."""

    __tablename__ = "argument_policies"

    id = Column(String(255), primary_key=True)

    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )

    name = Column(String(255), nullable=False)
    description = Column(String(1024), nullable=True)

    surface = Column(String(64), nullable=False)
    target = Column(String(255), nullable=False)
    argument_key = Column(String(255), nullable=False)

    analyzer = Column(String(32), nullable=False)
    analyzer_config = Column(JSONB, nullable=True)

    rules = Column(JSONB, nullable=False, default=list, server_default="[]")

    enabled = Column(Boolean, nullable=False, default=True, server_default=text("true"))
    # VARCHAR(32), not 16: `approval_required` is seventeen characters.
    # Mirrors migration `a175_arg_policy_approval` — an ORM narrower than the column silently
    # truncates on some drivers and errors on others.
    severity = Column(String(32), nullable=False, default="deny", server_default="deny")
    # The row's revision: 1 when created, one more on every write
    # (`version_id_col` below; `app/services/policy_revisions.py`). The
    # gateway names it beside the id in every decision the policy judged.
    revision = Column(Integer, nullable=False, default=1, server_default=text("1"))
    # A skill name, or a glob of one (`*`, `?`): when set, the policy applies
    # only while an activation of a skill it names scopes the call (the
    # gateway's `run_policy::scoped`); NULL: a baseline policy, applied
    # always.
    during_skill = Column(String(255), nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    groups = relationship(
        "ResourceGroup",
        secondary=resource_group_argument_policies,
        back_populates="argument_policies",
        lazy="selectin",
    )

    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_argument_policies_tenant_name"),
        # The Community surfaces and the ones only an Enterprise feature
        # writes (`app/composition/edition.py`).
        CheckConstraint(
            schema_values_check("surface", ALLOWED_SURFACES, "argument_policies.surface"),
            name="ck_argument_policies_surface",
        ),
        CheckConstraint(
            "analyzer IN ('sql','url','shell','path','json')",
            name="ck_argument_policies_analyzer",
        ),
        # Must mirror migration `a175_arg_policy_approval` exactly. `create_all` builds fresh
        # installs from these constraints while upgrades come from the
        # migration, so a mismatch produces two different schemas for the
        # same release — and the core's test fixture, dumped from a
        # create_all database, would then disagree with production.
        CheckConstraint(
            "severity IN ('deny','warn','approval_required')",
            name="ck_argument_policies_severity",
        ),
        Index(
            "ix_argument_policies_tenant_surface",
            "tenant_id",
            "surface",
        ),
        CheckConstraint(CK_REVISION, name="ck_argument_policies_revision"),
        CheckConstraint(
            DURING_SKILL_CHECK,
            name="ck_argument_policies_during_skill",
        ).ddl_if(dialect="postgresql"),
        # An `mcp_input` policy names the server whose tool it judges
        # (`app/services/mcp_targets.py`; migration `mct1_mcp_server_targets`).
        CheckConstraint(POLICY_TARGET_CHECK, name="ck_argument_policies_mcp_target").ddl_if(
            dialect="postgresql"
        ),
    )
    __mapper_args__ = {"version_id_col": revision}

    @validates("surface")
    def _v_surface(self, _key, value):
        # The Community surfaces and the ones a composed feature registered:
        # the feature writes its own through the model.
        accepted = vocabulary(ARGUMENT_POLICY_SURFACES).all
        if value not in accepted:
            raise ValueError(f"Invalid surface {value!r}; expected one of {list(accepted)}")
        return value

    def to_dict(self) -> dict:
        # Materialise the relationship once — both `group_ids` (used by
        # CLI / GitOps consumers) and `groups` (used by the admin UI's
        # GroupTreeDisplay component) read from the same list so they
        # never drift.
        groups = list(self.groups or [])
        out = {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "description": self.description,
            "surface": self.surface,
            "target": self.target,
            "argument_key": self.argument_key,
            "analyzer": self.analyzer,
            "analyzer_config": self.analyzer_config,
            "rules": self.rules,
            "enabled": self.enabled,
            "severity": self.severity,
            "revision": self.revision,
            "group_ids": [g.id for g in groups],
            "groups": [
                {
                    "id": g.id,
                    "name": g.name,
                    "display_name": getattr(g, "display_name", None),
                    "parent_group_id": getattr(g, "parent_group_id", None),
                    "is_active": getattr(g, "is_active", None),
                }
                for g in groups
            ],
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
        # Only a skill-scoped policy names its skill: a baseline policy's
        # content (and so its contract fingerprint) is what it always was.
        if self.during_skill is not None:
            out["during_skill"] = self.during_skill
        return out

    def __repr__(self) -> str:
        return (
            f"<ArgumentPolicy(id={self.id!r}, tenant={self.tenant_id!r}, "
            f"name={self.name!r}, surface={self.surface!r}, "
            f"analyzer={self.analyzer!r}, target={self.target!r})>"
        )
