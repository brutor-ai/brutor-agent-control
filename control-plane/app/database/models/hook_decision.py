# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Decisions on in-process agent actions (migration `a015_runtime_hooks`).

With runtime hooks a host asks the platform before an action its agent
takes in process (a tool call, a model call, an input or an output), and
the platform answers with a verdict. Each answer is one row here, keyed by
the principal, the host's session and the step's sequence number: a host
that asks again for the same step (a retry) gets the decision already
made, never a second one.

An Enterprise-only table: the runtime hooks feature writes it, and no
Community module does. A Community start refuses a database where it holds a
row (`app/services/edition/guard.py`). The evidence of the action is its
`proxy_logs` row (`proxy_log_id`); there is no foreign key, because the two
are kept for different periods.
"""

from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import validates

from app.database import Base

#: Where in an agent's life an action is evaluated, in that order.
RUNTIME_HOOK_POINTS = (
    "agent_startup",
    "input",
    "pre_model_call",
    "post_model_call",
    "pre_tool_call",
    "post_tool_call",
    "output",
    "agent_shutdown",
)

#: The warnings a decision can carry: one list, the same names in the gateway
#: (`runtime_hooks::verdict::WARNINGS`) and the schema (`ck_hook_decisions_warnings`).
HOOK_WARNINGS = (
    "observe_only",
    "would_deny",
    "undeclared_host_tool",
    "implementation_mismatch",
    "pre_tool_call_missing",
    "executed_after_deny",
    "args_mismatch",
    "policy_audit",
    "policy_warn",
    "acs_escalation_plain_deny",
    "acs_evaluate_only_deny",
    "guardrail_redacted",
)
#: The warnings that are critical: the host ran a tool it was refused, or
#: with other arguments than the ones allowed.
CRITICAL_WARNINGS = ("executed_after_deny", "args_mismatch")

_WARNINGS_JSON = "[" + ",".join(f'"{w}"' for w in HOOK_WARNINGS) + "]"

_SHA256_HEX = frozenset("0123456789abcdef")

# The host's content hash (`tool_call.content_hash`), as the Agent Hooks
# context schema spells it; the revision spells the same CHECK.
CK_CONTENT_HASH = "content_hash IS NULL OR content_hash ~ '^sha256:[0-9a-f]{64}$'"


def _is_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _SHA256_HEX


class HookDecision(Base):
    """One decision on one in-process action."""

    __tablename__ = "hook_decisions"

    id = Column(String(64), primary_key=True, comment="Decision id (ULID)")
    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, comment="Owning tenant"
    )
    principal_ref = Column(String(512), nullable=False, comment="The principal the action was evaluated for")
    session_id = Column(String(255), nullable=False, comment="The host's session id")
    sequence = Column(BigInteger, nullable=False, comment="The step's sequence number in the host's session")
    request_hash = Column(String(64), nullable=False, comment="SHA-256 (hex) of the canonical request")
    root_task_id = Column(
        String(255), nullable=True, comment="The run; NULL for a refused evaluation that resolved none"
    )
    point = Column(String(32), nullable=False, comment="The hook point of the action")
    verdict = Column(JSONB, nullable=False, comment="The decision returned to the host")
    args_hash = Column(String(64), nullable=True, comment="SHA-256 (hex) of the action's arguments")
    content_hash = Column(
        String(71),
        nullable=True,
        comment="The host's own hash of the tool call's content (sha256:<hex>), as its context stated it",
    )
    proxy_log_id = Column(
        String(255),
        nullable=True,
        comment="The evidence row (proxy_logs.id); no foreign key, the two are kept for different periods",
    )
    warnings = Column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'"),
        comment="The warning codes of the decision",
    )
    critical = Column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
        comment="The decision found a critical host misbehaviour",
    )
    principal_held = Column(
        JSONB,
        nullable=True,
        comment="The principal this decision held: {principal_ref, held_at, restored_at, restored_by, reason}",
    )
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )

    __table_args__ = (
        UniqueConstraint("tenant_id", "principal_ref", "session_id", "sequence", name="uq_hook_decisions_key"),
        CheckConstraint("sequence >= 0", name="ck_hook_decisions_sequence"),
        CheckConstraint(
            "point IN ('agent_startup','input','pre_model_call','post_model_call',"
            "'pre_tool_call','post_tool_call','output','agent_shutdown')",
            name="ck_hook_decisions_point",
        ),
        CheckConstraint(
            "request_hash ~ '^[0-9a-f]{64}$' AND (args_hash IS NULL OR args_hash ~ '^[0-9a-f]{64}$')",
            name="ck_hook_decisions_hashes",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(CK_CONTENT_HASH, name="ck_hook_decisions_content_hash").ddl_if(dialect="postgresql"),
        CheckConstraint(
            f"jsonb_typeof(warnings) = 'array' AND warnings <@ '{_WARNINGS_JSON}'::jsonb",
            name="ck_hook_decisions_warnings",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "principal_held IS NULL OR (jsonb_typeof(principal_held) = 'object' "
            "AND principal_held ? 'principal_ref' AND principal_held ? 'held_at')",
            name="ck_hook_decisions_principal_held",
        ).ddl_if(dialect="postgresql"),
        Index("ix_hook_decisions_run", "tenant_id", "root_task_id", "created_at"),
        Index(
            "ix_hook_decisions_held",
            "tenant_id",
            "principal_ref",
            postgresql_where=text("principal_held IS NOT NULL AND principal_held->>'restored_at' IS NULL"),
        ),
        {"comment": "Decisions on in-process agent actions, one per step of a host's session"},
    )

    @validates("point")
    def _v_point(self, _key, value):
        if value not in RUNTIME_HOOK_POINTS:
            raise ValueError(f"Invalid point {value!r}; expected one of {list(RUNTIME_HOOK_POINTS)}")
        return value

    @validates("sequence")
    def _v_sequence(self, _key, value):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("sequence must be a non-negative integer")
        return value

    @validates("request_hash")
    def _v_request_hash(self, _key, value):
        if not _is_sha256_hex(value):
            raise ValueError("request_hash must be 64 lower-case hex characters")
        return value

    @validates("warnings")
    def _v_warnings(self, _key, value):
        if not isinstance(value, list) or any(w not in HOOK_WARNINGS for w in value):
            raise ValueError(f"warnings must be a list of {list(HOOK_WARNINGS)}")
        return value

    @validates("args_hash")
    def _v_args_hash(self, _key, value):
        if value is not None and not _is_sha256_hex(value):
            raise ValueError("args_hash must be 64 lower-case hex characters or None")
        return value

    @validates("content_hash")
    def _v_content_hash(self, _key, value):
        if value is not None and not (
            isinstance(value, str) and value.startswith("sha256:") and _is_sha256_hex(value[len("sha256:") :])
        ):
            raise ValueError("content_hash must be 'sha256:' and 64 lower-case hex characters, or None")
        return value

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "principal_ref": self.principal_ref,
            "session_id": self.session_id,
            "sequence": self.sequence,
            "request_hash": self.request_hash,
            "root_task_id": self.root_task_id,
            "point": self.point,
            "verdict": self.verdict,
            "warnings": list(self.warnings or []),
            "critical": bool(self.critical),
            "principal_held": self.principal_held,
            "args_hash": self.args_hash,
            "content_hash": self.content_hash,
            "proxy_log_id": self.proxy_log_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
