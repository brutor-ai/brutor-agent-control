# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Replay

**Your audit log is an eval dataset.** Brutor records every governed step
as a byproduct of enforcing policy on it, so a suite of recorded runs costs
nothing to gather and needs no extra instrumentation.

## What replay is, and what it is not

Replay re-decides every recorded step's **authorization decision** under the
contract a run names (`AISystemReplayRun.contract_id`) and diffs those
verdicts against what actually happened. It evaluates that contract's frozen
closure, never the AI System's configuration as it stands when the run
executes: the gate asks whether the contract being promoted governs this
traffic differently, and only that contract can answer it.

It sends nothing: no model, MCP server, agent or skill is called and no
token is spent, so a replay is deterministic and costs nothing. It does not
run the agent (the loop that decides what to call next lives in the
customer's process), does not judge answer quality, and does not evaluate
content guardrails, whose verdict depends on running the check. The Core
Gateway executes runs (`services/replay/`); its executor's module
documentation is the full statement.

It diffs **authorization, not truth**. A changed verdict is a prompt to
look, never a correctness eval, and the UI must not imply otherwise.

## The verdicts

Defined once, in the Core Gateway (`services/replay/diff.rs`), published as
`core-gateway/tests/fixtures/replay_verdicts.json`, and mirrored here and in
the Admin Console; `test_ai_system_replay_contract.py` holds this side to the
fixture.

## Cases that are not evaluated

`side_effect_policy` is kept on every case. Nothing is dispatched whatever it
says, so `mock` (the default) and `sandbox` evaluate the case the same way;
`skip_case` excludes it from the run and from the pass rate.

An operator can mark a suite `replayable = false`, with a stated reason, when
its recorded steps are not evidence for the system. The lifecycle gate then
reports "not replayable" rather than passing: an un-runnable suite that
reads as a pass is worse than no suite.

## A case is a copy of production data, and never outlives its source

A case copies the root request (`recorded_request`) and the run's facts
(`recorded_trajectory`), and a replay of it reads the run's recorded steps
from `proxy_logs`. So each copy is governed by the window of what it copies
(`app/services/replay_data.py`):

* the request body goes when the source request's body would
  (`body_days`), and the case stays replayable without it;
* the case goes when its source run (`run_days`) or any of its recorded
  steps (`log_days`, or a manual log cleanup) is deleted;
* the case goes when its subject is erased (`app/services/data_erasure.py`),
  matched by the subject keys stored on the case at freeze time
  (`subject_*`), so an erasure reaches it whatever has been pruned since.

A removed case takes the step detail of its results with it, in every stored
run (`case_results`: the verdict stays, so the run's counts still add up),
and marks its suite **stale**: the lifecycle gate refuses a stale suite
until an operator rebuilds it or accepts the smaller suite, and then counts
only a run that started after the acceptance. A suite that silently lost
cases would otherwise gate on less evidence than it claims.

## A preview is a draft contract, and nothing else reads it

`AISystemChangePreview` holds a closure built from the current
configuration plus a change an administrator has drafted and not applied
(`app/services/ai_system_change_preview.py`). It is never a contract
version: it cannot be approved, promoted or made active, and the gateway's
live decisions never read it (only the replay contract loader names its
table, `core-gateway/tests/replay_guard.rs`). A replay run names either a
contract or a preview side (`base`: the configuration as it stood when the
preview was built; `draft`: with the change), never both, and the lifecycle
gate counts only runs of a contract.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Float,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import validates

from app.database import Base

# ---------------------------------------------------------------------------
# Vocabularies (plain VARCHAR + @validates)
# ---------------------------------------------------------------------------

SAMPLING_STRATIFIED = "stratified"
SAMPLING_RECENT = "recent"
SAMPLING_MANUAL = "manual"
SAMPLING_STRATEGIES = frozenset({SAMPLING_STRATIFIED, SAMPLING_RECENT, SAMPLING_MANUAL})

#: The default, and the only one that produces a suite worth gating on.
#: "The last 50 runs" encodes whatever the system happened to be doing on
#: Tuesday and systematically misses the tails — the exhausted runs, the rare
#: tool paths, the long trajectories — which are exactly the cases a config
#: change breaks.
DEFAULT_SAMPLING_STRATEGY = SAMPLING_STRATIFIED

SIDE_EFFECT_MOCK = "mock"        # evaluated (nothing is dispatched)
SIDE_EFFECT_SANDBOX = "sandbox"  # evaluated (nothing is dispatched)
SIDE_EFFECT_SKIP = "skip_case"   # excluded from the run and the pass rate
SIDE_EFFECT_POLICIES = frozenset({SIDE_EFFECT_MOCK, SIDE_EFFECT_SANDBOX, SIDE_EFFECT_SKIP})

#: The default for a new case. See "Cases that are not evaluated" above.
DEFAULT_SIDE_EFFECT_POLICY = SIDE_EFFECT_MOCK

CRITICALITY_NORMAL = "normal"
CRITICALITY_CRITICAL = "critical"
CRITICALITIES = frozenset({CRITICALITY_NORMAL, CRITICALITY_CRITICAL})

# Per-case verdicts. Ordered worst-last so a suite summary can report the
# most serious outcome without a lookup table.
VERDICT_MATCHED = "matched"
VERDICT_POLICY_CHANGED = "policy_changed"    # a governance decision differs
VERDICT_OUTCOME_CHANGED = "outcome_changed"  # different terminal state
VERDICT_FAILED = "failed"                    # the replay itself could not run
VERDICT_SKIPPED = "skipped"                  # side_effect_policy = skip_case

VERDICTS = frozenset({
    VERDICT_MATCHED,
    VERDICT_POLICY_CHANGED,
    VERDICT_OUTCOME_CHANGED,
    VERDICT_FAILED,
    VERDICT_SKIPPED,
})

#: The verdict that counts as a pass: the contract decides every recorded step
#: as it was decided, and the run ends the same way.
PASSING_VERDICTS = frozenset({VERDICT_MATCHED})

REPLAY_RUNNING = "running"
REPLAY_COMPLETED = "completed"
REPLAY_FAILED = "failed"
REPLAY_CANCELLED = "cancelled"
REPLAY_STATUSES = frozenset({
    REPLAY_RUNNING, REPLAY_COMPLETED, REPLAY_FAILED, REPLAY_CANCELLED,
})

TRIGGER_MANUAL = "manual"
TRIGGER_PROMOTION_GATE = "promotion_gate"
TRIGGER_DRIFT_RESPONSE = "drift_response"
TRIGGER_SCHEDULED = "scheduled"
REPLAY_TRIGGERS = frozenset({
    TRIGGER_MANUAL, TRIGGER_PROMOTION_GATE, TRIGGER_DRIFT_RESPONSE, TRIGGER_SCHEDULED,
})

#: Why a case was removed (`case_results[].removed`, `AISystemReplaySuite.stale_reason`).
CASE_REMOVED_ERASURE = "erasure"
CASE_REMOVED_RETENTION = "retention"
CASE_REMOVAL_REASONS = frozenset({CASE_REMOVED_ERASURE, CASE_REMOVED_RETENTION})

#: The two closures of a preview a run can evaluate.
PREVIEW_SIDE_BASE = "base"
PREVIEW_SIDE_DRAFT = "draft"
PREVIEW_SIDES = frozenset({PREVIEW_SIDE_BASE, PREVIEW_SIDE_DRAFT})

#: How long a preview may be replayed or applied. Seven days covers a review
#: round with the approver; past it the configuration it was built on has
#: usually moved, and the preview is deleted with its runs.
PREVIEW_TTL_DAYS = 7

#: Default pass rate for the `approved → active` gate.
DEFAULT_PASS_THRESHOLD = 0.9

#: How many cases a stratified sample aims for. Small enough to run in
#: minutes, large enough that one flaky case does not move the pass rate
#: past the threshold on its own.
DEFAULT_TARGET_CASE_COUNT = 30


class AISystemReplaySuite(Base):
    """A frozen set of recorded production runs to replay a change against."""

    __tablename__ = "ai_system_replay_suites"

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(255), nullable=False, index=True)
    ai_system_id = Column(String(255), nullable=False, index=True)

    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)

    pass_threshold = Column(
        Float,
        nullable=False,
        default=DEFAULT_PASS_THRESHOLD,
        server_default=str(DEFAULT_PASS_THRESHOLD),
        comment=(
            "Fraction of cases that must pass for the promotion gate. "
            "Critical cases are additionally all-or-nothing on outcome."
        ),
    )

    sampling_strategy = Column(
        String(16),
        nullable=False,
        default=DEFAULT_SAMPLING_STRATEGY,
        server_default=DEFAULT_SAMPLING_STRATEGY,
    )

    target_case_count = Column(
        Integer,
        nullable=False,
        default=DEFAULT_TARGET_CASE_COUNT,
        server_default=str(DEFAULT_TARGET_CASE_COUNT),
    )

    replayable = Column(
        Boolean,
        nullable=False,
        default=True,
        server_default="true",
        comment=(
            "False when the operator states the recorded steps are not "
            "evidence for this system (with not_replayable_reason). The gate "
            "reports 'not replayable' "
            "rather than passing: an un-runnable suite that reads as a pass is "
            "worse than no suite."
        ),
    )
    not_replayable_reason = Column(Text, nullable=True)

    enabled = Column(Boolean, nullable=False, default=True, server_default="true")

    cases_removed = Column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
        comment=(
            "Cases removed since the suite was built, because their subject was "
            "erased or their source data reached its retention window."
        ),
    )
    stale_since = Column(
        DateTime(timezone=True),
        nullable=True,
        comment=(
            "Set when a case is removed. The lifecycle gate refuses a stale suite "
            "until it is rebuilt or the smaller suite is accepted."
        ),
    )
    stale_reason = Column(Text, nullable=True)
    case_set_accepted_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment=(
            "When an operator accepted the suite without its removed cases. The "
            "gate counts only a run that started after it."
        ),
    )
    case_set_accepted_by = Column(String(255), nullable=True)

    created_by = Column(String(255), nullable=True)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    __table_args__ = (
        ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        ForeignKeyConstraint(
            ["ai_system_id"], ["resource_groups.id"], ondelete="CASCADE"
        ),
        UniqueConstraint(
            "tenant_id", "ai_system_id", "name", name="uq_replay_suites_name"
        ),
        Index("ix_replay_suites_system", "tenant_id", "ai_system_id", "enabled"),
        {
            "comment": (
                "A frozen set of recorded production runs "
                "used to diff a candidate contract against known behaviour."
            )
        },
    )

    @validates("sampling_strategy")
    def _v_sampling(self, _k: str, v: str) -> str:
        if v not in SAMPLING_STRATEGIES:
            raise ValueError(
                f"sampling_strategy must be one of {sorted(SAMPLING_STRATEGIES)}, got {v!r}"
            )
        return v

    @validates("pass_threshold")
    def _v_threshold(self, _k: str, v: float) -> float:
        if v is None or not (0.0 <= float(v) <= 1.0):
            raise ValueError(f"pass_threshold must be between 0 and 1, got {v!r}")
        return v

    @property
    def is_usable(self) -> bool:
        """Whether this suite can gate anything."""
        return bool(self.enabled) and bool(self.replayable)

    @property
    def is_stale(self) -> bool:
        """Whether cases were removed and nobody has accepted the smaller suite."""
        return self.stale_since is not None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "ai_system_id": self.ai_system_id,
            "name": self.name,
            "description": self.description,
            "pass_threshold": self.pass_threshold,
            "sampling_strategy": self.sampling_strategy,
            "target_case_count": self.target_case_count,
            "replayable": self.replayable,
            "not_replayable_reason": self.not_replayable_reason,
            "enabled": self.enabled,
            "is_usable": self.is_usable,
            "cases_removed": self.cases_removed,
            "stale_since": self.stale_since.isoformat() if self.stale_since else None,
            "stale_reason": self.stale_reason,
            "case_set_accepted_at": (
                self.case_set_accepted_at.isoformat() if self.case_set_accepted_at else None
            ),
            "case_set_accepted_by": self.case_set_accepted_by,
            "created_by": self.created_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class AISystemReplayCase(Base):
    """One recorded run, frozen so a change can be diffed against it."""

    __tablename__ = "ai_system_replay_cases"

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(255), nullable=False, index=True)
    suite_id = Column(String(64), nullable=False, index=True)

    source_run_id = Column(
        String(64),
        nullable=True,
        comment=(
            "The run this case was frozen from. Retention removes the case with "
            "its run (app/services/replay_data.py); SET NULL only keeps a "
            "deletion by any other path from failing."
        ),
    )
    source_root_task_id = Column(String(255), nullable=True)

    recorded_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        comment=(
            "When the source request was made: the body window (body_days) of "
            "the copied request runs from here."
        ),
    )

    recorded_request = Column(
        JSONB,
        nullable=False,
        comment=(
            "The root request: method, endpoint and body, as sent. The body is "
            "removed when the source request's body would be (body_days)."
        ),
    )
    request_body_pruned_at = Column(DateTime(timezone=True), nullable=True)

    # Who the copied request was made by, as the source request's log row
    # named them, so a data subject erasure reaches the case whatever has
    # been pruned since. Pseudonymous keys only: the email is stored as its
    # SHA-256, never in the clear.
    subject_gateway_user_id = Column(String(255), nullable=True)
    subject_idp_user_id = Column(String(255), nullable=True)
    subject_id = Column(String(255), nullable=True)
    subject_email_sha256 = Column(String(64), nullable=True)
    recorded_trajectory = Column(
        JSONB,
        nullable=False,
        comment=(
            "What a replay diffs against: the terminal state and the counts "
            "of policy denials and approval requests (the run's other "
            "recorded facts ride along)."
        ),
    )

    # Denormalized for the diff and for coverage reporting without parsing
    # the trajectory blob.
    recorded_terminal_state = Column(String(32), nullable=True)
    recorded_action_count = Column(Integer, nullable=True)
    recorded_tool_signature = Column(String(512), nullable=True)

    stratum = Column(
        String(64),
        nullable=True,
        comment=(
            "Which sampling bucket this case came from, e.g. "
            "'terminal:exhausted' or 'steps:d9'. Recorded so suite coverage "
            "is inspectable — a suite that turns out to be 30 happy-path "
            "cases gates nothing, and without this nobody would notice."
        ),
    )

    side_effect_policy = Column(
        String(16),
        nullable=False,
        default=DEFAULT_SIDE_EFFECT_POLICY,
        server_default=DEFAULT_SIDE_EFFECT_POLICY,
    )
    criticality = Column(
        String(16),
        nullable=False,
        default=CRITICALITY_NORMAL,
        server_default=CRITICALITY_NORMAL,
    )
    enabled = Column(Boolean, nullable=False, default=True, server_default="true")

    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    __table_args__ = (
        ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        ForeignKeyConstraint(
            ["suite_id"], ["ai_system_replay_suites.id"], ondelete="CASCADE"
        ),
        ForeignKeyConstraint(
            ["source_run_id"], ["ai_system_runs.id"], ondelete="SET NULL"
        ),
        Index("ix_replay_cases_suite", "tenant_id", "suite_id", "enabled"),
        {
            "comment": (
                "One frozen production run, with the "
                "trajectory a replay is diffed against."
            )
        },
    )

    @validates("side_effect_policy")
    def _v_side_effect(self, _k: str, v: str) -> str:
        if v not in SIDE_EFFECT_POLICIES:
            raise ValueError(
                f"side_effect_policy must be one of {sorted(SIDE_EFFECT_POLICIES)}, got {v!r}"
            )
        return v

    @validates("criticality")
    def _v_criticality(self, _k: str, v: str) -> str:
        if v not in CRITICALITIES:
            raise ValueError(
                f"criticality must be one of {sorted(CRITICALITIES)}, got {v!r}"
            )
        return v

    @property
    def is_critical(self) -> bool:
        return self.criticality == CRITICALITY_CRITICAL

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "suite_id": self.suite_id,
            "source_run_id": self.source_run_id,
            "source_root_task_id": self.source_root_task_id,
            "recorded_at": self.recorded_at.isoformat() if self.recorded_at else None,
            "recorded_request": self.recorded_request,
            "request_body_pruned_at": (
                self.request_body_pruned_at.isoformat() if self.request_body_pruned_at else None
            ),
            "recorded_trajectory": self.recorded_trajectory,
            "recorded_terminal_state": self.recorded_terminal_state,
            "recorded_action_count": self.recorded_action_count,
            "recorded_tool_signature": self.recorded_tool_signature,
            "stratum": self.stratum,
            "side_effect_policy": self.side_effect_policy,
            "criticality": self.criticality,
            "is_critical": self.is_critical,
            "enabled": self.enabled,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class AISystemReplayRun(Base):
    """One execution of a suite against the contract it names."""

    __tablename__ = "ai_system_replay_runs"

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(255), nullable=False, index=True)
    suite_id = Column(String(64), nullable=False, index=True)
    ai_system_id = Column(String(255), nullable=False, index=True)

    contract_id = Column(
        String(64),
        nullable=True,
        comment=(
            "The contract this run evaluates: every recorded step is re-decided "
            "under its frozen closure, never the live configuration. The "
            "lifecycle gate counts only runs of the contract being promoted. "
            "NULL exactly when the run evaluates a preview."
        ),
    )
    preview_id = Column(
        String(64),
        nullable=True,
        comment=(
            "The change preview this run evaluates, instead of a contract. "
            "Never counted by the lifecycle gate."
        ),
    )
    preview_side = Column(
        String(8),
        nullable=True,
        comment=(
            "Which closure of the preview: 'base' (the configuration the "
            "preview was built on) or 'draft' (with the change)."
        ),
    )

    status = Column(
        String(16), nullable=False, default=REPLAY_RUNNING,
        server_default=REPLAY_RUNNING,
    )
    triggered_by = Column(
        String(24), nullable=False, default=TRIGGER_MANUAL,
        server_default=TRIGGER_MANUAL,
    )
    triggered_by_actor = Column(String(255), nullable=True)

    started_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    finished_at = Column(DateTime(timezone=True), nullable=True)

    total_cases = Column(Integer, nullable=False, default=0, server_default="0")
    matched = Column(Integer, nullable=False, default=0, server_default="0")
    policy_changed = Column(Integer, nullable=False, default=0, server_default="0")
    outcome_changed = Column(Integer, nullable=False, default=0, server_default="0")
    failed = Column(Integer, nullable=False, default=0, server_default="0")
    skipped = Column(Integer, nullable=False, default=0, server_default="0")

    pass_rate = Column(Float, nullable=True)
    critical_outcome_changed = Column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
        comment=(
            "Outcome changes on cases marked critical. The gate requires zero "
            "of these regardless of pass rate — a suite of 200 cases would "
            "otherwise let one broken refund path through on the arithmetic."
        ),
    )

    case_results = Column(
        JSONB,
        nullable=True,
        comment=(
            "Per-case verdicts with the diff that produced them. JSONB rather "
            "than a fourth table: a run has tens of cases, not millions, and "
            "the results are read as a set or not at all."
        ),
    )
    error_message = Column(Text, nullable=True)

    __table_args__ = (
        ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        ForeignKeyConstraint(
            ["suite_id"], ["ai_system_replay_suites.id"], ondelete="CASCADE"
        ),
        ForeignKeyConstraint(
            ["ai_system_id"], ["resource_groups.id"], ondelete="CASCADE"
        ),
        # A run is evidence about one contract; it means nothing without it.
        ForeignKeyConstraint(
            ["contract_id"], ["ai_system_contracts.id"], ondelete="CASCADE"
        ),
        ForeignKeyConstraint(
            ["preview_id"], ["ai_system_change_previews.id"], ondelete="CASCADE"
        ),
        # A run evaluates exactly one closure: a contract's, or one side of
        # a preview's.
        CheckConstraint(
            "(contract_id IS NOT NULL AND preview_id IS NULL AND preview_side IS NULL)"
            " OR (contract_id IS NULL AND preview_id IS NOT NULL"
            " AND preview_side IS NOT NULL AND preview_side IN ('base', 'draft'))",
            name="ck_replay_runs_one_closure",
        ),
        Index("ix_replay_runs_suite", "tenant_id", "suite_id", "started_at"),
        Index("ix_replay_runs_preview", "tenant_id", "preview_id", "started_at"),
        Index("ix_replay_runs_contract", "tenant_id", "contract_id", "started_at"),
        Index("ix_replay_runs_system", "tenant_id", "ai_system_id", "started_at"),
        {
            "comment": (
                "One execution of a replay suite against the "
                "contract it names."
            )
        },
    )

    @validates("status")
    def _v_status(self, _k: str, v: str) -> str:
        if v not in REPLAY_STATUSES:
            raise ValueError(
                f"status must be one of {sorted(REPLAY_STATUSES)}, got {v!r}"
            )
        return v

    @validates("triggered_by")
    def _v_trigger(self, _k: str, v: str) -> str:
        if v not in REPLAY_TRIGGERS:
            raise ValueError(
                f"triggered_by must be one of {sorted(REPLAY_TRIGGERS)}, got {v!r}"
            )
        return v

    @property
    def is_finished(self) -> bool:
        return self.status in (REPLAY_COMPLETED, REPLAY_FAILED, REPLAY_CANCELLED)

    def passes(self, threshold: float) -> bool:
        """Whether this run satisfies the promotion gate.

        Two independent conditions, because an aggregate alone is not
        enough: a 200-case suite at 95% has ten failures, and if one of them
        is the refund path the arithmetic should not wave it through.
        """
        if self.status != REPLAY_COMPLETED:
            return False
        if self.critical_outcome_changed:
            return False
        if self.pass_rate is None:
            # Nothing was scored — every case was skipped, or the suite was
            # empty. That is not a pass at *any* threshold, including zero:
            # `(pass_rate or 0.0) >= 0.0` would quietly wave through a suite
            # that demonstrated nothing at all.
            return False
        return self.pass_rate >= threshold

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "suite_id": self.suite_id,
            "ai_system_id": self.ai_system_id,
            "contract_id": self.contract_id,
            "preview_id": self.preview_id,
            "preview_side": self.preview_side,
            "status": self.status,
            "triggered_by": self.triggered_by,
            "triggered_by_actor": self.triggered_by_actor,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "total_cases": self.total_cases,
            "matched": self.matched,
            "policy_changed": self.policy_changed,
            "outcome_changed": self.outcome_changed,
            "failed": self.failed,
            "skipped": self.skipped,
            "pass_rate": self.pass_rate,
            "critical_outcome_changed": self.critical_outcome_changed,
            "case_results": self.case_results,
            "error_message": self.error_message,
            "is_finished": self.is_finished,
        }


class AISystemChangePreview(Base):
    """A configuration change drafted and not applied, as a draft contract.

    Holds the closure the AI System has now (`base_closure`) and the closure
    it would have with the change (`draft_closure`), each built by the one
    closure resolver. Never a contract version: it has no version number and
    nothing approves, promotes or activates it, and the gateway's live
    decisions never read it.
    """

    __tablename__ = "ai_system_change_previews"

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(255), nullable=False, index=True)
    ai_system_id = Column(String(255), nullable=False, index=True)

    note = Column(Text, nullable=True)
    changes = Column(
        JSONB,
        nullable=False,
        comment="The drafted change: the typed operations, as validated.",
    )

    base_closure = Column(JSONB, nullable=False)
    base_hash = Column(
        String(80),
        nullable=False,
        comment=(
            "The live closure's hash when the preview was built. A preview whose "
            "base no longer matches the live configuration is stale: it cannot "
            "be replayed or applied, only rebuilt."
        ),
    )
    draft_closure = Column(JSONB, nullable=False)
    draft_hash = Column(String(80), nullable=False)
    diff_summary = Column(
        JSONB,
        nullable=True,
        comment="The contract diff from base to draft: what the change widens and narrows.",
    )

    created_by = Column(String(255), nullable=True)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    expires_at = Column(DateTime(timezone=True), nullable=False)
    applied_at = Column(DateTime(timezone=True), nullable=True)
    applied_by = Column(String(255), nullable=True)

    __table_args__ = (
        ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        ForeignKeyConstraint(
            ["ai_system_id"], ["resource_groups.id"], ondelete="CASCADE"
        ),
        CheckConstraint("expires_at > created_at", name="ck_change_previews_expiry"),
        Index("ix_change_previews_system", "tenant_id", "ai_system_id", "created_at"),
        Index("ix_change_previews_expiry", "expires_at"),
        {
            "comment": (
                "A drafted, unapplied configuration change as a draft contract: "
                "replayed, never active, never promotable, never read live."
            )
        },
    )

    @property
    def is_applied(self) -> bool:
        return self.applied_at is not None


def summarize(verdicts: List[str], criticals: Optional[List[bool]] = None) -> Dict[str, Any]:
    """Roll per-case verdicts into the counters a run stores.

    Pure, so the arithmetic that a promotion gate depends on is arguable
    against a table of numbers rather than only observable by running a
    replay.

    `skipped` cases are excluded from the pass rate entirely. Counting them
    as passes would let a suite whose every case was skipped report 100%,
    and counting them as failures would punish an operator for marking an
    unsafe case unsafe.
    """
    criticals = criticals or [False] * len(verdicts)
    counts = {v: 0 for v in VERDICTS}
    critical_outcome_changed = 0

    for verdict, is_critical in zip(verdicts, criticals):
        counts[verdict] = counts.get(verdict, 0) + 1
        if is_critical and verdict == VERDICT_OUTCOME_CHANGED:
            critical_outcome_changed += 1

    scored = len(verdicts) - counts[VERDICT_SKIPPED]
    passed = counts[VERDICT_MATCHED]

    return {
        "total_cases": len(verdicts),
        "matched": counts[VERDICT_MATCHED],
        "policy_changed": counts[VERDICT_POLICY_CHANGED],
        "outcome_changed": counts[VERDICT_OUTCOME_CHANGED],
        "failed": counts[VERDICT_FAILED],
        "skipped": counts[VERDICT_SKIPPED],
        # None, not 0.0, when nothing was scored: a confident 0% derived from
        # no evidence would read as a correctness verdict.
        "pass_rate": (passed / scored) if scored else None,
        "critical_outcome_changed": critical_outcome_changed,
    }
