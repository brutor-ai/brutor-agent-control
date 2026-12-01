# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Service signals (separately registered means separately assured)

A shared service is called inside other systems' runs and roots none of its
own. "It has no runs" is a fact about the ledger, never a verdict: its
signals are computed from its **segments** — the per-system slices the core
run ledger cuts from every run it serves — over the same windows and
minimums as a root system's signals are computed from runs.

`signal_context` decides the basis for one system, and every surface that
shows a signal reads it (the scorer and the health endpoint), so the basis a
number was computed on and the basis a panel says it was computed on cannot
disagree:

  * `runs`     — the system roots runs in the window (a root, or a system
                 that is both root and service: its own runs are the work it
                 is accountable for starting);
  * `segments` — no own runs in the window, but it served calls.

On the `segments` basis:

| signal | from |
|---|---|
| liveness | responsiveness when called (`ai_system_liveness_state`, unchanged) |
| behaviour | ready `basis='segments'` baselines, open drift on them |
| reliability | answered calls with a conforming outcome / served calls, and 1 − tool error rate |
| cost | the `cost_per_run` segment baseline (per served call) vs its open cost drift |
| conformance | models used in its segments vs grants; callers vs `intended_client_systems` |
| oversight | its approval holds — **not applicable** (never 0 %) when it raised none |

## Reliability — THE classification of a served call

A served call's outcome is classified by `ai_system_down_rule.
classify_segment_outcome`, the same function liveness, dependency health
and the connection line read:

  * **answered** (`answered`, `rejected`) — a success: a service that
    declines a task has answered it;
  * **unanswered** (`failed`, `timed_out`) — a failure;
  * **blocked** — the gateway refused the call (stored as
    `failed` + `blocked_by_policy`, read back as the refusal token by
    `segment_call_outcome`): EXCLUDED from the reliability denominator — the
    service never saw it, which says nothing about the service;
  * **deviated** — answered, but with an outcome the
    service's own contract does not declare (`outcome_conformance`
    `undeclared` / `unreported`): it answered (liveness) but did not do
    what it was approved to do, so it counts against reliability exactly as
    a deviating run does. A segment the core did not judge (conformance
    NULL) is read as answered.

`success_rate = (answered-class − deviated) / (served − blocked)`; None when
every call was blocked (no evidence). `rejected` and `blocked` stay visible in
`outcome_mix`, `rejected_calls` and `blocked_calls`; `deviated_calls` and
`error_causes` are disclosed beside them.

## The basis a delegate gave for its outcomes (`delegate_basis_facts`)

A delegate whose catalogue asks for a basis (what the outcome rests on) is
judged on each served call the gateway re-judged at finalize: its served
segments entered by A2A, judged, whose declared outcome's contract has a
`basis`. A deviation is a basis `missing` or `invalid`; an `invalid` whose
problem is `record_key_unavailable` is the gateway's fault, not the
delegate's, and is left out of the measure (it is still counted as a
deviation for the report). The share feeds the opt-in `delegate_basis`
signal and, when the system's `delegate_basis_health` is on, the served-call
reliability: a basis-deviating answered call counts as unsuccessful. Off, the
reliability never reads the basis.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Integer,
    MetaData,
    String,
    Table,
    and_,
    cast,
    func,
    select,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Session

from app.database.models.ai_system_drift import (
    BASELINE_ALL_ACTORS,
    BASELINE_ALL_CALLERS,
    BASELINE_READY,
    BASIS_RUNS,
    BASIS_SEGMENTS,
    DRIFT_COST,
    AISystemBaseline,
    AISystemDriftEvent,
)
from app.database.models.ai_system_run import AISystemRun
from app.database.models.ai_system_run_segment import (
    SEGMENT_OUTCOMES,
    SEGMENT_REJECTED,
    AISystemRunSegment,
)
from app.constants.outcomes import (
    BASIS_CONFORMANCES,
    BASIS_DEVIATIONS,
    BASIS_INVALID,
    BASIS_MISSING,
    BASIS_NONE,
    CONFORMANCE_DECLARED,
    CONFORMANCE_UNDECLARED,
    CONFORMANCE_UNREPORTED,
    DELEGATE_BASIS_FAIL_SHARE,
    DELEGATE_BASIS_MIN_SEGMENTS,
    DELEGATE_BASIS_WARN_SHARE,
    PROBLEM_RECORD_KEY_UNAVAILABLE,
)
from app.services.ai_system_down_rule import (
    CALL_ANSWERED,
    CALL_BLOCKED,
    SEGMENT_REFUSED,
    classify_segment_outcome,
    segment_call_outcome,
)
from app.services.ai_system_judgement_exclusion import PURPOSE_RATE, judged_segment

#: The metric key a served call's cost is baselined under. The core keeps
#: the run-basis key on the segment basis ("the run is the served call").
COST_METRIC = "cost_per_run"

#: Open drift statuses (mirrors `AISystemDriftEvent.is_open`).
_OPEN = ("active", "acknowledged")

#: Metric-key prefix of the findings the dependency-health emitter raises on
#: a ROOT for a failing dependency. Not the root's own behaviour: they cap
#: the root at degraded (reason `dependency`) instead of counting as its
#: own drift. See `ai_system_dependency_health`. Wire contract with the core's
#: drift sweeper (`drift/mod.rs::metric::CP_DEPENDENCY_PREFIX`), which keeps
#: these events out of its own cooldown; pinned in tests/test_wire_contract.py.
DEPENDENCY_METRIC_PREFIX = "dependency:"


def is_dependency_finding(metric_key: Optional[str]) -> bool:
    return bool(metric_key) and metric_key.startswith(DEPENDENCY_METRIC_PREFIX)


#: Metric-key prefix of the agent implementation findings the control plane
#: opens on a system (`assurance_checks/agent.py`): the key is
#: `<finding code>:<agent identity>` and every code starts `agent.`. The
#: core's metric keys never do (they are snake_case metric names).
AGENT_FINDING_PREFIX = "agent."


def is_agent_finding(metric_key: Optional[str]) -> bool:
    return bool(metric_key) and metric_key.startswith(AGENT_FINDING_PREFIX)


def is_own_drift(metric_key: Optional[str]) -> bool:
    """Whether an open drift event is the system's OWN behaviour moving.

    Two CP-opened kinds are not: a dependency finding (it caps the verdict
    at degraded through the dependency instead) and an agent
    implementation finding (a governance finding about which release runs —
    it is in the inbox and answerable by response policies, but a release
    nobody approved is not the system behaving differently)."""
    return not is_dependency_finding(metric_key) and not is_agent_finding(metric_key)


@dataclass
class SignalContext:
    basis: str
    own_runs: int
    served_calls: int
    #: Approval holds the system raised in the window, on its basis.
    holds: int

    @property
    def is_service_basis(self) -> bool:
        return self.basis == BASIS_SEGMENTS

    @property
    def oversight_not_applicable(self) -> bool:
        """A service that raised no approval hold has no oversight loop to
        judge — `not_applicable`, rendered n/a, never 0 % and never a pass."""
        return self.is_service_basis and self.holds == 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "basis": self.basis,
            "own_runs": self.own_runs,
            "served_calls": self.served_calls,
            "holds": self.holds,
        }


def signal_profile(system_kind: Optional[str], ctx: SignalContext, *,
                   delegate_basis_health: bool = False) -> Dict[str, str]:
    """The per-signal levels for this system NOW: its kind's profile and its
    opt-in signals, with oversight `not_applicable` for a service that
    raised no hold. The scorer and the health endpoint both read this, so the
    level a signal was scored under is the level the panel shows."""
    from app.services.ai_system_signal_profile import NOT_APPLICABLE, profile_for

    prof = profile_for(system_kind, delegate_basis_health=delegate_basis_health)
    if ctx.oversight_not_applicable:
        prof["oversight"] = NOT_APPLICABLE
    return prof


def signal_context(db: Session, tenant_id: str, ai_system_id: str, since: datetime) -> SignalContext:
    own_runs = (
        db.query(func.count(AISystemRun.id))
        .filter(
            AISystemRun.tenant_id == tenant_id,
            AISystemRun.ai_system_id == ai_system_id,
            AISystemRun.started_at >= since,
        )
        .scalar()
        or 0
    )
    served, holds = (
        db.query(
            func.count(AISystemRunSegment.id),
            func.sum(AISystemRunSegment.approval_request_count),
        )
        .filter(
            AISystemRunSegment.tenant_id == tenant_id,
            AISystemRunSegment.segment_system_id == ai_system_id,
            AISystemRunSegment.first_action_at >= since,
        )
        .first()
        or (0, 0)
    )
    served = int(served or 0)
    basis = BASIS_SEGMENTS if own_runs == 0 and served > 0 else BASIS_RUNS
    if basis == BASIS_RUNS:
        holds = (
            db.query(func.sum(AISystemRun.approval_request_count))
            .filter(
                AISystemRun.tenant_id == tenant_id,
                AISystemRun.ai_system_id == ai_system_id,
                AISystemRun.started_at >= since,
            )
            .scalar()
        )
    return SignalContext(
        basis=basis, own_runs=int(own_runs), served_calls=served, holds=int(holds or 0)
    )


def segment_facts(
    db: Session, tenant_id: str, ai_system_id: str, since: datetime
) -> Dict[str, Any]:
    """What a service did for its callers in the window — the segment
    counterpart of the assurance report's run facts.

    Graded over JUDGED calls only (THE exclusion predicate: a
    call inside an incident window of the service, of the run's root, or
    tenant-wide is kept as evidence and disclosed as `excluded_calls`)."""
    excluded_calls = int(
        db.query(func.count(AISystemRunSegment.id))
        .filter(
            AISystemRunSegment.tenant_id == tenant_id,
            AISystemRunSegment.segment_system_id == ai_system_id,
            AISystemRunSegment.first_action_at >= since,
            ~judged_segment(AISystemRunSegment, purpose=PURPOSE_RATE),
        )
        .scalar()
        or 0
    )
    rows = (
        db.query(
            AISystemRunSegment.outcome,
            AISystemRunSegment.outcome_conformance,
            AISystemRunSegment.error_cause,
            func.count(AISystemRunSegment.id),
            func.sum(AISystemRunSegment.cost_usd),
            func.sum(AISystemRunSegment.tool_call_count),
            func.sum(AISystemRunSegment.tool_error_count),
            func.sum(AISystemRunSegment.guardrail_block_count),
            func.sum(AISystemRunSegment.policy_denial_count),
            func.sum(AISystemRunSegment.approval_request_count),
        )
        .filter(
            AISystemRunSegment.tenant_id == tenant_id,
            AISystemRunSegment.segment_system_id == ai_system_id,
            AISystemRunSegment.first_action_at >= since,
            judged_segment(AISystemRunSegment, purpose=PURPOSE_RATE),
        )
        .group_by(
            AISystemRunSegment.outcome,
            AISystemRunSegment.outcome_conformance,
            AISystemRunSegment.error_cause,
        )
        .all()
    )
    by_outcome = {o: 0 for o in (*SEGMENT_OUTCOMES, SEGMENT_REFUSED)}
    error_causes: Dict[str, int] = {}
    total = 0
    cost = 0.0
    answered_cost = 0.0
    answered = deviated = blocked = 0
    tool_calls = tool_errors = blocks = denials = approvals = 0
    for stored, conformance, cause, n, c, tc, te, gb, pd, ar in rows:
        n = int(n)
        outcome = segment_call_outcome(stored, cause)
        by_outcome[outcome] = by_outcome.get(outcome, 0) + n
        total += n
        cost += float(c or 0)
        cls = classify_segment_outcome(outcome)
        if cls == CALL_BLOCKED:
            blocked += n
        elif cls == CALL_ANSWERED:
            if conformance in (CONFORMANCE_UNDECLARED, CONFORMANCE_UNREPORTED):
                deviated += n
            else:
                answered += n
                answered_cost += float(c or 0)
        if cause:
            error_causes[cause] = error_causes.get(cause, 0) + n
        tool_calls += int(tc or 0)
        tool_errors += int(te or 0)
        blocks += int(gb or 0)
        denials += int(pd or 0)
        approvals += int(ar or 0)
    # Gateway-refused calls never reached the service: out of the denominator.
    judged = total - blocked
    basis = delegate_basis_facts(db, tenant_id, ai_system_id, since)
    success_rate = (answered / judged) if judged else None
    tool_error_rate = (tool_errors / tool_calls) if tool_calls else None
    return {
        "served_calls": total,
        "excluded_calls": excluded_calls,
        "outcome_mix": by_outcome,
        #: answered-class with a conforming outcome: answered + rejected (the
        #: service declined — an answer), minus the deviated ones
        "answered_calls": answered,
        "rejected_calls": by_outcome.get(SEGMENT_REJECTED, 0),
        #: Answered with an undeclared / unreported outcome
        "deviated_calls": deviated,
        #: Failed served calls by cause
        "error_causes": dict(sorted(error_causes.items())),
        "blocked_calls": blocked,
        #: the reliability denominator: served − blocked
        "reliability_calls": judged,
        "success_rate": success_rate,
        "tool_calls": tool_calls,
        "tool_errors": tool_errors,
        "tool_error_rate": tool_error_rate,
        "total_cost_usd": round(cost, 6),
        "cost_per_answered_call": (answered_cost / answered) if answered else None,
        "guardrail_blocks": blocks,
        "policy_denials": denials,
        "approval_requests": approvals,
        #: Served outcomes whose contract asks for a basis (the measure of
        #: the delegate_basis signal; a gateway key fault excluded) …
        "basis_measured": basis["measured_segments"],
        #: … and those of them the delegate gave no valid basis for
        "basis_deviations": basis["measured_deviations"],
        #: Of those, the ones in `answered_calls` (counted unsuccessful by
        #: `segment_reliability` when the system opted in)
        "basis_deviated_answered": basis["measured_deviations_answered"],
    }


def segment_reliability(facts: Dict[str, Any], *, delegate_basis_health: bool = False) -> Optional[float]:
    """Answered share (THE classification — see the module docstring),
    bounded by tool health: a service that answers every call while half
    its tool calls fail is not reliable. With `delegate_basis_health` on,
    an answered call whose basis deviated is not a success either."""
    success = facts.get("success_rate")
    if success is None:
        return None
    if delegate_basis_health:
        judged = facts.get("reliability_calls") or 0
        answered = (facts.get("answered_calls") or 0) - (facts.get("basis_deviated_answered") or 0)
        success = (max(answered, 0) / judged) if judged else None
        if success is None:
            return None
    tool_err = facts.get("tool_error_rate")
    return success if tool_err is None else min(success, 1.0 - tool_err)


def _catalogues_by_contract(db: Session, tenant_id: str, ai_system_id: str,
                            contract_ids) -> Dict[Optional[str], Any]:
    """The outcome catalogue of each contract a segment was judged under;
    under None the system's active contract (a segment with no stamp)."""
    from app.database.models.ai_system_contract import AISystemContract
    from app.services import ai_system_contract_service as contracts

    out: Dict[Optional[str], Any] = {}
    ids = sorted({c for c in contract_ids if c})
    if ids:
        for cid, closure in db.query(AISystemContract.id, AISystemContract.resolved_closure).filter(
            AISystemContract.tenant_id == tenant_id, AISystemContract.id.in_(ids)
        ):
            out[cid] = (closure or {}).get("outcomes")
    if None in contract_ids:
        active = contracts.current_contract(db, tenant_id, ai_system_id)
        out[None] = (active.resolved_closure or {}).get("outcomes") if active is not None else None
    return out


def basis_segment_filter(since: datetime, until: Optional[datetime] = None):
    """The served segments a delegate's basis is judged on: entered by A2A
    (the call that delegated carries the basis), judged (THE exclusion
    predicate), in the window."""
    clauses = [
        AISystemRunSegment.first_action_at >= since,
        AISystemRunSegment.a2a_task_state.isnot(None),
        judged_segment(AISystemRunSegment, purpose=PURPOSE_RATE),
    ]
    if until is not None:
        clauses.append(AISystemRunSegment.first_action_at < until)
    return clauses


def delegate_basis_facts(db: Session, tenant_id: str, ai_system_id: str, since: datetime,
                         until: Optional[datetime] = None) -> Dict[str, Any]:
    """How the delegate's served outcomes stood on their basis in the
    window (see the module docstring). Counts only, never a record id."""
    problem = AISystemRunSegment.outcome_basis["problem"].as_string()
    rows = (
        db.query(
            AISystemRunSegment.contract_id,
            AISystemRunSegment.outcome_id,
            AISystemRunSegment.outcome,
            AISystemRunSegment.error_cause,
            AISystemRunSegment.outcome_basis_conformance,
            problem,
            func.count(AISystemRunSegment.id),
        )
        .filter(
            AISystemRunSegment.tenant_id == tenant_id,
            AISystemRunSegment.segment_system_id == ai_system_id,
            AISystemRunSegment.outcome_conformance == CONFORMANCE_DECLARED,
            *basis_segment_filter(since, until),
        )
        .group_by(
            AISystemRunSegment.contract_id,
            AISystemRunSegment.outcome_id,
            AISystemRunSegment.outcome,
            AISystemRunSegment.error_cause,
            AISystemRunSegment.outcome_basis_conformance,
            problem,
        )
        .all()
    )
    from app.services.ai_system_outcome_catalogue import basis_for

    catalogues = _catalogues_by_contract(db, tenant_id, ai_system_id, {r[0] for r in rows})
    by_conformance = {c: 0 for c in BASIS_CONFORMANCES}
    by_outcome: Dict[str, Dict[str, int]] = {}
    judged = requiring = key_unavailable = 0
    measured = measured_dev = measured_dev_answered = 0
    for contract_id, outcome_id, stored, cause, conformance, prob, n in rows:
        n = int(n)
        judged += n
        if conformance in by_conformance:
            by_conformance[conformance] += n
        if conformance not in (None, BASIS_NONE) and outcome_id:
            per = by_outcome.setdefault(outcome_id, {c: 0 for c in BASIS_CONFORMANCES if c != BASIS_NONE})
            per[conformance] = per.get(conformance, 0) + n
        gateway_fault = conformance == BASIS_INVALID and prob == PROBLEM_RECORD_KEY_UNAVAILABLE
        if gateway_fault:
            key_unavailable += n
        if basis_for(catalogues.get(contract_id), outcome_id) is None:
            continue
        requiring += n
        if gateway_fault:
            continue
        measured += n
        if conformance in BASIS_DEVIATIONS:
            measured_dev += n
            if classify_segment_outcome(segment_call_outcome(stored, cause)) == CALL_ANSWERED:
                measured_dev_answered += n
    return {
        "segments_judged": judged,
        "requiring_basis": requiring,
        "by_conformance": by_conformance,
        "deviations": by_conformance[BASIS_MISSING] + by_conformance[BASIS_INVALID],
        "key_unavailable": key_unavailable,
        "by_outcome": [dict(outcome_id=k, **v) for k, v in sorted(by_outcome.items())],
        "measured_segments": measured,
        "measured_deviations": measured_dev,
        "measured_deviations_answered": measured_dev_answered,
    }


def delegate_basis_score(measured: int, deviations: int) -> Optional[float]:
    """The delegate_basis signal: None (not measured; degrades nothing)
    under the minimum of measured outcomes, else 1.0 at a deviation share
    up to the warn share, 0.5 up to the fail share, 0.0 above."""
    if measured < DELEGATE_BASIS_MIN_SEGMENTS:
        return None
    share = deviations / measured
    if share <= DELEGATE_BASIS_WARN_SHARE:
        return 1.0
    if share <= DELEGATE_BASIS_FAIL_SHARE:
        return 0.5
    return 0.0


def delegate_basis_reason(measured: int, deviations: int) -> str:
    """The health reason of a delegate_basis score below 1."""
    pct = 100.0 * deviations / measured if measured else 0.0
    return f"delegate basis deviations: {deviations} of {measured} served outcomes ({pct:.1f} %)"


def _ready(db: Session, tenant_id: str, ai_system_id: str, basis: str,
           metric_key: Optional[str] = None) -> int:
    q = db.query(func.count(AISystemBaseline.id)).filter(
        AISystemBaseline.tenant_id == tenant_id,
        AISystemBaseline.ai_system_id == ai_system_id,
        AISystemBaseline.basis == basis,
        AISystemBaseline.state == BASELINE_READY,
    )
    if metric_key is not None:
        q = q.filter(
            AISystemBaseline.metric_key == metric_key,
            AISystemBaseline.bucket == "all",
            AISystemBaseline.actor_id == BASELINE_ALL_ACTORS,
            AISystemBaseline.caller_system_id == BASELINE_ALL_CALLERS,
        )
    return int(q.scalar() or 0)


def ready_baselines(db: Session, tenant_id: str, ai_system_id: str, basis: str) -> int:
    """Ready baselines on one basis. A root's run baselines never make a
    service 'ready', and a service's segment baselines never make its own
    runs 'ready' — they describe different populations."""
    return _ready(db, tenant_id, ai_system_id, basis)


def segment_cost_score(db: Session, tenant_id: str, ai_system_id: str) -> Optional[float]:
    """Cost per served call against the service's own normal: 1.0 while the
    aggregate cost baseline is ready and no cost drift is open on it, 0.5
    with one open, `None` until the baseline is ready."""
    if not _ready(db, tenant_id, ai_system_id, BASIS_SEGMENTS, COST_METRIC):
        return None
    open_cost = (
        db.query(func.count(AISystemDriftEvent.id))
        .filter(
            AISystemDriftEvent.tenant_id == tenant_id,
            AISystemDriftEvent.ai_system_id == ai_system_id,
            AISystemDriftEvent.basis == BASIS_SEGMENTS,
            AISystemDriftEvent.drift_class == DRIFT_COST,
            AISystemDriftEvent.status.in_(_OPEN),
        )
        .scalar()
        or 0
    )
    return 0.5 if open_cost else 1.0


def open_own_drift(db: Session, tenant_id: str, ai_system_id: str) -> int:
    """Open drift findings of the system's OWN — every basis, excluding the
    dependency findings raised on it for a failing dependency (those cap the
    verdict at degraded; they are not this system's behaviour)."""
    rows = (
        db.query(AISystemDriftEvent.metric_key)
        .filter(
            AISystemDriftEvent.tenant_id == tenant_id,
            AISystemDriftEvent.ai_system_id == ai_system_id,
            AISystemDriftEvent.status.in_(_OPEN),
        )
        .all()
    )
    return sum(1 for (key,) in rows if is_own_drift(key))


# ── Commits that relied on a delegate's verdict ────────────────────────────
#
# A `consumes` run policy lets a commit through only on a delegate's fresh
# verdict for the same record and version. Every judgement of such a policy
# is a run-policy decision; a `pass` relied on the delegate's event, whose
# `as_of` says how old the delegate's data was. `consumption_figures` reads
# both, once, for the assurance report (per policy) and the composition (per
# dependency edge), so the two never disagree.

#: The run-policy tables this module reads (read only; their schema, CHECKs
#: and indexes are the run-history models'). Declared with the columns read.
RUN_POLICY_TABLES = MetaData()

RUN_POLICIES = Table(
    "run_policies",
    RUN_POLICY_TABLES,
    Column("tenant_id", String(255), primary_key=True),
    Column("group_id", String(255), primary_key=True),
    Column("id", String(64), primary_key=True),
    Column("kind", String(24), nullable=False),
    Column("definition", JSONB, nullable=False),
    Column("effect", String(24), nullable=False),
    Column("mode", String(8), nullable=False),
    Column("version", Integer, nullable=False),
    Column("enabled", Boolean, nullable=False),
)

RUN_POLICY_DECISIONS = Table(
    "run_policy_decisions",
    RUN_POLICY_TABLES,
    Column("tenant_id", String(255), primary_key=True),
    Column("root_task_id", String(255), primary_key=True),
    Column("seq", Integer, primary_key=True),
    Column("policy_id", String(64), primary_key=True),
    Column("proxy_log_id", String(255), nullable=False),
    Column("ai_system_id", String(255), nullable=False),
    Column("policy_version", Integer, nullable=False),
    Column("kind", String(24), nullable=False),
    Column("verdict", String(24), nullable=False),
    Column("mode", String(8), nullable=False),
    Column("reason", String(32)),
    Column("relied_on_seqs", ARRAY(Integer).with_variant(JSON(), "sqlite"), nullable=False),
    Column("correlation_ref", String(512)),
    Column("decided_at", DateTime(timezone=True), nullable=False),
)

RUN_EVENT_FACTS = Table(
    "run_event_facts",
    RUN_POLICY_TABLES,
    Column("tenant_id", String(255), primary_key=True),
    Column("root_task_id", String(255), primary_key=True),
    Column("seq", Integer, primary_key=True),
    Column("proxy_log_id", String(255), nullable=False),
    Column("decided_at", DateTime(timezone=True), nullable=False),
    Column("durability", String(8), nullable=False),
    Column("ai_system_id", String(255), nullable=False),
    Column("action", String(512), nullable=False),
    Column("decision", String(16), nullable=False),
    Column("phase", String(16), nullable=False),
    Column("provenance", String(24), nullable=False),
    Column("occurred_at", DateTime(timezone=True), nullable=False),
    Column("inputs", JSONB(none_as_null=True)),
    Column("facts", JSONB(none_as_null=True)),
    Column("facts_state", String(16), nullable=False),
)

CONSUMES_KIND = "consumes"
VERDICT_PASS = "pass"
VERDICT_DENY = "deny"
VERDICT_HOLD = "approval_required"
MODE_ENFORCE = "enforce"
MODE_AUDIT = "audit"


def nearest_rank(values: Sequence[int], p: int) -> int:
    """The nearest-rank percentile: `sorted[ceil(p/100 * N) - 1]`."""
    ordered = sorted(values)
    return ordered[max(0, math.ceil(p / 100 * len(ordered)) - 1)]


def age_figures(ages: Sequence[int]) -> Dict[str, Any]:
    """`{count, p50, p95}` of whole-second ages; `null` percentiles when
    there is no sample."""
    if not ages:
        return {"count": 0, "p50": None, "p95": None}
    return {"count": len(ages), "p50": nearest_rank(ages, 50), "p95": nearest_rank(ages, 95)}


def _utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def event_time(value: Any) -> Optional[datetime]:
    """A time fact of a run event as stored: `{"t": <ms since the epoch>}`.
    Anything else is no time: a string that looks like a time is a string
    (`app/database/models/run_event_fact.py`; Postgres refuses one as a
    delegate's `as_of`)."""
    if isinstance(value, dict) and set(value) == {"t"}:
        t = value["t"]
        if isinstance(t, int) and not isinstance(t, bool):
            try:
                return datetime.fromtimestamp(t / 1000, tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                return None
    return None


def _first_relied_on_seq(db: Session):
    column = RUN_POLICY_DECISIONS.c.relied_on_seqs
    if db.get_bind().dialect.name == "postgresql":
        return column[1]
    return cast(func.json_extract(column, "$[0]"), Integer)


def _consumes_decisions(tenant_id: str, system_id: str, since: datetime):
    d = RUN_POLICY_DECISIONS
    return and_(
        d.c.tenant_id == tenant_id,
        d.c.ai_system_id == system_id,
        d.c.kind == CONSUMES_KIND,
        d.c.decided_at >= since,
    )


def _consumed_ages(db: Session, tenant_id: str, system_id: str, since: datetime) -> Dict[str, List[int]]:
    """Per policy, the age in whole seconds (rounded down) of the delegate
    data each `pass` relied on: the decision's time minus the `as_of` of the
    first event it relied on. A pass whose event is gone or has no readable
    `as_of` is consumed but not aged."""
    d, f = RUN_POLICY_DECISIONS, RUN_EVENT_FACTS
    joined = d.outerjoin(
        f,
        and_(
            f.c.tenant_id == d.c.tenant_id,
            f.c.root_task_id == d.c.root_task_id,
            f.c.seq == _first_relied_on_seq(db),
        ),
    )
    query = (
        select(d.c.policy_id, d.c.decided_at, f.c.facts)
        .select_from(joined)
        .where(_consumes_decisions(tenant_id, system_id, since), d.c.verdict == VERDICT_PASS)
        .execution_options(yield_per=1000)
    )
    ages: Dict[str, List[int]] = {}
    for policy_id, decided_at, facts in db.execute(query):
        as_of = event_time(facts.get("as_of")) if isinstance(facts, dict) else None
        if as_of is None or decided_at is None:
            continue
        ages.setdefault(policy_id, []).append(math.floor((_utc(decided_at) - as_of).total_seconds()))
    return ages


def _entry(policy_id: str, definition: Optional[Dict[str, Any]], effect: Optional[str],
           mode: Optional[str]) -> Dict[str, Any]:
    definition = definition if isinstance(definition, dict) else {}
    applies_to = definition.get("applies_to") if isinstance(definition.get("applies_to"), dict) else {}
    outcome = definition.get("outcome") if isinstance(definition.get("outcome"), dict) else {}
    return {
        "policy_id": policy_id,
        "action": applies_to.get("action"),
        "dependency_id": outcome.get("dependency"),
        "outcome_id": outcome.get("id"),
        "mode": mode,
        "effect": effect,
        "consumed": 0,
        "refused_by_reason": {},
        "held_by_reason": {},
        "audit_would_refuse_by_reason": {},
        "consumed_age_seconds": age_figures([]),
    }


def consumption_figures(db: Session, tenant_id: str, system_id: str, since: datetime) -> Dict[str, Any]:
    """The commits of an AI System that relied on a delegate's verdict since
    `since`, per `consumes` policy, and the consumed ages per dependency.

    `consumptions`, sorted by policy id, one entry per `consumes` policy of
    the system (enabled or not) and per policy that decided in the period
    and has been deleted since (its definition then unknown, its mode that
    of its latest decision): `consumed` (passes, in either mode), the
    refusals and holds by reason (`enforce`), and what the policy in `audit`
    mode would have refused or held, by reason; `consumed_age_seconds`
    `{count, p50, p95}` (nearest rank). `edges`: per dependency id of the
    stored policies, the same ages over every policy that consumes from it.
    """
    p, d = RUN_POLICIES, RUN_POLICY_DECISIONS
    entries: Dict[str, Dict[str, Any]] = {}
    for policy_id, definition, effect, mode in db.execute(
        select(p.c.id, p.c.definition, p.c.effect, p.c.mode).where(
            p.c.tenant_id == tenant_id, p.c.group_id == system_id, p.c.kind == CONSUMES_KIND
        )
    ):
        entries[policy_id] = _entry(policy_id, definition, effect, mode)
    stored = set(entries)

    latest_mode: Dict[str, tuple] = {}
    counts = db.execute(
        select(d.c.policy_id, d.c.verdict, d.c.mode, d.c.reason, func.count(), func.max(d.c.decided_at))
        .where(_consumes_decisions(tenant_id, system_id, since))
        .group_by(d.c.policy_id, d.c.verdict, d.c.mode, d.c.reason)
    )
    for policy_id, verdict, mode, reason, n, last in counts:
        entry = entries.get(policy_id)
        if entry is None:
            entry = entries[policy_id] = _entry(policy_id, None, None, None)
        if policy_id not in stored and (policy_id not in latest_mode or _utc(last) > latest_mode[policy_id][0]):
            latest_mode[policy_id] = (_utc(last), mode)
        if verdict == VERDICT_PASS:
            entry["consumed"] += n
            continue
        key = reason or "unknown"
        if mode == MODE_AUDIT:
            bucket = entry["audit_would_refuse_by_reason"]
        elif verdict == VERDICT_DENY:
            bucket = entry["refused_by_reason"]
        elif verdict == VERDICT_HOLD:
            bucket = entry["held_by_reason"]
        else:
            continue
        bucket[key] = bucket.get(key, 0) + n
    for policy_id, (_, mode) in latest_mode.items():
        entries[policy_id]["mode"] = mode

    ages = _consumed_ages(db, tenant_id, system_id, since) if entries else {}
    by_edge: Dict[str, List[int]] = {}
    for policy_id, entry in entries.items():
        policy_ages = ages.get(policy_id, [])
        entry["consumed_age_seconds"] = age_figures(policy_ages)
        for bucket in ("refused_by_reason", "held_by_reason", "audit_would_refuse_by_reason"):
            entry[bucket] = dict(sorted(entry[bucket].items()))
        dependency = entry["dependency_id"]
        if policy_id in stored and isinstance(dependency, str):
            by_edge.setdefault(dependency, []).extend(policy_ages)

    return {
        "consumptions": [entries[k] for k in sorted(entries)],
        "edges": {dep: age_figures(values) for dep, values in sorted(by_edge.items())},
    }


__all__ = [
    "CONSUMES_KIND",
    "COST_METRIC",
    "RUN_EVENT_FACTS",
    "RUN_POLICIES",
    "RUN_POLICY_DECISIONS",
    "RUN_POLICY_TABLES",
    "age_figures",
    "consumption_figures",
    "event_time",
    "nearest_rank",
    "DEPENDENCY_METRIC_PREFIX",
    "SignalContext",
    "is_dependency_finding",
    "AGENT_FINDING_PREFIX",
    "is_agent_finding",
    "is_own_drift",
    "open_own_drift",
    "ready_baselines",
    "segment_cost_score",
    "segment_facts",
    "segment_reliability",
    "basis_segment_filter",
    "delegate_basis_facts",
    "delegate_basis_reason",
    "delegate_basis_score",
    "signal_context",
    "signal_profile",
]
