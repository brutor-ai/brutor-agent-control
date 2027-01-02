# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The retention sweeper.

Four passes per tenant. Each pass works in batches so no single
transaction is long-running, and repeats within the tick until it runs
out of rows older than the cutoff — a pass that ran exactly once per
tick capped drainage at 5 000 rows per tenant per hour, which is below
the ingest rate of any busy tenant and left the declared window
permanently unmet:

1. ``scrub_bodies`` — rows older than ``body_days`` lose bodies and
   headers and gain ``bodies_pruned_at``. The audit hash chain does not
   cover bodies, so the rows stay verifiable. ``scrub_batch_bodies``
   applies the same window to ``batch_requests``, which holds the same
   class of content on a different table.
2. ``prune_log_rows`` — rows older than ``log_days`` are deleted, to the
   instant, and only rows the daily cost roll-up has read of a day it has
   closed (``gated_log_cutoff``; each day marked with what was pruned of
   it, so it is never aggregated again from what is left), and the
   deletion is *declared*: before the DELETE, the doomed rows' chain
   positions and hashes are read and written to ``audit_chain_prunes`` as
   contiguous runs, so the verifier can return ``pruned`` instead of
   ``gap``. Declaration and deletion happen in the same transaction; a
   prune record without its deletion, or the reverse, cannot be observed.
   The run history of a deleted row (its ``run_event_facts`` event and
   ``run_policy_decisions`` verdicts, which name it by ``proxy_log_id``) is
   deleted in the same transaction.
2b. ``prune_run_history_rows`` — run events older than ``log_days`` (by
   ``occurred_at``) and run-policy decisions older than it (by
   ``decided_at``), whether or not their audit row still exists. The run
   history is read evidence of the audit rows, so it has their window. The
   configuration a run policy is made of (the policies, extractors, named
   actions and tool trust) is never swept.
3. ``prune_run_rows`` — run-ledger rows older than ``run_days`` and their
   feedback rows are deleted. Runs are not hash-chained (their evidence is
   the proxy_logs beneath them), so no declaration is needed.
4. ``prune_sightings`` — every tenant, with or without a policy: a
   credential's network and client sightings silent for 90 days, or for
   ``log_days`` when that is shorter, are deleted (a summary never outlives
   the rows it summarises), with the sightings gaps rescanned that long ago;
   and, with ``log_days``, the partners' external findings older than it
   whose Inbox item is resolved (the item stays; its pointer then reads
   expired).

The same windows reach every other store of request content
(`app/services/personal_data_registry.py`): ``body_days`` removes the tool
arguments of a decided approval request and the prompt of a finished video
job; ``log_days`` deletes A2A tasks whose last status is older than it.

Replay cases are copies of the same data and follow it
(``app/services/replay_data.py``): the body pass removes the copied
request body of a case whose source request is older than ``body_days``;
the row pass deletes, in the transaction that declares the prune, every
case with a step among the deleted rows; the run pass deletes the cases of
the deleted runs. A suite that loses a case is marked stale and stops
gating promotion until it is rebuilt or accepted. Cases are not
hash-chained, so their removal declares nothing.

Order matters: bodies first, then rows, so a tenant whose log window is
shorter than its body window (rejected by the policy validator, but the
sweeper should not depend on that) never deletes rows the body pass would
have handled.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import and_, delete, func, null, or_, select, update
from sqlalchemy.orm import Session
from ulid import ULID

from app.api.v1.models.admin.retention import DataRetentionPolicy
from app.database.models.ai_system_run import AISystemRun
from app.database.models.ai_system_run_feedback import AISystemRunFeedback
from app.database.models.audit_chain_prune import (
    REASON_RETENTION,
    AuditChainPrune,
)
from app.database.models.batch_request import BatchRequest
from app.database.models.proxy_log import ProxyLog
from app.database.models.run_event_fact import RunEventFact
from app.database.models.run_policy_decision import RunPolicyDecision
from app.database.models.tenant import Tenant

log = logging.getLogger("brutor.retention")

# Rows touched per statement. Large enough to drain a day of traffic in a
# handful of statements, small enough that the row locks and the prune
# record stay modest.
BATCH_SIZE = 5000

# How many batches one pass may run in a single tick.
#
# A pass used to run exactly once per tick, which set a hard ceiling of
# BATCH_SIZE rows per tenant per hour — 120k a day. A tenant that writes
# more `proxy_logs` rows than that never reaches its `log_days` window at
# all: the table grows without bound and the retention policy the DPO was
# shown is not the policy in force. The pass now drains until it comes up
# short (nothing left older than the cutoff) or one of these budgets is
# spent, so the steady state is "converged" rather than "always behind".
MAX_BATCHES_PER_PASS = 40

# Wall-clock ceiling per pass, so one enormous tenant cannot starve the
# rest of the estate of its tick. Well under TICK_INTERVAL_SECONDS even
# with all three passes and every tenant hitting the limit.
PASS_BUDGET_SECONDS = 120.0

SWEEPER_ACTOR = "retention-sweeper"


@dataclass
class SweepResult:
    tenant_id: str
    bodies_scrubbed: int = 0
    batch_bodies_scrubbed: int = 0
    logs_deleted: int = 0
    runs_deleted: int = 0
    feedback_deleted: int = 0
    prune_records: int = 0
    # The run history the deleted rows recorded: events by `occurred_at`,
    # decisions by `decided_at`, with the `proxy_logs` window.
    run_events_deleted: int = 0
    run_decisions_deleted: int = 0
    sightings_deleted: int = 0
    sighting_gaps_deleted: int = 0
    external_findings_deleted: int = 0
    replay_case_bodies_scrubbed: int = 0
    replay_cases_removed: int = 0
    approval_arguments_scrubbed: int = 0
    video_prompts_scrubbed: int = 0
    a2a_tasks_deleted: int = 0
    errors: list[str] = field(default_factory=list)
    # The first UTC day with audit rows that is not rolled up into the daily
    # cost roll-up and so held the audit prune back, if any.
    prune_blocked_by: Optional[str] = None
    # Passes that spent their budget with work still to do. A pass that
    # never clears is a declared retention policy that is not enforced,
    # which is a compliance fact and not a tuning detail — so it is
    # reported rather than left to be inferred from a flat row count.
    unconverged: list[str] = field(default_factory=list)

    @property
    def touched(self) -> int:
        return (
            self.bodies_scrubbed
            + self.batch_bodies_scrubbed
            + self.replay_case_bodies_scrubbed
            + self.approval_arguments_scrubbed
            + self.video_prompts_scrubbed
            + self.logs_deleted
            + self.runs_deleted
            + self.run_events_deleted
            + self.run_decisions_deleted
            + self.sightings_deleted
            + self.sighting_gaps_deleted
            + self.external_findings_deleted
            + self.replay_cases_removed
            + self.a2a_tasks_deleted
        )


def _cutoff(now: datetime, days: int) -> datetime:
    return now - timedelta(days=days)


# ---------------------------------------------------------------------------
# Pass 1 — bodies
# ---------------------------------------------------------------------------

def scrub_bodies(
    db: Session, tenant_id: str, cutoff: datetime, *, batch: int = BATCH_SIZE
) -> int:
    """Remove bodies/headers from rows older than `cutoff`. Returns rows changed."""
    doomed = (
        select(ProxyLog.id)
        .where(
            ProxyLog.tenant_id == tenant_id,
            ProxyLog.timestamp < cutoff,
            ProxyLog.bodies_pruned_at.is_(None),
            or_(
                ProxyLog.request_body_preview.isnot(None),
                ProxyLog.response_body_preview.isnot(None),
                ProxyLog.request_headers.isnot(None),
                ProxyLog.response_headers.isnot(None),
            ),
        )
        .limit(batch)
    )
    ids = [r[0] for r in db.execute(doomed)]
    if not ids:
        return 0
    res = db.execute(
        update(ProxyLog)
        .where(ProxyLog.tenant_id == tenant_id, ProxyLog.id.in_(ids))
        .values(
            request_body_preview=None,
            response_body_preview=None,
            # The placeholders go with the bodies: the row cites no key version.
            pii_placeholder_kids=None,
            request_headers=None,
            response_headers=None,
            bodies_pruned_at=func.now(),
        )
        .execution_options(synchronize_session=False)
    )
    return int(res.rowcount or 0)


# ---------------------------------------------------------------------------
# Pass 1b — batch bodies
# ---------------------------------------------------------------------------

def scrub_batch_bodies(
    db: Session, tenant_id: str, cutoff: datetime, *, batch: int = BATCH_SIZE
) -> int:
    """Remove batch request/response payloads older than `cutoff`.

    `batch_requests.request_body` / `.response_body` are the same class of
    data as the proxy-log body previews — the subject's full prompt and the
    provider's full completion, one row per line of a batch job — but they
    are written by the proxy's batch poller rather than the audit writer,
    so no `store_bodies` mode and, until now, no retention window reached
    them. The data-handling page (https://docs.brutor.ai/governance/data-handling/) told a DPO that `body_days` governs stored
    content; this is what makes that true for batch traffic.

    There is no `bodies_pruned_at` marker on the table, so the NOT NULL
    check is what makes the pass idempotent.
    """
    doomed = (
        select(BatchRequest.id)
        .where(
            BatchRequest.tenant_id == tenant_id,
            BatchRequest.created_at < cutoff,
            or_(
                BatchRequest.request_body.isnot(None),
                BatchRequest.response_body.isnot(None),
            ),
        )
        .limit(batch)
    )
    ids = [r[0] for r in db.execute(doomed)]
    if not ids:
        return 0
    res = db.execute(
        update(BatchRequest)
        .where(BatchRequest.tenant_id == tenant_id, BatchRequest.id.in_(ids))
        # `null()`, not `None`: SQLAlchemy's JSON type persists a Python
        # None as the JSON value `null`, which is NOT SQL NULL. That would
        # leave the row matching `IS NOT NULL` forever, so the pass would
        # rescrub the same rows every tick and never drain.
        .values(request_body=null(), response_body=null())
        .execution_options(synchronize_session=False)
    )
    return int(res.rowcount or 0)


# ---------------------------------------------------------------------------
# Pass 1c — approval arguments and video prompts
# ---------------------------------------------------------------------------

#: The prompt a removed video prompt is left as. The core refuses an empty
#: prompt at submission, so an empty one is never a prompt somebody sent.
PROMPT_REMOVED = ""


def scrub_approval_arguments(
    db: Session, tenant_id: str, cutoff: datetime, *, batch: int = BATCH_SIZE
) -> int:
    """Remove the tool arguments, request metadata and requester snapshot of
    decided approval requests older than `cutoff`. A pending request keeps
    them: its reviewer has not read them yet. The decision stays."""
    from app.constants import approvals as approval_status
    from app.database.models.tool_approval_request import ToolApprovalRequest

    ids = [
        r[0]
        for r in db.execute(
            select(ToolApprovalRequest.id)
            .where(
                ToolApprovalRequest.tenant_id == tenant_id,
                ToolApprovalRequest.created_at < cutoff,
                ToolApprovalRequest.status != approval_status.PENDING,
                or_(
                    ToolApprovalRequest.call_arguments.isnot(None),
                    ToolApprovalRequest.request_metadata.isnot(None),
                    ToolApprovalRequest.requester_display.isnot(None),
                ),
            )
            .limit(batch)
        )
    ]
    if not ids:
        return 0
    res = db.execute(
        update(ToolApprovalRequest)
        .where(ToolApprovalRequest.tenant_id == tenant_id, ToolApprovalRequest.id.in_(ids))
        .values(call_arguments=null(), request_metadata=null(), requester_display=None)
        .execution_options(synchronize_session=False)
    )
    return int(res.rowcount or 0)


def scrub_video_prompts(
    db: Session, tenant_id: str, cutoff: datetime, *, batch: int = BATCH_SIZE
) -> int:
    """Remove the prompt of video jobs older than `cutoff` that are no longer
    pending (a pending prompt is what the core submits next)."""
    from app.database.models.video_generation_job import VIDEO_JOB_PENDING, VideoGenerationJob

    ids = [
        r[0]
        for r in db.execute(
            select(VideoGenerationJob.id)
            .where(
                VideoGenerationJob.tenant_id == tenant_id,
                VideoGenerationJob.created_at < cutoff,
                VideoGenerationJob.status != VIDEO_JOB_PENDING,
                VideoGenerationJob.prompt != PROMPT_REMOVED,
            )
            .limit(batch)
        )
    ]
    if not ids:
        return 0
    res = db.execute(
        update(VideoGenerationJob)
        .where(VideoGenerationJob.tenant_id == tenant_id, VideoGenerationJob.id.in_(ids))
        .values(prompt=PROMPT_REMOVED)
        .execution_options(synchronize_session=False)
    )
    return int(res.rowcount or 0)


def prune_a2a_tasks(
    db: Session, tenant_id: str, cutoff: datetime, *, batch: int = BATCH_SIZE
) -> int:
    """Delete A2A tasks whose last status is older than `cutoff` (the log
    window: a task's messages are the same class of content as the log
    rows of its calls)."""
    from app.database.models.a2a_task import A2aTask

    ids = [
        r[0]
        for r in db.execute(
            select(A2aTask.id)
            .where(A2aTask.tenant_id == tenant_id, A2aTask.status_timestamp < cutoff)
            .limit(batch)
        )
    ]
    if not ids:
        return 0
    res = db.execute(
        delete(A2aTask).where(A2aTask.tenant_id == tenant_id, A2aTask.id.in_(ids)).execution_options(synchronize_session=False)
    )
    return int(res.rowcount or 0)


# ---------------------------------------------------------------------------
# Pass 2 — rows, declared
# ---------------------------------------------------------------------------

def _runs_from_seqs(rows: list[tuple[int, str]]) -> list[dict]:
    """Collapse (seq, row_hash) pairs into contiguous runs with tail hashes."""
    runs: list[dict] = []
    for seq, row_hash in sorted(rows, key=lambda r: r[0]):
        if runs and runs[-1]["to"] == seq - 1:
            runs[-1]["to"] = seq
            runs[-1]["tail_hash"] = row_hash
        else:
            runs.append({"from": seq, "to": seq, "tail_hash": row_hash})
    return runs


def declare_prune(
    db: Session,
    *,
    tenant_id: Optional[str],
    doomed: list[tuple[Optional[str], Optional[int], Optional[str]]],
    reason: str,
    actor: str,
) -> int:
    """Write one sealed ``audit_chain_prunes`` row per chain touched, before
    the rows are deleted. Returns records written.

    `doomed` is (chain_id, chain_seq, row_hash) per row about to be deleted.
    Rows written before row chaining carry no chain position and need no
    declaration — the verifier already reports them as `unchained`.

    Each record is sealed by the Core Gateway (`proxy_signing.seal_prune`),
    which checks the declared rows against the chain. Raises
    `PruneSealError` when a record cannot be sealed: the caller must then
    not delete the rows (the retention sweep tries again at its next pass).
    With no audit key in the gateway the record is stored unsealed.
    """
    from app.services.proxy_signing import seal_prune

    by_chain: dict[str, list[tuple[int, str]]] = {}
    for chain_id, seq, row_hash in doomed:
        if chain_id is None or seq is None:
            continue
        by_chain.setdefault(chain_id, []).append((int(seq), row_hash or ""))
    for chain_id, pairs in sorted(by_chain.items()):
        runs = _runs_from_seqs(pairs)
        sealed = seal_prune(chain_id=chain_id, tenant_id=tenant_id, runs=runs, reason=reason, actor=actor)
        if sealed is None:
            record = {
                "id": f"prune-{ULID()}",
                "pruned_at": datetime.now(timezone.utc),
                "signature": None,
                "public_key": None,
            }
        else:
            rec = sealed["record"]
            record = {
                "id": rec["id"],
                "pruned_at": datetime.fromisoformat(rec["pruned_at"].replace("Z", "+00:00")),
                "signature": sealed["signature"],
                "public_key": sealed["public_key"],
            }
        db.add(
            AuditChainPrune(
                id=record["id"],
                chain_id=chain_id,
                tenant_id=tenant_id,
                seq_min=runs[0]["from"],
                seq_max=runs[-1]["to"],
                row_count=len(pairs),
                runs=runs,
                reason=reason,
                actor=actor,
                pruned_at=record["pruned_at"],
                signature=record["signature"],
                public_key=record["public_key"],
            )
        )
    return len(by_chain)


def prune_log_rows(
    db: Session, tenant_id: str, cutoff: datetime, *, batch: int = BATCH_SIZE,
    history: Optional[list[int]] = None,
) -> tuple[int, int, int]:
    """Delete up to `batch` rows older than `cutoff` that the daily cost
    roll-up has read, declaring them, with their run history and the replay
    cases that replay any of them. Returns (rows, prune records, cases
    removed); `history`, when given, gains the run events and decisions
    deleted with them (`[events, decisions]`).

    Each day is pruned under the roll-up's lock of that day, and marked with
    what was pruned of it (`cost_rollup.prune_rolled_up`), so a close of the
    day never reads it half pruned and never aggregates what is left."""
    from app.services import cost_rollup

    records = 0
    cases = 0

    def delete_rows(rows) -> int:
        nonlocal records, cases
        ids = [r[0] for r in rows]
        roots = [
            root for (root,) in db.execute(
                select(ProxyLog.root_task_id).where(ProxyLog.tenant_id == tenant_id, ProxyLog.id.in_(ids)).distinct()
            ).all()
        ]
        cases += remove_cases_of_deleted_steps(db, tenant_id, roots)
        records += declare_prune(
            db,
            tenant_id=tenant_id,
            doomed=[(r[1], r[2], r[3]) for r in rows],
            reason=REASON_RETENTION,
            actor=SWEEPER_ACTOR,
        )
        events, decisions = delete_run_history_of_logs(db, tenant_id, ids)
        if history is not None:
            history[0] += events
            history[1] += decisions
        res = db.execute(
            delete(ProxyLog)
            .where(ProxyLog.tenant_id == tenant_id, ProxyLog.id.in_(ids))
            .execution_options(synchronize_session=False)
        )
        return int(res.rowcount or 0)

    pruned = cost_rollup.prune_rolled_up(db, tenant_id, cutoff, batch=batch, delete_rows=delete_rows)
    return sum(p.rows for p in pruned), records, cases


def delete_run_history_of_logs(db: Session, tenant_id: str, log_ids: list[str]) -> tuple[int, int]:
    """Delete the run events and run-policy decisions that name one of these
    audit rows. Returns (events, decisions). Caller commits."""
    if not log_ids:
        return 0, 0
    events = db.execute(
        delete(RunEventFact)
        .where(RunEventFact.tenant_id == tenant_id, RunEventFact.proxy_log_id.in_(log_ids))
        .execution_options(synchronize_session=False)
    )
    decisions = db.execute(
        delete(RunPolicyDecision)
        .where(RunPolicyDecision.tenant_id == tenant_id, RunPolicyDecision.proxy_log_id.in_(log_ids))
        .execution_options(synchronize_session=False)
    )
    return int(events.rowcount or 0), int(decisions.rowcount or 0)


# ---------------------------------------------------------------------------
# Pass 2b — the run history, by its own time
# ---------------------------------------------------------------------------

def prune_run_history_rows(
    db: Session, tenant_id: str, cutoff: datetime, *, batch: int = BATCH_SIZE
) -> tuple[int, int]:
    """Delete run events that occurred before `cutoff` and run-policy
    decisions taken before it, at most `batch` of each. Returns (events,
    decisions); the larger of the two says whether the pass is done."""
    events = db.execute(
        select(RunEventFact.root_task_id, RunEventFact.seq)
        .where(RunEventFact.tenant_id == tenant_id, RunEventFact.occurred_at < cutoff)
        .order_by(RunEventFact.occurred_at)
        .limit(batch)
    ).all()
    removed_events = 0
    for root in {r[0] for r in events}:
        seqs = [r[1] for r in events if r[0] == root]
        res = db.execute(
            delete(RunEventFact)
            .where(RunEventFact.tenant_id == tenant_id, RunEventFact.root_task_id == root,
                   RunEventFact.seq.in_(seqs))
            .execution_options(synchronize_session=False)
        )
        removed_events += int(res.rowcount or 0)
    decisions = db.execute(
        select(RunPolicyDecision.root_task_id, RunPolicyDecision.seq, RunPolicyDecision.policy_id)
        .where(RunPolicyDecision.tenant_id == tenant_id, RunPolicyDecision.decided_at < cutoff)
        .order_by(RunPolicyDecision.decided_at)
        .limit(batch)
    ).all()
    removed_decisions = 0
    for root in {r[0] for r in decisions}:
        keys = [(r[1], r[2]) for r in decisions if r[0] == root]
        res = db.execute(
            delete(RunPolicyDecision)
            .where(
                RunPolicyDecision.tenant_id == tenant_id,
                RunPolicyDecision.root_task_id == root,
                or_(*(and_(RunPolicyDecision.seq == seq, RunPolicyDecision.policy_id == pid) for seq, pid in keys)),
            )
            .execution_options(synchronize_session=False)
        )
        removed_decisions += int(res.rowcount or 0)
    return removed_events, removed_decisions


def remove_cases_of_deleted_steps(db: Session, tenant_id: str, root_task_ids) -> int:
    """Delete the replay cases that replay any step about to be deleted.

    A case is evaluated from its run's recorded steps; with some of them gone
    it would replay a run that never happened. Shared by the retention pass
    and a manual log cleanup."""
    from app.database.models.ai_system_replay import CASE_REMOVED_RETENTION
    from app.services.replay_data import cases_of_runs, remove_cases

    ids = cases_of_runs(db, tenant_id, (), root_task_ids)
    return remove_cases(db, tenant_id, ids, reason=CASE_REMOVED_RETENTION).cases


# ---------------------------------------------------------------------------
# Pass 3 — runs
# ---------------------------------------------------------------------------

def prune_run_rows(
    db: Session, tenant_id: str, cutoff: datetime, *, batch: int = BATCH_SIZE
) -> tuple[int, int, int]:
    """Delete run rows older than `cutoff`, their feedback and the replay cases
    frozen from them. Returns (runs, feedback, cases removed)."""
    doomed = db.execute(
        select(AISystemRun.id, AISystemRun.root_task_id)
        .where(AISystemRun.tenant_id == tenant_id, AISystemRun.started_at < cutoff)
        .order_by(AISystemRun.started_at)
        .limit(batch)
    ).all()
    if not doomed:
        return 0, 0, 0
    roots = [r[1] for r in doomed if r[1]]
    from app.database.models.ai_system_replay import CASE_REMOVED_RETENTION
    from app.services.replay_data import cases_of_runs, remove_cases

    cases = remove_cases(
        db, tenant_id, cases_of_runs(db, tenant_id, [r[0] for r in doomed], roots),
        reason=CASE_REMOVED_RETENTION,
    ).cases
    fb = 0
    if roots:
        res = db.execute(
            delete(AISystemRunFeedback)
            .where(
                AISystemRunFeedback.tenant_id == tenant_id,
                AISystemRunFeedback.root_task_id.in_(roots),
            )
            .execution_options(synchronize_session=False)
        )
        fb = int(res.rowcount or 0)
    res = db.execute(
        delete(AISystemRun)
        .where(AISystemRun.tenant_id == tenant_id, AISystemRun.id.in_([r[0] for r in doomed]))
        .execution_options(synchronize_session=False)
    )
    return int(res.rowcount or 0), fb, cases


# ---------------------------------------------------------------------------
# Draining a pass
# ---------------------------------------------------------------------------

def prune_sightings(
    db: Session, tenant_id: str, now: datetime, log_days: Optional[int], *, batch: int = BATCH_SIZE
) -> tuple[int, int, int]:
    """One batch of the sightings pass: `(the larger table's deletions, the
    sightings deleted, the gaps deleted)`."""
    from app.services.identity_detection.detector import bind_time
    from app.services.identity_detection.privacy import (
        prune_gaps,
        prune_sightings as prune_tables,
        sighting_horizon,
    )

    cutoff = bind_time(db, now - sighting_horizon(log_days))
    networks, clients = prune_tables(db, tenant_id, cutoff, batch=batch)
    gaps = prune_gaps(db, tenant_id, cutoff)
    return max(networks, clients), networks + clients, gaps


def prune_external_findings(db: Session, tenant_id: str, cutoff: datetime, *, batch: int = BATCH_SIZE) -> int:
    """Delete at most `batch` external findings first received before
    `cutoff` whose Inbox item is resolved (or gone). The item stays."""
    from app.database.models.assurance_inbox import INBOX_STATE_RESOLVED, AssuranceInboxItem
    from app.database.models.external_finding import ExternalFinding as X

    open_item = (
        select(AssuranceInboxItem.id)
        .where(AssuranceInboxItem.id == X.inbox_item_id, AssuranceInboxItem.state != INBOX_STATE_RESOLVED)
        .exists()
    )
    doomed = (
        select(X.id)
        .where(X.tenant_id == tenant_id, X.first_received_at < cutoff, ~open_item)
        .limit(batch)
    )
    res = db.execute(
        delete(X).where(X.tenant_id == tenant_id, X.id.in_(doomed)).execution_options(synchronize_session=False)
    )
    return int(res.rowcount or 0)


def _drain(
    step,
    *,
    batch: int,
    commit,
    max_batches: Optional[int] = None,
    budget_seconds: Optional[float] = None,
) -> tuple[list[int], bool]:
    """Run `step()` until it comes up short or a budget is spent.

    `step` returns a tuple of counters whose FIRST element is the number of
    rows the batch actually touched; a value below `batch` means the pass
    has nothing left to do. Each batch is committed on its own, so a budget
    cut-off leaves the work done so far durable and the next tick resumes
    from there.

    Returns (summed counters, converged).
    """
    # Read the module constants at call time, not as default arguments:
    # defaults bind at definition, which makes the budgets untunable from
    # a test or a settings override.
    max_batches = MAX_BATCHES_PER_PASS if max_batches is None else max_batches
    budget = PASS_BUDGET_SECONDS if budget_seconds is None else budget_seconds
    deadline = time.monotonic() + budget
    totals: list[int] = []
    for _ in range(max_batches):
        counters = step()
        if not isinstance(counters, tuple):
            counters = (counters,)
        if not totals:
            totals = [0] * len(counters)
        for i, value in enumerate(counters):
            totals[i] += int(value or 0)
        commit()
        if int(counters[0] or 0) < batch:
            return totals, True
        if time.monotonic() >= deadline:
            return totals, False
    return totals, False


# ---------------------------------------------------------------------------
# The cost roll-up gate
# ---------------------------------------------------------------------------

def gated_log_cutoff(
    db: Session,
    tenant: Tenant,
    cutoff: datetime,
    *,
    now: datetime,
    result: Optional[SweepResult] = None,
    written=None,
) -> datetime:
    """The cutoff the audit prune may use: `cutoff` itself (retention is
    honoured to the instant) while every day with rows up to the one it
    falls in is rolled up.

    Every governed cost figure is read from the audit log, and a closed day
    from its daily roll-up, so an audit row is never deleted before its day
    is rolled up. The days that may close are closed first (the day the cut
    falls in too), and the rows that landed late for closed days are added
    to their roll-ups; a day that cannot close yet (it has not ended long
    enough ago, or not every audit row of it the gateways accepted is in the
    database yet) holds the prune back to its start, and the hold is logged
    and raised as `cost_rollup_blocks_prune`. The prune then deletes only
    rows a roll-up has read and marks each day it prunes, so a partly pruned
    day is never aggregated again from what is left."""
    from app.services import cost_rollup

    cost_rollup.close_due_days(
        db, tenant.id, now=now, until=cost_rollup.day_of(cutoff) + timedelta(days=1),
        written=written,
    )
    cost_rollup.fold_late_rows(db, tenant.id, cutoff, now=now)
    allowed, blocked = cost_rollup.prunable_before(db, tenant.id, cutoff)
    if blocked is not None:
        log.warning(
            "retention: tenant %s audit rows from %s on are kept: that day is not rolled up "
            "into the daily cost roll-up yet (cost_rollup_blocks_prune)",
            tenant.id, blocked.isoformat(),
        )
        if result is not None:
            result.prune_blocked_by = blocked.isoformat()
        cost_rollup.raise_finding(
            db, tenant.id, cost_rollup.FINDING_BLOCKS_PRUNE,
            f"Audit retention is waiting for the cost roll-up of {blocked.isoformat()}",
            {"day": blocked.isoformat(), "cutoff": cutoff.isoformat()},
        )
        db.commit()
    return allowed


# ---------------------------------------------------------------------------
# One tenant, one tick
# ---------------------------------------------------------------------------

def sweep_tenant(
    db: Session,
    tenant: Tenant,
    policy: DataRetentionPolicy,
    *,
    now: Optional[datetime] = None,
    batch: int = BATCH_SIZE,
) -> SweepResult:
    """Drain every pass for one tenant, committing per batch.

    Each batch touches at most `batch` rows and each pass repeats until it
    comes up short or spends its budget (`MAX_BATCHES_PER_PASS` /
    `PASS_BUDGET_SECONDS`). A pass that stops on a budget is recorded in
    `SweepResult.unconverged`: the tenant is producing rows faster than the
    sweeper removes them, so its declared window is not being honoured.
    """
    now = now or datetime.now(timezone.utc)
    out = SweepResult(tenant_id=tenant.id)

    if policy.body_days is not None:
        try:
            cutoff = _cutoff(now, policy.body_days)
            totals, converged = _drain(
                lambda: scrub_bodies(db, tenant.id, cutoff, batch=batch),
                batch=batch,
                commit=db.commit,
            )
            out.bodies_scrubbed = totals[0] if totals else 0
            if not converged:
                out.unconverged.append("bodies")
        except Exception as exc:  # noqa: BLE001 — one pass must not stop the others
            db.rollback()
            out.errors.append(f"bodies: {exc}")
            log.exception("retention: body scrub failed for tenant %s", tenant.id)

        try:
            cutoff = _cutoff(now, policy.body_days)
            totals, converged = _drain(
                lambda: scrub_batch_bodies(db, tenant.id, cutoff, batch=batch),
                batch=batch,
                commit=db.commit,
            )
            out.batch_bodies_scrubbed = totals[0] if totals else 0
            if not converged:
                out.unconverged.append("batch_bodies")
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            out.errors.append(f"batch_bodies: {exc}")
            log.exception("retention: batch body scrub failed for tenant %s", tenant.id)

        for name, step, field_name in (
            ("approval_arguments", scrub_approval_arguments, "approval_arguments_scrubbed"),
            ("video_prompts", scrub_video_prompts, "video_prompts_scrubbed"),
        ):
            try:
                cutoff = _cutoff(now, policy.body_days)
                totals, converged = _drain(
                    lambda step=step: step(db, tenant.id, cutoff, batch=batch),
                    batch=batch,
                    commit=db.commit,
                )
                setattr(out, field_name, totals[0] if totals else 0)
                if not converged:
                    out.unconverged.append(name)
            except Exception as exc:  # noqa: BLE001
                db.rollback()
                out.errors.append(f"{name}: {exc}")
                log.exception("retention: %s scrub failed for tenant %s", name, tenant.id)

        try:
            from app.services.replay_data import scrub_case_bodies

            cutoff = _cutoff(now, policy.body_days)
            totals, converged = _drain(
                lambda: scrub_case_bodies(db, tenant.id, cutoff, batch=batch),
                batch=batch,
                commit=db.commit,
            )
            out.replay_case_bodies_scrubbed = totals[0] if totals else 0
            if not converged:
                out.unconverged.append("replay_case_bodies")
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            out.errors.append(f"replay_case_bodies: {exc}")
            log.exception("retention: replay case body scrub failed for tenant %s", tenant.id)

    if policy.log_days is not None:
        # The run history follows the audit rows: the same bound, the one the
        # cost roll-up may hold back.
        log_cutoff = None
        try:
            cutoff = log_cutoff = gated_log_cutoff(db, tenant, _cutoff(now, policy.log_days), now=now, result=out)
            with_logs = [0, 0]
            totals, converged = _drain(
                lambda: prune_log_rows(db, tenant.id, cutoff, batch=batch, history=with_logs),
                batch=batch,
                commit=db.commit,
            )
            logs, records, cases = (totals + [0, 0, 0])[:3]
            out.logs_deleted, out.prune_records = logs, records
            out.replay_cases_removed += cases
            out.run_events_deleted, out.run_decisions_deleted = with_logs
            if not converged:
                out.unconverged.append("logs")
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            out.errors.append(f"logs: {exc}")
            log.exception("retention: log prune failed for tenant %s", tenant.id)

        try:
            if log_cutoff is None:
                raise RuntimeError("the log bound could not be read")
            cutoff = log_cutoff

            def history_batch():
                events, decisions = prune_run_history_rows(db, tenant.id, cutoff, batch=batch)
                # The pass is done once neither table filled a batch.
                return max(events, decisions), events, decisions

            totals, converged = _drain(history_batch, batch=batch, commit=db.commit)
            _, events, decisions = (totals + [0, 0, 0])[:3]
            out.run_events_deleted += events
            out.run_decisions_deleted += decisions
            if not converged:
                out.unconverged.append("run_history")
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            out.errors.append(f"run_history: {exc}")
            log.exception("retention: run history prune failed for tenant %s", tenant.id)
        try:
            cutoff = _cutoff(now, policy.log_days)
            totals, converged = _drain(
                lambda: prune_a2a_tasks(db, tenant.id, cutoff, batch=batch),
                batch=batch,
                commit=db.commit,
            )
            out.a2a_tasks_deleted = totals[0] if totals else 0
            if not converged:
                out.unconverged.append("a2a_tasks")
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            out.errors.append(f"a2a_tasks: {exc}")
            log.exception("retention: A2A task prune failed for tenant %s", tenant.id)

    if policy.run_days is not None:
        try:
            cutoff = _cutoff(now, policy.run_days)
            totals, converged = _drain(
                lambda: prune_run_rows(db, tenant.id, cutoff, batch=batch),
                batch=batch,
                commit=db.commit,
            )
            runs, feedback, cases = (totals + [0, 0, 0])[:3]
            out.runs_deleted, out.feedback_deleted = runs, feedback
            out.replay_cases_removed += cases
            if not converged:
                out.unconverged.append("runs")
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            out.errors.append(f"runs: {exc}")
            log.exception("retention: run prune failed for tenant %s", tenant.id)

    try:
        totals, converged = _drain(
            lambda: prune_sightings(db, tenant.id, now, policy.log_days, batch=batch),
            batch=batch,
            commit=db.commit,
        )
        out.sightings_deleted, out.sighting_gaps_deleted = (totals + [0, 0, 0])[1:3]
        if not converged:
            out.unconverged.append("sightings")
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        out.errors.append(f"sightings: {exc}")
        log.exception("retention: sightings prune failed for tenant %s", tenant.id)

    if policy.log_days is not None:
        try:
            cutoff = _cutoff(now, policy.log_days)
            totals, converged = _drain(
                lambda: prune_external_findings(db, tenant.id, cutoff, batch=batch),
                batch=batch,
                commit=db.commit,
            )
            out.external_findings_deleted = totals[0] if totals else 0
            if not converged:
                out.unconverged.append("external_findings")
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            out.errors.append(f"external_findings: {exc}")
            log.exception("retention: external findings prune failed for tenant %s", tenant.id)

    return out
