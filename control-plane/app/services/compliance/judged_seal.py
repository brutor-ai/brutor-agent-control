# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Judged evidence is sealed, or it says so

Three kinds of row are sealed as judged evidence: a judged result (an
`ai.brutor.assessment` record), a frozen rubric (`ai.brutor.rubric`) and a
graded review (`ai.brutor.adjudication`). A seal can fail (the core is
restarting, the tenant's key is unusable, no signing key is configured).
This module decides what follows, for all three:

* **The retry state on the row** (`seal_state`, `seal_attempts`,
  `seal_next_attempt_at`, `seal_error`, `seal_detail`). A failed seal is
  `pending` with its next attempt after `backoff_delay` (15 minutes,
  doubling, capped at 6 hours, ±20 % jitter fixed per row), `exhausted`
  after `MAX_ATTEMPTS` (re-armed by `rearm` when a seal for the tenant
  succeeds: the core is back), or `refused` when the core refused the
  record itself (never retried). Each attempt is first retried in the call
  (`sealing.seal_many_retrying`) when the failure is transient.
* **No record twice.** Every record carries a stable `action_id`; before a
  resend, a record the core already holds under it (sealed, the answer
  lost) is adopted (`held_records`). A seal made by the retry pass is
  marked `backfilled`: sealed late, not when the verdict was made.
* **The Inbox.** One `capture_gap` item per tenant and check
  (`inbox_fingerprint`), raised when a seal first fails, again when the
  failures reach `ESCALATE_AFTER_ATTEMPTS` and when they give up or are
  refused, and resolved (`fixed`, by `system`) once nothing of the check is
  left unsealed. Its evidence counts what is unsealed per kind and state.
  A warning under `best_effort`, critical under `fail_closed`; under
  `best_effort` a tenant whose evidence programme was never on (no tenant
  log: the core has no key) raises nothing, as for the capture-gap scan.
* **What an unsealed row is worth** (`BRUTOR_JUDGED_EVIDENCE_SEAL_POLICY`):
  under `best_effort` it counts as it is; under `fail_closed` it does not
  count until it is sealed (`counted`).
"""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from sqlalchemy import update
from sqlalchemy.orm import Session

from app import env_vars
from app.database.models.action_record import ActionRecord
from app.database.models.assurance_check import AssuranceCheck, AssuranceCheckResult
from app.database.models.assurance_check_calibration import AssuranceCheckReview, AssuranceCheckRubric
from app.database.models.evidence_columns import (
    SEAL_DETAIL_CHARS,
    SEAL_STATE_EXHAUSTED,
    SEAL_STATE_PENDING,
    SEAL_STATE_REFUSED,
    SEAL_STATE_SEALED,
    SEAL_STATES_UNSEALED,
    iso,
)
from app.services.compliance import sealing
from app.services.evidence import core_client

log = logging.getLogger("brutor.compliance.judged_seal")

POLICY_BEST_EFFORT = "best_effort"
POLICY_FAIL_CLOSED = "fail_closed"

#: Under fail_closed a verdict is not sealed before the rubric it cites.
ERROR_RUBRIC_UNSEALED = "rubric_unsealed"

BACKOFF_BASE = timedelta(minutes=15)
BACKOFF_CAP = timedelta(hours=6)
BACKOFF_JITTER = 0.2
#: Attempts before a row is `exhausted` (about two days of retries).
MAX_ATTEMPTS = 12
#: The attempt at which a still-failing seal is raised again.
ESCALATE_AFTER_ATTEMPTS = 5
#: What a refused grade's 503 tells the reviewer to wait.
GRADE_RETRY_AFTER_SECONDS = 30
#: Clock difference allowed between this process and the core when looking
#: for a record the core may already hold.
RECONCILE_SKEW = timedelta(minutes=10)

INBOX_CATEGORY = "capture_gap"

KIND_RUBRIC = "rubric"
KIND_ASSESSMENT = "assessment"
KIND_ADJUDICATION = "adjudication"
#: In sealing order: a verdict cites its rubric, a grade its verdict.
KINDS = (
    (KIND_RUBRIC, AssuranceCheckRubric),
    (KIND_ASSESSMENT, AssuranceCheckResult),
    (KIND_ADJUDICATION, AssuranceCheckReview),
)

# What `stamp` reports, and which of those reach the Inbox.
TRANSITION_SEALED = "sealed"
TRANSITION_FAILED = "failed"
TRANSITION_RETRYING = "retrying"
TRANSITION_ESCALATED = "escalated"
TRANSITION_EXHAUSTED = "exhausted"
TRANSITION_REFUSED = "refused"
#: A grade that was not accepted because its record could not be sealed.
REASON_GRADE_REFUSED = "grade_refused"
ALERTED = frozenset({TRANSITION_FAILED, TRANSITION_ESCALATED, TRANSITION_EXHAUSTED, TRANSITION_REFUSED})


def _now() -> datetime:
    return datetime.now(timezone.utc)


def aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------


def policy() -> str:
    return env_vars.BRUTOR_JUDGED_EVIDENCE_SEAL_POLICY.require()


def fail_closed() -> bool:
    return policy() == POLICY_FAIL_CLOSED


def counted(row: Any) -> bool:
    """Whether the row counts (review sample, breach, agreement). A row no
    seal was attempted for counts as it always has."""
    state = getattr(row, "seal_state", None)
    return state is None or state == SEAL_STATE_SEALED or not fail_closed()


def seal_view(row: Any) -> Optional[Dict[str, Any]]:
    """The `seal` block of an API row; None when no seal was attempted."""
    if row is None or row.seal_state is None:
        return None
    return {
        "state": row.seal_state,
        "counted": counted(row),
        "attempts": int(row.seal_attempts or 0),
        "next_attempt_at": iso(aware(row.seal_next_attempt_at)),
        "error": row.seal_error,
        "detail": row.seal_detail,
    }


# ---------------------------------------------------------------------------
# Backoff and the row's retry state
# ---------------------------------------------------------------------------


def backoff_delay(attempts: int, key: str) -> timedelta:
    """The wait after `attempts` failed attempts (1 or more) of the row
    `key`: `BACKOFF_BASE · 2^(attempts-1)`, at most `BACKOFF_CAP`, times a
    jitter factor in `1 ± BACKOFF_JITTER` fixed by (key, attempts) so that
    rows failed together do not all come due together."""
    exponent = max(0, min(int(attempts) - 1, 30))
    nominal = min(BACKOFF_BASE * (2 ** exponent), BACKOFF_CAP)
    digest = hashlib.sha256(f"{key}|{attempts}".encode("utf-8")).digest()
    unit = int.from_bytes(digest[:8], "big") / float(2 ** 64)
    factor = 1 - BACKOFF_JITTER + 2 * BACKOFF_JITTER * unit
    return timedelta(microseconds=round(nominal / timedelta(microseconds=1) * factor))


def stamp(row: Any, outcome: sealing.SealOutcome, *, now: datetime) -> str:
    """Write the outcome of one attempt into the row's retry state and
    return the transition (`TRANSITION_*`)."""
    attempts = int(row.seal_attempts or 0) + (1 if outcome.attempts > 0 else 0)
    row.seal_attempts = attempts
    if outcome.sealed:
        row.seal_state = SEAL_STATE_SEALED
        row.seal_next_attempt_at = None
        row.seal_error = None
        row.seal_detail = None
        return TRANSITION_SEALED
    row.seal_error = (outcome.error or "internal")[:32]
    row.seal_detail = (outcome.detail or "")[:SEAL_DETAIL_CHARS] or None
    if sealing.retry_class(outcome.error) == sealing.RETRY_NEVER:
        row.seal_state = SEAL_STATE_REFUSED
        row.seal_next_attempt_at = None
        return TRANSITION_REFUSED
    if attempts >= MAX_ATTEMPTS:
        row.seal_state = SEAL_STATE_EXHAUSTED
        row.seal_next_attempt_at = None
        return TRANSITION_EXHAUSTED
    row.seal_state = SEAL_STATE_PENDING
    row.seal_next_attempt_at = now + backoff_delay(attempts, row.id)
    if attempts == ESCALATE_AFTER_ATTEMPTS:
        return TRANSITION_ESCALATED
    # The first failure of this row (a re-armed row counts its attempts on).
    return TRANSITION_FAILED if attempts == 1 else TRANSITION_RETRYING


def rearm(db: Session, tenant_id: str, *, now: datetime) -> int:
    """A seal for the tenant succeeded: its exhausted rows are due now."""
    rearmed = 0
    for _kind, model in KINDS:
        result = db.execute(
            update(model)
            .where(model.tenant_id == tenant_id, model.seal_state == SEAL_STATE_EXHAUSTED)
            .values(seal_state=SEAL_STATE_PENDING, seal_next_attempt_at=now)
            .execution_options(synchronize_session="fetch")
        )
        rearmed += int(result.rowcount or 0)
    return rearmed


# ---------------------------------------------------------------------------
# Sealing one record, never twice
# ---------------------------------------------------------------------------


def action_id(record_type: str, *parts: str) -> str:
    return "/".join((record_type, *parts))


def held_records(db: Session, tenant_id: str, action_ids: Iterable[str], since: datetime) -> Dict[str, str]:
    """`action_id` → `record_id` for the records the core already holds
    under these action ids (sealed since `since`)."""
    ids = [a for a in action_ids if a]
    if not ids:
        return {}
    key = ActionRecord.record["action_id"].as_string()
    rows = (
        db.query(key, ActionRecord.record_id)
        .filter(ActionRecord.tenant_id == tenant_id, ActionRecord.timestamp >= since - RECONCILE_SKEW, key.in_(ids))
        .all()
    )
    return {aid: rid for aid, rid in rows}


def seal_one(db: Session, tenant_id: str, record: Dict[str, Any], *, since: datetime, late: bool) -> sealing.SealOutcome:
    """Seal one record (with the in-call retry). A late seal (the retry
    pass) first adopts the record the core may already hold."""
    if late:
        held = held_records(db, tenant_id, [record.get("action_id")], since)
        if held:
            return sealing.SealOutcome(record_id=next(iter(held.values())), attempts=0)
    return sealing.seal_many_retrying(
        tenant_id,
        [record],
        reconcile=lambda records: held_records(db, tenant_id, [r.get("action_id") for r in records], since),
    )[0]


def late_context(context: Mapping[str, Any], late: bool) -> Dict[str, Any]:
    return {**context, "backfilled": True} if late else dict(context)


# ---------------------------------------------------------------------------
# The Inbox
# ---------------------------------------------------------------------------


def inbox_fingerprint(check_id: str) -> str:
    return f"{INBOX_CATEGORY}:judged:{check_id}"


def backlog(db: Session, check: AssuranceCheck) -> Dict[str, Dict[str, int]]:
    """`{kind: {state: n}}` of what is not sealed of one check."""
    from sqlalchemy import func

    out: Dict[str, Dict[str, int]] = {}
    for kind, model in KINDS:
        rows = (
            db.query(model.seal_state, func.count(model.id))
            .filter(model.tenant_id == check.tenant_id, model.check_id == check.id,
                    model.seal_state.in_(SEAL_STATES_UNSEALED))
            .group_by(model.seal_state)
            .all()
        )
        if rows:
            out[kind] = {state: int(n) for state, n in rows}
    return out


def programme_off(db: Session, tenant_id: str) -> bool:
    """No tenant log was ever created: the core has never sealed for the
    tenant (it has no key)."""
    from app.database.models.evidence_log import EvidenceLog

    return db.query(EvidenceLog.log_id).filter(EvidenceLog.tenant_id == tenant_id).first() is None


def _title(check: AssuranceCheck, counts: Dict[str, Dict[str, int]], error: Optional[str], reason: str,
           closed: bool) -> str:
    states: Dict[str, int] = {}
    for per_kind in counts.values():
        for state, n in per_kind.items():
            states[state] = states.get(state, 0) + n
    parts: List[str] = []
    if states.get(SEAL_STATE_PENDING):
        parts.append(f"{states[SEAL_STATE_PENDING]} waiting for a retry")
    if states.get(SEAL_STATE_EXHAUSTED):
        parts.append(f"{states[SEAL_STATE_EXHAUSTED]} whose retries gave up")
    if states.get(SEAL_STATE_REFUSED):
        parts.append(f"{states[SEAL_STATE_REFUSED]} refused by the core")
    if reason == REASON_GRADE_REFUSED:
        parts.insert(0, "a grade was not accepted")
    worth = "withheld until sealed" if closed else "counted unsealed"
    body = "; ".join(parts) or "nothing left unsealed"
    return f"Judged evidence of '{check.name}' is not sealed ({error or 'error'}): {body} ({worth})"[:500]


def alert(
    db: Session,
    check: AssuranceCheck,
    *,
    reason: str,
    error: Optional[str],
    detail: Optional[str],
    inbox=None,
) -> Optional[Any]:
    """Raise (or bump) the check's item. Flushes; the caller commits."""
    from app.services.assurance_inbox import AssuranceInboxService

    closed = fail_closed()
    if not closed and error == core_client.ERROR_EVIDENCE_DISABLED and programme_off(db, check.tenant_id):
        return None
    db.flush()
    counts = backlog(db, check)
    inbox = inbox or AssuranceInboxService()
    item = inbox.raise_item(
        db,
        tenant_id=check.tenant_id,
        category=INBOX_CATEGORY,
        severity="critical" if closed else "warning",
        fingerprint=inbox_fingerprint(check.id),
        title=_title(check, counts, error, reason, closed),
        evidence={
            "check_id": check.id,
            "policy": policy(),
            "reason": reason,
            "unsealed": counts,
            "last_error": error,
            "last_detail": (detail or "")[:SEAL_DETAIL_CHARS] or None,
        },
    )
    if item is not None:
        # The title says where things stand now, not when it was first raised.
        item.title = _title(check, counts, error, reason, closed)
        db.flush()
    return item


def clear_if_sealed(db: Session, check: AssuranceCheck, *, inbox=None) -> bool:
    """Resolve the check's open item once nothing of it is left unsealed."""
    from app.database.models.assurance_inbox import (
        DISPOSITION_FIXED,
        INBOX_STATE_RESOLVED,
        AssuranceInboxItem,
    )
    from app.database.models.resource_mixins import SYSTEM_ACTOR
    from app.services.assurance_inbox import AssuranceInboxService

    db.flush()
    items = (
        db.query(AssuranceInboxItem)
        .filter(
            AssuranceInboxItem.tenant_id == check.tenant_id,
            AssuranceInboxItem.fingerprint == inbox_fingerprint(check.id),
            AssuranceInboxItem.state != INBOX_STATE_RESOLVED,
        )
        .all()
    )
    if not items or backlog(db, check):
        return False
    inbox = inbox or AssuranceInboxService()
    for item in items:
        inbox.resolve(
            db, item, admin=SYSTEM_ACTOR, disposition=DISPOSITION_FIXED,
            note="Cleared automatically: every judged evidence record of this check is sealed.",
        )
    db.flush()
    return True


def settle(db: Session, check: AssuranceCheck, row: Any, outcome: sealing.SealOutcome, *, now: datetime,
           inbox=None) -> str:
    """Stamp the attempt and follow it through: a success re-arms the
    tenant's exhausted rows and may clear the item; a failure that matters
    raises it. Returns the transition."""
    transition = stamp(row, outcome, now=now)
    db.flush()
    if transition == TRANSITION_SEALED:
        rearm(db, check.tenant_id, now=now)
        clear_if_sealed(db, check, inbox=inbox)
    elif transition in ALERTED:
        alert(db, check, reason=transition, error=outcome.error, detail=outcome.detail, inbox=inbox)
    return transition


def due(db: Session, model, *, now: datetime, exclude: Sequence[str] = ()) -> Optional[Any]:
    """The next due row of one kind, locked (another replica's pass skips it)."""
    q = db.query(model).filter(model.seal_state == SEAL_STATE_PENDING, model.seal_next_attempt_at <= now)
    if exclude:
        q = q.filter(~model.id.in_(list(exclude)))
    return q.order_by(model.seal_next_attempt_at, model.id).with_for_update(skip_locked=True).first()


__all__ = [
    "BACKOFF_BASE",
    "BACKOFF_CAP",
    "BACKOFF_JITTER",
    "ERROR_RUBRIC_UNSEALED",
    "ESCALATE_AFTER_ATTEMPTS",
    "GRADE_RETRY_AFTER_SECONDS",
    "INBOX_CATEGORY",
    "KINDS",
    "MAX_ATTEMPTS",
    "POLICY_BEST_EFFORT",
    "POLICY_FAIL_CLOSED",
    "REASON_GRADE_REFUSED",
    "action_id",
    "alert",
    "aware",
    "backlog",
    "backoff_delay",
    "clear_if_sealed",
    "counted",
    "due",
    "fail_closed",
    "held_records",
    "inbox_fingerprint",
    "late_context",
    "policy",
    "programme_off",
    "rearm",
    "seal_one",
    "seal_view",
    "settle",
    "stamp",
]
