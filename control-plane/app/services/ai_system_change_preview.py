# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Previewing a configuration change before it is applied

A saved configuration change is live at the gateway at once. A preview
answers, before anything is saved, *which recorded tasks would this change
block?*

## What a preview is

An administrator drafts a change to an AI System as a list of typed
operations (`app/services/ai_system_change_ops.py`). Brutor builds two
closures with the one closure resolver (`app/services/ai_system_closure.py`):

* **base**: the AI System's configuration as it is now;
* **draft**: the same, with the change made, inside a savepoint that is
  always rolled back. Nothing is written: the draft exists only as the
  closure it resolved to.

Both are stored on the preview (`AISystemChangePreview`) with the contract
diff between them (what the change widens and narrows). The preview is a
**draft contract**: never a contract version, never approved, promoted or
made active, and never read by the gateway's live decisions.

## Replaying it

Replaying a preview writes two replay runs of one suite (the one bound to the
gate, or one chosen): one of the base closure and one of the draft. The Core
Gateway executes both on the same path as a contract's replay
(`core-gateway/src/services/replay/`: the run names a preview side instead of
a contract, and the loader reads that closure; there is no other evaluator).
The comparison ([`compare`]) is draft against base, case by case and step by
step, so a difference the current configuration already has from the
recorded runs is not attributed to the change.

A replay run of a preview is never evidence for the lifecycle gate, which
counts runs of a contract only.

## Its lifecycle

* **open**: replayable and appliable;
* **stale**: the live configuration no longer resolves to the base it was
  built on (someone else changed it). Neither replayed nor applied: rebuild;
* **applied**: applied once, kept to read until it expires;
* **expired**: past `expires_at` ([`PREVIEW_TTL_DAYS`] after creation);
  refused, and deleted with its runs by the hourly sweep ([`purge_expired`]).

Every administrator of the tenant who can read the AI System can read its
previews (a preview is a review artifact); creating, replaying, applying and
discarding one need the AI System's update permission, and applying an
agent operation also the agent identities' write permission, as the routes
that make those writes need.

## Applying it

A deliberate, separate step. The operations are made again, by the same
code, in the request's transaction, each followed by the audit record and
cache invalidation its route would write. Refused when the preview is not
open; and refused, with nothing written, unless the live closure then hashes
to the previewed draft, so what is applied is what was previewed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session
from ulid import ULID

from app.core.refusal import Refusal
from app.database.models.ai_system_contract import hash_closure
from app.database.models.ai_system_replay import (
    PREVIEW_SIDE_BASE,
    PREVIEW_SIDE_DRAFT,
    PREVIEW_TTL_DAYS,
    REPLAY_RUNNING,
    TRIGGER_MANUAL,
    AISystemChangePreview,
    AISystemReplayCase,
    AISystemReplayRun,
    AISystemReplaySuite,
)
from app.database.models.resource_group import ResourceGroup
from app.services.ai_system_change_ops import Effect, apply_changes
from app.services.ai_system_closure import resolve_closure

STATUS_OPEN = "open"
STATUS_STALE = "stale"
STATUS_APPLIED = "applied"
STATUS_EXPIRED = "expired"

#: Refusal codes.
NO_CHANGE = "change_preview_no_change"
NOT_OPEN = "change_preview_not_open"
APPLY_DIVERGED = "change_preview_apply_diverged"

#: What a case's comparison says about the change, worst first.
CHANGE_BLOCKED = "blocked"          # a recorded step the base allows, the draft denies
CHANGE_HELD = "held"                # a recorded step the draft holds for approval, the base does not
CHANGE_UNBLOCKED = "unblocked"      # a recorded step the base denies, the draft allows
CHANGE_RELEASED = "released"        # a step the base holds for approval, the draft does not
CHANGE_NOT_EVALUATED = "not_evaluated"  # either side could not evaluate the case
CHANGE_UNCHANGED = "unchanged"
CHANGE_ORDER = (
    CHANGE_BLOCKED, CHANGE_HELD, CHANGE_UNBLOCKED, CHANGE_RELEASED,
    CHANGE_NOT_EVALUATED, CHANGE_UNCHANGED,
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


# ---------------------------------------------------------------------------
# Building
# ---------------------------------------------------------------------------


def draft_closure(db: Session, system: ResourceGroup, ops: List[Any], *, actor: Optional[str]) -> Tuple[Dict[str, Any], List[Effect]]:
    """The closure `system` would resolve to with `ops` made.

    The writes are made inside a savepoint that is rolled back whatever
    happens, so they never reach the database; the closure is resolved by
    the one resolver, reading them.
    """
    savepoint = db.begin_nested()
    try:
        effects = apply_changes(db, system, ops, actor=actor)
        db.flush()
        closure = resolve_closure(db, system)
    finally:
        savepoint.rollback()
        # The rolled-back writes must not survive in the identity map.
        db.expire_all()
    return closure, effects


def other_systems_of(db: Session, system: ResourceGroup, agent_ids: List[str]) -> Dict[str, List[str]]:
    """For each agent, the other AI Systems it acts as. A change to an
    agent's identity or grants reaches them too, and this preview replays
    this AI System's suite only."""
    from app.database.models.agent_identity import ResourceGroupAgentMember

    if not agent_ids:
        return {}
    out: Dict[str, List[str]] = {}
    for agent_id, group_id in (
        db.query(ResourceGroupAgentMember.agent_id, ResourceGroupAgentMember.group_id)
        .filter(
            ResourceGroupAgentMember.tenant_id == system.tenant_id,
            ResourceGroupAgentMember.agent_id.in_(sorted(set(agent_ids))),
            ResourceGroupAgentMember.group_id != system.id,
        )
        .order_by(ResourceGroupAgentMember.group_id)
    ):
        out.setdefault(agent_id, []).append(group_id)
    return out


def build(
    db: Session,
    system: ResourceGroup,
    ops: List[Any],
    *,
    note: Optional[str],
    created_by: Optional[str],
) -> Tuple[AISystemChangePreview, List[Effect]]:
    """Build and store a preview of `ops`. The caller commits."""
    from app.services.ai_system_contract_service import contract_closure_resolver, diff_closures

    base = resolve_closure(db, system)
    draft, effects = draft_closure(db, system, ops, actor=created_by)
    # The ids the build assigned are terms of the draft (a grant's id is),
    # so the stored change carries them and the apply makes the same rows.
    ops = [
        op.model_copy(update={"grant_id": effect.resource_id}) if op.op == "add_agent_grant" else op
        for op, effect in zip(ops, effects)
    ]
    base_hash, draft_hash = hash_closure(base), hash_closure(draft)
    if base_hash == draft_hash:
        raise Refusal(
            422, NO_CHANGE,
            "The change does not change anything the AI System's contract covers, so there "
            "is nothing to preview.",
        )
    now = _now()
    preview = AISystemChangePreview(
        id=f"cpv-{ULID()}",
        tenant_id=system.tenant_id,
        ai_system_id=system.id,
        note=note,
        changes=[op.model_dump(mode="json") for op in ops],
        base_closure=base,
        base_hash=base_hash,
        draft_closure=draft,
        draft_hash=draft_hash,
        diff_summary=diff_closures(base, draft, resolve_contract=contract_closure_resolver(db, system.tenant_id)),
        created_by=created_by,
        created_at=now,
        expires_at=now + timedelta(days=PREVIEW_TTL_DAYS),
    )
    db.add(preview)
    db.flush()
    return preview, effects


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------


def status_of(db: Session, system: ResourceGroup, preview: AISystemChangePreview, *, now: Optional[datetime] = None) -> str:
    now = now or _now()
    if _aware(preview.expires_at) <= now:
        return STATUS_EXPIRED
    if preview.applied_at is not None:
        return STATUS_APPLIED
    if hash_closure(resolve_closure(db, system)) != preview.base_hash:
        return STATUS_STALE
    return STATUS_OPEN


_NOT_OPEN_REASON = {
    STATUS_STALE: (
        "the AI System's configuration has changed since the preview was built, so it no "
        "longer previews a change to what is live; build a new preview"
    ),
    STATUS_APPLIED: "the change has been applied",
    STATUS_EXPIRED: "the preview has expired; build a new one",
}


def require_open(db: Session, system: ResourceGroup, preview: AISystemChangePreview, doing: str) -> None:
    state = status_of(db, system, preview)
    if state != STATUS_OPEN:
        raise Refusal(409, NOT_OPEN, f"The preview cannot be {doing}: {_NOT_OPEN_REASON[state]}.", status=state)


# ---------------------------------------------------------------------------
# Replaying
# ---------------------------------------------------------------------------


def request_replay(
    db: Session,
    system: ResourceGroup,
    preview: AISystemChangePreview,
    suite: AISystemReplaySuite,
    *,
    actor: Optional[str],
) -> Tuple[AISystemReplayRun, AISystemReplayRun]:
    """Write the two runs of `suite` the Core Gateway executes: base and draft."""
    require_open(db, system, preview, "replayed")
    runs = []
    for side in (PREVIEW_SIDE_BASE, PREVIEW_SIDE_DRAFT):
        run = AISystemReplayRun(
            id=f"rpr-{ULID()}",
            tenant_id=system.tenant_id,
            suite_id=suite.id,
            ai_system_id=system.id,
            contract_id=None,
            preview_id=preview.id,
            preview_side=side,
            status=REPLAY_RUNNING,
            triggered_by=TRIGGER_MANUAL,
            triggered_by_actor=actor,
        )
        db.add(run)
        runs.append(run)
    db.flush()
    return runs[0], runs[1]


def latest_pair(db: Session, preview: AISystemChangePreview) -> Tuple[Optional[AISystemReplayRun], Optional[AISystemReplayRun]]:
    """The latest draft run of the preview and the base run requested with it
    (same suite, the base run nearest before or at it)."""
    draft = (
        db.query(AISystemReplayRun)
        .filter(
            AISystemReplayRun.tenant_id == preview.tenant_id,
            AISystemReplayRun.preview_id == preview.id,
            AISystemReplayRun.preview_side == PREVIEW_SIDE_DRAFT,
        )
        .order_by(AISystemReplayRun.started_at.desc(), AISystemReplayRun.id.desc())
        .first()
    )
    if draft is None:
        return None, None
    base = (
        db.query(AISystemReplayRun)
        .filter(
            AISystemReplayRun.tenant_id == preview.tenant_id,
            AISystemReplayRun.preview_id == preview.id,
            AISystemReplayRun.preview_side == PREVIEW_SIDE_BASE,
            AISystemReplayRun.suite_id == draft.suite_id,
        )
        .order_by(AISystemReplayRun.started_at.desc(), AISystemReplayRun.id.desc())
        .first()
    )
    return base, draft


# ---------------------------------------------------------------------------
# Comparing
# ---------------------------------------------------------------------------

_ALLOWED, _HELD, _DENIED = "allowed", "approval_required", "denied"


def _kind(verdict: Any) -> str:
    """A step verdict as the core serialises it (`ActionVerdict`)."""
    if verdict == "Allowed":
        return _ALLOWED
    if isinstance(verdict, dict):
        if "ApprovalRequired" in verdict:
            return _HELD
        if "Denied" in verdict:
            return _DENIED
    return _DENIED  # unreadable: never read as allowed


def _reason(verdict: Any) -> Optional[str]:
    if isinstance(verdict, dict):
        for key in ("Denied", "ApprovalRequired"):
            if key in verdict:
                return str(verdict[key])
    return None


@dataclass
class StepChange:
    index: int
    target: Optional[str]
    base: str
    draft: str
    reason: Optional[str]


@dataclass
class CaseChange:
    case_id: str
    change: str
    base_verdict: Optional[str]
    draft_verdict: Optional[str]
    is_critical: bool = False
    source_run_id: Optional[str] = None
    stratum: Optional[str] = None
    steps: List[StepChange] = field(default_factory=list)


def _steps(entry: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
    return {int(a["index"]): a for a in entry.get("changed_actions") or [] if isinstance(a, dict) and "index" in a}


def compare_case(case_id: str, base: Optional[Dict[str, Any]], draft: Optional[Dict[str, Any]]) -> CaseChange:
    """Draft against base for one case's results.

    A run lists a step only where its verdict differs from what was recorded
    or holds it for approval; a step one side lists and the other does not
    is, on the other side, as recorded (`was_allowed`)."""
    if not base or not draft or "removed" in base or "removed" in draft:
        return CaseChange(case_id, CHANGE_NOT_EVALUATED,
                          (base or {}).get("verdict"), (draft or {}).get("verdict"))
    if "failed" in (base.get("verdict"), draft.get("verdict")):
        return CaseChange(case_id, CHANGE_NOT_EVALUATED, base.get("verdict"), draft.get("verdict"),
                          bool(draft.get("is_critical")))
    b, d = _steps(base), _steps(draft)
    steps: List[StepChange] = []
    for index in sorted(set(b) | set(d)):
        ref = b.get(index) or d.get(index)
        recorded = _ALLOWED if ref.get("was_allowed") else _DENIED
        bk = _kind(b[index]["verdict"]) if index in b else recorded
        dk = _kind(d[index]["verdict"]) if index in d else recorded
        if bk != dk:
            steps.append(StepChange(
                index=index, target=ref.get("target"), base=bk, draft=dk,
                reason=_reason(d[index]["verdict"]) if index in d else None,
            ))
    kinds = {(s.base, s.draft) for s in steps}
    if any(dk == _DENIED for _, dk in kinds):
        change = CHANGE_BLOCKED
    elif any(dk == _HELD for _, dk in kinds):
        change = CHANGE_HELD
    elif any(bk == _DENIED for bk, _ in kinds):
        change = CHANGE_UNBLOCKED
    elif steps:
        change = CHANGE_RELEASED
    else:
        change = CHANGE_UNCHANGED
    return CaseChange(case_id, change, base.get("verdict"), draft.get("verdict"),
                      bool(draft.get("is_critical")), steps=steps)


def compare(db: Session, base: AISystemReplayRun, draft: AISystemReplayRun) -> List[CaseChange]:
    """Every case of the pair, worst change first."""
    def by_case(run):
        return {e.get("case_id"): e for e in (run.case_results or []) if isinstance(e, dict)}

    b, d = by_case(base), by_case(draft)
    cases = {
        c.id: c
        for c in db.query(AISystemReplayCase).filter(
            AISystemReplayCase.tenant_id == draft.tenant_id,
            AISystemReplayCase.id.in_(sorted(set(b) | set(d))),
        )
    }
    out = []
    for case_id in sorted(set(b) | set(d)):
        change = compare_case(case_id, b.get(case_id), d.get(case_id))
        case = cases.get(case_id)
        if case is not None:
            change.source_run_id = case.source_run_id
            change.stratum = case.stratum
            change.is_critical = case.criticality == "critical"
        out.append(change)
    out.sort(key=lambda c: (CHANGE_ORDER.index(c.change), not c.is_critical, c.case_id))
    return out


# ---------------------------------------------------------------------------
# Applying
# ---------------------------------------------------------------------------


def apply(db: Session, system: ResourceGroup, preview: AISystemChangePreview, ops: List[Any], *, actor: Optional[str]) -> List[Effect]:
    """Make the previewed writes for real, in the caller's transaction.

    Refuses unless the preview is open, and unless the live closure then
    hashes to the previewed draft; the caller rolls back on a refusal, so
    nothing is written."""
    require_open(db, system, preview, "applied")
    effects = apply_changes(db, system, ops, actor=actor)
    db.flush()
    db.expire_all()
    live = hash_closure(resolve_closure(db, system))
    if live != preview.draft_hash:
        raise Refusal(
            409, APPLY_DIVERGED,
            "Applying the change would not produce the configuration that was previewed, so "
            "nothing was applied. Build a new preview.",
            previewed=preview.draft_hash, would_be=live,
        )
    preview.applied_at = _now()
    preview.applied_by = actor
    db.flush()
    return effects


# ---------------------------------------------------------------------------
# Expiry
# ---------------------------------------------------------------------------


def purge_expired(db: Session, *, now: Optional[datetime] = None) -> int:
    """Delete every expired preview (its runs go with it). Returns how many.
    The caller commits."""
    now = now or _now()
    ids = [r[0] for r in db.query(AISystemChangePreview.id).filter(AISystemChangePreview.expires_at <= now)]
    if not ids:
        return 0
    db.query(AISystemReplayRun).filter(AISystemReplayRun.preview_id.in_(ids)).delete(synchronize_session=False)
    db.query(AISystemChangePreview).filter(AISystemChangePreview.id.in_(ids)).delete(synchronize_session=False)
    db.flush()
    return len(ids)


__all__ = [
    "CHANGE_ORDER",
    "CaseChange",
    "STATUS_APPLIED",
    "STATUS_EXPIRED",
    "STATUS_OPEN",
    "STATUS_STALE",
    "StepChange",
    "apply",
    "build",
    "compare",
    "compare_case",
    "draft_closure",
    "latest_pair",
    "other_systems_of",
    "purge_expired",
    "request_replay",
    "require_open",
    "status_of",
]
