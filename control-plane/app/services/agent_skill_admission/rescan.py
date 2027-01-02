# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A published version, scanned again: when it is due, what the result means,
and the mark it leaves. The sweep that asks (`agent_skill_rescan_sweep.py`)
finds the versions and commits; the rules are here.

**Due** (`due`). A published, enabled version is due for a scanner its origin
requires when the newest evidence for its content hash is older than the
policy's `rescan_days`, was made by another scanner version than the images
pin, was never judged because the scanner was not required then, or is
missing. A scan that failed is tried again sooner (`RETRY_AFTER`), and once it
has failed `FAILURES_BEFORE_ALERT` times in a row at most once a day; a
partial analysis then waits for its ordinary turn, since the same files
mostly give the same partial result.

**Judged once** (`judge`). Every evidence row of the version's content is
judged one time and its result kept (`agent_skill_rescan_results`, unique per
evidence row):

* findings the policy blocks, with no exception: an alert, an audit entry and
  the mark. With `on_bad_rescan` `switch_off` the version is switched off as
  an administrator would (`agent_skill_admin.switch_off`), and the gateway
  refuses it by name, by id and in a run that has it activated. An
  administrator who switches it on again is not overruled by the same
  evidence, only by a new scan.
* a scan that failed or was partial never switches anything off. The third
  in a row alerts, unless an exception accepts the scanner's failure.
* a result the policy admits closes the alerts that are still open.

Who asked for the scan makes no difference: a scan by hand that finds
something in a published version is judged the same.

**The mark** (`marks`): a published version whose newest complete result is
findings the policy still blocks. An exception, a policy that accepts them or
a better result takes it away.

Copies already handed out are not recalled by any of this, and executions
that run now are not stopped (revocation does that).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session, load_only
from ulid import ULID

from app.constants.admin import AdminType
from app.constants.agent_skill import SkillStatus
from app.constants.agent_skill_admission import (
    FAILED_SCAN_STATUSES,
    PENDING_SCAN_STATUSES,
    SCANNER_VERSIONS,
    ExceptionKind,
    RescanAction,
    RescanOutcome,
    ScanStatus,
)
from app.constants.tenant import TenantResourceTypes
from app.database.models.agent_skill import AgentSkill
from app.database.models.agent_skill_admission import (
    AgentSkillRescanResult,
    AgentSkillScanEvidence,
    AgentSkillScanRequest,
)
from app.database.models.system_alert import SystemAlert
from app.services import admin_audit
from app.services.agent_skill_admission import decision
from app.services.agent_skill_admission.policy import AdmissionPolicy, PolicyInForce

#: Who acts, in the audit trail and on the rows.
ACTOR = "system:skill-rescan"

#: How long after the first and the second failure in a row the scan is tried again.
RETRY_AFTER = (timedelta(hours=1), timedelta(hours=6))
#: How long after each later one.
RETRY_AFTER_REPEATED = timedelta(days=1)
#: Failures in a row, from which on an administrator is told.
FAILURES_BEFORE_ALERT = 3

ALERT_CATEGORY = "resource_health"
ALERT_RESOURCE = "agent_skill"
FINDINGS_CODE = "skill_rescan_findings"
FAILED_CODE = "skill_rescan_failed"

NOT_RECALLED = "Copies that were already distributed or exported are not recalled."

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Due
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Due:
    since: datetime
    skill_id: str
    scanner_id: str


def _next_scan(newest: List[Any], policy: AdmissionPolicy, accepted: bool) -> datetime:
    """When the version is due, from the newest evidence rows (newest first,
    at most `FAILURES_BEFORE_ALERT`; `accepted`: an exception accepts the
    scanner's failure)."""
    if not newest:
        return _EPOCH
    last = newest[0]
    at = _utc(last.completed_at)
    if last.outcome == RescanOutcome.NOT_REQUIRED.value:
        return at
    if last.status in FAILED_SCAN_STATUSES and not accepted:
        failures = next((n for n, e in enumerate(newest) if e.status not in FAILED_SCAN_STATUSES), len(newest))
        if failures <= len(RETRY_AFTER):
            return at + min(RETRY_AFTER[failures - 1], timedelta(days=policy.rescan_days))
        if last.status != ScanStatus.INCOMPLETE.value:
            return at + min(RETRY_AFTER_REPEATED, timedelta(days=policy.rescan_days))
    elif last.scanner_version is not None and last.scanner_version != SCANNER_VERSIONS.get(last.scanner_id):
        return at
    return at + timedelta(days=policy.rescan_days)


def due(db: Session, tenant_id: str, policy: AdmissionPolicy, now: datetime,
        skill_id: Optional[str] = None) -> List[Due]:
    """The tenant's scans that are due and not pending, the longest due
    first (of one version, with `skill_id`)."""
    if not policy.rescan_days:
        return []
    of_tenant = [AgentSkill.tenant_id == tenant_id, AgentSkill.status == SkillStatus.PUBLISHED,
                 AgentSkill.enabled.is_(True), AgentSkill.content_hash.isnot(None)]
    if skill_id is not None:
        of_tenant.append(AgentSkill.id == skill_id)
    needs = {}
    for skill in db.query(AgentSkill).options(load_only(
            AgentSkill.id, AgentSkill.tenant_id, AgentSkill.content_hash, AgentSkill.origin_type,
            AgentSkill.source_digest)).filter(*of_tenant):
        required = decision.required_scanners(skill, policy)
        if required:
            needs[skill.id] = (skill, required)
    if not needs:
        return []
    E, R = AgentSkillScanEvidence, AgentSkillRescanResult
    rank = func.row_number().over(partition_by=(E.skill_id, E.scanner_id),
                                  order_by=(E.completed_at.desc(), E.id.desc())).label("rank")
    ranked = (select(E.skill_id, E.scanner_id, E.status, E.scanner_version, E.completed_at, R.outcome, rank)
              .join(AgentSkill, (AgentSkill.id == E.skill_id) & (AgentSkill.content_hash == E.content_hash))
              .outerjoin(R, R.evidence_id == E.id)
              .where(E.tenant_id == tenant_id, *of_tenant).subquery())
    newest: Dict[Tuple[str, str], List[Any]] = {}
    for row in db.execute(select(ranked).where(ranked.c.rank <= FAILURES_BEFORE_ALERT).order_by(ranked.c.rank)):
        newest.setdefault((row.skill_id, row.scanner_id), []).append(row)
    pending: Set[Tuple[str, str]] = {
        (s, scanner) for s, scanner in db.query(AgentSkillScanRequest.skill_id, AgentSkillScanRequest.scanner_id)
        .filter(AgentSkillScanRequest.tenant_id == tenant_id,
                AgentSkillScanRequest.status.in_(PENDING_SCAN_STATUSES))}
    out = []
    for sid, (skill, required) in needs.items():
        for scanner_id in required:
            if (sid, scanner_id) in pending:
                continue
            rows = newest.get((sid, scanner_id), [])
            accepted = bool(rows) and rows[0].status in FAILED_SCAN_STATUSES and decision.active_exception(
                db, skill, scanner_id, ExceptionKind.SCANNER_FAILURE, now) is not None
            since = _next_scan(rows, policy, accepted)
            if since <= now:
                out.append(Due(since, sid, scanner_id))
    return sorted(out, key=lambda d: (d.since, d.skill_id, d.scanner_id))


# ---------------------------------------------------------------------------
# Alerts and the audit trail
# ---------------------------------------------------------------------------


def _open_alert(db: Session, skill: AgentSkill, scanner_id: str, code: str) -> Tuple[str, Optional[SystemAlert]]:
    key = SystemAlert.compute_dedup_key(skill.tenant_id, ALERT_CATEGORY, f"skill.{skill.id}", f"{code}:{scanner_id}")
    row = (db.query(SystemAlert)
           .filter(SystemAlert.tenant_id == skill.tenant_id, SystemAlert.dedup_key == key,
                   SystemAlert.status.in_(("active", "acknowledged"))).first())
    return key, row


def _alert(db: Session, skill: AgentSkill, ev: AgentSkillScanEvidence, code: str, severity: str, title: str,
           message: str, context: Dict[str, Any], now: datetime) -> None:
    """Raise the alert, or count one more occurrence of the open one."""
    key, row = _open_alert(db, skill, ev.scanner_id, code)
    context = {"skill_id": skill.id, "skill_name": skill.name, "version": skill.version,
               "scanner_id": ev.scanner_id, "evidence_id": ev.id, "content_hash": ev.content_hash, **context}
    if row is not None:
        row.last_seen_at = now
        row.occurrence_count = (row.occurrence_count or 0) + 1
        row.severity, row.title, row.message, row.context = severity, title[:255], message, context
    else:
        db.add(SystemAlert(
            id=f"sysalert-{ULID()}", tenant_id=skill.tenant_id, severity=severity, category=ALERT_CATEGORY,
            source=f"skill.{skill.id}", resource_type=ALERT_RESOURCE, resource_id=skill.id,
            resource_name=skill.name, error_code=code, title=title[:255], message=message, context=context,
            status="active", first_seen_at=now, last_seen_at=now, dedup_key=key))
    db.flush()


def _close_alerts(db: Session, skill: AgentSkill, scanner_id: str, codes: Iterable[str], now: datetime) -> None:
    """Resolve what the new result answers. An acknowledged alert is its
    administrator's to close, as everywhere."""
    for code in codes:
        _key, row = _open_alert(db, skill, scanner_id, code)
        if row is not None and row.status == "active":
            row.status, row.resolved_at, row.resolved_by = "resolved", now, ACTOR
            row.resolution_note = "a newer scan of the same content is in order"
    db.flush()


def _audit(db: Session, skill: AgentSkill, action: str, details: Dict[str, Any]) -> None:
    from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger

    UnifiedAdminAuditLogger().log(
        action=action, db=db, admin_id=None, admin_type=AdminType.TENANT_ADMIN_TYPE,
        resource_type=TenantResourceTypes.AGENT_SKILLS.value, resource_id=skill.id, tenant_id=skill.tenant_id,
        details=admin_audit.event(before=None, after=None, request_id=None, details={
            "actor": ACTOR, "skill_name": skill.name, "version": skill.version, **details}))


# ---------------------------------------------------------------------------
# Judged once
# ---------------------------------------------------------------------------


def _blocked(db: Session, skill: AgentSkill, ev: AgentSkillScanEvidence, policy: AdmissionPolicy,
             now: datetime) -> bool:
    """Findings the policy blocks and no exception accepts."""
    return decision.blocks(ev, policy) and decision.active_exception(
        db, skill, ev.scanner_id, ExceptionKind.FINDINGS, now) is None


def _on_findings(db: Session, skill: AgentSkill, ev: AgentSkillScanEvidence, in_force: PolicyInForce,
                 now: datetime) -> RescanAction:
    from app.services import agent_skill_admin

    off = in_force.policy.on_bad_rescan == "switch_off"
    worst = ev.max_severity or "unknown"
    facts = {"scanner_id": ev.scanner_id, "evidence_id": ev.id, "content_hash": ev.content_hash,
             "max_severity": ev.max_severity, "findings_count": ev.findings_count,
             "policy_version": in_force.version, "switched_off": off}
    done = ("The policy switched the version off: the gateway refuses it. Grant an exception before you switch it on "
            "again, or publish a corrected version." if off else
            "The version is still on. Read the findings, then switch it off or revoke it, publish a corrected version, "
            "or grant an exception.")
    _alert(db, skill, ev, FINDINGS_CODE, "critical" if worst == "critical" else "high",
           f"Skill '{skill.name}' {skill.version}: a new scan has findings the policy blocks",
           f"{ev.scanner_id} scanned the published version {skill.version} of the skill '{skill.name}' again and "
           f"reported {ev.findings_count} finding(s), the worst {worst}. It would not be published now, and it is not "
           f"distributed any more. {done} {NOT_RECALLED}", facts, now)
    _audit(db, skill, "agent_skill_rescan_findings", facts)
    if not off:
        return RescanAction.ALERTED
    agent_skill_admin.switch_off(db, skill, actor=ACTOR, details={
        "reason": "on_bad_rescan", "scanner_id": ev.scanner_id, "evidence_id": ev.id,
        "policy_version": in_force.version})
    return RescanAction.SWITCHED_OFF


def _on_failure(db: Session, skill: AgentSkill, ev: AgentSkillScanEvidence, newest: List[AgentSkillScanEvidence],
                now: datetime) -> RescanAction:
    """Tell an administrator from the third failure in a row. Never more."""
    in_a_row = newest[:FAILURES_BEFORE_ALERT]
    if len(in_a_row) < FAILURES_BEFORE_ALERT or any(e.status not in FAILED_SCAN_STATUSES for e in in_a_row):
        return RescanAction.NONE
    if decision.active_exception(db, skill, ev.scanner_id, ExceptionKind.SCANNER_FAILURE, now) is not None:
        return RescanAction.NONE
    partial = ev.status == ScanStatus.INCOMPLETE.value
    why = ev.error_code or ", ".join(ev.incomplete_reasons or []) or ev.status
    _alert(db, skill, ev, FAILED_CODE, "medium",
           f"Skill '{skill.name}' {skill.version}: scanning it again keeps failing",
           f"{ev.scanner_id} did not finish a scan of the published version {skill.version} of the skill "
           f"'{skill.name}' {FAILURES_BEFORE_ALERT} times in a row, the last time with {why}"
           f"{' (only part of it was analysed)' if partial else ''}. Nothing was switched off. The last complete "
           "result counts until it is out of date; after that the version is not distributed.",
           {"status": ev.status, "error_code": ev.error_code}, now)
    return RescanAction.ALERTED


def judge(db: Session, skill: AgentSkill, in_force: PolicyInForce,
          now: Optional[datetime] = None) -> List[AgentSkillRescanResult]:
    """Judge every evidence row of the version's content that was not judged
    yet. The caller holds the version's row lock and commits; the version is
    published and enabled."""
    now = now or datetime.now(timezone.utc)
    E, R = AgentSkillScanEvidence, AgentSkillRescanResult
    judged = {i for (i,) in db.query(R.evidence_id).filter(
        R.tenant_id == skill.tenant_id, R.skill_id == skill.id, R.content_hash == skill.content_hash)}
    rows: Dict[str, List[AgentSkillScanEvidence]] = {}
    for ev in (db.query(E).filter(E.tenant_id == skill.tenant_id, E.skill_id == skill.id,
                                  E.content_hash == skill.content_hash)
               .order_by(E.completed_at.desc(), E.id.desc())):
        rows.setdefault(ev.scanner_id, []).append(ev)
    required = decision.required_scanners(skill, in_force.policy)
    out: List[AgentSkillRescanResult] = []
    for scanner_id in sorted(rows):
        newest = rows[scanner_id]
        complete = next((e for e in newest if e.status not in FAILED_SCAN_STATUSES), None)
        for ev in newest:
            if ev.id in judged:
                continue
            action = RescanAction.NONE
            if scanner_id not in required:
                outcome = RescanOutcome.NOT_REQUIRED
            elif ev.status in FAILED_SCAN_STATUSES:
                outcome = RescanOutcome.FAILED
                if ev is newest[0]:
                    action = _on_failure(db, skill, ev, newest, now)
            elif ev is not complete:
                outcome = RescanOutcome.SUPERSEDED
            elif _blocked(db, skill, ev, in_force.policy, now):
                outcome = RescanOutcome.FINDINGS
                action = _on_findings(db, skill, ev, in_force, now)
                _close_alerts(db, skill, scanner_id, [FAILED_CODE], now)
            else:
                outcome = RescanOutcome.PASSED
                _close_alerts(db, skill, scanner_id, [FINDINGS_CODE, FAILED_CODE], now)
            row = R(id=f"skrr-{ULID()}", tenant_id=skill.tenant_id, skill_id=skill.id, evidence_id=ev.id,
                    content_hash=ev.content_hash, scanner_id=scanner_id, outcome=outcome.value,
                    action=action.value, policy_version=in_force.version, created_at=now)
            db.add(row)
            out.append(row)
    db.flush()
    return out


# ---------------------------------------------------------------------------
# The mark
# ---------------------------------------------------------------------------


def marks(db: Session, skills: Iterable[AgentSkill], policy: AdmissionPolicy,
          now: Optional[datetime] = None) -> Dict[str, Dict[str, Any]]:
    """By skill id, for each of one tenant's `skills` (published ones) that
    has it: which scan has findings that would keep the version from being
    published now, and whether the version was switched off for it."""
    now = now or datetime.now(timezone.utc)
    of = {s.id: s for s in skills if s.status == SkillStatus.PUBLISHED and s.content_hash}
    if not of:
        return {}
    E, R = AgentSkillScanEvidence, AgentSkillRescanResult
    complete = (RescanOutcome.PASSED.value, RescanOutcome.FINDINGS.value)
    rank = func.row_number().over(partition_by=(E.skill_id, E.scanner_id),
                                  order_by=(E.completed_at.desc(), E.id.desc())).label("rank")
    ranked = (select(E.id, R.outcome, R.action, rank).join(R, R.evidence_id == E.id)
              .join(AgentSkill, (AgentSkill.id == E.skill_id) & (AgentSkill.content_hash == E.content_hash))
              .where(E.tenant_id == next(iter(of.values())).tenant_id, E.skill_id.in_(list(of)),
                     R.outcome.in_(complete)).subquery())
    found = db.execute(select(E, ranked.c.action).join(ranked, ranked.c.id == E.id)
                       .where(ranked.c.rank == 1, ranked.c.outcome == RescanOutcome.FINDINGS.value)
                       .order_by(E.completed_at.desc(), E.id.desc())).all()
    out: Dict[str, Dict[str, Any]] = {}
    for ev, action in found:
        skill = of[ev.skill_id]
        if ev.scanner_id not in decision.required_scanners(skill, policy) or not _blocked(db, skill, ev, policy, now):
            continue
        mark = {"scanner_id": ev.scanner_id, "evidence_id": ev.id, "max_severity": ev.max_severity,
                "findings_count": ev.findings_count, "scanned_at": _utc(ev.completed_at).isoformat(),
                "switched_off": action == RescanAction.SWITCHED_OFF.value and not skill.enabled}
        known = out.get(ev.skill_id)
        if known is None or (mark["switched_off"] and not known["switched_off"]):
            out[ev.skill_id] = mark
    return out
