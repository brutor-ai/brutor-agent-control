# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Enforce run policies that can never pass, in the Assurance Inbox

A run policy can rot after its save: a grant, an extractor, a trust flag or
a server removed can leave an `enforce` rule whose prerequisite can never
happen, and every call it applies to is then refused. The lifecycle gate
stops such a rule reaching production; this module finds it once the system
is already there.

Whenever the save-time checks run for an `active` AI System (a read of its
run policies, a save of one of them, the lifecycle gate) and an enabled
`enforce` rule has a blocking check, one critical Inbox item is raised per
system, rule and check code: "Run policy '<id>' is in enforce but can never
pass: <message>". The item is resolved when the check clears (or the rule is
disabled, switched to `audit`, deleted, or the system leaves `active`).

The assurance scheduler's tick runs `run_once` under its own lease; it
sweeps every `active` system with an enabled `enforce` rule once an hour,
so a rule rotted by a grant removal is raised without anyone opening it.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set

from sqlalchemy.orm import Session

from app.database.models.ai_asset import LIFECYCLE_ACTIVE
from app.database.models.assurance_inbox import DISPOSITION_FIXED, INBOX_STATE_RESOLVED, AssuranceInboxItem
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.run_policy import RunPolicy
from app.services.assurance_inbox import AssuranceInboxService
from app.services.tenant import plan_pause, standing

log = logging.getLogger("brutor.run-policy-checks")

INBOX_CATEGORY = "run_policy"
LEASE_NAME = "run_policy_check_findings"
SWEEP_INTERVAL_SECONDS = 3600
SYSTEM_ACTOR = "system:run-policy-checks"
_PREFIX = "run_policy:blocked"

_last_sweep: Optional[float] = None


def fingerprint(system_id: str, policy_id: str, code: str) -> str:
    return f"{_PREFIX}:{system_id}:{policy_id}:{code}"


def _system_prefix(system_id: str) -> str:
    return f"{_PREFIX}:{system_id}:"


def blocking(row: Mapping[str, Any], checks: Iterable[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
    """The checks of an enabled `enforce` rule that block it, one per code."""
    if not (row.get("enabled") and row.get("mode") == "enforce"):
        return []
    seen: Dict[str, Mapping[str, Any]] = {}
    for c in checks:
        if c.get("severity") == "blocking_in_enforce" and c["code"] not in seen:
            seen[c["code"]] = c
    return list(seen.values())


def sync(db: Session, system: Any, rows: Iterable[Mapping[str, Any]], results: Mapping[str, List[Mapping[str, Any]]],
         *, complete: bool, inbox: Optional[AssuranceInboxService] = None) -> Dict[str, int]:
    """Raise the items of `results` (`{policy id: checks}`, the rules in
    `rows`) and resolve those that cleared. `complete`: `results` covers
    every rule of the system, so an item of a rule not in it is resolved
    too. A system not `active` raises nothing and has every item resolved.
    Flushes; the caller commits."""
    inbox = inbox or AssuranceInboxService()
    active = system.lifecycle_stage == LIFECYCLE_ACTIVE
    current: Set[str] = set()
    covered = set(results)
    raised = 0
    if active:
        for row in rows:
            if row["id"] not in results:
                continue
            for c in blocking(row, results[row["id"]]):
                fp = fingerprint(system.id, row["id"], c["code"])
                current.add(fp)
                item = inbox.raise_item(
                    db,
                    tenant_id=system.tenant_id,
                    category=INBOX_CATEGORY,
                    severity="critical",
                    fingerprint=fp,
                    title=f"Run policy '{row['id']}' is in enforce but can never pass: {c['message']}",
                    ai_system_id=system.id,
                    evidence={
                        "policy_id": row["id"],
                        "code": c["code"],
                        "reason": c.get("reason"),
                        "docs_url": c.get("docs_url"),
                        "link": {"label": "Open the run policy",
                                 "route": f"/v1/admin/ai-systems/{system.id}/run-policies/{row['id']}"},
                    },
                )
                raised += int(item is not None)
    resolved = 0
    open_items = (
        db.query(AssuranceInboxItem)
        .filter(
            AssuranceInboxItem.tenant_id == system.tenant_id,
            AssuranceInboxItem.category == INBOX_CATEGORY,
            AssuranceInboxItem.state != INBOX_STATE_RESOLVED,
            AssuranceInboxItem.fingerprint.like(_system_prefix(system.id) + "%"),
        )
        .all()
    )
    for item in open_items:
        policy_id = item.fingerprint[len(_system_prefix(system.id)):].rsplit(":", 1)[0]
        if item.fingerprint in current or (not complete and active and policy_id not in covered):
            continue
        inbox.resolve(
            db, item, admin=SYSTEM_ACTOR, disposition=DISPOSITION_FIXED,
            note="Cleared automatically: the run policy's checks no longer block it (fixed, switched to audit, "
                 "disabled or deleted), or the AI System left active.",
        )
        resolved += 1
    db.flush()
    return {"raised": raised, "resolved": resolved}


def sweep_system(db: Session, system: Any) -> Dict[str, int]:
    """Run every rule's checks of one system and sync its items."""
    from app.services import run_policy_checks as checks

    policies = db.query(RunPolicy).filter(RunPolicy.tenant_id == system.tenant_id,
                                          RunPolicy.group_id == system.id).all()
    rows = [checks.policy_row(p) for p in policies]
    results = checks.checks_by_policy(db, system, policies) if system.lifecycle_stage == LIFECYCLE_ACTIVE else {}
    return sync(db, system, rows, results, complete=True)


def sweep(db: Session) -> Dict[str, int]:
    """Every `active` AI System with an enabled `enforce` rule, and every
    system that still has an open item. One system's failure does not stop
    the rest; each commits on its own."""
    totals = {"raised": 0, "resolved": 0}
    with_rules = {
        (t, g) for t, g in plan_pause.running(standing.working(
            db.query(RunPolicy.tenant_id, RunPolicy.group_id), RunPolicy.tenant_id, standing.START_WORK), RunPolicy.group_id)
        .filter(RunPolicy.enabled.is_(True), RunPolicy.mode == "enforce").distinct()
    }
    with_items = {
        (t, s) for t, s in plan_pause.running(standing.working(
            db.query(AssuranceInboxItem.tenant_id, AssuranceInboxItem.ai_system_id), AssuranceInboxItem.tenant_id,
            standing.START_WORK), AssuranceInboxItem.ai_system_id)
        .filter(AssuranceInboxItem.category == INBOX_CATEGORY, AssuranceInboxItem.state != INBOX_STATE_RESOLVED,
                AssuranceInboxItem.fingerprint.like(_PREFIX + ":%")).distinct()
    }
    for tenant_id, system_id in sorted(with_rules | with_items, key=lambda k: (k[0] or "", k[1] or "")):
        system = (
            db.query(ResourceGroup)
            .filter(ResourceGroup.id == system_id, ResourceGroup.tenant_id == tenant_id,
                    ResourceGroup.group_type == GroupType.AI_SYSTEM)
            .first()
        )
        if system is None:
            continue
        if (tenant_id, system_id) not in with_items and system.lifecycle_stage != LIFECYCLE_ACTIVE:
            continue
        try:
            stats = sweep_system(db, system)
            db.commit()
        except Exception:  # noqa: BLE001 — one system must not stop the sweep
            db.rollback()
            log.exception("run policy checks: sweep failed for %s", system_id)
            continue
        for k in totals:
            totals[k] += stats[k]
    return totals


def run_once(*, force: bool = False) -> Dict[str, int]:
    """One sweep in its own session, at most once an hour (the scheduler
    ticks more often)."""
    global _last_sweep
    from app.database import SessionLocal

    now = time.monotonic()
    if not force and _last_sweep is not None and now - _last_sweep < SWEEP_INTERVAL_SECONDS:
        return {"raised": 0, "resolved": 0}
    _last_sweep = now
    db = SessionLocal()
    try:
        return sweep(db)
    except Exception:  # noqa: BLE001 — never fails its caller
        db.rollback()
        log.exception("run policy checks: sweep crashed")
        return {"raised": 0, "resolved": 0}
    finally:
        db.close()


__all__ = ["INBOX_CATEGORY", "LEASE_NAME", "SWEEP_INTERVAL_SECONDS", "blocking", "fingerprint", "run_once",
           "sweep", "sweep_system", "sync"]
