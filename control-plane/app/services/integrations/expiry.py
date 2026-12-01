# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Rotation reminders and the expiry of integration credentials

Once an hour, under its own leader lease, on the identity detector's
scheduler (`app/services/identity_detection/scheduler.py`):

| When | What |
|---|---|
| 14 days before `expires_at`, the credential not revoked | the Inbox item `integration:expiring:<id>` (category `integration`, `warning`): "Integration credential '<name>' of <source>: expiry date: <date>", action **Rotate** (a secret) or **Renew** |
| 3 days before | the same item, `critical` |
| `expires_at` passed | the admin audit entry `integration_credential.expire`; the reminder resolved as `expired`; the item `integration:expired:<id>` (`warning`) raised. Once |
| a rotation or a renewal | the reminder resolved as `fixed` (`app/services/integration_credentials.py`) |
| `previous_key_expires_at` passed | the replaced secret's hash cleared |

Besides, the `jti` rows of partner tokens that expired more than five minutes
ago are deleted (a used token is refused by its expiry from then on).

The items are native (no `source`), of no AI System, never health-exempt,
and notified through the category's subscriptions like every Inbox item. The
actor of everything here is `system:integration-guard`.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta
from typing import Any, Dict, Optional

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.constants.integrations import AUTH_METHOD_SECRET
from app.database.models.assurance_inbox import (
    INBOX_STATE_RESOLVED,
    SYSTEM_DISPOSITIONS,
    AssuranceInboxItem,
)
from app.database.models.integration_credential import IntegrationCredential
from app.services.integrations import clock, oidc_auth
from app.services.integrations.abuse import INBOX_CATEGORY, bind_time
from app.services.integrations.principal import SYSTEM_ACTOR, record_system_action

log = logging.getLogger("brutor-integration-expiry")

LEASE_NAME = "integration_credential_expiry"
#: How often the task runs.
INTERVAL = timedelta(hours=1)
REMIND_WARNING = timedelta(days=14)
REMIND_CRITICAL = timedelta(days=3)
#: How long after an expiry the task still looks at a credential (the
#: expiry is handled on the first run after it; this bounds each run).
EXPIRED_HORIZON = timedelta(days=30)
#: Credentials handled per run, nearest expiry first; the rest wait.
MAX_PER_RUN = 1000

_SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}
(DISPOSITION_EXPIRED,) = SYSTEM_DISPOSITIONS


def expiring_fingerprint(credential_id: str) -> str:
    return f"integration:expiring:{credential_id}"


def expired_fingerprint(credential_id: str) -> str:
    return f"integration:expired:{credential_id}"


def action_of(credential: IntegrationCredential) -> str:
    return "Rotate" if credential.auth_method == AUTH_METHOD_SECRET else "Renew"


def _date(value: datetime) -> str:
    return clock.aware(value).strftime("%Y-%m-%d")


def _inbox():
    from app.services.assurance_inbox import AssuranceInboxService

    return AssuranceInboxService()


def _evidence(credential: IntegrationCredential) -> Dict[str, Any]:
    return {
        "credential_id": credential.id,
        "credential_name": credential.name,
        "source_name": credential.source_name,
        "auth_method": credential.auth_method,
        "expires_at": clock.aware(credential.expires_at).isoformat(),
        "action": action_of(credential),
        "route": f"/v1/admin/integration-credentials/{credential.id}/{action_of(credential).lower()}",
    }


def _open(db: Session, tenant_id: str, fingerprint: str) -> Optional[AssuranceInboxItem]:
    return (
        db.query(AssuranceInboxItem)
        .filter(
            AssuranceInboxItem.tenant_id == tenant_id,
            AssuranceInboxItem.fingerprint == fingerprint,
            AssuranceInboxItem.state != INBOX_STATE_RESOLVED,
        )
        .first()
    )


def _ever(db: Session, tenant_id: str, fingerprint: str) -> bool:
    return (
        db.query(AssuranceInboxItem.id)
        .filter(AssuranceInboxItem.tenant_id == tenant_id, AssuranceInboxItem.fingerprint == fingerprint)
        .first()
        is not None
    )


def tick(db: Session, credential: IntegrationCredential, now: datetime) -> Optional[str]:
    """What one run does for one credential; returns what it raised or did
    (`warning`, `critical`, `expired`) or None. Flushes."""
    if credential.revoked_at is not None:
        return None
    expires = clock.aware(credential.expires_at)
    reminder = _open(db, credential.tenant_id, expiring_fingerprint(credential.id))
    title = f"Integration credential '{credential.name}' of {credential.source_name}: expiry date: {_date(expires)}"
    if now >= expires:
        if _ever(db, credential.tenant_id, expired_fingerprint(credential.id)):
            return None
        record_system_action(
            db,
            tenant_id=credential.tenant_id,
            action="integration_credential.expire",
            resource_type="integration_credential",
            resource_id=credential.id,
            details={"expires_at": expires.isoformat(), "source_name": credential.source_name,
                     "auth_method": credential.auth_method},
        )
        if reminder is not None:
            _inbox().resolve(
                db, reminder, admin=SYSTEM_ACTOR, disposition=DISPOSITION_EXPIRED,
                note="The credential expired before it was rotated or renewed.", by_system=True,
            )
        item = _inbox().raise_item(
            db,
            tenant_id=credential.tenant_id,
            category=INBOX_CATEGORY,
            severity="warning",
            fingerprint=expired_fingerprint(credential.id),
            title=f"Integration credential '{credential.name}' of {credential.source_name}: expired, expiry date: {_date(expires)}",
            evidence=_evidence(credential),
        )
        if item is None:
            raise RuntimeError(f"the expiry of integration credential {credential.id} could not be raised")
        return "expired"
    if now >= expires - REMIND_CRITICAL:
        severity = "critical"
    elif now >= expires - REMIND_WARNING:
        severity = "warning"
    else:
        return None
    if reminder is not None and _SEVERITY_RANK[reminder.severity] >= _SEVERITY_RANK[severity] and reminder.title == title:
        return None
    item = _inbox().raise_item(
        db,
        tenant_id=credential.tenant_id,
        category=INBOX_CATEGORY,
        severity=severity,
        fingerprint=expiring_fingerprint(credential.id),
        title=title,
        evidence=_evidence(credential),
    )
    if item is None:
        raise RuntimeError(f"the reminder of integration credential {credential.id} could not be raised")
    item.title = title
    db.flush()
    return severity


def clear_previous_secrets(db: Session, now: datetime) -> int:
    """Clear the replaced secrets whose overlap has ended. Flushes."""
    return db.execute(
        update(IntegrationCredential)
        .where(
            IntegrationCredential.previous_key_expires_at.isnot(None),
            IntegrationCredential.previous_key_expires_at <= bind_time(db, now),
        )
        .values(previous_key_hash=None, previous_key_expires_at=None)
        .execution_options(synchronize_session=False)
    ).rowcount


def run_once(db: Optional[Session] = None, now: Optional[datetime] = None) -> Dict[str, int]:
    """One run over every tenant. Commits per credential, so one bad row
    does not hold the others back."""
    own = db is None
    if own:
        from app.database import SessionLocal

        db = SessionLocal()
    now = now or clock.now()
    totals = {"cleared": 0, "token_uses_pruned": 0, "warning": 0, "critical": 0, "expired": 0, "failed": 0}
    try:
        totals["cleared"] = clear_previous_secrets(db, now)
        totals["token_uses_pruned"] = oidc_auth.prune_token_uses(db, now)
        db.commit()
        due = (
            db.query(IntegrationCredential)
            .filter(
                IntegrationCredential.revoked_at.is_(None),
                IntegrationCredential.expires_at <= bind_time(db, now + REMIND_WARNING),
                IntegrationCredential.expires_at > bind_time(db, now - EXPIRED_HORIZON),
            )
            .order_by(IntegrationCredential.expires_at.asc())
            .limit(MAX_PER_RUN)
            .all()
        )
        for credential in due:
            try:
                done = tick(db, credential, now)
                db.commit()
                if done:
                    totals[done] += 1
            except Exception:  # noqa: BLE001 - one credential never stops the run
                db.rollback()
                totals["failed"] += 1
                log.exception("integration expiry: credential %s failed", credential.id)
        return totals
    finally:
        if own:
            db.close()


_due_lock = threading.Lock()
_last_run: Optional[float] = None


def run_if_due() -> Optional[Dict[str, int]]:
    """`run_once` when an hour has passed since this process last ran it.
    Called on every tick of the identity detector's scheduler, under this
    task's own leader lease; a run on another worker in between only makes
    this one find nothing to do."""
    global _last_run
    with _due_lock:
        now = time.monotonic()
        if _last_run is not None and now - _last_run < INTERVAL.total_seconds():
            return None
        _last_run = now
    totals = run_once()
    if totals.get("warning") or totals.get("critical") or totals.get("expired") or totals.get("failed"):
        log.info("integration expiry run: %s", totals)
    return totals


__all__ = [
    "INTERVAL",
    "LEASE_NAME",
    "action_of",
    "clear_previous_secrets",
    "expired_fingerprint",
    "expiring_fingerprint",
    "run_if_due",
    "run_once",
    "tick",
]
