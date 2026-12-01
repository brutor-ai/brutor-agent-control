# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Security notices to an administrator about their own account's second
factor (enabled, disabled, reset, a recovery code used, new codes), and to a
Portal end user whose second factor an administrator reset.

A notice never stops what it reports: the change is made and committed
first. A notice that cannot be sent is not dropped in silence either: it is
logged at ERROR and raises a system alert for the administrator's tenant
(one alert per tenant while it is open, its count bumped on each failure), so
the console shows that its administrators are not being told about changes
to their accounts. With email switched off (`BRUTOR_RESEND_API_KEY` unset)
nothing is sent and nothing fails.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Optional

log = logging.getLogger("brutor-mfa")

SOURCE = "email.security_notice"


def send(row: Any, kind: str, detail: str = "", db: Any = None) -> bool:
    """Send notice `kind` to the administrator `row`, after the change it
    reports was committed. Returns whether it was sent (or email is off); a
    failure is logged and alerted (in `db` when given, which is committed)."""
    try:
        from app.core.sync_bridge import block_on
        from app.services.email import EmailService

        block_on(EmailService().security_notice(row.email, row.full_name or row.username, kind, detail))
        return True
    except Exception as error:  # noqa: BLE001 - reported below, never raised
        log.error(
            "A security notice could not be sent: kind=%s admin_id=%s error=%s",
            kind, getattr(row, "id", None), type(error).__name__,
        )
        _alert(getattr(row, "tenant_id", None), kind, type(error).__name__, db)
        return False


def _alert(tenant_id: Optional[str], kind: str, error: str, session: Any = None) -> None:
    try:
        from ulid import ULID

        from app.database import SessionLocal
        from app.database.models.system_alert import SystemAlert

        dedup_key = f"{tenant_id or 'platform'}|downstream_provider|{SOURCE}|send_failed"
        message = (
            "An administrator or a Portal user was not told about a change to the second factor of their account: "
            f"the e-mail could not be sent (last notice: {kind}; error: {error}). Check the e-mail "
            "settings (BRUTOR_RESEND_API_KEY, BRUTOR_RESEND_FROM_EMAIL)."
        )
        db = session if session is not None else SessionLocal()
        try:
            existing = (
                db.query(SystemAlert)
                .filter(SystemAlert.dedup_key == dedup_key, SystemAlert.status.in_(("active", "acknowledged")))
                .first()
            )
            if existing is not None:
                existing.last_seen_at = datetime.now(timezone.utc)
                existing.occurrence_count = (existing.occurrence_count or 0) + 1
                existing.message = message
            else:
                db.add(
                    SystemAlert(
                        id=f"sysalert-{ULID()}",
                        tenant_id=tenant_id,
                        severity="high",
                        category="downstream_provider",
                        source=SOURCE,
                        resource_type="email",
                        resource_id=None,
                        resource_name="Security notices about second factors",
                        error_code="send_failed",
                        title="Security notices about second factors are not being sent",
                        message=message,
                        context={"last_kind": kind, "error": error},
                        status="active",
                        dedup_key=dedup_key,
                    )
                )
            db.commit()
        finally:
            if session is None:
                db.close()
    except Exception:  # noqa: BLE001
        log.error("The alert about an unsent security notice could not be raised either", exc_info=True)
