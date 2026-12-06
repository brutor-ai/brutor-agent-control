# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An AI System's liveness expectation: how often it is expected to run.

What `GET|PUT /v1/admin/ai-systems/{id}/liveness` and configuration as code
(the `AISystem` kind's `liveness`) both read and write, so there is one
path. Without a stored expectation a system has the default of its kind
(`default_mode_for`), one run an hour, five minutes' grace. The caller owns
the transaction.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import HTTPException
from sqlalchemy.orm import Session
from ulid import ULID

from app.database.models.ai_system_liveness import (
    DEFAULT_GRACE_SECONDS,
    DEFAULT_WINDOW_SECONDS,
    LIVENESS_MODES,
    AISystemLivenessExpectation,
)
from app.services import admin_audit
from app.services.liveness_learning import default_mode_for

#: The fields an operator sets (`PUT …/liveness`).
FIELDS = ("mode", "expected_min_runs", "window_seconds", "grace_seconds", "enabled", "max_quiet_processed_seconds")


def stored(db: Session, tenant_id: str, system_id: str) -> Optional[AISystemLivenessExpectation]:
    return (
        db.query(AISystemLivenessExpectation)
        .filter(AISystemLivenessExpectation.tenant_id == tenant_id,
                AISystemLivenessExpectation.ai_system_id == system_id)
        .first()
    )


def default_for(tenant_id: str, system: Any) -> AISystemLivenessExpectation:
    """The expectation a system without a stored one has (unsaved)."""
    return AISystemLivenessExpectation(
        id="",
        tenant_id=tenant_id,
        ai_system_id=system.id,
        mode=default_mode_for(system.system_kind),
        expected_min_runs=1,
        window_seconds=DEFAULT_WINDOW_SECONDS,
        grace_seconds=DEFAULT_GRACE_SECONDS,
        enabled=True,
        accepted_from_learned=False,
    )


def get_or_default(db: Session, tenant_id: str, system: Any) -> AISystemLivenessExpectation:
    """The stored expectation, or the unsaved default of the system's kind."""
    return stored(db, tenant_id, system.id) or default_for(tenant_id, system)


def settings_of(row: AISystemLivenessExpectation) -> Dict[str, Any]:
    return {f: getattr(row, f) for f in FIELDS}


def put_liveness(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, system: Any,
                 fields: Dict[str, Any], logger: Any) -> AISystemLivenessExpectation:
    """Set the fields given (the others stay as they are, or take the kind's
    default on a first write), audited. A value typed by hand is no longer the
    learned proposal. The caller commits."""
    mode = fields.get("mode")
    if mode is not None and mode not in LIVENESS_MODES:
        raise HTTPException(status_code=422, detail=f"mode must be one of {sorted(LIVENESS_MODES)}")
    unknown = set(fields) - set(FIELDS)
    if unknown:
        raise HTTPException(status_code=422, detail=f"not liveness settings: {', '.join(sorted(unknown))}")
    row = stored(db, tenant_id, system.id)
    before = admin_audit.snapshot(row)
    if row is None:
        row = AISystemLivenessExpectation(
            id=f"live-{ULID()}",
            tenant_id=tenant_id,
            ai_system_id=system.id,
            mode=default_mode_for(system.system_kind),
            created_by=getattr(admin, "username", None),
        )
        db.add(row)
    for field, value in fields.items():
        setattr(row, field, value)
    row.accepted_from_learned = False
    admin_audit.record(request, db, admin, admin_type, action="ai_system_liveness_update",
                       resource_type="ai_system_liveness", before=before, after=row)
    db.flush()
    logger.info("Liveness expectation updated",
                context={"tenant_id": tenant_id, "ai_system_id": system.id, "mode": row.mode})
    return row


__all__ = ["FIELDS", "default_for", "get_or_default", "put_liveness", "settings_of", "stored"]
