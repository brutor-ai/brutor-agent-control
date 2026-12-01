# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Certificate denials: an agent's X.509-SVIDs denied before they expire

An administrator denies one certificate of an agent identity (a lost host,
a leaked key) by the RFC 8705 `x5t#S256` thumbprint of its leaf
(`agent_certificate_denials`). Every gateway replica holds the tenant's
denials and refuses a denied certificate on every request: directly, when it
is forwarded by a trusted proxy, and under a bearer token on a mutual-TLS
connection.

A denial is per certificate, not per agent: the agent's next SVID has
another thumbprint, so a denial never makes the agent's credential forms
unpresentable. The per-agent switch stays the agent's revocation.

* `create` validates a denial (422 `certificate_denial_invalid` with its
  `problem`, 409 `certificate_denial_exists`, 409 `certificate_denial_limit`)
  and adds it; the route audits it and tells the gateways after the commit.
* `live_counts` counts each agent's live denials (whose certificate has not
  expired, or whose expiry is not known) in one grouped query.
* `sweep` prunes the denials whose certificate expired more than 7 days ago
  (an expired certificate authenticates nothing), once a day, with one
  system audit entry per tenant and batch. The gateways' 30-second poll
  drops them from memory; nothing they refuse changes.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from ulid import ULID

from app.core.refusal import Refusal
from app.database.models.agent_certificate_denial import AgentCertificateDenial
from app.services import trust_bundle_pem

log = logging.getLogger("brutor-certificate-denials")

#: The most denials one tenant holds.
MAX_DENIALS_PER_TENANT = 10_000
#: How long after its certificate's notAfter a denial is kept.
PRUNE_AFTER = timedelta(days=7)
#: How often the sweep prunes.
SWEEP_INTERVAL_S = 86_400
MAX_REASON = 500
LEASE_NAME = "certificate_denial_sweep"
SYSTEM_ACTOR = "system:certificate-denial-sweep"

_X5T = re.compile(r"[A-Za-z0-9_-]{43}")

#: The problems of `certificate_denial_invalid`, in the order they are judged.
PROBLEMS = ("both_set", "none_set", "x5t_invalid", "pem_unreadable", "pem_not_leaf", "wrong_agent", "reason_length")


def _invalid(problem: str, message: str) -> Refusal:
    return Refusal(422, "certificate_denial_invalid", message, problem=problem)


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def view(row: AgentCertificateDenial) -> Dict[str, Any]:
    """A denial as every answer and the audit trail show it."""
    def iso(value: Optional[datetime]) -> Optional[str]:
        value = _aware(value)
        return value.isoformat() if value is not None else None

    return {
        "id": row.id,
        "agent_id": row.agent_id,
        "x5t_s256": row.x5t_s256,
        "spiffe_id": row.spiffe_id,
        "not_after": iso(row.not_after),
        "reason": row.reason,
        "created_by": row.created_by,
        "created_at": iso(row.created_at),
    }


def _live(now: datetime):
    return or_(AgentCertificateDenial.not_after.is_(None), AgentCertificateDenial.not_after > now)


def live_counts(db: Session, tenant_id: str, agent_ids: Iterable[str]) -> Dict[str, int]:
    """Each of `agent_ids`' live denials, in one grouped query (an agent with
    none is left out)."""
    ids = [i for i in dict.fromkeys(agent_ids) if i]
    if not ids:
        return {}
    now = datetime.now(timezone.utc)
    return {
        agent_id: int(n)
        for agent_id, n in db.query(AgentCertificateDenial.agent_id, func.count(AgentCertificateDenial.id))
        .filter(
            AgentCertificateDenial.tenant_id == tenant_id,
            AgentCertificateDenial.agent_id.in_(ids),
            _live(now),
        )
        .group_by(AgentCertificateDenial.agent_id)
        .all()
    }


def list_of(
    db: Session, tenant_id: str, agent_id: str, *, limit: int, offset: int
) -> Tuple[List[AgentCertificateDenial], int]:
    """A page of the agent's denials, newest first, and how many it has."""
    query = db.query(AgentCertificateDenial).filter(
        AgentCertificateDenial.tenant_id == tenant_id, AgentCertificateDenial.agent_id == agent_id
    )
    total = query.count()
    rows = (
        query.order_by(AgentCertificateDenial.created_at.desc(), AgentCertificateDenial.id.desc())
        .limit(limit)
        .offset(offset)
        .all()
    )
    return rows, total


def of_agent(db: Session, tenant_id: str, agent_id: str, denial_id: str) -> Optional[AgentCertificateDenial]:
    return (
        db.query(AgentCertificateDenial)
        .filter(
            AgentCertificateDenial.id == denial_id,
            AgentCertificateDenial.agent_id == agent_id,
            AgentCertificateDenial.tenant_id == tenant_id,
        )
        .first()
    )


def _lock_tenant(db: Session, tenant_id: str) -> None:
    """Serialise the tenant's denial writes, so the limit holds under
    concurrent requests (a row lock on the tenant; SQLite has one writer)."""
    from app.database.models.tenant import Tenant

    if db.get_bind().dialect.name == "postgresql":
        db.query(Tenant.id).filter(Tenant.id == tenant_id).with_for_update().first()


def create(
    db: Session,
    agent: Any,
    *,
    certificate_pem: Optional[str],
    x5t_s256: Optional[str],
    reason: Any,
    created_by: str,
) -> AgentCertificateDenial:
    """Validate and add a denial of one of `agent`'s certificates (flushed,
    not committed)."""
    if certificate_pem is not None and x5t_s256 is not None:
        raise _invalid("both_set", "Give the certificate (certificate_pem) or its thumbprint (x5t_s256), not both")
    if certificate_pem is None and x5t_s256 is None:
        raise _invalid("none_set", "Give the certificate (certificate_pem) or its thumbprint (x5t_s256)")
    spiffe_id: Optional[str] = None
    not_after: Optional[datetime] = None
    if x5t_s256 is not None:
        if not isinstance(x5t_s256, str) or not _X5T.fullmatch(x5t_s256):
            raise _invalid("x5t_invalid", "x5t_s256 must be 43 base64url characters (the SHA-256 of the leaf's DER)")
        thumbprint = x5t_s256
    else:
        try:
            leaf = trust_bundle_pem.leaf(certificate_pem)
        except trust_bundle_pem.PemInvalid as refused:
            message = (
                "certificate_pem must be one leaf certificate: not a CA certificate, and not a chain"
                if refused.problem == trust_bundle_pem.PEM_NOT_LEAF
                else "certificate_pem is not a readable certificate (one CERTIFICATE block, at most 64 KiB, no key)"
            )
            raise _invalid(refused.problem, message) from None
        if leaf.spiffe_id is None or leaf.spiffe_id != agent.idp_subject:
            raise _invalid(
                "wrong_agent",
                "the certificate's SPIFFE ID is not this agent identity's subject: it was issued to another workload",
            )
        thumbprint, spiffe_id, not_after = leaf.x5t_s256, leaf.spiffe_id, leaf.not_after
    if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= MAX_REASON or len(reason) > MAX_REASON:
        raise _invalid("reason_length", f"reason must be 1 to {MAX_REASON} characters")

    _lock_tenant(db, agent.tenant_id)
    taken = (
        db.query(AgentCertificateDenial.id)
        .filter(AgentCertificateDenial.tenant_id == agent.tenant_id, AgentCertificateDenial.x5t_s256 == thumbprint)
        .first()
    )
    if taken is not None:
        raise _exists(taken[0])
    count = db.query(func.count(AgentCertificateDenial.id)).filter(AgentCertificateDenial.tenant_id == agent.tenant_id).scalar()
    if int(count or 0) >= MAX_DENIALS_PER_TENANT:
        raise Refusal(
            409,
            "certificate_denial_limit",
            f"This tenant holds {MAX_DENIALS_PER_TENANT} certificate denials, the most it may: remove denials of "
            "certificates that have expired",
            limit=MAX_DENIALS_PER_TENANT,
        )
    row = AgentCertificateDenial(
        id=f"certdeny-{ULID()}",
        tenant_id=agent.tenant_id,
        agent_id=agent.id,
        x5t_s256=thumbprint,
        spiffe_id=spiffe_id,
        not_after=not_after,
        reason=reason,
        created_by=created_by,
        created_at=datetime.now(timezone.utc),
    )
    db.add(row)
    try:
        with db.begin_nested():
            db.flush()
    except IntegrityError:
        raise _exists(None) from None
    return row


def _exists(denial_id: Optional[str]) -> Refusal:
    context = {"denial_id": denial_id} if denial_id else {}
    return Refusal(409, "certificate_denial_exists", "This certificate is already denied in this tenant", **context)


# ---------------------------------------------------------------------------
# The sweep
# ---------------------------------------------------------------------------

_last_sweep: Dict[str, float] = {}


def sweep(db: Session, *, now: Optional[datetime] = None) -> Dict[str, int]:
    """Delete every denial whose certificate expired more than 7 days before
    `now`, every tenant, with one system audit entry per tenant (the count
    and the ids). Flushes; the caller commits."""
    from app.database.models.admin import TenantAdminAuditLog

    now = now or datetime.now(timezone.utc)
    cutoff = now - PRUNE_AFTER
    rows = (
        db.query(AgentCertificateDenial)
        .filter(AgentCertificateDenial.not_after.isnot(None), AgentCertificateDenial.not_after < cutoff)
        .order_by(AgentCertificateDenial.tenant_id, AgentCertificateDenial.id)
        .all()
    )
    by_tenant: Dict[str, List[AgentCertificateDenial]] = {}
    for row in rows:
        by_tenant.setdefault(row.tenant_id, []).append(row)
    for tenant_id, batch in by_tenant.items():
        before = [view(r) for r in batch]
        for row in batch:
            db.delete(row)
        db.add(
            TenantAdminAuditLog(
                id=str(uuid.uuid4()),
                tenant_id=tenant_id,
                admin_id=None,
                action="agent_identity.certificate_denial.sweep",
                resource_type="agent_certificate_denial",
                resource_id=None,
                request_method="SYSTEM",
                request_path=LEASE_NAME,
                success=True,
                details={
                    "actor": SYSTEM_ACTOR,
                    "outcome": "succeeded",
                    "count": len(batch),
                    "ids": [r["id"] for r in before],
                    "before": before,
                    "after": None,
                    "pruned_before": cutoff.isoformat(),
                },
                timestamp=now,
            )
        )
    db.flush()
    return {"tenants": len(by_tenant), "deleted": len(rows)}


def run_once(*, force: bool = False) -> Dict[str, int]:
    """One sweep in its own session, at most once a day per process (the
    scheduler's tick runs every 15 minutes, also at start)."""
    from app.database import SessionLocal

    started = time.monotonic()
    last = _last_sweep.get("at")
    if not force and last is not None and started - last < SWEEP_INTERVAL_S:
        return {"tenants": 0, "deleted": 0}
    db = SessionLocal()
    try:
        totals = sweep(db)
        db.commit()
        _last_sweep["at"] = started
        return totals
    except Exception:
        db.rollback()
        log.exception("certificate denial sweep failed")
        return {"tenants": 0, "deleted": 0}
    finally:
        db.close()


__all__ = [
    "LEASE_NAME",
    "MAX_DENIALS_PER_TENANT",
    "PROBLEMS",
    "PRUNE_AFTER",
    "create",
    "list_of",
    "live_counts",
    "of_agent",
    "run_once",
    "sweep",
    "view",
]
