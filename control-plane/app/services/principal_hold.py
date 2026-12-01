# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Holding the principal of an aborted run, and restoring it.

An abort stops one run. An operator who also holds its principal (the agent,
the API key or the person's session that started the run) stops that
caller's side-effecting steps in **every** run until a person restores it:
the runaway that starts a new run after each abort is stopped too. The hold
is a column of the intervention (`run_interventions.hold_principal`,
`held_principal_ref`, restored by `principal_restored_at` /
`principal_restored_by`); the control plane writes it and the gateway reads
it.

Every gateway replica caches "is this principal held?" for a short while,
so a change reaches it three ways, and each is enough on its own:

* `pg_notify` on `HOLD_CHANNEL` (payload `<tenant>\\t<principal_ref>`),
  delivered when the transaction commits: the replica drops its entry;
* the tenant's hold **epoch** in Redis (`epoch_key(tenant)`), incremented
  after the commit: a replica compares it on every cache hit and re-reads
  the database when it moved, so a replica that missed the notification (a
  dropped listener connection) still sees the change on its next step;
* the gateway's sweeper reconciles the cache with the table.

A replica that cannot tell answers "held" (fail closed).
"""

from __future__ import annotations

from typing import Any, Optional

from sqlalchemy import text
from sqlalchemy.orm import Session

#: The `pg_notify` channel every gateway replica listens on for holds and
#: restorations. The gateway's `run_intervention` names the same channel.
HOLD_CHANNEL = "brutor_principal_hold"

#: The Redis key of a tenant's hold epoch: an integer the control plane
#: increments after every hold and every restoration it commits. A gateway
#: replica keeps, with each cached answer, the epoch it read it at, and
#: re-reads when the current value differs (a missing key reads as 0).
EPOCH_KEY_PREFIX = "brutor:principal_hold:epoch:"


def epoch_key(tenant_id: str) -> str:
    return f"{EPOCH_KEY_PREFIX}{tenant_id}"


def notify_payload(tenant_id: str, principal_ref: str) -> str:
    return f"{tenant_id}\t{principal_ref}"


def notify(db: Session, tenant_id: str, principal_ref: str) -> None:
    """Tell every replica, when this transaction commits."""
    db.execute(text("SELECT pg_notify(:chan, :payload)"),
               {"chan": HOLD_CHANNEL, "payload": notify_payload(tenant_id, principal_ref)})


def bump_epoch(request: Any, tenant_id: str, resource_id: str, action: str, logger: Any = None) -> bool:
    """Move the tenant's hold epoch, after the change is committed. A
    failure is reported on the response (`X-Brutor-Cache-Invalidated:
    false` and a system alert, as for every cache change) and never undoes
    the committed change: the notification and the sweeper still carry it."""
    from app.core.sync_bridge import block_on
    from app.services.cache_invalidation import record_invalidation_failure

    redis = getattr(getattr(getattr(request, "app", None), "state", None), "redis", None)
    try:
        if redis is None:
            raise RuntimeError("no Redis client")
        block_on(redis.incr(epoch_key(tenant_id)))
        return True
    except Exception as error:  # noqa: BLE001 — the change is committed; report, never fail it
        if logger is not None:
            logger.warning("principal hold epoch not moved; the notification and the sweeper carry the change",
                           context={"error": type(error).__name__, "tenant_id": tenant_id})
        record_invalidation_failure(request, "principal_hold", tenant_id, resource_id, action)
        return False


def is_held(db: Session, tenant_id: str, principal_ref: Optional[str]) -> bool:
    """Whether a principal is held now (by any unrestored hold)."""
    if principal_ref is None:
        return False
    row = db.execute(
        text("SELECT 1 FROM run_interventions WHERE tenant_id = :t AND held_principal_ref = :p "
             "AND hold_principal AND principal_restored_at IS NULL LIMIT 1"),
        {"t": tenant_id, "p": principal_ref},
    ).first()
    return row is not None


__all__ = ["HOLD_CHANNEL", "EPOCH_KEY_PREFIX", "epoch_key", "notify_payload", "notify", "bump_epoch", "is_held"]
