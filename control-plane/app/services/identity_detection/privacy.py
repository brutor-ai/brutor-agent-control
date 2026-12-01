# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
How long sightings live, and what a person's erasure removes from them.

* **Retention**: a sighting whose credential has not been seen on that
  network (or with that client) for 90 days, or for the tenant's log
  retention when that is shorter, is deleted: a summary never outlives the
  rows it summarises. A later use is then a first sighting again. The
  retention sweep deletes them every hour for every tenant, in batches,
  through the `last_seen` index; there is no setting that keeps them longer.
  The gaps rescanned that long ago go with them.
* **Erasure**: a person's personal keys (API keys of scope `user`) lose
  their sightings, their last used address and network, and the networks
  and clients named in the evidence of their identity Inbox items (replaced
  by "erased"; the items stay, as the record that something was found).
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Dict, List, Optional, Sequence, Tuple

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

#: The longest a sighting is kept after its last use.
SIGHTING_RETENTION = timedelta(days=90)
#: What erased evidence says in place of the networks and clients.
ERASED = "erased"


def sighting_horizon(log_days: Optional[int]) -> timedelta:
    """90 days, or the tenant's log retention when that is shorter."""
    if log_days is not None and log_days > 0:
        return min(SIGHTING_RETENTION, timedelta(days=log_days))
    return SIGHTING_RETENTION


def prune_sightings(db: Session, tenant_id: str, cutoff: datetime, *, batch: int) -> Tuple[int, int]:
    """Delete at most `batch` of the tenant's sightings per table last seen
    before `cutoff` (a value as the session binds it). Returns the network
    and client sightings deleted; fewer than `batch` from each means none is
    left."""
    from sqlalchemy import tuple_

    from app.database.models.credential_sighting import (
        CredentialClientSighting as C,
        CredentialNetworkSighting as N,
    )

    deleted: List[int] = []
    for model, dimension in ((N, N.source_network), (C, C.client_label)):
        doomed = (
            select(model.credential_ref, dimension)
            .where(model.tenant_id == tenant_id, model.last_seen < cutoff)
            .limit(batch)
        )
        res = db.execute(
            delete(model)
            .where(model.tenant_id == tenant_id, tuple_(model.credential_ref, dimension).in_(doomed))
            .execution_options(synchronize_session=False)
        )
        deleted.append(int(res.rowcount or 0))
    return deleted[0], deleted[1]


def prune_gaps(db: Session, tenant_id: str, cutoff: datetime) -> int:
    """Delete the tenant's gaps rescanned and not widened since, last widened
    before `cutoff`. A gap not yet rescanned is never deleted."""
    from app.database.models.credential_sighting import SightingGap

    res = db.execute(
        delete(SightingGap)
        .where(
            SightingGap.tenant_id == tenant_id,
            SightingGap.rescanned_at.isnot(None),
            SightingGap.rescanned_at >= SightingGap.updated_at,
            SightingGap.updated_at < cutoff,
        )
        .execution_options(synchronize_session=False)
    )
    return int(res.rowcount or 0)


def personal_key_refs(db: Session, tenant_id: str, end_user_id: Optional[int]) -> List[str]:
    """The sighting keys of the person's personal API keys."""
    from app.database.models.api_key import APIKey

    if end_user_id is None:
        return []
    ids = db.execute(
        select(APIKey.id).where(
            APIKey.tenant_id == tenant_id, APIKey.scope == "user", APIKey.user_id == end_user_id
        )
    ).scalars().all()
    return [f"api_key:{key_id}" for key_id in ids]


def erase_personal_keys(
    db: Session, tenant_id: str, end_user_id: Optional[int], *, dry_run: bool
) -> Dict[str, int]:
    """Erase what the network findings hold about the person's personal keys.
    Returns the counts (what would be touched, on a dry run)."""
    from app.database.models.api_key import APIKey
    from app.database.models.credential_sighting import (
        CredentialClientSighting as C,
        CredentialNetworkSighting as N,
    )

    refs = personal_key_refs(db, tenant_id, end_user_id)
    counts = {"credential_sightings": 0, "api_key_last_used": 0, "identity_findings": 0}
    if not refs:
        return counts
    key_ids = [r.split(":", 1)[1] for r in refs]
    for model in (N, C):
        where = (model.tenant_id == tenant_id, model.credential_ref.in_(refs))
        if dry_run:
            counts["credential_sightings"] += int(
                db.execute(select(func.count()).select_from(model).where(*where)).scalar() or 0)
        else:
            res = db.execute(delete(model).where(*where).execution_options(synchronize_session=False))
            counts["credential_sightings"] += int(res.rowcount or 0)
    keys = (APIKey.tenant_id == tenant_id, APIKey.id.in_(key_ids))
    if dry_run:
        counts["api_key_last_used"] = int(
            db.execute(select(func.count()).select_from(APIKey).where(
                *keys, APIKey.last_used_network.isnot(None))).scalar() or 0)
    else:
        res = db.execute(
            update(APIKey).where(*keys).values(last_used_ip=None, last_used_network=None)
            .execution_options(synchronize_session=False)
        )
        counts["api_key_last_used"] = int(res.rowcount or 0)
    items = _items_naming(db, tenant_id, refs)
    counts["identity_findings"] = len(items)
    if not dry_run:
        for item in items:
            evidence = dict(item.evidence or {})
            for field in ("networks", "client_labels"):
                if field in evidence:
                    evidence[field] = ERASED
            item.evidence = evidence
        db.flush()
    return counts


def _items_naming(db: Session, tenant_id: str, refs: Sequence[str]):
    """The identity Inbox items whose evidence names one of `refs`: found by
    their fingerprint (`identity:<finding>:<system>:<reference>`), then
    checked on the evidence."""
    from sqlalchemy import or_

    from app.database.models.assurance_inbox import AssuranceInboxItem

    wanted = set(refs)
    candidates = db.query(AssuranceInboxItem).filter(
        AssuranceInboxItem.tenant_id == tenant_id,
        AssuranceInboxItem.category == "identity",
        or_(*[AssuranceInboxItem.fingerprint.like(f"identity:%:{ref}") for ref in refs]),
    )
    return [
        item
        for item in candidates
        if isinstance(item.evidence, dict) and item.evidence.get("credential_ref") in wanted
    ]


__all__ = [
    "ERASED",
    "SIGHTING_RETENTION",
    "erase_personal_keys",
    "personal_key_refs",
    "prune_gaps",
    "prune_sightings",
    "sighting_horizon",
]
