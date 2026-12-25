# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The rescan: sightings the Core Gateway could not record, recovered from the
audit log before the detector decides.

The gateway never waits on its sightings writer. When it has to drop
sightings (its hand-off full under a burst, its pending set full while the
database refused it) it writes the window of row times it lost to
`sighting_gaps`, right after those rows landed. Each running writer also
keeps a marker over what it holds unwritten; a marker no longer renewed is a
writer that died (`expand_stale_markers` turns it into a gap per tenant).

For each pending gap of a tenant (never rescanned, or widened since), the
rescan reads the audit rows of the window (`proxy_logs` by `timestamp`,
through its index) with the network, class and label the core stamped on
each (never re-derived here: only the core holds the cloud ranges and the
operator's database), derives the client label and the sighting key with
the gateway's own rules (`source_network.py`) and upserts them: a missing pair is inserted (and is
then new to the detector), an existing one has its first and last use
widened and is never counted twice. It also finds, per credential, the
networks used within ten minutes of each other inside the window: concurrent
use that is already past by the time the window is rescanned, and that the
live window of the detector could no longer see.

So the network findings run on every call that landed, whatever the load:
a lost sighting delays a finding by at most a tick, never hides it.
"""

from __future__ import annotations

import hashlib
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import or_, text
from sqlalchemy.orm import Session

from app.services.identity_detection import findings
from app.services.identity_detection.source_network import SIGHTED_KINDS, client_label, sighting_key

log = logging.getLogger("brutor.identity-detection")

#: A writer's marker not renewed for this long belongs to a writer that died.
MARKER_STALE_AFTER = timedelta(minutes=3)
#: How far a dead writer's window is widened on each side: the clocks of the
#: gateway (row times) and the database (renewals) may differ by this much.
MARKER_MARGIN = timedelta(minutes=2)
#: A gap window is read in slices of at most this long.
SLICE = timedelta(minutes=15)
#: Gaps rescanned per tenant and tick, oldest first; the rest wait a tick.
MAX_GAPS_PER_TICK = 100


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def _postgres(db: Session) -> bool:
    return db.get_bind().dialect.name == "postgresql"


def _parse_time(value: Any) -> datetime:
    """A time as the database returned it: a datetime, or SQLite's text."""
    if isinstance(value, datetime):
        return _aware(value)
    return _aware(datetime.fromisoformat(str(value)))


@dataclass
class _Use:
    first: datetime
    last: datetime
    calls: int = 0
    cls: Optional[str] = None
    label: Optional[str] = None

    def add(self, first: datetime, last: datetime, calls: int, cls: Optional[str] = None,
            label: Optional[str] = None) -> None:
        """Widen the use; the class and label are the latest use's."""
        self.first = min(self.first, first)
        if last >= self.last:
            self.last = last
            if cls is not None:
                self.cls = cls
                self.label = label
        self.calls += calls


@dataclass
class Recovered:
    """What a tenant's rescan found."""

    gaps: int = 0
    rows: int = 0
    #: Per sighting key: the networks used within the concurrency window of
    #: each other inside a rescanned window.
    concurrent: Dict[str, List[findings.NetworkSighting]] = field(default_factory=dict)


def expand_stale_markers(db: Session, *, now: datetime) -> int:
    """Turn every writer marker no longer renewed into a gap per tenant over
    its window (widened by the margin), and mark it rescanned. Returns the
    markers expanded. Flushes; the caller commits."""
    from app.database.models.credential_sighting import SightingGap
    from app.database.models.tenant import Tenant
    from app.services.identity_detection.detector import bind_time

    stale = (
        db.query(SightingGap)
        .filter(
            SightingGap.reason == "writer",
            SightingGap.updated_at < bind_time(db, now - MARKER_STALE_AFTER),
            or_(SightingGap.rescanned_at.is_(None), SightingGap.rescanned_at < SightingGap.updated_at),
        )
        .all()
    )
    if not stale:
        return 0
    tenants = [t for (t,) in db.query(Tenant.id).all()]
    for marker in stale:
        start = _aware(marker.window_from) - MARKER_MARGIN
        end = max(_aware(marker.window_to), _aware(marker.updated_at)) + MARKER_MARGIN
        for tenant_id in tenants:
            gap_id = "exit-" + hashlib.sha256(f"{marker.id}\0{tenant_id}".encode()).hexdigest()[:40]
            gap = db.get(SightingGap, gap_id)
            if gap is None:
                db.add(SightingGap(
                    id=gap_id, tenant_id=tenant_id, reason="writer_exit",
                    window_from=bind_time(db, start), window_to=bind_time(db, end), dropped=0,
                    recorded_at=bind_time(db, now), updated_at=bind_time(db, now),
                ))
            else:
                gap.window_from = bind_time(db, min(_aware(gap.window_from), start))
                gap.window_to = bind_time(db, max(_aware(gap.window_to), end))
                gap.updated_at = bind_time(db, now)
        marker.rescanned_at = bind_time(db, now)
        log.warning("sightings writer %s stopped without a clean drain; its window is rescanned", marker.id)
    db.flush()
    return len(stale)


def prune_markers(db: Session, *, now: datetime, horizon: timedelta) -> int:
    """Delete dead writers' markers rescanned and older than `horizon`."""
    from app.database.models.credential_sighting import SightingGap
    from app.services.identity_detection.detector import bind_time

    return int(
        db.query(SightingGap)
        .filter(
            SightingGap.reason == "writer",
            SightingGap.rescanned_at.isnot(None),
            SightingGap.rescanned_at >= SightingGap.updated_at,
            SightingGap.updated_at < bind_time(db, now - horizon),
        )
        .delete(synchronize_session=False)
        or 0
    )


def _pending_gaps(db: Session, tenant_id: str):
    from app.database.models.credential_sighting import SightingGap

    return (
        db.query(SightingGap)
        .filter(
            SightingGap.tenant_id == tenant_id,
            or_(SightingGap.rescanned_at.is_(None), SightingGap.rescanned_at < SightingGap.updated_at),
        )
        .order_by(SightingGap.window_from)
        .limit(MAX_GAPS_PER_TICK)
        .all()
    )


def _windows(gaps) -> List[Tuple[datetime, datetime, bool]]:
    """The gaps' windows, overlapping ones merged, cut into slices of at most
    `SLICE`: `(start, end, end_included)`. A slice includes its start and
    excludes its end, but for the last slice of a window, which includes it,
    so no row is read twice."""
    spans = sorted((_aware(g.window_from), _aware(g.window_to)) for g in gaps)
    merged: List[List[datetime]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    out: List[Tuple[datetime, datetime, bool]] = []
    for start, end in merged:
        while True:
            stop = min(start + SLICE, end)
            out.append((start, stop, stop >= end))
            if stop >= end:
                break
            start = stop
    return out


def _rows(db: Session, tenant_id: str, start: datetime, end: datetime, end_included: bool):
    """The audit rows of the window that can be sighted (the core stamped a
    network on them), grouped by credential, network, user agent and minute."""
    from app.services.identity_detection.detector import sql_time

    minute = (
        "date_trunc('minute', timestamp)" if _postgres(db) else "strftime('%Y-%m-%d %H:%M', timestamp)"
    )
    kinds = ", ".join(f"'{k}'" for k in SIGHTED_KINDS)
    return db.execute(
        text(
            f"""
            SELECT credential_kind, credential_ref, source_network, network_class, network_label,
                   user_agent, {minute} AS minute, MIN(timestamp), MAX(timestamp), COUNT(*)
              FROM proxy_logs
             WHERE tenant_id = :tenant_id
               AND timestamp >= :start AND timestamp {"<=" if end_included else "<"} :end
               AND credential_kind IN ({kinds})
               AND credential_ref IS NOT NULL AND source_network IS NOT NULL AND network_class IS NOT NULL
             GROUP BY credential_kind, credential_ref, source_network, network_class, network_label,
                      user_agent, {minute}
            """
        ).execution_options(stream_results=True),
        {"tenant_id": tenant_id, "start": sql_time(db, start), "end": sql_time(db, end)},
    )


def _upsert(db: Session, table: str, dimension: str, rows: List[Dict[str, Any]], with_class: bool, *,
            now: datetime) -> None:
    """Insert missing pairs; widen existing ones without counting twice.

    A pair new here (or back) is noticed at `now`, the tick's own time: the
    decision of the same tick reads what was noticed up to it. The database's
    clock is that time on Postgres (one transaction); SQLite's has whole
    seconds, and a tick across one missed what it had just recovered."""
    if not rows:
        return
    from app.services.identity_detection.detector import sql_time

    greatest, least = ("GREATEST", "LEAST") if _postgres(db) else ("MAX", "MIN")
    thirty = "interval '30 days'" if _postgres(db) else None
    if thirty:
        returned = f"EXCLUDED.first_seen > s.last_seen + {thirty}"
    else:
        returned = "julianday(EXCLUDED.first_seen) > julianday(s.last_seen) + 30"
    cls_cols = ", network_class, network_label" if with_class else ""
    cls_vals = ", :network_class, :network_label" if with_class else ""
    cls_set = (
        ", network_class = CASE WHEN EXCLUDED.last_seen >= s.last_seen THEN EXCLUDED.network_class "
        "ELSE s.network_class END"
        ", network_label = CASE WHEN EXCLUDED.last_seen >= s.last_seen THEN EXCLUDED.network_label "
        "ELSE s.network_label END"
        if with_class
        else ""
    )
    returned_set = (
        f", returned_at = CASE WHEN {returned} THEN EXCLUDED.first_seen ELSE s.returned_at END"
        if with_class
        else ""
    )
    statement = text(
        f"""
        INSERT INTO {table} AS s (tenant_id, credential_ref, {dimension}{cls_cols}, first_seen, last_seen, calls,
          noticed_at)
        VALUES (:tenant_id, :credential_ref, :{dimension}{cls_vals}, :first_seen, :last_seen, :calls,
          :noticed_at)
        ON CONFLICT (tenant_id, credential_ref, {dimension}) DO UPDATE SET
          last_seen = {greatest}(s.last_seen, EXCLUDED.last_seen),
          first_seen = {least}(s.first_seen, EXCLUDED.first_seen)
          {cls_set}
          {returned_set},
          noticed_at = CASE WHEN {returned} THEN EXCLUDED.noticed_at ELSE s.noticed_at END
        """
    )
    for row in rows:
        db.execute(statement, {**row, "noticed_at": sql_time(db, now)})


def _concurrency(buckets: Dict[str, Dict[Any, Dict[str, Tuple[datetime, datetime]]]]):
    """Per key, the networks used within the concurrency window of another
    network, from per-minute uses."""
    window = findings.CONCURRENT_WINDOW
    out: Dict[str, Dict[str, Tuple[datetime, datetime]]] = {}
    for key, minutes in buckets.items():
        uses = sorted(
            (first, last, net) for per_minute in minutes.values() for net, (first, last) in per_minute.items()
        )
        found: Dict[str, Tuple[datetime, datetime]] = {}
        for i, (first, last, net) in enumerate(uses):
            for other_first, other_last, other in uses[i + 1:]:
                if other_first > last + window:
                    break
                if other != net:
                    for n, f, l in ((net, first, last), (other, other_first, other_last)):
                        seen = found.get(n)
                        found[n] = (min(seen[0], f), max(seen[1], l)) if seen else (f, l)
        if len(found) >= 2:
            out[key] = found
    return out


def rescan_tenant(db: Session, tenant_id: str, *, now: datetime) -> Recovered:
    """Recover the sightings of the tenant's pending gaps and mark them
    rescanned. Flushes; the caller commits."""
    from app.services.identity_detection.detector import bind_time, sql_time

    gaps = _pending_gaps(db, tenant_id)
    result = Recovered(gaps=len(gaps))
    if not gaps:
        return result
    networks: Dict[Tuple[str, str], _Use] = {}
    clients: Dict[Tuple[str, str], _Use] = {}
    # Per key and minute (as the database names it), the networks used.
    buckets: Dict[str, Dict[Any, Dict[str, Tuple[datetime, datetime]]]] = defaultdict(lambda: defaultdict(dict))
    for start, end, end_included in _windows(gaps):
        for kind, ref, source_network, cls, net_label, ua, minute, first, last, calls in _rows(
            db, tenant_id, start, end, end_included
        ):
            key = sighting_key(kind, ref)
            if key is None:
                continue
            first, last, calls = _parse_time(first), _parse_time(last), int(calls)
            result.rows += calls
            use = networks.setdefault((key, source_network), _Use(first, last, 0, cls, net_label))
            use.add(first, last, calls, cls, net_label)
            label = client_label(ua)
            clients.setdefault((key, label), _Use(first, last, 0)).add(first, last, calls)
            if findings.credential_class(key) is not None:
                per_minute = buckets[key][minute]
                seen = per_minute.get(source_network)
                per_minute[source_network] = (min(seen[0], first), max(seen[1], last)) if seen else (first, last)
    _upsert(db, "credential_network_sightings", "source_network", [
        {"tenant_id": tenant_id, "credential_ref": key, "source_network": net, "network_class": u.cls or "other",
         "network_label": u.label, "first_seen": sql_time(db, u.first), "last_seen": sql_time(db, u.last), "calls": max(u.calls, 1)}
        for (key, net), u in networks.items()
    ], with_class=True, now=now)
    _upsert(db, "credential_client_sightings", "client_label", [
        {"tenant_id": tenant_id, "credential_ref": key, "client_label": label,
         "first_seen": sql_time(db, u.first), "last_seen": sql_time(db, u.last), "calls": max(u.calls, 1)}
        for (key, label), u in clients.items()
    ], with_class=False, now=now)
    for key, found in _concurrency(buckets).items():
        result.concurrent[key] = [
            findings.NetworkSighting(
                source_network=net,
                network_class=networks[(key, net)].cls or "other",
                network_label=networks[(key, net)].label,
                first_seen=first,
                last_seen=last,
                noticed_at=_aware(now),
                expected=False,
            )
            for net, (first, last) in sorted(found.items(), key=lambda kv: kv[1][1], reverse=True)
        ]
    for gap in gaps:
        gap.rescanned_at = bind_time(db, now)
    db.flush()
    return result


__all__ = [
    "MARKER_MARGIN",
    "MARKER_STALE_AFTER",
    "Recovered",
    "expand_stale_markers",
    "prune_markers",
    "rescan_tenant",
]
