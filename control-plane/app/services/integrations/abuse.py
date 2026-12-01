# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Rate limits and abuse controls of the findings ingest

A source's trust policy sets four limits (`integration_sources`); each is
counted where it holds exactly:

| Limit | Counted |
|---|---|
| `burst`: requests per minute per credential (any answer after authentication) | the control plane's shared Redis limiter (`app/middleware/rate_limit.py`), so it holds across workers and replicas |
| `per_credential_hour`: new findings per credential per rolling hour | SQL on `ix_external_findings_recent` |
| `per_system_hour`: new findings naming one AI System per rolling hour, across the source's credentials | SQL on `ix_external_findings_system_recent` |
| open items of the source | SQL on `ix_inbox_source_open` |

The first three answer 429 `integration_rate_limited` with `Retry-After`
and the limit, and raise (or count again) the native Inbox item
`integration:rate_limited:<source_name>:<UTC day>`. The quota answers 429
`external_findings_quota_exceeded`. The hourly counts and the quota are read
under a lock of the source's row, so two requests of one source cannot both
take the last free slot.

## Automatic suspension

When the source's `suspend_on_abuse` is on, a credential is suspended when it
draws

* `rate_abuse`: 429 answers in at least 3 distinct 10-minute windows (aligned
  to the UTC clock) within one rolling hour, or
* `rejected_abuse`: at least 100 answers 413, 415, 422 or 403
  `finding_kind_not_allowed` within 10 minutes.

The counters live beside the limiter's (in Redis, keyed by a hash of the
credential id, expiring by themselves; per process while Redis cannot be
reached, as the limiter does). A suspension sets `suspended_at` and
`suspended_reason` on that credential only, writes the admin audit entry
`integration_credential.suspend` (actor `system:integration-guard`) and raises
the native Inbox critical `integration:suspended:<credential_id>`. It never
touches another credential, and never anything that enforces.
"""

from __future__ import annotations

import hashlib
import logging
import math
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import func, text, update
from sqlalchemy.orm import Session

from app.constants.integrations import (
    ITEM_SOURCE_PREFIX,
    SUSPENDED_RATE_ABUSE,
    SUSPENDED_REJECTED_ABUSE,
)
from app.database.models.assurance_inbox import INBOX_STATE_RESOLVED, AssuranceInboxItem
from app.database.models.external_finding import ExternalFinding
from app.database.models.integration_credential import IntegrationCredential
from app.database.models.integration_source import IntegrationSource
from app.middleware.rate_limit import ACCOUNT, MINUTE, Decision, Limit, Policy, RateLimiter, limiter_of
from app.services.integrations import clock
from app.services.integrations.principal import SYSTEM_ACTOR, record_system_action

log = logging.getLogger("brutor-integration-abuse")

#: The Inbox category of credential expiry, rate limits and suspensions.
INBOX_CATEGORY = "integration"

LIMIT_BURST = "burst"
LIMIT_PER_CREDENTIAL_HOUR = "per_credential_hour"
LIMIT_PER_SYSTEM_HOUR = "per_system_hour"
#: What a 429 `integration_rate_limited` names in `limit`.
RATE_LIMITS = (LIMIT_PER_CREDENTIAL_HOUR, LIMIT_PER_SYSTEM_HOUR, LIMIT_BURST)

HOUR = timedelta(hours=1)

RATE_ABUSE_WINDOW = timedelta(minutes=10)
RATE_ABUSE_SPAN = timedelta(minutes=60)
RATE_ABUSE_WINDOWS = 3
REJECTED_ABUSE_SPAN = timedelta(minutes=10)
REJECTED_ABUSE_ANSWERS = 100
#: The answers that count toward `rejected_abuse` besides every 422.
REJECTED_STATUSES = (413, 415, 422)
REJECTED_CODES_403 = ("finding_kind_not_allowed",)

#: How long the 429 answers of a credential are counted for the sources list.
RATE_LIMITED_REPORT_SPAN = timedelta(hours=24)

BURST_POLICY = "integration_findings_burst"
KEY_PREFIX = "brutor:cp:integration"


# ---------------------------------------------------------------------------
# The burst limit: the shared limiter, with the source's own count
# ---------------------------------------------------------------------------

_burst_lock = threading.Lock()
_burst_limiters: Dict[Tuple[int, int], RateLimiter] = {}


def _burst_limiter(base: RateLimiter, per_minute: int) -> RateLimiter:
    """A limiter on the application limiter's Redis whose one policy is
    `per_minute` requests a minute per credential. One per count and
    application limiter, kept, so that the limiter's own per-process fall-back
    keeps counting while Redis is away."""
    key = (id(base), per_minute)
    with _burst_lock:
        limiter = _burst_limiters.get(key)
        if limiter is None or limiter.redis is not base.redis:
            limiter = RateLimiter(
                base.redis,
                {
                    BURST_POLICY: Policy(
                        BURST_POLICY,
                        (Limit(ACCOUNT, per_minute, MINUTE),),
                        "Partner findings: requests per minute per integration credential (the source's policy)",
                    )
                },
            )
            _burst_limiters[key] = limiter
        return limiter


def charge_burst(app: Any, credential_id: str, per_minute: int) -> Decision:
    """Charge one request of `credential_id` against its source's burst limit."""
    return _burst_limiter(limiter_of(app), per_minute).check(
        BURST_POLICY, {ACCOUNT: f"integration-credential:{credential_id}"}
    )


# ---------------------------------------------------------------------------
# The abuse counters
# ---------------------------------------------------------------------------

# KEYS: the credential's 429 windows (sorted set: member = window start,
# score = the latest 429 in it), its 429s per minute (hash).
# ARGV: now ms, window start ms, rolling-hour bound "(<ms>", the hour in ms,
# the minute ms, the report span in ms, the report bound ms.
_NOTE_429_LUA = """
local now = tonumber(ARGV[1])
local cur = redis.call('ZSCORE', KEYS[1], ARGV[2])
if (not cur) or tonumber(cur) < now then
  redis.call('ZADD', KEYS[1], now, ARGV[2])
end
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', tonumber(ARGV[4]) * -1 + now)
redis.call('PEXPIRE', KEYS[1], ARGV[4])
redis.call('HINCRBY', KEYS[2], ARGV[5], 1)
if redis.call('HLEN', KEYS[2]) > 1500 then
  for _, minute in ipairs(redis.call('HKEYS', KEYS[2])) do
    if tonumber(minute) <= tonumber(ARGV[7]) then redis.call('HDEL', KEYS[2], minute) end
  end
end
redis.call('PEXPIRE', KEYS[2], ARGV[6])
return redis.call('ZCOUNT', KEYS[1], ARGV[3], now)
"""

# KEYS: the credential's rejections (sorted set of answer times).
# ARGV: now ms, a unique member, the span in ms, the bound "(<ms>", the cap.
_NOTE_REJECTION_LUA = """
local now = tonumber(ARGV[1])
redis.call('ZADD', KEYS[1], now, ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - tonumber(ARGV[3]))
redis.call('ZREMRANGEBYRANK', KEYS[1], 0, -1 - tonumber(ARGV[5]))
redis.call('PEXPIRE', KEYS[1], ARGV[3])
return redis.call('ZCOUNT', KEYS[1], ARGV[4], now)
"""

#: How many rejections a credential's counter keeps (the newest): enough to
#: count to the threshold exactly, never more than a flood can make it hold.
_REJECTIONS_KEPT = 1000


def _ms(value: datetime) -> int:
    return int(clock.aware(value).timestamp() * 1000)


def _digest(credential_id: str) -> str:
    return hashlib.sha256(credential_id.encode("utf-8")).hexdigest()[:40]


def window_start(at: datetime) -> datetime:
    """The UTC-aligned 10-minute window `at` falls in."""
    at = clock.aware(at)
    return at.replace(minute=at.minute - at.minute % 10, second=0, microsecond=0)


class _LocalCounters:
    """The same counters in this process, for when Redis cannot be reached."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._windows: Dict[str, Dict[int, int]] = {}
        self._minutes: Dict[str, Dict[int, int]] = {}
        self._rejections: Dict[str, List[int]] = {}

    def note_429(self, credential_id: str, at: datetime) -> int:
        now, start = _ms(at), _ms(window_start(at))
        span = int(RATE_ABUSE_SPAN.total_seconds() * 1000)
        minute = now - now % 60_000
        report = int(RATE_LIMITED_REPORT_SPAN.total_seconds() * 1000)
        with self._lock:
            windows = self._windows.setdefault(credential_id, {})
            windows[start] = max(windows.get(start, now), now)
            for key in [k for k, latest in windows.items() if latest <= now - span]:
                del windows[key]
            minutes = self._minutes.setdefault(credential_id, {})
            minutes[minute] = minutes.get(minute, 0) + 1
            for key in [k for k in minutes if k <= now - report]:
                del minutes[key]
            return sum(1 for latest in windows.values() if now - span < latest <= now)

    def note_rejection(self, credential_id: str, at: datetime) -> int:
        now = _ms(at)
        span = int(REJECTED_ABUSE_SPAN.total_seconds() * 1000)
        with self._lock:
            times = [t for t in self._rejections.get(credential_id, []) if t > now - span]
            times.append(now)
            self._rejections[credential_id] = times[-_REJECTIONS_KEPT:]
            return sum(1 for t in self._rejections[credential_id] if now - span < t <= now)

    def rate_limited(self, credential_id: str, at: datetime) -> int:
        now = _ms(at)
        report = int(RATE_LIMITED_REPORT_SPAN.total_seconds() * 1000)
        with self._lock:
            return sum(n for minute, n in self._minutes.get(credential_id, {}).items() if minute > now - report)

    def forget(self, credential_id: str) -> None:
        with self._lock:
            self._windows.pop(credential_id, None)
            self._rejections.pop(credential_id, None)

    def reset(self) -> None:
        with self._lock:
            self._windows.clear()
            self._minutes.clear()
            self._rejections.clear()


class AbuseCounters:
    """The per-credential counters of the suspension rules, in the limiter's
    Redis; per process while it cannot be reached (logged once per outage),
    never failing open."""

    def __init__(self, redis_client: Any = None) -> None:
        self._redis = redis_client
        self._local = _LocalCounters()
        self._scripts: Dict[str, Any] = {}
        self._degraded = False

    def _script(self, name: str, source: str):
        if name not in self._scripts:
            self._scripts[name] = self._redis.register_script(source)
        return self._scripts[name]

    def _remote(self, fn):
        if self._redis is None:
            return None
        try:
            out = fn()
            if self._degraded:
                self._degraded = False
                log.info("Integration abuse counters are held in Redis again")
            return out
        except Exception as error:  # noqa: BLE001 - any Redis failure falls back
            if not self._degraded:
                self._degraded = True
                log.warning(
                    "Redis cannot be reached for the integration abuse counters (%s); they are counted "
                    "per process until it can",
                    type(error).__name__,
                )
            return None

    def note_429(self, credential_id: str, at: datetime) -> int:
        """Count a 429 answer of the credential; the distinct 10-minute
        windows with a 429 within the rolling hour ending at `at`."""
        now, start = _ms(at), _ms(window_start(at))
        span = int(RATE_ABUSE_SPAN.total_seconds() * 1000)
        report = int(RATE_LIMITED_REPORT_SPAN.total_seconds() * 1000)
        digest = _digest(credential_id)

        def remote():
            return int(self._script("429", _NOTE_429_LUA)(
                keys=[f"{KEY_PREFIX}:429w:{digest}", f"{KEY_PREFIX}:429m:{digest}"],
                args=[now, start, f"({now - span}", span, now - now % 60_000, report, now - report],
            ))

        out = self._remote(remote)
        return out if out is not None else self._local.note_429(credential_id, at)

    def note_rejection(self, credential_id: str, at: datetime) -> int:
        """Count a rejected request of the credential; the rejections within
        the 10 minutes ending at `at`."""
        now = _ms(at)
        span = int(REJECTED_ABUSE_SPAN.total_seconds() * 1000)
        digest = _digest(credential_id)

        def remote():
            return int(self._script("rejection", _NOTE_REJECTION_LUA)(
                keys=[f"{KEY_PREFIX}:rej:{digest}"],
                args=[now, f"{now}:{uuid.uuid4().hex}", span, f"({now - span}", _REJECTIONS_KEPT],
            ))

        out = self._remote(remote)
        return out if out is not None else self._local.note_rejection(credential_id, at)

    def rate_limited(self, credential_ids: Iterable[str], at: datetime) -> int:
        """The 429 answers of these credentials in the 24 hours ending at `at`
        (counted to the minute)."""
        ids = list(credential_ids)
        now = _ms(at)
        bound = now - int(RATE_LIMITED_REPORT_SPAN.total_seconds() * 1000)

        def remote():
            total = 0
            for credential_id in ids:
                minutes = self._redis.hgetall(f"{KEY_PREFIX}:429m:{_digest(credential_id)}") or {}
                total += sum(int(n) for minute, n in minutes.items() if int(minute) > bound)
            return total

        out = self._remote(remote)
        return out if out is not None else sum(self._local.rate_limited(c, at) for c in ids)

    def forget(self, credential_id: str) -> None:
        """Drop the suspension counters of a credential (an administrator
        reinstated it: it starts afresh). Its 429 count of the day stays."""
        digest = _digest(credential_id)
        self._remote(lambda: self._redis.delete(f"{KEY_PREFIX}:429w:{digest}", f"{KEY_PREFIX}:rej:{digest}"))
        self._local.forget(credential_id)

    def reset_local(self) -> None:
        self._local.reset()


_counters_lock = threading.Lock()
_counters: Dict[int, AbuseCounters] = {}


def counters_of(app: Any) -> AbuseCounters:
    """The abuse counters on the application limiter's Redis."""
    redis_client = limiter_of(app).redis
    key = id(redis_client)
    with _counters_lock:
        counters = _counters.get(key)
        if counters is None or counters._redis is not redis_client:
            counters = AbuseCounters(redis_client)
            _counters[key] = counters
        return counters


def is_rejection(status: int, code: Optional[str]) -> bool:
    """Does an answer count toward `rejected_abuse`?"""
    return status in REJECTED_STATUSES or (status == 403 and code in REJECTED_CODES_403)


# ---------------------------------------------------------------------------
# The hourly limits and the open-item quota (SQL, under the source's lock)
# ---------------------------------------------------------------------------


def bind_time(db: Session, value: datetime) -> datetime:
    """A time as the database compares it: aware on Postgres, naive UTC on
    SQLite (which stores what it is given as text)."""
    value = clock.aware(value)
    if db.get_bind().dialect.name == "sqlite":
        return value.replace(tzinfo=None)
    return value


@dataclass
class Exceeded:
    """A limit a new finding would cross."""

    limit: str
    allowed: int
    count: int
    retry_after_seconds: int
    credential_ids: List[str] = field(default_factory=list)
    ai_system_id: Optional[str] = None


def _retry_after(db: Session, query, count: int, allowed: int, now: datetime) -> int:
    """Seconds until the window frees a slot: until the finding whose leaving
    brings the count under `allowed` is an hour old."""
    frees = (
        query.order_by(ExternalFinding.first_received_at.asc())
        .offset(max(0, count - allowed))
        .limit(1)
        .scalar()
    )
    if frees is None:
        return 1
    return max(1, math.ceil((clock.aware(frees) + HOUR - now).total_seconds()))


def lock_source(db: Session, tenant_id: str, source_name: str) -> Optional[IntegrationSource]:
    """The source's row, locked for this transaction: the hourly counts, the
    quota and the insert of a new finding are decided under it."""
    return (
        db.query(IntegrationSource)
        .filter(IntegrationSource.tenant_id == tenant_id, IntegrationSource.source_name == source_name)
        .with_for_update()
        .first()
    )


def hourly_exceeded(
    db: Session,
    credential: IntegrationCredential,
    source: IntegrationSource,
    ai_system_id: Optional[str],
    now: datetime,
) -> Optional[Exceeded]:
    """The hourly limit a new finding of `credential` would cross, or None."""
    since = bind_time(db, now - HOUR)
    per_credential = db.query(ExternalFinding.first_received_at).filter(
        ExternalFinding.tenant_id == credential.tenant_id,
        ExternalFinding.credential_id == credential.id,
        ExternalFinding.first_received_at > since,
    )
    count = per_credential.count()
    allowed = source.max_findings_per_hour_per_credential
    if count >= allowed:
        return Exceeded(
            LIMIT_PER_CREDENTIAL_HOUR, allowed, count,
            _retry_after(db, per_credential, count, allowed, now),
            credential_ids=[credential.id],
        )
    if ai_system_id is None:
        return None
    item_source = ITEM_SOURCE_PREFIX + source.source_name
    per_system = db.query(ExternalFinding.first_received_at).filter(
        ExternalFinding.tenant_id == credential.tenant_id,
        ExternalFinding.source == item_source,
        ExternalFinding.ai_system_id == ai_system_id,
        ExternalFinding.first_received_at > since,
    )
    count = per_system.count()
    allowed = source.max_findings_per_hour_per_system
    if count >= allowed:
        posted_by = sorted(
            cid
            for (cid,) in db.query(ExternalFinding.credential_id)
            .filter(
                ExternalFinding.tenant_id == credential.tenant_id,
                ExternalFinding.source == item_source,
                ExternalFinding.ai_system_id == ai_system_id,
                ExternalFinding.first_received_at > since,
                ExternalFinding.credential_id.isnot(None),
            )
            .distinct()
        )
        return Exceeded(
            LIMIT_PER_SYSTEM_HOUR, allowed, count,
            _retry_after(db, per_system, count, allowed, now),
            credential_ids=posted_by or [credential.id],
            ai_system_id=ai_system_id,
        )
    return None


def open_items(db: Session, tenant_id: str, source_name: str) -> int:
    """The source's Inbox items that are not resolved."""
    return (
        db.query(func.count(AssuranceInboxItem.id))
        .filter(
            AssuranceInboxItem.tenant_id == tenant_id,
            AssuranceInboxItem.source == ITEM_SOURCE_PREFIX + source_name,
            AssuranceInboxItem.state != INBOX_STATE_RESOLVED,
        )
        .scalar()
        or 0
    )


def findings_since(db: Session, tenant_id: str, source_name: str, since: datetime) -> int:
    """New findings of the source since `since`."""
    return (
        db.query(func.count(ExternalFinding.id))
        .filter(
            ExternalFinding.tenant_id == tenant_id,
            ExternalFinding.source == ITEM_SOURCE_PREFIX + source_name,
            ExternalFinding.first_received_at > bind_time(db, since),
        )
        .scalar()
        or 0
    )


# ---------------------------------------------------------------------------
# What a limit or an abuse rule raises
# ---------------------------------------------------------------------------


def rate_limited_fingerprint(source_name: str, at: datetime) -> str:
    return f"integration:rate_limited:{source_name}:{clock.aware(at).strftime('%Y-%m-%d')}"


def suspended_fingerprint(credential_id: str) -> str:
    return f"integration:suspended:{credential_id}"


def _inbox():
    from app.services.assurance_inbox import AssuranceInboxService

    return AssuranceInboxService()


def serialise_item(db: Session, tenant_id: str, fingerprint: str) -> None:
    """Hold the transaction's lock of the tenant's Inbox item `fingerprint`
    (released at commit or rollback). SQLite has one writer at a time
    already."""
    if db.get_bind().dialect.name != "postgresql":
        return
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:k))"),
        {"k": f"brutor:integration-inbox:{tenant_id}:{fingerprint}"},
    )


def raise_rate_limited(
    db: Session,
    credential: IntegrationCredential,
    source_name: str,
    limit: str,
    *,
    credential_ids: List[str],
    count: Optional[int],
    allowed: int,
    now: datetime,
) -> Optional[AssuranceInboxItem]:
    """Raise, or count again, the source's rate-limited item of the UTC day.
    Its evidence names the last limit hit, its count, and every credential
    that hit one that day."""
    fingerprint = rate_limited_fingerprint(source_name, now)
    # One raiser of the item at a time, until the caller commits: 429s of
    # several workers at once would otherwise each insert the day's item (the
    # open-fingerprint unique index refuses all but one, and the refused
    # transactions fail) or merge the limit counts over each other.
    serialise_item(db, credential.tenant_id, fingerprint)
    open_item = (
        db.query(AssuranceInboxItem)
        .filter(
            AssuranceInboxItem.tenant_id == credential.tenant_id,
            AssuranceInboxItem.fingerprint == fingerprint,
            AssuranceInboxItem.state != INBOX_STATE_RESOLVED,
        )
        .first()
    )
    known = set((open_item.evidence or {}).get("credential_ids") or []) if open_item is not None else set()
    limits = dict((open_item.evidence or {}).get("limits") or {}) if open_item is not None else {}
    limits[limit] = int(limits.get(limit, 0)) + 1
    return _inbox().raise_item(
        db,
        tenant_id=credential.tenant_id,
        category=INBOX_CATEGORY,
        severity="warning",
        fingerprint=fingerprint,
        title=f"Integration source '{source_name}' was rate limited on {clock.aware(now).strftime('%Y-%m-%d')}",
        evidence={
            "source_name": source_name,
            "limit": limit,
            "count": count,
            "allowed": allowed,
            "limits": limits,
            "credential_ids": sorted(known | set(credential_ids)),
        },
    )


def suspend(
    db: Session,
    credential: IntegrationCredential,
    reason: str,
    *,
    counts: Dict[str, Any],
    now: datetime,
) -> bool:
    """Suspend `credential` for `reason`, unless it already is (or is
    revoked). True when this call suspended it: only then are the audit
    entry and the Inbox critical written. Touches no other credential.
    Flushes; the caller commits."""
    changed = db.execute(
        update(IntegrationCredential)
        .where(
            IntegrationCredential.id == credential.id,
            IntegrationCredential.tenant_id == credential.tenant_id,
            IntegrationCredential.suspended_at.is_(None),
            IntegrationCredential.revoked_at.is_(None),
        )
        .values(suspended_at=now, suspended_reason=reason)
        .execution_options(synchronize_session=False)
    ).rowcount
    if not changed:
        return False
    db.refresh(credential)
    record_system_action(
        db,
        tenant_id=credential.tenant_id,
        action="integration_credential.suspend",
        resource_type="integration_credential",
        resource_id=credential.id,
        details={"reason": reason, "counts": counts, "source_name": credential.source_name},
    )
    _inbox().raise_item(
        db,
        tenant_id=credential.tenant_id,
        category=INBOX_CATEGORY,
        severity="critical",
        fingerprint=suspended_fingerprint(credential.id),
        title=(
            f"Integration credential '{credential.name}' of {credential.source_name} was suspended: "
            + ("too many requests over its limits" if reason == SUSPENDED_RATE_ABUSE else "too many rejected requests")
        ),
        evidence={
            "credential_id": credential.id,
            "source_name": credential.source_name,
            "auth_method": credential.auth_method,
            "reason": reason,
            "counts": counts,
            "actions": ["Reinstate", "Revoke"],
        },
    )
    log.warning(
        "Integration credential %s of %s suspended (%s)", credential.id, credential.source_name, reason
    )
    return True


def after_answer(
    db: Session,
    counters: AbuseCounters,
    credential: IntegrationCredential,
    source: Optional[IntegrationSource],
    status: int,
    code: Optional[str],
    now: datetime,
) -> Optional[str]:
    """Count an answer given to an authenticated credential and apply the
    suspension rules. Returns the reason the credential was suspended by
    this answer, or None. Flushes; the caller commits."""
    reason: Optional[str] = None
    counts: Dict[str, Any] = {}
    if status == 429:
        windows = counters.note_429(credential.id, now)
        counts = {"answers_429_in_distinct_10_minute_windows": windows, "within_minutes": 60}
        if windows >= RATE_ABUSE_WINDOWS:
            reason = SUSPENDED_RATE_ABUSE
    elif is_rejection(status, code):
        rejected = counters.note_rejection(credential.id, now)
        counts = {"rejected_answers": rejected, "within_minutes": 10}
        if rejected >= REJECTED_ABUSE_ANSWERS:
            reason = SUSPENDED_REJECTED_ABUSE
    if reason is None or source is None or not source.suspend_on_abuse:
        return None
    return reason if suspend(db, credential, reason, counts=counts, now=now) else None


__all__ = [
    "AbuseCounters",
    "Exceeded",
    "INBOX_CATEGORY",
    "LIMIT_BURST",
    "LIMIT_PER_CREDENTIAL_HOUR",
    "LIMIT_PER_SYSTEM_HOUR",
    "RATE_LIMITS",
    "SYSTEM_ACTOR",
    "after_answer",
    "bind_time",
    "charge_burst",
    "counters_of",
    "findings_since",
    "hourly_exceeded",
    "is_rejection",
    "lock_source",
    "open_items",
    "raise_rate_limited",
    "rate_limited_fingerprint",
    "serialise_item",
    "suspend",
    "suspended_fingerprint",
    "window_start",
]
