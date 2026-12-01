# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The lifecycle of a set of signing keys that rotate with an overlap.

One implementation for every key set the control plane rotates this way: the
token issuers' keys (`app/services/issuer_keys.py`, one set per issuer) and
the tenants' Agent Card signing keys (`app/services/a2a/card_keys.py`, one
set per tenant). A set is a table and the filter that selects its rows
([`KeySet`]); the rows have the columns `kid`, `status`, `created_at`,
`activate_at`, `retire_after`, `retired_at` and `private_key_encrypted`.

    staged ──(activate_at)──> active ──(successor active)──> retiring ──(retire_after)──> retired

* `stage` makes a new key that signs from `activate_at`, at least
  `ACTIVATION_DELAY_MIN_SECS` away, so that every verifier holds it before
  anything is signed with it, and sets the end of the current key's overlap,
  `retire_after = activate_at + overlap`.
* The times decide: from `activate_at` the staged key signs and the old one
  only verifies, until its `retire_after`. `activate_due` and `retire_lapsed`
  write each change down (the owner's background loop calls them); every
  reader uses `effective_status`, so a change is in force whether or not it
  has been written down yet.
* `retire` ends a key now: a retiring or a staged one, or the active one while
  a successor is staged. The only key that signs or will sign is never
  retired. A retired key's private half is erased; its public half stays, so
  a signature from the past can still be attributed to it.

Every function works in the caller's transaction and flushes; the caller
commits and records the key events.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Type

STATUS_STAGED = "staged"
STATUS_ACTIVE = "active"
STATUS_RETIRING = "retiring"
STATUS_RETIRED = "retired"
STATUSES = (STATUS_STAGED, STATUS_ACTIVE, STATUS_RETIRING, STATUS_RETIRED)

#: The least time from staging a key to its activation: several times what
#: any verifier caches a key set for, so each one holds the key before
#: anything is signed with it.
ACTIVATION_DELAY_MIN_SECS = 120
#: The longest a key may wait staged.
ACTIVATION_DELAY_MAX_SECS = 7 * 24 * 3600


class KeyLifecycleError(Exception):
    """A change the lifecycle refuses (the base of `Refused` and `UnknownKey`)."""


class Refused(KeyLifecycleError):
    """The change would leave the set without a key that signs, or breaks a bound."""


class UnknownKey(KeyLifecycleError):
    """The set has no key with that id."""


#: Makes a new row of the set: (actor, now, status, activate_at) -> row (not added).
NewRow = Callable[[str, datetime, str, Optional[datetime]], Any]


@dataclass(frozen=True)
class KeySet:
    """One set of keys: the table, the rows of the set, and its bounds."""

    #: The mapped class of the table.
    model: Any
    #: The filter clauses that select the set's rows.
    scope: Tuple[Any, ...]
    #: The set in a sentence: "the issuer sign-in", "the Agent Card keys of tenant t1".
    label: str
    #: How long a replaced key verifies after its successor's activation, by default.
    default_overlap_secs: int
    #: The longest overlap the set allows.
    max_overlap_secs: int
    #: Why the overlap is bounded, said in a refusal.
    overlap_reason: str
    #: Makes a new row of the set.
    new_row: NewRow
    #: The refusal the owner raises (a subclass of `Refused`, or `Refused`).
    refused: Type[Exception] = Refused
    #: The unknown-key error the owner raises.
    unknown: Type[Exception] = UnknownKey


def aware(value: Optional[datetime]) -> Optional[datetime]:
    """A time read back from a database that drops the zone (SQLite) is UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def isoformat(value: Optional[datetime]) -> Optional[str]:
    """A stored time as ISO 8601 in UTC, or None."""
    value = aware(value)
    return value.isoformat() if value is not None else None


def now() -> datetime:
    return datetime.now(timezone.utc)


# ── Reading the set ─────────────────────────────────────────────────────


def _query(db, keys: KeySet):
    return db.query(keys.model).filter(*keys.scope)


def with_status(db, keys: KeySet, status: str, lock: bool = False):
    query = _query(db, keys).filter(keys.model.status == status)
    if lock:
        query = query.with_for_update()
    return query.first()


def keys_of(db, keys: KeySet) -> List[Any]:
    """Every key of the set, the newest first."""
    return _query(db, keys).order_by(keys.model.created_at.desc(), keys.model.kid).all()


def effective_status(key, at: datetime, successor_live: bool = False) -> str:
    """The key's state at `at`, by its times, whether or not it has been
    written down yet. `successor_live`: a staged successor of an active key
    has reached its activation."""
    if key.status == STATUS_RETIRED:
        return STATUS_RETIRED
    end = aware(key.retire_after)
    if end is not None and end <= at:
        return STATUS_RETIRED
    if key.status == STATUS_STAGED:
        return STATUS_ACTIVE if aware(key.activate_at) <= at else STATUS_STAGED
    if key.status == STATUS_ACTIVE and successor_live:
        return STATUS_RETIRING
    return key.status


def states(rows: Sequence[Any], at: datetime) -> Dict[str, str]:
    """Each row's state at `at`, by kid."""
    live = any(r.status == STATUS_STAGED and aware(r.activate_at) <= at for r in rows)
    return {r.kid: effective_status(r, at, successor_live=live) for r in rows}


def window(key) -> Tuple[Optional[datetime], Optional[datetime]]:
    """When the key verifies: from its activation (None: it has been active
    since it was made) to its `retire_after` (None: open)."""
    start = aware(key.activate_at) if key.status == STATUS_STAGED else None
    return start, aware(key.retire_after)


def signing_row(db, keys: KeySet, at: datetime):
    """The key that signs at `at`: a staged key past its activation, else the
    active key while it is not past its end. None: nothing signs."""
    staged = with_status(db, keys, STATUS_STAGED)
    if staged is not None and aware(staged.activate_at) <= at:
        return staged
    active = with_status(db, keys, STATUS_ACTIVE)
    if active is not None and effective_status(active, at) == STATUS_ACTIVE:
        return active
    return None


#: The order the published keys are listed in: the one that signs first.
_PUBLISHED_ORDER = {STATUS_ACTIVE: 0, STATUS_STAGED: 1, STATUS_RETIRING: 2}


def published_rows(db, keys: KeySet, at: datetime) -> List[Any]:
    """The keys a verifier holds at `at`: staged (before they sign), the one
    that signs, and each replaced key before its end; the one that signs
    first."""
    rows = [r for r in keys_of(db, keys) if r.status != STATUS_RETIRED]
    by_kid = states(rows, at)
    rows = [r for r in rows if by_kid[r.kid] != STATUS_RETIRED]
    return sorted(rows, key=lambda r: _PUBLISHED_ORDER[by_kid[r.kid]])


# ── Changing the set ────────────────────────────────────────────────────


def erase(key, at: datetime) -> None:
    """Retire a key and erase its private half."""
    key.status = STATUS_RETIRED
    key.retired_at = at
    key.private_key_encrypted = None


def bootstrap(db, keys: KeySet, actor: str, at: Optional[datetime] = None):
    """Give the set one active key when it has no key that signs or is
    staged. Returns the new row, or None. A set's first key needs no
    staging: nothing has verified a set that has signed nothing."""
    at = at or now()
    if with_status(db, keys, STATUS_ACTIVE) is not None or with_status(db, keys, STATUS_STAGED) is not None:
        return None
    row = keys.new_row(actor, at, STATUS_ACTIVE, None)
    db.add(row)
    db.flush()
    return row


@dataclass(frozen=True)
class Activation:
    """A staged key's activation, written down."""

    kid: str
    previous: Optional[str]
    #: The previous key's overlap had passed already (0): retired with it.
    previous_retired: bool = False


@dataclass
class Staged:
    kid: str
    activate_at: datetime
    previous_kid: Optional[str]
    previous_retire_after: Optional[datetime]
    #: A staged key whose time had come and whose activation this wrote down first.
    activated: Optional[Activation] = None


def stage(db, keys: KeySet, actor: str, activation_delay_secs: int = ACTIVATION_DELAY_MIN_SECS,
          overlap_secs: Optional[int] = None, at: Optional[datetime] = None) -> Staged:
    """Stage a new key that signs from `at + activation_delay_secs`, and end
    the current key's overlap `overlap_secs` after that (default: the set's
    `default_overlap_secs`; 0: at the activation). Refused while another key
    of the set is staged."""
    if not ACTIVATION_DELAY_MIN_SECS <= activation_delay_secs <= ACTIVATION_DELAY_MAX_SECS:
        raise keys.refused(
            f"a key activates {ACTIVATION_DELAY_MIN_SECS} to {ACTIVATION_DELAY_MAX_SECS} seconds after it is "
            "staged: every verifier reads it before anything is signed with it"
        )
    overlap = keys.default_overlap_secs if overlap_secs is None else overlap_secs
    if not 0 <= overlap <= keys.max_overlap_secs:
        raise keys.refused(
            f"the overlap of a key of {keys.label} is 0 to {keys.max_overlap_secs} seconds: {keys.overlap_reason}"
        )
    at = at or now()
    # A staged key whose time has come is the active one: written down first.
    activated = activate_due(db, keys, at)
    if with_status(db, keys, STATUS_STAGED, lock=True) is not None:
        raise keys.refused(f"a key of {keys.label} is already staged; it activates first")
    activate_at = at + timedelta(seconds=activation_delay_secs)
    current = with_status(db, keys, STATUS_ACTIVE, lock=True)
    previous_kid, previous_end = None, None
    if current is not None and effective_status(current, at) == STATUS_ACTIVE:
        current.retire_after = activate_at + timedelta(seconds=overlap)
        previous_kid, previous_end = current.kid, current.retire_after
    row = keys.new_row(actor, at, STATUS_STAGED, activate_at)
    db.add(row)
    db.flush()
    return Staged(row.kid, activate_at, previous_kid, previous_end, activated)


def activate_due(db, keys: KeySet, at: Optional[datetime] = None) -> Optional[Activation]:
    """Write down the activation of the set's staged key once its time has
    come: it becomes `active`, the key it replaces `retiring` (or `retired`
    if its overlap has passed already). None: nothing is due."""
    at = at or now()
    staged = with_status(db, keys, STATUS_STAGED, lock=True)
    if staged is None or aware(staged.activate_at) > at:
        return None
    current = with_status(db, keys, STATUS_ACTIVE, lock=True)
    previous, previous_retired = None, False
    if current is not None:
        previous = current.kid
        if current.retire_after is None:
            current.retire_after = aware(staged.activate_at) + timedelta(seconds=keys.default_overlap_secs)
        if aware(current.retire_after) <= at:
            erase(current, at)
            previous_retired = True
        else:
            current.status = STATUS_RETIRING
        # The one-active-key index: the old key leaves `active` first.
        db.flush()
    staged.status = STATUS_ACTIVE
    db.flush()
    return Activation(staged.kid, previous, previous_retired)


def retire(db, keys: KeySet, kid: str, at: Optional[datetime] = None):
    """End a key now: it verifies nothing from this moment on and its private
    half is erased. A retiring key; a staged one (withdrawn: it never signs);
    or the active one while a successor is staged. The only key that signs or
    will sign is never retired: stage a successor first."""
    at = at or now()
    key = _query(db, keys).filter(keys.model.kid == kid).with_for_update().first()
    if key is None:
        raise keys.unknown(f"{keys.label} has no key {kid}")
    if key.status == STATUS_RETIRED:
        raise keys.refused(f"the key {kid} of {keys.label} is already retired")
    if key.status == STATUS_ACTIVE and with_status(db, keys, STATUS_STAGED) is None:
        raise keys.refused(f"the key {kid} is the key {keys.label} signs with; stage its successor first, then "
                           "retire it")
    erase(key, at)
    db.flush()
    return key


def retire_lapsed(db, keys: KeySet, at: Optional[datetime] = None) -> List[str]:
    """Retire the set's retiring keys past their `retire_after` (they verify
    nothing already) and erase their private halves."""
    at = at or now()
    lapsed = (
        _query(db, keys)
        .filter(keys.model.status == STATUS_RETIRING, keys.model.retire_after <= at)
        .with_for_update(skip_locked=True)
        .all()
    )
    for key in lapsed:
        erase(key, at)
    if lapsed:
        db.flush()
    return [key.kid for key in lapsed]
