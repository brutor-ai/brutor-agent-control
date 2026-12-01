# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Key rotation: the changes to the key table, each checked, serialised and
audited. The rotation API (`app/api/v1/endpoints/admin/keyring.py`) and the
`keyring` command of the command line call these; nothing else writes the
key table.

A rotation is online and has three steps; both versions decrypt from the
first step until the last:

1. **Stage** a new version: a random root, wrapped by the key backend, with
   an activation time at least `ACTIVATION_FLOOR_SECS` away. Every component
   reads it before it seals anything under it. On an installation still on
   its bootstrap version, the bootstrap version is written to the table
   first (it stays the active one until the activation).
2. At the activation time the new version is the encrypting one in every
   component, by time. **Activate** writes that into the table; the
   re-encryption job does it by itself once the time has passed.
3. The re-encryption job moves every value to the new version. **Retire**
   the old one once no column holds a value under it, no record cites it,
   and it has decrypted only for `retirement_wait_secs()` (every component
   has seen the activation, and the longest overlap a purpose registers has
   passed). Its wrapped root is destroyed: a retired version never decrypts
   again, a backup included.

New versions are wrapped by the active key backend
(`BRUTOR_KEYRING_BACKEND`: the local backend, or a provider in
`providers/`). `rewrap_under` re-wraps every root under a backend's current
key: after a rotation of the wrapping key in the provider (a new Key Vault
key version, a new Transit key version, a move to another KMS key) or a move
from the local backend to a provider. `rewrap` re-wraps every root under
another master secret (a new `ENCRYPTION_KEY`). Either way the roots, and so
every stored value, stay as they are.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from app.services.keyring import audit, crypto
from app.services.keyring.document import ROTATION_KID_PREFIX, RootProtection, VersionRecord, VersionState
from app.services.keyring.errors import Invalid, Refused, UnknownKid
from app.services.keyring.keyring import Keyring, check_value, root_aad
from app.services.keyring.local import LOCAL, LocalBackend
from app.services.keyring import citations
from app.services.keyring.rotation import ACTIVATION_FLOOR_SECS, retirement_wait_secs
from app.services.keyring.runtime import backends_for, now, runtime
from app.services.keyring.store import (
    VersionRow,
    document_of,
    insert_row,
    lock_for_change,
    read_rows,
    replace_root,
    retire_row,
    update_state,
)

#: The default activation delay of a staged version.
DEFAULT_ACTIVATION_DELAY_SECS = ACTIVATION_FLOOR_SECS
#: The longest activation delay (a staged version decrypts, and waits, that long).
MAX_ACTIVATION_DELAY_SECS = 30 * 24 * 3600


#: The random bytes of a rotation's key id (two hex digits each).
_ROTATION_KID_BYTES = 6


def new_kid() -> str:
    """`kr-` and 12 random hex digits."""
    return ROTATION_KID_PREFIX + crypto.random_bytes(_ROTATION_KID_BYTES).hex()


@dataclass(frozen=True)
class Change:
    """What a change did, for the audit log and the answer."""

    action: str
    kid: str
    details: Dict[str, Any]


def _bootstrap_row(local: LocalBackend) -> VersionRow:
    b = local.bootstrap_version()
    record = VersionRecord(kid=b.kid, state=VersionState.ACTIVE, created_at=0, salt=b.salt,
                           check=check_value(b.kid, b.root), root=RootProtection.bootstrap(local.key_ref))
    return VersionRow.of(record, created_by="bootstrap")


def wrapping_backend(master: bytes, name: Optional[str] = None):
    """The backend new roots go under (the active one, or `name`), and its
    key. A backend that is not configured is refused by name."""
    from app.services.keyring import providers

    configured = providers.configured()
    name = name or configured.active
    if name == LOCAL:
        backend = LocalBackend(master)
    else:
        backend = configured.provider(name)
        if backend is None:
            raise Invalid(f"the key backend {name} is not configured (configured: "
                          f"{', '.join([LOCAL, *configured.settings.configured()])})")
    return backend, backend.default_key_ref()


def _check_loads(rows: List[VersionRow], master: bytes) -> None:
    """The rows as they will be committed load in this process: a version
    that does not unwrap is never written."""
    doc = document_of(rows)
    if doc is not None:
        Keyring.load(doc, backends_for(master), "keyring_versions")


def _refuse_a_clock_behind(rows: List[VersionRow], at: int) -> None:
    """Every component lists the versions oldest first by `created_at`, and
    the oldest that decrypts keys the asserted run and session ids. A new
    version must therefore be created after every version listed: one
    created at or before the newest (a replica whose clock is behind the
    one that staged it) would be listed before it and, at its activation,
    silently take the asserted ids' key. Refused, so the order is the order
    the versions were made in, whatever the replicas' clocks."""
    if not rows:
        return
    newest = max(rows, key=lambda r: (r.created_at, r.kid))
    if at <= newest.created_at:
        raise Refused(
            f"this clock ({at}) is at or before the newest version's creation time ({newest.created_at}, "
            f"{newest.kid}): a version created now would be listed before it; nothing is staged. Check the "
            "clocks of the Control Plane replicas (NTP) and stage again once this one is past it"
        )


def stage(engine, master: bytes, actor: str, activation_delay: int = DEFAULT_ACTIVATION_DELAY_SECS) -> Change:
    """Stage a new version that becomes the encrypting one at
    `now + activation_delay`. Refused while another version is staged."""
    if not ACTIVATION_FLOOR_SECS <= activation_delay <= MAX_ACTIVATION_DELAY_SECS:
        raise Invalid(
            f"the activation delay is {ACTIVATION_FLOOR_SECS} to {MAX_ACTIVATION_DELAY_SECS} seconds: every "
            "component reads the key table at least twice before anything is sealed under the new version"
        )
    local = LocalBackend(master)
    backend, key_ref = wrapping_backend(master)
    at = now()
    with engine.begin() as connection:
        lock_for_change(connection)
        rows = read_rows(connection)
        staged = next((r for r in rows if r.state == "staged"), None)
        if staged is not None:
            raise Refused(f"the version {staged.kid} is already staged; activate it first")
        _refuse_a_clock_behind(rows, at)
        added: List[VersionRow] = []
        if not rows:
            added.append(_bootstrap_row(local))
        kid = new_kid()
        root = crypto.random_bytes(32)
        wrapped = backend.wrap(key_ref, root, root_aad(kid))
        record = VersionRecord(
            kid=kid, state=VersionState.STAGED, created_at=at, activate_at=at + activation_delay,
            salt=crypto.random_bytes(32), check=check_value(kid, root), root=RootProtection.wrapped_by(wrapped),
        )
        added.append(VersionRow.of(record, created_by=actor))
        _check_loads(rows + added, master)
        for row in added:
            insert_row(connection, row)
    for row in added:
        audit.record("version_created", kid=row.kid, state=row.state, backend=row.backend or "local",
                     key_ref=row.key_ref, activate_at=row.activate_at, actor=actor)
    runtime().refresh()
    return Change("keyring_version_stage", kid, {
        "kid": kid, "activate_at": at + activation_delay, "backend": wrapped.backend, "key_ref": wrapped.key_ref,
        "bootstrap_recorded": [r.kid for r in added if r.origin == "bootstrap"],
    })


def activate(engine, actor: str) -> Optional[Change]:
    """Write the activation of the staged version once its time has passed:
    it becomes `active`, the active one `decrypt_only`. None when nothing
    is staged."""
    at = now()
    with engine.begin() as connection:
        lock_for_change(connection)
        rows = read_rows(connection)
        staged = next((r for r in rows if r.state == "staged"), None)
        if staged is None:
            return None
        if staged.activate_at > at:
            raise Refused(
                f"the version {staged.kid} activates at {staged.activate_at}; every component must have read it first"
            )
        active = next(r for r in rows if r.state == "active")
        # The one-active index: the old version leaves `active` first.
        update_state(connection, active.kid, expected="active", state="decrypt_only", activate_at=None,
                     deactivated_at=staged.activate_at, retired_at=None)
        update_state(connection, staged.kid, expected="staged", state="active", activate_at=None,
                     deactivated_at=None, retired_at=None)
        document_of(read_rows(connection))
    audit.record("state_changed", kid=active.kid, actor=actor, **{"from": "active", "to": "decrypt_only"})
    audit.record("state_changed", kid=staged.kid, actor=actor, **{"from": "staged", "to": "active"})
    audit.record("version_activated", kid=staged.kid, previous=active.kid, actor=actor)
    runtime().refresh()
    return Change("keyring_version_activate", staged.kid, {"kid": staged.kid, "previous_kid": active.kid,
                                                          "activated_at": staged.activate_at})


#: Why the keying version is not retired unacknowledged (the core's words,
#: `rotation::retire`).
_SPLIT_REFUSED = (
    "the version {kid} keys the asserted run and session ids (X-Brutor-Run-Id, X-Brutor-Session-Id): "
    "retiring it gives them the next version's key, so every run and session a client asserts again "
    "starts anew, its spend and ceilings with it. Retire it with split_asserted_ids to accept that, "
    "or keep it decrypt_only"
)


def _keying_kid(rows: List[VersionRow]) -> Optional[str]:
    """The keying version of the key table: the oldest row that is active or
    decrypts only (`KeyringDocument.keying_version`)."""
    return next((r.kid for r in rows if r.state in ("active", "decrypt_only")), None)


def retire(engine, actor: str, kid: str, split_asserted_ids: bool = False) -> Change:
    """Retire `kid`, a `decrypt_only` version that decrypted only for
    `retirement_wait_secs()` (every component has seen it stop sealing, and
    the longest overlap a purpose registers has passed: an approval
    binding's 7 d, 1 h and 60 s), under which no sealed column holds a value (counted now, over
    every column) and which no record cites (`citations.py`). Refused
    otherwise, by reason. Its wrapped root is destroyed in the same
    statement: a retired version never decrypts again, a backup of the
    database included.

    The keying version (the oldest that is active or decrypts only) keys the
    asserted run and session ids, which no rotation moves: retiring it gives
    them the next version's key, so every asserted run and session starts
    anew. It is retired only with `split_asserted_ids`, checked under the
    change lock (a concurrent retirement cannot make another version the
    keying one unseen), and the split is recorded (`asserted_ids_split`)."""
    from app.services.keyring.reencrypt import count_under

    at = now()
    with engine.connect() as connection:
        row = next((r for r in read_rows(connection) if r.kid == kid), None)
    if row is None:
        raise UnknownKid(kid)
    if row.state != "decrypt_only":
        raise Refused(f"the version {kid} is {row.state}; only a decrypt_only version is retired")
    wait = retirement_wait_secs()
    if row.deactivated_at is None or row.deactivated_at + wait > at:
        raise Refused(
            f"the version {kid} has decrypted only since {row.deactivated_at}; it is retired "
            f"{wait} seconds after that at the earliest (every component has seen it stop sealing, "
            "and what its keys made outside the database, an approval binding the longest, has expired)"
        )
    remaining = count_under(engine, kid)
    if remaining:
        total = sum(remaining.values())
        raise Refused(
            f"{total} stored values are still under {kid} "
            f"({', '.join(f'{k}: {n}' for k, n in sorted(remaining.items()))}); re-encrypt them first"
        )
    cited = citations.count(engine, kid)
    if cited:
        raise Refused(
            f"{sum(cited.values())} records still cite {kid} "
            f"({', '.join(f'{k}: {n}' for k, n in sorted(cited.items()))}); a cited version is never destroyed"
        )
    with engine.begin() as connection:
        lock_for_change(connection)
        splits = _keying_kid(read_rows(connection)) == kid
        if splits and not split_asserted_ids:
            raise Refused(_SPLIT_REFUSED.format(kid=kid))
        retire_row(connection, kid, retired_at=at)
        after = read_rows(connection)
        document_of(after)
        keying = _keying_kid(after)
    audit.record("state_changed", kid=kid, actor=actor, **{"from": "decrypt_only", "to": "retired"})
    details: Dict[str, Any] = {
        "kid": kid, "retired_at": at, "remaining": 0, "root": "destroyed" if row.origin == "wrapped" else row.origin,
    }
    if splits:
        audit.record("asserted_ids_split", actor=actor, **{"from": kid, "to": keying})
        details["split_asserted_ids"] = {"from": kid, "to": keying}
    runtime().refresh()
    return Change("keyring_version_retire", kid, details)


def rewrap(engine, master: bytes, new_master: bytes, actor: str) -> Change:
    """Re-wrap the root of every version that is not retired under the
    local backend of `new_master`. Refused while a version still needs the
    old master secret itself: the bootstrap version is derived from it and
    cannot be re-wrapped; retire it first. All or nothing."""
    if len(new_master) < 32 or new_master == master:
        raise Invalid("the new master secret is at least 32 bytes and differs from the current one")
    old, new = LocalBackend(master), LocalBackend(new_master)
    moved: List[str] = []
    with engine.begin() as connection:
        lock_for_change(connection)
        rows = read_rows(connection)
        if not rows:
            raise Refused("the installation is on its bootstrap version: stage, activate and retire a new "
                          "version first, then re-wrap it")
        boot = next((r for r in rows if r.origin == "bootstrap" and r.state != "retired"), None)
        if boot is not None:
            raise Refused(f"the bootstrap version {boot.kid} is derived from the master secret; retire it first")
        rewrapped: List[VersionRow] = []
        for r in rows:
            if r.state == "retired":
                rewrapped.append(r)
                continue
            from app.services.keyring.backend import WrappedKey

            root = old.unwrap(WrappedKey(r.backend or "", r.key_ref, bytes(r.wrapped_root)), root_aad(r.kid))
            if not crypto.equal(check_value(r.kid, root), bytes(r.check_value)):
                raise Invalid(f"{r.kid}: the root does not match its check value")
            w = new.wrap(new.key_ref, root, root_aad(r.kid))
            replace_root(connection, r.kid, expected=bytes(r.wrapped_root), backend=w.backend, key_ref=w.key_ref,
                         blob=w.blob)
            moved.append(r.kid)
            rewrapped.append(VersionRow(**{**r.__dict__, "backend": w.backend, "key_ref": w.key_ref,
                                           "wrapped_root": w.blob}))
        _check_loads(rewrapped, new_master)
    for kid in moved:
        audit.record("root_rewrapped", kid=kid, from_backend="local", from_key_ref=old.key_ref,
                     to_backend="local", to_key_ref=new.key_ref, actor=actor)
    return Change("keyring_rewrap", ",".join(moved), {"kids": moved, "from_key_ref": old.key_ref,
                                                     "to_key_ref": new.key_ref})


def rewrap_under(engine, master: bytes, actor: str, backend_name: Optional[str] = None) -> Change:
    """Re-wrap the root of every version that is not retired under the
    current key of `backend_name` (the active backend by default): after a
    rotation of the wrapping key in its provider, or to move the keyring
    from one backend to another. Each root is unwrapped by the backend that
    wrapped it, checked against its check value, wrapped again and written
    compare-and-set; all or nothing. The bootstrap version is derived from
    the master secret and stays as it is (retire it after a rotation)."""
    from app.services.keyring.backend import WrappedKey

    target, key_ref = wrapping_backend(master, backend_name)
    sources = backends_for(master)
    moved: List[Dict[str, str]] = []
    with engine.begin() as connection:
        lock_for_change(connection)
        rows = read_rows(connection)
        if not rows:
            raise Refused("the installation is on its bootstrap version: stage a version first; it is wrapped by "
                          "the active key backend")
        rewrapped: List[VersionRow] = []
        for r in rows:
            if r.state == "retired" or r.origin != "wrapped":
                rewrapped.append(r)
                continue
            old = WrappedKey(r.backend or "", r.key_ref, bytes(r.wrapped_root))
            root = sources.get(old.backend).unwrap(old, root_aad(r.kid))
            if not crypto.equal(check_value(r.kid, root), bytes(r.check_value)):
                raise Invalid(f"{r.kid}: the root does not match its check value")
            w = target.wrap(key_ref, root, root_aad(r.kid))
            replace_root(connection, r.kid, expected=bytes(r.wrapped_root), backend=w.backend, key_ref=w.key_ref,
                         blob=w.blob)
            moved.append({"kid": r.kid, "from_backend": old.backend, "from_key_ref": old.key_ref,
                          "to_backend": w.backend, "to_key_ref": w.key_ref})
            rewrapped.append(VersionRow(**{**r.__dict__, "backend": w.backend, "key_ref": w.key_ref,
                                           "wrapped_root": w.blob}))
        if not moved:
            raise Refused("no version has a wrapped root to re-wrap (only the bootstrap version, or retired ones)")
        _check_loads(rewrapped, master)
    for m in moved:
        audit.record("root_rewrapped", actor=actor, **m)
    runtime().refresh()
    return Change("keyring_rewrap", ",".join(m["kid"] for m in moved), {
        "kids": [m["kid"] for m in moved], "backend": target.name, "key_ref": key_ref, "rewrapped": moved,
    })


def activate_due(engine) -> Optional[Change]:
    """`activate` by the re-encryption job, once the staged version's time
    has passed."""
    with engine.connect() as connection:
        staged = next((r for r in read_rows(connection) if r.state == "staged"), None)
    if staged is None or staged.activate_at > now():
        return None
    return activate(engine, "keyring re-encryption job")


def status(engine, master: bytes) -> Dict[str, Any]:
    """The versions, their state now, which seals, and the re-encryption
    job's last report per column."""
    from app.services.keyring.reencrypt import status_rows

    with engine.connect() as connection:
        rows = read_rows(connection)
    ring = runtime().keyring(master, sealing=False)
    at = now()
    if rows:
        encrypting = ring.encrypting_kid(at)
        asserted_ids_kid = _keying_kid(rows)
        versions = []
        for r in rows:
            effective = r.state
            if r.state == "staged" and r.activate_at is not None and r.activate_at <= at:
                effective = "active"
            elif r.state == "active" and any(s.state == "staged" and s.activate_at <= at for s in rows):
                effective = "decrypt_only"
            versions.append({
                "kid": r.kid, "state": effective, "recorded_state": r.state, "encrypting": r.kid == encrypting,
                "origin": r.origin, "backend": r.backend, "key_ref": r.key_ref, "created_at": r.created_at,
                "activate_at": r.activate_at, "deactivated_at": r.deactivated_at, "retired_at": r.retired_at,
                "retirable_at": (r.deactivated_at + retirement_wait_secs()) if r.deactivated_at is not None
                and r.state == "decrypt_only" else None,
                "created_by": r.created_by, "keys_asserted_ids": r.kid == asserted_ids_kid,
            })
    else:
        boot = ring.versions[0]
        encrypting = asserted_ids_kid = boot.kid
        versions = [{
            "kid": boot.kid, "state": "active", "recorded_state": None, "encrypting": True, "origin": "bootstrap",
            "backend": None, "key_ref": LocalBackend(master).key_ref, "created_at": 0, "activate_at": None,
            "deactivated_at": None, "retired_at": None, "retirable_at": None, "created_by": None,
            "keys_asserted_ids": True,
        }]
    from app.services.keyring import providers

    configured = providers.configured()
    local = LocalBackend(master)
    backends = [local.health().to_dict(), *(h.to_dict() for h in providers.health())]
    for b in backends:
        b["active"] = b["backend"] == configured.active
    return {
        "now": at,
        "active_backend": configured.active,
        "require_hsm": configured.settings.require_hsm,
        "backends": backends,
        "encrypting_kid": encrypting,
        "asserted_ids_kid": asserted_ids_kid,
        "recorded": bool(rows),
        "activation_floor_secs": ACTIVATION_FLOOR_SECS,
        "retirement_wait_secs": retirement_wait_secs(),
        "versions": versions,
        "reencryption": status_rows(engine),
    }
