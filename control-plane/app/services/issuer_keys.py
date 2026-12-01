# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The control plane's token issuers and their signing keys.

Every token is signed by one **issuer**, and each issuer has keys of its own
(`issuer_signing_keys`), so a key that signs one kind of token never signs
another, and each is rotated on its own:

* `admin-session`: the session of a signed-in administrator. Verified by the
  control plane and the Core Gateway, so its `aud` names both.
* `sign-in`: what a password sign-in hands out before a session exists: the
  second-factor challenge, the enrolment token a tenant's policy asks for,
  and the proof-of-work challenge. Verified by the control plane alone, and
  never a session anywhere.
* `portal-session` (Enterprise Edition, with the Portal): an end user's
  portal session, signed and verified by the Core Gateway. The control plane
  generates and rotates its keys; a Community control plane never makes one.

The `iss` of every token is `urn:brutor:control-plane:<issuer>`. Each issuer
is bound to its JOSE `typ`, the `typ` claim of the session it is (none for
`sign-in`) and the longest a token of it lives, and every key row carries
that binding (`app/database/models/issuer_signing_key.py`): one rule that the
control plane and the Core Gateway both read.

## The keys

ES256 (ECDSA on P-256 with SHA-256). The private key is a PKCS#8 PEM, sealed
with the installation keyring for the purpose `issuer-signing-key` and bound
to its row (`private_key_context`): it never signs for another issuer or
under another key id. `kid` is the JWK thumbprint of the public JWK.

ES256 and not EdDSA: every key backend of the keyring (AWS KMS, GCP KMS,
Azure Key Vault, Vault Transit, PKCS#11) can hold and sign with a P-256 key,
so moving issuer signing into a hardware module changes no verifier, which
Ed25519 would not allow on Azure Key Vault and on many PKCS#11 modules; the
Core Gateway already verifies ES256 for the tokens of its token exchange
with the same JWK shape and thumbprint; and every JOSE library and WebCrypto
verify it. OpenSSL's ECDSA nonces mix the private key and the message into
the random input, which removes the failure Ed25519's deterministic
signatures guard against. One algorithm only: a verifier accepts nothing
else, and never takes the algorithm from a token.

## States and rotation

    staged ──(activate_at)──> active ──(successor active)──> retiring ──(retire_after)──> retired

`stage` makes a new key that signs from `activate_at`, at least
`ACTIVATION_DELAY_MIN_SECS` away: every verifier, each core replica
included, reads it before anything is signed with it. It also sets the end
of the current key's overlap, `retire_after = activate_at + overlap` (by
default the longest a token of the issuer lives plus the clock leeway, so
every token the old key signed works until it expires; 0 ends them at the
activation). The times decide: from `activate_at` the staged key signs and
the old one only verifies, until its `retire_after`. The background loop
(`lifecycle_tick`) writes each change down and erases a retired key's private
half. `retire` ends a key now: a retiring or a staged one, or the active one
while a successor is staged (a key that may be compromised: nothing signs
until the successor's time). Every change is a key event (`brutor.key_audit`);
the routes add the admin audit record.

## Verification

`verify` reads the JOSE header and refuses, before any key is looked up, a
token that is not ES256, not typed as this issuer's (`typ`), names no `kid`,
or carries a key or a key reference of its own (`jwk`, `jku`, `x5c`, `x5u`)
or a critical header. The key is the issuer's key `kid` that verifies now
(from `activate_at`, less the leeway, to `retire_after`), and the algorithm
is the key's. `iss`, `aud`, `iat` and `exp` are required; `exp` with
`LEEWAY_SECS`; a token that claims to live longer than the issuer signs for
is refused.

A process keeps each issuer's keys for at most `CACHE_SECS`; a key id it
does not know re-reads them at once, at most once a second per issuer: the
second line of defence behind staging. A change in this process clears its
cache. Signing reads the keys on every signature: a key retired in another
process never signs here again.

Nothing here logs or returns a private key.
"""

from __future__ import annotations

import threading
import time
import weakref
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple

import jwt
from jwt.algorithms import ECAlgorithm
from sqlalchemy.orm import Session
from ulid import ULID

from app.composition.features import PORTAL
from app.database.models.issuer_signing_key import (
    ISSUER_BINDINGS,
    ISSUER_KEY_ALGORITHM,
    ISSUER_KEY_STATUS_ACTIVE,
    ISSUER_KEY_STATUS_RETIRED,
    ISSUER_KEY_STATUS_RETIRING,
    ISSUER_KEY_STATUS_STAGED,
    IssuerSigningKey,
    private_key_context,
)
from app.services import brutor_token_keys
from app.services.keyring import audit as key_audit
from app.services.keyring import staged_keys
from app.services.keyring.purpose import Purpose

ALGORITHM = ISSUER_KEY_ALGORITHM
#: The clock skew `exp`, `iat` and an activation are accepted with, either
#: way. The Core Gateway's leeway for session tokens.
LEEWAY_SECS = 60
#: How long a process uses an issuer's keys before it reads them again.
CACHE_SECS = 30
#: The shortest time between two re-reads for a key id a process does not know.
KID_MISS_INTERVAL_SECS = 1.0
#: The least time from staging a key to its activation: more than every
#: verifier's cache (`CACHE_SECS`, the Core Gateway's alike) several times
#: over, so each replica holds the key before anything is signed with it.
ACTIVATION_DELAY_MIN_SECS = staged_keys.ACTIVATION_DELAY_MIN_SECS
#: The longest a key may wait staged.
ACTIVATION_DELAY_MAX_SECS = staged_keys.ACTIVATION_DELAY_MAX_SECS
#: The JOSE header parameters that carry a key, or a reference to one, or
#: make an extension critical: a token is verified with a key the issuer
#: published, never with one the token brings.
_FORBIDDEN_HEADERS = frozenset({"jwk", "jku", "x5c", "x5u", "x5t", "x5t#S256", "crit"})

#: The control plane, as an audience.
CONTROL_PLANE_AUDIENCE = "urn:brutor:control-plane"
#: The Core Gateway, as an audience.
CORE_GATEWAY_AUDIENCE = "urn:brutor:core-gateway"
#: The prefix of every issuer's `iss`.
ISS_PREFIX = "urn:brutor:control-plane:"


@dataclass(frozen=True)
class Issuer:
    """One issuer: what its tokens say about it, and how long they live."""

    #: Its name in `issuer_signing_keys.issuer` and in the routes.
    name: str
    #: The `aud` of its tokens (a list in the token when it names several).
    audience: Tuple[str, ...]
    #: What it signs, for the status and the docs.
    signs: str
    #: The Enterprise feature that installs it; None for both editions.
    feature: Optional[str] = None

    @property
    def iss(self) -> str:
        return ISS_PREFIX + self.name

    @property
    def jose_typ(self) -> str:
        """The JOSE `typ` of its tokens (explicit typing)."""
        return ISSUER_BINDINGS[self.name][0]

    @property
    def session_typ(self) -> Optional[str]:
        """The `typ` claim of the session its tokens are; None: no session anywhere."""
        return ISSUER_BINDINGS[self.name][1]

    @property
    def max_lifetime_secs(self) -> int:
        return ISSUER_BINDINGS[self.name][2]

    @property
    def default_overlap_secs(self) -> int:
        """How long a replaced key verifies after its successor's activation
        by default: every token it signed works until it expires."""
        return self.max_lifetime_secs + LEEWAY_SECS

    @property
    def jwks_path(self) -> str:
        return f"/v1/issuers/{self.name}/jwks.json"

    def describe(self) -> Dict[str, Any]:
        """The issuer as `GET /v1/issuers` publishes it."""
        return {
            "issuer": self.name,
            "iss": self.iss,
            "aud": list(self.audience),
            "typ": self.jose_typ,
            "session_typ": self.session_typ,
            "alg": ALGORITHM,
            "jwks_uri": self.jwks_path,
            "max_token_lifetime_secs": self.max_lifetime_secs,
            "default_overlap_secs": self.default_overlap_secs,
            "activation_delay_min_secs": ACTIVATION_DELAY_MIN_SECS,
            "leeway_secs": LEEWAY_SECS,
            "signs": self.signs,
        }


#: The longest an administrator's session lives.
ADMIN_SESSION_LIFETIME = timedelta(seconds=ISSUER_BINDINGS["admin-session"][2])
#: The longest a token of the sign-in lives: the enrolment token's ten minutes
#: (the second-factor challenge lives five, a proof-of-work challenge five).
SIGN_IN_MAX_LIFETIME = timedelta(seconds=ISSUER_BINDINGS["sign-in"][2])

ADMIN_SESSION = Issuer(
    name="admin-session",
    audience=(CONTROL_PLANE_AUDIENCE, CORE_GATEWAY_AUDIENCE),
    signs="administrators' sessions (tenant and system administrators)",
)

SIGN_IN = Issuer(
    name="sign-in",
    audience=(CONTROL_PLANE_AUDIENCE,),
    signs="the second-factor challenge, the enrolment token and the proof-of-work challenge of a sign-in",
)

PORTAL_SESSION = Issuer(
    name="portal-session",
    audience=(CORE_GATEWAY_AUDIENCE,),
    signs="end users' portal sessions (signed and verified by the Core Gateway)",
    feature=PORTAL,
)

ISSUERS: Tuple[Issuer, ...] = (ADMIN_SESSION, SIGN_IN, PORTAL_SESSION)


def issuer_named(name: str) -> Optional[Issuer]:
    return next((i for i in ISSUERS if i.name == name), None)


def installed_issuers(features: Optional[Iterable[str]] = None) -> Tuple[Issuer, ...]:
    """The issuers of an installation composed of `features` (the Enterprise
    features; None: this process's composition): the Portal's issuer only
    where the Portal is."""
    if features is None:
        from app.composition.edition import composed_enterprise_features

        features = composed_enterprise_features()
    have: FrozenSet[str] = frozenset(features)
    return tuple(i for i in ISSUERS if i.feature is None or i.feature in have)


def installed_issuer_named(name: str, features: Optional[Iterable[str]] = None) -> Optional[Issuer]:
    return next((i for i in installed_issuers(features) if i.name == name), None)


# ── Errors ──────────────────────────────────────────────────────────────


class IssuerKeyError(Exception):
    """Base of this module's errors."""


class SigningUnavailable(IssuerKeyError):
    """The issuer cannot sign: no key of it signs now, or the key does not
    open as this row's. Fails the operation closed (503)."""


class InvalidToken(IssuerKeyError):
    """The token is not one this issuer signed and that stands now."""


class ExpiredToken(InvalidToken):
    """The token verified, and has expired."""


class Refused(IssuerKeyError, staged_keys.Refused):
    """A key change that is not allowed (409)."""


class UnknownKey(IssuerKeyError, staged_keys.UnknownKey):
    """No key of the issuer has this key id (404)."""


# ── Keys ────────────────────────────────────────────────────────────────


_encryption_lock = threading.Lock()
_encryption_service = None


def _encryption():
    global _encryption_service
    with _encryption_lock:
        if _encryption_service is None:
            from app.core.logging_system import BrutorLogger
            from app.services.config_manager import ConfigManager
            from app.services.oauth.encryption_service import EncryptionService

            logger = BrutorLogger("issuer-keys")
            _encryption_service = EncryptionService(
                config_manager=ConfigManager(logger=logger, validate=False), logger=logger
            )
        return _encryption_service


def _seal(issuer: str, kid: str, pem: str) -> str:
    return _encryption().encrypt_for(Purpose.ISSUER_SIGNING_KEY, private_key_context(issuer, kid), pem)


def _open(issuer: str, kid: str, sealed: str) -> str:
    return _encryption().decrypt_for(Purpose.ISSUER_SIGNING_KEY, private_key_context(issuer, kid), sealed)


_aware = staged_keys.aware
isoformat = staged_keys.isoformat
_now = staged_keys.now


def _new_row(issuer: Issuer, actor: str, now: datetime, status: str = ISSUER_KEY_STATUS_ACTIVE,
             activate_at: Optional[datetime] = None) -> IssuerSigningKey:
    generated = brutor_token_keys.generate_key()
    return IssuerSigningKey(
        id=f"isk-{ULID()}",
        issuer=issuer.name,
        jose_typ=issuer.jose_typ,
        session_typ=issuer.session_typ,
        max_token_lifetime_secs=issuer.max_lifetime_secs,
        kid=generated.kid,
        algorithm=ALGORITHM,
        public_jwk=generated.public_jwk,
        private_key_encrypted=_seal(issuer.name, generated.kid, generated.private_pem),
        status=status,
        created_at=now,
        created_by=actor,
        activate_at=activate_at,
    )


def key_set(issuer: Issuer) -> staged_keys.KeySet:
    """The issuer's keys, as the shared lifecycle (`staged_keys`) handles them."""
    return staged_keys.KeySet(
        model=IssuerSigningKey,
        scope=(IssuerSigningKey.issuer == issuer.name,),
        label=f"the issuer {issuer.name}",
        default_overlap_secs=issuer.default_overlap_secs,
        max_overlap_secs=issuer.default_overlap_secs,
        overlap_reason=(f"its tokens live at most {issuer.max_lifetime_secs} seconds, plus {LEEWAY_SECS} "
                        "seconds of clock skew"),
        new_row=lambda actor, now, status, activate_at: _new_row(issuer, actor, now, status, activate_at),
        refused=Refused,
        unknown=UnknownKey,
    )


def _with_status(db: Session, issuer: Issuer, status: str, lock: bool = False) -> Optional[IssuerSigningKey]:
    return staged_keys.with_status(db, key_set(issuer), status, lock)


# ── States at a time ────────────────────────────────────────────────────

_window = staged_keys.window
effective_status = staged_keys.effective_status
_states = staged_keys.states


def keys_of(db: Session, issuer: Issuer) -> List[IssuerSigningKey]:
    return staged_keys.keys_of(db, key_set(issuer))


def _signing_row(db: Session, issuer: Issuer, now: datetime) -> Optional[IssuerSigningKey]:
    """The key that signs now: a staged key past its activation, else the
    active key while it is not past its end."""
    return staged_keys.signing_row(db, key_set(issuer), now)


# ── Bootstrap, staging, the lifecycle, retirement ───────────────────────


def ensure_active_keys(db: Session, features: Optional[Iterable[str]] = None,
                       actor: str = "start bootstrap") -> List[str]:
    """Give every installed issuer without a key that signs or is staged one
    active key, and commit. Returns the issuers that got one. The control
    plane runs it after its migrations at start, under the startup lock; an
    issuer's first key needs no staging, since nothing verifies an issuer
    that has signed nothing (a verifier meets its kid as an unknown one)."""
    made = []
    now = _now()
    for issuer in installed_issuers(features):
        row = staged_keys.bootstrap(db, key_set(issuer), actor, now)
        if row is not None:
            made.append((issuer, row))
    if not made:
        return []
    db.commit()
    for issuer, row in made:
        key_audit.record("version_created", issuer=issuer.name, kid=row.kid, state=ISSUER_KEY_STATUS_ACTIVE,
                         algorithm=ALGORITHM, actor=actor)
    clear_cache()
    return [issuer.name for issuer, _ in made]


Activation = staged_keys.Activation


@dataclass
class Staged:
    issuer: str
    kid: str
    activate_at: datetime
    previous_kid: Optional[str]
    previous_retire_after: Optional[datetime]
    #: A staged key whose time had come and whose activation this wrote
    #: down first.
    activated: Optional[Activation] = None

    def details(self) -> Dict[str, Any]:
        return {
            "issuer": self.issuer,
            "staged_kid": self.kid,
            "activate_at": self.activate_at.isoformat(),
            "previous_kid": self.previous_kid,
            "previous_retire_after": isoformat(self.previous_retire_after),
        }


def stage(db: Session, issuer: Issuer, actor: str, activation_delay_secs: int = ACTIVATION_DELAY_MIN_SECS,
          overlap_secs: Optional[int] = None, now: Optional[datetime] = None) -> Staged:
    """Stage a new key of the issuer that signs from `now +
    activation_delay_secs`, and end the current key's overlap `overlap_secs`
    after that (default: the issuer's `default_overlap_secs`; 0: at the
    activation). In the caller's transaction (the caller commits, then calls
    `committed`). Refused while another key of the issuer is staged."""
    s = staged_keys.stage(db, key_set(issuer), actor, activation_delay_secs, overlap_secs, now)
    return Staged(issuer.name, s.kid, s.activate_at, s.previous_kid, s.previous_retire_after, s.activated)


def activate_due(db: Session, issuer: Issuer, now: Optional[datetime] = None) -> Optional[Activation]:
    """Write down the activation of the issuer's staged key once its time has
    come: it becomes `active`, the key it replaces `retiring` (or `retired`
    if its overlap has passed already). Flushes. None: nothing is due."""
    return staged_keys.activate_due(db, key_set(issuer), now)


def retire(db: Session, issuer: Issuer, kid: str, now: Optional[datetime] = None) -> IssuerSigningKey:
    """End a key now, in the caller's transaction: it verifies no token from
    this moment on, in every process within `CACHE_SECS`, and its private
    half is erased. A retiring key; a staged one (withdrawn: it never
    signs); or the active one while a successor is staged (until the
    successor's time nothing signs). The only key that signs or will sign is
    never retired: stage a successor first."""
    return staged_keys.retire(db, key_set(issuer), kid, now)


def retire_lapsed(db: Session, issuer: Issuer, now: Optional[datetime] = None) -> List[str]:
    """Retire the issuer's retiring keys past their `retire_after` (they
    verify nothing already) and erase their private halves. Flushes."""
    return staged_keys.retire_lapsed(db, key_set(issuer), now)


def committed(issuer: Issuer, actor: str, *, staged: Sequence[Tuple[str, datetime]] = (),
              activated: Sequence["Activation"] = (),
              retired: Sequence[Tuple[str, str]] = ()) -> None:
    """After a change is committed: the key events, and this process's cache.
    `staged` is (kid, activate_at); `retired` (kid, the state it left)."""
    for kid, activate_at in staged:
        key_audit.record("version_created", issuer=issuer.name, kid=kid, state=ISSUER_KEY_STATUS_STAGED,
                         algorithm=ALGORITHM, actor=actor, activate_at=activate_at.isoformat())
    for activation in activated:
        key_audit.record("version_activated", issuer=issuer.name, kid=activation.kid,
                         previous=activation.previous, actor=actor)
    for kid, was in retired:
        key_audit.record("state_changed", issuer=issuer.name, kid=kid, actor=actor,
                         **{"from": was, "to": ISSUER_KEY_STATUS_RETIRED})
    clear_cache()


#: Who the background loop's changes are recorded as.
LIFECYCLE_ACTOR = "issuer key lifecycle"


#: Tells the core of a committed key change: (issuer, kid, action).
Publish = Callable[[Issuer, str, str], Any]


def invalidation_id(issuer: Issuer, kid: str) -> str:
    """The `id` of the core's `issuer_signing_key` invalidation for `kid`
    (installation-wide: the message names no tenant)."""
    return f"{issuer.name}:{kid}"


_publisher_lock = threading.Lock()
_publisher_client = None


def _publish_from_here(issuer: Issuer, kid: str, action: str) -> bool:
    """Publish from a process task (no request): the installation's Redis,
    read from `REDIS_URL`. A failed publish leaves the core to its next read
    (at most `CACHE_SECS`); it is logged by the publisher."""
    global _publisher_client
    from app.env_vars import REDIS_URL
    from app.services import cache_invalidation, redis_client

    with _publisher_lock:
        if _publisher_client is None and REDIS_URL.is_set():
            _publisher_client = redis_client.sync_from_url(
                REDIS_URL.exact(),
                socket_connect_timeout=cache_invalidation.PUBLISHER_SOCKET_CONNECT_TIMEOUT_SECS,
                socket_timeout=cache_invalidation.PUBLISHER_SOCKET_TIMEOUT_SECS,
            )
        client = _publisher_client
    return cache_invalidation.publish_invalidation_sync(
        client, "issuer_signing_key", "", invalidation_id(issuer, kid), action
    )


#: Publishes an invalidation from a process task (shared with the card keys' loop).
publish_from_here = _publish_from_here


def lifecycle_tick(db: Session, features: Optional[Iterable[str]] = None,
                   publish: Optional[Publish] = None) -> Dict[str, List[Tuple[str, str]]]:
    """For every installed issuer, write down an activation whose time has
    come and retire the keys whose overlap has passed, each issuer in its
    own transaction: the background loop's tick. After each commit the core
    is told (`publish`, default the installation's Redis)."""
    publish = publish or _publish_from_here
    out: Dict[str, List[Tuple[str, str]]] = {"activated": [], "retired": []}
    for issuer in installed_issuers(features):
        activated = activate_due(db, issuer)
        retired = [(activated.previous, ISSUER_KEY_STATUS_ACTIVE)] if activated and activated.previous_retired else []
        retired += [(kid, ISSUER_KEY_STATUS_RETIRING) for kid in retire_lapsed(db, issuer)]
        db.commit()
        committed(issuer, LIFECYCLE_ACTOR, activated=[activated] if activated else [], retired=retired)
        if activated:
            publish(issuer, activated.kid, "update")
            out["activated"].append((issuer.name, activated.kid))
        for kid, _ in retired:
            publish(issuer, kid, "delete")
        out["retired"] += [(issuer.name, kid) for kid, _ in retired]
    return out


#: How often the background loop runs.
LIFECYCLE_INTERVAL_SECS = 30
#: The lease the loop's tick takes (`app/services/scheduler_leader.py`).
LIFECYCLE_LEASE = "issuer_key_lifecycle"


def _lifecycle_run(db_factory) -> Dict[str, List[Tuple[str, str]]]:
    db = db_factory()
    try:
        return lifecycle_tick(db)
    finally:
        db.close()


async def _lifecycle_loop(db_factory, interval_seconds: int) -> None:
    import asyncio
    import logging

    from app.services.scheduler_leader import run_as_leader

    log = logging.getLogger("brutor.issuer_keys")
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            await asyncio.to_thread(run_as_leader, LIFECYCLE_LEASE, _lifecycle_run, db_factory)
        except Exception:  # noqa: BLE001 - a tick that fails is retried by the next one
            log.warning("issuer keys: a lifecycle tick failed; the next one carries on", exc_info=True)


def start_issuer_key_lifecycle_scheduler(db_factory, *, interval_seconds: int = LIFECYCLE_INTERVAL_SECS):
    """The loop that writes down each staged key's activation and retires
    each replaced key once its overlap has passed (erasing its private half),
    on one worker of the installation at a time. The times decide whether or
    not it runs. Returns its task."""
    import asyncio

    return asyncio.get_event_loop().create_task(
        _lifecycle_loop(db_factory, interval_seconds), name="issuer_key_lifecycle"
    )


# ── Status and the JWK Sets ─────────────────────────────────────────────


def describe_key(key: IssuerSigningKey, state: str) -> Dict[str, Any]:
    """A key as the status shows it: never its private half."""
    return {
        "kid": key.kid,
        "algorithm": key.algorithm,
        "status": state,
        "recorded_status": key.status,
        "created_at": isoformat(key.created_at),
        "created_by": key.created_by,
        "activate_at": isoformat(key.activate_at),
        "retire_after": isoformat(key.retire_after),
        "retired_at": isoformat(key.retired_at),
    }


def describe_keys(db: Session, issuer: Issuer) -> List[Dict[str, Any]]:
    rows = keys_of(db, issuer)
    states = _states(rows, _now())
    return [describe_key(r, states[r.kid]) for r in rows]


def status(db: Session, features: Optional[Iterable[str]] = None) -> List[Dict[str, Any]]:
    return [{**issuer.describe(), "keys": describe_keys(db, issuer)} for issuer in installed_issuers(features)]


def _published_rows(db: Session, issuer: Issuer, now: datetime) -> List[IssuerSigningKey]:
    """The keys a verifier holds: staged (before they sign), the one that
    signs, and each replaced key before its end; the one that signs first."""
    return staged_keys.published_rows(db, key_set(issuer), now)


def jwk_set(db: Session, issuer: Issuer) -> Dict[str, List[Dict[str, Any]]]:
    """The issuer's JWK Set: the public halves of the keys that verify now or
    are staged to (the key that signs first, then the staged one, then the
    replaced ones before their end)."""
    return {"keys": [_public_jwk(r) for r in _published_rows(db, issuer, _now())]}


def _public_jwk(row: IssuerSigningKey) -> Dict[str, Any]:
    jwk = {k: row.public_jwk[k] for k in ("kty", "crv", "x", "y")}
    jwk.update({"kid": row.kid, "alg": ALGORITHM, "use": "sig"})
    return jwk


# ── The verifying-key cache ─────────────────────────────────────────────


@dataclass(frozen=True)
class _VerifyingKey:
    kid: str
    key: Any = field(repr=False)
    #: Epoch seconds: it verifies from `starts` (less the leeway) to `ends`.
    starts: Optional[float]
    ends: Optional[float]


@dataclass(frozen=True)
class _Entry:
    loaded_at: float
    keys: Dict[str, _VerifyingKey]


#: Per database (its engine, held weakly: a process that reads two, the
#: tests, never answers one's question from the other's keys, and a
#: discarded engine takes its keys with it): the verifying keys by issuer,
#: and the opened signing keys by (issuer, kid).
_cache: "weakref.WeakKeyDictionary[Any, Dict[str, _Entry]]" = weakref.WeakKeyDictionary()
_signers: "weakref.WeakKeyDictionary[Any, Dict[Tuple[str, str], Any]]" = weakref.WeakKeyDictionary()
_cache_lock = threading.Lock()


def clear_cache() -> None:
    """Drop every cached key: the next use reads the store."""
    with _cache_lock:
        _cache.clear()
        _signers.clear()


def _store(db: Session) -> Any:
    """Which database the keys come from: the session's engine."""
    return db.get_bind()


def _load(db: Session, issuer: Issuer, now: datetime) -> Dict[str, _VerifyingKey]:
    out = {}
    for row in _published_rows(db, issuer, now):
        start, end = _window(row)
        out[row.kid] = _VerifyingKey(row.kid, ECAlgorithm.from_jwk(_public_jwk(row)),
                                     start.timestamp() if start else None, end.timestamp() if end else None)
    return out


def _verifying_key(db: Session, issuer: Issuer, kid: str) -> Optional[_VerifyingKey]:
    now = _now()
    mono = time.monotonic()
    store = _store(db)
    with _cache_lock:
        entry = _cache.get(store, {}).get(issuer.name)
    stale = entry is None or mono - entry.loaded_at >= CACHE_SECS
    # A key id the cached set lacks (a token signed right after an
    # activation the set predates) re-reads, at most once a second.
    miss = entry is not None and kid not in entry.keys and mono - entry.loaded_at >= KID_MISS_INTERVAL_SECS
    if stale or miss:
        entry = _Entry(loaded_at=mono, keys=_load(db, issuer, now))
        with _cache_lock:
            _cache.setdefault(store, {})[issuer.name] = entry
    key = entry.keys.get(kid)
    t = now.timestamp()
    if key is None or (key.starts is not None and t < key.starts - LEEWAY_SECS) or \
            (key.ends is not None and t >= key.ends):
        return None
    return key


# ── Signing and verifying ───────────────────────────────────────────────


def sign(db: Session, issuer: Issuer, claims: Mapping[str, Any], lifetime: timedelta) -> str:
    """A token of `issuer` with `claims`, living `lifetime` (at most the
    issuer's `max_lifetime_secs`), signed with the key that signs now.
    `iss`, `aud`, `iat` and `exp` are the issuer's to set."""
    seconds = lifetime.total_seconds()
    if not 0 < seconds <= issuer.max_lifetime_secs:
        raise ValueError(f"a {issuer.name} token lives at most {issuer.max_lifetime_secs} seconds")
    reserved = {"iss", "aud", "iat", "exp", "nbf"} & set(claims)
    if reserved:
        raise ValueError(f"the issuer sets {sorted(reserved)} itself")
    now_dt = _now()
    row = _signing_row(db, issuer, now_dt)
    if row is None:
        raise SigningUnavailable(f"no key of the issuer {issuer.name} signs now")
    store, signer_key = _store(db), (issuer.name, row.kid)
    with _cache_lock:
        private = _signers.get(store, {}).get(signer_key)
    if private is None:
        try:
            pem = _open(issuer.name, row.kid, row.private_key_encrypted)
        except ValueError as e:
            raise SigningUnavailable(
                f"the signing key of {issuer.name} does not open as this row's issuer signing key"
            ) from e
        private = ECAlgorithm(ECAlgorithm.SHA256).prepare_key(pem)
        with _cache_lock:
            _signers.setdefault(store, {})[signer_key] = private
    now = int(now_dt.timestamp())
    payload = {
        **claims,
        "iss": issuer.iss,
        "aud": issuer.audience[0] if len(issuer.audience) == 1 else list(issuer.audience),
        "iat": now,
        "exp": now + int(seconds),
    }
    return jwt.encode(payload, private, algorithm=ALGORITHM, headers={"kid": row.kid, "typ": issuer.jose_typ})


def verify(db: Session, issuer: Issuer, token: str, *, verify_exp: bool = True) -> Dict[str, Any]:
    """The claims of a token `issuer` signed with a key that verifies now,
    addressed to the control plane. `InvalidToken` (or `ExpiredToken`)
    otherwise. `verify_exp=False` is for a sign-out, which ends a session
    whatever its expiry."""
    if not isinstance(token, str) or token.count(".") != 2:
        raise InvalidToken("not a compact JWS")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as e:
        raise InvalidToken(f"unreadable header: {e}") from e
    if header.get("alg") != ALGORITHM:
        raise InvalidToken(f"the algorithm of a {issuer.name} token is {ALGORITHM}")
    if header.get("typ") != issuer.jose_typ:
        raise InvalidToken(f"not typed as a {issuer.name} token")
    forbidden = _FORBIDDEN_HEADERS & set(header)
    if forbidden:
        raise InvalidToken(f"a token naming its own key or a critical extension is refused: {sorted(forbidden)}")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise InvalidToken("no key id")
    key = _verifying_key(db, issuer, kid)
    if key is None:
        raise InvalidToken(f"no key {kid} of {issuer.name} verifies now")
    try:
        claims = jwt.decode(
            token,
            key.key,
            algorithms=[ALGORITHM],
            audience=CONTROL_PLANE_AUDIENCE,
            issuer=issuer.iss,
            leeway=LEEWAY_SECS,
            options={"require": ["iss", "aud", "iat", "exp"], "verify_exp": verify_exp},
        )
    except jwt.ExpiredSignatureError as e:
        raise ExpiredToken("expired") from e
    except jwt.InvalidTokenError as e:
        raise InvalidToken(str(e)) from e
    if not isinstance(claims.get("iat"), int) or not isinstance(claims.get("exp"), int):
        raise InvalidToken("iat and exp are whole seconds")
    if claims["exp"] - claims["iat"] > issuer.max_lifetime_secs:
        raise InvalidToken(f"a {issuer.name} token lives at most {issuer.max_lifetime_secs} seconds")
    return claims


__all__ = [
    "ACTIVATION_DELAY_MAX_SECS",
    "ACTIVATION_DELAY_MIN_SECS",
    "ADMIN_SESSION",
    "Activation",
    "ADMIN_SESSION_LIFETIME",
    "ALGORITHM",
    "CACHE_SECS",
    "CONTROL_PLANE_AUDIENCE",
    "CORE_GATEWAY_AUDIENCE",
    "ExpiredToken",
    "ISSUERS",
    "ISS_PREFIX",
    "InvalidToken",
    "Issuer",
    "IssuerKeyError",
    "KID_MISS_INTERVAL_SECS",
    "LEEWAY_SECS",
    "PORTAL_SESSION",
    "Refused",
    "SIGN_IN",
    "SIGN_IN_MAX_LIFETIME",
    "SigningUnavailable",
    "Staged",
    "UnknownKey",
    "activate_due",
    "committed",
    "describe_keys",
    "effective_status",
    "ensure_active_keys",
    "installed_issuer_named",
    "installed_issuers",
    "isoformat",
    "invalidation_id",
    "issuer_named",
    "jwk_set",
    "lifecycle_tick",
    "private_key_context",
    "retire",
    "retire_lapsed",
    "sign",
    "stage",
    "start_issuer_key_lifecycle_scheduler",
    "status",
    "verify",
]
