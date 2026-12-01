# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The keys a tenant signs its Agent Cards and MCP catalog entries with, and
their rotation.

## The keys

ES256 (ECDSA on P-256 with SHA-256), as the control plane's token issuers
sign: every key backend of the keyring can hold a P-256 key, every JOSE
library verifies it, and the A2A specification shows it. The private key is
a PKCS#8 PEM sealed with the installation keyring for the purpose
`card-signing-key` and bound to its row (`private_key_context`). `kid` is
the JWK thumbprint of the public JWK. Nothing here logs or returns a private
key.

## Rotation

The lifecycle is the shared one (`app/services/keyring/staged_keys.py`):

    staged ──(activate_at)──> active ──(successor active)──> retiring ──(retire_after)──> retired

`stage` makes a new key that signs from `activate_at` (at least two minutes
away, so every partner that reads the tenant's JWK Set holds it first) and
ends the current key's overlap `overlap_secs` after that (by default seven
days: how long a partner may keep a card it fetched, at most ninety). The
JWK Set publishes every staged, active and retiring key before its end.

Every signed card carries one signature per key that is published and can
sign, the key that signs first: a partner that verifies only the first
signature verifies it with the current key, and one that still holds a
replaced key verifies the card during the overlap. So every key change
re-signs the tenant's signed cards and catalog entries (`resign`): when a
key is staged, when it activates, and when one is retired. The background
loop (`lifecycle_tick`) writes each activation and retirement down and
re-signs; every change is a key event (`brutor.key_audit`), and the routes
add the admin audit record.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import jwt
from sqlalchemy.orm import Session
from ulid import ULID

from app.database.models.a2a_card_signing_key import CARD_KEY_ALGORITHM, A2ACardSigningKey
from app.services import brutor_token_keys
from app.services.keyring import audit as key_audit
from app.services.keyring import staged_keys
from app.services.keyring.purpose import Purpose

ALGORITHM = CARD_KEY_ALGORITHM
#: The JOSE `typ` of a card signature (the A2A specification: "JOSE").
JOSE_TYP = "JOSE"
#: How long a replaced key stays published after its successor's activation
#: by default: a partner keeps a card it fetched for a while.
DEFAULT_OVERLAP_SECS = 7 * 24 * 3600
#: The longest overlap.
MAX_OVERLAP_SECS = 90 * 24 * 3600
#: What a background change is recorded as.
LIFECYCLE_ACTOR = "card key lifecycle"
#: How often the background loop runs, and its lease.
LIFECYCLE_INTERVAL_SECS = 30
LIFECYCLE_LEASE = "card_key_lifecycle"


class CardKeyError(Exception):
    """Base of this module's errors."""


class SigningUnavailable(CardKeyError):
    """No key of the tenant signs now, or the key does not open as its row's."""


class Refused(CardKeyError, staged_keys.Refused):
    """A key change that is not allowed (409)."""


class UnknownKey(CardKeyError, staged_keys.UnknownKey):
    """The tenant has no key with this key id (404)."""


# ── Sealing ─────────────────────────────────────────────────────────────


def private_key_context(tenant_id: str, kid: str) -> bytes:
    """The context a key's private half is sealed with: its row, as
    `a2a_card_signing_keys/<length of the tenant id in bytes>:<tenant>/<kid>`
    (the length keeps a `/` in a tenant id from making two rows one)."""
    return f"a2a_card_signing_keys/{len(tenant_id.encode('utf-8'))}:{tenant_id}/{kid}".encode("utf-8")


_encryption_lock = threading.Lock()
_encryption_service = None


def _encryption():
    global _encryption_service
    with _encryption_lock:
        if _encryption_service is None:
            from app.core.logging_system import BrutorLogger
            from app.services.config_manager import ConfigManager
            from app.services.oauth.encryption_service import EncryptionService

            logger = BrutorLogger("card-keys")
            _encryption_service = EncryptionService(
                config_manager=ConfigManager(logger=logger, validate=False), logger=logger
            )
        return _encryption_service


def _seal(tenant_id: str, kid: str, pem: str) -> str:
    return _encryption().encrypt_for(Purpose.CARD_SIGNING_KEY, private_key_context(tenant_id, kid), pem)


def _open(tenant_id: str, kid: str, sealed: str) -> str:
    return _encryption().decrypt_for(Purpose.CARD_SIGNING_KEY, private_key_context(tenant_id, kid), sealed)


# ── The tenant's key set ────────────────────────────────────────────────


def _new_row(tenant_id: str, actor: str, at: datetime, status: str,
             activate_at: Optional[datetime]) -> A2ACardSigningKey:
    generated = brutor_token_keys.generate_key()
    return A2ACardSigningKey(
        id=f"csk-{ULID()}",
        tenant_id=tenant_id,
        kid=generated.kid,
        algorithm=ALGORITHM,
        public_jwk=generated.public_jwk,
        private_key_encrypted=_seal(tenant_id, generated.kid, generated.private_pem),
        status=status,
        created_at=at,
        created_by=actor,
        activate_at=activate_at,
    )


def key_set(tenant_id: str) -> staged_keys.KeySet:
    return staged_keys.KeySet(
        model=A2ACardSigningKey,
        scope=(A2ACardSigningKey.tenant_id == tenant_id,),
        label=f"the Agent Card keys of tenant {tenant_id}",
        default_overlap_secs=DEFAULT_OVERLAP_SECS,
        max_overlap_secs=MAX_OVERLAP_SECS,
        overlap_reason="a replaced key stays published at most ninety days",
        new_row=lambda actor, at, status, activate_at: _new_row(tenant_id, actor, at, status, activate_at),
        refused=Refused,
        unknown=UnknownKey,
    )


def ensure_key(db: Session, tenant_id: str, actor: str = "tenant provisioning") -> Optional[A2ACardSigningKey]:
    """Give the tenant an active key when it has none that signs or is
    staged, in the caller's transaction; its key event is recorded when that
    transaction commits. Returns the new row, or None."""
    from sqlalchemy import event

    row = staged_keys.bootstrap(db, key_set(tenant_id), actor)
    if row is not None:
        kid, state = row.kid, row.status
        event.listen(db, "after_commit",
                     lambda _session: committed(tenant_id, actor, created=[(kid, state)]), once=True)
    return row


def keys_of(db: Session, tenant_id: str) -> List[A2ACardSigningKey]:
    return staged_keys.keys_of(db, key_set(tenant_id))


@dataclass(frozen=True)
class Signer:
    """A key that can sign now, opened."""

    kid: str
    key: Any


def signers(db: Session, tenant_id: str, at: Optional[datetime] = None) -> List[Signer]:
    """Every published key with a private half, the one that signs first.
    Raises `SigningUnavailable` when no key signs now."""
    at = at or staged_keys.now()
    keys = key_set(tenant_id)
    first = staged_keys.signing_row(db, keys, at)
    if first is None:
        raise SigningUnavailable(f"tenant {tenant_id} has no Agent Card key that signs now")
    rows = [first] + [r for r in staged_keys.published_rows(db, keys, at)
                      if r.kid != first.kid and r.private_key_encrypted]
    out = []
    for row in rows:
        try:
            pem = _open(tenant_id, row.kid, row.private_key_encrypted)
        except Exception as e:  # noqa: BLE001 - one typed failure, never the key
            raise SigningUnavailable(f"the Agent Card key {row.kid} of tenant {tenant_id} does not open") from e
        out.append(Signer(row.kid, jwt.algorithms.ECAlgorithm(jwt.algorithms.ECAlgorithm.SHA256).prepare_key(pem)))
    return out


def jws_signature(signer: Signer, payload: bytes) -> Dict[str, str]:
    """An RFC 7515 signature over `payload` in the flattened shape of an A2A
    `AgentCardSignature`: `protected` (base64url JSON with `alg`, `typ`,
    `kid`) and `signature` (base64url)."""
    compact = jwt.api_jws.PyJWS().encode(
        payload, signer.key, algorithm=ALGORITHM,
        headers={"typ": JOSE_TYP, "kid": signer.kid}, sort_headers=True,
    )
    protected, _, signature = compact.split(".")
    return {"protected": protected, "signature": signature}


def sign_payload(db: Session, tenant_id: str, payload: bytes) -> List[Dict[str, str]]:
    """One signature per key that can sign, the current key's first."""
    return [jws_signature(s, payload) for s in signers(db, tenant_id)]


# ── Changes ─────────────────────────────────────────────────────────────


def stage(db: Session, tenant_id: str, actor: str,
          activation_delay_secs: int = staged_keys.ACTIVATION_DELAY_MIN_SECS,
          overlap_secs: Optional[int] = None) -> staged_keys.Staged:
    """Stage the tenant's next key. The caller re-signs (`resign`: the new
    key's signature joins, second), commits, then calls `committed`."""
    return staged_keys.stage(db, key_set(tenant_id), actor, activation_delay_secs, overlap_secs)


def retire(db: Session, tenant_id: str, kid: str) -> A2ACardSigningKey:
    """End a key now (see `staged_keys.retire`). The caller re-signs, commits,
    then calls `committed`."""
    return staged_keys.retire(db, key_set(tenant_id), kid)


def resign(db: Session, tenant_id: str) -> Dict[str, List[str]]:
    """Re-sign every signed card and catalog entry of the tenant with the
    keys that sign now. Returns the ids re-signed, by kind."""
    from app.services.a2a import card_signing
    from app.services.mcp import catalog_signing

    return {
        "agent_cards": card_signing.resign_tenant_cards(db, tenant_id),
        "catalog_entries": catalog_signing.resign_tenant_entries(db, tenant_id),
    }


def committed(tenant_id: str, actor: str, *, created: Sequence[Tuple[str, str]] = (),
              staged: Sequence[Tuple[str, datetime]] = (),
              activated: Sequence[staged_keys.Activation] = (),
              retired: Sequence[Tuple[str, str]] = ()) -> None:
    """After a change is committed: the key events. `created` is (kid,
    state); `staged` (kid, activate_at); `retired` (kid, the state it left)."""
    scope = {"tenant_id": tenant_id, "purpose": Purpose.CARD_SIGNING_KEY.label}
    for kid, state in created:
        key_audit.record("version_created", kid=kid, state=state, algorithm=ALGORITHM, actor=actor, **scope)
    for kid, activate_at in staged:
        key_audit.record("version_created", kid=kid, state=staged_keys.STATUS_STAGED, algorithm=ALGORITHM,
                         actor=actor, activate_at=activate_at.isoformat(), **scope)
    for activation in activated:
        key_audit.record("version_activated", kid=activation.kid, previous=activation.previous, actor=actor,
                         **scope)
    for kid, was in retired:
        key_audit.record("state_changed", kid=kid, actor=actor,
                         **{"from": was, "to": staged_keys.STATUS_RETIRED}, **scope)


# ── The background loop ─────────────────────────────────────────────────


Publish = Callable[[str, str, str, str], Any]


def _tenants_due(db: Session, at: datetime) -> List[str]:
    """The tenants with a staged key whose time has come or a retiring key
    whose overlap has passed."""
    from sqlalchemy import and_, or_

    rows = (
        db.query(A2ACardSigningKey.tenant_id)
        .filter(or_(
            and_(A2ACardSigningKey.status == staged_keys.STATUS_STAGED, A2ACardSigningKey.activate_at <= at),
            and_(A2ACardSigningKey.status == staged_keys.STATUS_RETIRING, A2ACardSigningKey.retire_after <= at),
        ))
        .distinct()
        .all()
    )
    return sorted(r[0] for r in rows)


def lifecycle_tick(db: Session, publish: Optional[Publish] = None) -> Dict[str, List[Tuple[str, str]]]:
    """For every tenant with a change due, write down the activation and the
    retirements and re-sign its cards, each tenant in its own transaction;
    after each commit the core is told about every re-signed card."""
    if publish is None:
        from app.services.issuer_keys import publish_from_here as publish
    out: Dict[str, List[Tuple[str, str]]] = {"activated": [], "retired": []}
    at = staged_keys.now()
    for tenant_id in _tenants_due(db, at):
        keys = key_set(tenant_id)
        activated = staged_keys.activate_due(db, keys, at)
        retired = [(activated.previous, staged_keys.STATUS_ACTIVE)] if activated and activated.previous_retired else []
        retired += [(kid, staged_keys.STATUS_RETIRING) for kid in staged_keys.retire_lapsed(db, keys, at)]
        resigned = resign(db, tenant_id)
        db.commit()
        committed(tenant_id, LIFECYCLE_ACTOR, activated=[activated] if activated else [], retired=retired)
        tell_core(tenant_id, resigned, publish)
        if activated:
            out["activated"].append((tenant_id, activated.kid))
        out["retired"] += [(tenant_id, kid) for kid, _ in retired]
    return out


def tell_core(tenant_id: str, resigned: Dict[str, List[str]], publish: Publish) -> None:
    """The core's invalidations for re-signed cards (the core caches cards
    and serves their signed documents; it reads no catalog entry)."""
    for card_id in resigned.get("agent_cards", []):
        publish("agent_card", tenant_id, card_id, "update")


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

    log = logging.getLogger("brutor.card_keys")
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            await asyncio.to_thread(run_as_leader, LIFECYCLE_LEASE, _lifecycle_run, db_factory)
        except Exception:  # noqa: BLE001 - a tick that fails is retried by the next one
            log.warning("card keys: a lifecycle tick failed; the next one carries on", exc_info=True)


def start_card_key_lifecycle_scheduler(db_factory, *, interval_seconds: int = LIFECYCLE_INTERVAL_SECS):
    """The loop that writes down each staged card key's activation, retires
    each replaced key once its overlap has passed, and re-signs the tenant's
    cards, on one worker of the installation at a time. Returns its task."""
    import asyncio

    return asyncio.get_event_loop().create_task(
        _lifecycle_loop(db_factory, interval_seconds), name="card_key_lifecycle"
    )


# ── Status and the JWK Set ──────────────────────────────────────────────


def public_jwk(row: A2ACardSigningKey) -> Dict[str, Any]:
    jwk = {k: row.public_jwk[k] for k in ("kty", "crv", "x", "y")}
    jwk.update({"kid": row.kid, "alg": ALGORITHM, "use": "sig"})
    return jwk


def jwk_set(db: Session, tenant_id: str) -> Dict[str, List[Dict[str, Any]]]:
    """The tenant's JWK Set as the Core Gateway serves it at
    `/.well-known/a2a-jwks/<tenant>`: every published key, the one that signs first."""
    rows = staged_keys.published_rows(db, key_set(tenant_id), staged_keys.now())
    return {"keys": [public_jwk(r) for r in rows]}


def describe(db: Session, tenant_id: str) -> List[Dict[str, Any]]:
    """Every key of the tenant as the console shows it: never its private half."""
    rows = keys_of(db, tenant_id)
    states = staged_keys.states(rows, staged_keys.now())
    return [
        {
            "kid": r.kid,
            "algorithm": r.algorithm,
            "status": states[r.kid],
            "recorded_status": r.status,
            "published": states[r.kid] != staged_keys.STATUS_RETIRED,
            "public_jwk": public_jwk(r),
            "created_at": staged_keys.isoformat(r.created_at),
            "created_by": r.created_by,
            "activate_at": staged_keys.isoformat(r.activate_at),
            "retire_after": staged_keys.isoformat(r.retire_after),
            "retired_at": staged_keys.isoformat(r.retired_at),
        }
        for r in rows
    ]

