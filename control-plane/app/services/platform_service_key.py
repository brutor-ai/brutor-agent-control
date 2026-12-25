# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The platform service key: its rows, how it is registered, who changes it.

The Control Plane, its workers and the judges call the gateway with one key
(`BRUTOR_GATEWAY_SERVICE_API_KEY`), registered at start as a row of the
default tenant. It serves every tenant, so:

* beside a system administrator, no tenant administrator changes it, the
  default tenant's included;
* who operates the installation is refused only what breaks it by accident:
  disabling it, an expiry, an address list, an agent.

Replacing it stays open to the operator, because a key that leaked has to be
revoked. The steps: set the new key, restart, revoke the old row. Every
other order, and a start between any two steps, ends in the same place
(`tests/test_platform_service_key.py` walks them), because a key is known by
its VALUE (the hash), never by the row's name:

* a start registers the configured value only where no row has it;
* revoking a row revokes every row of its value (`revoke_key_value`);
* a value that was revoked is never registered again, whatever the
  environment says.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy.orm import Session

from app.core.refusal import Refusal
from app.database.models.api_key import APIKey
from app.env_vars import BRUTOR_GATEWAY_SERVICE_API_KEY

PLATFORM_SERVICE_KEY = "platform_service_key"

#: The name of the row of the configured key. A label for people: nothing
#: looks a key up by it.
KEY_NAME = "system-health-check"

_WHAT = "This is the platform's own key: the Control Plane calls the gateway with it for every tenant. "
_VARIABLE = BRUTOR_GATEWAY_SERVICE_API_KEY.name
_CONSEQUENCE = (
    "Until then the gateway refuses the Control Plane's own calls (model health checks, the assurance judge, "
    "embeddings) with 401; other API keys are not affected."
)


def refuse_change_of_platform_key(key: APIKey, *, operator: bool, breaks: bool = False) -> None:
    """For the platform's own key: 403 unless the caller operates the
    installation, and 409 for a change that would stop it by accident
    (`breaks`). Any other key passes."""
    if not key.is_platform_service:
        return
    if not operator:
        raise Refusal(403, PLATFORM_SERVICE_KEY, _WHAT + "Only the system administrator changes it.")
    if breaks:
        raise Refusal(
            409,
            PLATFORM_SERVICE_KEY,
            _WHAT + "It cannot be disabled, limited or bound to an agent. To replace it: set a new key in "
            f"{_VARIABLE}, restart, then revoke this one.",
        )


def revoke_key_value(db: Session, key: APIKey, *, admin_id: Optional[str], reason: Optional[str]) -> List[APIKey]:
    """Revoke `key` and every other row of the same key value: a value is
    dead once one row of it is revoked. Returns the rows this call revoked
    (none: the value was dead already). A minted key has one row; two are
    what a start of an earlier release could leave of the platform's key."""
    rows = (
        db.query(APIKey)
        .filter(APIKey.key_hash == key.key_hash, APIKey.revoked.is_(False))
        .order_by(APIKey.id)
        .with_for_update()
        .all()
    )
    for row in rows:
        row.revoke(admin_id=admin_id, reason=reason)
    return rows


def configured_key_problem(db: Session, value: str) -> Optional[str]:
    """Why the configured key `value` does not open the gateway, as the
    sentence the start logs; `None` when it does. No case of it is cured by
    deleting data, and none says so."""
    rows = _rows_of(db, value)
    revoked = next((row for row in rows if row.revoked), None)
    if revoked is not None:
        when = f" on {revoked.revoked_at:%Y-%m-%d}" if revoked.revoked_at else ""
        return (
            f"{_VARIABLE} holds a key that was revoked{when} (API key {revoked.id}, {revoked.key_prefix}...). A "
            f"revoked key is not registered again. Set a new key in {_VARIABLE}, for every service that is given "
            f"it, and restart. {_CONSEQUENCE}"
        )
    if not rows:
        return (
            f"The key in {_VARIABLE} is not registered: this start could not register it (an earlier line of this "
            f"log says why). Restart the Control Plane once that is repaired. {_CONSEQUENCE}"
        )
    platform = next((row for row in rows if row.is_platform_service), None)
    if platform is None:
        return (
            f"{_VARIABLE} holds an ordinary API key (API key {rows[0].id}, {rows[0].key_prefix}...), which is not "
            f"made the platform's own key. Set a key of its own in {_VARIABLE}, for every service that is given "
            f"it, and restart. {_CONSEQUENCE}"
        )
    if not platform.is_valid:
        return (
            f"The key in {_VARIABLE} (API key {platform.id}, {platform.key_prefix}...) is disabled or expired. Set "
            f"a new key in {_VARIABLE}, for every service that is given it, and restart. {_CONSEQUENCE}"
        )
    return None


def register_configured_key(db: Session, tenant_id: str, logger) -> None:
    """What every start does with the configured key. The caller commits.

    Starts of several replicas are serialised by the default tenant's row
    until that commit, whatever became of the start's own lock. The log line
    about a key that cannot be used is the preflight's
    (`secret_preflight.py`), which every process writes."""
    from app.constants.proxy import gateway_service_api_key
    from app.database.models.tenant import Tenant

    # FOR NO KEY UPDATE: rows that reference the tenant are still written.
    db.query(Tenant.id).filter(Tenant.id == tenant_id).with_for_update(key_share=True).first()
    _finish_revocations(db, logger)

    value = gateway_service_api_key()
    if not value:
        # Nothing to register, and nothing secret to log.
        logger.warning(
            f"{_VARIABLE} is not set: the control plane's calls to the gateway (model health checks, the "
            "assurance judge) are refused until it is. Set it and restart; the key is registered then.",
            context={"tenant_id": tenant_id},
        )
        return

    rows = _rows_of(db, value)
    if any(row.revoked for row in rows):
        return
    # Two live rows of one value (an earlier release): the one named so.
    current = min(
        (row for row in rows if row.tenant_id == tenant_id and (row.is_platform_service or row.name == KEY_NAME)),
        key=lambda row: (row.name != KEY_NAME, row.id),
        default=None,
    )
    if current is None and rows:
        return  # An ordinary key: never made the platform's.
    if current is not None:
        _make_platform_key(db, current, logger)
        _say_a_newer_key_stands(db, current, logger)
        db.flush()
        return

    _free_the_name(db, tenant_id, logger)
    row = APIKey(
        id=_new_id(),
        tenant_id=tenant_id,
        name=KEY_NAME,
        description=f"The key the control plane presents to the gateway on its own calls. Set as {_VARIABLE}.",
        key_hash=_hash(value),
        key_prefix=value[:20],
        scope="global",
        group_id=None,  # Unbound: the core bills its calls to the tenant's Unbound group.
        is_platform_service=True,
        enabled=True,
        created_by="system",
    )
    db.add(row)
    db.flush()
    # The operator's own key: it is in the environment, and nowhere else.
    logger.info("Registered the configured gateway service key", context={"tenant_id": tenant_id, "key_id": row.id})


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _new_id() -> str:
    from ulid import ULID

    return str(ULID())


def _rows_of(db: Session, value: str) -> List[APIKey]:
    return db.query(APIKey).filter(APIKey.key_hash == _hash(value)).order_by(APIKey.id).all()


def _finish_revocations(db: Session, logger) -> None:
    """Revoke the live platform rows whose value has a revoked row: an
    earlier release registered a renamed key a second time, and revoking
    one of its rows left the other open."""
    revoked = db.query(APIKey.key_hash).filter(APIKey.revoked.is_(True))
    rows = db.query(APIKey).filter(
        APIKey.is_platform_service.is_(True), APIKey.revoked.is_(False), APIKey.key_hash.in_(revoked)
    ).all()
    for row in rows:
        row.revoke(admin_id="system", reason="Another row of the same key was revoked")
        logger.warning(
            "Revoked a second row of a platform service key that had been revoked: the key still opened the gateway",
            context={"key_id": row.id, "key_prefix": row.key_prefix},
        )
    db.flush()


def _make_platform_key(db: Session, row: APIKey, logger) -> None:
    if row.group_id is None and row.is_platform_service:
        return
    logger.info(
        "System health-check key made the platform service key (unbound, billed to the Unbound group)",
        context={"tenant_id": row.tenant_id, "was_group_id": row.group_id},
    )
    row.group_id = None
    row.is_platform_service = True


def _free_the_name(db: Session, tenant_id: str, logger) -> None:
    """The platform's rows that have the plain name get the day they were
    registered added to it, so that the list of keys tells them from the one
    registered now. Names a live one: it still opens the gateway, until the
    operator revokes it. Only a new value renames: the replicas of a rollout,
    which hold different keys for a while, never rename in turns."""
    rows = db.query(APIKey).filter(
        APIKey.tenant_id == tenant_id, APIKey.name == KEY_NAME, APIKey.is_platform_service.is_(True)
    ).all()
    for row in rows:
        registered = row.created_at or datetime.now(timezone.utc)
        row.name = f"{KEY_NAME} (registered {registered:%Y-%m-%d})"
        if not row.revoked:
            logger.warning(
                f"{_VARIABLE} holds another key than before. The previous one still opens the gateway: revoke it "
                "when every service has the new one",
                context={"tenant_id": tenant_id, "key_id": row.id, "key_prefix": row.key_prefix, "name": row.name},
            )


def _say_a_newer_key_stands(db: Session, current: APIKey, logger) -> None:
    """The configured key is an earlier one than the last registered (a value
    set back, or a replica a rollout has not reached): the list of keys would
    suggest to revoke this one."""
    newer = db.query(APIKey).filter(
        APIKey.tenant_id == current.tenant_id, APIKey.name == KEY_NAME, APIKey.is_platform_service.is_(True),
        APIKey.revoked.is_(False), APIKey.key_hash != current.key_hash,
    ).first()
    if newer is not None:
        logger.warning(
            f'{_VARIABLE} holds the earlier key "{current.name}" while a newer one stands: revoke the one no '
            "service uses, not this one",
            context={"key_id": current.id, "key_prefix": current.key_prefix, "newer_key_id": newer.id},
        )
