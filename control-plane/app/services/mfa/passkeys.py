# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Passkeys of administrators: where they work, whose they are, and an answer
taken once.

**Where.** A passkey belongs to the host of the page it was made on. The page is
the request's `Origin`, taken only when it is one of the addresses this
installation is configured with (`app/services/tenant/address.py`): the
tenant's own address where tenants have one each, `BRUTOR_CORS_ORIGINS`
elsewhere. Never another header. Browsers have passkeys at `https://` with a
name, and at `http://localhost`; `place_of` says so in words for any other.

**A stranger learns nothing.** What a browser is asked before anybody is signed
in is the same for everyone, and an answer about a passkey that we do not know
takes the same way as one that is wrong.

What the answers are checked for: `webauthn_answers.py`.
"""

from __future__ import annotations

import hashlib
import ipaddress
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from fastapi import Request
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import Session

from app.core.admin_user import browser_session
from app.core.refusal import Refusal
from app.database.models.admin_passkey import AdminPasskey, UsedPasskeyChallenge
from app.services.mfa import webauthn_answers as answers
from app.services.mfa.webauthn_answers import Challenge, NewPasskey, PasskeyRefused, Place

#: Enough for every device of a person.
MOST_PASSKEYS = 20
#: What a browser shows as the site a passkey is for.
ISSUER = "Brutor Agent Control"

NOT_HERE = "passkeys_not_here"


# --- where ----------------------------------------------------------------------------


def why_not_at(origin: str) -> Optional[str]:
    """Why a browser has no passkeys at `origin`, in words; None where it has."""
    parts = urlsplit(origin)
    host = (parts.hostname or "").lower()
    if browser_session.is_loopback_http(origin):
        if host == "localhost" or host.endswith(".localhost"):
            return None
        return "Browsers have no passkeys at a numeric address. Open the console at localhost instead, or use an authenticator app."
    if parts.scheme != "https":
        return (
            "Browsers have passkeys only at an https:// address, and at localhost. This console is open over plain "
            "http, so use an authenticator app here. You can add a passkey once the console has a certificate."
        )
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return "Browsers have no passkeys at a numeric address. Open the console by its name, or use an authenticator app."


def place_of(request: Request) -> Place:
    """The page that asks. 403 for one that is not listed, 409
    `passkeys_not_here` where browsers have no passkeys."""
    browser_session.require_listed_origin(request)
    origin = request.headers["origin"]
    why = why_not_at(origin)
    if why is not None:
        raise Refusal(409, NOT_HERE, why)
    return Place(origin=origin, rp_id=(urlsplit(origin).hostname or "").lower())


def rp_id_of(request: Request) -> Optional[str]:
    """The host whose passkeys this request could use; None when none."""
    try:
        return place_of(request).rp_id
    except Refusal:
        return None


# --- whose ----------------------------------------------------------------------------


def user_handle(principal_name: str, admin_id: Any) -> bytes:
    """What a device keeps with a passkey to say whose it is: an id, no name
    and no address."""
    return f"{principal_name}:{admin_id}".encode()


def _known(rows: Any) -> List[Tuple[bytes, List[str]]]:
    return [(bytes(row.credential_id), list(row.transports or [])) for row in rows]


def options_to_add(place: Place, purpose: str, *, principal_name: str, admin: Any, where: str, here: Any) -> Dict[str, Any]:
    """`where`: the tenant's name, so that somebody who administers two tells
    the passkeys apart."""
    return answers.creation_options(
        place, purpose, issuer=ISSUER, user_handle=user_handle(principal_name, admin.id),
        account=f"{admin.username} ({where})" if where else str(admin.username),
        name=admin.full_name or admin.username, known=_known(here),
    )


def options_to_use(place: Place, purpose: str, own: Any = ()) -> Dict[str, Any]:
    """`own`: only these passkeys; none: whichever the browser has for us."""
    return answers.request_options(place, purpose, _known(own))


# --- once -------------------------------------------------------------------------------


def _insert(db: Session) -> Any:
    return (postgresql if db.get_bind().dialect.name == "postgresql" else sqlite).insert


def use_once(db: Session, digest: str, ends_at: datetime) -> bool:
    """Whether `digest` is used for the first time. Committed at once: whatever
    becomes of the request, it is not given back."""
    db.query(UsedPasskeyChallenge).filter(
        UsedPasskeyChallenge.ends_at < datetime.now(timezone.utc)
    ).delete(synchronize_session=False)
    done = db.execute(
        _insert(db)(UsedPasskeyChallenge).values(sha256=digest, ends_at=ends_at).on_conflict_do_nothing(
            index_elements=["sha256"])
    )
    db.commit()
    return done.rowcount == 1


def token_digest(token: str) -> str:
    return hashlib.sha256(f"token\n{token}".encode()).hexdigest()


def _take(db: Session, purpose: str, answer: Mapping[str, Any]) -> Challenge:
    """The challenge of this answer. From here on it is used, whatever else is
    wrong with the answer."""
    challenge = answers.challenge_of(purpose, answer)
    if not use_once(db, challenge.sha256, challenge.ends_at):
        raise PasskeyRefused("used")
    return challenge


def answered(
    db: Session, place: Place, purpose: str, answer: Mapping[str, Any], *, of: Optional[Tuple[str, Any]] = None
) -> AdminPasskey:
    """The passkey that gave this right answer; its use is written and
    committed. `of`: principal and administrator id it has to be of, when we
    know who is there. Raises `PasskeyRefused`; `refused.passkey` is then the
    row it was about, if we know one."""
    query = db.query(AdminPasskey).filter(
        AdminPasskey.rp_id == place.rp_id, AdminPasskey.credential_id == answers.credential_id_of(answer)
    )
    if of is not None:
        query = query.filter(AdminPasskey.principal == of[0], AdminPasskey.admin_id == str(of[1]))
    try:
        challenge = _take(db, purpose, answer)
    except PasskeyRefused as refused:
        refused.passkey = query.first()  # type: ignore[attr-defined]
        raise
    # Locked: its counter is compared and written by one at a time.
    row = query.populate_existing().with_for_update().first()
    stored = None if row is None else answers.Stored(
        public_key=bytes(row.public_key), sign_count=row.sign_count, backup_eligible=row.backup_eligible,
        user_handle=user_handle(row.principal, row.admin_id),
    )
    try:
        used = answers.check(answer, challenge, place, stored, user_is_known=of is not None)
    except PasskeyRefused as refused:
        refused.passkey = row  # type: ignore[attr-defined]
        raise
    assert row is not None  # `check` refuses without a key
    row.sign_count, row.backed_up, row.last_used_at = used.sign_count, used.backed_up, datetime.now(timezone.utc)
    db.commit()
    return row


def made(db: Session, place: Place, purpose: str, answer: Mapping[str, Any]) -> NewPasskey:
    """The new passkey in this answer. Raises `PasskeyRefused`. It commits (the
    challenge is used), so ask it before a row is locked."""
    return answers.check_new(answer, _take(db, purpose, answer), place)


def keep(db: Session, place: Place, new: NewPasskey, *, principal_name: str, admin: Any, name: str) -> AdminPasskey:
    """Store it for `admin`, whose row the caller has locked. The caller commits."""
    mine = db.query(AdminPasskey).filter(
        AdminPasskey.principal == principal_name, AdminPasskey.admin_id == str(admin.id)).count()
    if mine >= MOST_PASSKEYS:
        raise Refusal(409, "too_many_passkeys", f"You have {MOST_PASSKEYS} passkeys. Remove one that you do not use first.")
    row_id = str(uuid.uuid4())
    done = db.execute(_insert(db)(AdminPasskey).values(
        id=row_id, principal=principal_name, admin_id=str(admin.id), tenant_id=getattr(admin, "tenant_id", None),
        rp_id=place.rp_id, credential_id=new.credential_id, public_key=new.public_key, sign_count=new.sign_count,
        backup_eligible=new.backup_eligible, backed_up=new.backed_up, transports=new.transports, name=name,
        created_at=datetime.now(timezone.utc),
    ).on_conflict_do_nothing(index_elements=["rp_id", "credential_id"]))
    if done.rowcount != 1:
        raise Refusal(409, "passkey_known", "This passkey was added before. Make a new one.")
    return db.query(AdminPasskey).filter(AdminPasskey.id == row_id).one()
