# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Tokens of the control plane's issuers, for tests (`app/services/issuer_keys.py`).

`sign_in_token` signs with the sign-in issuer's real key, as the password step
does; `read_sign_in` verifies one as the second step does. `foreign_sign_in_token`
is shaped exactly like one (header, issuer, audience) but signed with a key the
issuer never had; `shared_secret_token` is signed with a shared secret.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Mapping

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from app.services import issuer_keys


@contextmanager
def _session(factory_or_db):
    if callable(factory_or_db):
        s = factory_or_db()
        try:
            yield s
        finally:
            s.close()
    else:
        yield factory_or_db


@contextmanager
def _issued_at(when: datetime):
    real = issuer_keys._now
    issuer_keys._now = lambda: when
    try:
        yield
    finally:
        issuer_keys._now = real


def sign_in_token(factory_or_db, claims: Mapping[str, Any], *, minutes: int = 10, expired: bool = False) -> str:
    """A token of the sign-in issuer with `claims`; `expired`: issued long
    enough ago that it expired beyond the leeway."""
    now = datetime.now(timezone.utc)
    when = now - timedelta(minutes=minutes, seconds=issuer_keys.LEEWAY_SECS + 5) if expired else now
    with _session(factory_or_db) as db, _issued_at(when):
        return issuer_keys.sign(db, issuer_keys.SIGN_IN, dict(claims), timedelta(minutes=minutes))


def read_sign_in(factory_or_db, token: str) -> Dict[str, Any]:
    with _session(factory_or_db) as db:
        return issuer_keys.verify(db, issuer_keys.SIGN_IN, token)


def _registered(minutes: int) -> Dict[str, Any]:
    now = int(datetime.now(timezone.utc).timestamp())
    return {"iss": issuer_keys.SIGN_IN.iss, "aud": issuer_keys.CONTROL_PLANE_AUDIENCE, "iat": now,
            "exp": now + minutes * 60}


def foreign_sign_in_token(factory_or_db, claims: Mapping[str, Any], *, minutes: int = 10) -> str:
    """Shaped like a sign-in token, naming the issuer's active key id, signed
    with another P-256 key."""
    with _session(factory_or_db) as db:
        kid = issuer_keys.jwk_set(db, issuer_keys.SIGN_IN)["keys"][0]["kid"]
    return jwt.encode({**claims, **_registered(minutes)}, ec.generate_private_key(ec.SECP256R1()), algorithm="ES256",
                      headers={"kid": kid, "typ": issuer_keys.SIGN_IN.jose_typ})


def shared_secret_token(claims: Mapping[str, Any], *, minutes: int = 10) -> str:
    """Signed with a shared secret (HS256), as every token was before the
    issuers had keys of their own."""
    now = datetime.now(timezone.utc)
    return jwt.encode({**claims, "iat": now, "exp": now + timedelta(minutes=minutes)},
                      "a-shared-secret-of-the-kind-no-issuer-holds-0123", algorithm="HS256")


def read_session(factory_or_db, token: str, *, verify_exp: bool = True) -> Dict[str, Any]:
    """The claims of an administrator's session, verified as the control
    plane verifies it (the `admin-session` issuer's keys)."""
    with _session(factory_or_db) as db:
        return issuer_keys.verify(db, issuer_keys.ADMIN_SESSION, token, verify_exp=verify_exp)


def session_token(factory_or_db, claims: Mapping[str, Any], *, expired: bool = False) -> str:
    """An administrator's session token with `claims` (its registered claims
    dropped: the issuer sets them), signed by the `admin-session` issuer with
    its real key; `expired`: issued long enough ago that it has expired."""
    claims = {k: v for k, v in claims.items() if k not in ("iss", "aud", "iat", "exp", "nbf")}
    lifetime = issuer_keys.ADMIN_SESSION_LIFETIME
    now = datetime.now(timezone.utc)
    when = now - lifetime - timedelta(seconds=issuer_keys.LEEWAY_SECS + 5) if expired else now
    with _session(factory_or_db) as db, _issued_at(when):
        return issuer_keys.sign(db, issuer_keys.ADMIN_SESSION, claims, lifetime)


def reissue_session(factory_or_db, token: str, **changes: Any) -> str:
    """A session's claims, changed (`None` drops a claim), signed again by
    the `admin-session` issuer with its real key."""
    claims = read_session(factory_or_db, token)
    for name, value in changes.items():
        if value is None:
            claims.pop(name, None)
        else:
            claims[name] = value
    return session_token(factory_or_db, claims)


def install_issuer_keys(engine) -> None:
    """For a test database made of a chosen list of tables: the issuer key
    table and each issuer's first key, as the start makes them, so its
    sign-ins sign sessions."""
    from sqlalchemy.orm import sessionmaker

    from app.database.models.issuer_signing_key import IssuerSigningKey

    IssuerSigningKey.__table__.create(bind=engine, checkfirst=True)
    s = sessionmaker(bind=engine)()
    try:
        issuer_keys.ensure_active_keys(s)
    finally:
        s.close()
