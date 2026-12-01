# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The second step of a sign-in reads its token as the sign-in issuer's.

The password step hands out a challenge (or an enrolment token) signed by
the sign-in issuer (`app/services/issuer_keys.py`); the code step verifies it
with the key its `kid` names and that key's algorithm, ES256. A token signed
with a shared secret, whatever the HMAC algorithm, is refused, and so
is one of the session issuer: no secret held by another component opens the
second step.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.database.models  # noqa: F401 - registers every model
from app.api.v1.endpoints.admin.mfa import decode_second_step_token
from app.database import Base
from app.services import issuer_keys


@pytest.fixture()
def db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    s = sessionmaker(bind=engine)()
    issuer_keys.ensure_active_keys(s)
    try:
        yield s
    finally:
        s.close()
        engine.dispose()
        issuer_keys.clear_cache()


CLAIMS = {"type": "2fa_challenge", "admin_id": "a", "admin_type": "tenant"}


def test_a_challenge_of_the_sign_in_issuer_is_read(db):
    token = issuer_keys.sign(db, issuer_keys.SIGN_IN, CLAIMS, timedelta(minutes=5))
    assert decode_second_step_token(db, token, "2fa_challenge", expired="x")["admin_id"] == "a"
    with pytest.raises(HTTPException) as refused:
        decode_second_step_token(db, token, "2fa_enrollment", expired="x")
    assert refused.value.status_code == 401


@pytest.mark.parametrize("algorithm", ["HS256", "HS384", "HS512"])
def test_a_challenge_signed_with_the_shared_secret_is_refused(db, algorithm):
    now = datetime.now(timezone.utc)
    kid = issuer_keys.jwk_set(db, issuer_keys.SIGN_IN)["keys"][0]["kid"]
    forged = jwt.encode(
        {**CLAIMS, "iss": issuer_keys.SIGN_IN.iss, "aud": issuer_keys.CONTROL_PLANE_AUDIENCE,
         "iat": now, "exp": now + timedelta(minutes=5)},
        "a-secret-any-other-component-might-hold-0123456789", algorithm=algorithm, headers={"kid": kid, "typ": issuer_keys.SIGN_IN.jose_typ},
    )
    with pytest.raises(HTTPException) as refused:
        decode_second_step_token(db, forged, "2fa_challenge", expired="x")
    assert refused.value.status_code == 401


def test_a_token_of_the_session_issuer_does_not_open_the_second_step(db):
    token = issuer_keys.sign(db, issuer_keys.ADMIN_SESSION, CLAIMS, timedelta(minutes=5))
    with pytest.raises(HTTPException) as refused:
        decode_second_step_token(db, token, "2fa_challenge", expired="x")
    assert refused.value.status_code == 401


def test_an_expired_challenge_says_so(db, monkeypatch):
    earlier = datetime.now(timezone.utc) - timedelta(minutes=5, seconds=issuer_keys.LEEWAY_SECS + 1)
    monkeypatch.setattr(issuer_keys, "_now", lambda: earlier)
    token = issuer_keys.sign(db, issuer_keys.SIGN_IN, CLAIMS, timedelta(minutes=5))
    monkeypatch.undo()
    with pytest.raises(HTTPException) as refused:
        decode_second_step_token(db, token, "2fa_challenge", expired="the challenge expired")
    assert refused.value.status_code == 401 and refused.value.detail == "the challenge expired"
