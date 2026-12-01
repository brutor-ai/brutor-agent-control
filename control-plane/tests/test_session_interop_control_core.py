# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Sessions across the two planes: what the control plane issues, the Core
Gateway accepts.

* An administrator's session is signed here, ES256, by the `admin-session`
  issuer; the core verifies it with the public key the control plane wrote
  to `issuer_signing_keys` and nothing else (no shared secret).
* A Portal session is signed by the Enterprise core with the `portal-session`
  issuer's key, which the control plane made and sealed for the purpose
  `issuer-signing-key` bound to its row; the core opens that private key and
  its own verifier accepts what it signs.

Fixture: `tests/fixtures/session_interop_v1.json`, read by the matching core
test `core-gateway/tests/integration/session_interop.rs`, which writes the
recorded key rows to its database, verifies the recorded administrator's
session at the recorded time with the core's verifier, and signs and verifies
a Portal session with the recorded sealed key. This file holds the fixture to
the control plane as it is now: the rows are shaped as the control plane
writes them, the issuers' bindings are the current ones, a session signed now
has the recorded header and claims, and the sealed keys open here.

Regenerate (after a change of the session shape or of the key rows):
`BRUTOR_WRITE_SESSION_INTEROP=1 pytest tests/test_session_interop_control_core.py -k write`.
"""

from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.logging_system import BrutorLogger
from app.database import Base
import app.database.models  # noqa: F401 - registers every model
from app.database.models.issuer_signing_key import IssuerSigningKey
from app.services import issuer_keys as ik
from app.services.keyring.purpose import Purpose
from app.services.oauth.encryption_service import EncryptionService
from tests.admin_endpoint_harness import build_admin_harness

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "session_interop_v1.json"
FORMAT_VERSION = 1

#: The columns of a key row the core reads or writes (its `LOAD_SQL` and
#: `SIGNING_KEY_SQL`, and the insert of its interop test).
ROW_COLUMNS = (
    "id", "issuer", "jose_typ", "session_typ", "max_token_lifetime_secs", "kid", "algorithm",
    "public_jwk", "private_key_encrypted", "status",
)


class _Master:
    def __init__(self, key: str):
        self._key = key

    def get_encryption_key(self) -> str:
        return self._key


def _row(key: IssuerSigningKey) -> Dict[str, Any]:
    return {column: getattr(key, column) for column in ROW_COLUMNS}


def _segment(token: str, index: int) -> Dict[str, Any]:
    part = token.split(".")[index]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


@pytest.fixture(scope="module")
def fixture() -> Dict[str, Any]:
    data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert data["format_version"] == FORMAT_VERSION, "fixture version drift: regenerate it"
    return data


@pytest.fixture(scope="module")
def h():
    ik.clear_cache()
    harness = build_admin_harness([])
    yield harness
    harness.close()
    ik.clear_cache()


@pytest.fixture()
def db(fixture):
    """A database holding the recorded key rows and nothing else."""
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False},
                           poolclass=StaticPool, future=True)
    Base.metadata.create_all(bind=engine)
    s = sessionmaker(bind=engine, future=True)()
    for row in fixture["keys"]:
        s.add(IssuerSigningKey(**row, created_at=datetime.now(timezone.utc), created_by="interop fixture"))
    s.commit()
    ik.clear_cache()
    try:
        yield s
    finally:
        s.close()
        engine.dispose()
        ik.clear_cache()


@pytest.mark.skipif(not os.environ.get("BRUTOR_WRITE_SESSION_INTEROP"), reason="writes the fixture on request")
def test_write_the_fixture(h):
    token = h.headers("t1")["Authorization"].split(" ", 1)[1]
    s = h.Factory()
    try:
        admin_kid = _segment(token, 0)["kid"]
        admin = s.query(IssuerSigningKey).filter_by(issuer=ik.ADMIN_SESSION.name, kid=admin_kid).one()
        # The Portal's issuer is the Enterprise Edition's: its first key is
        # made as the control plane's start bootstrap makes every first key.
        portal = ik._new_row(ik.PORTAL_SESSION, "interop fixture", datetime.now(timezone.utc))
        keys: List[Dict[str, Any]] = [_row(admin), _row(portal)]
    finally:
        s.close()
    data = {
        "format_version": FORMAT_VERSION,
        "comment": "Written by control-plane/tests/test_session_interop_control_core.py (test_write_the_fixture); "
                   "read by core-gateway/tests/integration/session_interop.rs. Test keys under a test master key.",
        "master_key": os.environ["ENCRYPTION_KEY"],
        "now": _segment(token, 1)["iat"] + 1,
        "keys": keys,
        "admin_session": token,
    }
    FIXTURE_PATH.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def test_the_rows_are_shaped_as_the_control_plane_writes_them(fixture, h):
    s = h.Factory()
    try:
        written = _row(s.query(IssuerSigningKey).filter_by(issuer=ik.ADMIN_SESSION.name).first())
    finally:
        s.close()
    issuers = {i.name: i for i in (ik.ADMIN_SESSION, ik.PORTAL_SESSION)}
    assert sorted(r["issuer"] for r in fixture["keys"]) == sorted(issuers)
    for row in fixture["keys"]:
        assert set(row) == set(written), "the key rows changed shape: regenerate the fixture"
        issuer = issuers[row["issuer"]]
        assert (row["jose_typ"], row["session_typ"], row["max_token_lifetime_secs"]) == (
            issuer.jose_typ, issuer.session_typ, issuer.max_lifetime_secs,
        ), f"the {issuer.name} binding changed: regenerate the fixture"
        assert row["algorithm"] == ik.ALGORITHM == "ES256" and row["status"] == "active"
        assert not {"d", "p", "q", "dp", "dq", "qi", "k"} & set(row["public_jwk"])


def test_a_session_signed_now_has_the_recorded_header_and_claims(fixture, h):
    now = h.headers("t1")["Authorization"].split(" ", 1)[1]
    recorded = fixture["admin_session"]
    assert set(_segment(now, 0)) == set(_segment(recorded, 0)) == {"alg", "kid", "typ"}
    assert {k: v for k, v in _segment(now, 0).items() if k != "kid"} == \
        {k: v for k, v in _segment(recorded, 0).items() if k != "kid"}
    fresh, old = _segment(now, 1), _segment(recorded, 1)
    assert set(fresh) == set(old), "the session's claims changed: regenerate the fixture"
    for claim in ("iss", "aud", "typ", "admin_type"):
        assert fresh[claim] == old[claim], claim
    assert fresh["exp"] - fresh["iat"] == old["exp"] - old["iat"]


def test_the_control_plane_verifies_the_recorded_session_with_the_recorded_key(fixture, db):
    claims = ik.verify(db, ik.ADMIN_SESSION, fixture["admin_session"], verify_exp=False)
    assert claims["typ"] == "admin" and claims["tenant_id"] == "t1"
    assert ik.CORE_GATEWAY_AUDIENCE in claims["aud"]


def test_the_recorded_private_keys_open_for_their_rows_only(fixture):
    service = EncryptionService(config_manager=_Master(fixture["master_key"]),  # type: ignore[arg-type]
                                logger=BrutorLogger("session-interop-test"))
    rows = fixture["keys"]
    for row in rows:
        pem = service.decrypt_for(Purpose.ISSUER_SIGNING_KEY, ik.private_key_context(row["issuer"], row["kid"]),
                                  row["private_key_encrypted"])
        assert pem.startswith("-----BEGIN PRIVATE KEY-----")
        other = next(r for r in rows if r is not row)
        with pytest.raises(ValueError):
            service.decrypt_for(Purpose.ISSUER_SIGNING_KEY, ik.private_key_context(other["issuer"], row["kid"]),
                                row["private_key_encrypted"])
