# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Dynamic client registration (RFC 7591) and its management (RFC 7592)

The contract of `/v1/auth/dcr/{tenant_id}/{idp_id}/register[/{client_id}]`:

  * Off until opened: an identity provider's `dcr_mode` is `disabled` by
    default, and a disabled provider answers as an unknown one (404).
  * `initial_access_token`: only a caller presenting a valid, unexpired,
    unrevoked token with a use left registers; the last use cannot be spent
    twice; anything else is 401 `invalid_token` with `WWW-Authenticate`.
  * `open`: anyone, under rate limits per address and per tenant (429 with
    `Retry-After`) and the tenant's quota.
  * Redirect URIs: https anywhere, http only on loopback (RFC 8252), no
    fragment, no user information; a private-use scheme only for a native
    client (`tests/test_redirect_uris.py` holds the rule). Refusals are RFC 7591 §3.2.2 bodies with 400, never stored.
  * The answer is 201 with the client secret and a registration access token
    (both once); the secret is stored encrypted, the token as a SHA-256.
  * RFC 7592: the registration is read, updated and deleted with its
    registration access token only; a wrong token and an unknown client look
    alike.
  * Every registration, update, deletion and refused registration is audited.
"""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.v1.endpoints.auth.dcr import MAX_AUTO_REGISTERED_CLIENTS_PER_TENANT, create_dcr_router
from app.database import Base, get_db
from app.database.models.admin import SystemAdminAuditLog, TenantAdminAuditLog
from app.database.models.dcr import DcrInitialAccessToken
from app.database.models.idp_server import IdPServer
from app.database.models.oauth_app_client import OAuthAppClient
from app.database.models.tenant import Tenant
from tests.admin_endpoint_harness import throwaway_pg_database
from tests.encryption_stub import RowBoundSurface

REGISTER = "/v1/auth/dcr/t1/{idp}/register"
GOOD = {"redirect_uris": ["https://client.example.com/cb"], "client_name": "Good client"}


class _StubEncryptionService(RowBoundSurface):
    def encrypt(self, plaintext: str) -> str:
        return f"ENCRYPTED:{plaintext}"

    def decrypt(self, ciphertext: str) -> str:
        return ciphertext[len("ENCRYPTED:"):]


def _idp(idp_id, mode="open", enabled=True):
    return IdPServer(
        id=idp_id, tenant_id="t1", name=idp_id, issuer=f"https://{idp_id}.example.invalid",
        type="oidc_discoverable", protocol="oidc", enabled=enabled, dcr_mode=mode,
    )


def _build(url=None):
    if url:
        engine = create_engine(url, future=True)
    else:
        engine = create_engine(
            "sqlite://", future=True, connect_args={"check_same_thread": False}, poolclass=StaticPool
        )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, future=True)
    s = Session()
    s.add(Tenant(id="t1", name="t1", display_name="t1", primary_contact_email="t1@example.invalid"))
    s.flush()
    s.add_all([
        _idp("idp-open"),
        _idp("idp-token", mode="initial_access_token"),
        _idp("idp-default", mode="disabled"),
        _idp("idp-disabled", enabled=False),
    ])
    s.commit()
    s.close()

    app = FastAPI()
    app.include_router(create_dcr_router(encryption_service=_StubEncryptionService()), prefix="/v1")

    def _db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _db
    return app, Session, engine


@pytest.fixture
def dcr():
    app, Session, engine = _build()
    yield app, Session
    engine.dispose()


@pytest.fixture
def dcr_pg():
    """On Postgres (BRUTOR_PG_TESTS=1): a server's connections, one per
    request, for what only a real race shows."""
    for url in throwaway_pg_database("fx_auth_dcr"):
        if url is None:
            pytest.skip("BRUTOR_PG_TESTS is not 1")
        app, Session, engine = _build(url)
        yield app, Session
        engine.dispose()


def _client(app, ip="198.51.100.1"):
    return TestClient(app, client=(ip, 40000))


def _token(Session, idp="idp-token", max_uses=1, expires_in=timedelta(hours=1), revoked=False):
    token = "bdcr_" + uuid.uuid4().hex
    now = datetime.now(timezone.utc)
    s = Session()
    s.add(DcrInitialAccessToken(
        id=str(uuid.uuid4()), tenant_id="t1", idp_id=idp, label="test", max_uses=max_uses, uses=0,
        token_sha256=hashlib.sha256(token.encode()).hexdigest(), created_by="admin_t1", created_at=now - timedelta(hours=2),
        expires_at=now + expires_in, revoked_at=now if revoked else None,
    ))
    s.commit()
    s.close()
    return token


def _audits(Session, action):
    s = Session()
    try:
        rows = s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.action == action).all()
        rows += s.query(SystemAdminAuditLog).filter(SystemAdminAuditLog.action == action).all()
        return rows
    finally:
        s.close()


class TestOffUntilOpened:
    def test_a_new_provider_registers_nobody(self):
        assert IdPServer.__table__.c.dcr_mode.server_default.arg == "disabled"

    @pytest.mark.parametrize("idp", ["idp-default", "idp-disabled", "idp-unknown"])
    def test_a_closed_provider_answers_as_an_unknown_one(self, dcr, idp):
        app, _ = dcr
        r = _client(app).post(REGISTER.format(idp=idp), json=GOOD)
        assert r.status_code == 404
        assert r.json()["error"] == "invalid_client_metadata"


class TestOpen:
    def test_registration_answers_201_with_secret_and_registration_token(self, dcr):
        app, Session = dcr
        r = _client(app).post(REGISTER.format(idp="idp-open"), json=GOOD)
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["client_id"].startswith("app-") and body["client_secret"] and body["registration_access_token"]
        assert body["registration_client_uri"].endswith(f"/v1/auth/dcr/t1/idp-open/register/{body['client_id']}")
        assert body["grant_types"] == ["authorization_code", "refresh_token"]
        assert r.headers["cache-control"] == "no-store"
        s = Session()
        try:
            row = s.query(OAuthAppClient).filter(OAuthAppClient.client_id == body["client_id"]).one()
            assert row.auto_registered is True
            assert row.encrypted_client_secret == f"ENCRYPTED:{body['client_secret']}"
            assert row.registration_access_token_sha256 == hashlib.sha256(
                body["registration_access_token"].encode()
            ).hexdigest()
            assert body["registration_access_token"] not in str(row.registration_metadata)
        finally:
            s.close()
        (audit,) = _audits(Session, "oauth_dcr_register")
        assert audit.success and body["client_secret"] not in str(audit.details)

    def test_rate_limited_per_address(self, dcr):
        app, _ = dcr
        c = _client(app, "203.0.113.9")
        codes = [c.post(REGISTER.format(idp="idp-open"), json=GOOD).status_code for _ in range(11)]
        assert codes == [201] * 10 + [429]
        r = c.post(REGISTER.format(idp="idp-open"), json=GOOD)
        assert int(r.headers["Retry-After"]) > 0
        assert _client(app, "203.0.113.10").post(REGISTER.format(idp="idp-open"), json=GOOD).status_code == 201

    def test_quota_exceeded_returns_429(self, dcr, monkeypatch):
        app, _ = dcr
        import app.api.v1.endpoints.auth.dcr as module

        monkeypatch.setattr(module, "MAX_AUTO_REGISTERED_CLIENTS_PER_TENANT", 1)
        c = _client(app)
        assert c.post(REGISTER.format(idp="idp-open"), json=GOOD).status_code == 201
        r = c.post(REGISTER.format(idp="idp-open"), json=GOOD)
        assert r.status_code == 429 and r.json()["error"] == "invalid_client_metadata"

    def test_quota_default_is_sensible(self):
        assert 100 <= MAX_AUTO_REGISTERED_CLIENTS_PER_TENANT <= 100_000


class TestRedirectUris:
    @pytest.mark.parametrize("uri", [
        "http://evil.example.com/cb",                 # http off loopback
        "http://10.0.0.1/cb",                         # private, not loopback
        "http://127.0.0.2/cb",                        # in 127/8, not the loopback address
        "https://client.example.com/cb#frag",          # fragment
        "https://user:pw@client.example.com/cb",       # user information
        "javascript:alert(1)",                         # not a redirect at all
        "com.example.app:/cb",                         # private-use scheme, not a native client
        "/relative/cb",                                # not absolute
        "ftp://client.example.com/cb",
    ])
    def test_refused_with_invalid_redirect_uri_and_nothing_stored(self, dcr, uri):
        app, Session = dcr
        r = _client(app).post(REGISTER.format(idp="idp-open"), json={"redirect_uris": [uri]})
        assert r.status_code == 400, r.text
        assert r.json()["error"] == "invalid_redirect_uri"
        s = Session()
        try:
            assert s.query(OAuthAppClient).count() == 0
        finally:
            s.close()

    @pytest.mark.parametrize("uri,app_type", [
        ("http://127.0.0.1:8765/cb", "web"),
        ("http://[::1]:8765/cb", "web"),
        ("http://localhost:3000/cb", "web"),
        ("https://client.example.com/cb", "web"),
        ("http://127.0.0.1:51004/oauth2redirect", "native"),
        ("com.example.app:/oauth2redirect", "native"),
    ])
    def test_accepted(self, dcr, uri, app_type):
        app, _ = dcr
        r = _client(app).post(
            REGISTER.format(idp="idp-open"), json={"redirect_uris": [uri], "application_type": app_type}
        )
        assert r.status_code == 201, r.text

    @pytest.mark.parametrize("body", [
        {"redirect_uris": []},
        {"redirect_uris": ["https://a.example/cb"], "grant_types": ["client_credentials"]},
        {"redirect_uris": ["https://a.example/cb"], "grant_types": ["implicit"]},
        {"redirect_uris": ["https://a.example/cb"], "response_types": ["token"]},
        {"redirect_uris": ["https://a.example/cb"], "token_endpoint_auth_method": "none"},
        {"redirect_uris": ["https://a.example/cb"], "application_type": "tv"},
    ])
    def test_other_metadata_refused(self, dcr, body):
        app, _ = dcr
        r = _client(app).post(REGISTER.format(idp="idp-open"), json=body)
        assert r.status_code == 400, r.text
        assert r.json()["error"] in ("invalid_client_metadata", "invalid_redirect_uri")


def test_a_refusal_never_carries_a_submitted_value(dcr):
    """Only a refused redirect URI is named in the answer; no other value
    sent comes back."""
    app, _ = dcr
    marker = "MARKER-" + uuid.uuid4().hex
    for body in (
        {"redirect_uris": ["https://a.example/cb"], "token_endpoint_auth_method": marker},
        {"redirect_uris": ["https://a.example/cb"], "client_name": marker * 40},
        {"redirect_uris": ["https://a.example/cb"], "grant_types": [marker]},
        [marker],
    ):
        r = _client(app).post(REGISTER.format(idp="idp-open"), json=body)
        assert r.status_code == 400 and marker not in r.text, r.text


@pytest.mark.parametrize("number", ["NaN", "Infinity", "-Infinity", "1e999"])
def test_metadata_with_a_number_json_has_not_is_not_json(dcr, number):
    """Python's parser reads NaN and the infinities (and 1e999 as one); JSON
    has none: the metadata is refused as a body that is not JSON, whatever
    member holds it (one the server does not know included)."""
    app, _ = dcr
    body = json.dumps({**GOOD, "software_version_number": 1}).replace(": 1}", f": {number}}}")
    assert number in body
    r = _client(app).post(REGISTER.format(idp="idp-open"), content=body,
                          headers={"content-type": "application/json"})
    assert r.status_code == 400, r.text
    assert r.json() == {"error": "invalid_client_metadata", "error_description": "The body is not JSON."}


class TestInitialAccessToken:
    def test_without_a_token_is_401_invalid_token(self, dcr):
        app, Session = dcr
        r = _client(app).post(REGISTER.format(idp="idp-token"), json=GOOD)
        assert r.status_code == 401 and r.json()["error"] == "invalid_token"
        assert r.headers["www-authenticate"].startswith("Bearer")
        assert [a.success for a in _audits(Session, "oauth_dcr_register")] == [False]

    def test_a_good_token_registers_once(self, dcr):
        app, _ = dcr
        token = _token(dcr[1])
        c = _client(app)
        headers = {"Authorization": f"Bearer {token}"}
        assert c.post(REGISTER.format(idp="idp-token"), json=GOOD, headers=headers).status_code == 201
        assert c.post(REGISTER.format(idp="idp-token"), json=GOOD, headers=headers).status_code == 401

    @pytest.mark.parametrize("kind", ["expired", "revoked", "other_idp", "unknown"])
    def test_a_bad_token_is_refused(self, dcr, kind):
        app, Session = dcr
        token = {
            "expired": lambda: _token(Session, expires_in=timedelta(seconds=-1)),
            "revoked": lambda: _token(Session, revoked=True),
            "other_idp": lambda: _token(Session, idp="idp-open"),
            "unknown": lambda: "bdcr_" + uuid.uuid4().hex,
        }[kind]()
        r = _client(app).post(REGISTER.format(idp="idp-token"), json=GOOD, headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 401

    def test_the_last_use_is_spent_once_under_a_race(self, dcr_pg):
        app, Session = dcr_pg
        token = _token(Session, max_uses=3)
        codes = []
        lock = threading.Lock()

        def go(i):
            r = _client(app, f"192.0.2.{i}").post(
                REGISTER.format(idp="idp-token"), json=GOOD, headers={"Authorization": f"Bearer {token}"}
            )
            with lock:
                codes.append(r.status_code)

        threads = [threading.Thread(target=go, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert sorted(codes) == [201] * 3 + [401] * 5


class TestManagement:
    def _register(self, app):
        body = _client(app).post(REGISTER.format(idp="idp-open"), json=GOOD).json()
        return body, {"Authorization": f"Bearer {body['registration_access_token']}"}

    def test_read_update_delete_with_the_registration_token(self, dcr):
        app, Session = dcr
        body, auth = self._register(app)
        url = f"/v1/auth/dcr/t1/idp-open/register/{body['client_id']}"
        c = _client(app)
        r = c.get(url, headers=auth)
        assert r.status_code == 200 and r.json()["client_name"] == "Good client"
        assert "client_secret" not in r.json() and "registration_access_token" not in r.json()
        r = c.put(url, headers=auth, json={**GOOD, "client_id": body["client_id"], "client_name": "Renamed"})
        assert r.status_code == 200 and r.json()["client_name"] == "Renamed"
        r = c.put(url, headers=auth, json={"client_id": body["client_id"], "redirect_uris": ["http://evil.example/cb"]})
        assert r.status_code == 400
        assert c.delete(url, headers=auth).status_code == 204
        assert c.get(url, headers=auth).status_code == 401
        assert len(_audits(Session, "oauth_dcr_update")) == 1 and len(_audits(Session, "oauth_dcr_delete")) == 1

    def test_a_wrong_token_and_an_unknown_client_look_alike(self, dcr):
        app, _ = dcr
        body, _auth = self._register(app)
        other, other_auth = self._register(app)
        c = _client(app)
        url = f"/v1/auth/dcr/t1/idp-open/register/{body['client_id']}"
        wrong = c.get(url, headers=other_auth)
        missing = c.get(url, headers={})
        unknown = c.get("/v1/auth/dcr/t1/idp-open/register/app-nope", headers=other_auth)
        assert wrong.status_code == missing.status_code == unknown.status_code == 401
        assert wrong.json() == unknown.json()
