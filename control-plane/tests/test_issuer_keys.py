# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The control plane's token issuers and their signing keys
(`app/services/issuer_keys.py`):

* one ES256 key per issuer, sealed for the purpose `issuer-signing-key` and
  bound to its row; `kid` the JWK thumbprint;
* a token is verified with the key its `kid` names, with the key's
  algorithm, never one the token chooses or brings, and with its issuer,
  audience, type and lifetime;
* rotation: active, retiring for an overlap window, retired (the private
  half erased); an overlap of 0 and `retire` end a key at once;
* the JWK Set holds what verifies now, and nothing else;
* a key id a process has not seen re-reads the store, at most once a second.

Runs on SQLite, and on a throwaway Postgres with BRUTOR_PG_TESTS=1 (where the
one-active-key index and the CHECK constraints are real).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
import app.database.models  # noqa: F401 - registers every model
from app.database.models.issuer_signing_key import IssuerSigningKey
from app.services import issuer_keys as ik
from app.services.config_manager import ConfigManager
from app.services.keyring import audit as key_audit
from app.services.keyring.purpose import Purpose
from app.services.oauth.encryption_service import EncryptionService
from tests.admin_endpoint_harness import throwaway_pg_database


@pytest.fixture(scope="module")
def engine():
    for url in throwaway_pg_database("fxb_sc94_issuer_keys"):
        if url:
            eng = create_engine(url, future=True)
        else:
            eng = create_engine(
                "sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool, future=True
            )

            @event.listens_for(eng, "connect")
            def _fk(dbapi_conn, _rec):
                dbapi_conn.cursor().execute("PRAGMA foreign_keys=ON")

        Base.metadata.create_all(bind=eng)
        yield eng
        eng.dispose()


@pytest.fixture()
def db(engine):
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    ik.clear_cache()
    s = factory()
    try:
        yield s
    finally:
        s.rollback()
        s.query(IssuerSigningKey).delete()
        s.commit()
        s.close()
        ik.clear_cache()


@pytest.fixture()
def events():
    seen = []
    remove = key_audit.add_sink(lambda event, fields: seen.append((event, fields)))
    yield seen
    remove()


#: The issuers a Community control plane generates keys for.
COMMUNITY = frozenset()
#: An Enterprise composition with the Portal.
WITH_PORTAL = frozenset({"portal"})


def _activate_now(db, issuer=ik.ADMIN_SESSION):
    """The staged key's activation time has come: moved back, with the end
    of its predecessor's overlap, as if the time had passed."""
    db.expire_all()
    staged = next(r for r in _rows(db, issuer).values() if r.status == "staged")
    shift = ik._aware(staged.activate_at) - datetime.now(timezone.utc) + timedelta(seconds=ik.LEEWAY_SECS + 1)
    for row in _rows(db, issuer).values():
        if row.activate_at is not None and row.status == "staged":
            row.activate_at = ik._aware(row.activate_at) - shift
        if row.retire_after is not None and row.status in ("active", "retiring"):
            row.retire_after = ik._aware(row.retire_after) - shift
    db.commit()
    ik.clear_cache()
    return staged.kid


def _rows(db, issuer=ik.ADMIN_SESSION):
    db.expire_all()
    return {r.kid: r for r in db.query(IssuerSigningKey).filter(IssuerSigningKey.issuer == issuer.name)}


def _active(db, issuer=ik.ADMIN_SESSION):
    return next(r for r in _rows(db, issuer).values() if r.status == "active")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _forge(header: dict, payload: dict, key=None, algorithm="ES256") -> str:
    """A token with exactly this header, signed with `key` (unsigned when None)."""
    if key is None:
        return f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(payload).encode())}."
    return jwt.encode(payload, key, algorithm=algorithm, headers=header)


def _private(db, issuer=ik.ADMIN_SESSION, row=None):
    row = row or _active(db, issuer)
    pem = EncryptionService(config_manager=ConfigManager(validate=False)).decrypt_for(
        Purpose.ISSUER_SIGNING_KEY, ik.private_key_context(issuer.name, row.kid), row.private_key_encrypted
    )
    return pem


def _claims(issuer=ik.ADMIN_SESSION, lifetime=300, **extra):
    now = int(datetime.now(timezone.utc).timestamp())
    aud = issuer.audience[0] if len(issuer.audience) == 1 else list(issuer.audience)
    return {"iss": issuer.iss, "aud": aud, "iat": now, "exp": now + lifetime, "sub": "x", **extra}


class TestIssuers:
    def test_three_issuers_each_with_its_own_identity(self):
        assert [i.name for i in ik.ISSUERS] == ["admin-session", "sign-in", "portal-session"]
        for issuer in ik.ISSUERS:
            assert issuer.iss == f"urn:brutor:control-plane:{issuer.name}"
        assert len({i.jose_typ for i in ik.ISSUERS}) == 3
        assert ik.ADMIN_SESSION.audience == ("urn:brutor:control-plane", "urn:brutor:core-gateway")
        assert ik.SIGN_IN.audience == ("urn:brutor:control-plane",)
        assert ik.PORTAL_SESSION.audience == ("urn:brutor:core-gateway",)
        assert ik.ADMIN_SESSION.max_lifetime_secs == 8 * 3600
        assert ik.SIGN_IN.max_lifetime_secs == 600
        assert ik.PORTAL_SESSION.max_lifetime_secs == 24 * 3600

    def test_the_session_type_each_issuer_is_bound_to(self):
        """What the Core Gateway accepts: a session issuer's token with its
        JOSE type and its session type; the sign-in issuer is no session."""
        assert (ik.ADMIN_SESSION.jose_typ, ik.ADMIN_SESSION.session_typ) == ("brutor-admin+jwt", "admin")
        assert (ik.PORTAL_SESSION.jose_typ, ik.PORTAL_SESSION.session_typ) == ("brutor-portal+jwt", "portal")
        assert (ik.SIGN_IN.jose_typ, ik.SIGN_IN.session_typ) == ("brutor-sign-in+jwt", None)

    def test_the_portal_issuer_is_the_enterprise_portals(self):
        assert [i.name for i in ik.installed_issuers(COMMUNITY)] == ["admin-session", "sign-in"]
        assert [i.name for i in ik.installed_issuers(WITH_PORTAL)] == ["admin-session", "sign-in", "portal-session"]
        assert ik.PORTAL_SESSION.feature == "portal"

    def test_the_default_overlap_covers_every_token_the_old_key_signed(self):
        for issuer in ik.ISSUERS:
            assert issuer.default_overlap_secs == issuer.max_lifetime_secs + ik.LEEWAY_SECS

    def test_the_issuer_list_is_the_table_check(self):
        from app.database.models.issuer_signing_key import ISSUER_BINDINGS, ISSUER_NAMES

        assert tuple(i.name for i in ik.ISSUERS) == ISSUER_NAMES
        assert ISSUER_BINDINGS == {
            i.name: (i.jose_typ, i.session_typ, i.max_lifetime_secs) for i in ik.ISSUERS
        }

    def test_every_key_row_carries_its_issuers_binding(self, db):
        ik.ensure_active_keys(db, WITH_PORTAL)
        for issuer in ik.ISSUERS:
            row = _active(db, issuer)
            assert (row.jose_typ, row.session_typ, row.max_token_lifetime_secs) == (
                issuer.jose_typ, issuer.session_typ, issuer.max_lifetime_secs)

    @pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="the constraints are Postgres's")
    def test_the_table_refuses_a_row_bound_otherwise(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        row = _active(db, ik.SIGN_IN)
        row.session_typ = "admin"
        with pytest.raises(IntegrityError):
            db.flush()


class TestKeys:
    def test_bootstrap_gives_each_issuer_one_active_es256_key(self, db, events):
        assert ik.ensure_active_keys(db, COMMUNITY) == ["admin-session", "sign-in"]
        assert ik.ensure_active_keys(db, COMMUNITY) == []
        assert _rows(db, ik.PORTAL_SESSION) == {}
        for issuer in (ik.ADMIN_SESSION, ik.SIGN_IN):
            [row] = _rows(db, issuer).values()
            assert (row.status, row.algorithm, row.created_by) == ("active", "ES256", "start bootstrap")
            jwk = row.public_jwk
            canonical = '{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' % (jwk["x"], jwk["y"])
            assert row.kid == _b64(hashlib.sha256(canonical.encode()).digest())
        assert [(e, f["issuer"]) for e, f in events] == [("version_created", "admin-session"),
                                                          ("version_created", "sign-in")]

    def test_the_private_key_is_sealed_for_its_issuer_and_kid(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        row = _active(db)
        assert "PRIVATE" not in row.private_key_encrypted
        assert _private(db).startswith("-----BEGIN PRIVATE KEY-----")
        service = EncryptionService(config_manager=ConfigManager(validate=False))
        for purpose, context in [
            (Purpose.ISSUER_SIGNING_KEY, ik.private_key_context("sign-in", row.kid)),
            (Purpose.ISSUER_SIGNING_KEY, ik.private_key_context("admin-session", "another-kid")),
            (Purpose.TOKEN_SIGNING_KEY, ik.private_key_context("admin-session", row.kid)),
        ]:
            with pytest.raises(ValueError):
                service.decrypt_for(purpose, context, row.private_key_encrypted)

    def test_a_key_moved_to_another_issuer_never_signs(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        admin, sign_in = _active(db), _active(db, ik.SIGN_IN)
        sign_in.private_key_encrypted = admin.private_key_encrypted
        db.commit()
        ik.clear_cache()
        with pytest.raises(ik.SigningUnavailable):
            ik.sign(db, ik.SIGN_IN, {"sub": "x"}, timedelta(minutes=1))

    def test_an_enterprise_portal_gets_the_portal_issuers_key(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        assert ik.ensure_active_keys(db, WITH_PORTAL) == ["portal-session"]
        assert _active(db, ik.PORTAL_SESSION).status == "active"

    def test_no_representation_shows_the_private_key(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        assert _active(db).private_key_encrypted not in repr(_active(db))

    @pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="the constraints are Postgres's")
    def test_one_active_key_per_issuer(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        extra = ik._new_row(ik.ADMIN_SESSION, "test", datetime.now(timezone.utc))
        db.add(extra)
        with pytest.raises(IntegrityError):
            db.flush()

    @pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="the constraints are Postgres's")
    def test_a_retired_key_keeps_no_private_half(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        row = _active(db)
        row.status, row.retired_at = "retired", datetime.now(timezone.utc)
        with pytest.raises(IntegrityError):
            db.flush()


class TestSignAndVerify:
    def test_a_signed_token_verifies_with_its_issuer(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        token = ik.sign(db, ik.ADMIN_SESSION, {"typ": "admin", "user_id": "u"}, timedelta(hours=8))
        header = jwt.get_unverified_header(token)
        assert header == {"alg": "ES256", "typ": "brutor-admin+jwt", "kid": _active(db).kid}
        claims = ik.verify(db, ik.ADMIN_SESSION, token)
        assert claims["user_id"] == "u" and claims["iss"] == ik.ADMIN_SESSION.iss
        assert claims["aud"] == list(ik.ADMIN_SESSION.audience)
        assert claims["exp"] - claims["iat"] == 8 * 3600

    def test_a_token_of_one_issuer_is_no_token_of_the_other(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        token = ik.sign(db, ik.SIGN_IN, {"type": "2fa_challenge"}, timedelta(minutes=5))
        assert ik.verify(db, ik.SIGN_IN, token)["type"] == "2fa_challenge"
        with pytest.raises(ik.InvalidToken):
            ik.verify(db, ik.ADMIN_SESSION, token)

    def test_the_issuer_sets_its_own_registered_claims(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        for claim in ("iss", "aud", "iat", "exp", "nbf"):
            with pytest.raises(ValueError):
                ik.sign(db, ik.SIGN_IN, {claim: "x"}, timedelta(minutes=1))
        with pytest.raises(ValueError):
            ik.sign(db, ik.SIGN_IN, {}, timedelta(minutes=11))

    def test_without_an_active_key_nothing_is_signed(self, db):
        with pytest.raises(ik.SigningUnavailable):
            ik.sign(db, ik.ADMIN_SESSION, {}, timedelta(minutes=1))

    def test_a_token_signed_with_the_shared_secret_is_refused(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        kid = _active(db).kid
        hs = jwt.encode(_claims(), os.environ.get("JWT_SECRET", "s" * 32), algorithm="HS256",
                        headers={"kid": kid, "typ": "brutor-admin+jwt"})
        with pytest.raises(ik.InvalidToken):
            ik.verify(db, ik.ADMIN_SESSION, hs)

    def test_the_public_key_as_an_hmac_secret_is_refused(self, db):
        """Algorithm confusion: the published key used as an HS256 secret."""
        ik.ensure_active_keys(db, COMMUNITY)
        row = _active(db)
        public_pem = ik.ECAlgorithm.from_jwk(json.dumps(row.public_jwk)).public_bytes(
            encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.PEM,
            format=__import__("cryptography.hazmat.primitives.serialization", fromlist=["x"]).PublicFormat
            .SubjectPublicKeyInfo,
        )
        header = {"alg": "HS256", "kid": row.kid, "typ": "brutor-admin+jwt"}
        body = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(_claims()).encode())}"
        import hmac as _hmac

        sig = _b64(_hmac.new(public_pem, body.encode(), hashlib.sha256).digest())
        with pytest.raises(ik.InvalidToken):
            ik.verify(db, ik.ADMIN_SESSION, f"{body}.{sig}")

    def test_an_unsigned_token_is_refused(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        for alg in ("none", "ES256"):
            token = _forge({"alg": alg, "kid": _active(db).kid, "typ": "brutor-admin+jwt"}, _claims())
            with pytest.raises(ik.InvalidToken):
                ik.verify(db, ik.ADMIN_SESSION, token)

    def test_a_token_that_brings_its_own_key_is_refused(self, db):
        """`jwk`, `jku`, `x5c`, `x5u`: even one signed with the issuer's own
        key, so the refusal is the header's, not the signature's."""
        ik.ensure_active_keys(db, COMMUNITY)
        row = _active(db)
        private = _private(db)
        for extra in ({"jwk": row.public_jwk}, {"jku": "https://attacker.example/jwks"},
                      {"x5u": "https://attacker.example/c"}, {"x5c": ["MIIB"]}, {"crit": ["exp"]}):
            token = jwt.encode(_claims(), private, algorithm="ES256",
                               headers={"kid": row.kid, "typ": "brutor-admin+jwt", **extra})
            with pytest.raises(ik.InvalidToken):
                ik.verify(db, ik.ADMIN_SESSION, token)

    def test_type_kid_issuer_audience_and_lifetime_are_required(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        row = _active(db)
        private = _private(db)
        good = {"kid": row.kid, "typ": "brutor-admin+jwt"}

        def token(header=good, **claims):
            return jwt.encode(claims, private, algorithm="ES256", headers=header)

        assert ik.verify(db, ik.ADMIN_SESSION, token(**_claims()))["sub"] == "x"
        now = int(datetime.now(timezone.utc).timestamp())
        bad = {
            "no typ": token({"kid": row.kid}, **_claims()),
            "another typ": token({"kid": row.kid, "typ": "JWT"}, **_claims()),
            "no kid": token({"typ": "brutor-admin+jwt"}, **_claims()),
            "unknown kid": token({"kid": "nope", "typ": "brutor-admin+jwt"}, **_claims()),
            "another issuer": token(**{**_claims(), "iss": ik.SIGN_IN.iss}),
            "no issuer": token(**{k: v for k, v in _claims().items() if k != "iss"}),
            "core only": token(**{**_claims(), "aud": "urn:brutor:core-gateway"}),
            "no audience": token(**{k: v for k, v in _claims().items() if k != "aud"}),
            "no iat": token(**{k: v for k, v in _claims().items() if k != "iat"}),
            "no exp": token(**{k: v for k, v in _claims().items() if k != "exp"}),
            "too long": token(**{**_claims(), "exp": now + 8 * 3600 + 1}),
            "not yet issued": token(**{**_claims(), "iat": now + 3600, "exp": now + 3700}),
        }
        for why, value in bad.items():
            with pytest.raises(ik.InvalidToken):
                ik.verify(db, ik.ADMIN_SESSION, value)
                pytest.fail(why)

    def test_expiry_with_the_leeway(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        row = _active(db)
        private = _private(db)
        now = int(datetime.now(timezone.utc).timestamp())
        header = {"kid": row.kid, "typ": "brutor-admin+jwt"}
        within = jwt.encode({**_claims(), "iat": now - 100, "exp": now - 30}, private, "ES256", headers=header)
        assert ik.verify(db, ik.ADMIN_SESSION, within)
        past = jwt.encode({**_claims(), "iat": now - 200, "exp": now - 61}, private, "ES256", headers=header)
        with pytest.raises(ik.ExpiredToken):
            ik.verify(db, ik.ADMIN_SESSION, past)
        assert ik.verify(db, ik.ADMIN_SESSION, past, verify_exp=False)


class TestRotation:
    def test_a_staged_key_is_published_before_it_signs(self, db, events):
        ik.ensure_active_keys(db, COMMUNITY)
        old = _active(db).kid
        staged = ik.stage(db, ik.ADMIN_SESSION, "alice")
        db.commit()
        ik.committed(ik.ADMIN_SESSION, "alice", staged=[(staged.kid, staged.activate_at)])
        rows = _rows(db)
        assert rows[staged.kid].status == "staged" and rows[staged.kid].created_by == "alice"
        delay = (staged.activate_at - datetime.now(timezone.utc)).total_seconds()
        assert ik.ACTIVATION_DELAY_MIN_SECS - 5 < delay <= ik.ACTIVATION_DELAY_MIN_SECS
        # Every verifier holds it before anything is signed with it.
        assert [k["kid"] for k in ik.jwk_set(db, ik.ADMIN_SESSION)["keys"]] == [old, staged.kid]
        token = ik.sign(db, ik.ADMIN_SESSION, {"sub": "a"}, timedelta(minutes=5))
        assert jwt.get_unverified_header(token)["kid"] == old
        assert ("version_created", {"issuer": "admin-session", "kid": staged.kid, "state": "staged",
                                    "algorithm": "ES256", "actor": "alice",
                                    "activate_at": staged.activate_at.isoformat()}) in events

    def test_the_activation_is_at_least_two_minutes_away(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        for delay in (0, ik.ACTIVATION_DELAY_MIN_SECS - 1, ik.ACTIVATION_DELAY_MAX_SECS + 1):
            with pytest.raises(ik.Refused):
                ik.stage(db, ik.SIGN_IN, "alice", activation_delay_secs=delay)

    def test_one_staged_key_at_a_time(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        ik.stage(db, ik.SIGN_IN, "alice")
        db.commit()
        with pytest.raises(ik.Refused):
            ik.stage(db, ik.SIGN_IN, "alice")

    def test_at_its_time_the_staged_key_signs_and_the_old_one_retires_after_its_overlap(self, db, events):
        ik.ensure_active_keys(db, COMMUNITY)
        old = _active(db).kid
        before = ik.sign(db, ik.ADMIN_SESSION, {"sub": "a"}, timedelta(minutes=5))
        staged = ik.stage(db, ik.ADMIN_SESSION, "alice")
        db.commit()
        overlap = (_rows(db)[old].retire_after.replace(tzinfo=timezone.utc) - staged.activate_at).total_seconds()
        assert overlap == ik.ADMIN_SESSION.default_overlap_secs
        _activate_now(db)
        # By time, before the activation is written down.
        after = ik.sign(db, ik.ADMIN_SESSION, {"sub": "b"}, timedelta(minutes=5))
        assert jwt.get_unverified_header(after)["kid"] == staged.kid
        assert ik.verify(db, ik.ADMIN_SESSION, before)["sub"] == "a"
        assert ik.verify(db, ik.ADMIN_SESSION, after)["sub"] == "b"
        assert [k["status"] for k in ik.status(db, COMMUNITY)[0]["keys"]] == ["active", "retiring"]
        # The background tick writes it down.
        assert ik.lifecycle_tick(db, COMMUNITY) == {"activated": [("admin-session", staged.kid)], "retired": []}
        rows = _rows(db)
        assert rows[staged.kid].status == "active" and rows[old].status == "retiring"
        assert ("version_activated", {"issuer": "admin-session", "kid": staged.kid, "previous": old,
                                      "actor": "issuer key lifecycle"}) in events
        # Past the end of its overlap: refused, unpublished, retired by the next tick.
        rows[old].retire_after = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()
        ik.clear_cache()
        with pytest.raises(ik.InvalidToken):
            ik.verify(db, ik.ADMIN_SESSION, before)
        assert [k["kid"] for k in ik.jwk_set(db, ik.ADMIN_SESSION)["keys"]] == [staged.kid]
        assert ik.lifecycle_tick(db, COMMUNITY) == {"activated": [], "retired": [("admin-session", old)]}
        rows = _rows(db)
        assert rows[old].status == "retired" and rows[old].private_key_encrypted is None
        assert rows[old].public_jwk["kid"] == old

    def test_a_token_of_a_staged_key_before_its_time_is_refused(self, db):
        """A staged key signs nothing before its activation: a token under its
        kid before then is not one of ours."""
        ik.ensure_active_keys(db, COMMUNITY)
        staged = ik.stage(db, ik.ADMIN_SESSION, "alice")
        db.commit()
        row = _rows(db)[staged.kid]
        token = jwt.encode(_claims(), _private(db, row=row), algorithm="ES256",
                           headers={"kid": staged.kid, "typ": "brutor-admin+jwt"})
        with pytest.raises(ik.InvalidToken):
            ik.verify(db, ik.ADMIN_SESSION, token)
        _activate_now(db)
        assert ik.verify(db, ik.ADMIN_SESSION, token)

    def test_an_overlap_of_zero_ends_the_old_key_at_the_activation(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        old = _active(db).kid
        before = ik.sign(db, ik.ADMIN_SESSION, {"sub": "a"}, timedelta(minutes=5))
        staged = ik.stage(db, ik.ADMIN_SESSION, "alice", overlap_secs=0)
        db.commit()
        assert ik.verify(db, ik.ADMIN_SESSION, before)
        _activate_now(db)
        with pytest.raises(ik.InvalidToken):
            ik.verify(db, ik.ADMIN_SESSION, before)
        assert ik.lifecycle_tick(db, COMMUNITY)["activated"] == [("admin-session", staged.kid)]
        ik.lifecycle_tick(db, COMMUNITY)
        assert _rows(db)[old].private_key_encrypted is None

    def test_the_overlap_is_bounded_by_what_the_tokens_live(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        for overlap in (-1, ik.SIGN_IN.default_overlap_secs + 1):
            with pytest.raises(ik.Refused):
                ik.stage(db, ik.SIGN_IN, "alice", overlap_secs=overlap)

    def test_retire_ends_a_key_now(self, db):
        """A retiring key, a staged one (withdrawn), and the active one while
        a successor is staged (a key that may be compromised: nothing signs
        until the successor's time). Never the only key that signs."""
        ik.ensure_active_keys(db, COMMUNITY)
        old = _active(db).kid
        before = ik.sign(db, ik.ADMIN_SESSION, {"sub": "a"}, timedelta(minutes=5))
        with pytest.raises(ik.Refused):
            ik.retire(db, ik.ADMIN_SESSION, old)
        with pytest.raises(ik.UnknownKey):
            ik.retire(db, ik.ADMIN_SESSION, "no-such-kid")
        staged = ik.stage(db, ik.ADMIN_SESSION, "alice")
        db.commit()
        assert ik.retire(db, ik.ADMIN_SESSION, old).status == "retired"
        db.commit()
        ik.clear_cache()
        with pytest.raises(ik.InvalidToken):
            ik.verify(db, ik.ADMIN_SESSION, before)
        with pytest.raises(ik.SigningUnavailable):
            ik.sign(db, ik.ADMIN_SESSION, {}, timedelta(minutes=1))
        with pytest.raises(ik.Refused):
            ik.retire(db, ik.ADMIN_SESSION, old)
        # The staged key still comes; withdrawn, it never does.
        _activate_now(db)
        assert jwt.get_unverified_header(ik.sign(db, ik.ADMIN_SESSION, {}, timedelta(minutes=1)))["kid"] == staged.kid
        again = ik.stage(db, ik.ADMIN_SESSION, "alice")
        db.commit()
        ik.retire(db, ik.ADMIN_SESSION, again.kid)
        db.commit()
        assert again.kid not in [k["kid"] for k in ik.jwk_set(db, ik.ADMIN_SESSION)["keys"]]

    def test_a_rotation_touches_only_its_issuer(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        sign_in = _active(db, ik.SIGN_IN).kid
        ik.stage(db, ik.ADMIN_SESSION, "alice")
        db.commit()
        _activate_now(db)
        ik.lifecycle_tick(db, COMMUNITY)
        assert _active(db, ik.SIGN_IN).kid == sign_in


class TestCache:
    def test_a_key_activated_in_another_process_verifies_at_once(self, db, monkeypatch):
        """The second line of defence: a key id this process's set lacks is
        read again at once."""
        ik.ensure_active_keys(db, COMMUNITY)
        clock = [1000.0]
        monkeypatch.setattr(ik.time, "monotonic", lambda: clock[0])
        ik.verify(db, ik.ADMIN_SESSION, ik.sign(db, ik.ADMIN_SESSION, {}, timedelta(minutes=1)))
        monkeypatch.setattr(ik, "clear_cache", lambda: None)
        staged = ik.stage(db, ik.ADMIN_SESSION, "elsewhere")
        db.commit()
        _activate_now(db)
        clock[0] += ik.KID_MISS_INTERVAL_SECS
        fresh = ik.sign(db, ik.ADMIN_SESSION, {"sub": "new"}, timedelta(minutes=1))
        assert jwt.get_unverified_header(fresh)["kid"] == staged.kid
        assert ik.verify(db, ik.ADMIN_SESSION, fresh)["sub"] == "new"

    def test_an_unknown_kid_rereads_at_most_once_a_second(self, db, monkeypatch):
        ik.ensure_active_keys(db, COMMUNITY)
        clock = [1000.0]
        monkeypatch.setattr(ik.time, "monotonic", lambda: clock[0])
        reads = []
        real = ik._load
        monkeypatch.setattr(ik, "_load", lambda *a: reads.append(1) or real(*a))
        stranger = _forge({"alg": "ES256", "kid": "unknown", "typ": "brutor-admin+jwt"}, _claims(), None)
        for _ in range(5):
            with pytest.raises(ik.InvalidToken):
                ik.verify(db, ik.ADMIN_SESSION, stranger + _b64(b"signature"))
        assert len(reads) == 1
        clock[0] += ik.KID_MISS_INTERVAL_SECS
        with pytest.raises(ik.InvalidToken):
            ik.verify(db, ik.ADMIN_SESSION, stranger + _b64(b"signature"))
        assert len(reads) == 2

    def test_a_retirement_elsewhere_takes_effect_within_the_cache_time(self, db, monkeypatch):
        ik.ensure_active_keys(db, COMMUNITY)
        clock = [1000.0]
        monkeypatch.setattr(ik.time, "monotonic", lambda: clock[0])
        old = _active(db).kid
        before = ik.sign(db, ik.ADMIN_SESSION, {}, timedelta(minutes=5))
        ik.stage(db, ik.ADMIN_SESSION, "alice")
        db.commit()
        assert ik.verify(db, ik.ADMIN_SESSION, before)
        monkeypatch.setattr(ik, "clear_cache", lambda: None)
        ik.retire(db, ik.ADMIN_SESSION, old)
        db.commit()
        clock[0] += ik.CACHE_SECS
        with pytest.raises(ik.InvalidToken):
            ik.verify(db, ik.ADMIN_SESSION, before)


class TestStatus:
    def test_status_and_jwk_set_hold_no_private_material(self, db):
        ik.ensure_active_keys(db, COMMUNITY)
        ik.stage(db, ik.SIGN_IN, "alice")
        db.commit()
        text = json.dumps(ik.status(db, COMMUNITY)) + json.dumps(ik.jwk_set(db, ik.SIGN_IN))
        assert "PRIVATE" not in text and "bk1." not in text and '"d"' not in text
        [admin, sign_in] = ik.status(db, COMMUNITY)
        assert admin["jwks_uri"] == "/v1/issuers/admin-session/jwks.json"
        assert admin["session_typ"] == "admin" and sign_in["session_typ"] is None
        assert [k["status"] for k in sign_in["keys"]] == ["staged", "active"]
        assert sign_in["keys"][0]["activate_at"]
        for jwk in ik.jwk_set(db, ik.SIGN_IN)["keys"]:
            assert set(jwk) == {"kty", "crv", "x", "y", "kid", "alg", "use"}
            assert (jwk["kty"], jwk["crv"], jwk["alg"], jwk["use"]) == ("EC", "P-256", "ES256", "sig")

    def test_the_status_lists_the_installed_issuers(self, db):
        ik.ensure_active_keys(db, WITH_PORTAL)
        assert [i["issuer"] for i in ik.status(db, COMMUNITY)] == ["admin-session", "sign-in"]
        assert [i["issuer"] for i in ik.status(db, WITH_PORTAL)] == ["admin-session", "sign-in", "portal-session"]


def test_the_start_bootstrap_gives_the_composition_its_issuers(monkeypatch):
    """The start passes what the application is composed of: a Community
    control plane never makes a Portal issuer key."""
    import app.database as database

    seen = []
    monkeypatch.setattr(ik, "ensure_active_keys", lambda db, features=None: seen.append(features) or [])
    monkeypatch.setattr(database, "SessionLocal", lambda: type("S", (), {"close": lambda self: None})())
    database._bootstrap_issuer_keys(COMMUNITY)
    database._bootstrap_issuer_keys(WITH_PORTAL)
    assert seen == [COMMUNITY, WITH_PORTAL]


def test_the_lifecycle_tells_the_core_of_each_activation_and_retirement(db):
    ik.ensure_active_keys(db, COMMUNITY)
    old = _active(db).kid
    staged = ik.stage(db, ik.ADMIN_SESSION, "alice", overlap_secs=0)
    db.commit()
    _activate_now(db)
    sent = []
    ik.lifecycle_tick(db, COMMUNITY, publish=lambda *message: sent.append(message))
    assert sent == [(ik.ADMIN_SESSION, staged.kid, "update"), (ik.ADMIN_SESSION, old, "delete")]
    sent.clear()
    ik.lifecycle_tick(db, COMMUNITY, publish=lambda *message: sent.append(message))
    assert sent == []


def test_the_lifecycle_publishes_the_cores_topic_as_a_literal(monkeypatch):
    """Off a request, the loop publishes `issuer_signing_key` (installation-
    wide, id `<issuer>:<kid>`) on the installation's Redis."""
    from app.services import cache_invalidation

    sent = []
    monkeypatch.setattr(cache_invalidation, "publish_invalidation_sync",
                        lambda client, *message: sent.append(message) or True)
    assert ik._publish_from_here(ik.SIGN_IN, "k1", "delete") is True
    assert sent == [("issuer_signing_key", "", "sign-in:k1", "delete")]
    assert cache_invalidation.INVALIDATION_ISSUER_SIGNING_KEY == "issuer_signing_key"
