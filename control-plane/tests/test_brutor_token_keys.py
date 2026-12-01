# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The keys that sign Brutor tokens: generation (ES256, the JWK thumbprint as
`kid`, the private key encrypted under ENCRYPTION_KEY), the bootstrap that
gives every tenant an active key (at start and at provisioning), and the
rotation of `rotate-token-keys`.

Runs on SQLite, and on a throwaway Postgres with BRUTOR_PG_TESTS=1 (where the
one-active-key index and the status CHECK are real).
"""

from __future__ import annotations

import base64
import hashlib
import inspect
import json
from datetime import datetime, timedelta, timezone

import pytest
from Crypto.PublicKey import ECC
from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.database as database
from app import cli
from app.core.logging_system import BrutorLogger
from app.database import Base
from app.database.models.brutor_token_key import BrutorTokenKey
from app.database.models.tenant import Tenant
from app.services import brutor_token_keys as keys
from app.services.config_manager import ConfigManager
from app.services.keyring.purpose import Purpose
from app.services.oauth.encryption_service import EncryptionService, key_id
from tests.core_repo import core_revision, core_source
from tests.admin_endpoint_harness import throwaway_pg_database


def _service() -> EncryptionService:
    return EncryptionService(config_manager=ConfigManager(validate=False))


def _decrypt(row: BrutorTokenKey) -> str:
    """The row's private key, opened as what it must be: a token signing
    key of exactly this row."""
    return _service().decrypt_for(
        Purpose.TOKEN_SIGNING_KEY, keys.private_key_context(row.tenant_id, row.kid), row.private_key_encrypted
    )


def _b64url_int(value: str) -> int:
    return int.from_bytes(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)), "big")


@pytest.fixture(scope="module")
def engine():
    for url in throwaway_pg_database("p2_s4_keys"):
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
def Factory(engine):
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    yield factory
    s = factory()
    try:
        s.query(BrutorTokenKey).delete()
        s.query(Tenant).delete()
        s.commit()
    finally:
        s.close()


def _tenants(Factory, *ids):
    s = Factory()
    try:
        for tenant_id in ids:
            s.add(Tenant(id=tenant_id, name=tenant_id, display_name=tenant_id,
                         primary_contact_email=f"admin@{tenant_id}.example", features={}, settings={}))
        s.commit()
    finally:
        s.close()


def _keys(Factory, tenant_id=None):
    s = Factory()
    try:
        query = s.query(BrutorTokenKey)
        if tenant_id:
            query = query.filter(BrutorTokenKey.tenant_id == tenant_id)
        rows = query.order_by(BrutorTokenKey.created_at, BrutorTokenKey.id).all()
        for row in rows:
            s.expunge(row)
        return rows
    finally:
        s.close()


class TestGeneration:
    def test_an_es256_key_whose_kid_is_its_jwk_thumbprint(self):
        generated = keys.generate_key()
        jwk = generated.public_jwk
        assert set(jwk) == {"kty", "crv", "x", "y", "kid", "alg", "use"}
        assert (jwk["kty"], jwk["crv"], jwk["alg"], jwk["use"]) == ("EC", "P-256", "ES256", "sig")
        # The JWK thumbprint: the required members, lexicographic, no whitespace.
        canonical = '{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' % (jwk["x"], jwk["y"])
        expected = base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).rstrip(b"=").decode()
        assert generated.kid == jwk["kid"] == expected
        assert len(generated.kid) == 43

    def test_the_private_key_is_pkcs8_and_matches_the_public_jwk(self):
        generated = keys.generate_key()
        assert generated.private_pem.startswith("-----BEGIN PRIVATE KEY-----")
        private = ECC.import_key(generated.private_pem)
        assert private.curve in ("NIST P-256", "p256", "P-256", "prime256v1", "secp256r1")
        assert int(private.pointQ.x) == _b64url_int(generated.public_jwk["x"])
        assert int(private.pointQ.y) == _b64url_int(generated.public_jwk["y"])

    def test_no_representation_shows_the_private_key(self):
        generated = keys.generate_key()
        assert "PRIVATE" not in repr(generated)
        row = BrutorTokenKey(tenant_id="t", kid=generated.kid, status="active", private_key_encrypted="secret-ct")
        assert "secret-ct" not in repr(row)

    def test_two_keys_differ(self):
        assert keys.generate_key().kid != keys.generate_key().kid

    def test_the_thumbprint_of_a_fixed_jwk(self):
        jwk = {"kty": "EC", "crv": "P-256", "x": "AAAA", "y": "BBBB", "kid": "ignored", "alg": "ES256"}
        digest = hashlib.sha256(json.dumps({"crv": "P-256", "kty": "EC", "x": "AAAA", "y": "BBBB"},
                                           separators=(",", ":")).encode()).digest()
        assert keys.jwk_thumbprint(jwk) == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


class TestSealedForItsRow:
    """The private key is sealed for the purpose `token-signing-key` and
    bound to its row (tenant and key id), as the gateway opens it
    (`signing_keys::private_key_context`): copied into another tenant's row
    or under another key id, or read as an ordinary stored secret, it does
    not open, so it never signs."""

    def test_the_context_is_the_gateways(self):
        assert keys.private_key_context("t1", "k1") == b"brutor_token_keys/2:t1/k1"
        assert keys.private_key_context("a/b", "c") != keys.private_key_context("a", "b/c")
        # The length is in bytes, as the gateway's `str::len`.
        assert keys.private_key_context("é", "k") == "brutor_token_keys/2:é/k".encode()
        rust = core_source("services", "token_service", "signing_keys.rs").read_text(encoding="utf-8")
        assert 'format!("brutor_token_keys/{}:{tenant_id}/{kid}", tenant_id.len())' in rust, core_revision()

    def test_the_key_opens_only_as_this_rows_signing_key(self, Factory):
        _tenants(Factory, "ten-a", "ten-b")
        s = Factory()
        try:
            keys.ensure_active_keys(s)
        finally:
            s.close()
        a, b = sorted(_keys(Factory), key=lambda r: r.tenant_id)
        assert "PRIVATE KEY" in _decrypt(a)
        service = _service()
        with pytest.raises(ValueError):
            from app.services.keyring.context import Row

            # As an ordinary stored secret of its row: another purpose.
            service.open_row(Row("brutor_token_keys", "private_key_encrypted", a.id, a.tenant_id),
                             a.private_key_encrypted)
        with pytest.raises(ValueError):  # another tenant's row
            service.decrypt_for(Purpose.TOKEN_SIGNING_KEY, keys.private_key_context("ten-b", a.kid),
                                a.private_key_encrypted)
        with pytest.raises(ValueError):  # under another key id
            service.decrypt_for(Purpose.TOKEN_SIGNING_KEY, keys.private_key_context("ten-a", b.kid),
                                a.private_key_encrypted)


class TestBootstrap:
    def test_every_tenant_without_an_active_key_gets_one_once(self, Factory):
        _tenants(Factory, "ten-a", "ten-b")
        s = Factory()
        try:
            assert keys.ensure_active_keys(s) == ["ten-a", "ten-b"]
            assert keys.ensure_active_keys(s) == []
        finally:
            s.close()
        rows = _keys(Factory)
        assert sorted((r.tenant_id, r.status, r.algorithm) for r in rows) == [
            ("ten-a", "active", "ES256"), ("ten-b", "active", "ES256"),
        ]
        for row in rows:
            assert row.public_jwk["kid"] == row.kid
            # Sealed with the keyring for its row: it opens to the PEM, and it is not the PEM.
            assert "PRIVATE KEY" not in row.private_key_encrypted
            assert row.private_key_encrypted.startswith("bk1.") and key_id(row.private_key_encrypted)
            pem = _decrypt(row)
            assert int(ECC.import_key(pem).pointQ.x) == _b64url_int(row.public_jwk["x"])

    def test_a_tenant_with_a_key_keeps_it(self, Factory):
        _tenants(Factory, "ten-a", "ten-b")
        s = Factory()
        try:
            assert keys.ensure_active_key(s, "ten-a") is True
            s.commit()
            first = _keys(Factory, "ten-a")[0].kid
            assert keys.ensure_active_keys(s) == ["ten-b"]
            assert keys.ensure_active_key(s, "ten-a") is False
        finally:
            s.close()
        assert [r.kid for r in _keys(Factory, "ten-a")] == [first]

    def test_the_start_bootstraps_after_the_seed(self, Factory, monkeypatch):
        source = inspect.getsource(database.init_database)
        assert source.index("seed_initial_data()") < source.index("_bootstrap_token_keys()")
        _tenants(Factory, "default")
        monkeypatch.setattr(database, "SessionLocal", Factory)
        database._bootstrap_token_keys()
        assert [r.status for r in _keys(Factory, "default")] == ["active"]

    def test_the_provisioning_step_gives_the_new_tenant_a_key(self, Factory):
        from types import SimpleNamespace

        _tenants(Factory, "new")
        s = Factory()
        try:
            context = SimpleNamespace(db=s, tenant=s.get(Tenant, "new"))
            keys.provision_token_signing_key(context)
            keys.provision_token_signing_key(context)
            s.commit()
        finally:
            s.close()
        assert [r.status for r in _keys(Factory, "new")] == ["active"]


class TestRotation:
    def test_the_active_key_retires_into_a_window_and_a_new_one_signs(self, Factory):
        _tenants(Factory, "ten-a", "ten-b")
        s = Factory()
        try:
            keys.ensure_active_keys(s)
            before = {r.tenant_id: r.kid for r in _keys(Factory)}
            now = datetime.now(timezone.utc)
            (result,) = keys.rotate(s, ["ten-a"], now=now)
        finally:
            s.close()
        rows = _keys(Factory, "ten-a")
        by_status = {r.status: r for r in rows}
        assert sorted(by_status) == ["active", "retiring"]
        assert by_status["retiring"].kid == before["ten-a"] == result.retiring_kid
        assert by_status["active"].kid == result.new_kid != before["ten-a"]
        retire_after = by_status["retiring"].retire_after
        if retire_after.tzinfo is None:
            retire_after = retire_after.replace(tzinfo=timezone.utc)
        assert retire_after == now + timedelta(minutes=20)
        # The other tenant is untouched.
        assert [(r.kid, r.status) for r in _keys(Factory, "ten-b")] == [(before["ten-b"], "active")]

    def test_a_retiring_key_past_its_window_is_retired_by_the_next_rotation(self, Factory):
        _tenants(Factory, "ten-a")
        s = Factory()
        try:
            keys.ensure_active_keys(s)
            start = datetime.now(timezone.utc)
            keys.rotate(s, ["ten-a"], now=start)
            (inside,) = keys.rotate(s, ["ten-a"], now=start + timedelta(minutes=19))
            assert inside.retired_kids == []
            (later,) = keys.rotate(s, ["ten-a"], now=start + timedelta(minutes=41))
        finally:
            s.close()
        statuses = sorted(r.status for r in _keys(Factory, "ten-a"))
        assert statuses == ["active", "retired", "retired", "retiring"]
        assert len(later.retired_kids) == 2
        assert all(r.retired_at is not None for r in _keys(Factory, "ten-a") if r.status == "retired")

    def test_one_active_key_per_tenant_at_every_moment(self, Factory):
        _tenants(Factory, "ten-a")
        s = Factory()
        try:
            keys.ensure_active_keys(s)
            for _ in range(3):
                keys.rotate(s, ["ten-a"])
        finally:
            s.close()
        assert [r.status for r in _keys(Factory, "ten-a")].count("active") == 1

    def test_the_database_refuses_a_second_active_key(self, Factory):
        _tenants(Factory, "ten-a")
        s = Factory()
        try:
            keys.ensure_active_keys(s)
            s.add(keys._new_row("ten-a", keys.default_seal(), datetime.now(timezone.utc)))
            with pytest.raises(IntegrityError):
                s.flush()
            s.rollback()
        finally:
            s.close()

    def test_a_tenant_with_no_key_gets_its_first(self, Factory):
        _tenants(Factory, "ten-a")
        s = Factory()
        try:
            (result,) = keys.rotate(s, ["ten-a"])
        finally:
            s.close()
        assert result.retiring_kid is None
        assert [r.status for r in _keys(Factory, "ten-a")] == ["active"]


class TestCommand:
    @pytest.fixture()
    def run(self, Factory, monkeypatch, capsys):
        monkeypatch.setattr(database, "SessionLocal", Factory)

        def run(*arguments):
            status = cli.rotate_token_keys(list(arguments))
            out = capsys.readouterr()
            return status, out.out, out.err

        return run

    def test_all_rotates_every_tenant_and_prints_key_ids_only(self, Factory, run):
        _tenants(Factory, "ten-a", "ten-b")
        s = Factory()
        try:
            keys.ensure_active_keys(s)
        finally:
            s.close()
        status, out, _err = run("--all")
        assert status == 0
        lines = out.splitlines()
        assert [line.split(": ")[0] for line in lines] == ["ten-a", "ten-b"]
        assert all(", retiring " in line for line in lines)
        assert "PRIVATE" not in out and "BEGIN" not in out
        for row in _keys(Factory):
            assert row.private_key_encrypted not in out

    def test_named_tenants_only(self, Factory, run):
        _tenants(Factory, "ten-a", "ten-b")
        status, out, _err = run("--tenant", "ten-b", "--tenant", "ten-b")
        assert status == 0
        assert out.count("ten-b: active ") == 1
        assert _keys(Factory, "ten-a") == []

    def test_an_unknown_tenant_rotates_nothing(self, Factory, run):
        _tenants(Factory, "ten-a")
        status, _out, err = run("--tenant", "ten-a", "--tenant", "nope")
        assert status == 1
        assert "nope" in err
        assert _keys(Factory) == []

    @pytest.mark.parametrize("arguments", [(), ("--all", "--tenant", "ten-a")])
    def test_one_of_tenant_or_all_is_required(self, run, arguments):
        with pytest.raises(SystemExit) as stopped:
            run(*arguments)
        assert stopped.value.code == 2

    def test_the_command_line_dispatches_it(self, monkeypatch):
        seen = []
        monkeypatch.setattr(cli, "require_environment", lambda: None)
        monkeypatch.setattr(cli, "rotate_token_keys", lambda arguments: seen.append(arguments) or 0)
        monkeypatch.setattr("sys.argv", ["main.py", "rotate-token-keys", "--all"])
        with pytest.raises(SystemExit) as stopped:
            cli.dispatch()
        assert stopped.value.code == 0
        assert seen == [["--all"]]
