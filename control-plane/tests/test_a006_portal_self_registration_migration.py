# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The schema of Portal self-registration, and the password bound it relies on.

* `tenants.portal_self_registration` is `off` unless an administrator
  changes it, and holds one of four values; `verified_domain` needs a domain.
* `portal_signup_tokens` stores a digest, never a token; an invitation names
  who sent it; one invitation is open per address.
* `portal_email_outbox` holds a sealed link only for a link message, and only
  until it is sent or given up.
* A username and an e-mail address are unique per tenant without regard to
  case, as unique indexes (the database refuses the duplicate, so two
  concurrent inserts cannot both succeed); the case-sensitive constraints
  they replace are gone.
* A password longer than bcrypt reads (72 bytes) is refused where a password
  is set and never matches at sign-in.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and the
models build the same schema; the Postgres-gated class here applies the
revision and its downgrade on a fresh database and probes each rule with rows
it must refuse.
"""

from __future__ import annotations

import importlib.util
import os
import re
from pathlib import Path

import bcrypt
import pytest
from sqlalchemy import CheckConstraint, Index

from app.core.password_rule import (
    MAX_PASSWORD_BYTES,
    PasswordRefused,
    check_password,
    password_matches,
)
from app.database.models.end_user import EndUser
from app.database.models.portal_registration import PortalEmailOutbox, PortalSignupToken
from app.database.models.tenant import Tenant

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a006_portal_self_registration"


def _revision():
    found = sorted(VERSIONS.glob(f"*_0000_{REVISION}.py"))
    assert len(found) == 1, found
    spec = importlib.util.spec_from_file_location(REVISION, found[0])
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, found[0].read_text()


def _check(table, name: str) -> str:
    found = [c for c in table.constraints if c.name == name and isinstance(c, CheckConstraint)]
    assert len(found) == 1, f"{table.name} has no check {name}"
    return re.sub(r"\s+", " ", str(found[0].sqltext))


def _index(table, name: str) -> Index:
    found = [i for i in table.indexes if i.name == name]
    assert len(found) == 1, f"{table.name} has no index {name}"
    return found[0]


class TestRevision:
    def test_it_follows_the_identity_presets(self):
        rev, _ = _revision()
        assert rev.revision == REVISION
        assert rev.down_revision == "a005_agent_identity_tombstones"
        assert len(rev.revision) <= 32

    def test_it_migrates_no_data(self):
        _, source = _revision()
        up = source.split("def downgrade", 1)[0]
        for verb in ("UPDATE ", "INSERT ", "DELETE "):
            assert verb not in up.upper().replace("ON DELETE", ""), verb

    def test_everything_it_creates_its_downgrade_removes(self):
        _, source = _revision()
        up, down = source.split("def downgrade", 1)
        for name in (
            "portal_self_registration",
            "portal_registration_domains",
            "ck_tenants_portal_self_registration",
            "ck_tenants_portal_registration_domains",
            "uq_end_users_tenant_username_ci",
            "uq_end_users_tenant_email_ci",
            "portal_signup_tokens",
            "uq_portal_signup_tokens_sha256",
            "uq_portal_signup_tokens_open_invite",
            "portal_email_outbox",
            "ix_portal_email_outbox_pending",
        ):
            assert name in up and name in down, name


class TestModels:
    def test_the_setting_is_off_by_default_and_one_of_four(self):
        column = Tenant.__table__.c["portal_self_registration"]
        assert not column.nullable
        assert column.server_default.arg == "off"
        assert "'off', 'invite', 'verified_domain', 'open'" in _check(
            Tenant.__table__, "ck_tenants_portal_self_registration"
        )
        domains = _check(Tenant.__table__, "ck_tenants_portal_registration_domains")
        assert "jsonb_array_length(portal_registration_domains) > 0" in domains

    def test_usernames_and_addresses_are_unique_without_regard_to_case(self):
        table = EndUser.__table__
        username = _index(table, "uq_end_users_tenant_username_ci")
        email = _index(table, "uq_end_users_tenant_email_ci")
        assert username.unique and email.unique
        assert [str(e) for e in username.expressions] == ["end_users.tenant_id", "lower(username)"]
        assert [str(e) for e in email.expressions] == ["end_users.tenant_id", "lower(email)"]
        names = {c.name for c in table.constraints}
        assert "uix_end_users_tenant_username" not in names
        assert "uix_end_users_tenant_email" not in names

    def test_a_token_is_stored_as_its_digest(self):
        table = PortalSignupToken.__table__
        assert "token" not in table.c and "token_sha256" in table.c
        assert _index(table, "uq_portal_signup_tokens_sha256").unique
        assert "invited_by IS NOT NULL" in _check(table, "ck_portal_signup_tokens_invited_by")
        open_invite = _index(table, "uq_portal_signup_tokens_open_invite")
        assert open_invite.unique
        assert [str(e) for e in open_invite.expressions] == ["portal_signup_tokens.tenant_id", "lower(email)"]
        where = str(open_invite.dialect_options["postgresql"]["where"])
        assert "consumed_at IS NULL" in where and "revoked_at IS NULL" in where

    def test_only_an_invitation_grants_groups(self):
        table = PortalSignupToken.__table__
        assert not table.c["grants"].nullable
        check = _check(table, "ck_portal_signup_tokens_grants")
        assert "purpose = 'invite' OR jsonb_array_length(grants) = 0" in check

    def test_the_outbox_keeps_a_sealed_link_only_until_it_is_sent(self):
        table = PortalEmailOutbox.__table__
        assert "sent_at IS NULL AND failed_at IS NULL" in _check(table, "ck_portal_email_outbox_token_cleared")
        assert "sealed_token IS NULL" in _check(table, "ck_portal_email_outbox_token_only_for_links")


class TestPasswordBound:
    def test_a_password_longer_than_bcrypt_reads_is_refused_where_it_is_set(self):
        assert check_password("p" * MAX_PASSWORD_BYTES) == "p" * MAX_PASSWORD_BYTES
        with pytest.raises(PasswordRefused) as refused:
            check_password("p" * (MAX_PASSWORD_BYTES + 1))
        assert "p" * 10 not in str(refused.value), "the refusal never holds the password"
        # Bytes, not characters: 37 two-byte letters are 74 bytes.
        with pytest.raises(PasswordRefused):
            check_password("é" * 37)

    def test_the_stored_password_followed_by_anything_does_not_match(self):
        stored = "s" * MAX_PASSWORD_BYTES
        password_hash = bcrypt.hashpw(stored.encode(), bcrypt.gensalt(rounds=4)).decode()
        assert password_matches(stored, password_hash)
        assert not password_matches(stored + "anything", password_hash)
        assert not password_matches("wrong", password_hash)
        assert not password_matches(stored, "not a hash")

    def test_every_sign_in_compares_through_the_bound(self):
        root = Path(__file__).resolve().parents[1]
        offenders = []
        for path in (root / "app").rglob("*.py"):
            text = path.read_text()
            for n, line in enumerate(text.splitlines(), 1):
                if "bcrypt.checkpw(" in line and "password" in line.lower():
                    offenders.append(f"{path.relative_to(root)}:{n}")
        # The one allowed: the bound itself, and the constant-time placeholder
        # of a refused sign-in (which compares against no account).
        allowed = {"app/core/password_rule.py", "app/core/admin_user/lockout.py"}
        assert [o for o in offenders if o.split(":")[0] not in allowed] == []


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("portal_self_registration"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]
        for target in ("head", "a005_agent_identity_tombstones", "head"):
            verb = "downgrade" if target != "head" else "upgrade"
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", verb, target],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]
        engine = create_engine(url, future=True)
        yield engine
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def _refused(self, engine, sql: str, **params) -> bool:
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            try:
                c.execute(text(sql), params)
            except IntegrityError:
                tx.rollback()
                return True
            tx.rollback()
            return False

    def test_the_rules_hold_in_the_database(self, engine):
        from sqlalchemy import text

        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, "
                "is_trial, suspended, features, settings) VALUES ('t1','t1','T1','a@t1.example',true,false,"
                "false,false,'{}','{}')"
            ))
            assert c.execute(text("SELECT portal_self_registration FROM tenants")).scalar() == "off"
            c.execute(text(
                "INSERT INTO end_users (tenant_id, username, email, password_hash, is_verified, is_active, "
                "totp_enabled) VALUES ('t1', 'Alice', 'Alice@Example.com', 'x', true, true, false)"
            ))
        assert self._refused(engine, "UPDATE tenants SET portal_self_registration = 'everyone'")
        assert self._refused(engine, "UPDATE tenants SET portal_self_registration = 'verified_domain'")
        assert not self._refused(
            engine,
            "UPDATE tenants SET portal_self_registration = 'verified_domain', "
            "portal_registration_domains = '[\"corp.example\"]'",
        )
        for username, email in (("alice", "other@example.com"), ("bob", "ALICE@example.COM")):
            assert self._refused(
                engine,
                "INSERT INTO end_users (tenant_id, username, email, password_hash, is_verified, is_active, "
                "totp_enabled) VALUES ('t1', :u, :e, 'x', true, true, false)",
                u=username, e=email,
            ), (username, email)
        token = (
            "INSERT INTO portal_signup_tokens (id, tenant_id, purpose, token_sha256, email, invited_by, "
            "expires_at) VALUES (:id, 't1', :p, :h, :e, :by, now() + interval '1 hour')"
        )
        assert self._refused(engine, token, id="a", p="invite", h="0" * 64, e="x@example.com", by=None)
        assert self._refused(engine, token, id="a", p="verify_email", h="not-a-digest", e="x@example.com", by=None)
        with engine.begin() as c:
            c.execute(text(token), dict(id="i1", p="invite", h="1" * 64, e="x@example.com", by="admin"))
        assert self._refused(engine, token, id="i2", p="invite", h="2" * 64, e="x@example.com", by="admin")
        # A mailed link grants nothing.
        assert self._refused(
            engine,
            "INSERT INTO portal_signup_tokens (id, tenant_id, purpose, token_sha256, email, expires_at, grants) "
            "VALUES ('g1', 't1', 'verify_email', :h, 'g@example.com', now() + interval '1 hour', "
            "'[{\"group_id\": \"x\", \"role\": \"member\"}]')",
            h="4" * 64,
        )
        # One open invitation per address, whatever its case.
        assert self._refused(engine, token, id="i3", p="invite", h="3" * 64, e="X@EXAMPLE.com", by="admin")
        assert self._refused(
            engine,
            "INSERT INTO portal_email_outbox (id, tenant_id, kind, to_email, sealed_token) "
            "VALUES ('o1', 't1', 'account_exists', 'x@example.com', 'sealed')",
        )
        assert self._refused(
            engine,
            "INSERT INTO portal_email_outbox (id, tenant_id, kind, to_email, sealed_token, token_expires_at, "
            "sent_at) VALUES ('o2', 't1', 'verify_email', 'x@example.com', 'sealed', now(), now())",
        )
