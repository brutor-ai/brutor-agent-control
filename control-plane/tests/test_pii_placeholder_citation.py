# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A stored body that keeps a keyed PII placeholder cites its key version.

The gateway replaces redacted personal data with
`[REDACTED-<CAT>:<kid>:<mac>]`, a MAC under the tenant's `pii-placeholder`
key of version `<kid>`; its writer records the versions a stored row's
bodies name in `proxy_logs.pii_placeholder_kids`. The placeholders stay
matchable only under that version, so a version is not retired while a
row cites it: the citation is registered with the keyring's retirement
check (`keyring/citations.py`), and counts exactly the rows naming it.
"""

from __future__ import annotations

import os

import pytest
from sqlalchemy import create_engine, text

from app.services.keyring import citations
from app.services.keyring.purpose import Purpose
from tests.admin_endpoint_harness import throwaway_pg_database


def test_the_proxy_log_citation_is_registered_for_the_placeholder_purpose():
    found = {c.name: c for c in citations.registered()}
    c = found["proxy-log-pii-placeholders"]
    assert c.purpose is Purpose.PII_PLACEHOLDER
    assert "pii_placeholder_kids" in c.count_sql and ":kid" in c.count_sql


@pytest.fixture(scope="module")
def engine():
    if os.environ.get("BRUTOR_PG_TESTS") != "1":
        pytest.skip("needs PostgreSQL (BRUTOR_PG_TESTS=1)")
    for url in throwaway_pg_database("fxb_guard_citation"):
        e = create_engine(url, future=True)
        from app.database import Base
        import app.database.models  # noqa: F401

        Base.metadata.create_all(e)
        yield e
        e.dispose()


def _log(c, row_id, kids):
    c.execute(text(
        "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
        "is_default, is_trial, suspended, features, settings) VALUES ('t1', 't1', 't1', "
        "'t1@example.invalid', true, false, false, false, '{}', '{}') ON CONFLICT DO NOTHING"
    ))
    # Every other required column with a value of its type.
    required = c.execute(text(
        "SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'proxy_logs' "
        "AND is_nullable = 'NO' AND column_default IS NULL AND column_name NOT IN "
        "('id', 'tenant_id', 'timestamp', 'proxy_type')"
    )).all()
    dummy = {"character varying": "'x'", "text": "'x'", "integer": "0", "bigint": "0", "boolean": "false",
             "double precision": "0", "numeric": "0", "jsonb": "'{}'::jsonb", "json": "'{}'::json",
             "timestamp with time zone": "now()"}
    names = "".join(f", {n}" for n, _ in required)
    values = "".join(f", {dummy[t]}" for _, t in required)
    c.execute(
        text(
            f"INSERT INTO proxy_logs (id, tenant_id, timestamp, proxy_type, pii_placeholder_kids{names}) "
            f"VALUES (:id, 't1', now(), 'llm', CAST(:kids AS jsonb){values})"
        ),
        {"id": row_id, "kids": kids},
    )


def test_rows_naming_a_version_are_counted_and_others_are_not(engine):
    with engine.begin() as c:
        _log(c, "pl-1", '["kr-aaaaaaaaaaaa"]')
        _log(c, "pl-2", '["kr-bbbbbbbbbbbb", "kr-aaaaaaaaaaaa"]')
        _log(c, "pl-3", None)
    assert citations.count(engine, "kr-aaaaaaaaaaaa") == {"proxy-log-pii-placeholders": 2}
    assert citations.count(engine, "kr-bbbbbbbbbbbb") == {"proxy-log-pii-placeholders": 1}
    assert citations.count(engine, "kr-cccccccccccc") == {}
