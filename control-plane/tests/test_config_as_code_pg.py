# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What configuration as code does that only PostgreSQL shows.

* Two applies of one stack serialize on the stack's advisory lock
  (`pg_advisory_xact_lock`): the second waits for the first to commit, then
  plans against what it wrote. An apply of another stack does not wait.
* An apply locks the rows it plans (`SELECT ... FOR UPDATE`): a console
  write holding a row makes the apply wait, and a write that lands between a
  saved plan and its apply makes the plan stale.
* The installed schema has `config_ownership` with its checks (the stack's
  grammar, the channels) and the natural key of semantic policies.

    BRUTOR_PG_TESTS=1 BRUTOR_PG_TEST_URL=postgresql://USER:PASSWORD@HOST:PORT/postgres pytest tests/test_config_as_code_pg.py

The rest of the API (`test_config_as_code_api.py`) runs on Postgres too in
such a run.
"""

from __future__ import annotations

import os
import threading
import time

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError

from app.api.v1.endpoints.admin.argument_policies import create_argument_policies_router
from app.api.v1.endpoints.admin.config import create_config_router
from app.core.logging_system import BrutorLogger
from app.database.models.mcp_server import MCPServer
from app.services.config_as_code import engine
from tests.admin_endpoint_harness import build_admin_harness, throwaway_installed_pg_database, throwaway_pg_database

pytestmark = pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs PostgreSQL (BRUTOR_PG_TESTS=1)")

BASE = "/v1/admin/config"


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("config-as-code-pg")
    for url in throwaway_pg_database("config_as_code_pg"):
        harness = build_admin_harness([create_config_router(log), create_argument_policies_router(log)], database_url=url)
        harness.url = url
        # The MCP server the policies name, by its name.
        harness.seed(lambda s: s.add(MCPServer(id="mcp-crm-t1", tenant_id="t1", name="crm", base_url="https://crm.example.com")))
        yield harness
        harness.close()


def _doc(name: str, **spec) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": "ArgumentPolicy", "metadata": {"name": name},
            "spec": {"surface": "mcp_input", "target": "crm/query", "argumentKey": "sql", "analyzer": "sql",
                     "rules": [{"denyIf": "writes"}], **spec}}


def _apply_in_thread(h, docs, stack, out: dict, **extra):
    def run():
        out["response"] = h.client.post(f"{BASE}/apply", json={"documents": docs, "stack": stack, **extra},
                                        headers=h.headers("t1"))

    thread = threading.Thread(target=run)
    thread.start()
    return thread


def test_two_applies_of_one_stack_serialize_on_the_advisory_lock(h):
    h.headers("t1")  # sign in before the lock is held
    holder = create_engine(h.url).connect()
    tx = holder.begin()
    holder.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": engine._lock_key("t1", "serial")})
    out: dict = {}
    thread = _apply_in_thread(h, [_doc("serial-a")], "serial", out)
    time.sleep(1.0)
    assert "response" not in out, "the apply did not wait for the stack's lock"
    tx.commit()
    holder.close()
    thread.join(timeout=30)
    assert out["response"].status_code == 200, out["response"].text


def test_an_apply_of_another_stack_does_not_wait(h):
    h.headers("t1")
    holder = create_engine(h.url).connect()
    tx = holder.begin()
    holder.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": engine._lock_key("t1", "held")})
    try:
        out: dict = {}
        thread = _apply_in_thread(h, [_doc("free-a")], "free", out)
        thread.join(timeout=15)
        assert out["response"].status_code == 200, out["response"].text
    finally:
        tx.rollback()
        holder.close()


def test_concurrent_applies_of_one_stack_leave_one_state(h):
    h.headers("t1")
    outs = [{}, {}]
    threads = [_apply_in_thread(h, [_doc("race-a", severity=s)], "race", out)
               for out, s in zip(outs, ("deny", "warn"))]
    for t in threads:
        t.join(timeout=30)
    assert sorted(o["response"].status_code for o in outs) == [200, 200]
    with h.Factory() as s:
        n = s.execute(text("SELECT count(*) FROM config_ownership WHERE stack = 'race'")).scalar()
        assert n == 1
        rows = s.execute(text("SELECT count(*) FROM argument_policies WHERE name = 'race-a'")).scalar()
        assert rows == 1


def test_a_console_write_holding_the_row_makes_the_apply_wait(h):
    assert h.client.post(f"{BASE}/apply", json={"documents": [_doc("held-row")], "stack": "rows"},
                         headers=h.headers("t1")).status_code == 200
    console = create_engine(h.url).connect()
    tx = console.begin()
    console.execute(text("SELECT id FROM argument_policies WHERE name = 'held-row' FOR UPDATE"))
    out: dict = {}
    thread = _apply_in_thread(h, [_doc("held-row", severity="warn")], "rows", out)
    time.sleep(1.0)
    assert "response" not in out, "the apply did not lock the row it planned"
    console.execute(text("UPDATE argument_policies SET enabled = false, revision = revision + 1 WHERE name = 'held-row'"))
    tx.commit()
    console.close()
    thread.join(timeout=30)
    assert out["response"].status_code == 200, out["response"].text
    with h.Factory() as s:
        enabled, severity = s.execute(text("SELECT enabled, severity FROM argument_policies WHERE name = 'held-row'")).one()
    # The apply planned again under the lock, after the console's write: the documents win, whole.
    assert (enabled, severity) == (True, "warn")


@pytest.fixture(scope="module")
def installed():
    for url in throwaway_installed_pg_database("config_as_code_schema"):
        eng = create_engine(url)
        yield eng
        eng.dispose()


def test_the_installed_schema_holds_the_ownership_checks(installed):
    with installed.connect() as c:
        c.execute(text("INSERT INTO tenants (id, name, display_name, organization_name, primary_contact_email, "
                       "is_active, is_default, is_trial, suspended, billing_plan, features, settings) VALUES "
                       "('tq', 'tq', 'TQ', 'TQ', 'a@tq.example', true, false, false, false, 'self_hosted', '{}', '{}')"))
        row = ("INSERT INTO config_ownership (id, tenant_id, kind, resource_id, name, stack, applied_digest, "
               "plan_digest, applied_by, channel) VALUES (:id, 'tq', 'ArgumentPolicy', :rid, 'n', :stack, 'sha256:x', "
               "'sha256:y', 'admin', :channel)")
        c.execute(text(row), {"id": "o1", "rid": "r1", "stack": "lending", "channel": "cli"})
        for stack, channel in (("Bad_Stack", "cli"), ("-x", "cli"), ("ok", "carrier-pigeon")):
            with pytest.raises(IntegrityError):
                with c.begin_nested():
                    c.execute(text(row), {"id": f"o-{stack}-{channel}", "rid": f"r-{stack}", "stack": stack, "channel": channel})
        with pytest.raises(IntegrityError):
            with c.begin_nested():
                c.execute(text(row), {"id": "o2", "rid": "r1", "stack": "other", "channel": "cli"})
        c.execute(text("INSERT INTO semantic_policies (id, tenant_id, name, constraint_text) VALUES ('s1', 'tq', 'p', 'x')"))
        with pytest.raises(IntegrityError):
            with c.begin_nested():
                c.execute(text("INSERT INTO semantic_policies (id, tenant_id, name, constraint_text) VALUES ('s2', 'tq', 'p', 'y')"))
        c.rollback()
