# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The actions an AI System's run policies name, kept on Postgres.

A step of a named action is written to the database before it acts, from
the moment its pattern is named, so `named_at` is what a rebuilt history is
judged against. Pinned here on a fresh Postgres database:

* a policy write and its named patterns commit together, or neither does;
* a new pattern is timed by the database clock of the writing transaction;
* a pattern that stays named keeps its time; one no policy names any more is
  removed, and named again gets a new time;
* every pattern a policy references is named: its `applies_to` (a glob as
  written), its `event` action and its `invalidated_by` action, whether the
  policy is enabled or not and in either mode;
* one system's patterns are never another's.
"""

from __future__ import annotations

import os

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)

VERIFY = "mcp:bureau/verify_identity"
REPORT = "mcp:bureau/get_report"
UPDATE = "mcp:crm/update_applicant"
REQUIRES = {
    "id": "report-after-kyc",
    "kind": "requires",
    "applies_to": {"action": REPORT},
    "event": {"action": VERIFY, "phase": "response"},
    "invalidated_by": {"action": UPDATE, "phase": "response"},
    "effect": "deny",
}
FORBID = {
    "id": "no-export-after-report",
    "kind": "forbids_after",
    "applies_to": {"action": "mcp:crm/export_*"},
    "event": {"action": REPORT, "phase": "response"},
    "effect": "deny",
    "mode": "enforce",
}


@pytest.fixture(scope="module")
def factory():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.database import Base
    import app.database.models  # noqa: F401
    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("named_actions"):
        engine = create_engine(url, future=True)
        Base.metadata.create_all(engine)
        with engine.begin() as c:
            from sqlalchemy import text

            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, "
                "is_trial, suspended, features, settings) VALUES ('t1','t1','T1','a@t1.example',true,false,false,"
                "false,'{}','{}')"
            ))
            for sid in ("sys-a", "sys-b", "sys-c", "sys-d"):
                c.execute(text(
                    "INSERT INTO resource_groups (id, tenant_id, name, hierarchy_level, inherit_from_parent, "
                    "is_active, is_system, group_type, lifecycle_stage) "
                    "VALUES (:id,'t1',:id,0,true,true,false,'AI_SYSTEM','proposed')"
                ), {"id": sid})
        yield sessionmaker(bind=engine, future=True)
        engine.dispose()


def _named(factory, sid):
    from app.database.models.run_policy_named_action import RunPolicyNamedAction

    with factory() as s:
        return {r.pattern: r.named_at for r in s.query(RunPolicyNamedAction).filter_by(tenant_id="t1", group_id=sid)}


def test_every_referenced_pattern_is_named_at_the_transactions_time(factory):
    from sqlalchemy import text

    from app.services.run_policies import create_policy

    with factory() as s:
        create_policy(s, "t1", "sys-a", dict(REQUIRES), enabled=False)
        now = s.execute(text("SELECT now()")).scalar()
        s.commit()
    named = _named(factory, "sys-a")
    assert set(named) == {REPORT, VERIFY, UPDATE}
    assert set(named.values()) == {now}


def test_a_policy_and_its_patterns_commit_together(factory):
    from app.services.run_policies import create_policy

    with factory() as s:
        create_policy(s, "t1", "sys-b", dict(FORBID))
        s.rollback()
    assert _named(factory, "sys-b") == {}


def test_a_pattern_keeps_its_time_while_named_and_gets_a_new_one_when_named_again(factory):
    from app.services.run_policies import create_policy, delete_policy, update_policy

    with factory() as s:
        create_policy(s, "t1", "sys-c", dict(FORBID))
        s.commit()
    first = _named(factory, "sys-c")
    assert set(first) == {REPORT, "mcp:crm/export_*"}

    with factory() as s:
        update_policy(s, "t1", "sys-c", FORBID["id"], {**FORBID, "applies_to": {"action": "mcp:crm/import_*"}},
                      enabled=True)
        s.commit()
    second = _named(factory, "sys-c")
    assert second[REPORT] == first[REPORT]
    assert "mcp:crm/export_*" not in second and second["mcp:crm/import_*"] > first[REPORT]

    with factory() as s:
        update_policy(s, "t1", "sys-c", FORBID["id"], dict(FORBID), enabled=True)
        s.commit()
    third = _named(factory, "sys-c")
    assert third["mcp:crm/export_*"] > first["mcp:crm/export_*"]

    with factory() as s:
        delete_policy(s, "t1", "sys-c", FORBID["id"])
        s.commit()
    assert _named(factory, "sys-c") == {}


def test_one_systems_patterns_are_its_own(factory):
    from app.services.run_policies import create_policy, delete_policy

    with factory() as s:
        create_policy(s, "t1", "sys-d", dict(FORBID))
        s.commit()
    with factory() as s:
        delete_policy(s, "t1", "sys-a", REQUIRES["id"])
        s.commit()
    assert set(_named(factory, "sys-d")) == {REPORT, "mcp:crm/export_*"}
    assert _named(factory, "sys-a") == {}
