# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The revision of an agent grant and of an argument policy.

* The schema: `revision int NOT NULL DEFAULT 1` with `CHECK (revision >= 1)`
  on both tables, from one revision that migrates no data.
* The models map it as `version_id_col`: a new row is revision 1, every
  write raises it by one, and of two writers that read the same revision
  only the first writes (on SQLite and, with BRUTOR_PG_TESTS=1, Postgres).
* Every write path of the admin API states the revision it was made
  against, and a stale one is refused with 409, code `stale_revision`, and writes
  nothing: update, group assignment, YAML import (an entry that states its
  revision). Create answers revision 1; export carries the revision.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
import yaml
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.orm.exc import StaleDataError
from sqlalchemy.pool import StaticPool

from app.api.v1.endpoints.admin.argument_policies import create_argument_policies_router
from app.core.logging_system import BrutorLogger
from app.database import Base
from app.database.models.agent_identity import AgentGrant, AgentIdentity
from app.database.models.argument_policy import ArgumentPolicy
from app.database.models.tenant import Tenant
from app.services import policy_revisions
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.test_agent_identity_endpoint import client  # noqa: F401  (the fixture)

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "pde_04_policy_revisions"
PREVIOUS = "pde_03_acs_attachments"
BASE = "/v1/admin/argument-policies"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_hook_coverage(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
        assert len(module.revision) <= 32

    def test_it_migrates_no_data(self):
        text = _revision_path().read_text()
        for verb in ("op.execute", "op.bulk_insert", "INSERT INTO", "UPDATE ", "DELETE FROM"):
            assert verb not in text, verb

    def test_its_check_is_the_models(self):
        module = _revision()
        assert module.CK_REVISION == policy_revisions.CK_REVISION
        assert module.TABLES == ("agent_grants", "argument_policies")
        for model, name in ((AgentGrant, "ck_agent_grants_revision"), (ArgumentPolicy, "ck_argument_policies_revision")):
            checks = {c.name: str(c.sqltext) for c in model.__table__.constraints if c.__class__.__name__ == "CheckConstraint"}
            assert checks[name] == policy_revisions.CK_REVISION

    def test_the_column_is_the_models_version_column(self):
        for model in (AgentGrant, ArgumentPolicy):
            column = model.__table__.c.revision
            assert not column.nullable
            assert str(column.server_default.arg) == "1"
            assert model.__mapper__.version_id_col is column

    def test_its_downgrade_drops_what_it_created(self):
        text = _revision_path().read_text()
        down = text[text.index("def downgrade"):]
        assert down.index("drop_constraint") < down.index("drop_column")


# ---------------------------------------------------------------------------
# The models: one more on every write; of two writers of one revision, one
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module", params=["sqlite", "postgres"])
def factory(request):
    if request.param == "postgres":
        gen = throwaway_pg_database("policy_revisions_model")
        url = next(gen)
        if url is None:
            pytest.skip("BRUTOR_PG_TESTS is not set")
        engine = create_engine(url, future=True)
    else:
        gen = None
        engine = create_engine(
            "sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool, future=True
        )
    tables = [Tenant.__table__, AgentIdentity.__table__, AgentGrant.__table__, ArgumentPolicy.__table__]
    from app.database.models.argument_policy import resource_group_argument_policies
    from app.database.models.resource_group import ResourceGroup

    if gen is None:
        Base.metadata.create_all(engine, tables=tables + [ResourceGroup.__table__, resource_group_argument_policies])
    else:
        # The whole schema: Postgres holds every foreign key the tables name.
        import app.database.models  # noqa: F401  (every table registered)

        Base.metadata.create_all(engine)
    Factory = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    s = Factory()
    s.add(Tenant(id="t1", name="t1", display_name="t1", primary_contact_email="t1@example.com", features={}, settings={}))
    s.flush()
    s.add(AgentIdentity(id="agent-1", tenant_id="t1", name="bot"))
    s.commit()
    s.close()
    yield Factory
    engine.dispose()
    if gen is not None:
        for _ in gen:
            pass


def _policy(pid: str) -> ArgumentPolicy:
    return ArgumentPolicy(
        id=pid, tenant_id="t1", name=pid, surface="mcp_input", target="srv/t", argument_key="*",
        analyzer="json", rules=[], severity="deny",
    )


def _grant(gid: str) -> AgentGrant:
    return AgentGrant(id=gid, tenant_id="t1", agent_id="agent-1", action_type="mcp_tool", target="*/*", effect="allow")


@pytest.mark.parametrize("make", [_policy, _grant], ids=["argument_policy", "agent_grant"])
class TestTheModels:
    def test_a_new_row_is_revision_one_and_each_write_adds_one(self, factory, make):
        s = factory()
        row = make(f"{make.__name__}-a")
        s.add(row)
        s.commit()
        assert row.revision == 1
        row.enabled = False
        s.commit()
        assert row.revision == 2
        row.enabled = False  # no net change: no write
        s.commit()
        assert row.revision == 2
        s.close()

    def test_of_two_writers_of_one_revision_only_the_first_writes(self, factory, make):
        rid = f"{make.__name__}-b"
        s = factory()
        s.add(make(rid))
        s.commit()
        s.close()
        model = type(make(rid))
        first, second = factory(), factory()
        a = first.get(model, rid)
        b = second.get(model, rid)
        a.enabled = False
        first.commit()
        b.target = "another"
        with pytest.raises(StaleDataError):
            second.commit()
        second.rollback()
        fresh = factory()
        row = fresh.get(model, rid)
        assert (row.revision, row.enabled) == (2, False)
        for x in (first, second, fresh):
            x.close()


# ---------------------------------------------------------------------------
# The admin API
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("policy_revisions_api"):
        harness = build_admin_harness(
            [create_argument_policies_router(BrutorLogger("test-policy-revisions"))], database_url=url
        )
        yield harness
        harness.close()


_n = {"i": 0}


def _create(h, **over) -> dict:
    _n["i"] += 1
    body = {
        "name": f"rev-{_n['i']}", "surface": "mcp_input", "target": "srv/transfer_funds",
        "argument_key": "query", "analyzer": "sql", "rules": [{"deny_if": "writes"}], **over,
    }
    r = h.client.post(BASE, json=body, headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    return r.json()


def _stored(h, pid: str) -> ArgumentPolicy:
    s = h.Factory()
    try:
        return s.get(ArgumentPolicy, pid)
    finally:
        s.close()


def _assert_stale(r, pid: str, expected: int, current: int):
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "stale_revision"
    assert (detail["kind"], detail["id"]) == ("argument_policy", pid)
    assert (detail["expected_revision"], detail["current_revision"]) == (expected, current)


class TestUpdate:
    def test_create_answers_revision_one(self, h):
        assert _create(h)["revision"] == 1

    def test_an_update_against_the_current_revision_is_saved_and_raises_it(self, h):
        p = _create(h)
        r = h.client.patch(f"{BASE}/{p['id']}", json={"enabled": False, "revision": 1}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert r.json()["revision"] == 2
        assert _stored(h, p["id"]).revision == 2

    def test_a_stale_update_is_refused_and_writes_nothing(self, h):
        p = _create(h)
        ok = h.client.patch(f"{BASE}/{p['id']}", json={"severity": "warn", "revision": 1}, headers=h.headers("t1"))
        assert ok.status_code == 200, ok.text
        r = h.client.patch(f"{BASE}/{p['id']}", json={"enabled": False, "revision": 1}, headers=h.headers("t1"))
        _assert_stale(r, p["id"], 1, 2)
        row = _stored(h, p["id"])
        assert (row.revision, row.enabled, row.severity) == (2, True, "warn")

    def test_an_update_must_state_its_revision(self, h):
        p = _create(h)
        r = h.client.patch(f"{BASE}/{p['id']}", json={"enabled": False}, headers=h.headers("t1"))
        assert r.status_code == 422, r.text
        assert _stored(h, p["id"]).enabled is True


class TestGroups:
    def test_a_group_assignment_raises_the_revision(self, h):
        p = _create(h)
        r = h.client.patch(f"{BASE}/{p['id']}/groups", json={"group_ids": [], "revision": 1}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert r.json()["revision"] == 2

    def test_a_stale_group_assignment_is_refused(self, h):
        p = _create(h)
        h.client.patch(f"{BASE}/{p['id']}", json={"enabled": False, "revision": 1}, headers=h.headers("t1"))
        r = h.client.patch(f"{BASE}/{p['id']}/groups", json={"group_ids": [], "revision": 1}, headers=h.headers("t1"))
        _assert_stale(r, p["id"], 1, 2)


def _import(h, policies: list):
    doc = yaml.safe_dump({"apiVersion": "brutor.ai/v1", "kind": "ArgumentPolicyList", "policies": policies})
    return h.client.post(
        f"{BASE}/import.yaml", content=doc, headers={**h.headers("t1"), "Content-Type": "application/x-yaml"}
    )


def _exported(h, name: str) -> dict:
    r = h.client.get(f"{BASE}/export.yaml", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    (entry,) = [p for p in yaml.safe_load(r.text)["policies"] if p["name"] == name]
    return entry


class TestImportAndExport:
    def test_the_export_carries_the_revision(self, h):
        p = _create(h)
        h.client.patch(f"{BASE}/{p['id']}", json={"enabled": False, "revision": 1}, headers=h.headers("t1"))
        assert _exported(h, p["name"])["revision"] == 2

    def test_an_import_that_changes_a_policy_raises_its_revision(self, h):
        p = _create(h)
        entry = {**_exported(h, p["name"]), "severity": "warn"}
        r = _import(h, [entry])
        assert r.status_code == 200, r.text
        assert r.json()["updated"] == [p["name"]]
        assert _stored(h, p["id"]).revision == 2

    def test_a_stale_import_is_refused_and_writes_nothing(self, h):
        p = _create(h)
        other = _create(h)
        exported = _exported(h, p["name"])
        h.client.patch(f"{BASE}/{p['id']}", json={"enabled": False, "revision": 1}, headers=h.headers("t1"))
        r = _import(h, [{**_exported(h, other["name"]), "severity": "warn"}, {**exported, "severity": "warn"}])
        assert r.status_code == 409, r.text
        assert r.json()["detail"]["code"] == "stale_revision"
        (conflict,) = r.json()["detail"]["conflicts"]
        assert (conflict["id"], conflict["expected_revision"], conflict["current_revision"]) == (p["id"], 1, 2)
        assert _stored(h, p["id"]).severity == "deny"
        assert _stored(h, other["id"]).severity == "deny", "nothing in the document was written"

    def test_an_unchanged_entry_is_not_checked(self, h):
        p = _create(h)
        exported = _exported(h, p["name"])
        h.client.patch(f"{BASE}/{p['id']}", json={"enabled": False, "revision": 1}, headers=h.headers("t1"))
        r = _import(h, [{**exported, "enabled": False}])
        assert r.status_code == 200, r.text
        assert r.json()["unchanged"] == [p["name"]]

    def test_an_entry_without_a_revision_applies_whatever_the_policys(self, h):
        p = _create(h)
        h.client.patch(f"{BASE}/{p['id']}", json={"enabled": False, "revision": 1}, headers=h.headers("t1"))
        entry = {k: v for k, v in _exported(h, p["name"]).items() if k != "revision"}
        r = _import(h, [{**entry, "severity": "warn"}])
        assert r.status_code == 200, r.text
        assert _stored(h, p["id"]).revision == 3

    def test_a_revision_that_is_not_a_positive_integer_is_refused(self, h):
        p = _create(h)
        r = _import(h, [{**_exported(h, p["name"]), "severity": "warn", "revision": "two"}])
        assert r.status_code == 400, r.text


class TestGrants:
    def test_a_new_grant_answers_revision_one(self, client):  # noqa: F811
        aid = client.post("/v1/admin/agent-identities", json={"name": "rev-bot"}).json()["id"]
        r = client.post(f"/v1/admin/agent-identities/{aid}/grants",
                        json={"action_type": "mcp_tool", "target": "*/*", "effect": "allow"})
        assert r.status_code == 201, r.text
        assert r.json()["revision"] == 1
        listed = client.get(f"/v1/admin/agent-identities/{aid}/grants").json()["grants"]
        assert [g["revision"] for g in listed] == [1]

