# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The revision of a guardrail configuration.

* The schema: `guardrail_configs.revision int NOT NULL DEFAULT 1` with
  `CHECK (revision >= 1)`, from one revision that migrates no data and joins
  the two heads before it.
* The model maps it as `version_id_col`: a new row is revision 1, every write
  raises it by one, and of two writers that read the same revision only the
  first writes.
* Every write path of the admin API states the revision it was made against;
  without one it is refused (422 `revision_required`), and a stale one is
  refused with 409 `stale_revision` and writes nothing: PATCH /config, PATCH
  /configs/{id}, PATCH /configs/{id}/groups, the recommended-defaults apply.
  Making another configuration the default raises the revision of the one
  that stops being the default. Create answers revision 1.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.orm.exc import StaleDataError
from sqlalchemy.pool import StaticPool

from app.api.v1.endpoints.admin.guardrails import create_guardrails_router
from app.core.logging_system import BrutorLogger
from app.database import Base
from app.database.models.guardrail_config import GuardrailConfig, resource_group_guardrails
from app.database.models.resource_group import ResourceGroup
from app.database.models.tenant import Tenant
from app.services import policy_revisions
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.guardrail_payloads import surfaces

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "pde_05_guardrail_revisions"
PREVIOUS = "pde_04_policy_revisions"
BASE = "/v1/admin/guardrails"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_policy_revisions_in_the_one_chain(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
        assert len(module.revision) <= 32

    def test_it_migrates_no_data(self):
        text = _revision_path().read_text()
        for verb in ("op.execute", "op.bulk_insert", "INSERT INTO", "UPDATE ", "DELETE FROM"):
            assert verb not in text, verb

    def test_its_check_is_the_models(self):
        assert _revision().CK_REVISION == policy_revisions.CK_REVISION
        checks = {
            c.name: str(c.sqltext)
            for c in GuardrailConfig.__table__.constraints
            if c.__class__.__name__ == "CheckConstraint"
        }
        assert checks["ck_guardrail_configs_revision"] == policy_revisions.CK_REVISION

    def test_the_column_is_the_models_version_column(self):
        column = GuardrailConfig.__table__.c.revision
        assert not column.nullable
        assert str(column.server_default.arg) == "1"
        assert GuardrailConfig.__mapper__.version_id_col is column

    def test_its_downgrade_drops_what_it_created(self):
        text = _revision_path().read_text()
        down = text[text.index("def downgrade"):]
        assert down.index("drop_constraint") < down.index("drop_column")

    def test_nothing_else_follows_the_revision_before_it(self):
        children = [
            path.name for path in VERSIONS.glob("*.py")
            if f'"{PREVIOUS}"' in path.read_text().split("down_revision", 1)[-1].split("\n", 1)[0]
        ]
        assert children == [_revision_path().name]


# ---------------------------------------------------------------------------
# The model
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module", params=["sqlite", "postgres"])
def factory(request):
    if request.param == "postgres":
        gen = throwaway_pg_database("guardrail_revisions_model")
        url = next(gen)
        if url is None:
            pytest.skip("BRUTOR_PG_TESTS is not set")
        engine = create_engine(url, future=True)
        import app.database.models  # noqa: F401  (every table registered)

        Base.metadata.create_all(engine)
    else:
        gen = None
        engine = create_engine(
            "sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool, future=True
        )
        Base.metadata.create_all(
            engine,
            tables=[Tenant.__table__, ResourceGroup.__table__, GuardrailConfig.__table__, resource_group_guardrails],
        )
    Factory = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    s = Factory()
    s.add(Tenant(id="t1", name="t1", display_name="t1", primary_contact_email="t1@example.com", features={}, settings={}))
    s.commit()
    s.close()
    yield Factory
    engine.dispose()
    if gen is not None:
        for _ in gen:
            pass


class TestModel:
    def test_one_more_on_every_write(self, factory):
        s = factory()
        row = GuardrailConfig(id="gc-model-1", tenant_id="t1", name="model-1")
        s.add(row)
        s.commit()
        assert row.revision == 1
        row.pii_action = "block"
        s.commit()
        assert row.revision == 2
        s.close()

    def test_of_two_writers_of_one_revision_only_the_first_writes(self, factory):
        s = factory()
        s.add(GuardrailConfig(id="gc-model-2", tenant_id="t1", name="model-2"))
        s.commit()
        s.close()
        a, b = factory(), factory()
        ra, rb = a.get(GuardrailConfig, "gc-model-2"), b.get(GuardrailConfig, "gc-model-2")
        ra.pii_action = "block"
        a.commit()
        rb.pii_action = "warn"
        with pytest.raises(StaleDataError):
            b.commit()
        b.rollback()
        c = factory()
        got = c.get(GuardrailConfig, "gc-model-2")
        assert (got.pii_action, got.revision) == ("block", 2)
        for x in (a, b, c):
            x.close()


# ---------------------------------------------------------------------------
# The admin API
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("guardrail_revisions_api"):
        harness = build_admin_harness(
            [create_guardrails_router(
                BrutorLogger("test-guardrail-revisions"),
                encryption_service=None,
            )], database_url=url
        )
        yield harness
        harness.close()


_n = {"i": 0}


def _create(h, **over) -> dict:
    _n["i"] += 1
    body = {"name": f"rev-{_n['i']}", "surfaces": surfaces(), **over}
    r = h.client.post(f"{BASE}/configs", json=body, headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    return r.json()["config"]


def _stored(h, cid: str) -> GuardrailConfig:
    s = h.Factory()
    try:
        return s.get(GuardrailConfig, cid)
    finally:
        s.close()


def _assert_stale(r, cid: str, expected: int, current: int):
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "stale_revision"
    assert (detail["kind"], detail["id"]) == ("guardrail_config", cid)
    assert (detail["expected_revision"], detail["current_revision"]) == (expected, current)


def _patch(h, cid: str, **body):
    return h.client.patch(f"{BASE}/configs/{cid}", json=body, headers=h.headers("t1"))


class TestUpdateById:
    def test_create_answers_revision_one(self, h):
        assert _create(h)["revision"] == 1

    def test_an_update_against_the_current_revision_is_saved_and_raises_it(self, h):
        c = _create(h)
        r = _patch(h, c["id"], revision=1, description="one")
        assert r.status_code == 200, r.text
        assert r.json()["config"]["revision"] == 2
        assert _stored(h, c["id"]).revision == 2

    def test_a_save_that_changes_nothing_still_raises_it(self, h):
        c = _create(h)
        r = _patch(h, c["id"], revision=1)
        assert r.status_code == 200, r.text
        assert r.json()["config"]["revision"] == 2

    def test_a_stale_update_is_refused_and_writes_nothing(self, h):
        c = _create(h)
        assert _patch(h, c["id"], revision=1, description="first").status_code == 200
        _assert_stale(_patch(h, c["id"], revision=1, description="second"), c["id"], 1, 2)
        stored = _stored(h, c["id"])
        assert (stored.description, stored.revision) == ("first", 2)

    def test_an_update_without_a_revision_is_refused(self, h):
        c = _create(h)
        r = _patch(h, c["id"], description="x")
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["code"] == "revision_required"
        assert _stored(h, c["id"]).revision == 1


class TestTenantConfig:
    def test_the_upsert_creates_without_a_revision_and_updates_with_one(self, h):
        headers = h.headers("t2")
        r = h.client.patch(f"{BASE}/config", json={"name": "t2-default", "surfaces": surfaces()}, headers=headers)
        assert r.status_code == 200, r.text
        config = r.json()["config"]
        assert config["revision"] == 1
        r = h.client.patch(f"{BASE}/config", json={"description": "x"}, headers=headers)
        assert r.status_code == 422 and r.json()["detail"]["code"] == "revision_required", r.text
        r = h.client.patch(f"{BASE}/config", json={"revision": 1, "description": "x"}, headers=headers)
        assert r.status_code == 200, r.text
        assert r.json()["config"]["revision"] == 2
        _assert_stale(
            h.client.patch(f"{BASE}/config", json={"revision": 1, "description": "y"}, headers=headers),
            config["id"], 1, 2,
        )
        assert _stored(h, config["id"]).description == "x"


class TestGroups:
    def test_the_bindings_alone_raise_it_and_a_stale_one_is_refused(self, h):
        c = _create(h)
        url = f"{BASE}/configs/{c['id']}/groups"
        r = h.client.patch(url, json={"revision": 1, "group_ids": []}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert r.json()["config"]["revision"] == 2
        _assert_stale(
            h.client.patch(url, json={"revision": 1, "group_ids": []}, headers=h.headers("t1")), c["id"], 1, 2
        )

    def test_without_a_revision_it_is_refused(self, h):
        c = _create(h)
        r = h.client.patch(f"{BASE}/configs/{c['id']}/groups", json={"group_ids": []}, headers=h.headers("t1"))
        assert r.status_code == 422, r.text
        assert _stored(h, c["id"]).revision == 1


class TestRecommendedDefaults:
    def test_the_apply_states_its_revision(self, h):
        c = _create(h, builtin={"pii": {"enabled": True, "surfaces": ["chat_input"]}})
        url = f"{BASE}/{c['id']}/apply-recommended-mode-defaults"
        dry = h.client.post(url, params={"dry_run": True}, headers=h.headers("t1"))
        assert dry.status_code == 200 and dry.json()["applied"] is False, dry.text
        r = h.client.post(url, headers=h.headers("t1"))
        assert r.status_code == 422 and r.json()["detail"]["code"] == "revision_required", r.text
        assert _patch(h, c["id"], revision=1).status_code == 200
        _assert_stale(h.client.post(url, params={"revision": 1}, headers=h.headers("t1")), c["id"], 1, 2)
        r = h.client.post(url, params={"revision": 2}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert (r.json()["applied"], r.json()["revision"]) == (True, 3)


class TestDefault:
    def test_the_config_that_stops_being_the_default_moves_on(self, h):
        first = _create(h, is_default=True)
        second = _create(h)
        r = _patch(h, second["id"], revision=1, is_default=True)
        assert r.status_code == 200, r.text
        stored = _stored(h, first["id"])
        assert (stored.is_default, stored.revision) == (False, 2)
        _assert_stale(_patch(h, first["id"], revision=1, description="late"), first["id"], 1, 2)

    def test_a_new_default_moves_the_old_one_on(self, h):
        first = _create(h, is_default=True)
        _create(h, is_default=True)
        stored = _stored(h, first["id"])
        assert (stored.is_default, stored.revision) == (False, 2)
