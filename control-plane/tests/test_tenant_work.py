# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The schedulers that call out for a tenant leave a tenant that may not work
(suspended, inactive, paused): its work stays due and runs afterwards
(`app/services/tenant/tenant_work.py`).
"""

from __future__ import annotations

import pytest

from app.database.models.skill_source import SkillSource
from app.database.models.tenant import Tenant
from app.services.assurance_checks import scheduler as checks
from app.services.skill_source_sync import scheduler as sources
from app.services.tenant.tenant_work import held_tenants
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.test_assurance_checks import _check

HOLDS = [
    ({"suspended": True}, {"suspended": False}),
    ({"is_active": False}, {"is_active": True}),
    ({"maintenance_mode": "paused"}, {"maintenance_mode": "off"}),
]


@pytest.fixture()
def h():
    for url in throwaway_pg_database("tenant_work"):
        harness = build_admin_harness([], database_url=url)
        yield harness
        harness.close()


def _set(h, tenant_id: str, change: dict) -> None:
    with h.Factory() as s:
        s.query(Tenant).filter(Tenant.id == tenant_id).update(change)
        s.commit()


@pytest.mark.parametrize("hold,release", HOLDS)
def test_who_is_held(h, hold, release):
    _set(h, "t1", hold)
    with h.Factory() as s:
        assert held_tenants(s, ["t1", "t2", "t1"]) == {"t1"}
        assert held_tenants(s, []) == set()
    _set(h, "t1", release)
    with h.Factory() as s:
        assert held_tenants(s, ["t1", "t2"]) == set()


@pytest.mark.parametrize("mode", ["read_only", "drain"])
def test_a_mode_that_lets_accepted_work_finish_holds_nothing(h, mode):
    _set(h, "t1", {"maintenance_mode": mode})
    with h.Factory() as s:
        assert held_tenants(s, ["t1"]) == set()


@pytest.mark.parametrize("hold,release", HOLDS)
def test_a_skill_source_is_read_when_its_tenant_may_work(h, monkeypatch, hold, release):
    with h.Factory() as s:
        for tenant in ("t1", "t2"):
            s.add(SkillSource(id=f"src-{tenant}", tenant_id=tenant, name=tenant, enabled=True,
                              repo_url="https://github.com/acme/skills"))
        s.commit()
    monkeypatch.setattr(sources, "SessionLocal", h.Factory)
    _set(h, "t1", hold)
    assert [source for source, _ in sources._fetch_due_sources()] == ["src-t2"]
    _set(h, "t1", release)
    assert sorted(source for source, _ in sources._fetch_due_sources()) == ["src-t1", "src-t2"]


@pytest.mark.parametrize("hold,release", HOLDS)
def test_the_judge_is_asked_when_the_tenant_may_work(h, monkeypatch, hold, release):
    asked = []

    class Judge:
        def run_check(self, db, check):
            asked.append(check.tenant_id)
            return {}

    with h.Factory() as s:
        for tenant in ("t1", "t2"):
            _check(s, tenant_id=tenant, tier="semantic", trigger="batch",
                   evaluator={"rubric": "Is it polite?", "judge_model_id": "m"})
        s.commit()
    monkeypatch.setattr(checks, "SessionLocal", h.Factory)
    monkeypatch.setattr(checks, "_executor", Judge())
    _set(h, "t1", hold)
    checks.run_once()
    assert asked == ["t2"]
    asked.clear()
    _set(h, "t1", release)
    checks.run_once()
    assert sorted(asked) == ["t1", "t2"]
