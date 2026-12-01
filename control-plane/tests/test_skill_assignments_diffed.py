# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Changing a skill's groups keeps the settings of the groups it keeps.

A (group, skill) assignment carries per-skill `limits` and `governance`. The
three calls that change a skill's groups (`POST /groups`, `DELETE /groups`
and `PATCH` with `group_ids`) add the assignments that are new, remove the
ones that are gone and leave every other row, with its settings and its
creation stamp, as it was.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.core.logging_system import BrutorLogger
from app.database.models.agent_skill import resource_group_agent_skills
from app.database.models.resource_group import GroupType, ResourceGroup

from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/agent-skills"
DEFAULT = "group-default-t1"
OTHER = "group-other-t1"
THIRD = "group-third-t1"


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("skill_assign"):
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=BrutorLogger("test-skill-assign"))], database_url=url
        )
        with harness.Factory() as s:
            for gid in (OTHER, THIRD):
                s.add(ResourceGroup(id=gid, tenant_id="t1", name=gid, description=gid, hierarchy_level=0,
                                    inherit_resources=True, is_active=True, is_system=False,
                                    group_type=GroupType.CUSTOM))
            s.commit()
        yield harness
        harness.close()


_n = {"i": 0}


def _skill(h) -> str:
    _n["i"] += 1
    r = h.client.post(BASE, json={"name": f"assign-{_n['i']}", "description": "d", "skill_md_content": "# x",
                                  "group_ids": [DEFAULT, OTHER]}, headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    skill_id = r.json()["skill"]["id"]
    with h.Factory() as s:
        s.execute(
            resource_group_agent_skills.update()
            .where(resource_group_agent_skills.c.agent_skill_id == skill_id,
                   resource_group_agent_skills.c.resource_group_id == DEFAULT)
            .values(limits={"max_calls_per_minute": 3}, governance={"execution_mode": "approval"})
        )
        s.commit()
    return skill_id


def _rows(h, skill_id: str) -> dict:
    with h.Factory() as s:
        rows = s.execute(
            resource_group_agent_skills.select().where(resource_group_agent_skills.c.agent_skill_id == skill_id)
        ).all()
    return {row.resource_group_id: row for row in rows}


def _kept_default(before, after) -> None:
    kept, now = before[DEFAULT], after[DEFAULT]
    assert (now.id, now.limits, now.governance, now.created_at) == (
        kept.id, {"max_calls_per_minute": 3}, {"execution_mode": "approval"}, kept.created_at
    )


def test_adding_a_group_keeps_the_settings_of_the_others(h):
    skill = _skill(h)
    before = _rows(h, skill)
    r = h.client.post(f"{BASE}/{skill}/groups", json={"group_ids": [THIRD]}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    after = _rows(h, skill)
    assert set(after) == {DEFAULT, OTHER, THIRD}
    _kept_default(before, after)
    assert after[OTHER].id == before[OTHER].id


def test_removing_a_group_keeps_the_settings_of_the_others(h):
    skill = _skill(h)
    before = _rows(h, skill)
    r = h.client.request("DELETE", f"{BASE}/{skill}/groups", json={"group_ids": [OTHER]}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    after = _rows(h, skill)
    assert set(after) == {DEFAULT}
    _kept_default(before, after)


def test_a_patch_of_group_ids_keeps_the_settings_of_the_groups_it_keeps(h):
    skill = _skill(h)
    before = _rows(h, skill)
    r = h.client.patch(f"{BASE}/{skill}", json={"group_ids": [THIRD, DEFAULT]}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    after = _rows(h, skill)
    assert set(after) == {DEFAULT, THIRD}
    _kept_default(before, after)


def test_the_default_sentinel_is_the_default_group(h):
    skill = _skill(h)
    before = _rows(h, skill)
    r = h.client.patch(f"{BASE}/{skill}", json={"group_ids": ["default"]}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    after = _rows(h, skill)
    assert set(after) == {DEFAULT}
    _kept_default(before, after)


def test_an_unknown_group_changes_nothing(h):
    skill = _skill(h)
    before = _rows(h, skill)
    r = h.client.patch(f"{BASE}/{skill}", json={"group_ids": [DEFAULT, "group-nope"]}, headers=h.headers("t1"))
    assert r.status_code in (400, 404, 422), r.text
    after = _rows(h, skill)
    assert {g: row.id for g, row in after.items()} == {g: row.id for g, row in before.items()}
