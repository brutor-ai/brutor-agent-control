# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The create form's "Skill enabled" switch is a setting of the create.

The console's create panel shows the switch, and an update takes it. A
create that ignored it made every new skill enabled whatever the switch
said, and the save still said "created". So a create takes `enabled`, it is
stored, and a skill created disabled stays out of the catalog once it is
published, as a skill disabled later does. A create body naming any field
it does not take is refused.
"""

import os

import pytest

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.core.logging_system import BrutorLogger
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/agent-skills"


ON_PG = os.environ.get("BRUTOR_PG_TESTS") == "1"
#: Publication passes admission, whose first requirement is the version's
#: content identity: the hash only the database computes, on Postgres.
publishes = pytest.mark.skipif(not ON_PG, reason="publication needs the content hash Postgres computes "
                                                 "(admission; BRUTOR_PG_TESTS=1)")


@pytest.fixture()
def h():
    # On Postgres when BRUTOR_PG_TESTS=1 (a throwaway database per test),
    # else SQLite.
    for url in throwaway_pg_database("skills_ai_enabled"):
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=BrutorLogger("test-skills"))],
            logger_name="test-skills", database_url=url,
        )
        yield harness
        harness.close()


def _body(name, **over):
    body = {
        "name": name,
        "description": "Applies the refund policy to a request",
        "skill_md_content": "# Refund policy\n\nApply the policy steps in order.",
    }
    body.update(over)
    return body


def _create(h, name, **over):
    r = h.client.post(BASE, json=_body(name, **over), headers=h.headers())
    assert r.status_code in (200, 201), r.text
    return r.json()["skill"]


def _publish(h, skill_id):
    r = h.client.post(f"{BASE}/{skill_id}/publish", json={"skill_id": skill_id}, headers=h.headers())
    assert r.status_code == 200, r.text


def _catalog_names(h):
    r = h.client.get(f"{BASE}/catalog", headers=h.headers())
    assert r.status_code == 200, r.text
    return {entry["name"] for entry in r.json()["skills"]}


def test_a_skill_created_disabled_is_stored_disabled(h):
    created = _create(h, "refund-check", enabled=False)
    assert created["enabled"] is False
    got = h.client.get(f"{BASE}/{created['id']}", headers=h.headers()).json()["skill"]
    assert got["enabled"] is False


def test_a_skill_created_without_the_switch_is_enabled(h):
    assert _create(h, "refund-check")["enabled"] is True


@publishes
def test_the_switch_takes_effect_a_disabled_skill_is_not_in_the_catalog(h):
    on = _create(h, "refund-check", enabled=True)
    off = _create(h, "refund-hold", enabled=False)
    _publish(h, on["id"])
    _publish(h, off["id"])
    assert _catalog_names(h) == {"refund-check"}


def test_a_create_naming_a_field_it_does_not_take_is_refused(h):
    r = h.client.post(BASE, json=_body("refund-check", status="published"), headers=h.headers())
    assert r.status_code == 422, r.text


@publishes
def test_publishing_keeps_the_switch_and_a_published_skill_is_turned_on_and_off(h):
    off = _create(h, "refund-hold", enabled=False)
    _publish(h, off["id"])
    got = h.client.get(f"{BASE}/{off['id']}", headers=h.headers()).json()["skill"]
    assert (got["status"], got["enabled"]) == ("published", False)
    assert _catalog_names(h) == set()

    r = h.client.patch(f"{BASE}/{off['id']}", json={"enabled": True}, headers=h.headers())
    assert r.status_code == 200, r.text
    assert _catalog_names(h) == {"refund-hold"}

    r = h.client.patch(f"{BASE}/{off['id']}", json={"enabled": False}, headers=h.headers())
    assert r.status_code == 200, r.text
    assert _catalog_names(h) == set()


@publishes
def test_a_published_skill_s_content_still_cannot_be_changed(h):
    on = _create(h, "refund-check")
    _publish(h, on["id"])
    r = h.client.patch(f"{BASE}/{on['id']}", json={"enabled": False, "description": "x"}, headers=h.headers())
    assert r.status_code == 409, r.text
