# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A guardrail configuration's `surfaces` map is complete or refused.

The map has one switch per surface. When it was filled from defaults, a
partial map (or none at all, on create) switched on surfaces the operator
never named: most defaults are on, so `{"chat_output": true}` also scanned
chat input, embeddings, MCP, skills and more. A create now names every
surface, and an update that sends a map sends all of it; the refusal names
the surfaces that are missing (and any name that is not a surface).
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.guardrails import create_guardrails_router
from app.api.v1.models.admin.guardrail import GuardrailSurfaceToggles
from app.core.logging_system import BrutorLogger
from tests.admin_endpoint_harness import build_admin_harness

BASE = "/v1/admin/guardrails/configs"

SURFACES = tuple(GuardrailSurfaceToggles.model_fields)


def _full(**over) -> dict:
    return {**{s: False for s in SURFACES}, **over}


@pytest.fixture()
def h():
    log = BrutorLogger("test-guardrail-surfaces-complete")
    harness = build_admin_harness([create_guardrails_router(log)], logger_name="test-guardrail-surfaces-complete")
    yield harness
    harness.close()


def _incomplete(r) -> dict:
    assert r.status_code == 422, r.text
    items = [i for i in r.json()["detail"] if i.get("type") == "guardrail_surfaces_incomplete"]
    assert len(items) == 1, r.text
    return items[0]


def test_every_surface_of_the_gateway_is_in_the_map():
    from app.constants.guardrail_surfaces import GUARDRAIL_CHECK_SURFACES

    assert set(SURFACES) == set(GUARDRAIL_CHECK_SURFACES)


def test_the_schema_marks_every_surface_required():
    schema = GuardrailSurfaceToggles.model_json_schema()
    assert sorted(schema["required"]) == sorted(SURFACES)
    assert schema.get("additionalProperties") is False


def test_create_with_a_partial_map_is_refused_naming_the_missing_surfaces(h):
    r = h.client.post(BASE, json={"name": "partial", "surfaces": {"chat_output": True}}, headers=h.headers())
    item = _incomplete(r)
    assert item["loc"] == ["body", "surfaces"]
    assert sorted(item["ctx"]["missing"]) == sorted(s for s in SURFACES if s != "chat_output")
    assert item["ctx"]["unknown"] == []
    assert "chat_input" in item["msg"]


def test_create_without_a_map_is_refused(h):
    r = h.client.post(BASE, json={"name": "no-map"}, headers=h.headers())
    assert r.status_code == 422, r.text
    assert any(i["loc"] == ["body", "surfaces"] and i["type"] == "missing" for i in r.json()["detail"]), r.text


def test_an_unknown_surface_name_is_refused(h):
    r = h.client.post(BASE, json={"name": "typo", "surfaces": _full(chat_inptu=True)}, headers=h.headers())
    item = _incomplete(r)
    assert item["ctx"]["unknown"] == ["chat_inptu"]
    assert item["ctx"]["missing"] == []


def test_a_complete_map_lands_verbatim(h):
    r = h.client.post(BASE, json={"name": "exact", "surfaces": _full(chat_output=True)}, headers=h.headers())
    assert r.status_code == 201, r.text
    surfaces = r.json()["config"]["surfaces"]
    assert surfaces["chat_output"] is True
    assert [s for s in SURFACES if surfaces[s]] == ["chat_output"]


@pytest.mark.parametrize("route", ["by_id", "singleton"])
def test_an_update_with_a_partial_map_is_refused(h, route):
    r = h.client.post(BASE, json={"name": f"upd-{route}", "surfaces": _full(chat_input=True)}, headers=h.headers())
    assert r.status_code == 201, r.text
    cid = r.json()["config"]["id"]
    url = f"{BASE}/{cid}" if route == "by_id" else "/v1/admin/guardrails/config"
    r = h.client.patch(url, json={"enabled": True, "surfaces": {"mcp_input": True}}, headers=h.headers())
    item = _incomplete(r)
    assert "mcp_input" not in item["ctx"]["missing"]
    assert "chat_input" in item["ctx"]["missing"]


def test_an_update_without_a_map_leaves_the_surfaces_alone(h):
    r = h.client.post(BASE, json={"name": "keep", "surfaces": _full(skill_output=True)}, headers=h.headers())
    cid = r.json()["config"]["id"]
    r = h.client.patch(
        f"{BASE}/{cid}",
        json={"revision": r.json()["config"]["revision"], "enabled": True, "name": "kept"},
        headers=h.headers(),
    )
    assert r.status_code == 200, r.text
    surfaces = r.json()["config"]["surfaces"]
    assert [s for s in SURFACES if surfaces[s]] == ["skill_output"]
