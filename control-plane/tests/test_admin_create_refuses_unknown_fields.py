# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An admin create refuses a field it does not know, as an update does.

A field the route does not have is answered 422 naming it, and nothing is
created: a console that sends a setting the API does not store learns it at
once, instead of being told 200 while the setting was dropped.
`test_admin_route_guards.py` holds every request body to it; this proves the
answer on the wire for a few of them.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.guardrails import create_guardrails_router
from app.api.v1.endpoints.admin.llm_models import create_llm_models_router
from app.core.logging_system import BrutorLogger
from app.database.models.llm_provider import LlmProvider
from app.services.llm.model.llm_models_manager import LLModelsManager
from tests.admin_endpoint_harness import build_admin_harness
from tests.guardrail_payloads import surfaces


@pytest.fixture()
def h():
    log = BrutorLogger("test-create-refuses-unknown")
    harness = build_admin_harness(
        [
            create_llm_models_router(LLModelsManager(logger=log, encryption_service=None), log,
                                     encryption_service=None),
            create_guardrails_router(log),
        ],
        logger_name="test-create-refuses-unknown",
    )
    harness.seed(lambda s: s.add(LlmProvider(id="prov-t1", tenant_id="t1", key="openai", display_name="OpenAI")))
    yield harness
    harness.close()


def _refused_for(response, field):
    assert response.status_code == 422, response.text
    errors = response.json()["detail"]
    assert any(e.get("type") == "extra_forbidden" and e.get("loc", [])[-1:] == [field] for e in errors), errors


CASES = [
    ("/v1/admin/guardrails/configs", {"name": "baseline", "description": "checks", "enabled": True,
                                      "surfaces": surfaces(chat_input=True)},
     "/v1/admin/guardrails/configs"),
    ("/v1/admin/users/roles", {"name": "Developer", "description": "dev", "permissions": []},
     "/v1/admin/users/roles"),
]


@pytest.mark.parametrize("path,body,listing", CASES, ids=[c[0] for c in CASES])
def test_a_create_with_an_unknown_field_is_refused_naming_it(h, path, body, listing):
    before = h.client.get(listing, headers=h.headers("t1")).text
    r = h.client.post(path, json={**body, "not_a_field": True}, headers=h.headers("t1"))
    _refused_for(r, "not_a_field")
    assert h.client.get(listing, headers=h.headers("t1")).text == before


@pytest.mark.parametrize("path,body,listing", CASES, ids=[c[0] for c in CASES])
def test_the_same_create_without_it_is_accepted(h, path, body, listing):
    r = h.client.post(path, json=body, headers=h.headers("t1"))
    assert r.status_code in (200, 201), r.text
