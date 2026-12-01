# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A model's create names only a model's fields.

`recommended`, `deprecated` and `icon_url` are a catalog entry's (the LLM
catalog's own requests take them), not a model's: no model column holds
them and nothing reads them. The console's create used to send them with
the rest of the form, and the create dropped them without a word. A create
naming any field it does not take is refused, as an update is.
"""

import pytest

from app.api.v1.endpoints.admin.llm_models import create_llm_models_router
from app.core.logging_system import BrutorLogger
from app.database.models.llm_provider import LlmProvider
from app.services.llm.model.llm_models_manager import LLModelsManager
from tests.admin_endpoint_harness import build_admin_harness


@pytest.fixture()
def h():
    log = BrutorLogger("test-llm-create-fields")
    manager = LLModelsManager(logger=log, encryption_service=None)
    harness = build_admin_harness(
        [create_llm_models_router(manager, log, encryption_service=None)],
        logger_name="test-llm-create-fields",
    )
    harness.seed(lambda s: s.add(LlmProvider(id="prov-t1", tenant_id="t1", key="openai", display_name="OpenAI")))
    yield harness
    harness.close()


def _body(**over):
    body = {"name": "gpt-test", "provider_id": "prov-t1", "model_name": "gpt-4o-mini", "mode": "chat", "enabled": True}
    body.update(over)
    return body


@pytest.mark.parametrize("field,value", [("recommended", True), ("deprecated", False), ("icon_url", "https://x/i.png")])
def test_a_catalog_entry_s_field_is_refused_on_a_model_create(h, field, value):
    r = h.client.post("/v1/admin/llms", json=_body(**{field: value}), headers=h.headers("t1"))
    assert r.status_code == 422, r.text
    assert field in r.text


def test_a_create_of_a_model_s_own_fields_is_accepted(h):
    r = h.client.post("/v1/admin/llms", json=_body(), headers=h.headers("t1"))
    assert r.status_code in (200, 201), r.text
