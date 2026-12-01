# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A change of the tenant's default embedding model tells the gateway.

The gateway's semantic cache keeps vectors of the model that embedded them
and matches the current model only; on the tenant's own `resource_group`
message (id = the tenant) it deletes the vectors another model embedded.
So the tenant update sends that message when the default embedding model
changes, and not when nothing it reads changed.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin import tenant_settings
from app.api.v1.endpoints.admin.tenant_settings import create_tenant_settings_router
from app.core.logging_system import BrutorLogger
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from tests.admin_endpoint_harness import build_admin_harness

BASE = "/v1/admin/tenants"


@pytest.fixture()
def h(monkeypatch):
    harness = build_admin_harness(
        [create_tenant_settings_router(BrutorLogger("test-tenant-embedding-message"))],
        logger_name="test-tenant-embedding-message",
    )

    def seed(s):
        s.add(LlmProvider(id="prov-1", tenant_id="t1", key="openai", display_name="OpenAI"))
        s.flush()
        s.add(LLModel(id="emb-a", tenant_id="t1", provider_id="prov-1", name="A",
                      model_name="text-embedding-3-small"))
        s.add(LLModel(id="emb-b", tenant_id="t1", provider_id="prov-1", name="B",
                      model_name="text-embedding-3-large"))

    harness.seed(seed)
    sent: list[tuple] = []

    async def record(_request, resource_type, tenant_id, resource_id, action="update"):
        sent.append((resource_type, tenant_id, resource_id, action))

    monkeypatch.setattr(tenant_settings, "invalidate_proxy_cache", record)
    harness.sent = sent
    yield harness
    harness.close()


def _patch(h, body):
    r = h.client.patch(f"{BASE}/current", json=body, headers=h.headers("t1"))
    assert r.status_code == 200, r.text


def test_a_new_default_embedding_model_sends_the_tenants_message(h):
    _patch(h, {"default_embedding_model_id": "emb-a"})
    assert h.sent == [("resource_group", "t1", "t1", "update")]
    h.sent.clear()
    _patch(h, {"default_embedding_model_id": "emb-b"})
    assert h.sent == [("resource_group", "t1", "t1", "update")]


def test_the_same_model_or_another_field_sends_nothing(h):
    _patch(h, {"default_embedding_model_id": "emb-a"})
    h.sent.clear()
    _patch(h, {"default_embedding_model_id": "emb-a"})
    _patch(h, {"display_name": "Tenant One"})
    assert h.sent == []
