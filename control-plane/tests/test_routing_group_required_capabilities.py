# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A routing group's `required_capabilities`: the closed vocabulary, the group
write that a member must satisfy, the member write that the group must
accept, and the columns that are gone.
"""

from __future__ import annotations

import os

import pytest
from pydantic import ValidationError

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

from app.api.v1.endpoints.admin.llm_models import create_llm_models_router
from app.api.v1.endpoints.admin.llm_routing_groups import create_llm_router_admin_router
from app.api.v1.models.admin.llm_routing_group import (
    RoutingGroupCreate,
    RoutingGroupListItem,
    RoutingGroupResponse,
    RoutingGroupUpdate,
)
from app.core.logging_system import BrutorLogger
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.database.models.llm_routing_group import ROUTING_GROUP_CAPABILITIES, LLMRoutingGroup
from app.services.llm.model.llm_models_manager import LLModelsManager
from app.services.llm.router.llm_router_service import LLMRouterService
from tests.admin_endpoint_harness import build_admin_harness

GROUPS = "/v1/admin/llm-router/routing-groups"
REMOVED = (
    "content_policy_fallbacks",
    "retry_policy",
    "allowed_fails_policy",
    "routing_max_retries",
    "routing_retry_delay",
    "ttl_for_blocked_models",
    "router_settings",
    "alerting_enabled",
    "alerting_threshold",
    "alerting_webhook_url",
    "alerting_config",
)


@pytest.fixture()
def h():
    log = BrutorLogger("required-capabilities")
    manager = LLModelsManager(logger=log, encryption_service=None)
    harness = build_admin_harness(
        [
            create_llm_models_router(manager, log, encryption_service=None),
            create_llm_router_admin_router(LLMRouterService(logger=log), log),
        ],
        logger_name="required-capabilities",
    )

    def fn(s):
        s.add(LlmProvider(id="prov-openai", tenant_id="t1", key="openai", display_name="openai"))
        s.flush()
        s.add(LLModel(id="llm-plain", tenant_id="t1", provider_id="prov-openai", name="plain",
                      model_name="gpt-5", mode="chat", enabled=True,
                      supports_streaming=True, supports_function_calling=False, supports_vision=False))
        s.add(LLModel(id="llm-seeing", tenant_id="t1", provider_id="prov-openai", name="seeing",
                      model_name="gpt-5-vision", mode="chat", enabled=True,
                      supports_streaming=True, supports_function_calling=True, supports_vision=True))
        s.add(LLMRoutingGroup(id="rg-chat", tenant_id="t1", name="chat group", mode="chat"))

    harness.seed(fn)
    yield harness
    harness.close()


def _group(h, **body):
    return h.client.patch(f"{GROUPS}/rg-chat", json=body, headers=h.headers())


def _model(h, mid, **body):
    return h.client.patch(f"/v1/admin/llms/{mid}", json=body, headers=h.headers())


def _stored(h):
    with h.Factory() as s:
        return s.query(LLMRoutingGroup).filter_by(id="rg-chat").one().required_capabilities


def test_the_vocabulary_is_the_three_flags():
    assert ROUTING_GROUP_CAPABILITIES == {
        "streaming": "supports_streaming",
        "function_calling": "supports_function_calling",
        "vision": "supports_vision",
    }
    for flag in ROUTING_GROUP_CAPABILITIES.values():
        assert flag in LLModel.__table__.columns


@pytest.mark.parametrize("value", [["telepathy"], ["vision", "Vision"], ["vision", "vision"]])
def test_a_value_outside_the_vocabulary_is_refused(h, value):
    r = _group(h, required_capabilities=value)
    assert r.status_code == 422, r.text
    r = h.client.post(GROUPS, json={"id": "new", "name": "new", "mode": "chat", "required_capabilities": value},
                      headers=h.headers())
    assert r.status_code == 422, r.text
    assert _stored(h) is None


def test_the_field_is_stored_returned_and_cleared(h):
    r = _group(h, required_capabilities=["streaming"])
    assert r.status_code == 200, r.text
    assert r.json()["required_capabilities"] == ["streaming"]
    assert h.client.get(f"{GROUPS}/rg-chat", headers=h.headers()).json()["required_capabilities"] == ["streaming"]
    assert _stored(h) == ["streaming"]
    r = _group(h, required_capabilities=None)
    assert r.status_code == 200, r.text
    assert _stored(h) is None


def test_a_group_is_created_with_it(h):
    r = h.client.post(GROUPS, json={"id": "new", "name": "new", "mode": "chat",
                                    "required_capabilities": ["vision", "streaming"]}, headers=h.headers())
    assert r.status_code in (200, 201), r.text
    assert r.json()["required_capabilities"] == ["vision", "streaming"]


def test_a_list_a_current_member_does_not_satisfy_is_refused(h):
    assert _model(h, "llm-plain", routing_group_id="rg-chat").status_code == 200
    r = _group(h, required_capabilities=["vision"])
    assert r.status_code == 422, r.text
    assert "plain" in r.text and "vision" in r.text
    assert _stored(h) is None
    assert _group(h, required_capabilities=["streaming"]).status_code == 200
    assert _model(h, "llm-plain", supports_vision=True).status_code == 200
    assert _group(h, required_capabilities=["vision", "streaming"]).status_code == 200


def test_a_model_that_lacks_one_does_not_join(h):
    assert _group(h, required_capabilities=["function_calling"]).status_code == 200
    r = _model(h, "llm-plain", routing_group_id="rg-chat")
    assert r.status_code == 422, r.text
    assert "function_calling" in r.text
    with h.Factory() as s:
        assert s.get(LLModel, "llm-plain").routing_group_id is None
    assert _model(h, "llm-seeing", routing_group_id="rg-chat").status_code == 200


def test_a_model_is_not_created_into_a_group_it_does_not_satisfy(h):
    assert _group(h, required_capabilities=["vision"]).status_code == 200
    body = {"name": "new", "provider_id": "prov-openai", "model_name": "gpt-5-mini", "mode": "chat",
            "routing_group_id": "rg-chat"}
    r = h.client.post("/v1/admin/llms", json=body, headers=h.headers())
    assert r.status_code == 422 and "vision" in r.text, r.text
    r = h.client.post("/v1/admin/llms", json={**body, "supports_vision": True}, headers=h.headers())
    assert r.status_code == 201, r.text


def test_a_member_cannot_lose_a_required_capability(h):
    assert _model(h, "llm-seeing", routing_group_id="rg-chat").status_code == 200
    assert _group(h, required_capabilities=["vision"]).status_code == 200
    r = _model(h, "llm-seeing", supports_vision=False)
    assert r.status_code == 422 and "vision" in r.text, r.text
    with h.Factory() as s:
        assert s.get(LLModel, "llm-seeing").supports_vision is True
    # A flag the group does not require may change; so may the model once it leaves.
    assert _model(h, "llm-seeing", supports_function_calling=False).status_code == 200
    assert _model(h, "llm-seeing", routing_group_id=None).status_code == 200
    assert _model(h, "llm-seeing", supports_vision=False).status_code == 200


@pytest.mark.parametrize("name", REMOVED)
def test_a_removed_field_is_gone(h, name):
    assert name not in LLMRoutingGroup.__table__.columns
    for model in (RoutingGroupCreate, RoutingGroupUpdate, RoutingGroupResponse, RoutingGroupListItem):
        assert name not in model.model_fields
    with pytest.raises(ValidationError, match=name):
        RoutingGroupUpdate(**{name: None})
    assert _group(h, **{name: None}).status_code == 422
    assert name not in LLMRoutingGroup(id="g", tenant_id="t1", name="g").to_dict()
    assert name not in LLMRoutingGroup(id="g", tenant_id="t1", name="g").to_router_settings()
    assert name not in h.client.get(f"{GROUPS}/rg-chat", headers=h.headers()).json()


def test_required_capabilities_is_a_column_and_in_to_dict(h):
    assert "required_capabilities" in LLMRoutingGroup.__table__.columns
    assert "required_capabilities" in LLMRoutingGroup(id="g", tenant_id="t1", name="g").to_dict()
