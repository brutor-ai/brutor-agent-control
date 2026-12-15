# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A health probe the provider answers 401 or 403 does not mark the model
unhealthy; it raises an Assurance Inbox item saying the provider refused the
credential.

Pinned here:

  * only the PROVIDER's refusal counts: the gateway stamps the probe's
    response with the provider's answer and the model row it was for
    (`x-brutor-upstream-status`, `x-brutor-upstream-model-id`). The gateway's
    own 401/403 carries no stamp and is an ordinary failed probe; a stamp of
    another model (a fallback's) is not this model's refusal;
  * a refused probe leaves the model's health as it was (status, consecutive
    failures), records the check, raises one critical `provider_credential`
    item per model (a second refusal bumps it), and reports the probe as a
    failure; the result's status is `credential_refused`;
  * the catalog probe's refusal of the key (the core reports the provider's
    own status) is the same refusal;
  * a later probe that the provider answers resolves the item, by Brutor.

Both editions run this probe (it is the Community control plane's); the
Enterprise suite runs these tests on its composition.
"""

from __future__ import annotations

import os
from typing import Any, Dict, Optional
from unittest.mock import AsyncMock, MagicMock

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import pytest

import app.services.llm.model.llm_models_manager as mgr_mod
from app.database.models.assurance_inbox import (
    INBOX_CATEGORIES,
    INBOX_STATE_OPEN,
    INBOX_STATE_RESOLVED,
    AssuranceInboxItem,
)
from app.database.models.llm_model import LLModel
from app.services import provider_credential_findings as findings
from app.services.llm.model.llm_models_manager import LLModelsManager
from tests.admin_endpoint_harness import build_admin_harness
from tests.test_ai_system_runs_routes_smoke import database_url  # noqa: F401

STAMP = findings.UPSTREAM_STATUS_HEADER
STAMP_MODEL = findings.UPSTREAM_MODEL_HEADER


class _Resp:
    def __init__(self, status_code: int, body: Optional[Dict[str, Any]] = None, headers=None):
        self.status_code = status_code
        self._body = body if body is not None else {}
        self.text = str(self._body)
        self.headers: Dict[str, str] = dict(headers or {})
        self.content = b""

    def json(self) -> Dict[str, Any]:
        return self._body


def _refused(status: int, model_id: str = "m-1") -> _Resp:
    return _Resp(
        status,
        {"error": {"message": "Incorrect API key provided", "code": "invalid_api_key"}},
        {STAMP: str(status), STAMP_MODEL: model_id},
    )


@pytest.fixture()
def proxy(monkeypatch):
    """The gateway as the probe sees it: answers by route suffix."""
    routes: Dict[str, _Resp] = {}

    class _FakeClient:
        def __init__(self, *a, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def post(self, url: str, **kw):
            for suffix, resp in routes.items():
                if url.endswith(suffix):
                    return resp
            raise AssertionError(f"unexpected probe URL {url}")

    monkeypatch.setattr(mgr_mod.httpx, "AsyncClient", _FakeClient)
    monkeypatch.setattr(mgr_mod, "proxy_internal_url", lambda: "http://gateway.test")
    monkeypatch.setattr(mgr_mod, "gateway_service_api_key", lambda: "brk_platform")
    return routes


def _mock_model(mode: str = "chat") -> MagicMock:
    m = MagicMock()
    m.id = "m-1"
    m.tenant_id = "default"
    m.model_name = "gpt-test"
    m.mode = mode
    m.auth_type = "api_key"
    m.api_key = "sk-test"
    m.is_routing = False
    m.is_embedding = mode == "embedding"
    m.is_completion = False
    m.is_responses = False
    m.capabilities = {}
    m.provider = MagicMock(key="openai")
    return m


def _manager() -> LLModelsManager:
    return LLModelsManager(logger=MagicMock(), encryption_service=MagicMock())


# ---------------------------------------------------------------------------
# Whose refusal it is
# ---------------------------------------------------------------------------


def test_only_the_providers_stamped_refusal_of_this_model_counts():
    assert findings.refused_status({STAMP: "401", STAMP_MODEL: "m-1"}, "m-1") == 401
    assert findings.refused_status({STAMP: "403", STAMP_MODEL: "m-1"}, "m-1") == 403
    # Another model's answer (a fallback's), no stamp (the gateway's own
    # refusal), another status, a value that is not one.
    assert findings.refused_status({STAMP: "401", STAMP_MODEL: "m-fb"}, "m-1") is None
    assert findings.refused_status({}, "m-1") is None
    assert findings.refused_status(None, "m-1") is None
    assert findings.refused_status({STAMP: "500", STAMP_MODEL: "m-1"}, "m-1") is None
    assert findings.refused_status({STAMP: "4o1", STAMP_MODEL: "m-1"}, "m-1") is None


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403])
async def test_an_endpoint_probe_the_provider_refused_says_so(proxy, status):
    proxy["/chat/completions"] = _refused(status)
    result = await _manager()._test_connection_via_proxy(_mock_model(), timeout=5.0)
    assert result["success"] is False
    assert result["credential_refused"] == status


@pytest.mark.asyncio
async def test_the_gateways_own_refusal_is_not_the_providers(proxy):
    proxy["/chat/completions"] = _Resp(403, {"error": "does not grant access to model"})
    result = await _manager()._test_connection_via_proxy(_mock_model(), timeout=5.0)
    assert result["success"] is False
    assert result["credential_refused"] is None


@pytest.mark.asyncio
async def test_a_fallbacks_refusal_is_not_the_probed_models(proxy):
    proxy["/chat/completions"] = _refused(401, model_id="m-fb")
    result = await _manager()._test_connection_via_proxy(_mock_model(), timeout=5.0)
    assert result["credential_refused"] is None


@pytest.mark.asyncio
async def test_an_embedding_probe_the_provider_refused_says_so(proxy):
    proxy["/embeddings"] = _refused(401)
    result = await _manager()._test_connection_via_proxy(_mock_model("embedding"), timeout=5.0)
    assert result["credential_refused"] == 401


@pytest.mark.asyncio
async def test_a_catalog_probe_whose_key_the_provider_refused_says_so(proxy):
    proxy["/probe-catalog"] = _Resp(
        200,
        {"success": False, "latency_ms": 3.0, "status_code": 401, "error_message": "invalid key",
         "models_count": None, "model_name_found": None, "resolved_url": "https://api.test/v1/models"},
    )
    result = await _manager()._test_connection_via_proxy(_mock_model("image_generation"), timeout=5.0)
    assert result["probe_type"] == "catalog"
    assert result["credential_refused"] == 401


# ---------------------------------------------------------------------------
# What a refusal does
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def h(database_url):  # noqa: F811
    harness = build_admin_harness([], logger_name="provider-credential-refusal", database_url=database_url)
    yield harness
    harness.close()


def _model() -> LLModel:
    m = LLModel(id="m-cred", tenant_id="default", model_name="gpt-test", mode="chat")
    m.health_status = "healthy"
    m.consecutive_health_failures = 0
    m.capabilities = {}
    return m


def _items(h):
    s = h.Factory()
    try:
        return (
            s.query(AssuranceInboxItem)
            .filter_by(tenant_id="default", fingerprint=findings.fingerprint("m-cred"))
            .all()
        )
    finally:
        s.close()


def test_the_category_is_built_in():
    assert findings.INBOX_CATEGORY == "provider_credential"
    assert findings.INBOX_CATEGORY in INBOX_CATEGORIES


@pytest.mark.asyncio
async def test_a_refused_probe_leaves_the_model_unmarked_and_raises_one_item_a_later_answer_resolves(h):
    manager = _manager()
    manager._record_probe_result = AsyncMock()
    manager._reset_proxy_resilience = AsyncMock()
    model = _model()
    s = h.Factory()
    try:
        for status in (401, 403):
            manager._test_connection_via_proxy = AsyncMock(return_value={
                "success": False, "response_time_ms": 12.0, "error": f"Proxy returned {status}",
                "probe_type": "endpoint", "credential_refused": status,
            })
            result = await manager.test_connection(model, db=s, timeout=5)
            assert result["status"] == "credential_refused"
            assert "refused the model's credential" in result["error_message"]
            # The model's health is as it was; the check is recorded.
            assert (model.health_status, model.consecutive_health_failures) == ("healthy", 0)
            assert model.last_health_check is not None
            assert model.last_probe_type == "endpoint"
        # The probe is counted, as a failure, with the provider's status.
        recorded = manager._record_probe_result.await_args_list
        assert [c.kwargs["success"] for c in recorded] == [False, False]
        assert [c.kwargs["status_code"] for c in recorded] == [401, 403]
        manager._reset_proxy_resilience.assert_not_awaited()

        items = _items(h)
        assert len(items) == 1
        item = items[0]
        assert (item.category, item.severity, item.state) == (
            "provider_credential", "critical", INBOX_STATE_OPEN)
        assert item.occurrence_count == 2
        assert "gpt-test" in item.title
        assert item.evidence["model_id"] == "m-cred"
        assert item.evidence["status_code"] == 403
        # The provider's answer is not kept: it can echo part of the key.
        assert "Incorrect API key" not in str(item.evidence)

        # A later probe the provider answers resolves it, by Brutor.
        manager._test_connection_via_proxy = AsyncMock(return_value={
            "success": True, "response_time_ms": 9.0, "probe_type": "endpoint",
            "upstream_called": True,
        })
        result = await manager.test_connection(model, db=s, timeout=5)
        assert result["status"] == "healthy"
        (item,) = _items(h)
        assert item.state == INBOX_STATE_RESOLVED
        assert item.disposition == "fixed"
        assert item.resolved_by == findings.SYSTEM_ACTOR
    finally:
        s.close()


@pytest.mark.asyncio
async def test_an_ordinary_failure_still_marks_the_model_and_raises_nothing(h):
    manager = _manager()
    manager._record_probe_result = AsyncMock()
    model = _model()
    model.id = "m-down"
    s = h.Factory()
    try:
        manager._test_connection_via_proxy = AsyncMock(return_value={
            "success": False, "response_time_ms": 5.0, "error": "Proxy returned 503",
            "probe_type": "endpoint", "credential_refused": None,
        })
        result = await manager.test_connection(model, db=s, timeout=5)
        assert result["status"] == "unhealthy"
        assert (model.health_status, model.consecutive_health_failures) == ("unhealthy", 1)
        assert s.query(AssuranceInboxItem).filter_by(
            fingerprint=findings.fingerprint("m-down")).count() == 0
    finally:
        s.close()
