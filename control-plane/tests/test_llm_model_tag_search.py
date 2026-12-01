# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Model tags: the search filter and the suggestion facet read a model's `tags`.

* `GET /v1/admin/llms/search/suggestions?field=tags` lists the tenant's
  distinct tags (strings only), filtered by a case-insensitive prefix, in
  order, at most `limit`.
* `POST /v1/admin/llms/search` with `tags` matches a model carrying any of
  them, whole tag and any case: `ai` does not match `openai`.
* A `tags` value that is not a list of strings is skipped, never an error.

Run on SQLite always, and on Postgres (the production dialect) with
`BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.llm_models import create_llm_models_router
from app.core.logging_system import BrutorLogger
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.services.llm.model.llm_models_manager import LLModelsManager
from tests.admin_endpoint_harness import build_admin_harness, throwaway_installed_pg_database

BASE = "/v1/admin/llms"

MODELS = {
    "t1": [
        ("m-a", ["production", "OpenAI", "fast"]),
        ("m-b", ["production", "embeddings"]),
        ("m-c", ["openai-compatible", "100%_cheap"]),
        ("m-d", None),
        ("m-e", {"not": "a list"}),
        ("m-f", ["mixed", 7, None, {"x": 1}]),
        ("m-g", "production"),
    ],
    "t2": [("other", ["secret-tag-of-t2", "production"])],
}


def _seed(s):
    for tid, rows in MODELS.items():
        s.add(LlmProvider(id=f"prov-{tid}", tenant_id=tid, key="openai", display_name="OpenAI"))
        s.flush()
        for mid, tags in rows:
            s.add(LLModel(id=f"{tid}-{mid}", tenant_id=tid, provider_id=f"prov-{tid}", name=mid,
                          model_name="gpt", mode="chat", enabled=True, tags=tags))


@pytest.fixture(scope="module", params=["sqlite", "postgres"])
def h(request):
    log = BrutorLogger("test-llm-tags")
    routers = lambda: [create_llm_models_router(LLModelsManager(logger=log, encryption_service=None), log)]  # noqa: E731
    if request.param == "sqlite":
        harness = build_admin_harness(routers(), logger_name="test-llm-tags")
        harness.seed(_seed)
        yield harness
        harness.close()
        return
    for url in throwaway_installed_pg_database("llm_tags"):
        if url is None:
            pytest.skip("needs Postgres; set BRUTOR_PG_TESTS=1")
        harness = build_admin_harness(routers(), logger_name="test-llm-tags", database_url=url)
        harness.seed(_seed)
        yield harness
        harness.close()


def _suggest(h, tenant="t1", **params):
    r = h.client.get(f"{BASE}/search/suggestions", params={"field": "tags", **params}, headers=h.headers(tenant))
    assert r.status_code == 200, r.text
    return r.json()


def _search(h, tags, tenant="t1"):
    r = h.client.post(f"{BASE}/search", json={"tags": tags, "enabled_only": False, "limit": 100},
                      headers=h.headers(tenant))
    assert r.status_code == 200, r.text
    return sorted(m["name"] for m in r.json()["models"])


def test_the_facet_lists_the_tenants_distinct_string_tags_in_order(h):
    body = _suggest(h)
    assert body["suggestions"] == sorted(
        ["100%_cheap", "OpenAI", "embeddings", "fast", "mixed", "openai-compatible", "production"],
        key=str.lower,
    )
    assert body["total"] == len(body["suggestions"])


def test_the_facet_never_shows_another_tenants_tags(h):
    assert "secret-tag-of-t2" not in _suggest(h)["suggestions"]
    assert _suggest(h, tenant="t2")["suggestions"] == ["production", "secret-tag-of-t2"]


def test_the_prefix_is_case_insensitive_and_literal(h):
    assert _suggest(h, prefix="open")["suggestions"] == ["OpenAI", "openai-compatible"]
    assert _suggest(h, prefix="OPEN")["suggestions"] == ["OpenAI", "openai-compatible"]
    # `%` and `_` are characters of the prefix, not wildcards.
    assert _suggest(h, prefix="100%_")["suggestions"] == ["100%_cheap"]
    assert _suggest(h, prefix="%")["suggestions"] == []
    assert _suggest(h, prefix="_")["suggestions"] == []


def test_the_limit_holds(h):
    assert len(_suggest(h, limit=2)["suggestions"]) == 2


def test_search_by_tag_matches_whole_tags_in_any_case(h):
    assert _search(h, ["production"]) == ["m-a", "m-b"]
    assert _search(h, ["PRODUCTION"]) == ["m-a", "m-b"]
    assert _search(h, ["openai"]) == ["m-a"]  # not openai-compatible
    assert _search(h, ["ai"]) == []
    assert _search(h, ["fast", "embeddings"]) == ["m-a", "m-b"]
    assert _search(h, ["mixed"]) == ["m-f"]


def test_search_by_tag_stays_in_the_tenant(h):
    assert _search(h, ["secret-tag-of-t2"]) == []
    assert _search(h, ["production"], tenant="t2") == ["other"]
