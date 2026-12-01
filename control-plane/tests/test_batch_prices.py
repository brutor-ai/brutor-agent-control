# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The catalog carries each provider's published batch price, and a model imported from it too.

A batch job is costed at the model's batch prices (the gateway's batch module); where the
provider publishes a fixed batch share, the seeded catalog entry has it, and where it does
not, the entry has none and the job is costed at the standard prices.
"""

from app.database.provider_data.batch_prices import batch_prices
from app.services.llm_catalog_service import LlmCatalogService


def test_a_provider_with_a_published_batch_share_prices_batch_at_it():
    for provider in ("openai", "azure", "anthropic", "gemini", "google_ai_studio", "mistral"):
        assert batch_prices(provider, "m", 2.0, 8.0) == (1.0, 4.0), provider
    assert batch_prices("vertex_ai", "gemini-2.5-pro", 1.25, 10.0) == (0.625, 5.0)


def test_a_provider_without_one_gets_no_batch_price():
    for provider, model in (
        ("bedrock", "bedrock/amazon.nova-pro-v1:0"),
        ("xai", "grok-4"),
        ("vertex_ai", "claude-sonnet-4-5"),
        ("groq", "llama-3.3-70b-versatile"),
    ):
        assert batch_prices(provider, model, 2.0, 8.0) == (None, None), provider
    assert batch_prices("openai", "m", None, 8.0) == (None, 4.0)


def test_the_batch_prices_are_copied_onto_an_imported_model():
    fields = LlmCatalogService._IMPORT_DEFAULT_FIELDS
    assert "batch_cost_per_input_token" in fields
    assert "batch_cost_per_output_token" in fields


def test_the_seeded_catalog_has_batch_prices_where_the_provider_publishes_them():
    from app.database.init_llms import get_default_llm_configurations

    seen = {}
    for llm in get_default_llm_configurations():
        if llm.get("mode", "chat") != "chat":
            continue
        provider = (llm.get("provider") or "").lower()
        if provider in ("openai", "anthropic") and llm.get("cost_per_input_token"):
            got = batch_prices(
                provider,
                llm["model_name"],
                llm.get("cost_per_input_token"),
                llm.get("cost_per_output_token"),
            )
            assert got[0] == round(llm["cost_per_input_token"] * 0.5, 6)
            seen[provider] = True
    assert seen == {"openai": True, "anthropic": True}
