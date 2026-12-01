# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The batch prices of the seeded catalog, from each provider's published batch discount.

A provider that prices every model's batch requests at a fixed share of its standard price
says so on the page named below; the catalog's batch price is that share of the model's
standard price. A provider that publishes no such share for a model (Amazon Bedrock prices
batch at 50% for select models only, xAI states "reduced pricing" without a figure, Vertex AI
states none for Claude) gets no seeded batch price: a batch job on that model is costed at
the model's standard prices until an administrator sets its batch prices.

Read 2026-11-22:

* OpenAI, https://developers.openai.com/api/docs/guides/batch: "50% cost discount compared to
  synchronous APIs".
* Azure OpenAI, https://learn.microsoft.com/en-us/azure/foundry/openai/how-to/batch: "50% less
  cost than global standard".
* Anthropic, https://platform.claude.com/docs/en/build-with-claude/batch-processing: "reducing
  costs by 50 percent".
* Gemini API, https://aistudio.google.com/docs/batch-api: "Batch API usage is priced at 50% of
  the standard interactive API cost for the equivalent model."
* Vertex AI (Gemini),
  https://docs.cloud.google.com/vertex-ai/generative-ai/docs/multimodal/batch-prediction-gemini:
  "Batch processing is offered at a 50% discounted rate compared to real-time inference."
* Mistral AI, https://docs.mistral.ai/capabilities/batch/: "running large workloads at a 50%
  discount".
"""

from __future__ import annotations

from typing import Optional, Tuple

# provider key -> share of the standard price a batch request costs.
_BATCH_SHARE = {
    "openai": 0.5,
    "azure": 0.5,
    "anthropic": 0.5,
    "gemini": 0.5,
    "google_ai_studio": 0.5,
    "mistral": 0.5,
}

# Vertex AI publishes the share for its Gemini models only.
_VERTEX_KEYS = ("vertex_ai", "vertex")


def _share(provider_key: str, model_name: str) -> Optional[float]:
    key = provider_key.lower()
    if key in _VERTEX_KEYS:
        return 0.5 if "gemini" in model_name.lower() else None
    return _BATCH_SHARE.get(key)


def batch_prices(
    provider_key: str,
    model_name: str,
    cost_in: Optional[float],
    cost_out: Optional[float],
) -> Tuple[Optional[float], Optional[float]]:
    """The batch prices (USD per 1M input and output tokens) of a seeded model, or ``None``
    for a price the provider does not publish."""
    share = _share(provider_key, model_name)
    if share is None:
        return None, None

    def scaled(cost: Optional[float]) -> Optional[float]:
        return None if cost is None else round(cost * share, 6)

    return scaled(cost_in), scaled(cost_out)
