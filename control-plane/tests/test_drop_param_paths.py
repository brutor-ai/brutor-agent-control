# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A dropped-parameters list holds paths of the gateway's grammar, refused at save otherwise.

The gateway removes each path from the request body (``services/llm_adapter/drop_paths.rs``):
a top-level key, a key of a nested object, a key of every element of an array (``[*]``).
A path of any other form would remove nothing there; it is refused here, naming it.
"""

import pytest
from pydantic import ValidationError

from app.api.v1.models.admin.llm_catalog import LlmCatalogCreateRequest, LlmCatalogUpdateRequest
from app.api.v1.models.admin.llm_model import LLModelCreate, LLModelUpdate
from app.api.v1.models.admin.llm_provider import LLProviderCreate, LLProviderUpdate
from app.services.llm.drop_param_paths import path_problem

VALID = [
    "logit_bias",
    "stream_options",
    "metadata.trace",
    "tools[*].input_examples",
    "tools[*].function.strict",
    "messages[*].content[*].cache_control",
    "x-provider-flag",
]

INVALID = [
    "",
    "tools[*]",  # the last segment is a key
    "tools[0].input_examples",  # an index is not in the grammar
    "tools[].x",
    "tools.*.x",
    ".stop",
    "stop.",
    "a..b",
    "a b",
    "a[*][*].b",
    "$.stop",
    "a/b",
    "x" * 257,
    ".".join(["a"] * 17),
]


@pytest.mark.parametrize("path", VALID)
def test_each_form_of_the_grammar_is_a_path(path):
    assert path_problem(path) is None


@pytest.mark.parametrize("path", INVALID)
def test_anything_else_is_not_a_path(path):
    assert path_problem(path) is not None


def _requests():
    """The save requests that carry a dropped-parameters list, each with its required fields."""
    model = {"name": "m", "provider": "openai", "model_name": "gpt-4.1", "mode": "chat"}
    provider = {"key": "acme", "display_name": "Acme"}
    catalog = {
        "provider_key": "openai",
        "model_name": "gpt-4.1",
        "display_name": "GPT-4.1",
        "mode": "chat",
    }
    return [
        (LLModelCreate, model),
        (LLModelUpdate, {}),
        (LLProviderCreate, provider),
        (LLProviderUpdate, {}),
        (LlmCatalogCreateRequest, catalog),
        (LlmCatalogUpdateRequest, {}),
    ]


@pytest.mark.parametrize("request_model,fields", _requests())
def test_a_save_with_an_invalid_path_is_refused_naming_it(request_model, fields):
    with pytest.raises(ValidationError) as refused:
        request_model(**fields, additional_drop_params=["stop", "tools[*]"])
    assert "tools[*]" in str(refused.value)
    assert "not a dropped-parameter path" in str(refused.value)


@pytest.mark.parametrize("request_model,fields", _requests())
def test_a_save_with_nested_paths_keeps_them(request_model, fields):
    saved = request_model(**fields, additional_drop_params=VALID)
    assert saved.additional_drop_params == VALID
