# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A resource group's media limits (`media_global_limits`) are a closed
document: each media mode's limits, keyed by the mode, each mode's the
model the gateway's quota of that mode reads (`limits_documents.MEDIA_LIMITS`,
the same models a media model's tenant-wide limits hold).

Held on the admin API (`MediaGlobalLimitsUpdate`) and in the configuration
kinds (`ResourceGroup` and `AISystem` `spec.limits.media`, the mode keys as
the product names them, the members in camelCase); the published schema,
the kind's spec model and the admin API's model agree on every key of every
mode, valid and misspelt. And the models are held to the gateway's readers:
the group's limits of a mode are `media_global_limits[mode]`, for the modes
the gateway has a media quota for.
"""

from __future__ import annotations

import re
from typing import Any, Dict

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from app.api.v1.models.admin import limits_documents as ld
from app.api.v1.models.admin.resource_group import MediaGlobalLimitsUpdate
from app.composition.config_kinds import CONFIG_KINDS
from app.constants.llm import LLModelMode
from app.services.config_as_code.kinds import doc_case
from tests.core_repo import core_repo_path

MEDIA = ("audio_speech", "audio_transcription", "image_generation", "video_generation")
UNIT = {"audio_speech": "characters", "audio_transcription": "audio_seconds", "image_generation": "images",
        "video_generation": "video_seconds"}
KINDS = ("ResourceGroup", "AISystem")


def _limits(mode: str) -> Dict[str, Any]:
    unit = UNIT[mode]
    return {"daily_requests": 10, "monthly_requests": 100, "daily_budget_usd": 2.5, "monthly_budget_usd": 50.0,
            f"daily_{unit}": 1000, f"monthly_{unit}": 9000, "daily_warning_percent": 70,
            "monthly_warning_percent": 85, "hard_stop": True}


def _file(product: Dict[str, Any]) -> Dict[str, Any]:
    return doc_case.to_file(product, top_verbatim=True)


def _admin_ok(product: Any) -> bool:
    try:
        MediaGlobalLimitsUpdate(media_global_limits=product)
    except ValidationError:
        return False
    return True


def _kind_problems(kind: str, media: Any):
    try:
        CONFIG_KINDS.handler(kind).spec_model.model_validate({"limits": {"media": media}})
    except ValidationError as e:
        return [(".".join(map(str, err["loc"])), err["msg"]) for err in e.errors()]
    return []


_VALIDATORS: Dict[str, Draft202012Validator] = {}


def _schema_ok(kind: str, media: Any) -> bool:
    if kind not in _VALIDATORS:
        _VALIDATORS[kind] = Draft202012Validator(
            CONFIG_KINDS.handler(kind).spec_model.model_json_schema(by_alias=True))
    return _VALIDATORS[kind].is_valid({"limits": {"media": media}})


def agree(product: Any, file: Any, valid: bool):
    """The admin API (product form), each kind's spec model and its published
    schema (file form) all say `valid`; the kinds' problems."""
    out = []
    for kind in KINDS:
        problems = _kind_problems(kind, file)
        verdicts = {"admin": _admin_ok(product), "model": not problems, "schema": _schema_ok(kind, file)}
        assert set(verdicts.values()) == {valid}, (kind, verdicts, problems)
        out += problems
    return out


# ── every key of every mode ──────────────────────────────────────────────


CASES = [(mode, key) for mode in MEDIA for key in _limits(mode)]


@pytest.mark.parametrize("mode, key", CASES, ids=[f"{m}.{k}" for m, k in CASES])
def test_each_media_limit_is_valid_and_misspelt_is_refused(mode, key):
    value = _limits(mode)[key]
    agree({mode: {key: value}}, _file({mode: {key: value}}), True)
    problems = agree({mode: {key + "x": value}}, _file({mode: {key + "x": value}}), False)
    assert {p for p, _ in problems} == {f"limits.media.{mode}.{doc_case.camel(key)}x"}, problems


def test_every_mode_at_once_is_one_document():
    product = {mode: _limits(mode) for mode in MEDIA}
    agree(product, _file(product), True)
    assert MediaGlobalLimitsUpdate(media_global_limits=product).media_global_limits == product


@pytest.mark.parametrize("mode", MEDIA)
def test_a_limit_of_another_mode_names_its_mode(mode):
    other = next(m for m in MEDIA if m != mode)
    key = f"daily_{UNIT[other]}"
    problems = agree({mode: {key: 5}}, _file({mode: {key: 5}}), False)
    assert problems[0] == (f"limits.media.{mode}.{doc_case.camel(key)}", f"a media limit of {other}, not of {mode}")
    with pytest.raises(ValidationError, match=f"a media limit of {other}, not of {mode}"):
        MediaGlobalLimitsUpdate(media_global_limits={mode: {key: 5}})


@pytest.mark.parametrize("mode", [m.value for m in LLModelMode if m.value not in MEDIA] + ["audio", "imagegen"])
def test_a_mode_that_is_not_a_media_mode_is_refused(mode):
    problems = agree({mode: {"daily_requests": 5}}, {mode: {"dailyRequests": 5}}, False)
    assert problems[0][0] == f"limits.media.{mode}"
    if mode == "embedding":
        assert "embeddings are counted against the group's LLM limits" in problems[0][1]
    else:
        assert f"{mode!r} is not a media mode" in problems[0][1]


@pytest.mark.parametrize("product", [
    {"image_generation": {"hard_stop": False}},
    {"image_generation": {"daily_budget_usd": "5"}},
    {"image_generation": {"daily_budget_usd": -1}},
    {"image_generation": {"daily_images": 2.5}},
    {"image_generation": {"daily_images": True}},
    {"audio_speech": {"daily_warning_percent": 101}},
    {"audio_speech": []},
    {"audio_speech": {"budget": {"daily_limit_usd": 1}}},
])
def test_media_limits_of_the_wrong_type_are_refused_everywhere(product):
    agree(product, _file(product), False)


def test_hard_stop_false_keeps_its_sentence():
    problems = _kind_problems("ResourceGroup", {"image_generation": {"hardStop": False}})
    assert problems[0][0] == "limits.media.image_generation.hardStop"
    assert "every media limit blocks when it is reached" in problems[0][1]


def test_a_file_writes_members_in_camel_case_and_modes_as_the_product_names_them():
    problems = _kind_problems("ResourceGroup", {"audio_speech": {"daily_characters": 5}})
    assert problems == [("limits.media.audio_speech.daily_characters",
                         "write it as 'dailyCharacters' (files name members in camelCase)")]
    problems = _kind_problems("ResourceGroup", {"audioSpeech": {"dailyCharacters": 5}})
    assert problems[0][0] == "limits.media.audioSpeech" and "is not a media mode" in problems[0][1]


def test_the_published_schema_is_closed_per_mode():
    for kind in KINDS:
        spec = CONFIG_KINDS.handler(kind).spec_model.model_json_schema(by_alias=True)
        media = spec["$defs"]["GroupLimits"]["properties"]["media"]["anyOf"][0]
        assert media["additionalProperties"] is False
        assert set(media["properties"]) == set(MEDIA)
        for mode in MEDIA:
            block = media["properties"][mode]["anyOf"][0]
            assert block["additionalProperties"] is False
            assert set(block["properties"]) == {doc_case.camel(k) for k in _limits(mode)}


def test_the_admin_api_describes_the_document():
    schema = MediaGlobalLimitsUpdate.model_json_schema()
    ref = schema["properties"]["media_global_limits"]["$ref"].rsplit("/", 1)[1]
    assert ref == "MediaGlobalLimitsDocument"
    assert set(schema["$defs"][ref]["properties"]) == set(MEDIA)
    assert schema["$defs"][ref]["additionalProperties"] is False


# ── the models against what the gateway reads ────────────────────────────


@pytest.fixture(scope="module")
def usage_rs() -> str:
    return (core_repo_path() / "src/services/usage.rs").read_text(encoding="utf-8")


def _fn(source: str, signature: str) -> str:
    start = source.index(signature)
    return source[start:source.index("\n}\n", start)]


def test_the_groups_modes_are_the_gateways_media_quotas(usage_rs):
    """The document has one member per mode the gateway has a media quota
    for, each that mode's model: the model a media model's tenant-wide
    limits of the mode hold, held to the quota's reader
    (`test_model_skill_tenant_limits.py`)."""
    arms = set(re.findall(r'"([a-z_]+)" => Some\(\("[a-z_]+", "[a-z_]+"\)\)', _fn(usage_rs, "fn media_unit(")))
    fields = ld.MediaGlobalLimitsDocument.model_fields
    assert set(fields) == arms == set(ld.MEDIA_LIMITS)
    for mode, field in fields.items():
        assert [a for a in field.annotation.__args__ if a is not type(None)] == [ld.MEDIA_LIMITS[mode]], mode


def test_the_gateway_reads_the_groups_limits_of_a_mode_under_the_mode(usage_rs):
    reader = _fn(usage_rs, "pub async fn collect_effective_media_limits(")
    # The group's own document and each ancestor's: the limits of the mode, by its key.
    assert re.search(r"\.media_global_limits\s*\.as_ref\(\)\s*\.and_then\(\|v\| v\.get\(mode\)\.cloned\(\)\)", reader)
    assert len(re.findall(r"\.and_then\(\|v\| v\.get\(([a-z_\"]+)\)", reader)) == 2
    assert set(re.findall(r"\.and_then\(\|v\| v\.get\(([a-z_\"]+)\)", reader)) == {"mode"}
    assert "SELECT media_global_limits, parent_group_id FROM resource_groups" in reader
    # The quota and the alerts judge what the reader answers for the mode.
    assert "collect_effective_media_limits" in _fn(usage_rs, "pub async fn enforce_media_quota(")
