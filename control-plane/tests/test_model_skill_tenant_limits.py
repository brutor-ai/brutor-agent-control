# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A model's and a skill's tenant-wide limits (`tenant_limits`) are held to the
closed limits models wherever they are written: the admin API's create and
update requests and services, and the `Model` configuration kind.

* A skill's are a skill limits document (`execution`).
* A model's are an LLM limits document; a media model's (`audio_speech`,
  `audio_transcription`, `image_generation`, `video_generation`) add the
  mode's own media limits beside its sections, at the top level, as the
  gateway reads them (`usage::collect_effective_media_limits_for_model`
  folds the whole document into the group's limits of the mode). A media
  limit of another mode, or on a model that is not a media model, is
  refused with its mode named.
* A member the gateway does not read is refused at its path.

The models are held to the gateway's readers (`services/usage.rs`): the
media keys it reads per mode, the modes it has a media quota for, and the
families it folds each resource's tenant-wide limits with.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, Set

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from app.api.v1.models.admin import limits_documents as ld
from app.api.v1.models.admin.agent_skill import AgentSkillCreate, AgentSkillUpdate
from app.api.v1.models.admin.llm_model import LLModelCreate, LLModelUpdate
from app.composition.config_kinds import CONFIG_KINDS
from app.constants.llm import LLModelMode
from tests.core_repo import core_repo_path

MEDIA = ("audio_speech", "audio_transcription", "image_generation", "video_generation")
UNIT = {"audio_speech": "characters", "audio_transcription": "audio_seconds", "image_generation": "images",
        "video_generation": "video_seconds"}
NOT_MEDIA = tuple(m.value for m in LLModelMode if m.value not in MEDIA)


def _media(mode: str) -> Dict[str, Any]:
    unit = UNIT[mode]
    return {"daily_requests": 10, "monthly_requests": 100, "daily_budget_usd": 2.5, "monthly_budget_usd": 50.0,
            f"daily_{unit}": 1000, f"monthly_{unit}": 9000, "daily_warning_percent": 70,
            "monthly_warning_percent": 85, "hard_stop": True}


LLM = {"budget": {"monthly_limit_usd": 500.0},
       "throughput": {"max_requests_per_minute": 60, "max_requests_per_hour": 600, "max_requests_per_day": 5000},
       "tokens": {"daily_limit": 100000},
       "requests": {"daily_limit": 1000}, "concurrency": {"max_concurrent": 4}}


def _create(mode: str, limits: Any) -> LLModelCreate:
    return LLModelCreate(name="m", provider_id="p", model_name="x", mode=mode, tenant_limits=limits)


def _create_problem(mode: str, limits: Any) -> str:
    with pytest.raises(ValidationError) as e:
        _create(mode, limits)
    errors = e.value.errors()
    assert [err["loc"] for err in errors] == [("tenant_limits",)], errors
    return errors[0]["msg"].removeprefix("Value error, ")


# ── the models ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("mode", NOT_MEDIA)
def test_a_model_that_is_not_a_media_model_takes_an_llm_limits_document(mode):
    model = ld.model_tenant_limits(mode)
    assert set(model.model_fields) == set(ld.LlmLimitsDocument.model_fields)
    assert _create(mode, LLM).tenant_limits == LLM


@pytest.mark.parametrize("mode", [*NOT_MEDIA, *MEDIA])
def test_a_models_tenant_limits_have_no_frequency(mode):
    """`throughput` is the one LLM rate shape: `frequency` is refused as unknown."""
    for limits in ({"frequency": {"max_calls_per_minute": 5}}, {**LLM, "frequency": {}}):
        with pytest.raises(ValidationError) as e:
            _create(mode, limits)
        assert "frequency" in str(e.value)


@pytest.mark.parametrize("mode", MEDIA)
def test_a_media_model_takes_its_modes_media_limits_beside_the_llm_sections(mode):
    model = ld.model_tenant_limits(mode)
    assert set(model.model_fields) == set(ld.LlmLimitsDocument.model_fields) | set(_media(mode))
    both = {**LLM, **_media(mode)}
    assert _create(mode, both).tenant_limits == both
    assert _create(mode, _media(mode)).tenant_limits == _media(mode)


@pytest.mark.parametrize("mode", MEDIA)
def test_a_media_limit_of_another_mode_is_refused_with_its_mode(mode):
    other = next(m for m in MEDIA if m != mode)
    key = f"daily_{UNIT[other]}"
    message = _create_problem(mode, {key: 5})
    assert message.startswith(f"{key}: ") and other in message and f"this model's mode is {mode}" in message


@pytest.mark.parametrize("mode", NOT_MEDIA)
def test_a_media_limit_on_a_model_that_is_not_a_media_model_is_refused(mode):
    message = _create_problem(mode, {"daily_requests": 5})
    assert message.startswith("daily_requests: ") and "this model is not a media model" in message
    message = _create_problem(mode, {"daily_images": 5})
    assert "image_generation" in message


@pytest.mark.parametrize("mode", MEDIA)
def test_limits_keyed_by_mode_are_refused(mode):
    """The gateway reads a media model's limits at the top level: a block
    keyed by the mode would be stored and never enforced."""
    assert _create_problem(mode, {mode: {"daily_requests": 5}}).startswith(f"{mode}: ")


@pytest.mark.parametrize("mode, limits, path", [
    ("chat", {"budget": {"daily_limt_usd": 1}}, "budget.daily_limt_usd"),
    ("chat", {"throughput": {"rpm": 60}}, "throughput.rpm"),
    ("embedding", {"daily_input_tokens": 5}, "daily_input_tokens"),
    ("image_generation", {"daily_imagez": 5}, "daily_imagez"),
    ("image_generation", {"budget": {"monthly_limit_usdd": 5}}, "budget.monthly_limit_usdd"),
    ("audio_speech", {"daily_characters": 2.5}, "daily_characters"),
    ("audio_speech", {"daily_characters": -1}, "daily_characters"),
    ("video_generation", {"daily_warning_percent": 120}, "daily_warning_percent"),
    ("video_generation", {"daily_budget_usd": "5"}, "daily_budget_usd"),
])
def test_an_unknown_or_mistyped_limit_is_refused_at_its_path(mode, limits, path):
    assert _create_problem(mode, limits).startswith(f"{path}: ")


@pytest.mark.parametrize("mode, limits", [("chat", {"budget": {"hard_stop": False}}),
                                          ("image_generation", {"hard_stop": False})])
def test_a_limit_that_does_not_block_keeps_its_sentence(mode, limits):
    assert "not available in this release" in _create_problem(mode, limits)


def test_an_update_that_states_the_mode_is_checked_by_it():
    assert LLModelUpdate(tenant_limits={"daily_images": 5}, mode="image_generation").tenant_limits == {
        "daily_images": 5}
    with pytest.raises(ValidationError):
        LLModelUpdate(tenant_limits={"daily_images": 5}, mode="chat")
    # Without the mode, the service holds it to the row's.
    assert LLModelUpdate(tenant_limits={"daily_images": 5}).tenant_limits == {"daily_images": 5}


@pytest.mark.parametrize("limits, ok", [
    ({"execution": {"daily_limit": 100, "monthly_limit": 1000, "daily_warning_percent": 80}}, True),
    ({"execution": {"daily_limt": 100}}, False),
    ({"frequency": {"max_calls_per_minute": 5}}, False),
    ({"budget": {"daily_limit_usd": 1}}, False),
    ({"execution": {"daily_limit": -1}}, False),
])
def test_a_skills_tenant_limits_are_a_skill_limits_document(limits, ok):
    base = {"name": "check", "description": "Checks", "skill_md_content": "# Check"}
    for build in (lambda: AgentSkillCreate(**base, tenant_limits=limits),
                  lambda: AgentSkillUpdate(tenant_limits=limits)):
        if ok:
            assert build().tenant_limits == limits
        else:
            with pytest.raises(ValidationError) as e:
                build()
            assert [err["loc"] for err in e.value.errors()] == [("tenant_limits",)]


def test_the_api_description_publishes_the_closed_documents():
    create = LLModelCreate.model_json_schema(mode="validation")
    forms = create["properties"]["tenant_limits"]["anyOf"]
    assert {"type": "null"} in forms
    names = {ref["$ref"].rsplit("/", 1)[1] for ref in forms if "$ref" in ref}
    assert names == {ld.model_tenant_limits(m).__name__ for m in (*MEDIA, "chat")}
    for name in names:
        assert create["$defs"][name]["additionalProperties"] is False
    skill = AgentSkillCreate.model_json_schema(mode="validation")
    assert skill["properties"]["tenant_limits"]["anyOf"][0] == {"$ref": "#/$defs/SkillLimitsDocument"}


# ── the service: the mode the row will have ──────────────────────────────


@pytest.mark.parametrize("mode, limits, ok", [
    ("chat", {"daily_images": 5}, False),
    ("image_generation", {"daily_images": 5}, True),
    ("image_generation", None, True),
    ("chat", {"budget": {"daily_limit_usd": 1.0}}, True),
])
def test_the_service_checks_the_limits_by_the_rows_mode(mode, limits, ok):
    from fastapi import HTTPException

    from app.services import llm_models

    if ok:
        llm_models._require_tenant_limits(mode, limits)
        return
    with pytest.raises(HTTPException) as e:
        llm_models._require_tenant_limits(mode, limits)
    assert e.value.status_code == 422 and e.value.detail.startswith("tenant_limits: daily_images: ")


# ── the Model kind ───────────────────────────────────────────────────────


def _spec(mode: str, limits: Any) -> Dict[str, Any]:
    return {"providerRef": {"name": "openai"}, "modelName": "x", "mode": mode, "tenantLimits": limits}


def _kind_problems(spec: Dict[str, Any]):
    try:
        CONFIG_KINDS.handler("Model").spec_model.model_validate(spec)
    except ValidationError as e:
        return [(".".join(map(str, err["loc"])), err["msg"]) for err in e.errors()]
    return []


_SCHEMA: Dict[str, Any] = {}


def _schema_ok(spec: Dict[str, Any]) -> bool:
    if "v" not in _SCHEMA:
        _SCHEMA["v"] = Draft202012Validator(
            CONFIG_KINDS.handler("Model").spec_model.model_json_schema(by_alias=True))
    return _SCHEMA["v"].is_valid(spec)


def _camel(doc: Any) -> Any:
    from app.services.config_as_code.kinds import doc_case

    return doc_case.to_file(doc)


@pytest.mark.parametrize("mode, limits", [
    *[(m, LLM) for m in ("chat", "embedding", "responses")],
    *[(m, {**LLM, **_media(m)}) for m in MEDIA],
    ("chat", None),
])
def test_a_model_document_takes_its_modes_limits_in_camel_case(mode, limits):
    spec = _spec(mode, _camel(limits))
    assert _kind_problems(spec) == [] and _schema_ok(spec)


@pytest.mark.parametrize("mode, limits, path", [
    ("chat", {"budget": {"dailyLimitUsdd": 1}}, "tenantLimits.budget.dailyLimitUsdd"),
    ("chat", {"dailyImages": 5}, "tenantLimits.dailyImages"),
    ("embedding", {"dailyRequests": 5}, "tenantLimits.dailyRequests"),
    ("image_generation", {"dailyCharacters": 5}, "tenantLimits.dailyCharacters"),
    ("image_generation", {"imageGeneration": {"dailyImages": 5}}, "tenantLimits.imageGeneration"),
    ("audio_speech", {"dailyCharacters": 1.5}, "tenantLimits.dailyCharacters"),
    ("video_generation", {"hardStop": False}, "tenantLimits.hardStop"),
])
def test_a_model_document_refuses_a_limit_at_its_path(mode, limits, path):
    spec = _spec(mode, limits)
    problems = _kind_problems(spec)
    assert [p for p, _ in problems] == [path], problems
    assert not _schema_ok(spec), spec


def test_a_model_document_names_members_in_camel_case():
    problems = _kind_problems(_spec("chat", {"budget": {"daily_limit_usd": 1}}))
    assert problems and problems[0][0] == "tenantLimits.budget.daily_limit_usd"
    assert "dailyLimitUsd" in problems[0][1]


def test_without_a_mode_the_schema_reads_the_limits_of_a_chat_model():
    spec = {"providerRef": {"name": "openai"}, "modelName": "x", "tenantLimits": {"dailyImages": 5}}
    assert not _schema_ok(spec)


# ── the models against what the gateway reads ────────────────────────────


@pytest.fixture(scope="module")
def usage_rs() -> str:
    return (core_repo_path() / "src/services/usage.rs").read_text(encoding="utf-8")


def _fn(source: str, signature: str) -> str:
    start = source.index(signature)
    end = source.index("\n}\n", start)
    return source[start:end]


def test_the_media_modes_are_the_gateways(usage_rs):
    arms = dict(re.findall(r'"([a-z_]+)" => Some\(\("[a-z_]+", "([a-z_]+)"\)\)', _fn(usage_rs, "fn media_unit(")))
    assert set(arms) == set(ld.MEDIA_LIMITS) == set(MEDIA)
    for mode, unit_field in arms.items():
        assert unit_field == f"daily_{UNIT[mode]}"


def test_the_media_models_have_the_keys_the_gateway_reads(usage_rs):
    """The keys the media quota and its alerts read for a mode (the day's
    and the month's requests, units and dollars, and the warning
    percentages) are the mode's model's, `hard_stop` aside (always true,
    as in every other limits document)."""
    quota = _fn(usage_rs, "pub async fn enforce_media_quota(")
    alerts = _fn(usage_rs, "async fn evaluate_media_alerts(")
    templates: Set[str] = set(re.findall(r'format!\("\{prefix\}_([a-z_]+)"\)', quota + alerts))
    assert templates == {"requests", "budget_usd", "warning_percent"}, templates
    assert 'unit_field.replacen("daily_", "monthly_", 1)' in quota
    for mode, model in ld.MEDIA_LIMITS.items():
        read = {f"{p}_{t}" for p in ("daily", "monthly") for t in (*templates, UNIT[mode])}
        assert set(model.model_fields) - {"hard_stop"} == read, mode


def test_the_gateway_folds_each_resources_tenant_limits_with_its_family(usage_rs):
    folds = set(re.findall(r'fetch_tenant_limits\(db, "([a-z_]+)", [a-z_]+\)\.await\?,\s*LimitFamily::([A-Za-z]+)',
                           usage_rs))
    # A model's tenant-wide LLM limits are read once per request through the
    # memoized `llm_tenant_limits` (the release's), which reads the model's.
    helper = _fn(usage_rs, "async fn llm_tenant_limits(")
    assert 'fetch_tenant_limits(db, "llm_model", model_id)' in helper
    folds |= {("llm_model", family) for family in
              re.findall(r'llm_tenant_limits\(db, [a-z_]+\)\.await\?,\s*LimitFamily::([A-Za-z]+)', usage_rs)}
    assert folds == {("llm_model", "Llm"), ("llm_model", "Media"), ("agent_skills", "Skill")}, folds
    # A media route runs the LLM preflight (its quota folds the model's
    # tenant-wide LLM sections) before its media quota.
    pipeline = (core_repo_path() / "src/services/multimodal_pipeline.rs").read_text(encoding="utf-8")
    assert "run_preflight(" in _fn(pipeline, "pub async fn multimodal_preflight<")


# ── over the wire: the admin API and the Declarative Configuration API ───


@pytest.fixture(scope="module")
def h():
    from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
    from app.api.v1.endpoints.admin.config import create_config_router
    from app.api.v1.endpoints.admin.llm_models import create_llm_models_router
    from app.core.logging_system import BrutorLogger
    from app.database.models.llm_provider import LlmProvider
    from app.services.llm.model.llm_models_manager import LLModelsManager
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
    from tests.test_config_kind_examples import _NoDiscovery, _encryption

    log = BrutorLogger("test-tenant-limits")
    enc = _encryption()
    for url in throwaway_pg_database("tenant_limits_f33"):
        harness = build_admin_harness([
            create_config_router(log, encryption_service=enc, mcp_server_manager=_NoDiscovery()),
            create_llm_models_router(LLModelsManager(logger=log, encryption_service=enc), log, encryption_service=enc),
            create_agent_skills_admin_router(logger=log),
        ], database_url=url)
        harness.seed(lambda s: s.add(LlmProvider(
            id="prov-openai-t1", tenant_id="t1", key="openai", display_name="OpenAI", is_system=True,
            default_api_url="https://api.openai.com/v1")))
        yield harness
        harness.close()


def _model_body(name: str, mode: str, **over) -> Dict[str, Any]:
    model_name = {"image_generation": "gpt-image-1", "embedding": "text-embedding-3-small"}.get(mode, "gpt-5.2")
    return {"name": name, "provider_id": "prov-openai-t1", "model_name": model_name, "mode": mode,
            "enabled": False, **over}


def _detail(r) -> str:
    detail = r.json()["detail"]
    return detail if isinstance(detail, str) else str(detail)


class TestAdminApi:
    def test_a_model_is_created_and_updated_with_its_modes_limits(self, h):
        r = h.client.post("/v1/admin/llms", json=_model_body("img-1", "image_generation",
                                                             tenant_limits={"daily_images": 5}),
                          headers=h.headers("t1"))
        assert r.status_code in (200, 201), r.text
        model_id = (r.json().get("model") or r.json())["id"]
        r = h.client.patch(f"/v1/admin/llms/{model_id}", json={"tenant_limits": {"daily_images": 6, **LLM}},
                         headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        # A limit of another mode, on an update that does not state the mode:
        # held to the row's.
        r = h.client.patch(f"/v1/admin/llms/{model_id}", json={"tenant_limits": {"daily_characters": 5}},
                         headers=h.headers("t1"))
        assert r.status_code == 422 and "daily_characters" in _detail(r) and "audio_speech" in _detail(r), r.text
        # A new mode the stored limits are not of is refused with them.
        r = h.client.patch(f"/v1/admin/llms/{model_id}", json={"mode": "chat", "model_name": "gpt-5.2"},
                         headers=h.headers("t1"))
        assert r.status_code == 422 and "tenant_limits: daily_images" in _detail(r), r.text

    def test_a_create_with_an_unknown_limit_is_refused(self, h):
        r = h.client.post("/v1/admin/llms", json=_model_body("chat-1", "chat",
                                                             tenant_limits={"budget": {"daily_limt_usd": 1}}),
                          headers=h.headers("t1"))
        assert r.status_code == 422 and "budget.daily_limt_usd" in r.text, r.text

    def test_a_skills_limits_are_held_on_create_and_update(self, h):
        base = {"description": "Checks a refund", "skill_md_content": "# Check\n\nCheck it."}
        r = h.client.post("/v1/admin/agent-skills", json={"name": "tl-check", **base,
                                                          "tenant_limits": {"frequency": {"max_calls_per_minute": 5}}},
                          headers=h.headers("t1"))
        assert r.status_code == 422 and "frequency" in r.text, r.text
        r = h.client.post("/v1/admin/agent-skills", json={"name": "tl-check", **base,
                                                          "tenant_limits": {"execution": {"daily_limit": 5}}},
                          headers=h.headers("t1"))
        assert r.status_code in (200, 201), r.text
        body = r.json()
        skill_id = (body.get("skill") or body)["id"]
        r = h.client.patch(f"/v1/admin/agent-skills/{skill_id}", json={"tenant_limits": {"execution": {"daily": 5}}},
                           headers=h.headers("t1"))
        assert r.status_code == 422 and "execution.daily" in r.text, r.text


def _doc(name: str, mode: str, limits: Any) -> Dict[str, Any]:
    model_name = {"image_generation": "gpt-image-1"}.get(mode, "gpt-5.2")
    return {"apiVersion": "ai.brutor/config/v1", "kind": "Model", "metadata": {"name": name},
            "spec": {"providerRef": {"name": "openai"}, "modelName": model_name, "mode": mode, "enabled": False,
                     "apiKey": {"secretRef": {"env": "OPENAI_API_KEY"}}, "tenantLimits": limits}}


def _post(h, op: str, docs, stack: str):
    return h.client.post(f"/v1/admin/config/{op}", json={"documents": docs, "stack": stack,
                                                         "secrets": {"env:OPENAI_API_KEY": "sk-test-0123456789"}},
                         headers=h.headers("t1"))


class TestModelKind:
    def test_apply_stores_the_product_form_and_export_gives_the_files(self, h):
        from app.database.models.llm_model import LLModel

        limits = {"dailyImages": 5, "monthlyBudgetUsd": 50.0, "budget": {"dailyLimitUsd": 2.5}}
        doc = _doc("img-kind", "image_generation", limits)
        r = _post(h, "apply", [doc], "f33-model")
        assert r.status_code == 200, r.text
        with h.Factory() as s:
            row = s.query(LLModel).filter_by(tenant_id="t1", name="img-kind").one()
            assert row.tenant_limits == {"daily_images": 5, "monthly_budget_usd": 50.0,
                                         "budget": {"daily_limit_usd": 2.5}}
        r = h.client.get("/v1/admin/config/export", params=[("kind", "Model"), ("stack", "f33-model")],
                         headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        exported = r.json()["documents"]
        assert exported[0]["spec"]["tenantLimits"] == limits
        plan = _post(h, "plan", [doc], "f33-model").json()
        assert [x["action"] for x in plan["resources"]] == ["noop"], plan

    def test_a_plan_refuses_a_limit_at_its_path(self, h):
        r = _post(h, "plan", [_doc("chat-kind", "chat", {"dailyImages": 5, "budget": {"dailyLimitUsdd": 1}})],
                  "f33-model-2")
        assert r.status_code == 422, r.text
        problems = {(p["path"], p["code"]) for p in r.json()["detail"]["problems"]}
        assert {p for p, _ in problems} == {"spec.tenantLimits.dailyImages", "spec.tenantLimits.budget.dailyLimitUsdd"}
