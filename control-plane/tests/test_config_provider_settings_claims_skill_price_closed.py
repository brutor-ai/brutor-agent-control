# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Three configuration blocks closed: a guardrail provider's settings
(`providers[].config`, one closed model per provider), a workload's pinned
claims (`credential.requiredClaims`, a map keyed by claim names of string,
integer or boolean values) and a skill's declared price (`Skill.spec.pricing`).

For each: the model is held to what the gateway reads (its Rust readers),
a member valid in the file's form is taken and one misspelt, in the
product's names or of another provider is refused at its path, the kind's
published schema says the same as its spec model, and the admin API holds
the same model. A pinned decimal (1.0) is refused with the integer to
write, by the kind, the admin API and the check endpoint, because the
gateway compares a pinned value with the token's by JSON type.

The plan/apply/export round trip of a skill's price runs on the
configuration API (sqlite here, Postgres with `BRUTOR_PG_TESTS=1`).
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Tuple

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from app.api.v1.models.admin import guardrail_provider_settings as gps
from app.api.v1.models.admin.guardrail import GuardrailProviderConfig
from app.composition.config_kinds import CONFIG_KINDS
from app.services import workload_presets as wp
from app.services.config_as_code.kinds import doc_case
from app.services.config_as_code.kinds.price_tables import SKILL_PRICING
from app.services.pricing import documents as price_docs
from app.services.pricing import skill_pricing
from tests.core_repo import core_repo_path


def _source(path: str) -> str:
    text = (core_repo_path() / path).read_text(encoding="utf-8")
    return text.split("#[cfg(test)]", 1)[0]


def _fn(source: str, signature: str) -> str:
    start = source.index(signature)
    return source[start:source.index("\n    }\n", start)]


def _problems(kind: str, spec: Dict[str, Any]) -> List[Tuple[str, str]]:
    try:
        CONFIG_KINDS.handler(kind).spec_model.model_validate(spec)
    except ValidationError as e:
        return [(".".join(map(str, err["loc"])), err["msg"]) for err in e.errors()]
    return []


_VALIDATORS: Dict[str, Draft202012Validator] = {}


def _schema_ok(kind: str, spec: Dict[str, Any]) -> bool:
    if kind not in _VALIDATORS:
        _VALIDATORS[kind] = Draft202012Validator(CONFIG_KINDS.handler(kind).spec_model.model_json_schema(by_alias=True))
    return _VALIDATORS[kind].is_valid(spec)


def agree(kind: str, spec: Dict[str, Any], valid: bool) -> List[Tuple[str, str]]:
    """The kind's spec model and its published schema both say `valid`."""
    problems = _problems(kind, spec)
    assert (not problems, _schema_ok(kind, spec)) == (valid, valid), (kind, spec, problems)
    return problems


# ── a guardrail provider's settings ──────────────────────────────────────

#: The function of each provider's detector that reads the entry.
_READERS = {
    "bedrock": ("src/services/guardrails/bedrock.rs", "pub fn build(entry: &Value, http: HttpClient)"),
    "presidio": ("src/services/guardrails/presidio.rs", "pub fn build(entry: &Value, http: HttpClient)"),
    "custom": ("src/services/guardrails/custom.rs", "pub fn build(entry: &Value, http: HttpClient)"),
    "lakera": ("src/services/guardrails/prompt_injection.rs", "    fn build(\n"),
    "openai_moderation": ("src/services/guardrails/toxic.rs", "    pub fn build(\n"),
}


def _config_reads(provider: str) -> set:
    path, signature = _READERS[provider]
    # The whole file: a module may hold a test module before the reader.
    code = _fn((core_repo_path() / path).read_text(encoding="utf-8"), signature)
    assert '.get("config")' in code, provider
    return set(re.findall(r'c\.get\("([a-z_]+)"\)', code)) | set(re.findall(r'cfg_str\("([a-z_]+)"\)', code))


@pytest.mark.parametrize("provider", sorted(gps.PROVIDER_CONFIGS))
def test_each_providers_settings_are_what_its_detector_reads(provider):
    assert set(gps.PROVIDER_CONFIGS[provider].model_fields) == _config_reads(provider)


def test_a_bedrock_entrys_secrets_are_its_configs_and_never_its_settings():
    from app.services.guardrails import provider_secrets

    secrets = set(provider_secrets.CONFIG_SECRET_KEYS)
    assert set(gps.BedrockGuardrailConfig.model_fields) - set(gps.BedrockGuardrailSettings.model_fields) == secrets
    assert gps.PROVIDER_SETTINGS["bedrock"] is gps.BedrockGuardrailSettings
    assert set(provider_secrets.BEDROCK_REQUIRED) <= set(gps.BedrockGuardrailConfig.model_fields)


GUARDRAIL = {"surfaces": ["chat_input"]}


def _entry(provider: str, config: Any, **extra) -> Dict[str, Any]:
    return {**GUARDRAIL, "providers": [{"provider": provider, "config": config, **extra}]}


@pytest.mark.parametrize("provider, config, ok", [
    ("bedrock", {"guardrailId": "gr-1", "guardrailVersion": "3", "region": "eu-west-1", "awsAccessKeyId": "AKIAX",
                 "timeoutMs": 4000}, True),
    ("bedrock", {"guardrailVersion": "latest"}, False),
    ("bedrock", {"guardrail_id": "gr-1"}, False),              # the product's names, never the file's
    ("bedrock", {"guardrailIdentifier": "gr-1"}, False),       # AWS's name is not Brutor's setting
    ("presidio", {"language": "en", "scoreThreshold": 0.4, "entities": ["EMAIL_ADDRESS"], "timeoutMs": 3000}, True),
    ("presidio", {"scoreThreshold": 1.5}, False),
    ("presidio", {"scoreThreshold": "0.5"}, False),
    ("presidio", {"entities": [""]}, False),
    ("presidio", {"guardrailId": "gr-1"}, False),             # another provider's setting
    ("custom", {"authHeader": "X-Api-Key", "timeoutMs": 2500}, True),
    ("custom", {"authHeader": "X Api Key"}, False),
    ("lakera", {"timeoutMs": 1500}, True),
    ("lakera", {"timeoutMs": 50}, False),
    ("lakera", {"language": "en"}, False),
    ("openai_moderation", {"timeoutMs": 2000}, True),
    ("openai_moderation", {"apiKey": "sk"}, False),            # the key is the entry's apiKey
])
def test_a_providers_settings_are_closed_per_provider(provider, config, ok):
    problems = agree("Guardrail", _entry(provider, config), ok)
    if not ok:
        assert problems[0][0].startswith("providers.0.config"), problems


def test_a_decimal_timeout_is_refused_and_published_as_an_exact_integer():
    # The gateway reads the timeout as an integer and ignores 1500.0: refused,
    # and marked for the CLI (JSON Schema's `integer` takes 1500.0).
    problems = _problems("Guardrail", _entry("lakera", {"timeoutMs": 1500.0}))
    assert problems == [("providers.0.config.timeoutMs", "Input should be a valid integer")]
    schema = gps.LakeraGuardrailConfig.model_json_schema()["properties"]["timeout_ms"]
    assert schema["x-brutor-exact-integer"] is True and schema["type"] == "integer"


def test_a_setting_in_the_products_names_is_refused_with_the_form_to_write():
    problems = agree("Guardrail", _entry("bedrock", {"guardrail_id": "gr-1"}), False)
    assert problems == [("providers.0.config.guardrail_id",
                         "write it as 'guardrailId' (files name members in camelCase)")]


@pytest.mark.parametrize("member", ["awsSecretAccessKey", "aws_session_token"])
def test_a_secret_in_config_is_sent_to_secrets(member):
    problems = _problems("Guardrail", _entry("bedrock", {member: "x"}))
    assert len(problems) == 1 and "state it under `secrets` as a secretRef" in problems[0][1], problems


def test_the_settings_are_converted_both_ways():
    file = {"guardrailId": "gr-1", "region": "eu-west-1", "awsAccessKeyId": "AKIAX", "timeoutMs": 4000}
    product = doc_case.to_product(file)
    assert product == {"guardrail_id": "gr-1", "region": "eu-west-1", "aws_access_key_id": "AKIAX",
                       "timeout_ms": 4000}
    assert gps.provider_config_error("bedrock", product) is None
    assert doc_case.to_file(product) == file


def test_the_published_settings_are_closed_and_tied_to_the_provider():
    schema = CONFIG_KINDS.handler("Guardrail").spec_model.model_json_schema(by_alias=True)
    provider = schema["$defs"]["GuardrailProvider"]
    variants = provider["properties"]["config"]["anyOf"]
    assert all(v.get("additionalProperties") is False for v in variants if v.get("type") == "object")
    ties = {t["if"]["properties"]["provider"]["const"]: t["then"]["properties"]["config"]["anyOf"][0]
            for t in provider["allOf"] if "const" in t["if"].get("properties", {}).get("provider", {})}
    assert set(ties) == set(gps.PROVIDER_SETTINGS)
    assert set(ties["bedrock"]["properties"]) == {"guardrailId", "guardrailVersion", "region", "awsAccessKeyId",
                                                  "timeoutMs"}
    assert set(ties["lakera"]["properties"]) == {"timeoutMs"}


@pytest.mark.parametrize("provider, config, refused", [
    ("bedrock", {"guardrail_id": "gr-1", "region": "eu-west-1", "aws_access_key_id": "AKIAX",
                 "aws_secret_access_key": "s", "aws_session_token": None}, None),
    ("presidio", {"score_threshold": 0.4, "language": "en"}, None),
    ("presidio", {"score_threshold": 0.4, "header": "x"}, "config.header: presidio reads no setting 'header'"),
    ("custom", {"auth_header": "X-Key", "timeout_ms": "3000"}, "config.timeout_ms"),
    ("lakera", {"timeoutMs": 2000}, "config.timeoutMs: lakera reads no setting"),
    ("bedrock", {"guardrailIdentifier": "gr-1"}, "config.guardrailIdentifier"),
    ("Bedrock", {"guardrailIdentifier": "gr-1"}, "config.guardrailIdentifier"),
])
def test_the_admin_api_holds_each_providers_settings(provider, config, refused):
    """The save's check (`configs.refuse_unread_settings`, 422
    `guardrail_provider_config_invalid`) and the probe's."""
    from app.core.refusal import Refusal
    from app.services.guardrails import configs

    found = gps.provider_config_error(provider, config)
    assert (found is None) == (refused is None) and (refused is None or found.startswith(refused)), found
    if refused is None:
        configs.refuse_unread_settings([{"provider": provider, "config": config}])
    else:
        with pytest.raises(Refusal):
            configs.refuse_unread_settings([{"provider": provider, "config": config}])
    GuardrailProviderConfig(provider=provider, config=config)  # the request model takes it; the save decides


def test_the_admin_api_publishes_the_settings_of_every_provider():
    schema = GuardrailProviderConfig.model_json_schema()["properties"]["config"]
    titles = {v.get("title") for v in schema["anyOf"]}
    assert titles == {m.__name__ for m in gps.PROVIDER_CONFIGS.values()} | {None}
    assert all(v.get("additionalProperties") is False for v in schema["anyOf"] if v.get("type") == "object")


# ── a workload's pinned claims ───────────────────────────────────────────

IDENTITY = {"memberOf": []}


def _claims(claims: Any) -> Dict[str, Any]:
    return {**IDENTITY, "credential": {"requiredClaims": claims}}


@pytest.mark.parametrize("claims, problem", [
    ({"run_attempt": 1.0}, "1.0 is a decimal number: a pinned claim is a string, an integer or a boolean only "
                           "(a token's value is compared with its type); write the integer 1"),
    ({"run_attempt": -3.0}, "write the integer -3"),
    ({"run_attempt": 1e3}, "write the integer 1000"),
    ({"run_attempt": 1.5}, "1.5 is not an integer"),
    ({"run_attempt": float("inf")}, "inf is not an integer"),
    ({"run_attempt": 2 ** 64}, "an integer value is between"),
    ({"run_attempt": -(2 ** 63) - 1}, "an integer value is between"),
    ({"run_attempt": [1]}, "the value must be a string, an integer or a boolean"),
])
def test_a_pinned_claim_is_a_string_an_integer_or_a_boolean(claims, problem):
    with pytest.raises(wp.RequiredClaimsInvalid) as e:
        wp.check_required_claims(claims)
    assert e.value.problems[0]["member"] == "run_attempt"
    assert problem in e.value.problems[0]["problem"]


@pytest.mark.parametrize("claims", [
    {"run_attempt": 1, "ok": True, "repo": "acme/x", "big": 2 ** 64 - 1, "low": -(2 ** 63), "empty": ""},
    {"job_workflow_ref": "acme/x/.github/workflows/deploy.yml@refs/heads/main"},
])
def test_integers_strings_and_booleans_are_pinned(claims):
    wp.check_required_claims(claims)
    agree("AgentIdentity", _claims(claims), True)


def test_the_kind_refuses_a_pinned_decimal_at_the_claim_with_the_integer_to_write():
    problems = _problems("AgentIdentity", _claims({"repository": "acme/x", "run_attempt": 1.0}))
    assert problems == [("credential.requiredClaims.run_attempt",
                         "1.0 is a decimal number: a pinned claim is a string, an integer or a boolean only (a "
                         "token's value is compared with its type); write the integer 1")]
    # JSON Schema's `integer` takes 1.0 (the CLI refuses it, by `x-brutor-exact-integer`); 1.5 it refuses.
    assert _schema_ok("AgentIdentity", _claims({"run_attempt": 1.0}))
    agree("AgentIdentity", _claims({"run_attempt": 1.5}), False)


@pytest.mark.parametrize("claims", [
    {}, {f"c{i}": "v" for i in range(21)}, {"iss": "x"}, {"": "v"}, {"x" * 129: "v"}, {"a": "x" * 1025},
    {"a": None}, {"a": {"b": 1}},
])
def test_the_published_claims_schema_refuses_what_the_check_refuses(claims):
    agree("AgentIdentity", _claims(claims), False)


def test_the_claims_are_a_map_keyed_by_claim_names_and_published_as_one():
    schema = CONFIG_KINDS.handler("AgentIdentity").spec_model.model_json_schema(by_alias=True)
    block = schema["$defs"]["AgentCredential"]["properties"]["requiredClaims"]["anyOf"][0]
    assert {k: v for k, v in block.items() if k != "description"} == {
        k: v for k, v in wp.REQUIRED_CLAIMS_SCHEMA.items() if k != "description"}
    assert "properties" not in block  # claim names are the issuer's, never renamed or listed
    integer = next(b for b in block["additionalProperties"]["anyOf"] if b["type"] == "integer")
    assert integer["x-brutor-exact-integer"] is True
    assert (integer["minimum"], integer["maximum"]) == (-(2 ** 63), 2 ** 64 - 1)


def test_the_admin_api_publishes_the_same_claims_schema():
    from app.api.v1.models.admin.agent_identity import AgentIdentityCreateRequest, AgentIdentityUpdateRequest

    for model in (AgentIdentityCreateRequest, AgentIdentityUpdateRequest):
        published = model.model_json_schema()["properties"]["required_claims"]["anyOf"][0]
        assert published["additionalProperties"] == wp.REQUIRED_CLAIMS_SCHEMA["additionalProperties"]


# ── a skill's declared price ─────────────────────────────────────────────


def test_a_skills_price_has_the_members_the_readers_take():
    assert set(price_docs.SkillPricingDocument.model_fields) == set(skill_pricing.MEMBERS)
    rust = _source("src/services/tool_pricing.rs")
    start = rust.index('"currency" | "per_invocation"')
    members = set(re.findall(r'"([a-z_]+)"', rust[start:rust.index(")", start)]))
    assert members == set(skill_pricing.MEMBERS) | {"declared"}


SKILL = {"source": "./skills/refund-check"}
PRICE = {"currency": "EUR", "perInvocation": 0.15, "chargeOn": "success", "source": "Sanctions API"}


@pytest.mark.parametrize("pricing, ok", [
    (PRICE, True),
    ({"currency": "USD"}, True),                     # a table without a price: unpriced
    ({**PRICE, "perInvocation": "0.15"}, False),
    ({**PRICE, "perInvocation": -1}, False),
    ({**PRICE, "chargeOn": "always"}, False),
    ({**PRICE, "currency": "eur"}, False),
    ({**PRICE, "perCall": 1}, False),
    ({**PRICE, "declared": {}}, False),              # the product writes it, a file never states it
    ({"perInvocation": 1}, False),                   # a currency is required
])
def test_a_skills_price_is_closed(pricing, ok):
    problems = agree("Skill", {**SKILL, "pricing": pricing}, ok)
    if not ok:
        assert problems[0][0].startswith("pricing"), problems


def test_a_skills_price_is_converted_both_ways():
    product = SKILL_PRICING.to_product(PRICE)
    assert product == {"currency": "EUR", "per_invocation": 0.15, "charge_on": "success", "source": "Sanctions API"}
    assert SKILL_PRICING.to_file(product) == PRICE
    problems = agree("Skill", {**SKILL, "pricing": {**PRICE, "per_invocation": 1}}, False)
    assert problems[0] == ("pricing.per_invocation", "write it as 'perInvocation' (files name members in camelCase)")


def test_a_readers_refusal_names_the_member_as_the_file_writes_it():
    problem = SKILL_PRICING.problem("Skill/x", "spec.pricing", {
        "code": skill_pricing.REFUSAL_CODE, "field": "per_invocation",
        "message": "per_invocation has more decimals than USD allows"})
    assert (problem.path, problem.message) == ("spec.pricing.perInvocation",
                                               "perInvocation has more decimals than USD allows")


# ── the configuration API: a pinned decimal and a skill's price ──────────


@pytest.fixture(scope="module")
def h():
    from app.api.v1.endpoints.admin.agent_identities import create_agent_identities_router
    from app.api.v1.endpoints.admin.config import create_config_router
    from app.core.logging_system import BrutorLogger
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

    log = BrutorLogger("test-config-f37c")
    for url in throwaway_pg_database("config_as_code_f37c"):
        harness = build_admin_harness([create_config_router(log), create_agent_identities_router(log)],
                                      database_url=url)
        yield harness
        harness.close()


def _raw(h, path: str, body: str):
    """A request body as written, so a decimal stays one (1.0, never 1)."""
    return h.client.post(path, content=body.encode(), headers={**h.headers("t1"), "content-type": "application/json"})


def test_the_admin_api_refuses_a_pinned_decimal_and_takes_the_integer(h):
    refused = _raw(h, "/v1/admin/agent-identities", '{"name": "decimal-bot", "required_claims": {"run_attempt": 1.0}}')
    assert refused.status_code == 422, refused.text
    detail = refused.json()["detail"]
    assert detail["code"] == "required_claims_invalid"
    assert detail["problems"] == [{"member": "run_attempt", "problem": (
        "1.0 is a decimal number: a pinned claim is a string, an integer or a boolean only (a token's value is "
        "compared with its type); write the integer 1")}]
    checked = _raw(h, "/v1/admin/agent-identities/required-claims/check", '{"required_claims": {"run_attempt": 1.0}}')
    assert checked.status_code == 200 and checked.json()["problems"] == detail["problems"]
    taken = _raw(h, "/v1/admin/agent-identities", '{"name": "integer-bot", "required_claims": {"run_attempt": 1}}')
    assert taken.status_code == 201, taken.text
    assert taken.json()["required_claims"] == {"run_attempt": 1}
    bot = taken.json()["id"]
    patched = h.client.patch(f"/v1/admin/agent-identities/{bot}", content=b'{"required_claims": {"run_attempt": 2.0}}',
                             headers={**h.headers("t1"), "content-type": "application/json"})
    assert patched.status_code == 422 and "write the integer 2" in patched.text


def test_the_configuration_api_refuses_a_pinned_decimal_at_its_path(h):
    doc = {"apiVersion": "ai.brutor/config/v1", "kind": "AgentIdentity", "metadata": {"name": "plan-decimal-bot"},
           "spec": {"credential": {"requiredClaims": {"run_attempt": 1.0}}}}
    body = json.dumps({"documents": [doc], "stack": "f37c-claims"})
    assert "1.0" in body
    r = _raw(h, "/v1/admin/config/plan", body)
    assert r.status_code == 422, r.text
    problems = [(p["path"], p["message"]) for p in r.json()["detail"]["problems"]]
    assert problems == [("spec.credential.requiredClaims.run_attempt",
                         "1.0 is a decimal number: a pinned claim is a string, an integer or a boolean only (a "
                         "token's value is compared with its type); write the integer 1")]
