# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The configuration blocks that were still open after the camelCase guard
came in, closed: a server's price table (`toolPricing`), an agent card's
(`taskPricing`) and its tenant-wide A2A limits and policy, a routing
group's scorer overrides (`complexityConfig`), an argument policy's
analyzer settings (`analyzerConfig`, by its analyzer), a model's
`capabilities` and its tenant-wide governance (by its mode), a grant's
constraints (by its action type), a group's media governance (by media
mode) and A2A limits, a guardrail check's overrides by surface.

For each: the model is held to what the product and the gateway read (the
readers' member lists, the gateway's Rust readers, the shared cases), each
member valid in the file's form is taken and one misspelt or in the
product's names is refused at its path, and the kind's published schema
says the same as its spec model, offline.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Tuple

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from app.api.v1.models.admin import governance_documents as gov
from app.api.v1.models.admin import limits_documents as ld
from app.api.v1.models.admin.argument_policy import (
    ANALYZER_CONFIGS,
    SQL_DIALECTS,
    JsonAnalyzerConfig,
    analyzer_config_error,
)
from app.api.v1.models.admin.llm_routing_group import (
    ComplexityBoundaries,
    ComplexityConfigDocument,
    ComplexityWeights,
)
from app.api.v1.models.admin.model_capabilities import ModelCapabilitiesDocument
from app.composition.config_kinds import CONFIG_KINDS
from app.services import grant_constraints
from app.services.config_as_code.kinds import doc_case
from app.services.pricing import documents as price_docs
from app.services.pricing import mcp_pricing, task_pricing
from tests.core_repo import core_repo_path


def _source(path: str) -> str:
    text = (core_repo_path() / path).read_text(encoding="utf-8")
    return text.split("#[cfg(test)]", 1)[0]


def _fn(source: str, signature: str) -> str:
    start = source.index(signature)
    return source[start:source.index("\n}\n", start)]


def _matched(code: str) -> set:
    """The names of the first `matches!(k.as_str(), "a" | "b" ...)` of `code`."""
    found = re.search(r'matches!\(\s*k\.as_str\(\),\s*((?:"[a-z_]+"\s*\|?\s*)+)\)', code)
    assert found, code[:200]
    return set(re.findall(r'"([a-z_]+)"', found.group(1)))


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


def _fields(model: type) -> set:
    return {f.alias or name for name, f in model.model_fields.items()}


# ── price tables ─────────────────────────────────────────────────────────

SERVER = {"baseUrl": "https://crm.example.com", "authType": "none"}
CARD = {"card": {"name": "Refunds", "description": "d", "url": "https://agent.example.com", "version": "1.0.0",
                 "skills": []}}


def test_a_servers_price_table_has_the_members_the_readers_take():
    py = (set(mcp_pricing.MEMBERS), set(mcp_pricing.RESOURCE_MEMBERS), set(mcp_pricing.URI_ENTRY_MEMBERS),
          set(mcp_pricing.PROMPT_MEMBERS))
    assert (_fields(price_docs.McpToolPricingDocument), _fields(price_docs.ResourcePrices),
            _fields(price_docs.ResourceUriPrice), _fields(price_docs.PromptPrices)) == py
    assert _fields(price_docs.ToolPrice) == {"per_call", "charge_on"}
    assert _fields(price_docs.PromptPrice) == {"per_get", "charge_on"}


def test_a_servers_price_table_has_the_members_the_gateway_reads():
    rust = _source("src/services/tool_pricing.rs")
    top = _matched(_fn(rust, "fn parse_mcp("))
    # A stored table also carries `declared`, which the product writes.
    assert top == _fields(price_docs.McpToolPricingDocument) | {"declared"}
    resources = _fn(rust, "    fn parse(obj: &Map<String, Value>) -> Result<ResourcePart, ()>")
    assert set(re.findall(r'k != "([a-z_]+)"', resources)) == _fields(price_docs.ResourcePrices)
    assert _matched(resources) == _fields(price_docs.ResourceUriPrice)
    assert 'k != price_member && k != "charge_on"' in _fn(rust, "fn entry_price(")


def test_a_cards_task_prices_have_the_members_the_readers_take():
    assert _fields(price_docs.TaskPricingDocument) == set(task_pricing.MEMBERS)
    assert _fields(price_docs.TaskPrice) == {"per_task", "charge_on"}
    rust = _fn(_source("src/services/tool_pricing.rs"), "pub fn compile_task(")
    assert _matched(rust) == _fields(price_docs.TaskPricingDocument) | {"declared"}


TOOL_TABLE = {"currency": "EUR", "defaultPerCall": 0.002, "tools": {"get_order": {"perCall": 0.4, "chargeOn": "success"},
                                                                    "ping": {}},
              "resources": {"defaultPerRead": 0, "uris": [{"pattern": "crm://orders/{id}", "perRead": 0.1}]},
              "prompts": {"defaultPerGet": 0.01, "names": {"summary_v2": {"perGet": 0.02}}}, "source": "Order form"}


@pytest.mark.parametrize("path, value", [
    ("defaultPerCall", "0.002"),            # a price is a number, never a string
    ("defaultPerCall", True),
    ("defaultPerCall", -1),
    ("currency", "eur"),
    ("tools.get_order.perCal", 1),
    ("tools.get_order.chargeOn", "always"),
    ("resources.uris", [{"perRead": 0.1}]),  # a pattern is required
    ("prompts.names.summary_v2.perCall", 1),
    ("declared", {}),                       # the product writes it, a file never states it
])
def test_a_servers_price_table_is_closed(path, value):
    agree("MCPServer", {**SERVER, "toolPricing": TOOL_TABLE}, True)
    table = json.loads(json.dumps(TOOL_TABLE))
    target = table
    for part in path.split(".")[:-1]:
        target = target[part]
    target[path.split(".")[-1]] = value
    problems = agree("MCPServer", {**SERVER, "toolPricing": table}, False)
    assert problems[0][0].startswith("toolPricing"), problems


def test_a_tables_identifiers_are_kept_and_its_members_converted_both_ways():
    product = doc_case.to_product(TOOL_TABLE, price_docs.MCP_IDENTIFIER_MAPS)
    assert product["tools"]["get_order"] == {"per_call": 0.4, "charge_on": "success"}
    assert product["prompts"]["names"] == {"summary_v2": {"per_get": 0.02}}
    assert price_docs.McpToolPricingDocument.model_validate(product)
    assert mcp_pricing.read({**product, "currency": "USD"}) is not None
    assert doc_case.to_file(product, price_docs.MCP_IDENTIFIER_MAPS) == TOOL_TABLE
    problems = agree("MCPServer", {**SERVER, "toolPricing": {**TOOL_TABLE, "default_per_call": 1}}, False)
    assert problems == [("toolPricing.default_per_call", "write it as 'defaultPerCall' (files name members in "
                                                         "camelCase)")]


def test_a_cards_task_prices_are_closed():
    good = {"currency": "USD", "defaultPerTask": 0.5, "skills": {"fraud_screen": {"perTask": 1.2}}}
    agree("AgentCard", {**CARD, "taskPricing": good}, True)
    agree("AgentCard", {**CARD, "taskPricing": {**good, "perInvocation": 1}}, False)
    agree("AgentCard", {**CARD, "taskPricing": {**good, "skills": {"x": {"per_task": 1}}}}, False)


# ── a card's and a group's A2A limits and policy ─────────────────────────


@pytest.mark.parametrize("limits, ok", [
    ({"invocations": {"daily_limit": 5, "monthly_limit": 50, "daily_warning_percent": 80, "hard_stop": True},
      "frequency": {"max_calls_per_minute": 3, "burst_limit": 2}, "chain": {"max_delegation_depth": 3}}, True),
    ({"invocations": {"daily_limit": -1}}, False),
    ({"invocations": {"hard_stop": False}}, False),
    ({"invocations": {"daily_warning_percent": 101}}, False),
    ({"frequency": {"max_calls_per_minute": 0}}, False),
    ({"chain": {"max_delegation_depth": 33}}, False),
    ({"chain": {"depth": 3}}, False),
    ({"budget": {}}, False),
])
def test_a2a_limits_are_the_document_the_admin_api_holds(limits, ok):
    from app.database.models.resource_group import validate_a2a_limits

    assert validate_a2a_limits(limits)[0] is ok
    assert ld.problem(ld.A2ALimitsDocument, limits) is None if ok else ld.problem(ld.A2ALimitsDocument, limits)
    agree("AgentCard", {**CARD, "tenantLimits": doc_case.to_file(limits)}, ok)
    agree("ResourceGroup", {"limits": {"a2a": doc_case.to_file(limits)}}, ok)


def test_a2a_governance_has_the_members_the_gateway_reads():
    from app.database.models.resource_group import validate_a2a_governance

    rust = _source("src/services/a2a_governance.rs")
    for section, model in (("capability", gov.A2ACapabilityGovernance), ("data", gov.A2ADataGovernance),
                           ("remote", gov.A2ARemoteGovernance)):
        for member in _fields(model):
            assert f'"{member}"' in rust, member
        assert validate_a2a_governance({section: {"unknown_member": 1}})[0] is False
    agree("AgentCard", {**CARD, "tenantGovernance": {"remote": {"allowedGlobs": ["*.example.com"]}}}, True)
    agree("ResourceGroup", {"governance": {"a2a": {"data": {"denyClassificationz": ["pii"]}}}}, False)


# ── a routing group's scorer overrides ───────────────────────────────────


def test_the_scorer_overrides_are_what_the_gateway_reads():
    rust = _fn(_source("src/services/llm_router.rs"), "fn complexity_config_for(")
    boundaries = set(re.findall(r'b\.get\("([a-z_]+)"\)', rust))
    lists = set(re.findall(r'str_list\("([a-z_]+)"\)', rust))
    weights = set(re.findall(r'set\("([a-z_]+)"', rust))
    assert boundaries == _fields(ComplexityBoundaries)
    assert weights == _fields(ComplexityWeights)
    assert _fields(ComplexityConfigDocument) == lists | {"boundaries", "weights"}


@pytest.mark.parametrize("config, ok", [
    ({"boundaries": {"simpleMax": 0.1}, "weights": {"toolPresence": 0.5}, "simpleKeywords": ["hi"]}, True),
    ({"weights": {"tool_presence": 0.5}}, False),
    ({"weights": {"toolPresence": "high"}}, False),
    ({"boundaries": {"simpleMax": 1.5}}, False),
    ({"tokenSaturation": 100}, False),
])
def test_the_scorer_overrides_are_closed(config, ok):
    agree("RoutingGroup", {"mode": "chat", "complexityConfig": config}, ok)


# ── an argument policy's analyzer settings ───────────────────────────────


POLICY = {"surface": "mcp_input", "target": "server:db/query", "argumentKey": "q"}


def test_each_analyzers_settings_are_what_the_gateway_reads():
    sql = _source("src/services/argument_policy/sql.rs")
    assert set(re.findall(r'c\.get\("([a-z_]+)"\)', _fn(sql, "fn dialect_for("))) == {"dialect"}
    arms = set(re.findall(r'"([a-z]+)"', _fn(sql, "fn dialect_for(").split("match name", 1)[1]))
    assert arms | {"generic"} == set(SQL_DIALECTS)
    module = _source("src/services/argument_policy/mod.rs")
    read = set(re.findall(r'c\.get\("([a-z_]+)"\)', module)) | set(re.findall(r'"(max_[a-z_]+)",', module))
    assert read == _fields(JsonAnalyzerConfig) and 's.get("required")' in module
    analyze = _fn(module, "pub fn analyze(value: &Value, kind: ArgKind, config: Option<&Value>)")
    for analyzer, model in ANALYZER_CONFIGS.items():
        reads_config = f"ArgKind::{analyzer.title()} => " in analyze and (
            re.search(rf"ArgKind::{analyzer.title()} => [^\n]*config", analyze) is not None)
        if analyzer == "path":
            continue  # the path analyzer takes the settings and reads none (`_config`)
        assert reads_config == (model is not None) or analyzer == "json", analyzer


@pytest.mark.parametrize("analyzer, config, ok", [
    ("sql", {"dialect": "postgres"}, True),
    ("sql", {"dialect": "oracle"}, False),
    ("sql", {"maxDepth": 4}, False),
    ("json", {"schema": {"required": ["amount"]}, "strictNumbers": True, "maxLeaves": 4096}, True),
    ("json", {"maxLeaves": 4097}, False),
    ("json", {"max_leaves": 10}, False),
    ("json", {"schema": {"type": "object"}}, False),
    ("url", {"dialect": "postgres"}, False),
    ("shell", {}, True),
])
def test_the_analyzer_settings_are_closed_by_analyzer(analyzer, config, ok):
    spec = {**POLICY, "analyzer": analyzer, "analyzerConfig": config}
    agree("ArgumentPolicy", spec, ok)
    assert (analyzer_config_error(analyzer, doc_case.to_product(config)) is None) == (ok or "max_leaves" in config)


# ── a model's capabilities ───────────────────────────────────────────────


def _seeds():
    import importlib
    import pkgutil

    import app.database.provider_data as seeds

    for module in pkgutil.iter_modules(seeds.__path__):
        get = getattr(importlib.import_module(f"{seeds.__name__}.{module.name}"), "get_models", None)
        if get is not None:
            yield from get()


def test_every_capability_the_catalogue_writes_is_a_member_of_its_type():
    from app.database.init_llms import CAPABILITY_FLAGS

    names = set()
    for seed in _seeds():
        capabilities = seed.get("capabilities") or {}
        ModelCapabilitiesDocument.model_validate(capabilities)
        names |= set(capabilities)
    assert names | set(CAPABILITY_FLAGS) == _fields(ModelCapabilitiesDocument)


def test_every_capability_the_gateway_reads_is_a_member():
    read = set()
    for path in ("src/services/providers.rs", "src/routes/llm.rs", "src/services/llm_adapter/openai_family.rs",
                 "src/services/llm_adapter/anthropic.rs"):
        source = _source(path)
        read |= set(re.findall(r'capability\(\s*[a-z_]+,\s*"([a-z_]+)"\)', source))
        read |= set(re.findall(r'\b(?:capabilities|caps)\b[^;]{0,120}?\.get\("([a-z_]+)"\)', source, re.S))
        read |= set(re.findall(r'_CAPABILITY: &str = "([a-z_]+)"', source))
    assert {"requires_responses_api", "temperature_locked", "supports_function_calling", "supports_reasoning",
            "tools_require_reasoning_effort_none", "supports_response_schema"} <= read
    assert read - _fields(ModelCapabilitiesDocument) == set()


def test_a_models_capabilities_are_closed_and_camel_case():
    base = {"providerRef": {"name": "openai"}, "modelName": "gpt-5.2", "mode": "chat"}
    agree("Model", {**base, "capabilities": {"contextWindow": 400000, "supportsFunctionCalling": True}}, True)
    agree("Model", {**base, "capabilities": {"context_window": 400000}}, False)
    agree("Model", {**base, "capabilities": {"contextWindows": 400000}}, False)
    agree("Model", {**base, "capabilities": {"supportsVision": "yes"}}, False)


# ── a model's tenant-wide governance, by its mode ────────────────────────


MODEL = {"providerRef": {"name": "openai"}, "modelName": "m"}


@pytest.mark.parametrize("mode, governance, ok", [
    ("chat", {"temperature": {"max": 0.7}, "toolUse": {"allowedTools": ["search"]}}, True),
    ("chat", {"voiceWhitelist": ["alloy"]}, False),
    ("chat", {"toolUse": {"maxToolCalls": 3}}, False),
    ("responses", {"contextWindow": {"maxOutputTokens": 100}}, True),
    ("audio_speech", {"voiceWhitelist": ["alloy"], "speedMax": 2}, True),
    ("audio_speech", {"sizeWhitelist": ["1024x1024"]}, False),
    ("audio_speech", {"temperature": {"max": 0.7}}, False),
    ("image_generation", {"maxN": 2, "sizeWhitelist": ["1024x1024"]}, True),
    ("video_generation", {"requireImageInput": True, "maxDurationSeconds": 8}, True),
    ("audio_transcription", {"requirePromptGuardrail": False}, False),
    ("embedding", {"dimWhitelist": [256, 1024], "maxBatchSize": 64}, True),
    ("embedding", {"maxInputTokensPerItem": 512}, False),
])
def test_a_models_tenant_governance_is_its_modes(mode, governance, ok):
    agree("Model", {**MODEL, "mode": mode, "tenantGovernance": governance}, ok)
    product = doc_case.to_product(governance)
    assert (gov.model_tenant_governance_problem(mode, product) is None) is ok


def test_the_admin_api_holds_a_models_tenant_governance_to_its_mode():
    from app.api.v1.models.admin.llm_model import LLModelCreate

    base = {"name": "m", "model_name": "m", "provider": "openai"}
    LLModelCreate(**base, mode="audio_speech", tenant_governance={"voice_whitelist": ["alloy"]})
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        # The mode-keyed form the gateway never reads on a model.
        LLModelCreate(**base, mode="audio_speech", tenant_governance={"audio_speech": {"voice_whitelist": ["a"]}})
    with pytest.raises(ValidationError):
        LLModelCreate(**base, mode="chat", tenant_governance={"voice_whitelist": ["alloy"]})


# ── a group's media governance ───────────────────────────────────────────


def test_each_modes_media_governance_is_what_the_gateway_enforces():
    rust = _source("src/services/media_governance.rs")
    merged = set(re.findall(r'"([a-z_]+)"', _fn(rust, "fn media_field_rule(")))
    refused = {"require_prompt_guardrail", "max_input_tokens_per_item"}  # not available, refused when stated
    enforced = set()
    for mode, model in gov.MEDIA_GOVERNANCE.items():
        reads = set(re.findall(r'g\s*\.get\("([a-z_]+)"\)', _fn(rust, f"pub fn enforce_{mode}(")))
        assert reads == _fields(model) - refused, mode
        enforced |= reads
    assert enforced == merged
    assert set(gov.MediaGovernanceDocument.model_fields) == set(gov.MEDIA_GOVERNANCE)


@pytest.mark.parametrize("media, ok", [
    ({"audio_speech": {"voiceWhitelist": ["alloy"], "maxInputCharacters": 4000}}, True),
    ({"embedding": {"dimWhitelist": [256]}}, True),
    ({"audio_speech": {"voice_whitelist": ["alloy"]}}, False),
    ({"audioSpeech": {"voiceWhitelist": ["alloy"]}}, False),
    ({"image_generation": {"voiceWhitelist": ["alloy"]}}, False),
    ({"chat": {"maxN": 1}}, False),
    ({"audio_transcription": {"requirePromptGuardrail": False}}, False),
    ({"embedding": {"maxInputTokensPerItem": 5}}, False),
])
def test_a_groups_media_governance_is_closed_per_mode(media, ok):
    agree("ResourceGroup", {"governance": {"media": media}}, ok)
    from app.api.v1.models.admin.resource_group import MediaGlobalGovernanceUpdate

    product = doc_case.to_product(media, top_verbatim=True)
    if "audioSpeech" in media:
        product = media
    try:
        MediaGlobalGovernanceUpdate(media_global_governance=product)
        admin_ok = True
    except ValidationError:
        admin_ok = False
    assert admin_ok is ok or "voice_whitelist" in json.dumps(media)


# ── a grant's constraints, by its action type ────────────────────────────


def _cases():
    path = core_repo_path() / "tests" / "fixtures" / "grant_constraint_cases.json"
    return json.loads(path.read_text(encoding="utf-8"))["validation_cases"]


def test_the_constraint_models_agree_with_the_rules_on_every_shared_case():
    cases = _cases()
    assert cases
    for case in cases:
        action, constraints = case["action_type"], case["constraints"]
        expected = not grant_constraints.validate(action, constraints)
        assert (case["expect"] == "ok") is expected, case["name"]
        if not isinstance(constraints, dict):
            continue
        spec = {"actionType": action, "target": "*", "effect": "allow",
                "constraints": doc_case.to_file(constraints)}
        problems = _problems("AgentIdentity", {"grants": [spec]})
        assert (not problems) is expected, (case["name"], problems)
        # JSON has one kind of number: a schema reads 2.0 as the integer 2,
        # which the gateway refuses as a fraction's form; the model does too.
        if "float" not in case["name"]:
            assert _schema_ok("AgentIdentity", {"grants": [spec]}) is expected, case["name"]


def test_the_constraint_models_have_the_keys_of_each_action_type():
    for action, keys in grant_constraints.KEYS.items():
        assert _fields(grant_constraints.MODELS[action]) == set(keys), action


# ── a guardrail check's overrides by surface ─────────────────────────────


@pytest.mark.parametrize("check, override, ok", [
    ("pii", {"action": "redact", "provider": "presidio", "threshold": 0.6}, True),
    ("pii", {"actoin": "redact"}, False),
    ("secrets", {"provider": "presidio"}, False),
    ("bannedWords", {"words": ["x", {"word": "y", "action": "warn"}]}, True),
    ("bannedWords", {"words": [{"wrd": "y"}]}, False),
])
def test_a_checks_overrides_by_surface_are_closed(check, override, ok):
    agree("Guardrail", {"surfaces": ["chat_input"], "builtin": {check: {"perSurface": {"chat_input": override}}}}, ok)
