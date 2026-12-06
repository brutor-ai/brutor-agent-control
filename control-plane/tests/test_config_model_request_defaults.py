# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A model's request defaults that are documents (`responseFormat`,
`streamOptions`, `tools`) and its `capabilities`, closed.

The gateway injects the three request defaults as stored into a request
that does not set them, so the stored form is the provider's wire form: the
models are held to what the gateway injects and reads (`providers.rs`, the
Messages and Converse converters), a file writes the members in camelCase
and the JSON Schema documents inside them as they are, the kind converts
both ways, and the admin API holds the same models (in the wire's names).
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

import pytest
from jsonschema import Draft202012Validator
from pydantic import BaseModel, ValidationError

from app.api.v1.models.admin import model_request_defaults as rd
from app.api.v1.models.admin.llm_model import LLModelCreate, LLModelResponse, LLModelUpdate
from app.api.v1.models.admin.model_capabilities import ModelCapabilitiesDocument
from app.composition.config_kinds import CONFIG_KINDS
from app.services.config_as_code.kinds import model as model_kind
from tests import test_config_as_code_models_and_servers as f10
from tests.core_repo import core_repo_path
from tests.test_config_as_code_models_and_servers import h  # noqa: F401  (the plan/apply/export harness)

BASE = {"providerRef": {"name": "openai"}, "modelName": "gpt-5.2", "mode": "chat"}
SCHEMA = {"type": "object", "properties": {"order_id": {"type": "string"}, "refund_total": {"type": "number"}},
          "required": ["order_id"], "additionalProperties": False, "$defs": {"money_amount": {"type": "number"}}}
FILE = {
    "responseFormat": {"type": "json_schema", "jsonSchema": {"name": "refund", "description": "A refund",
                                                               "schema": SCHEMA, "strict": True}},
    "streamOptions": {"includeUsage": True, "includeObfuscation": False},
    "tools": [{"type": "function", "function": {"name": "get_order", "description": "Look an order up",
                                                "parameters": SCHEMA, "strict": True}}],
}
WIRE = {
    "response_format": {"type": "json_schema", "json_schema": {"name": "refund", "description": "A refund",
                                                                 "schema": SCHEMA, "strict": True}},
    "stream_options": {"include_usage": True, "include_obfuscation": False},
    "tools": [{"type": "function", "function": {"name": "get_order", "description": "Look an order up",
                                                "parameters": SCHEMA, "strict": True}}],
}


def _source(path: str) -> str:
    return (core_repo_path() / path).read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]


def _fn(source: str, signature: str) -> str:
    start = source.index(signature)
    return source[start:source.index("\n}\n", start)]


def _problems(spec: Dict[str, Any]) -> List[Tuple[str, str]]:
    try:
        CONFIG_KINDS.handler("Model").spec_model.model_validate(spec)
    except ValidationError as e:
        return [(".".join(map(str, err["loc"])), err["msg"]) for err in e.errors()]
    return []


_VALIDATOR: Dict[str, Draft202012Validator] = {}


def agree(spec: Dict[str, Any], valid: bool) -> List[Tuple[str, str]]:
    """The kind's spec model and its published schema both say `valid`."""
    if "v" not in _VALIDATOR:
        _VALIDATOR["v"] = Draft202012Validator(
            CONFIG_KINDS.handler("Model").spec_model.model_json_schema(by_alias=True))
    problems = _problems(spec)
    assert (not problems, _VALIDATOR["v"].is_valid(spec)) == (valid, valid), (spec, problems)
    return problems


# ── the readers ──────────────────────────────────────────────────────────


def test_the_gateway_injects_the_stored_values_verbatim():
    providers = _source("src/services/providers.rs")
    chat = _fn(providers, "pub fn inject_model_defaults(")
    for wire, column in (("response_format", "response_format"), ("stream_options", "stream_options"),
                         ("tools", "tools")):
        assert re.search(rf'if !obj\.contains_key\("{wire}"\)\s*&& let Some\(ref (\w+)\) = model\.{column}\s*\{{\s*'
                         rf'obj\.insert\("{wire}"\.into\(\), \1\.clone\(\)\);', chat), wire
    responses = _fn(providers, "pub fn prepare_responses(")
    assert re.search(r'obj\.insert\("tools"\.into\(\), tools\.clone\(\)\);', responses)
    # The Responses API flattens a function tool: the members it moves are
    # the function's.
    assert 'if let Some(Value::Object(inner_obj)) = t_obj.remove("function")' in responses


def test_the_gateway_reads_these_columns_nowhere_else():
    root = core_repo_path()
    readers = set()
    for path in [*(root / "src").rglob("*.rs"), *(root / "enterprise" / "src").rglob("*.rs")]:
        code = path.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]
        for column in ("response_format", "stream_options", "tools"):
            if re.search(rf"\bmodel\.{column}\b", code):
                readers.add((path.relative_to(root).as_posix(), column))
    assert readers == {("src/services/providers.rs", "response_format"), ("src/services/providers.rs", "stream_options"),
                       ("src/services/providers.rs", "tools")}


def test_the_response_format_types_are_the_ones_the_gateways_converters_read():
    anthropic = _source("src/services/llm_adapter/anthropic.rs")
    start = anthropic.index("let schema = match rf_type {")
    block = anthropic[start:anthropic.index("other =>", start)]
    arms = set(re.findall(r'^\s*"([a-z_]+)" =>', block, re.M))
    assert arms == set(rd.RESPONSE_FORMAT_TYPES)
    for model in (rd.ResponseFormatText, rd.ResponseFormatJsonObject, rd.ResponseFormatJsonSchema):
        assert model.model_fields["type"].annotation.__args__[0] in rd.RESPONSE_FORMAT_TYPES
    # Both converters read the schema at `json_schema.schema` and need it.
    assert 'rf.pointer("/json_schema/schema")' in anthropic
    assert 'f.pointer("/json_schema/schema")' in _source("src/services/bedrock_runtime/converse.rs")
    assert rd.JsonSchemaFormat.model_fields["schema_"].is_required()


def test_the_models_have_openais_members():
    def names(model: type) -> set:
        return {f.alias or n for n, f in model.model_fields.items()}

    assert names(rd.JsonSchemaFormat) == {"name", "description", "schema", "strict"}
    assert names(rd.ResponseFormatJsonSchema) == {"type", "json_schema"}
    assert names(rd.StreamOptionsDocument) == {"include_usage", "include_obfuscation"}
    assert names(rd.FunctionTool) == {"type", "function"}
    assert names(rd.FunctionDefinition) == {"name", "description", "parameters", "strict"}


# ── the kind ─────────────────────────────────────────────────────────────


def test_the_request_defaults_are_taken_in_camel_case_and_the_schemas_as_written():
    agree({**BASE, **FILE}, True)
    agree({**BASE, "responseFormat": {"type": "text"}}, True)
    agree({**BASE, "responseFormat": {"type": "json_object"}}, True)


@pytest.mark.parametrize("member, value, path", [
    ("responseFormat", {"type": "json_schema", "json_schema": {"name": "a", "schema": {}}},
     "responseFormat.json_schema"),
    ("responseFormat", {"type": "json_schema", "jsonSchema": {"name": "a", "schemaz": {}}},
     "responseFormat.jsonSchema.schemaz"),
    ("responseFormat", {"type": "json_schema", "jsonSchema": {"name": "a b", "schema": {}}},
     "responseFormat.jsonSchema.name"),
    ("responseFormat", {"type": "json_schema", "jsonSchema": {"name": "a"}}, "responseFormat.jsonSchema.schema"),
    ("responseFormat", {"type": "jsonObject"}, "responseFormat.type"),
    ("responseFormat", {"type": "text", "jsonSchema": {"name": "a", "schema": {}}}, "responseFormat.jsonSchema"),
    ("streamOptions", {"include_usage": True}, "streamOptions.include_usage"),
    ("streamOptions", {"includeUsage": "yes"}, "streamOptions.includeUsage"),
    ("streamOptions", {"includeUsages": True}, "streamOptions.includeUsages"),
    ("tools", [{"type": "function", "function": {"name": "f", "parameterz": {}}}], "tools.0.function.parameterz"),
    ("tools", [{"type": "web_search"}], "tools.0.type"),
    ("tools", [{"type": "function", "function": {"name": "x" * 65}}], "tools.0.function.name"),
])
def test_a_request_default_in_another_form_is_refused_at_its_path(member, value, path):
    problems = agree({**BASE, member: value}, False)
    assert any(p == path or p.startswith(path) for p, _ in problems), problems


def test_a_snake_member_is_refused_with_the_form_to_write():
    problems = dict(_problems({**BASE, "streamOptions": {"include_usage": True}}))
    assert problems["streamOptions.include_usage"] == "write it as 'includeUsage' (files name members in camelCase)"


def test_a_schemas_own_names_are_never_renamed_nor_refused():
    # Snake property names, `$defs` and `$schema` inside the JSON Schema
    # document are the schema's own.
    product = model_kind.doc_case.to_product(FILE["responseFormat"], opaque=model_kind.OPAQUE["response_format"])
    assert product == WIRE["response_format"]
    tools = model_kind.doc_case.to_product(FILE["tools"], opaque=model_kind.OPAQUE["tools"])
    assert tools == WIRE["tools"]
    back = model_kind.doc_case.to_file(WIRE["response_format"], opaque=model_kind.OPAQUE["response_format"])
    assert back == FILE["responseFormat"]


@pytest.mark.parametrize("bad", [
    {"type": 7},                                            # not a JSON Schema document
    {"type": "object", "properties": {"a": {"minLength": -1}}},
    {f"x{i}": {} for i in range(rd.JSON_SCHEMA_MAX_MEMBERS + 1)},
    {"type": "object", "description": "d" * rd.JSON_SCHEMA_MAX_BYTES},
])
def test_a_json_schema_document_is_checked_and_bounded(bad):
    # Checked at plan time (the JSON Schema meta-schema and the size are
    # beyond what the published schema states; its root bound is in it).
    for spec in ({**BASE, "responseFormat": {"type": "json_schema", "jsonSchema": {"name": "a", "schema": bad}}},
                 {**BASE, "tools": [{"type": "function", "function": {"name": "f", "parameters": bad}}]}):
        assert _problems(spec), spec


def test_a_json_schema_document_too_deep_is_refused():
    deep: Dict[str, Any] = {"type": "object"}
    node = deep
    for _ in range(rd.JSON_SCHEMA_MAX_DEPTH):
        node["properties"] = {"a": {"type": "object"}}
        node = node["properties"]["a"]
    assert "levels deep" in rd.json_schema_problem(deep)
    assert _problems({**BASE, "tools": [{"type": "function", "function": {"name": "f", "parameters": deep}}]})


def test_tools_are_bounded_and_each_function_named_once():
    tool = {"type": "function", "function": {"name": "f"}}
    problems = _problems({**BASE, "tools": [tool, tool]})  # at plan time
    assert "offered twice" in problems[0][1]
    many = [{"type": "function", "function": {"name": f"f{i}"}} for i in range(rd.MAX_TOOLS + 1)]
    agree({**BASE, "tools": many}, False)
    agree({**BASE, "tools": many[:rd.MAX_TOOLS]}, True)


class _Ctx:
    def fingerprint(self, value: str) -> str:  # pragma: no cover - no credential stated
        raise AssertionError("no credential")


def test_the_kind_converts_both_ways():
    handler = CONFIG_KINDS.handler("Model")
    spec = handler.spec_model.model_validate({**BASE, **FILE})
    request = handler._request("m", None, spec, None, None)
    assert {f: getattr(request, f) for f in WIRE} == WIRE  # what the admin API stores, the gateway injects
    out = handler._normalized(_Ctx(), request, "openai", None, None, [], None, 1)
    assert {k: out[k] for k in FILE} == FILE  # what export writes back


def test_the_published_schema_states_the_blocks():
    spec = CONFIG_KINDS.handler("Model").spec_model.model_json_schema(by_alias=True)["properties"]
    rf = spec["responseFormat"]["anyOf"][0]
    variants = {v["properties"]["type"]["const"]: v for v in rf["oneOf"]}
    assert set(variants) == set(rd.RESPONSE_FORMAT_TYPES)
    assert all(v["additionalProperties"] is False for v in variants.values())
    js = variants["json_schema"]["properties"]["jsonSchema"]
    assert js["additionalProperties"] is False and set(js["properties"]) == {"name", "description", "schema", "strict"}
    assert js["properties"]["schema"]["maxProperties"] == rd.JSON_SCHEMA_MAX_MEMBERS
    assert "64 KiB" in js["properties"]["schema"]["description"]
    so = spec["streamOptions"]["anyOf"][0]
    assert so["additionalProperties"] is False and set(so["properties"]) == {"includeUsage", "includeObfuscation"}
    tools = spec["tools"]["anyOf"][0]
    assert tools["maxItems"] == rd.MAX_TOOLS and tools["items"]["additionalProperties"] is False


# ── the admin API ────────────────────────────────────────────────────────


@pytest.mark.parametrize("model", [LLModelCreate, LLModelUpdate])
def test_the_admin_api_holds_the_same_models_in_the_wire_names(model):
    base = {"name": "m", "model_name": "gpt-5.2", "provider": "openai", "mode": "chat"} if model is LLModelCreate \
        else {}
    request = model(**base, **WIRE)
    assert {f: getattr(request, f) for f in WIRE} == WIRE  # kept as sent
    for field, bad in (
        ("response_format", {"type": "json_schema", "jsonSchema": {"name": "a", "schema": {}}}),
        ("response_format", {"type": "json_schema", "json_schema": {"name": "a", "schema": {"type": 7}}}),
        ("stream_options", {"includeUsage": True}),
        ("tools", [{"type": "function", "function": {"name": "f", "parameters": {"type": 7}}}]),
        ("tools", [{"type": "function", "function": {"name": "f"}}] * 2),
        ("capabilities", {"contextWindow": 1}),
        ("capabilities", {"supports_vision": "yes"}),
    ):
        with pytest.raises(ValidationError):
            model(**base, **{field: bad})
    assert model(**base, capabilities={"context_window": 400000, "supports_function_calling": True}).capabilities == {
        "context_window": 400000, "supports_function_calling": True}


def test_the_admin_api_publishes_the_models():
    class Holder(BaseModel):
        create: LLModelCreate
        update: LLModelUpdate
        response: LLModelResponse

    schema = Holder.model_json_schema()
    defs = schema["$defs"]
    assert "ResponseFormatJsonSchema" in defs and "FunctionTool" in defs
    assert "ModelCapabilitiesDocument" in defs
    for name in ("LLModelCreate", "LLModelUpdate", "LLModelResponse"):
        props = defs[name]["properties"]
        assert "$ref" in str(props["capabilities"]), name
        assert "FunctionTool" in str(props["tools"]), name
        assert "include_obfuscation" in str(props["stream_options"]), name


def test_a_capabilities_document_is_the_kinds():
    spec = CONFIG_KINDS.handler("Model").spec_model.model_json_schema(by_alias=True)["properties"]["capabilities"]
    assert spec["anyOf"][0]["additionalProperties"] is False
    assert set(ModelCapabilitiesDocument.model_fields) == {
        model_kind.doc_case.snake(k) for k in spec["anyOf"][0]["properties"]}


# ── plan, apply and export ───────────────────────────────────────────────


def test_plan_apply_and_export_round_trip_the_documents(h):
    """Applied, the admin API stores the wire form (what the gateway
    injects); exported, the file form comes back and plans to nothing."""
    from app.database.models.llm_model import LLModel

    stack = f10._stack()
    doc = f10._model(f"defaults-{stack}", **FILE, modelMetadata={"owner": "ops", "cost_center": "cc-1"},
                     capabilities={"contextWindow": 400000, "supportsFunctionCalling": True})
    r = f10._apply(h, [doc], stack)
    assert r.status_code == 200, r.text
    row = f10._row(h, LLModel, tenant_id="t1", name=doc["metadata"]["name"])
    assert {f: getattr(row, f) for f in WIRE} == WIRE
    assert row.model_metadata == {"owner": "ops", "cost_center": "cc-1"}
    assert row.capabilities == {"context_window": 400000, "supports_function_calling": True}
    exported = [d for d in f10._export(h, "Model", stack=stack)["documents"]
                if d["metadata"]["name"] == doc["metadata"]["name"]]
    assert {k: exported[0]["spec"][k] for k in FILE} == FILE
    assert exported[0]["spec"]["modelMetadata"] == {"owner": "ops", "cost_center": "cc-1"}
    placeholder = exported[0]["spec"]["apiKey"]["secretRef"]["env"]  # export writes a reference
    plan = f10._plan(h, exported, stack, secrets=f10._secrets(**{f"env:{placeholder}": f10.API_KEY})).json()
    assert set(f10._actions(plan).values()) == {"noop"}, plan
    # A member in another form is refused at its path, at plan time.
    r = f10._plan(h, [f10._model(f"bad-{stack}", streamOptions={"include_usage": True})], stack)
    assert r.status_code == 422, r.text
    assert any(p[1] == "spec.streamOptions.include_usage" for p in f10._problems(r)), r.text
