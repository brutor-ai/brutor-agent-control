# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
One key style for every `ai.brutor/config/v1` document: member names are
camelCase at every depth, the blocks a kind carries included (a model's and
an MCP server's tenant-wide limits and governance, a run policy's rule, a
group's limits and governance). The admin API keeps its own style: a kind
converts a block to the product's names on the way in and back on the way
out, and a member written in another form is refused with the form to
write (no aliases).

The guard walks every kind's published schema (`GET /v1/admin/config/schema`)
and refuses a property name that is not camelCase. Identifiers are not
member names and keep the product's spelling: the terms of an operating
envelope (and its parameterised terms) and the media modes keying a group's
media limits and media governance; each is allowed only in its own block and
only for its own vocabulary.

And no block is open: every object a kind publishes states its members
(`additionalProperties: false`) or is a map keyed by identifiers whose values
are typed (a label's value, a tool's price). The objects still open are the
ones listed in `STILL_OPEN`, each open by design and bounded (an A2A
extension's params and a card signature's header, the JSON Schema documents
of a model's request defaults, operator metadata): the list is exact, so a
new open block fails and one closed is struck from it.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterator, List, Tuple

import pytest
from pydantic import ValidationError

from app.api.v1.models.admin import governance_documents as gov
from app.api.v1.models.admin import limits_documents as ld
from app.composition.config_kinds import CONFIG_KINDS
from app.services import ai_system_envelope as env
from app.services.config_as_code.kinds import closed, doc_case
from tests.admin_endpoint_harness import build_admin_harness

CAMEL = re.compile(closed.CAMEL_NAME)


# ── the guard ────────────────────────────────────────────────────────────


def _names(node: Any, path: Tuple[str, ...]) -> Iterator[Tuple[Tuple[str, ...], str]]:
    """(the path of the object, a property name) of every property name a
    schema states: `properties`, `patternProperties` and `required`."""
    if isinstance(node, list):
        for i, item in enumerate(node):
            yield from _names(item, path + (str(i),))
        return
    if not isinstance(node, dict):
        return
    for key, item in node.items():
        if key in ("properties", "patternProperties") and isinstance(item, dict):
            for name, sub in item.items():
                if key == "patternProperties":
                    # A pattern names members by its literal head (`^term:`);
                    # one without (a map keyed by identifiers) names none.
                    head = re.match(r"\^([A-Za-z][A-Za-z0-9_]*)", name)
                    if head:
                        yield path, head.group(1)
                else:
                    yield path, name
                yield from _names(sub, path + (name,))
        elif key == "required" and isinstance(item, list):
            for name in item:
                yield path, name
        elif key not in ("examples", "default", "const", "enum"):
            yield from _names(item, path + (key,))


def _published(client, headers) -> Dict[str, Any]:
    r = client.get("/v1/admin/config/schema", headers=headers)
    assert r.status_code == 200, r.text
    return r.json()["kinds"]


def _identifier(path: Tuple[str, ...], name: str) -> bool:
    """`name` is an identifier of the block at `path`: an envelope term of
    the envelope, a media mode of a group's media limits."""
    if path[:4] == ("AISystem", "spec", "envelope", "anyOf"):
        return name in env.ENVELOPE_TERMS
    if path[-5:-1] == ("GroupLimits", "media", "anyOf", "0") or path[-4:] == ("GroupLimits", "media", "anyOf", "0"):
        return name in ld.MEDIA_LIMITS
    if path[-4:] == ("GroupGovernance", "media", "anyOf", "0"):
        return name in gov.MEDIA_GOVERNANCE
    return False


def snake_names(kinds: Dict[str, Any]) -> List[str]:
    out = []
    for kind, schema in kinds.items():
        for path, name in _names(schema, (kind,)):
            if not CAMEL.fullmatch(name) and not _identifier(path, name):
                out.append(f"{'/'.join(path)}: {name}")
    return sorted(set(out))


def open_objects(node: Any, path: Tuple[str, ...]) -> Iterator[str]:
    """The path of every object a schema leaves open: one that neither
    states its members (`additionalProperties: false`) nor types the values
    of a map keyed by identifiers."""
    if isinstance(node, list):
        for i, item in enumerate(node):
            yield from open_objects(item, path + (str(i),))
        return
    if not isinstance(node, dict):
        return
    types = node.get("type")
    conditional = bool(path) and path[-1] in ("if", "then", "else", "not")
    is_object = not conditional and (types == "object" or (isinstance(types, list) and "object" in types)
                                     or "properties" in node)
    extra = node.get("additionalProperties")
    if is_object and extra is not False and not (isinstance(extra, dict) and extra and extra != {"type": "object"}
                                                 and extra.get("additionalProperties") is not True):
        yield "/".join(path)
    for key, item in node.items():
        if key not in ("examples", "default", "const", "enum"):
            yield from open_objects(item, path + (key,))


def open_blocks(kinds: Dict[str, Any]) -> List[str]:
    return sorted({p for kind, schema in kinds.items() for p in open_objects(schema, (kind,))})


#: The objects of the published schemas still open, each by design and
#: bounded: the objects of another format that format leaves open (an A2A
#: extension's params and a signature's unprotected header, a JSON Schema
#: document), and free-form metadata an operator keeps.
_CARD = "AgentCard/properties/spec/properties"
_PARAMS = "properties/capabilities/properties/extensions/items/properties/params/anyOf/0"
_HEADER = "properties/signatures/anyOf/0/items/properties/header/anyOf/0"
#: Where each card body is: the v1.0 and v0.3 dialects, the extended card.
_CARDS = (f"{_CARD}/card/oneOf/0", f"{_CARD}/card/oneOf/1", f"{_CARD}/extendedCard/anyOf/0")

STILL_OPEN = frozenset({
    # The two objects the A2A format leaves open: an extension's params and
    # a signature's unprotected JWS header, in each card body.
    *(f"{card}/{member}" for card in _CARDS for member in (_PARAMS, _HEADER)),
    # The JSON Schema documents inside a model's response format and tools.
    "Model/properties/spec/properties/responseFormat/anyOf/0/oneOf/2/properties/jsonSchema/properties/schema",
    "Model/properties/spec/properties/tools/anyOf/0/items/properties/function/properties/parameters/anyOf/0",
    # Free-form metadata an operator keeps (never read by the product).
    "Model/properties/spec/properties/modelMetadata/anyOf/0",
    "Provider/properties/spec/properties/metadata/anyOf/0",
    "RoutingGroup/properties/spec/properties/customMetadata/anyOf/0",
})


@pytest.fixture(scope="module")
def h():
    from app.api.v1.endpoints.admin.config import create_config_router
    from app.core.logging_system import BrutorLogger
    from tests.test_config_kind_examples import _NoDiscovery, _encryption

    harness = build_admin_harness([create_config_router(BrutorLogger("t"), encryption_service=_encryption(),
                                                        mcp_server_manager=_NoDiscovery())])
    yield harness
    harness.close()


def test_every_property_name_a_kind_publishes_is_camel_case(h):
    kinds = _published(h.client, h.headers("t1"))
    assert set(kinds) == {s.kind for s in CONFIG_KINDS.applied()}
    assert snake_names(kinds) == []


def test_no_block_a_kind_publishes_is_open_but_the_listed_formats(h):
    assert set(open_blocks(_published(h.client, h.headers("t1")))) == STILL_OPEN


def _deep(levels: int) -> Dict[str, Any]:
    node: Dict[str, Any] = {"leaf": 1}
    for _ in range(levels - 1):
        node = {"level": node}
    return node


def _wide(members: int) -> Dict[str, Any]:
    return {f"m{i}": i for i in range(members)}


_V1_CARD = {"name": "A", "description": "a", "version": "1", "capabilities": {}, "defaultInputModes": [],
            "defaultOutputModes": [], "skills": [],
            "supportedInterfaces": [{"url": "https://a.example.com", "protocolBinding": "JSONRPC",
                                     "protocolVersion": "1.0"}]}
_V03_CARD = {"name": "A", "url": "https://a.example.com", "protocolVersion": "0.3.0"}


def _card_plant(card: str, member: str):
    """A card spec with `v` as an extension's params or a signature's header
    of the card body at `card`."""
    body = _V03_CARD if card.endswith("oneOf/1") else _V1_CARD

    def plant(v):
        planted = ({**body, "capabilities": {"extensions": [{"uri": "https://x.example.com", "params": v}]}}
                   if member == _PARAMS else {**body, "signatures": [{"protected": "e30", "signature": "c2ln",
                                                                       "header": v}]})
        return {"card": _V1_CARD, "extendedCard": planted} if "extendedCard" in card else {"card": planted}

    return plant


_MODEL = {"providerRef": {"name": "openai"}, "modelName": "gpt-5.2", "mode": "chat"}

#: Each block open by design: the kind, and a spec with a value planted at
#: the path. Its published schema states the bound (`maxProperties`, and a
#: description saying it) and the kind refuses a value over it, too wide or
#: too deep.
BOUNDED = {
    "Model/properties/spec/properties/responseFormat/anyOf/0/oneOf/2/properties/jsonSchema/properties/schema": (
        "Model", lambda v: {**_MODEL, "responseFormat": {"type": "json_schema", "jsonSchema": {"name": "a",
                                                                                                "schema": v}}}),
    "Model/properties/spec/properties/tools/anyOf/0/items/properties/function/properties/parameters/anyOf/0": (
        "Model", lambda v: {**_MODEL, "tools": [{"type": "function", "function": {"name": "f", "parameters": v}}]}),
    "Model/properties/spec/properties/modelMetadata/anyOf/0": ("Model", lambda v: {**_MODEL, "modelMetadata": v}),
    "Provider/properties/spec/properties/metadata/anyOf/0": (
        "Provider", lambda v: {"displayName": "P", "category": "self_hosted",
                              "defaultApiUrl": "https://vllm.example.com/v1", "metadata": v}),
    "RoutingGroup/properties/spec/properties/customMetadata/anyOf/0": (
        "RoutingGroup", lambda v: {"mode": "chat", "routingStrategy": "simple-shuffle", "customMetadata": v}),
    **{f"{card}/{member}": ("AgentCard", _card_plant(card, member)) for card in _CARDS for member in (_PARAMS, _HEADER)},
}
#: Open blocks that are neither closed nor bounded yet; struck as each is.
NOT_BOUNDED_YET: frozenset = frozenset()


def _node(kinds: Dict[str, Any], path: str) -> Dict[str, Any]:
    node: Any = kinds
    for part in path.split("/"):
        node = node[int(part)] if isinstance(node, list) else node[part]
    return node


def test_every_block_open_by_design_is_bounded(h):
    assert STILL_OPEN == set(BOUNDED) | NOT_BOUNDED_YET and not set(BOUNDED) & NOT_BOUNDED_YET
    kinds = _published(h.client, h.headers("t1"))
    for path, (kind, plant) in BOUNDED.items():
        node = _node(kinds, path)
        bound = node.get("maxProperties")
        assert isinstance(bound, int) and bound > 0, path
        assert re.search(r"at most \d+ (members|keywords)", node.get("description", "")), path
        assert re.search(r"\d+ levels deep", node["description"]), path
        assert _problems(kind, plant({"type": "object"} if "Model/properties/spec/properties/tools" in path
                                     or "responseFormat" in path else {"owner": "ops"})) == [], path
        for value in (_wide(bound + 1), _deep(40)):
            assert _problems(kind, plant(value)), (path, "a value over the bound is taken")


def test_the_bound_guard_catches_an_unbounded_block():
    planted = {"Model": {"properties": {"spec": {"properties": {"modelMetadata": {"anyOf": [
        {"type": "object", "additionalProperties": True, "description": "Free-form"}, {"type": "null"}]}}}}}}
    node = _node(planted, "Model/properties/spec/properties/modelMetadata/anyOf/0")
    assert "maxProperties" not in node and not re.search(r"at most \d+", node["description"])


def test_the_open_block_guard_catches_an_open_block():
    planted = {"MCPServer": {"properties": {"spec": {"additionalProperties": False, "properties": {
        "toolPricing": {"anyOf": [{"type": "object", "additionalProperties": True}, {"type": "null"}]},
        "perTool": {"type": "object", "additionalProperties": {"type": "object", "additionalProperties": True}},
        "labels": {"type": "object", "additionalProperties": {"type": "string"}}}}}, "additionalProperties": False}}
    assert open_blocks(planted) == [
        "MCPServer/properties/spec/properties/perTool",
        "MCPServer/properties/spec/properties/perTool/additionalProperties",
        "MCPServer/properties/spec/properties/toolPricing/anyOf/0"]


def test_the_identifiers_are_allowed_only_in_their_own_block(h):
    """The exemptions are the vocabularies: every envelope term and media
    mode appears where it is allowed, and nowhere else is a snake name."""
    kinds = _published(h.client, h.headers("t1"))
    found = {(path[0], name) for kind, schema in kinds.items() for path, name in _names(schema, (kind,))
             if _identifier(path, name)}
    modes = set(ld.MEDIA_LIMITS) | set(gov.MEDIA_GOVERNANCE)
    assert {n for k, n in found if k == "AISystem" and n not in modes} == set(env.ENVELOPE_TERMS)
    assert {n for k, n in found if k == "ResourceGroup"} == set(ld.MEDIA_LIMITS) | set(gov.MEDIA_GOVERNANCE)
    # An envelope term outside the envelope, a media mode outside the media limits: refused.
    planted = {"Model": {"properties": {"spec": {"properties": {"max_cost_per_run_usd": {}, "audio_speech": {}}}}}}
    assert snake_names(planted) == ["Model/spec: audio_speech", "Model/spec: max_cost_per_run_usd"]


def test_the_guard_catches_a_block_published_in_the_products_names():
    from app.api.v1.models.admin.mcp_limits_document import McpLimitsDocument

    planted = {"MCPServer": {"properties": {"spec": {"properties": {
        "tenantLimits": {"anyOf": [McpLimitsDocument.model_json_schema(), {"type": "null"}]}}}}}}
    assert "MCPServer/spec/tenantLimits/anyOf/0/$defs/McpExecutionLimitsDocument: timeout_seconds" in \
        snake_names(planted)


# ── the blocks converted ─────────────────────────────────────────────────


def _problems(kind: str, spec: Dict[str, Any]) -> List[Tuple[str, str]]:
    try:
        CONFIG_KINDS.handler(kind).spec_model.model_validate(spec)
    except ValidationError as e:
        return [(".".join(map(str, err["loc"])), err["msg"]) for err in e.errors()]
    return []


MCP_LIMITS = {"execution": {"timeout_seconds": 30, "max_concurrency_per_user": 2},
              "data": {"max_payload_size_mb": 5},
              "frequency": {"max_calls_per_minute": 10, "burst_limit": 2, "daily_warning_percent": 80},
              "per_tool": {"get_order": {"max_calls_per_minute": 3}}}
MCP_SERVER = {"baseUrl": "https://crm.example.com", "authType": "none"}


def test_an_mcp_servers_tenant_limits_are_the_closed_mcp_limits_document_in_camel_case():
    file = doc_case.to_file(MCP_LIMITS, frozenset({"per_tool"}))
    assert file["perTool"] == {"get_order": {"maxCallsPerMinute": 3}}  # a tool's name as it is
    assert _problems("MCPServer", {**MCP_SERVER, "tenantLimits": file}) == []
    assert doc_case.to_product(file, frozenset({"per_tool"})) == MCP_LIMITS
    problems = dict(_problems("MCPServer", {**MCP_SERVER, "tenantLimits": MCP_LIMITS}))
    assert problems["tenantLimits.execution.timeout_seconds"] == (
        "write it as 'timeoutSeconds' (files name members in camelCase)")
    assert "tenantLimits.per_tool" in problems
    assert _problems("MCPServer", {**MCP_SERVER, "tenantLimits": {"execution": {"timeoutSecondz": 3}}}) == [
        ("tenantLimits.execution.timeoutSecondz", "Extra inputs are not permitted")]
    problems = _problems("MCPServer", {**MCP_SERVER, "tenantLimits": {"execution": {"memoryLimitMb": 512}}})
    assert problems[0][0] == "tenantLimits.execution.memoryLimitMb" and "not available in this release" in problems[0][1]


def test_an_mcp_servers_tenant_limits_schema_is_closed_and_camel_case():
    spec = CONFIG_KINDS.handler("MCPServer").spec_model.model_json_schema(by_alias=True)
    block = spec["properties"]["tenantLimits"]["anyOf"][0]
    assert block["additionalProperties"] is False
    assert set(block["properties"]) == {"execution", "data", "frequency", "perTool"}
    assert "timeoutSeconds" in block["properties"]["execution"]["anyOf"][0]["properties"]


@pytest.mark.parametrize("kind, base, member", [
    ("MCPServer", MCP_SERVER, "tenantGovernance"),
    ("Model", {"providerRef": {"name": "openai"}, "modelName": "gpt-5.2", "mode": "chat"}, "tenantGovernance"),
])
def test_a_tenant_governance_is_written_in_camel_case(kind, base, member):
    good = {"defaultToolAccess": "approval_required"} if kind == "MCPServer" else {
        "temperature": {"max": 0.7}, "toolUse": {"allowedTools": ["search"]}}
    # Closed: a member the document does not have is refused at its path.
    misspelt = {"defaultToolAccesss": "enabled"} if kind == "MCPServer" else {"toolUse": {"allowedToolz": ["x"]}}
    assert _problems(kind, {**base, member: misspelt})[0][1] == "Extra inputs are not permitted"
    assert _problems(kind, {**base, member: good}) == []
    bad = {"default_tool_access": "approval_required"} if kind == "MCPServer" else {
        "temperature": {"max": 0.7}, "tool_use": {"allowed_tools": ["search"]}}
    problems = _problems(kind, {**base, member: bad})
    assert problems and all("files name members in camelCase" in m for _, m in problems), problems
    assert problems[0][0].startswith(member + ".")
    schema = CONFIG_KINDS.handler(kind).spec_model.model_json_schema(by_alias=True)["properties"][member]
    assert all(v.get("additionalProperties") is False for v in schema["anyOf"] if v != {"type": "null"})


def test_a_model_kind_sends_its_tenant_governance_in_the_products_names():
    from app.services.config_as_code.kinds import model as model_kind

    spec = model_kind.ModelSpec.model_validate({"providerRef": {"name": "openai"}, "modelName": "gpt-5.2",
                                                "mode": "chat", "tenantGovernance": {"toolUse": {"maxToolCallsPerRequest": 3}}})
    request = model_kind.ModelKind()._request("m", None, spec, None, None)
    assert request.tenant_governance == {"tool_use": {"max_tool_calls_per_request": 3}}


RULE = {"kind": "requires", "applies_to": {"action": "mcp:crm/issue_refund"},
        "event": {"action": "mcp:crm/verify_identity", "phase": "response",
                  "where": {"fact": "verified", "eq": True}, "fresh_until": {"fact": "checked_at"},
                  "max_age": {"from_fact": "checked_at", "seconds": 60}},
        "correlate": {"event_fact": "customer_id", "action_arg": "/customer_id"},
        "invalidated_by": {"action": "mcp:crm/cancel_order", "phase": "response"},
        "during": {"skill": "refund-check", "content_hash": "a" * 64},
        "within": "PT30M", "effect": "deny"}


def test_a_run_policys_rule_is_written_in_camel_case():
    file = doc_case.to_file(RULE)
    assert {"appliesTo", "invalidatedBy"} <= set(file) and file["correlate"] == {
        "eventFact": "customer_id", "actionArg": "/customer_id"}
    assert file["event"]["maxAge"] == {"fromFact": "checked_at", "seconds": 60}
    spec = {"systemRef": {"name": "refund-agent"}}
    assert _problems("RunPolicy", {**spec, "rule": file}) == []
    assert doc_case.to_product(file) == RULE
    problems = _problems("RunPolicy", {**spec, "rule": RULE})
    assert ("rule.applies_to", "write it as 'appliesTo' (files name members in camelCase)") in problems


def test_a_run_policy_refusal_is_at_the_files_path():
    from app.services.config_as_code.kinds import scoped

    class Refusal:
        code, message = "run_policy_invalid", "x"
        problems = [{"path": "/correlate/0/action_arg", "problem": "unknown argument"}]

    assert [p.path for p in scoped.problems_of("RunPolicy/a/b", Refusal(), "spec.rule", rename=doc_case.camel)] == [
        "spec.rule.correlate[0].actionArg"]


def test_the_run_policy_example_is_camel_case():
    (example,) = CONFIG_KINDS.handler("RunPolicy").examples
    assert _problems("RunPolicy", example["spec"]) == []
    assert "appliesTo" in example["spec"]["rule"]
