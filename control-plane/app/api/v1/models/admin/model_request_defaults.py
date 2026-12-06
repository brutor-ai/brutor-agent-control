# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A model's request defaults that are documents: its `response_format`, its
`stream_options` and its `tools`.

The gateway injects each, as stored, into a request that does not set it
(`providers::inject_model_defaults` on Chat Completions,
`providers::prepare_responses` on the Responses API, which flattens a
function tool). So the stored form is the provider's wire form, and these
are its members exactly (OpenAI's Chat Completions):

* `response_format`: `{type: text}`, `{type: json_object}` or
  `{type: json_schema, json_schema: {name, description, schema, strict}}`
  (the gateway's converters read `json_schema.schema` and need it);
* `stream_options`: `{include_usage, include_obfuscation}`;
* `tools`: at most `MAX_TOOLS` of `{type: function, function: {name,
  description, parameters, strict}}`, each function named once.

A response format's `schema` and a function's `parameters` are JSON Schema
documents: open by design (the schema's own vocabulary), checked as JSON
Schema (`Draft202012Validator.check_schema`) and bounded (`JSON_SCHEMA_BOUND`).

The admin API takes and answers these in the wire's names; a configuration
file writes the members in camelCase (`jsonSchema`, `includeUsage`) and
the two JSON Schema documents as they are.
"""

from __future__ import annotations

import json
from typing import Annotated, Any, Dict, List, Literal, Optional, Union

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import AfterValidator, ConfigDict, Field, StrictBool, StrictStr, TypeAdapter, WithJsonSchema
from app.core.model_base import BrutorModel

MAX_TOOLS = 128
JSON_SCHEMA_MAX_BYTES = 64 * 1024
JSON_SCHEMA_MAX_DEPTH = 32
JSON_SCHEMA_MAX_MEMBERS = 64
FUNCTION_NAME = r"^[A-Za-z0-9_-]{1,64}$"
JSON_SCHEMA_BOUND = (
    f"at most {JSON_SCHEMA_MAX_MEMBERS} keywords at its root, {JSON_SCHEMA_MAX_DEPTH} levels deep and "
    f"{JSON_SCHEMA_MAX_BYTES // 1024} KiB serialized"
)

#: The response-format types the gateway's converters read
#: (`llm_adapter::anthropic`, `bedrock_runtime::converse`).
RESPONSE_FORMAT_TYPES = ("text", "json_object", "json_schema")


def _depth(node: Any) -> int:
    if isinstance(node, dict):
        return 1 + max((_depth(v) for v in node.values()), default=0)
    if isinstance(node, list):
        return 1 + max((_depth(v) for v in node), default=0)
    return 0


def json_schema_problem(value: Any) -> Optional[str]:
    """Why `value` is not a bounded JSON Schema document; None when it is."""
    if not isinstance(value, dict):
        return "a JSON Schema document is an object"
    if len(value) > JSON_SCHEMA_MAX_MEMBERS:
        return f"the JSON Schema document has {len(value)} keywords at its root; at most {JSON_SCHEMA_MAX_MEMBERS}"
    depth = _depth(value)
    if depth > JSON_SCHEMA_MAX_DEPTH:
        return f"the JSON Schema document is {depth} levels deep; at most {JSON_SCHEMA_MAX_DEPTH}"
    size = len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    if size > JSON_SCHEMA_MAX_BYTES:
        return f"the JSON Schema document is {size} bytes serialized; at most {JSON_SCHEMA_MAX_BYTES}"
    try:
        Draft202012Validator.check_schema(value)
    except SchemaError as e:
        where = "/".join(str(p) for p in e.path)
        return f"not a JSON Schema document ({where + ': ' if where else ''}{e.message})"
    return None


def _json_schema(value: Dict[str, Any]) -> Dict[str, Any]:
    problem = json_schema_problem(value)
    if problem:
        raise ValueError(problem)
    return value


def _json_schema_type(description: str) -> Any:
    return Annotated[Dict[str, Any], AfterValidator(_json_schema), WithJsonSchema({
        "type": "object",
        "maxProperties": JSON_SCHEMA_MAX_MEMBERS,
        "description": f"{description}: a JSON Schema document (draft 2020-12), kept as written; {JSON_SCHEMA_BOUND}",
    })]


ResponseSchema = _json_schema_type("The schema the answer must follow")
FunctionParameters = _json_schema_type("The function's parameters")


class ResponseFormatText(BrutorModel):
    """Plain text answers."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["text"]


class ResponseFormatJsonObject(BrutorModel):
    """A JSON object answer, of any shape."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["json_object"]


class JsonSchemaFormat(BrutorModel):
    """The schema a structured answer follows."""

    model_config = ConfigDict(extra="forbid", populate_by_name=False)

    name: Annotated[StrictStr, Field(pattern=FUNCTION_NAME)] = Field(
        ..., description="The format's name (letters, digits, '_' and '-', at most 64)")
    description: Optional[StrictStr] = Field(None, description="What the format is for")
    schema_: ResponseSchema = Field(..., alias="schema")
    strict: Optional[StrictBool] = Field(None, description="The answer follows the schema exactly")


class ResponseFormatJsonSchema(BrutorModel):
    """A JSON answer that follows a schema."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["json_schema"]
    json_schema: JsonSchemaFormat


ResponseFormatDocument = Annotated[
    Union[ResponseFormatText, ResponseFormatJsonObject, ResponseFormatJsonSchema], Field(discriminator="type")]


class StreamOptionsDocument(BrutorModel):
    """What a streamed answer carries besides its content."""

    model_config = ConfigDict(extra="forbid")

    include_usage: Optional[StrictBool] = Field(None, description="A last chunk with the token usage")
    include_obfuscation: Optional[StrictBool] = Field(
        None, description="Random padding on each chunk, against side-channel length analysis")


class FunctionDefinition(BrutorModel):
    """A function the model may call."""

    model_config = ConfigDict(extra="forbid")

    name: Annotated[StrictStr, Field(pattern=FUNCTION_NAME)] = Field(
        ..., description="The function's name (letters, digits, '_' and '-', at most 64)")
    description: Optional[StrictStr] = Field(None, description="What the function does")
    parameters: Optional[FunctionParameters] = None
    strict: Optional[StrictBool] = Field(None, description="Calls follow the parameters' schema exactly")


class FunctionTool(BrutorModel):
    """A tool the model is offered: a function."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["function"]
    function: FunctionDefinition


def _unique_names(tools: List[FunctionTool]) -> List[FunctionTool]:
    seen = set()
    for i, tool in enumerate(tools):
        name = tool.function.name
        if name in seen:
            raise ValueError(f"[{i}].function.name: the function {name!r} is offered twice; name each once")
        seen.add(name)
    return tools


ToolsDocument = Annotated[List[FunctionTool], Field(max_length=MAX_TOOLS), AfterValidator(_unique_names)]

_RESPONSE_FORMAT = TypeAdapter(ResponseFormatDocument)
_STREAM_OPTIONS = TypeAdapter(StreamOptionsDocument)
_TOOLS = TypeAdapter(ToolsDocument)


def _checked(adapter: TypeAdapter) -> Any:
    def check(value: Any) -> Any:
        if value is not None:
            adapter.validate_python(value)
        return value

    return check


class _Described:
    """A JSON field whose API schema is `adapter`'s; validation and
    serialisation stay the field's own (the stored value is the value
    sent)."""

    def __init__(self, adapter: TypeAdapter) -> None:
        self.adapter = adapter

    def __get_pydantic_json_schema__(self, _core_schema: Any, handler: Any) -> Dict[str, Any]:
        return handler(self.adapter.core_schema)


#: The admin API's fields: the wire document, checked, kept as sent.
ResponseFormat = Annotated[Dict[str, Any], AfterValidator(_checked(_RESPONSE_FORMAT)), _Described(_RESPONSE_FORMAT)]
StreamOptions = Annotated[Dict[str, Any], AfterValidator(_checked(_STREAM_OPTIONS)), _Described(_STREAM_OPTIONS)]
Tools = Annotated[List[Dict[str, Any]], AfterValidator(_checked(_TOOLS)), _Described(_TOOLS)]
#: The same, unchecked, for responses (a stored row is answered as stored).
ResponseFormatView = Annotated[Dict[str, Any], _Described(_RESPONSE_FORMAT)]
StreamOptionsView = Annotated[Dict[str, Any], _Described(_STREAM_OPTIONS)]
ToolsView = Annotated[List[Dict[str, Any]], _Described(_TOOLS)]


__all__ = [
    "FUNCTION_NAME", "FunctionDefinition", "FunctionTool", "JSON_SCHEMA_BOUND", "JSON_SCHEMA_MAX_BYTES",
    "JSON_SCHEMA_MAX_DEPTH", "JSON_SCHEMA_MAX_MEMBERS", "JsonSchemaFormat", "MAX_TOOLS", "RESPONSE_FORMAT_TYPES",
    "ResponseFormat", "ResponseFormatDocument", "ResponseFormatJsonObject", "ResponseFormatJsonSchema",
    "ResponseFormatText", "ResponseFormatView", "StreamOptions", "StreamOptionsDocument", "StreamOptionsView",
    "Tools", "ToolsDocument", "ToolsView", "json_schema_problem",
]
