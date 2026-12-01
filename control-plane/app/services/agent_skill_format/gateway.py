# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A skill version's gateway settings (`agent_skills.gateway_config`).

What the Core Gateway reads about a skill beyond the Agent Skills fields:
whether a run needs approval by default, the MCP servers and models it
needs, the catalog's tags, category and icon, and the input schema of its
`skill__<name>` tool. They were once keys of the specification's `metadata`
map; they are not: `metadata` is the author's string-to-string map and
carries no product policy. They are part of the version's content (fixed
once it is not a draft), set through the admin API (`gateway_config`) and
carried by `brutor.skill.yaml` (`gateway:`) in an import or an export.

The schema is strict: an unknown key or a wrong type is refused.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import ConfigDict, Field, ValidationError, field_validator
from app.core.model_base import BrutorModel

from app.core import validation_errors

_ID = Field(min_length=1, max_length=255)
_LIST_MAX = 64


class SkillParameter(BrutorModel):
    """One input of the skill's `skill__<name>` tool, the short form of an input schema."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    type: Literal["string", "number", "integer", "boolean", "array", "object"] = "string"
    description: Optional[str] = Field(default=None, max_length=1024)
    enum: Optional[List[Any]] = Field(default=None, max_length=256)
    default: Optional[Any] = None
    minimum: Optional[float] = None
    maximum: Optional[float] = None
    required: bool = False


class SkillGatewayConfig(BrutorModel):
    """The gateway settings of one skill version. Every key is optional."""

    model_config = ConfigDict(extra="forbid")

    approval_required: Optional[bool] = Field(
        default=None, description="A run of this skill needs a person's approval unless a group says otherwise.")
    required_mcp_servers: Optional[List[str]] = Field(
        default=None, max_length=_LIST_MAX, description="ServerConfig IDs the skill needs.")
    required_llm_models: Optional[List[str]] = Field(
        default=None, max_length=_LIST_MAX, description="LLModel or RoutingGroup IDs the skill needs.")
    oauth_scopes_required: Optional[List[str]] = Field(
        default=None, max_length=_LIST_MAX, description="OAuth scopes a run needs.")
    rate_limit_tier: Optional[Literal["standard", "premium", "enterprise"]] = Field(
        default=None, description="Rate limit tier.")
    tags: Optional[List[str]] = Field(
        default=None, max_length=_LIST_MAX, description="Tags for filtering the catalog.")
    category: Optional[str] = Field(default=None, min_length=1, max_length=100, description="Catalog category.")
    icon_name: Optional[str] = Field(default=None, min_length=1, max_length=50, description="Lucide icon name.")
    input_schema: Optional[Dict[str, Any]] = Field(
        default=None, description="The JSON Schema of the skill__<name> tool's input (an object schema).")
    parameters: Optional[List[SkillParameter]] = Field(
        default=None, max_length=_LIST_MAX,
        description="The skill__<name> tool's inputs in short form (used when there is no input_schema).")

    @field_validator("required_mcp_servers", "required_llm_models", "oauth_scopes_required", "tags")
    @classmethod
    def _strings(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        if value is None:
            return None
        for item in value:
            if not item or len(item) > 255 or item != item.strip():
                raise ValueError("each entry must be a non-empty string of at most 255 characters, "
                                 "without leading or trailing spaces")
        if len(set(value)) != len(value):
            raise ValueError("an entry appears more than once")
        return value

    @field_validator("input_schema")
    @classmethod
    def _object_schema(cls, value: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if value is not None and value.get("type") != "object":
            raise ValueError('input_schema must be a JSON Schema of an object ("type": "object")')
        return value


class GatewayConfigRefused(ValueError):
    pass


def canonical(value: Any) -> Dict[str, Any]:
    """The stored form of `value` (a mapping, or None for none): the keys
    that are set, in the schema's order; `GatewayConfigRefused` naming every
    problem otherwise."""
    if value is None:
        return {}
    if isinstance(value, SkillGatewayConfig):
        model = value
    else:
        if not isinstance(value, dict):
            raise GatewayConfigRefused("gateway_config must be an object")
        try:
            model = SkillGatewayConfig.model_validate(value)
        except ValidationError as e:
            # Where and what, never what was sent (app/core/validation_errors.py).
            problems = "; ".join(
                f"{validation_errors.dotted(err['loc']) or 'gateway_config'}: {err['msg']}"
                for err in validation_errors.problems(e, value, SkillGatewayConfig))
            raise GatewayConfigRefused(f"gateway_config is not valid: {problems}") from None
    return model.model_dump(mode="json", exclude_none=True)
