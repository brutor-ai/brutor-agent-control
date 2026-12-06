# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A guardrail provider entry's `config`: Brutor's own settings for the
provider, one closed model per provider, the members the gateway's
detectors read (`services/guardrails/{bedrock,presidio,custom,
prompt_injection,toxic}.rs`), in the admin API's snake_case.

These are not the provider's own API names (AWS names a guardrail
`guardrailIdentifier`): they are the gateway's, and a member it does not
read is refused rather than stored and ignored. A configuration file
writes the same members in camelCase (`guardrailId`, `timeoutMs`).

A provider's API key is the entry's `api_key`, never a member of
`config`. A Bedrock entry's AWS secret access key and session token are
members of its stored `config` (sealed at rest, never answered):
`BedrockGuardrailConfig` holds them, `BedrockGuardrailSettings` is the
same without them (what a response answers and a file writes, its secrets
under `secrets`).
"""

from __future__ import annotations

from typing import Annotated, Any, Dict, List, Optional, Type, Union

from pydantic import BaseModel, ConfigDict, Field, StrictFloat, StrictInt, StrictStr, ValidationError
from app.core import validation_errors
from app.core.model_base import BrutorModel

#: The bounds of a provider call's own timeout, in milliseconds: those of a
#: configuration's budget for all its checks (`max_check_timeout_ms`).
MIN_TIMEOUT_MS = 100
MAX_TIMEOUT_MS = 30000

#: A schema's `integer` that refuses 1.0 too (JSON Schema's takes it): the
#: gateway reads the value as an integer and ignores a decimal.
EXACT_INTEGER = {"x-brutor-exact-integer": True}

TimeoutMs = Annotated[StrictInt, Field(
    ge=MIN_TIMEOUT_MS, le=MAX_TIMEOUT_MS, json_schema_extra=EXACT_INTEGER,
    description=f"The provider call's timeout in milliseconds, {MIN_TIMEOUT_MS} to {MAX_TIMEOUT_MS}; omitted: "
                "the provider's default")]


class _Settings(BrutorModel):
    model_config = ConfigDict(extra="forbid")


class LakeraGuardrailConfig(_Settings):
    """Lakera Guard (prompt injection, jailbreak): its key is the entry's
    `api_key`, its URL the entry's `endpoint` (default Lakera's v2 guard)."""

    timeout_ms: TimeoutMs = Field(None, description="The call's timeout in milliseconds (default 2000)")


class OpenAIModerationGuardrailConfig(_Settings):
    """OpenAI Moderation (toxic content): its key is the entry's `api_key`,
    its URL the entry's `endpoint` (default OpenAI's moderations)."""

    timeout_ms: TimeoutMs = Field(None, description="The call's timeout in milliseconds (default 2000)")


class PresidioGuardrailConfig(_Settings):
    """Microsoft Presidio Analyzer (PII): self-hosted, at the entry's
    `endpoint` (required)."""

    language: StrictStr = Field(None, pattern=r"^[a-z]{2,3}([-_][A-Za-z0-9]{2,8})?$",
                                description="The language of the text Presidio analyses (default en)")
    score_threshold: Union[Annotated[StrictInt, Field(ge=0, le=1)], Annotated[StrictFloat, Field(ge=0, le=1)]] = Field(
        None, description="The lowest score Presidio reports, 0 to 1 (default 0.5); the PII check's own "
                          "threshold, when stated, is used instead")
    entities: List[Annotated[StrictStr, Field(min_length=1, max_length=64)]] = Field(
        None, max_length=100, description="The entity types Presidio looks for (EMAIL_ADDRESS, US_SSN, ...); "
                                          "omitted: every type it knows")
    timeout_ms: TimeoutMs = Field(None, description="The call's timeout in milliseconds (default 3000)")


class BedrockGuardrailSettings(_Settings):
    """Amazon Bedrock Guardrails (a standalone provider): the guardrail and
    the AWS credential the gateway calls it with, and no other. The entry's
    `endpoint` replaces the regional Bedrock runtime URL."""

    guardrail_id: StrictStr = Field(None, min_length=1, max_length=2048,
                                    description="The guardrail's identifier or ARN (required when enabled)")
    guardrail_version: StrictStr = Field(None, pattern=r"^(DRAFT|[1-9][0-9]{0,7})$",
                                         description="The guardrail's version: DRAFT (the default) or a number")
    region: StrictStr = Field(None, min_length=1, max_length=64,
                              description="The guardrail's AWS region, such as eu-west-1 (required when enabled)")
    aws_access_key_id: StrictStr = Field(None, min_length=1, max_length=128,
                                         description="The access key ID of the guardrail's own AWS credential "
                                                     "(required when enabled)")
    timeout_ms: TimeoutMs = Field(None, description="The call's timeout in milliseconds (default 4000)")


class BedrockGuardrailConfig(BedrockGuardrailSettings):
    """A Bedrock entry's `config` as it is saved: its settings and the
    secrets of its credential (null removes a stored one; left out keeps it)."""

    aws_secret_access_key: Optional[StrictStr] = Field(
        None, max_length=1024, description="The credential's secret access key (required when enabled; never answered)")
    aws_session_token: Optional[StrictStr] = Field(
        None, max_length=8192, description="The credential's session token (optional; never answered)")


class CustomGuardrailConfig(_Settings):
    """A custom webhook at the entry's `endpoint` (required)."""

    auth_header: StrictStr = Field(None, pattern=r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$",
                                   description="The header the entry's `api_key` is sent in (default "
                                               "Authorization: Bearer <api_key>)")
    timeout_ms: TimeoutMs = Field(None, description="The call's timeout in milliseconds (default 3000)")


#: Each provider's `config` as it is saved (the admin API's request).
PROVIDER_CONFIGS: Dict[str, Type[BaseModel]] = {
    "lakera": LakeraGuardrailConfig,
    "openai_moderation": OpenAIModerationGuardrailConfig,
    "presidio": PresidioGuardrailConfig,
    "bedrock": BedrockGuardrailConfig,
    "custom": CustomGuardrailConfig,
}

#: Each provider's `config` without its secrets (a response, a file).
PROVIDER_SETTINGS: Dict[str, Type[BaseModel]] = {**PROVIDER_CONFIGS, "bedrock": BedrockGuardrailSettings}


def provider_config_error(provider: Optional[str], config: Any,
                          models: Dict[str, Type[BaseModel]] = PROVIDER_CONFIGS) -> Optional[str]:
    """Why `config` is not the settings the gateway reads for `provider`
    (`config.<member>: <problem>`); None when it is, or when it is empty."""
    if config is None or config == {}:
        return None
    model = models.get((provider or "").lower())
    if model is None:
        return None  # the provider itself is refused on its own
    if not isinstance(config, dict):
        return "config: must be an object of the provider's settings"
    try:
        model.model_validate(config)
    except ValidationError as e:
        err = validation_errors.problems(e, config, model)[0]
        where = ".".join(str(p) for p in err["loc"])
        message = err["msg"].removeprefix("Value error, ")
        if err["type"] == "extra_forbidden":
            message = (f"{provider} reads no setting {where!r}: its settings are "
                       + ", ".join(model.model_fields))
        return f"config.{where}: {message}" if where else f"config: {message}"
    return None


def provider_settings_problems(providers: Any) -> List[str]:
    """One sentence per provider entry whose `config` is not the settings
    the gateway reads for its provider (`providers[1].config.timeout_ms:
    ...`). A sentence names the member, never its value (a secret's)."""
    issues: List[str] = []
    for i, entry in enumerate(providers or []):
        if not isinstance(entry, dict):
            continue
        problem = provider_config_error(entry.get("provider"), entry.get("config"))
        if problem:
            issues.append(f"providers[{i}].{problem}")
    return issues


def _schema_of(models: Dict[str, Type[BaseModel]]) -> Dict[str, Any]:
    variants: List[Dict[str, Any]] = []
    seen = set()
    for model in models.values():
        if model in seen:
            continue
        seen.add(model)
        variants.append(model.model_json_schema())
    return {"anyOf": [*variants, {"type": "null"}]}


#: The published schema of a saved entry's `config` and of an answered one.
CONFIG_SCHEMA = _schema_of(PROVIDER_CONFIGS)
SETTINGS_SCHEMA = _schema_of(PROVIDER_SETTINGS)

__all__ = [
    "BedrockGuardrailConfig", "BedrockGuardrailSettings", "CONFIG_SCHEMA", "CustomGuardrailConfig",
    "LakeraGuardrailConfig", "MAX_TIMEOUT_MS", "MIN_TIMEOUT_MS", "OpenAIModerationGuardrailConfig",
    "PROVIDER_CONFIGS", "PROVIDER_SETTINGS", "PresidioGuardrailConfig", "SETTINGS_SCHEMA", "provider_config_error",
    "provider_settings_problems",
]
