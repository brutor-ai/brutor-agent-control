# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What an MCP limits document holds: its schema, and the closed check of the
configuration kinds.

A resource group's `mcp_global_limits`, a server binding's `limits` and an
MCP server's `tenant_limits` are stored and answered as JSON objects, held at
save to `ResourceGroup.validate_mcp_limits_structure`. The models here are
the same document, closed: the execution limits the gateway enforces
(`app.services.mcp_exec_limits`), the rate limits of `frequency` and of each
tool (`per_tool`), and nothing else; the five limits this release does not
enforce are refused with their own sentence (`release_scope.MCP_UNAVAILABLE`).
`tests/test_closed_config_schemas.py` holds the models and the check to each
other. A field typed `McpLimits` is still validated and answered as the JSON
object it was sent as.
"""

from __future__ import annotations

from typing import Annotated, Any, Dict, Optional

from pydantic import ConfigDict, Field, StrictInt, ValidationError, model_validator
from pydantic_core import InitErrorDetails, PydanticCustomError
from app.core.model_base import BrutorModel

from app.api.v1.models.admin.governance_documents import _DescribedBy
from app.services import mcp_exec_limits as rules
from app.services import release_scope


def _refuse_unavailable(section: str, value: Any) -> Any:
    """The sentence of a limit this release does not enforce, stated (null
    is the key left out)."""
    if isinstance(value, dict):
        for s, key, _ in release_scope.MCP_UNAVAILABLE:
            if s == section and value.get(key) is not None:
                problem = release_scope.mcp_limits_problem({section: {key: value[key]}})
                raise ValidationError.from_exception_data(section, [InitErrorDetails(
                    type=PydanticCustomError("not_available", "{message}", {"message": problem}),
                    loc=(key,), input=value[key])])
    return value


class McpExecutionLimitsDocument(BrutorModel):
    """How long a call may take and how many may be in flight at once."""

    model_config = ConfigDict(extra="forbid")

    timeout_seconds: Optional[float] = Field(None, gt=0, description=rules.TIMEOUT_DESCRIPTION)
    max_concurrency_per_user: Optional[int] = Field(None, ge=1, description=rules.PER_USER_DESCRIPTION)
    max_concurrency_per_group: Optional[int] = Field(None, ge=1, description=rules.PER_GROUP_DESCRIPTION)
    memory_limit_mb: None = Field(None, description="Not available in this release: leave it unset")
    cpu_limit_percent: None = Field(None, description="Not available in this release: leave it unset")

    @model_validator(mode="before")
    @classmethod
    def _available(cls, value: Any) -> Any:
        return _refuse_unavailable("execution", value)


class McpDataLimitsDocument(BrutorModel):
    """How much a call may carry."""

    model_config = ConfigDict(extra="forbid")

    max_payload_size_mb: Optional[float] = Field(None, gt=0, description=rules.PAYLOAD_DESCRIPTION)
    max_context_window_percent: None = Field(None, description="Not available in this release: leave it unset")
    max_rows_per_query: None = Field(None, description="Not available in this release: leave it unset")
    max_items_per_response: None = Field(None, description="Not available in this release: leave it unset")

    @model_validator(mode="before")
    @classmethod
    def _available(cls, value: Any) -> Any:
        return _refuse_unavailable("data", value)


#: A positive whole number of calls or seconds.
_Positive = Annotated[StrictInt, Field(ge=1)]


class McpFrequencyLimitsDocument(BrutorModel):
    """Rate limits of tool calls: a token bucket (a rate a minute and its
    burst), quotas an hour and a day, a cooldown after a refusal."""

    model_config = ConfigDict(extra="forbid")

    max_calls_per_minute: Optional[_Positive] = Field(None, description="Calls a minute (the bucket's refill)")
    max_calls_per_hour: Optional[_Positive] = Field(None, description="Calls an hour")
    max_calls_per_day: Optional[_Positive] = Field(None, description="Calls a day")
    burst_limit: Optional[_Positive] = Field(None, description="Calls above the rate taken at once")
    cooldown_seconds: Optional[_Positive] = Field(None, description="Seconds refused after a rate is exceeded")
    daily_warning_percent: Optional[Annotated[StrictInt, Field(ge=0, le=100)]] = Field(
        None, description="Warn at this percentage of the daily quota")

    @model_validator(mode="after")
    def _ordered(self) -> "McpFrequencyLimitsDocument":
        if self.max_calls_per_minute and self.max_calls_per_hour and self.max_calls_per_minute > self.max_calls_per_hour:
            raise ValueError("max_calls_per_minute cannot exceed max_calls_per_hour")
        if self.max_calls_per_hour and self.max_calls_per_day and self.max_calls_per_hour > self.max_calls_per_day:
            raise ValueError("max_calls_per_hour cannot exceed max_calls_per_day")
        return self


class McpLimitsDocument(BrutorModel):
    __doc__ = rules.DOCUMENT_DESCRIPTION

    model_config = ConfigDict(extra="forbid")

    execution: Optional[McpExecutionLimitsDocument] = None
    data: Optional[McpDataLimitsDocument] = None
    frequency: Optional[McpFrequencyLimitsDocument] = Field(None, description="Rate limits of the server's tool calls")
    per_tool: Optional[Dict[Annotated[str, Field(min_length=1, pattern=r"\S")], McpFrequencyLimitsDocument]] = Field(
        None, description="Rate limits of one tool, keyed by tool name"
    )


McpLimits = Annotated[Dict[str, Any], _DescribedBy(McpLimitsDocument)]
