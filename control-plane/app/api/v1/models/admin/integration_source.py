# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The documents of `/v1/admin/integration-sources`: a partner and the trust
policy of its findings. A change is checked member by member, in the order
given, by `app/services/integrations/source_policy.py` (422
`integration_source_policy_invalid` naming the member)."""

from __future__ import annotations

from typing import Any, List, Literal, Optional

from pydantic import ConfigDict, Field, model_validator
from app.core.model_base import BrutorModel

FindingKind = Literal[
    "anomalous_usage", "bot_activity", "credential_compromise", "credential_leak", "other", "policy_violation"
]
Severity = Literal["info", "warning", "critical"]


class IntegrationSourceInfo(BrutorModel):
    source_name: str
    display_name: Optional[str]
    max_severity: str = Field(..., description="The highest severity its findings carry; higher ones are capped")
    affects_health: bool = Field(..., description="false: its Inbox items never count toward health or review debt")
    allowed_kinds: List[str]
    max_findings_per_hour_per_credential: int
    max_findings_per_hour_per_system: int
    burst_per_minute: int
    max_open_items: int
    suspend_on_abuse: bool
    updated_by: str
    updated_at: Optional[str]
    credentials: int = Field(..., description="Credentials that are active or expiring")
    open_items: int = Field(..., description="Inbox items of the source that are not resolved")
    findings_last_24h: int = Field(..., description="New findings in the last 24 hours")
    rate_limited_last_24h: int = Field(..., description="Requests answered 429 in the last 24 hours")


class IntegrationSourceList(BrutorModel):
    """One page of the tenant's sources, by name."""

    sources: List[IntegrationSourceInfo]
    total: int = Field(..., description="Every source of the tenant, not only this page's")
    limit: int
    offset: int


class IntegrationSourceChange(BrutorModel):
    """Any of these members, and no other. Raising `max_severity` to
    `critical` or turning `affects_health` on widens what the partner can do:
    audited with the before and after values.

    The members are checked in the order given, by
    `source_policy.validate_change`, before the fields are: the first unknown
    or wrong member is refused 422 `integration_source_policy_invalid` naming
    it, and no value is coerced (a number as text, a boolean for a number).
    A body that is not an object is the framework's 422. Read the change with
    `model_dump(exclude_unset=True)`: a member left out is left as it is."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _checked_in_the_order_given(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        # Imported here: the policy service imports the database models.
        from app.services.integrations import source_policy

        return source_policy.validate_change(data)

    display_name: Optional[str] = Field(None, max_length=255)
    max_severity: Optional[Severity] = None
    affects_health: Optional[bool] = Field(
        None, description="Changing it re-stamps the source's open items at once"
    )
    allowed_kinds: Optional[List[FindingKind]] = Field(None, min_length=1)
    max_findings_per_hour_per_credential: Optional[int] = Field(None, ge=1, le=10000)
    max_findings_per_hour_per_system: Optional[int] = Field(None, ge=1, le=10000)
    burst_per_minute: Optional[int] = Field(None, ge=1, le=600)
    max_open_items: Optional[int] = Field(None, ge=1, le=5000)
    suspend_on_abuse: Optional[bool] = None


__all__ = ["IntegrationSourceChange", "IntegrationSourceInfo", "IntegrationSourceList"]
