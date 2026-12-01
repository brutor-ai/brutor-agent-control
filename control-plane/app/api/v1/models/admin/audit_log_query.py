# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The filter of the admin audit log: the body of its list, its facets and its
suggestions (`POST /v1/admin/users/audit-logs/{search,facets,suggest}`).

Filters are OR within a field and AND across fields. A key the filter does
not list is refused: dropped, a misspelt filter would answer with every row.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel


class AuditLogFilter(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: Optional[str] = Field(None, description="System administrators only: one tenant's trail")
    admin_ids: Optional[List[str]] = None
    actions: Optional[List[str]] = None
    resource_types: Optional[List[str]] = None
    ip_addresses: Optional[List[str]] = None
    request_methods: Optional[List[str]] = None
    success: Optional[bool] = None
    hours_ago: Optional[float] = Field(None, gt=0, description="The last N hours (instead of start/end)")
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    q: Optional[str] = Field(None, description="Free text over action, resource, IP address and path")

    def filters(self) -> Dict[str, Any]:
        """The filters that were given, as the query builder reads them."""
        return self.model_dump(include=set(AuditLogFilter.model_fields), exclude_none=True)


class AuditLogSearchRequest(AuditLogFilter):
    limit: int = Field(100, ge=1, le=1000)
    offset: int = Field(0, ge=0)


class AuditLogFacetsRequest(AuditLogFilter):
    fields: Optional[List[str]] = Field(None, description="The columns to count; every facetable column if omitted")
    per_field_limit: int = Field(50, ge=1, le=200)


class AuditLogSuggestRequest(AuditLogFilter):
    field: str = Field(..., description="The facetable column to suggest values of")
    prefix: str = ""
    suggest_limit: int = Field(20, ge=1, le=100)
