# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Pydantic models for System -> Usage Dead Letters
(`/v1/admin/system/usage-dead-letters`)."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional, Union

from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel

Resolution = Literal["reinserted", "already_in_ledger"]
ReinsertOutcome = Literal["reinserted", "already_in_ledger", "already_resolved", "refused"]


class UsageDeadLetterSummary(BrutorModel):
    id: str
    tenant_id: Optional[str] = None
    request_id: Optional[str] = None
    resource_type: Optional[str] = None
    resource_id: Optional[str] = None
    model_name: Optional[str] = None
    decodes: bool = Field(description="False when the record no longer decoded as a usage row.")
    error: str = Field(description="The database's last refusal, as the gateway saw it.")
    attempts: int
    first_failed_at: datetime
    recorded_at: datetime
    resolution: Optional[Resolution] = None
    resolved_at: Optional[datetime] = None
    resolved_by: Optional[str] = None
    last_reinsert_error: Optional[str] = None
    last_reinsert_at: Optional[datetime] = None


class UsageDeadLetterDetail(UsageDeadLetterSummary):
    usage_row: Union[Dict[str, Any], str] = Field(
        description="The usage record as the gateway spooled it (a string when it no longer decoded)."
    )
    resolved_row: Optional[Dict[str, Any]] = Field(
        default=None, description="The record as re-inserted, corrections applied."
    )
    in_ledger: bool = Field(description="Whether usage_logs holds a record with this request_id.")


class UsageDeadLetterListResponse(BrutorModel):
    items: List[UsageDeadLetterSummary]
    total: int = Field(description="Records matching the status filter.")
    open: int = Field(description="Records still open.")


class UsageDeadLetterReinsertRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(
        min_length=3, max_length=2000, description="Why the record is re-inserted; kept in the System audit."
    )
    corrections: Dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "Values that replace the stored record's, by usage record column. The tenant and a "
            "request_id the record has cannot be changed; a record that names no tenant needs its "
            "tenant_id here."
        ),
    )


class UsageDeadLetterReinsertResponse(BrutorModel):
    outcome: ReinsertOutcome
    error: Optional[str] = Field(default=None, description="The database's refusal, when refused.")
    dead_letter: UsageDeadLetterDetail
