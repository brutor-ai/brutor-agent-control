# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Gate exceptions: the request and response models.

An exception lowers an AI System's production floor from workload identity
to network-bound keys (`bound_key`) until it expires or is revoked.
"""

from __future__ import annotations

from datetime import datetime
from typing import List, Literal, Optional

from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel

from app.api.v1.pagination import OffsetPage


class GateExceptionCreate(BrutorModel):
    """`POST /admin/ai-systems/{ai_system_id}/gate-exceptions`."""

    model_config = ConfigDict(extra="forbid")

    requirement: Literal["workload_identity_enforced"] = Field(
        ..., description="The gate requirement the exception is for"
    )
    granted_level: Literal["bound_key"] = Field(
        ..., description="The level the production floor accepts instead of workload identity"
    )
    justification: str = Field(
        ..., min_length=20, max_length=4000, description="Why the exception is granted (20 to 4000 characters)"
    )
    expires_at: datetime = Field(
        ..., description="When the exception lapses: in the future, at most 180 days from now"
    )


class GateException(BrutorModel):
    id: str
    ai_system_id: str
    requirement: str
    granted_level: str
    justification: str
    granted_by: str
    granted_at: Optional[datetime] = None
    expires_at: datetime
    #: Not revoked and not yet expired.
    active: bool
    revoked_at: Optional[datetime] = None
    revoked_by: Optional[str] = None


class GateExceptionList(OffsetPage):
    items: List[GateException]


__all__ = ["GateException", "GateExceptionCreate", "GateExceptionList"]
