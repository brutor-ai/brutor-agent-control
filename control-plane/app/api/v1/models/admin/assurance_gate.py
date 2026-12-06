# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The release gate's request and answer
(`POST /v1/admin/ai-systems/{id}/assurance/gate`), decided by
`app/services/ai_system_assurance_gate.py` from the Assurance Report.
"""

from __future__ import annotations

from typing import List, Literal, Optional, Union

from pydantic import ConfigDict, Field, StrictBool, StrictInt
from app.core.model_base import BrutorModel

from app.services.ai_system_assurance import DEFAULT_PERIOD_HOURS

#: The statuses a release can require, strongest first.
RequiredStatus = Literal["assured", "assured_with_exceptions", "conditionally_assured"]

#: Every status a report concludes.
ObservedStatus = Literal[
    "assured", "assured_with_exceptions", "conditionally_assured", "violations", "insufficient_evidence"
]

GateConditionName = Literal["assurance_status", "open_unexplained_drift", "current_contract", "lifecycle"]


class AssuranceGateRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    require: RequiredStatus = Field(
        ...,
        description=(
            "The weakest assurance status the release accepts. The order, strongest first: "
            "assured, assured_with_exceptions, conditionally_assured; violations and "
            "insufficient_evidence never pass."
        ),
    )
    period_hours: int = Field(DEFAULT_PERIOD_HOURS, ge=1, le=8760, description="The report's period")
    max_open_drift: Optional[StrictInt] = Field(
        None, ge=0, le=1_000_000,
        description="At most this many unexplained drift findings open in the period; null: not checked",
    )
    require_current_contract: StrictBool = Field(
        False, description="An approved contract must be in force and match the configuration that runs"
    )
    snapshot: StrictBool = Field(
        False,
        description=(
            "Capture an immutable snapshot of the report and decide over it (needs "
            "resourcegroup:update); its id is the release record's"
        ),
    )


class AssuranceGateCondition(BrutorModel):
    condition: GateConditionName
    passed: bool
    observed: Union[StrictBool, StrictInt, str, None] = Field(..., description="What the report says")
    required: Union[StrictBool, StrictInt, str, None] = Field(..., description="What the gate requires")
    detail: str = Field(..., description="One sentence, for a person")
    evidence_ref: str = Field(
        ...,
        description=(
            "Where the evidence is: a JSON Pointer (RFC 6901) into the Assurance Report the gate "
            "decided over (the snapshot's, when one was captured)"
        ),
    )
    unmet_requirements: List[str] = Field(
        default_factory=list,
        description="`lifecycle`: the lifecycle requirement keys the move to active does not meet",
    )


class AssuranceGateResult(BrutorModel):
    ai_system_id: str
    passed: bool = Field(..., description="Every condition passed")
    status: ObservedStatus = Field(..., description="The report's assurance status")
    require: RequiredStatus
    period_hours: int
    generated_at: str = Field(..., description="When the report the gate decided over was built")
    failures: List[AssuranceGateCondition] = Field(..., description="The conditions that failed, in order")
    conditions: List[AssuranceGateCondition] = Field(..., description="Every condition evaluated, in order")
    snapshot_id: Optional[str] = Field(
        None, description="The captured snapshot (its certificate: `.../assurance/history/{id}/export`)"
    )


__all__ = ["AssuranceGateCondition", "AssuranceGateRequest", "AssuranceGateResult"]
