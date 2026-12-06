# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The release gate

"May this AI System be released?", answered from the Assurance Report and
nothing else: the gate reads the report `build_report` builds (or the one a
snapshot freezes, when the gate captures one) and compares it with what the
caller requires. It never judges evidence of its own: the status, its order,
what counts as open unexplained drift and whether the contract in force is
current are the assurance service's, read from the report at the JSON
Pointer each condition names. The one input that is not in the report is the
lifecycle, read from the lifecycle gate (`ai_system_lifecycle_gate.evaluate`).

An AI System always has a lifecycle stage: it is born `proposed` and moves
only through the lifecycle gate (`ck_resource_groups_ai_system_lifecycle_stage`
holds it in the table). So the `lifecycle` condition always has a stage to
judge: it passes for a system that is `active`, or that the lifecycle gate
would let become `active` now (with the tenant's gate policy). A stage with
no single step to `active` (`proposed`, `retired`) fails with the path the
lifecycle gate takes.

Every condition is evaluated and listed, passed or not: a gate that stops
at the first failure sends a release round the loop once per problem.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union

from sqlalchemy.orm import Session

from app.database.models.ai_asset import (
    LIFECYCLE_ACTIVE,
    LIFECYCLE_APPROVED,
    LIFECYCLE_DEPRECATED,
    LIFECYCLE_PROPOSED,
    LIFECYCLE_RETIRED,
    LIFECYCLE_STAGES,
)
from app.database.models.ai_system_health import REPORT_TRIGGER_RELEASE_GATE
from app.database.models.resource_group import ResourceGroup
from app.database.models.tenant import Tenant
from app.services import ai_system_lifecycle_gate as lifecycle_gate
from app.services.ai_system_assurance import (
    ASSURED_STATUS_ORDER,
    build_report,
    capture,
    status_meets,
)

#: The conditions, in the order the answer lists them.
COND_STATUS = "assurance_status"
COND_DRIFT = "open_unexplained_drift"
COND_CONTRACT = "current_contract"
COND_LIFECYCLE = "lifecycle"
CONDITIONS = (COND_STATUS, COND_DRIFT, COND_CONTRACT, COND_LIFECYCLE)

#: Where in the Assurance Report each condition reads its evidence (RFC 6901).
REF_STATUS = "/assurance_summary/status/code"
REF_DRIFT = "/non_drifting/unexplained_open"
REF_CONTRACT = "/bounded"
REF_LIFECYCLE = "/identity/lifecycle_stage"

#: What `current_contract` observes.
CONTRACT_CURRENT = "current"
CONTRACT_NONE = "none"
CONTRACT_CONFIG_DRIFTED = "config_drifted"

#: The way to `active` from a stage with no single step there.
PATH_TO_ACTIVE = {
    LIFECYCLE_PROPOSED: (LIFECYCLE_APPROVED, LIFECYCLE_ACTIVE),
    LIFECYCLE_RETIRED: (LIFECYCLE_DEPRECATED, LIFECYCLE_ACTIVE),
}

Scalar = Union[bool, int, str, None]


@dataclass(frozen=True)
class GateRequirements:
    """What the caller requires. `max_open_drift` None: not checked."""

    require: str
    period_hours: int
    max_open_drift: Optional[int] = None
    require_current_contract: bool = False

    def __post_init__(self) -> None:
        if self.require not in ASSURED_STATUS_ORDER:
            raise ValueError(f"require must be one of {list(ASSURED_STATUS_ORDER)}, got {self.require!r}")
        if self.max_open_drift is not None and self.max_open_drift < 0:
            raise ValueError("max_open_drift must not be negative")


@dataclass(frozen=True)
class LifecycleStanding:
    """The system's stage, and whether it is (or may now become) active."""

    stage: str
    ready: bool
    unmet: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        # An AI System always has a stage: "unset" is not a standing.
        if self.stage not in LIFECYCLE_STAGES:
            raise ValueError(f"stage must be one of {sorted(LIFECYCLE_STAGES)}, got {self.stage!r}")


@dataclass(frozen=True)
class Condition:
    condition: str
    passed: bool
    observed: Scalar
    required: Scalar
    detail: str
    evidence_ref: str
    unmet_requirements: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "condition": self.condition,
            "passed": self.passed,
            "observed": self.observed,
            "required": self.required,
            "detail": self.detail,
            "evidence_ref": self.evidence_ref,
            "unmet_requirements": list(self.unmet_requirements),
        }


@dataclass(frozen=True)
class GateDecision:
    status: str
    conditions: List[Condition]

    @property
    def passed(self) -> bool:
        return all(c.passed for c in self.conditions)

    @property
    def failures(self) -> List[Condition]:
        return [c for c in self.conditions if not c.passed]


class ReportShapeError(ValueError):
    """The report lacks a member the gate reads: never a pass."""


def pointer(report: Dict[str, Any], ref: str) -> Any:
    """The member of `report` at the JSON Pointer `ref`."""
    node: Any = report
    for part in ref.lstrip("/").split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            raise ReportShapeError(f"the Assurance Report has no {ref}")
        node = node[part]
    return node


def _status_condition(report: Dict[str, Any], req: GateRequirements) -> Condition:
    status = pointer(report, REF_STATUS)
    ok = status_meets(status, req.require)
    if ok:
        detail = f"The assurance status is {status}, which meets {req.require}."
    elif status in ASSURED_STATUS_ORDER:
        detail = f"The assurance status is {status}, weaker than the required {req.require}."
    else:
        detail = f"The assurance status is {status}: no requirement is met by it."
    return Condition(COND_STATUS, ok, status, req.require, detail, REF_STATUS)


def _drift_condition(report: Dict[str, Any], limit: int) -> Condition:
    observed = pointer(report, REF_DRIFT)
    if isinstance(observed, bool) or not isinstance(observed, int):
        raise ReportShapeError(f"{REF_DRIFT} is not a count")
    ok = observed <= limit
    detail = (
        f"{observed} unexplained drift finding(s) open in the period; at most {limit} allowed."
    )
    return Condition(COND_DRIFT, ok, observed, limit, detail, REF_DRIFT)


def _contract_condition(report: Dict[str, Any]) -> Condition:
    bounded = pointer(report, REF_CONTRACT)
    if not isinstance(bounded, dict) or "active_contract" not in bounded or "config_drifted" not in bounded:
        raise ReportShapeError(f"{REF_CONTRACT} has no active_contract or config_drifted")
    active = bounded["active_contract"]
    if active is None:
        observed = CONTRACT_NONE
        detail = "No approved contract is in force."
        ref = f"{REF_CONTRACT}/active_contract"
    elif bounded["config_drifted"]:
        observed = CONTRACT_CONFIG_DRIFTED
        detail = (
            f"Contract v{active.get('version')} is in force, but the configuration has changed since "
            "it was minted: mint and approve a contract for the configuration that runs."
        )
        ref = f"{REF_CONTRACT}/config_drifted"
    else:
        observed = CONTRACT_CURRENT
        detail = f"Contract v{active.get('version')} is in force and matches the configuration."
        ref = f"{REF_CONTRACT}/active_contract"
    return Condition(COND_CONTRACT, observed == CONTRACT_CURRENT, observed, CONTRACT_CURRENT, detail, ref)


def _lifecycle_condition(standing: LifecycleStanding) -> Condition:
    stage = standing.stage
    if stage == LIFECYCLE_ACTIVE:
        detail = "The system is active."
    elif standing.ready:
        detail = f"The system is {stage} and meets every requirement to become active."
    elif stage in PATH_TO_ACTIVE:
        path = " -> ".join((stage, *PATH_TO_ACTIVE[stage]))
        detail = (
            f"The system is {stage}, which has no single step to active: the lifecycle gate's "
            f"path is {path} (POST /v1/admin/ai-systems/{{id}}/lifecycle)."
        )
    else:
        detail = (
            f"The system is {stage} and cannot become active: "
            + ", ".join(standing.unmet or ["the transition is not allowed"])
            + "."
        )
    return Condition(
        COND_LIFECYCLE,
        stage == LIFECYCLE_ACTIVE or standing.ready,
        stage,
        LIFECYCLE_ACTIVE,
        detail,
        REF_LIFECYCLE,
        unmet_requirements=[] if stage == LIFECYCLE_ACTIVE else list(standing.unmet),
    )


def decide(report: Dict[str, Any], lifecycle: LifecycleStanding, req: GateRequirements) -> GateDecision:
    """The gate's decision over a built (or frozen) Assurance Report. Pure."""
    conditions = [_status_condition(report, req)]
    if req.max_open_drift is not None:
        conditions.append(_drift_condition(report, req.max_open_drift))
    if req.require_current_contract:
        conditions.append(_contract_condition(report))
    conditions.append(_lifecycle_condition(lifecycle))
    return GateDecision(status=pointer(report, REF_STATUS), conditions=conditions)


def lifecycle_standing(db: Session, system: ResourceGroup) -> LifecycleStanding:
    """The stage, and for a system not active whether the lifecycle gate
    would let it become active now (with the tenant's gate policy)."""
    if system.lifecycle_stage == LIFECYCLE_ACTIVE:
        return LifecycleStanding(stage=LIFECYCLE_ACTIVE, ready=True)
    tenant = db.query(Tenant).filter(Tenant.id == system.tenant_id).first()
    policy = getattr(tenant, "ai_system_gate_policy", None) if tenant else None
    decision = lifecycle_gate.evaluate(db, system, LIFECYCLE_ACTIVE, tenant_policy=policy)
    return LifecycleStanding(
        stage=system.lifecycle_stage,
        ready=decision.allowed,
        unmet=[r.key for r in decision.unmet],
    )


@dataclass(frozen=True)
class GateOutcome:
    decision: GateDecision
    report: Dict[str, Any]
    snapshot_id: Optional[str]


def run(
    db: Session,
    system: ResourceGroup,
    req: GateRequirements,
    *,
    snapshot: bool = False,
    captured_by: Optional[str] = None,
) -> GateOutcome:
    """Build the report (or capture it as an immutable snapshot) and decide.
    With `snapshot`, the decision is over the frozen report, so the release
    record and the decision can never disagree. The caller commits."""
    if snapshot:
        row = capture(
            db,
            system,
            period_hours=req.period_hours,
            trigger=REPORT_TRIGGER_RELEASE_GATE,
            captured_by=captured_by,
        )
        report, snapshot_id = row.report_json, row.id
    else:
        report, snapshot_id = build_report(db, system, period_hours=req.period_hours), None
    return GateOutcome(decide(report, lifecycle_standing(db, system), req), report, snapshot_id)


__all__ = [
    "CONDITIONS",
    "Condition",
    "GateDecision",
    "GateOutcome",
    "GateRequirements",
    "LifecycleStanding",
    "ReportShapeError",
    "decide",
    "lifecycle_standing",
    "pointer",
    "run",
]
