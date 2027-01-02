# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The lifecycle gate

`lifecycle_stage` has existed as a column with nothing behind it: any value
could be set at any time, so it recorded an intention rather than a fact.
This gives each transition an evidence requirement, which is what converts
"we have governance" into "approved in three weeks instead of nine months".

## The gate refuses with a list, not a verdict

The single most important behaviour here is that a refusal **names every
missing piece of evidence at once**. A gate that reports the first failure
sends an operator round the loop once per requirement, and after the third
round trip they go looking for the override. `evaluate()` therefore always
computes the full set, and the API returns it before the user clicks
anything so the UI can show what is missing rather than what went wrong.

## Requirements are data

The default table is a module constant and the per-tenant override is a
JSON column, so a tenant can tighten or relax without a migration. High
risk tier is not an override but a floor: a risk tier of `high` or
`unacceptable` adds human approval to every transition, and a tenant policy
cannot remove it. A configurable control that can be configured away is decoration.

## What this does not do

## The identity floor

Moving to `active` (from `approved`, re-promoting, or back from
`deprecated`) also requires `run_policies_enforceable`: no enabled `enforce`
run policy has a check that blocks it at `active` (a prerequisite that can
never happen, one only API keys reached while the identity policy admitted
them, a certain contradiction). A floor like the one below.

Moving to `active` (from `approved`, re-promoting, or back from
`deprecated`) requires `workload_identity_enforced`: the identity policy at
`active` requires workload identity; that level can be presented, whatever
the traffic (the installation offers a credential form at it, and every
agent of the system is configured to present one:
`app.services.production_presentability`); and no machine caller reached
the system's subtree below that level in the last 7 days with a credential
that can still authenticate. Like the high-risk human approval it is a
floor, re-added after any tenant policy. A retired development key
(revoked, expired or deleted) clears the last part at once; the calls it
made stay on record.

It does not decide *whether* config is allowed to change — that is
enforcement, and it already happens. It decides whether a system may move
to a stage that asserts something about its readiness. An `active` system
whose config changed still runs; it just carries an unpromoted contract,
and declared-vs-observed conformance is what surfaces that.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.constants.risk_tier import HIGH_RISK_FLOOR_CONDITION, is_high_risk_tier
from app.database.models.ai_asset import (
    LIFECYCLE_ACTIVE,
    LIFECYCLE_APPROVED,
    LIFECYCLE_DEPRECATED,
    LIFECYCLE_PROPOSED,
    LIFECYCLE_RETIRED,
)
from app.database.models.ai_system_liveness import AISystemLivenessExpectation
from app.database.models.ai_system_run import AISystemRun
from app.database.models.resource_group import ResourceGroup
from app.services import ai_system_contract_service as contracts

# ---------------------------------------------------------------------------
# Requirement vocabulary
# ---------------------------------------------------------------------------

REQ_CONTRACT_MINTED = "contract_minted"
REQ_OWNER_SET = "owner_set"
REQ_INTENDED_USE = "intended_use_set"
REQ_NO_UNAPPROVED_WIDENING = "no_unapproved_widening"
REQ_LIVENESS_SET = "liveness_expectation_set"
REQ_APPROVER_RECORDED = "approver_recorded"
REQ_HUMAN_APPROVAL = "human_approval"
REQ_SUCCESSOR_NAMED = "successor_named"
REQ_NO_RECENT_RUNS = "no_recent_runs"
REQ_VALID_TRANSITION = "valid_transition"
REQ_REPLAY_PASSED = "replay_passed"
REQ_IMPACT_ASSESSMENT = "impact_assessment_on_file"
REQ_WORKLOAD_IDENTITY = "workload_identity_enforced"
REQ_RUN_CONTINUITY = "run_continuity_enforced"
REQ_RUN_POLICIES_ENFORCEABLE = "run_policies_enforceable"

#: How far back the run-continuity floor looks for protected actions that
#: ran without a run handle or a verified chain.
RUN_CONTINUITY_LOOKBACK_DAYS = 7
#: How many offending actions the requirement names.
OFFENDING_ACTIONS_LIMIT = 20

#: Why `run_continuity_enforced` is unmet, in the order a refusal lists
#: them: the effective run continuity at the stage moved to is optional; a
#: protected action ran without a run handle or a verified delegation chain
#: in the look-back window.
UNMET_CONTINUITY_OPTIONAL = "run_continuity_optional"
UNMET_PROTECTED_WITHOUT_CONTINUITY = "protected_actions_without_continuity"
RUN_CONTINUITY_UNMET_REASONS = (UNMET_CONTINUITY_OPTIONAL, UNMET_PROTECTED_WITHOUT_CONTINUITY)

#: The gateway's refusal subtypes (`run_segments::GATEWAY_REFUSAL_SUBTYPES`),
#: and the two other rows of a step that did not run (a held call, an engine
#: that could not decide): a refused or held protected action did not run,
#: so it is not a protected action that ran without proof of its run. Held
#: equal to the gateway's list by `tests/test_lifecycle_run_continuity_floor.py`.
GATEWAY_REFUSAL_SUBTYPES = (
    "agent_authz_block",
    "semantic_policy_block",
    "approval_rejected",
    "approval_token_invalid",
    "run_aborted",
    "run_cap_reached",
    "tool_price_required",
    "tool_price_above_limit",
    "access_denied",
    "residency_violation",
    "autonomy_block",
    "skill_quota_exceeded",
    "skill_concurrency_limit",
    "unaccepted_caller",
    "llm_governance_block",
    "skill_contract_undeclared",
    "skill_revoked",
)
NOT_RUN_SUBTYPES = GATEWAY_REFUSAL_SUBTYPES + ("approval_required", "engine_failure")

#: How far back the identity floor looks for calls below the level.
IDENTITY_LOOKBACK_DAYS = 7

#: The transitions the identity floor holds: every way into `active`.
IDENTITY_FLOOR_TRANSITIONS = (
    f"{LIFECYCLE_APPROVED}->{LIFECYCLE_ACTIVE}",
    f"{LIFECYCLE_ACTIVE}->{LIFECYCLE_ACTIVE}",
    f"{LIFECYCLE_DEPRECATED}->{LIFECYCLE_ACTIVE}",
)

#: How many offending credentials a requirement names.
OFFENDING_CREDENTIALS_LIMIT = 20

#: The last sentence of the detail when proof of possession is required and
#: unmet: binding an agent to it is what takes its earlier calls off the list.
PROOF_OF_POSSESSION_DETAIL = (
    "Agents that now present proof of possession stop counting once their credential binding is pop or mtls."
)

#: Why `workload_identity_enforced` is unmet, in the order a refusal lists
#: them: the policy could not be resolved; it does not require workload
#: identity (or a lowered `bound_key`), enforced; the level it requires
#: cannot be presented (by the installation, or by an agent of the
#: system); a live credential reached the system below the level in the
#: look-back window.
UNMET_POLICY_UNRESOLVED = "identity_policy_unresolved"
UNMET_POLICY_BELOW_PRODUCTION = "identity_policy_below_production"
UNMET_NOT_PRESENTABLE = "required_level_not_presentable"
UNMET_CREDENTIALS_BELOW_LEVEL = "credentials_below_level"
IDENTITY_UNMET_REASONS = (
    UNMET_POLICY_UNRESOLVED,
    UNMET_POLICY_BELOW_PRODUCTION,
    UNMET_NOT_PRESENTABLE,
    UNMET_CREDENTIALS_BELOW_LEVEL,
)

#: Human-readable, in the second person, because these strings are what an
#: operator reads when the gate refuses. "REQ_OWNER_SET failed" tells them
#: nothing they can act on.
REQUIREMENT_LABELS: Dict[str, str] = {
    REQ_CONTRACT_MINTED: "A contract has been minted for the current configuration",
    REQ_OWNER_SET: "An accountable owner is named",
    REQ_INTENDED_USE: "Intended use is described",
    REQ_NO_UNAPPROVED_WIDENING: "No unapproved widening of permissions since the last approved contract",
    REQ_LIVENESS_SET: "A liveness expectation is set, or liveness is explicitly opted out",
    REQ_APPROVER_RECORDED: "An approver is recorded on the contract",
    REQ_HUMAN_APPROVAL: "A human has approved this transition",
    REQ_SUCCESSOR_NAMED: "A successor is named, or 'no successor' is stated explicitly",
    REQ_NO_RECENT_RUNS: "The system has produced no runs for the required quiet period",
    REQ_VALID_TRANSITION: "This is a recognised lifecycle transition",
    REQ_REPLAY_PASSED: "The bound replay suite passed against the contract being promoted",
    REQ_IMPACT_ASSESSMENT: "An unexpired impact assessment is attached as evidence",
    REQ_WORKLOAD_IDENTITY: (
        "Machine callers authenticate with workload identity: the identity policy requires it, "
        "the level it requires can be presented, and no call in the last 7 days arrived below that level"
    ),
    REQ_RUN_CONTINUITY: (
        "Protected actions run with gateway run identity: run continuity is enforced, "
        "and no protected action in the last 7 days ran without a run handle or a verified chain"
    ),
    REQ_RUN_POLICIES_ENFORCEABLE: (
        "No enforce run policy is blocked by a check: every prerequisite can happen and no two rules contradict"
    ),
}

#: Days of silence required before a deprecated system may be retired.
DEFAULT_RETIREMENT_QUIET_DAYS = 30

#: Keyed by `(from_stage, to_stage)`.
DEFAULT_REQUIREMENTS: Dict[str, List[str]] = {
    f"{LIFECYCLE_PROPOSED}->{LIFECYCLE_APPROVED}": [
        REQ_CONTRACT_MINTED,
        REQ_OWNER_SET,
        REQ_INTENDED_USE,
    ],
    f"{LIFECYCLE_APPROVED}->{LIFECYCLE_ACTIVE}": [
        REQ_CONTRACT_MINTED,
        REQ_APPROVER_RECORDED,
        REQ_LIVENESS_SET,
        REQ_REPLAY_PASSED,
        REQ_WORKLOAD_IDENTITY,
        REQ_RUN_POLICIES_ENFORCEABLE,
    ],
    f"{LIFECYCLE_ACTIVE}->{LIFECYCLE_ACTIVE}": [
        REQ_NO_UNAPPROVED_WIDENING,
        REQ_WORKLOAD_IDENTITY,
        REQ_RUN_POLICIES_ENFORCEABLE,
    ],
    f"{LIFECYCLE_DEPRECATED}->{LIFECYCLE_ACTIVE}": [
        REQ_WORKLOAD_IDENTITY,
        REQ_RUN_POLICIES_ENFORCEABLE,
    ],
    f"{LIFECYCLE_ACTIVE}->{LIFECYCLE_DEPRECATED}": [
        REQ_SUCCESSOR_NAMED,
    ],
    f"{LIFECYCLE_DEPRECATED}->{LIFECYCLE_RETIRED}": [
        REQ_NO_RECENT_RUNS,
    ],
}

#: Transitions that are always allowed regardless of evidence — going
#: *backwards* is how an operator corrects a mistake, and a gate that traps
#: a system in `active` is a gate people route around. Back into `active`
#: from `deprecated` is not among them: it puts the system in production
#: again, under the identity floor.
ALWAYS_ALLOWED = frozenset({
    f"{LIFECYCLE_APPROVED}->{LIFECYCLE_PROPOSED}",
    f"{LIFECYCLE_ACTIVE}->{LIFECYCLE_APPROVED}",
    f"{LIFECYCLE_RETIRED}->{LIFECYCLE_DEPRECATED}",
})

@dataclass
class Requirement:
    key: str
    label: str
    satisfied: bool
    detail: Optional[str] = None
    #: `workload_identity_enforced` when unmet: the credentials below the
    #: level, newest first (at most 20), and how many there are.
    offending_credentials: Optional[List[Dict[str, Any]]] = None
    offending_total: Optional[int] = None
    #: `workload_identity_enforced` when satisfied by a lowered production
    #: floor: what lowered it (`lowered_by`), the tenant setting and the gate
    #: exception in force. A transition stores it with its lifecycle event.
    evidence: Optional[Dict[str, Any]] = None
    #: `workload_identity_enforced` when unmet: why, as codes, in the order
    #: of `IDENTITY_UNMET_REASONS` (every reason that applies).
    unmet_reasons: Optional[List[str]] = None
    #: `workload_identity_enforced` when its level cannot be presented: the
    #: level, the forms the installation offers, the agents that cannot
    #: present it.
    presentability: Optional[Dict[str, Any]] = None
    #: `workload_identity_enforced` when satisfied: the floor it was held to
    #: (`required`, `lowered_by`, `window_days`, and what lowered it), which a
    #: transition records as `details.identity_floor`. Not part of the answer.
    identity_floor: Optional[Dict[str, Any]] = None
    #: `run_continuity_enforced` when unmet: the protected actions that ran
    #: without a run handle or a verified chain (at most 20), most calls first.
    offending_actions: Optional[List[Dict[str, Any]]] = None
    #: `run_policies_enforceable` when unmet: the enabled enforce run
    #: policies a check blocks, `{policy_id, code, reason, message}` (at
    #: most 20; `offending_total` counts them all).
    offending_policies: Optional[List[Dict[str, Any]]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "key": self.key,
            "label": self.label,
            "satisfied": self.satisfied,
            "detail": self.detail,
            "offending_credentials": self.offending_credentials,
            "offending_total": self.offending_total,
            "evidence": self.evidence,
            "unmet_reasons": self.unmet_reasons,
            "presentability": self.presentability,
            "offending_actions": self.offending_actions,
            "offending_policies": self.offending_policies,
        }


@dataclass
class GateDecision:
    from_stage: Optional[str]
    to_stage: str
    allowed: bool
    requirements: List[Requirement] = field(default_factory=list)

    @property
    def unmet(self) -> List[Requirement]:
        return [r for r in self.requirements if not r.satisfied]

    def identity_floor(self) -> Optional[Dict[str, Any]]:
        """The floor the satisfied workload-identity requirement was held to:
        `{"required", "lowered_by", "window_days"}`, and for a lowered floor
        the evidence of what lowered it; None when the transition has no
        such requirement, or it is unmet."""
        for r in self.requirements:
            if r.key == REQ_WORKLOAD_IDENTITY and r.satisfied and r.identity_floor is not None:
                return r.identity_floor
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "from_stage": self.from_stage,
            "to_stage": self.to_stage,
            "allowed": self.allowed,
            "requirements": [r.to_dict() for r in self.requirements],
            "unmet": [r.to_dict() for r in self.unmet],
        }

    def held_by_presentability(self, verdict: Any) -> "GateDecision":
        """This decision as refused by the flush guard: the identity
        requirement unmet because `verdict` (a `Presentability`) cannot be
        presented, every other requirement as evaluated."""
        held = Requirement(
            key=REQ_WORKLOAD_IDENTITY,
            label=REQUIREMENT_LABELS[REQ_WORKLOAD_IDENTITY],
            satisfied=False,
            detail=verdict.detail(),
            unmet_reasons=[UNMET_NOT_PRESENTABLE],
            presentability=verdict.to_dict(),
        )
        others = [r for r in self.requirements if r.key != REQ_WORKLOAD_IDENTITY]
        return GateDecision(
            from_stage=self.from_stage, to_stage=self.to_stage, allowed=False, requirements=others + [held]
        )

    def refusal_message(self) -> str:
        missing = "; ".join(r.label for r in self.unmet)
        return (
            f"Cannot move from {self.from_stage or 'unset'} to {self.to_stage}: "
            f"{missing}"
        )


class GateRefused(Exception):
    def __init__(self, decision: GateDecision):
        super().__init__(decision.refusal_message())
        self.decision = decision


# ---------------------------------------------------------------------------
# Requirement resolution
# ---------------------------------------------------------------------------


def is_known_transition(from_stage: Optional[str], to_stage: str) -> bool:
    """Whether the platform recognises this move at all.

    Everything not named in the requirement table, the always-allowed set,
    or a no-op is a **stage skip** — `proposed → retired`, say. Those are
    refused rather than waved through: an unlisted transition falling
    through to "no requirements" would mean the way to bypass every gate is
    to jump two stages at once, which is worse than having no gate, because
    the fleet board would still report the system as governed.
    """
    stage = from_stage or LIFECYCLE_PROPOSED
    if stage == to_stage:
        return True
    key = f"{stage}->{to_stage}"
    return key in DEFAULT_REQUIREMENTS or key in ALWAYS_ALLOWED


def validate_tenant_policy(policy: Optional[Dict[str, Any]]) -> List[str]:
    """Check a tenant gate policy before it is stored. Returns problems.

    `required_keys` is deliberately forgiving at evaluation time — an unknown
    transition key is ignored, an unknown requirement is filtered out. That is
    right for evaluation (a policy written against a future release must not
    break promotion today) and wrong for *writing*: an operator who mistypes
    `proposed->aproved` would save successfully, see no error, and believe a
    requirement is enforced that silently does nothing.

    So the write path validates what the read path tolerates. Returns a list
    of human-readable problems; empty means acceptable.
    """
    if policy is None:
        return []
    problems: List[str] = []
    if not isinstance(policy, dict):
        return ["Gate policy must be an object keyed 'from_stage->to_stage'."]

    for key, value in policy.items():
        if key not in DEFAULT_REQUIREMENTS and key not in ALWAYS_ALLOWED:
            problems.append(
                f"'{key}' is not a recognised transition. Known transitions: "
                + ", ".join(sorted(DEFAULT_REQUIREMENTS))
            )
            continue
        if not isinstance(value, list):
            problems.append(
                f"'{key}' must map to a list of requirement keys, got "
                f"{type(value).__name__}."
            )
            continue
        for req in value:
            if req not in REQUIREMENT_LABELS:
                problems.append(
                    f"'{key}' names unknown requirement '{req}'. Known "
                    "requirements: " + ", ".join(sorted(REQUIREMENT_LABELS))
                )
    return problems


def required_keys(
    system: ResourceGroup,
    to_stage: str,
    *,
    frameworks: Optional[Dict[str, Any]],
    tenant_policy: Optional[Dict[str, Any]] = None,
    has_enforce_rule: bool = False,
) -> List[str]:
    """Which requirements apply, tenant overrides and risk floor included.
    `frameworks`: the system's profile framework blocks
    (`compliance.profile.system_frameworks`), read with its EU tier.
    `has_enforce_rule`: the system's data scope enforces a rule now (the
    run-continuity floor holds only such a system)."""
    from_stage = system.lifecycle_stage or LIFECYCLE_PROPOSED
    if not is_known_transition(from_stage, to_stage):
        # The only requirement, and it cannot be satisfied — the caller has
        # to go via the intervening stage.
        return [REQ_VALID_TRANSITION]

    key = f"{from_stage}->{to_stage}"
    if key in ALWAYS_ALLOWED:
        return []

    keys = list(DEFAULT_REQUIREMENTS.get(key, []))
    if tenant_policy:
        override = tenant_policy.get(key)
        if isinstance(override, list):
            keys = [k for k in override if k in REQUIREMENT_LABELS]

    # A floor, not an override: high-risk systems always need a human, and
    # no tenant policy can take that away.
    if is_high_risk_tier(system.eu_ai_act_risk_tier, frameworks):
        if REQ_HUMAN_APPROVAL not in keys:
            keys.append(REQ_HUMAN_APPROVAL)
        # Same floor semantics for the impact assessment, but only at the
        # approval step: approval is the review where a document like an
        # Article 27 FRIA is actually read. Repeating the demand on every
        # later transition would be evidence theatre — the artifact does
        # not get truer by being checked twice. (Lower tiers can opt in
        # per-transition via the tenant policy, because the key is in
        # REQUIREMENT_LABELS like any other.)
        if (
            key == f"{LIFECYCLE_PROPOSED}->{LIFECYCLE_APPROVED}"
            and REQ_IMPACT_ASSESSMENT not in keys
        ):
            keys.append(REQ_IMPACT_ASSESSMENT)

    # A floor too: every way into `active` needs workload identity, whatever
    # the tenant policy says.
    if key in IDENTITY_FLOOR_TRANSITIONS and REQ_WORKLOAD_IDENTITY not in keys:
        keys.append(REQ_WORKLOAD_IDENTITY)
    # And no enforce run policy that can never pass: in production it would
    # refuse every call it applies to.
    if key in IDENTITY_FLOOR_TRANSITIONS and REQ_RUN_POLICIES_ENFORCEABLE not in keys:
        keys.append(REQ_RUN_POLICIES_ENFORCEABLE)

    # And one more on the same ways into `active`, for a system that
    # protects something: its protected actions run with run identity. A
    # system without an enforced data-scope rule protects nothing, and the
    # requirement is not listed for it.
    if key in IDENTITY_FLOOR_TRANSITIONS and has_enforce_rule and REQ_RUN_CONTINUITY not in keys:
        keys.append(REQ_RUN_CONTINUITY)

    return keys


def evaluate(
    db: Session,
    system: ResourceGroup,
    to_stage: str,
    *,
    tenant_policy: Optional[Dict[str, Any]] = None,
    approved_by: Optional[str] = None,
    successor_id: Optional[str] = None,
    no_successor: bool = False,
) -> GateDecision:
    """Every requirement, satisfied or not — never short-circuited.

    Short-circuiting would return the *first* problem and send the operator
    round the loop once per requirement.
    """
    from app.services.compliance.profile import system_frameworks
    from app.services import run_continuity

    from_stage = system.lifecycle_stage
    keys = required_keys(
        system, to_stage, frameworks=system_frameworks(db, system), tenant_policy=tenant_policy,
        has_enforce_rule=run_continuity.has_enforce_rule(run_continuity.system_config(db, system)),
    )

    checks = {
        REQ_CONTRACT_MINTED: lambda: _check_contract(db, system),
        REQ_OWNER_SET: lambda: _simple(
            bool(system.owner), "No owner set on this AI System"
        ),
        REQ_INTENDED_USE: lambda: _simple(
            bool(system.intended_use and system.intended_use.strip()),
            "Intended use is empty",
        ),
        REQ_NO_UNAPPROVED_WIDENING: lambda: _check_widening(db, system),
        REQ_LIVENESS_SET: lambda: _check_liveness(db, system),
        REQ_APPROVER_RECORDED: lambda: _check_approver(db, system),
        REQ_HUMAN_APPROVAL: lambda: _simple(
            bool(approved_by), "This transition must be approved by a named person"
        ),
        REQ_SUCCESSOR_NAMED: lambda: _simple(
            bool(successor_id)
            or no_successor
            or bool(getattr(system, "successor_system_id", None))
            or bool(getattr(system, "no_successor_declared", False)),
            "Name a successor system, or state explicitly that there is none",
        ),
        REQ_NO_RECENT_RUNS: lambda: _check_quiet(db, system),
        REQ_REPLAY_PASSED: lambda: _check_replay(db, system),
        REQ_IMPACT_ASSESSMENT: lambda: _check_impact_assessment(db, system),
        REQ_WORKLOAD_IDENTITY: lambda: _check_workload_identity(db, system, to_stage),
        REQ_RUN_CONTINUITY: lambda: _check_run_continuity(db, system, to_stage),
        REQ_RUN_POLICIES_ENFORCEABLE: lambda: _check_run_policies(db, system, to_stage),
        REQ_VALID_TRANSITION: lambda: (
            False,
            f"{from_stage or LIFECYCLE_PROPOSED} → {to_stage} skips a "
            f"lifecycle stage; move through the intervening stage instead",
        ),
    }

    requirements = []
    for key in keys:
        # (satisfied, detail), or an `IdentityVerdict` for the identity floor.
        result = checks[key]()
        if isinstance(result, (IdentityVerdict, Requirement)):
            requirement = result if isinstance(result, Requirement) else result.requirement(key)
        else:
            satisfied, detail = result
            requirement = Requirement(
                key=key,
                label=REQUIREMENT_LABELS[key],
                satisfied=satisfied,
                detail=None if satisfied else detail,
            )
        requirements.append(requirement)

    return GateDecision(
        from_stage=from_stage,
        to_stage=to_stage,
        allowed=all(r.satisfied for r in requirements),
        requirements=requirements,
    )


def _check_run_policies(db: Session, system: ResourceGroup, to_stage: str) -> Requirement:
    """`run_policies_enforceable`: the save-time checks of every enabled
    enforce run policy at the target stage. An `active` system's blocking
    checks are also raised in the Assurance Inbox."""
    from app.services import run_policy_check_findings, run_policy_checks

    result = run_policy_checks.gate_policies(db, system, stage=to_stage)
    if system.lifecycle_stage == LIFECYCLE_ACTIVE:
        try:
            run_policy_check_findings.sweep_system(db, system)
        except Exception:  # noqa: BLE001 — the Inbox never decides the gate
            import logging

            logging.getLogger(__name__).exception("lifecycle gate: run policy findings of %s failed", system.id)
    requirement = Requirement(
        key=REQ_RUN_POLICIES_ENFORCEABLE,
        label=REQUIREMENT_LABELS[REQ_RUN_POLICIES_ENFORCEABLE],
        satisfied=result["satisfied"],
    )
    if not result["satisfied"]:
        count = result["offending_count"]
        names = sorted({o["policy_id"] for o in result["offending_policies"]})
        requirement.detail = (
            f"{count} check{'s' if count != 1 else ''} block{'' if count != 1 else 's'} enforce run "
            f"polic{'ies' if len(names) != 1 else 'y'} {', '.join(names)}: fix each, switch it to audit, or disable it"
        )
        requirement.offending_policies = result["offending_policies"]
        requirement.offending_total = count
    return requirement


def _simple(ok: bool, detail: str):
    return ok, detail


def _check_contract(db: Session, system: ResourceGroup):
    """The latest contract is the current configuration: what the label says.

    Against the latest contract, not the active one: at a first promotion
    there is no active contract, and "no drift from the active contract"
    then held whatever had changed since the latest was minted."""
    from app.services.ai_system_closure import resolve_closure

    latest = contracts.latest_contract(db, system.tenant_id, system.id)
    if latest is None:
        return False, "No contract has been minted for this system"
    if not latest.matches(resolve_closure(db, system)):
        return (
            False,
            f"Configuration has changed since contract v{latest.version} was "
            f"minted; mint a new one",
        )
    return True, None


def _check_approver(db: Session, system: ResourceGroup):
    latest = contracts.latest_contract(db, system.tenant_id, system.id)
    if latest is None:
        return False, "No contract to approve"
    if not latest.is_approved:
        detail = f"Contract v{latest.version} has not been approved"
        if contracts.needs_a_second_person(latest):
            detail += f". {latest.created_by} made it, so somebody else has to approve it"
        return False, detail
    return True, None


def _check_widening(db: Session, system: ResourceGroup):
    latest = contracts.latest_contract(db, system.tenant_id, system.id)
    if latest is None:
        return False, "No contract has been minted for this system"
    summary = latest.diff_summary or {}
    if summary.get("has_widened_permissions") and not latest.is_approved:
        widened = summary.get("widened") or []
        detail = "; ".join(str(w.get("detail")) for w in widened[:3])
        return False, f"Unapproved widening in contract v{latest.version}: {detail}"
    return True, None


def _check_liveness(db: Session, system: ResourceGroup):
    # An expectation row satisfies this whether or not it is `enabled`:
    # a disabled row *is* the explicit opt-out. What the gate refuses is
    # the absence of a decision, because "nobody ever considered whether
    # this system going silent matters" is the state that produces the
    # 3am surprise.
    expectation = (
        db.query(AISystemLivenessExpectation)
        .filter(
            AISystemLivenessExpectation.tenant_id == system.tenant_id,
            AISystemLivenessExpectation.ai_system_id == system.id,
        )
        .first()
    )
    if expectation is None:
        return (
            False,
            "No liveness expectation — set one, or disable it explicitly, so "
            "'this system stopped working' is a question the platform can answer",
        )
    return True, None


#: What the replay requirement makes of a bound suite. Shared with the
#: console's replay status (`GET .../replay`, `gate_state`), so the gate and
#: the console cannot disagree.
REPLAY_NOT_REPLAYABLE = "not_replayable"
REPLAY_DISABLED = "disabled"
#: Cases were removed (erasure, retention) and nobody has accepted the
#: smaller suite: it no longer holds the evidence it was built with.
REPLAY_STALE = "stale"
REPLAY_NO_CONTRACT = "no_contract"
#: The configuration has changed since the contract the requirement binds
#: to was minted: a replay of that contract is not evidence about what is
#: now live, whatever it found and whatever else the gate requires.
REPLAY_CONFIG_DRIFTED = "config_drifted"
REPLAY_NEVER_RUN = "never_run"
REPLAY_IN_FLIGHT = "running"
REPLAY_PASSING = "passing"
REPLAY_FAILING = "failing"


@dataclass
class ReplayStanding:
    """A bound suite measured against the contract being promoted."""

    state: str
    #: The contract the requirement binds to: the latest, the one an
    #: `approved → active` transition promotes. `None` when none is minted.
    contract: Optional[Any] = None
    #: The latest run of the suite that evaluated `contract`.
    run: Optional[Any] = None


def replay_contract(db: Session, system: ResourceGroup):
    """The contract the replay requirement binds to: the one being promoted.

    That is the latest contract, the one `contract_minted` and
    `approver_recorded` read. A replay evaluates exactly the contract a run
    names, so only a run of this contract is evidence about it: a passing run
    of an earlier version says nothing about the terms now being promoted.
    """
    return contracts.latest_contract(db, system.tenant_id, system.id)


def replay_standing(
    db: Session, system: ResourceGroup, suite, contract: Optional[Any] = None
) -> ReplayStanding:
    """Where `suite` stands for `contract`: by default the contract being
    promoted through the lifecycle ([`replay_contract`]); a direct promotion
    names the contract it promotes.

    Two conditions hold here, inside the replay requirement itself, so no
    tenant gate policy can drop them by dropping another requirement:

    * the live configuration still resolves to `contract`. A saved change is
      live at the gateway at once, so a replay of the contract minted before
      it says nothing about what is running; `contract_minted` asks the same
      of the latest contract, but a policy can leave that requirement out;
    * the suite holds the cases it was built with, or an operator accepted
      it without the removed ones, and then only a run that started after
      the acceptance counts.
    """
    from app.database.models.ai_system_replay import REPLAY_RUNNING, AISystemReplayRun
    from app.services.ai_system_closure import resolve_closure

    if not suite.replayable:
        return ReplayStanding(REPLAY_NOT_REPLAYABLE)
    if not suite.enabled:
        return ReplayStanding(REPLAY_DISABLED)
    if suite.stale_since is not None:
        return ReplayStanding(REPLAY_STALE)
    if contract is None:
        contract = replay_contract(db, system)
    if contract is None:
        return ReplayStanding(REPLAY_NO_CONTRACT)
    if not contract.matches(resolve_closure(db, system)):
        return ReplayStanding(REPLAY_CONFIG_DRIFTED, contract)
    runs = db.query(AISystemReplayRun).filter(
        AISystemReplayRun.tenant_id == system.tenant_id,
        AISystemReplayRun.suite_id == suite.id,
        AISystemReplayRun.contract_id == contract.id,
    )
    if suite.case_set_accepted_at is not None:
        runs = runs.filter(AISystemReplayRun.started_at >= suite.case_set_accepted_at)
    run = runs.order_by(AISystemReplayRun.started_at.desc()).first()
    if run is None:
        return ReplayStanding(REPLAY_NEVER_RUN, contract)
    if run.status == REPLAY_RUNNING and run.finished_at is None:
        return ReplayStanding(REPLAY_IN_FLIGHT, contract, run)
    if run.passes(suite.pass_threshold):
        return ReplayStanding(REPLAY_PASSING, contract, run)
    return ReplayStanding(REPLAY_FAILING, contract, run)


def bound_replay_suite(db: Session, system: ResourceGroup):
    """`(bound, suite)`: whether a suite is bound to the system's gate, and the
    suite (`None` when the bound id no longer exists)."""
    from app.database.models.ai_system_replay import AISystemReplaySuite

    suite_id = getattr(system, "replay_suite_id", None)
    if not suite_id:
        return False, None
    suite = (
        db.query(AISystemReplaySuite)
        .filter(
            AISystemReplaySuite.id == suite_id,
            AISystemReplaySuite.tenant_id == system.tenant_id,
        )
        .first()
    )
    return True, suite


def replay_refusal(
    db: Session, system: ResourceGroup, contract: Optional[Any] = None
) -> Optional[str]:
    """Why the replay requirement is not met for `contract` (by default the
    contract being promoted), or `None` when it is (a passing run of that
    contract, or no suite bound). The lifecycle gate and a direct promotion
    into production both ask this, so they cannot disagree."""
    bound, suite = bound_replay_suite(db, system)
    if not bound:
        return None
    if suite is None:
        return f"Replay suite {system.replay_suite_id!r} no longer exists"

    standing = replay_standing(db, system, suite, contract)
    if standing.state == REPLAY_NOT_REPLAYABLE:
        reason = suite.not_replayable_reason or "no reason recorded"
        return (
            f"Suite {suite.name!r} is marked not replayable ({reason}). "
            f"Unbind it or record why this system may be promoted without "
            f"replay evidence — an un-runnable suite is not a pass."
        )
    if standing.state == REPLAY_DISABLED:
        return f"Replay suite {suite.name!r} is disabled"
    if standing.state == REPLAY_STALE:
        return (
            f"Replay suite {suite.name!r} is stale: {suite.stale_reason or 'cases were removed'}"
        )
    if standing.state == REPLAY_NO_CONTRACT:
        return "No contract has been minted, so there is nothing to replay"

    version = standing.contract.version
    if standing.state == REPLAY_CONFIG_DRIFTED:
        return (
            f"The configuration has changed since contract v{version} was minted, so a "
            f"replay of it is not evidence about what is now live. Mint a new contract "
            f"and replay {suite.name!r} against it"
        )
    if standing.state == REPLAY_NEVER_RUN:
        return (
            f"Suite {suite.name!r} has never been run against contract v{version}, "
            f"the contract being promoted"
        )
    run = standing.run
    if standing.state == REPLAY_IN_FLIGHT:
        # Still a non-pass — a run in flight proves nothing yet — but say
        # so. "Passed not scored, below the threshold" read as a failed
        # replay while the proxy had not even started it.
        started = run.started_at.strftime("%H:%M:%S") if run.started_at else "just now"
        return (
            f"Replay of {suite.name!r} against contract v{version} is still running "
            f"(started {started}); the gate re-evaluates when it finishes"
        )
    if standing.state == REPLAY_PASSING:
        return None
    if run.critical_outcome_changed:
        return (
            f"{run.critical_outcome_changed} critical case(s) ended "
            f"differently under contract v{version}"
        )
    rate = run.pass_rate
    shown = "not scored" if rate is None else f"{rate:.0%}"
    return (
        f"Last replay of contract v{version} passed {shown}, below the "
        f"{suite.pass_threshold:.0%} threshold for {suite.name!r}"
    )


def _check_replay(db: Session, system: ResourceGroup):
    """Whether the bound replay suite has passed against the contract being
    promoted ([`replay_contract`]).

    Three states, and the distinction between them is the point:

    * **No suite bound** — satisfied, but the detail says so. Requiring a
      suite would block every system before anyone has recorded traffic to
      build one from, and a gate that cannot be satisfied on day one is a
      gate operators disable on day two. What it must not do is stay
      *silent*: "nothing to replay" and "replay passed" are different facts.
    * **Bound but not replayable** — refused. A suite marked
      `replayable = false` describes a system whose recorded steps are not
      evidence for it; treating that as a pass would let the least testable
      systems through the strictest gate.
    * **Bound and runnable** — needs a completed run **of the contract being
      promoted** at or above the threshold with zero outcome changes on
      critical cases, while the live configuration still resolves to that
      contract and the suite still holds its cases ([`replay_standing`]).
    """
    refusal = replay_refusal(db, system)
    if refusal is None and not bound_replay_suite(db, system)[0]:
        return Requirement(
            key=REQ_REPLAY_PASSED,
            label="No replay suite is bound, so there is nothing to replay",
            satisfied=True,
        )
    return refusal is None, refusal


def _check_impact_assessment(db: Session, system: ResourceGroup):
    """An unexpired `impact_assessment` evidence row exists for this system.

    Expired is distinguished from absent in the detail, because the fix is
    different: absent means go do the assessment; expired means the one you
    have needs renewing — and its title tells you which document that is.
    """
    from app.database.models.ai_system_evidence import (
        EVIDENCE_IMPACT_ASSESSMENT,
        AISystemEvidence,
    )

    rows = (
        db.query(AISystemEvidence)
        .filter(
            AISystemEvidence.tenant_id == system.tenant_id,
            AISystemEvidence.ai_system_id == system.id,
            AISystemEvidence.kind == EVIDENCE_IMPACT_ASSESSMENT,
        )
        .all()
    )
    if not rows:
        return (
            False,
            "No impact assessment is attached. Attach one under Evidence — "
            "the document stays in your document system; the platform "
            "records where it lives and how to verify it",
        )
    live = [r for r in rows if not r.is_expired]
    if not live:
        latest = max(rows, key=lambda r: r.valid_until or r.created_at)
        expired_on = (
            latest.valid_until.date().isoformat() if latest.valid_until else "unknown"
        )
        return (
            False,
            f"The impact assessment on file ({latest.title!r}) expired on "
            f"{expired_on}; attach a renewed assessment",
        )
    return True, None


#: The query of the identity floor: machine calls of the subtree in the
#: window below the level (or personal keys where the policy refuses them),
#: not refused, made with a credential that can still authenticate: a key
#: neither revoked nor expired nor deleted; a workload or Brutor token whose
#: agent is neither revoked nor expired and whose credential binding still
#: admits a bearer token (an agent bound to `pop` or `mtls` can no longer
#: authenticate that way); a token of no agent counts; a certificate is
#: proof of possession and never below a floor.
_IDENTITY_FLOOR_SQL = """
SELECT pl.credential_ref, pl.credential_kind, pl.credential_assurance,
       COUNT(*) AS calls, MAX(pl.timestamp) AS last_seen,
       COUNT(*) OVER () AS offending_total
  FROM proxy_logs pl
  LEFT JOIN api_keys ak ON ak.id = pl.api_key_id AND ak.tenant_id = pl.tenant_id
  LEFT JOIN agent_identities ag ON ag.id = pl.actor_agent_id AND ag.tenant_id = pl.tenant_id
 WHERE pl.tenant_id = :tenant_id
   AND pl.resource_group_id IN (SELECT id FROM subtree)
   AND {window}
   AND pl.credential_kind IN ('api_key', 'workload_token', 'x509_svid', 'brutor_token')
   AND {calls}
   AND (pl.credential_policy_outcome IS NULL OR pl.credential_policy_outcome <> 'refused')
   AND (pl.credential_assurance IN :below
        OR (pl.credential_kind = 'api_key' AND ak.scope = 'user' AND NOT :allow_user_keys))
   AND (
        (pl.credential_kind = 'api_key' AND ak.id IS NOT NULL AND NOT ak.revoked
         AND (ak.expires_at IS NULL OR ak.expires_at > {now}))
     OR (pl.credential_kind IN ('workload_token', 'brutor_token')
         AND (pl.actor_agent_id IS NULL
              OR (ag.id IS NOT NULL AND ag.revoked_at IS NULL
                  AND (ag.expires_at IS NULL OR ag.expires_at > {now})
                  AND ag.credential_binding IN ('any', 'token'))))
     OR pl.credential_kind = 'x509_svid'
   )
 GROUP BY pl.credential_ref, pl.credential_kind, pl.credential_assurance
 ORDER BY last_seen DESC, pl.credential_ref
 LIMIT :limit
"""


def _counted(number: int, thing: str) -> str:
    return f"{number} {thing}" if number == 1 else f"{number} {thing}s"


def _day(iso: Optional[str]) -> str:
    """The day of an ISO time, as a person writes it: 28 Dec 2026."""
    from datetime import datetime

    if not iso:
        return "unknown"
    at = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    return f"{at.day} {at:%b %Y}"


def _iso(value: Any) -> Optional[str]:
    """A timestamp from either database as ISO-8601 (SQLite returns text)."""
    from datetime import datetime, timezone

    if value is None:
        return None
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _identity_floor_evidence(db: Session, system: ResourceGroup, resolution: Dict[str, Any]) -> Dict[str, Any]:
    """What lowered the production floor to `bound_key`, as it stood when
    the gate decided: the tenant setting (its lengths, who enabled it and
    when) and the gate exception in force."""
    from app.services import identity_policy as ip

    lowered = ip.lowered_by(resolution)
    exception = None
    if "gate_exception" in lowered:
        group_id = resolution["sources"]["min_assurance"].get("group_id") or system.id
        row = ip.active_exceptions(db, system.tenant_id, [group_id]).get(group_id)
        exception = ip.gate_exception_view(row) if row is not None else None
    return {
        "lowered_by": lowered,
        "tenant_setting": resolution.get("network_bound_keys_in_production") if "tenant_setting" in lowered else None,
        "gate_exception": exception,
    }


@dataclass
class IdentityVerdict:
    """What the identity floor found: satisfied, or unmet with every reason
    that applies and what each names."""

    satisfied: bool
    detail: Optional[str] = None
    unmet_reasons: Optional[List[str]] = None
    offending_credentials: Optional[List[Dict[str, Any]]] = None
    offending_total: Optional[int] = None
    presentability: Optional[Dict[str, Any]] = None
    evidence: Optional[Dict[str, Any]] = None
    identity_floor: Optional[Dict[str, Any]] = None
    offending_actions: Optional[List[Dict[str, Any]]] = None

    def requirement(self, key: str) -> Requirement:
        return Requirement(
            key=key,
            label=REQUIREMENT_LABELS[key],
            satisfied=self.satisfied,
            detail=None if self.satisfied else self.detail,
            offending_credentials=None if self.satisfied else self.offending_credentials,
            offending_total=None if self.satisfied else self.offending_total,
            evidence=self.evidence if self.satisfied else None,
            unmet_reasons=None if self.satisfied else self.unmet_reasons,
            presentability=None if self.satisfied else self.presentability,
            identity_floor=self.identity_floor if self.satisfied else None,
            offending_actions=None if self.satisfied else self.offending_actions,
        )


def _credentials_below(db: Session, system: ResourceGroup, policy: Dict[str, Any]) -> tuple:
    """`(offending, total)`: the live credentials that reached the subtree
    below the policy's level in the look-back window, newest first."""
    from sqlalchemy import bindparam, text

    from app.services import identity_policy as ip

    window, params = ip.since_clause(db, "pl.timestamp", IDENTITY_LOOKBACK_DAYS)
    now, now_params = ip.now_clause(db)
    from app.services.governed_calls import is_call_sql

    statement = text(
        ip.SUBTREE_CTE + _IDENTITY_FLOOR_SQL.format(window=window, now=now, calls=is_call_sql("pl"))
    ).bindparams(
        bindparam("below", expanding=True)
    )
    rows = db.execute(
        statement,
        {
            "tenant_id": system.tenant_id,
            "ai_system_id": system.id,
            "below": ip.levels_below(policy["min_assurance"]),
            "allow_user_keys": bool(policy["allow_user_keys"]),
            "limit": OFFENDING_CREDENTIALS_LIMIT,
            **params,
            **now_params,
        },
    ).fetchall()
    if not rows:
        return [], 0
    offending = [
        {
            "credential_ref": r[0],
            "credential_kind": r[1],
            "credential_assurance": r[2],
            "calls": int(r[3]),
            "last_seen": _iso(r[4]),
        }
        for r in rows
    ]
    names = _api_key_names(db, system.tenant_id, [c["credential_ref"] for c in offending])
    for credential in offending:
        credential["api_key_name"] = names.get(credential["credential_ref"])
    return offending, int(rows[0][5])


def _api_key_names(db: Session, tenant_id: str, refs: List[Optional[str]]) -> Dict[str, str]:
    """The name of each API key among `refs` (`api_key:<id>`): an operator
    knows a key by its name."""
    from app.database.models.api_key import APIKey

    prefix = "api_key:"
    ids = [ref[len(prefix):] for ref in refs if ref and ref.startswith(prefix)]
    if not ids:
        return {}
    rows = db.query(APIKey.id, APIKey.name).filter(APIKey.tenant_id == tenant_id, APIKey.id.in_(ids))
    return {f"{prefix}{key_id}": name for key_id, name in rows if name}


def _check_workload_identity(db: Session, system: ResourceGroup, to_stage: str) -> IdentityVerdict:
    """The identity floor: the policy at `to_stage` requires workload
    identity (or `bound_key`, when a gate exception or the tenant setting
    lowered the production floor); that level can be presented, by the
    installation and by every agent of the system, whatever the traffic;
    and no live credential reached the subtree below it in the look-back
    window. Every reason that applies is reported, not the first."""
    from app.services import identity_policy as ip
    from app.services import production_presentability as presentability

    try:
        effective = ip.resolve_group(db, system, to_stage=to_stage)
    except Exception as exc:  # noqa: BLE001 — a gate that cannot decide refuses
        return IdentityVerdict(
            False, f"The identity policy could not be resolved: {exc}", unmet_reasons=[UNMET_POLICY_UNRESOLVED]
        )
    policy = effective["effective"]
    required = policy["min_assurance"]
    lowered = ip.is_lowered(effective)
    if not (
        (policy["mode"] == "enforce" and ip.level_rank(required) >= ip.level_rank("workload"))
        or (policy["mode"] == "enforce" and required == ip.EXCEPTION_LEVEL and lowered)
    ):
        return IdentityVerdict(
            False,
            f"The identity policy at {to_stage} requires {required} in {policy['mode']} mode; "
            "production requires workload identity, enforced",
            unmet_reasons=[UNMET_POLICY_BELOW_PRODUCTION],
        )

    reasons: List[str] = []
    details: List[str] = []
    verdict = presentability.evaluate(db, system, to_stage, resolution=effective)
    if not verdict.presentable:
        reasons.append(UNMET_NOT_PRESENTABLE)
        details.append(verdict.detail())

    offending, total = _credentials_below(db, system, policy)
    if offending:
        reasons.append(UNMET_CREDENTIALS_BELOW_LEVEL)
        named = "; ".join(
            f"{c['api_key_name'] or c['credential_ref']} ({_counted(c['calls'], 'call')}, last {_day(c['last_seen'])})"
            for c in offending[:3]
        )
        details.append(
            f"{_counted(total, 'credential')} reached this system below {required} in the last "
            f"{IDENTITY_LOOKBACK_DAYS} days: {named}"
        )

    if reasons:
        if required == "workload_pop":
            details.append(PROOF_OF_POSSESSION_DETAIL.rstrip("."))
        return IdentityVerdict(
            False,
            ". ".join(details) + ("." if required == "workload_pop" else ""),
            unmet_reasons=reasons,
            offending_credentials=offending or None,
            offending_total=total if offending else None,
            presentability=None if verdict.presentable else verdict.to_dict(),
        )
    record: Dict[str, Any] = {
        "required": required,
        "lowered_by": ip.lowered_by(effective),
        "window_days": IDENTITY_LOOKBACK_DAYS,
    }
    if lowered and required == ip.EXCEPTION_LEVEL:
        evidence = _identity_floor_evidence(db, system, effective)
        return IdentityVerdict(True, evidence=evidence, identity_floor={**record, **evidence})
    return IdentityVerdict(True, identity_floor=record)


#: Steps of the subtree that ran without proof of their run, in the window,
#: by the name the data scope knows each by: MCP rows by their server and
#: tool (`<server id>/<tool>`; a row without its server by the tool alone,
#: which no rule covers and every enforced config treats as protected), skill
#: rows by the skill's name, A2A rows by the card's name (the card is the
#: row's `server_id`). One statement, the database clock, the subtree of the
#: identity floor; which are protected is decided by
#: `run_continuity.is_protected`, as the gateway decides it.
_RUN_CONTINUITY_FLOOR_SQL = """
, steps AS (
SELECT CASE
         WHEN pl.proxy_type IN ('mcp', 'virtual-mcp')
           THEN COALESCE(pl.server_id || '/', '') || pl.mcp_capability_name
         WHEN pl.proxy_type = 'skill' THEN 'skill:' || sk.name
         WHEN pl.proxy_type = 'a2a' THEN 'a2a:' || ac.name
       END AS action,
       pl.timestamp, pl.trace_continuity
  FROM proxy_logs pl
  LEFT JOIN agent_skills sk ON pl.proxy_type = 'skill' AND sk.id = pl.skill_id AND sk.tenant_id = pl.tenant_id
  LEFT JOIN agent_cards ac ON pl.proxy_type = 'a2a' AND ac.id = pl.server_id AND ac.tenant_id = pl.tenant_id
 WHERE pl.tenant_id = :tenant_id
   AND pl.resource_group_id IN (SELECT id FROM subtree)
   AND pl.proxy_type IN ('mcp', 'virtual-mcp', 'skill', 'a2a')
   AND {window}
   AND (pl.trace_continuity IS NULL OR pl.trace_continuity NOT IN ('handle', 'verified'))
   AND (pl.proxy_subtype IS NULL OR pl.proxy_subtype NOT IN :not_run)
)
SELECT action, COUNT(*) AS calls, MAX(timestamp) AS last_seen,
       MAX(CASE WHEN trace_continuity = 'client_asserted' THEN 0 ELSE 1 END) AS any_minted
  FROM steps
 WHERE action IS NOT NULL
 GROUP BY action
 ORDER BY calls DESC, action
"""


def _protected_without_continuity(
    db: Session, system: ResourceGroup, config: Optional[Dict[str, Any]]
) -> tuple:
    """`(offending, total)`: the protected actions of the subtree that ran
    without a run handle or a verified chain in the look-back window. A step
    is protected as the gateway decides it (`run_continuity.is_protected`):
    an MCP step by its server and tool, so a rule on one server's tool never
    counts another server's tool of the same name."""
    from sqlalchemy import bindparam, text

    from app.services import identity_policy as ip
    from app.services import run_continuity
    from app.services.run_continuity import CONTINUITY_ASSERTED, CONTINUITY_MINTED

    if not run_continuity.protected_names(config):
        return [], 0
    window, params = ip.since_clause(db, "pl.timestamp", RUN_CONTINUITY_LOOKBACK_DAYS)
    statement = text(ip.SUBTREE_CTE + _RUN_CONTINUITY_FLOOR_SQL.format(window=window)).bindparams(
        bindparam("not_run", expanding=True)
    )
    rows = [
        r for r in db.execute(statement, {
            "tenant_id": system.tenant_id, "ai_system_id": system.id, "not_run": list(NOT_RUN_SUBTYPES),
            **params,
        }).fetchall()
        if run_continuity.is_protected(config, run_continuity.STEP_ACTION, r[0])
    ]
    if not rows:
        return [], 0
    offending = [
        # The weaker proof the action ran with: none at all, else an id
        # the caller asserted.
        {"action": r[0], "calls": int(r[1]), "last_seen": _iso(r[2]),
         "continuity": CONTINUITY_MINTED if int(r[3]) else CONTINUITY_ASSERTED}
        for r in rows[:OFFENDING_ACTIONS_LIMIT]
    ]
    return offending, len(rows)


def _check_run_continuity(db: Session, system: ResourceGroup, to_stage: str) -> IdentityVerdict:
    """The run-continuity floor: at `to_stage` the system's effective run
    continuity is not optional, and no protected action of its subtree ran
    without a run handle or a verified chain in the look-back window. Every
    reason that applies is reported."""
    from app.services import run_continuity

    reasons: List[str] = []
    details: List[str] = []
    try:
        effective = run_continuity.resolve(db, system, stages={system.id: to_stage})
        config = run_continuity.system_config(db, system)
    except Exception as exc:  # noqa: BLE001 — a gate that cannot decide refuses
        return IdentityVerdict(False, f"Run continuity could not be resolved: {exc}",
                               unmet_reasons=[UNMET_CONTINUITY_OPTIONAL])
    if effective.value == run_continuity.RUN_CONTINUITY_OPTIONAL:
        reasons.append(UNMET_CONTINUITY_OPTIONAL)
        details.append(f"Run continuity at {to_stage} is optional: protected actions would run without run identity")
    offending, total = _protected_without_continuity(db, system, config)
    if offending:
        reasons.append(UNMET_PROTECTED_WITHOUT_CONTINUITY)
        named = "; ".join(f"{a['action']} ({a['calls']} calls, last {a['last_seen']})" for a in offending[:3])
        details.append(
            f"{total} protected action(s) ran without a run handle or a verified chain in the last "
            f"{RUN_CONTINUITY_LOOKBACK_DAYS} days: {named}"
        )
    if reasons:
        return IdentityVerdict(False, ". ".join(details), unmet_reasons=reasons,
                               offending_actions=offending or None)
    return IdentityVerdict(True)


def retirement_readiness(db: Session, system: ResourceGroup) -> Dict[str, Any]:
    """When this system becomes retirable, not merely whether it is yet.

    "Has run in the last 30 days" is a true answer that leaves an operator
    with nothing to do but remember to come back. Deprecated systems then
    sit forever, because nobody re-checks a page that only ever said no.
    So return the date instead, and let the callers count down to it.
    """
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    window = timedelta(days=DEFAULT_RETIREMENT_QUIET_DAYS)

    last_run = (
        db.query(func.max(AISystemRun.started_at))
        .filter(
            AISystemRun.tenant_id == system.tenant_id,
            AISystemRun.ai_system_id == system.id,
        )
        .scalar()
    )

    if last_run is None:
        # Never ran, so there is nothing to break by retiring it.
        return {
            "quiet_days_required": DEFAULT_RETIREMENT_QUIET_DAYS,
            "last_run_at": None,
            "retirable_at": None,
            "retirable": True,
            "days_remaining": 0,
        }

    if last_run.tzinfo is None:
        last_run = last_run.replace(tzinfo=timezone.utc)

    retirable_at = last_run + window
    remaining = retirable_at - now
    retirable = remaining.total_seconds() <= 0

    return {
        "quiet_days_required": DEFAULT_RETIREMENT_QUIET_DAYS,
        "last_run_at": last_run.isoformat(),
        "retirable_at": retirable_at.isoformat(),
        "retirable": retirable,
        # Ceil, so "0 days" only ever means "now", never "later today".
        "days_remaining": 0 if retirable else -(-remaining.days // 1) + (
            1 if remaining.seconds else 0
        ),
    }


def _check_quiet(db: Session, system: ResourceGroup):
    r = retirement_readiness(db, system)
    if r["retirable"]:
        return True, None
    days = r["days_remaining"]
    return (
        False,
        f"This system ran {_ago(r['last_run_at'])}; retiring it would break a "
        f"live caller. Retirable in {days} day{'s' if days != 1 else ''}, "
        f"on {r['retirable_at'][:10]}.",
    )


def _ago(iso: str) -> str:
    from datetime import datetime, timezone

    delta = datetime.now(timezone.utc) - datetime.fromisoformat(iso)
    days = delta.days
    if days <= 0:
        return "today"
    return f"{days} day{'s' if days != 1 else ''} ago"


__all__ = [
    "ALWAYS_ALLOWED",
    "retirement_readiness",
    "DEFAULT_REQUIREMENTS",
    "DEFAULT_RETIREMENT_QUIET_DAYS",
    "GateDecision",
    "GateRefused",
    "REQUIREMENT_LABELS",
    "REQ_IMPACT_ASSESSMENT",
    "REQ_REPLAY_PASSED",
    "REQ_WORKLOAD_IDENTITY",
    "REQ_RUN_POLICIES_ENFORCEABLE",
    "IDENTITY_FLOOR_TRANSITIONS",
    "IDENTITY_UNMET_REASONS",
    "IdentityVerdict",
    "IDENTITY_LOOKBACK_DAYS",
    "is_known_transition",
    "Requirement",
    "evaluate",
    "required_keys",
]
