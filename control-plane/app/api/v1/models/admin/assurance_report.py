# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Assurance Report (`ai.brutor/ai-system-assurance-report`): the document
`GET /v1/admin/ai-systems/{id}/assurance` answers, the document a captured
snapshot freezes, and the `report` member of the Assurance Certificate.

The report is built by `app/services/ai_system_assurance.py::build_report` and
published as `app/standards/ai_system_assurance_report.schema.json`. A captured
report is hashed and signed, so the handlers that serve it never filter it
through a response model: this module DESCRIBES the document for the OpenAPI
schema (`responses={200: {"model": AssuranceReportDocument}}`) and
`tests/test_typed_answers_assurance_and_evidence.py` proves that
  * every property the standard declares is declared here, at every level, and
  * every member of a report built by the real code is declared here.

A member is required where the standard requires it and where the builder
always sets it; the sections later report specs added are optional, because a
snapshot frozen under an earlier spec does not carry them.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, Union

from pydantic import Field
from app.core.model_base import BrutorModel

from app.api.v1.models.admin.ai_system_composition import (
    BoundaryMetrics,
    CompositionFinding,
    DependencyCap,
    DependencyHealthEntry,
    EdgeOutcomeBasis,
    SeparabilityDeclaration,
    TierSource,
    AgentRef,
)
from app.api.v1.models.admin.ai_system_gate_exceptions import GateException
from app.api.v1.models.admin.identity_policy import IdentityPolicyModel
from app.api.v1.pagination import OffsetPage
from app.services.ai_system_composition import DependencyAssumptions

Counts = Dict[str, int]

# -- the verdict ------------------------------------------------------------


class ReportVerdict(BrutorModel):
    """The period verdict, worst-first: violations > insufficient evidence >
    assured with exceptions > assured, with the basis it rests on."""

    status: Literal["assured", "assured_with_exceptions", "violations", "insufficient_evidence"]
    conclusion: str
    basis: Literal["signed_envelope", "observed_history", "reported_telemetry"]
    envelope_terms_breached: int
    envelope_terms_insufficient: int
    exceptions_total: int
    cost_terms_partial: int = Field(..., description="Cost terms met on measured spend only (unpriced calls)")
    cost_terms_withheld: int = Field(..., description="Cost claims withheld under a price requirement")
    unpriced_calls_on_cost_terms: int
    cost_requirements: List[str]
    withheld_unpriced_row_ids: List[str]
    open_drift_findings: int
    failing_dependencies: List[str]


class AssuranceStatus(BrutorModel):
    code: Literal[
        "assured", "assured_with_exceptions", "conditionally_assured", "violations", "insufficient_evidence"
    ]
    label: str
    basis_note: str


class AssuranceDimension(BrutorModel):
    status: Literal["ok", "partial", "missing"]
    detail: str


class AssuranceDimensions(BrutorModel):
    operational_evidence: AssuranceDimension
    behavioural_stability: AssuranceDimension
    contract_assurance: AssuranceDimension
    execution_evidence: AssuranceDimension
    independent_evidence: AssuranceDimension


class LevelBlocker(BrutorModel):
    """The report section whose cap blocks a rung."""

    section: str
    rule: str
    reason: str


class LadderEntry(BrutorModel):
    level: int
    key: str
    label: str
    means: str


class LadderRung(BrutorModel):
    level: int
    label: str
    held: bool
    requires: str
    dimension: str
    status: Optional[str] = None
    blocked_by: Optional[LevelBlocker] = None


class LevelNextStep(BrutorModel):
    """How to earn the next rung: what it requires, what blocks it, what to do."""

    level: int
    label: str
    means: str
    dimension: Optional[str] = None
    requires: Optional[str] = None
    blocker: Optional[str] = None
    status: Optional[str] = None
    action: Optional[str] = None
    surface: Optional[str] = None
    blocked_by: Optional[LevelBlocker] = None


class LevelCap(BrutorModel):
    section: str
    title: str
    rule: str
    max_level: int
    reason: str
    applied: bool


class LevelCappedBy(BrutorModel):
    section: str
    title: str
    rule: str
    max_level: int
    reason: str


class AssuranceLevel(BrutorModel):
    """The maturity ladder: cumulative, with the criteria printed beside it."""

    level: int = Field(..., description="-1: not even observable in the period")
    scale: str
    label: str
    means: str
    next: Optional[LevelNextStep] = None
    ladder: List[LadderEntry]
    rungs: List[LadderRung]
    uncapped_level: Optional[int] = Field(None, description="The level the dimensions earned, before section caps")
    caps: Optional[List[LevelCap]] = None
    capped_by: Optional[LevelCappedBy] = None


class AssuranceExecutiveSummary(BrutorModel):
    status: AssuranceStatus
    what_we_know: str
    what_prevents_full_assurance: List[str]
    recommended_action: str
    why_it_matters: str
    conclusion: str
    level: AssuranceLevel
    dimensions: AssuranceDimensions


# -- contract compliance ----------------------------------------------------


class EnvelopeTermResult(BrutorModel):
    """One declared envelope term graded against the run ledger."""

    term: str
    label: str
    unit: Literal["usd", "count", "seconds", "rate", "flag", "map"]
    direction: Literal["max", "min"]
    declared: Union[bool, float, Dict[str, int]]
    observed: Optional[float] = None
    status: Literal["met", "met_partial", "breached", "insufficient_evidence", "not_graded"]
    severity: Optional[str] = None
    detail: Optional[str] = None
    enforced: bool
    epoch_starts_at: Optional[str] = None
    claim_status: Optional[Literal["within", "within_partial", "withheld", "breached"]] = None
    status_label: Optional[str] = None
    reason: Optional[Literal["unpriced_under_requirement"]] = None
    unpriced_calls: Optional[int] = None
    unpriced_by_kind: Optional[Counts] = None
    unpriced_under_requirement: Optional[int] = None
    requirements: Optional[List[str]] = None
    unpriced_row_ids: Optional[List[str]] = None
    runs: Optional[int] = None
    runs_within: Optional[int] = None


class EnvelopeEvaluation(BrutorModel):
    terms: List[EnvelopeTermResult]
    breached: int
    insufficient: int
    partial: int
    withheld: int
    evaluated_runs: int
    excluded_runs: int
    period_hours: int


class ContractCompliance(BrutorModel):
    under_signature: bool
    envelope: Optional[EnvelopeEvaluation] = None
    config_drifted: bool
    unsigned_declaration: Optional[str] = None


class ReportExceptions(BrutorModel):
    guardrail_trips: int
    guardrail_blocks: int
    policy_denials: int
    approval_requests: int
    automatic_responses: int
    total: int


class ReportChanges(BrutorModel):
    contract_versions_minted: List[int]
    contracts_promoted: List[int]
    attributed_model_changes: int
    attributed_dependency_changes: int
    config_drifted_now: bool


# -- tool spend, run policies, consumptions ---------------------------------


class UnpricedItem(BrutorModel):
    kind: Literal["tool", "resource", "prompt", "skill", "a2a_task"]
    target_id: Optional[str] = None
    target_name: Optional[str] = None
    item: Optional[str] = None
    calls: int


class CeilingClaim(BrutorModel):
    max_cost_per_run_usd: float
    runs: int
    runs_within: int
    rests_on_unpriced_calls: int
    status: Literal["within", "within_partial", "withheld", "breached"]
    statement: str
    requirements: Optional[List[str]] = None
    unpriced_row_ids: Optional[List[str]] = None


class ToolSpend(BrutorModel):
    period_hours: int
    model_cost_usd: float
    tool_cost_usd: float
    priced_tool_calls: int
    priced_by_kind: Counts
    unpriced_tool_calls: int
    unpriced_by_kind: Counts
    unpriced_by_item: List[UnpricedItem]
    require_tool_prices: bool
    require_resource_prices: bool
    ceiling_claim: Optional[CeilingClaim] = None


class RunPolicyFigures(BrutorModel):
    policy_id: str
    kind: Optional[str] = None
    mode: Optional[Literal["audit", "enforce"]] = None
    effect: Optional[Literal["deny", "approval_required", "warn"]] = None
    enabled: bool
    deleted: bool
    denials: int
    holds: int
    warns: int
    audit_hits: int


class RunPoliciesSection(BrutorModel):
    period_hours: int
    policies: List[RunPolicyFigures]
    runs_at_history_limit: int
    runs_at_history_warning: int
    runs_history_incomplete: int
    history_limit_events: int


class AgeFigures(BrutorModel):
    count: int
    p50: Optional[int] = None
    p95: Optional[int] = None


class ConsumptionFigures(BrutorModel):
    """The commits of one `consumes` run policy that relied on a delegate's verdict."""

    policy_id: str
    action: Optional[str] = None
    dependency_id: Optional[str] = None
    outcome_id: Optional[str] = None
    mode: Optional[Literal["audit", "enforce"]] = None
    effect: Optional[Literal["deny", "approval_required"]] = None
    consumed: int
    refused_by_reason: Counts
    held_by_reason: Counts
    audit_would_refuse_by_reason: Counts
    consumed_age_seconds: AgeFigures


# -- identity ---------------------------------------------------------------


class ReportIdentity(BrutorModel):
    ai_system_id: str
    name: str
    system_kind: Optional[str] = None
    owner: Optional[str] = None
    intended_use: Optional[str] = None
    intended_client_labels: Optional[List[str]] = None
    intended_client_systems: Optional[List[str]] = None
    eu_ai_act_risk_tier: Optional[str] = None
    lifecycle_stage: Optional[str] = None
    autonomy_level: Optional[str] = None


class PolicySource(BrutorModel):
    """Where one value of the effective identity policy comes from."""

    kind: Literal["default", "tenant_default", "explicit", "lifecycle", "risk_floor", "intersection"]
    group_id: Optional[str] = None
    group_name: Optional[str] = None
    stage: Optional[str] = None
    risk_tier: Optional[str] = None
    lowered_by_exception: Optional[bool] = None
    lowered_by_tenant_setting: Optional[bool] = None


class NetworkBoundSetting(BrutorModel):
    """The tenant setting "network-bound keys accepted in production"."""

    min_ipv4_prefix_length: Optional[int] = None
    min_ipv6_prefix_length: Optional[int] = None
    enabled_at: Optional[str] = None
    enabled_by: Optional[str] = None


class NetworkBoundChange(BrutorModel):
    at: Optional[str] = None
    before: Optional[NetworkBoundSetting] = None
    after: Optional[NetworkBoundSetting] = None


class FindingFigures(BrutorModel):
    raised: int
    open: int
    resolved: Counts = Field(..., description="Resolved findings by disposition")


class OpenFinding(BrutorModel):
    inbox_item_id: str
    finding: str
    credential_ref: Optional[str] = None
    severity: Optional[Literal["info", "warning", "critical"]] = None
    last_seen_at: Optional[str] = None
    guarded_key: bool


class IdentityFindings(BrutorModel):
    by_finding: Dict[str, FindingFigures]
    open: List[OpenFinding]


class NetworkFindingsGuardrail(BrutorModel):
    applies: bool
    statement: str


class NetworkCallsByClass(BrutorModel):
    loopback: int
    private: int
    cgnat: int
    link_local: int
    cloud: int
    other: int
    unknown: int


class CloudLabelCalls(BrutorModel):
    label: str
    calls: int


class SourceNetworkCount(BrutorModel):
    p50: Optional[int] = None
    max: Optional[int] = None


class CloudRangeStatus(BrutorModel):
    provider: Literal["aws", "gcp", "azure"]
    fetched_at: Optional[str] = None
    loaded: bool
    stale: bool
    level: Optional[Literal["fresh", "warning", "critical", "stale"]] = None


class NetworkClassification(BrutorModel):
    cloud_ranges: List[CloudRangeStatus]
    stale: bool
    mmdb_configured: bool


class IdentityNetworks(BrutorModel):
    calls_by_class: NetworkCallsByClass
    distinct_source_networks: int
    top_cloud_labels: List[CloudLabelCalls]
    runs_source_network_count: SourceNetworkCount
    classification: Optional[NetworkClassification] = None
    classification_error: Optional[str] = None


class ExternalSourceFindings(BrutorModel):
    raised: int
    open: int
    affects_health: bool
    max_severity: Optional[Literal["info", "warning", "critical"]] = None
    capped: int


class ExternalFindings(BrutorModel):
    by_source: Dict[str, ExternalSourceFindings]
    statement: str


class IdentityAssurance(BrutorModel):
    """What the system's callers proved about who they are. `available` is
    false (and only `statement` follows) when the section could not be read."""

    available: bool
    statement: str
    effective: Optional[IdentityPolicyModel] = None
    sources: Optional[Dict[str, PolicySource]] = None
    lowered_by: Optional[List[Literal["gate_exception", "tenant_setting"]]] = None
    calls_by_level: Optional[Counts] = None
    outcomes: Optional[Counts] = None
    network_attributed_share: Optional[float] = None
    exceptions: Optional[List[GateException]] = None
    network_bound_keys_in_production: Optional[NetworkBoundSetting] = None
    network_bound_keys_in_production_changes: Optional[List[NetworkBoundChange]] = None
    findings: Optional[IdentityFindings] = None
    network_findings_guardrail: Optional[NetworkFindingsGuardrail] = None
    networks: Optional[IdentityNetworks] = None
    external_findings: Optional[ExternalFindings] = None


# -- health -----------------------------------------------------------------


class RecentRun(BrutorModel):
    run_id: str
    terminal_state: str
    # The run's class on the three questions, its declared
    # outcome and, for a failed run, why it failed.
    run_class: Optional[str] = None
    outcome_id: Optional[str] = None
    outcome_conformance: Optional[str] = None
    error_cause: Optional[str] = None
    ended_at: Optional[str] = None
    failed: bool


class RecentRunsVerdict(BrutorModel):
    """THE down rule over the system's own latest finished runs."""

    verdict: Optional[Literal["ok", "degraded", "down"]] = Field(
        None,
        description=(
            "`down` (every run read failed) makes the state `failing`; "
            "`degraded` caps reliability at 50%. None: no finished runs yet."
        ),
    )
    considered: int = 0
    failed: int = 0
    rule_runs: int = Field(3, description="How many latest finished runs the rule reads.")
    latest: List[RecentRun] = Field(default_factory=list, description="Newest first.")
    window_success_rate: Optional[float] = Field(
        None, description="Completed / finished runs over the health window, for contrast."
    )
    window_hours: Optional[int] = None


class ReportRecentRuns(RecentRunsVerdict):
    failure_causes: Counts = Field(..., description="The failed runs read, by cause")


class SignalContext(BrutorModel):
    basis: Literal["runs", "segments"]
    own_runs: int
    served_calls: int
    holds: int


class SignalLevel(BrutorModel):
    score: Optional[float] = None
    level: Literal["enforced", "advisory", "not_applicable"]


class ProfileRelaxation(BrutorModel):
    signal: str
    level: str
    reason: str


class ReportDelegateBasisSignal(BrutorModel):
    """The opt-in delegate_basis signal."""

    enabled: bool
    measured_segments: Optional[int] = None
    deviations: Optional[int] = None
    deviation_share: Optional[float] = None
    score: Optional[float] = None


class OversightCounts(BrutorModel):
    requested: int
    approved: int
    rejected: int
    expired: int
    pending: int
    decided: int


class ReportOversight(BrutorModel):
    """The human control loop: the record, the judged rates, what is not scored."""

    applicable: bool
    means: str
    requested: int
    approved: int
    rejected: int
    expired: int
    pending: int
    excluded_in_incident_windows: int
    excluded_statement: Optional[str] = None
    judged: OversightCounts
    lapse_rate: Optional[float] = None
    denial_rate: Optional[float] = None
    latency_p50_seconds: Optional[float] = None
    distinct_approvers: int
    not_scored: List[str]
    not_scored_note: str


class ServiceFacts(BrutorModel):
    """What a shared service did for its callers in the period."""

    served_calls: int
    excluded_calls: int
    outcome_mix: Counts
    answered_calls: int
    rejected_calls: int
    deviated_calls: int
    error_causes: Counts
    blocked_calls: int
    reliability_calls: int
    success_rate: Optional[float] = None
    tool_calls: int
    tool_errors: int
    tool_error_rate: Optional[float] = None
    total_cost_usd: float
    cost_per_answered_call: Optional[float] = None
    guardrail_blocks: int
    policy_denials: int
    approval_requests: int
    basis_measured: int
    basis_deviations: int
    basis_deviated_answered: int


class ReportHealth(BrutorModel):
    """The health verdict and its components, as computed for this report."""

    health_state: str
    health_score: Optional[float] = None
    chain_integrity_pct: Optional[float] = None
    reasons: List[str]
    capped_by: Optional[DependencyCap] = None
    liveness_score: Optional[float] = None
    behaviour_score: Optional[float] = None
    reliability_score: Optional[float] = None
    cost_score: Optional[float] = None
    conformance_score: Optional[float] = None
    oversight_score: Optional[float] = None
    review_score: Optional[float] = None
    delegate_basis_score: Optional[float] = Field(None, description="0.0, 0.5 or 1.0")
    runs_24h: int
    signal_basis: Literal["runs", "segments"]
    signal_context: SignalContext
    service: Optional[ServiceFacts] = None
    dependency_health: List[DependencyHealthEntry]
    dependency_cap: Optional[DependencyCap] = None
    recent_runs: Optional[ReportRecentRuns] = None
    open_drift_events: int
    delegate_basis: ReportDelegateBasisSignal
    signal_profile: Dict[str, Literal["enforced", "advisory", "not_applicable"]]
    signal_levels: Dict[str, SignalLevel]
    profile_relaxations: List[ProfileRelaxation]
    baseline_state: Literal["ready", "learning"]
    envelope: Optional[EnvelopeEvaluation] = None
    oversight: ReportOversight
    verdict: ReportVerdict


# -- the sections of the four guarantees ------------------------------------


class ContractVersionRef(BrutorModel):
    version: int
    hash: str
    approved_by: Optional[str] = None
    promoted_at: Optional[str] = None


class ContractHistoryEntry(BrutorModel):
    version: int
    hash: str
    status: str
    approved_by: Optional[str] = None
    widened: bool


class ReportBounded(BrutorModel):
    """G1: the contract the system is bound by."""

    active_contract: Optional[ContractVersionRef] = None
    contract_history: List[ContractHistoryEntry]
    config_drifted: bool


class BaselineMetric(BrutorModel):
    metric_key: str
    basis: str
    state: str
    sample_count: int
    median: Optional[float] = None
    mad: Optional[float] = None
    p50: Optional[float] = None
    p90: Optional[float] = None
    p99: Optional[float] = None
    distribution: Optional[Dict[str, float]] = Field(None, description="Normalised frequencies of a categorical metric")
    window_start: Optional[str] = None
    window_end: Optional[str] = None
    computed_at: Optional[str] = None


class SubBaselines(BrutorModel):
    seasonal: int
    per_actor: int
    per_caller: int


class ReportBaselines(BrutorModel):
    """The yardstick the drift section is measured against."""

    note: str
    ready: int
    learning: int
    metrics: List[BaselineMetric]
    sub_baselines: SubBaselines


class DriftEventEntry(BrutorModel):
    detected_at: Optional[str] = None
    drift_class: str
    metric_key: str
    basis: str
    caller_system_id: Optional[str] = None
    severity: str
    baseline_value: Optional[float] = None
    observed_value: Optional[float] = None
    effect_size: Optional[float] = None
    direction: Optional[Literal["up", "down", "shift"]] = None
    attributed_cause: str
    status: str
    resolution_kind: Optional[str] = None
    response_taken: bool


class ReportNonDrifting(BrutorModel):
    """G2: drift findings of the period."""

    events: List[DriftEventEntry]
    open_count: int
    unexplained_open: int


class RunClassCounts(BrutorModel):
    """Runs by THE classification; every class is present, zeros included."""

    success: int
    no_work: int
    deviation: int
    failed: int
    not_decisive: int


class OutcomeRunRow(BrutorModel):
    outcome_id: str
    runs: int
    conformance: Optional[str] = None
    counts_toward_baseline: Optional[bool] = None
    success: int
    no_work: int
    deviation: int
    failed: int
    not_decisive: int


class RunFacts(BrutorModel):
    """The run facts every rate component and the report read."""

    total_runs: int
    excluded_runs: int
    terminal_state_mix: Counts
    run_classes: RunClassCounts
    outcomes: List[OutcomeRunRow]
    error_causes: Counts
    successful_runs: int
    success_rate: Optional[float] = None
    no_work_runs: int
    no_work_cost_usd: float
    deviating_runs: int
    failed_runs: int
    chain_integrity_pct: Optional[float] = None
    observed_pct: Optional[float] = None
    asserted_pct: Optional[float] = None
    external_pct: Optional[float] = None
    total_cost_usd: float
    cost_per_processed_outcome: Optional[float] = None
    wasted_cost_usd: float
    guardrail_trips: int
    guardrail_blocks: int
    policy_denials: int
    approval_requests: int


class ReplayRunSummary(BrutorModel):
    pass_rate: Optional[float] = None
    critical_outcome_changed: Optional[int] = None
    status: str
    finished_at: Optional[str] = None


class ReplaySummary(BrutorModel):
    suite: str
    replayable: bool
    pass_threshold: Optional[float] = None
    last_run: Optional[ReplayRunSummary] = None


class ReportDoingItsJob(BrutorModel):
    """G3: runs and replay evidence."""

    runs: RunFacts
    replay: Optional[ReplaySummary] = None


class LivenessExpectationSummary(BrutorModel):
    mode: str
    enabled: bool
    window_seconds: Optional[int] = None


class ReportAlive(BrutorModel):
    """G4: liveness, the same verdict the panel and the scorer read."""

    expectation: Optional[LivenessExpectationSummary] = None
    last_run_at: Optional[str] = None
    state: str
    reason: Optional[str] = None
    inbound_calls: int
    last_activity_at: Optional[str] = None


class ConformanceFinding(BrutorModel):
    kind: str
    detail: str
    severity: str
    subject: Optional[str] = None


class EvidenceMismatch(BrutorModel):
    runs: int
    run_ids: List[str]
    violations: List[str]


class ReportConformance(BrutorModel):
    """Declared against observed: clients, resources, outcomes."""

    declared_clients: List[str]
    observed_clients: List[str]
    undeclared_clients: List[str]
    unused_declared_clients: List[str]
    granted_resources: List[str]
    used_resources: List[str]
    unused_resources: List[str]
    declared_client_systems: List[str]
    observed_client_systems: Counts
    undeclared_client_systems: List[str]
    models_used_via_dependencies: Dict[str, List[str]]
    member_agent_runs: int
    declared_outcomes: List[str]
    observed_outcomes: Counts
    undeclared_outcomes: Counts
    unreported_runs: int
    unused_outcomes: List[str]
    evidence_mismatches: Dict[str, EvidenceMismatch]
    unexpected_delegate_outcomes: Dict[str, Counts]
    findings: List[ConformanceFinding]
    score: Optional[float] = None
    observed_call_count: int
    scope_note: str


class ExternalEvidence(BrutorModel):
    """A pointer to evidence produced outside the platform (uri + sha256)."""

    kind: str
    title: str
    assessor: Optional[str] = None
    independent: Optional[bool] = None
    produced_at: Optional[str] = None
    valid_until: Optional[str] = None
    is_expired: bool
    uri: Optional[str] = None
    sha256: Optional[str] = None


class RecommendedControl(BrutorModel):
    control: str
    severity: Literal["high", "medium", "low"]
    reason: str
    subject: Optional[str] = None


# -- coverage, exclusions, composition, review ------------------------------


class ExcludedPeriod(BrutorModel):
    incident_windows: int
    excluded_hours: float
    excluded_runs: int
    excluded_approval_requests: int
    statement: str


class ReportCoverage(BrutorModel):
    """The population proof: did we see the traffic?"""

    basis: Literal["unmeasured", "stale", "measured"]
    coverage_pct: Optional[float] = None
    governed: int
    registered_not_observed: int
    ungoverned: int
    unknown: int
    total_discovered: int
    dismissed: int
    collectors_registered: int
    collectors_active: int
    last_report_at: Optional[str] = None
    planes_observed: List[str]
    endpoint_plane_observed: bool
    statement: str
    gaps: List[str]
    excluded_period: ExcludedPeriod


class IncidentWindow(BrutorModel):
    id: str
    ai_system_id: Optional[str] = None
    tenant_wide: bool
    resource_type: Optional[str] = None
    resource_id: Optional[str] = None
    starts_at: str
    ends_at: str
    cause_category: Literal["provider_outage", "platform_incident", "maintenance", "other"]
    reason: str
    drift_event_id: Optional[str] = None
    declared_by: Optional[str] = None
    declared_at: Optional[str] = None
    updated_by: Optional[str] = None
    updated_at: Optional[str] = None
    record_id: Optional[str] = None
    sealed_at: Optional[str] = None
    runs_excluded: int
    drift_event_ids: List[str]


class BaselineEpoch(BrutorModel):
    id: str
    ai_system_id: str
    metric_key: str
    basis: Literal["runs", "segments"]
    caller_system_id: str = Field(..., description="'all' covers every caller of the metric")
    bucket: str = Field(..., description="'all' covers every bucket of the metric; else one outcome bucket")
    starts_at: str
    kind: Literal["accepted_change", "false_positive", "measurement_change", "catalogue_change"]
    drift_event_id: Optional[str] = None
    measurement_change_id: Optional[str] = None
    reason: Optional[str] = None
    declared_by: Optional[str] = None
    declared_at: Optional[str] = None
    record_id: Optional[str] = None
    sealed_at: Optional[str] = None


class MeasurementChange(BrutorModel):
    id: str
    metric_keys: List[str]
    bases: List[Literal["runs", "segments"]]
    starts_at: str
    reason: str
    introduced_in_version: Optional[str] = None


class JudgementExclusions(BrutorModel):
    """Every incident window and baseline epoch: recorded and sealed, never judged."""

    incident_windows: List[IncidentWindow]
    baseline_epochs: List[BaselineEpoch]
    measurement_changes: List[MeasurementChange]
    excluded_hours: float
    excluded_runs: int
    excluded_approval_requests: int


class CompositionCaller(BrutorModel):
    system_id: str
    system_name: Optional[str] = None
    accepted: bool
    observed_calls: int


class DependencyContractRef(BrutorModel):
    """The contract an edge relies on: the target's active one, or the pinned one."""

    id: str
    version: int
    hash: Optional[str] = None
    pinned: bool


class SupplierEvidenceRef(BrutorModel):
    id: str
    title: str
    sha256: Optional[str] = None
    valid_until: Optional[str] = None
    expired: bool


class SupplierInformation(BrutorModel):
    required: bool
    on_file: int
    unexpired: int
    evidence: List[SupplierEvidenceRef]


class EdgeSeparability(BrutorModel):
    rationale: Optional[str] = None
    record_id: Optional[str] = None
    sealed_at: Optional[str] = None
    sealed: bool


class CompositionEdge(BrutorModel):
    """One declared dependency, with its current status from the same
    dependency-health entries the health block carries."""

    edge_id: str
    role: Literal["shared_service", "external"]
    depends_on_system_id: Optional[str] = None
    depends_on_system_name: Optional[str] = None
    agent_card_id: Optional[str] = None
    agent_card_name: Optional[str] = None
    criticality: Literal["critical", "degradable"]
    fallback: Optional[str] = None
    contributes_to_decision: bool
    separability: Optional[EdgeSeparability] = None
    contract: Optional[DependencyContractRef] = None
    assurance_basis: Literal["tested", "assumed"]
    assumptions: Optional[DependencyAssumptions] = None
    supplier_legal_entity: Optional[str] = None
    supplier_information: SupplierInformation
    status: Optional[str] = None
    failing_signal: Optional[str] = None
    caps_root: bool
    boundary: Optional[BoundaryMetrics] = None
    outcome_basis: Optional[EdgeOutcomeBasis] = None


class AgentReleaseSummary(BrutorModel):
    name: str
    version: str
    build: Optional[str] = None
    trust: Literal["verified", "declared"]
    approved: Optional[bool] = None
    last_seen_at: Optional[str] = None


class AgentFinding(BrutorModel):
    code: str
    severity: Literal["high", "medium"]
    agent_id: str
    agent_name: Optional[str] = None
    release: Optional[AgentReleaseSummary] = None
    message: str


class ReportComposition(BrutorModel):
    """Composition and dependencies."""

    title: str
    window_hours: int
    role: Literal["root", "shared_service", "root_and_service"]
    risk_tier_declared: Optional[str] = None
    risk_tier_effective: Optional[str] = None
    effective_tier_sources: List[TierSource]
    separability_declarations: List[SeparabilityDeclaration]
    enforce_accepted_callers: bool
    edges: List[CompositionEdge]
    callers: List[CompositionCaller]
    findings: List[CompositionFinding]
    agents: List[AgentRef]
    agent_findings: List[AgentFinding]


class ReportHumanReview(BrutorModel):
    """The human-review loop as evidence. `available` is false (and nothing
    else follows) when the inbox could not be read."""

    available: bool
    raised: Optional[int] = None
    resolved: Optional[int] = None
    open: Optional[int] = None
    open_by_severity: Optional[Counts] = None
    dispositions: Optional[Counts] = None
    median_hours_to_disposition: Optional[float] = None
    review_sla_days: Optional[int] = None
    overdue_critical: Optional[int] = None
    sla_met: Optional[bool] = None


class CitedReport(BrutorModel):
    """The latest Evidence Report of one framework, cited."""

    report_id: str
    framework_id: str
    cadence: str
    period_start: Optional[str] = None
    period_end: Optional[str] = None
    catalog_version: Optional[str] = None
    obligations_in_scope: Optional[int] = None
    recomputed: Counts
    judged: Counts
    declared: Counts
    indicator: Counts
    record_id: Optional[str] = None
    bundle_id: Optional[str] = None


class ReportObligationEvidence(BrutorModel):
    available: bool
    reports: List[CitedReport]
    note: Optional[str] = None


class DelegateByOutcome(BrutorModel):
    outcome_id: str
    ok: int
    capped: int
    missing: int
    invalid: int


class BasisConformanceCounts(BrutorModel):
    none: int
    ok: int
    capped: int
    missing: int
    invalid: int


class DelegateHealthDimension(BrutorModel):
    enabled: bool
    measured_segments: Optional[int] = None
    deviation_share: Optional[float] = None
    score: Optional[float] = None


class DelegateInboxFindings(BrutorModel):
    open: int
    raised_in_period: int


class DelegateOutcomeBasis(BrutorModel):
    """The outcomes this system returned as a delegate, judged against the
    basis its contract asks for."""

    title: str
    statement: str
    segments_judged: int
    requiring_basis: int
    by_conformance: BasisConformanceCounts
    deviations: int
    key_unavailable: int
    by_outcome: List[DelegateByOutcome]
    health_dimension: DelegateHealthDimension
    inbox_findings: DelegateInboxFindings


# -- sections extensions add ------------------------------------------------


class SectionFact(BrutorModel):
    label: str
    value: Union[str, int, float, bool, None]
    unit: Optional[str] = None


class SectionLevelCap(BrutorModel):
    max_level: int
    rule: str
    reason: str


class ExtensionSection(BrutorModel):
    """A section an extension added, as its hook returned it (plain JSON)."""

    key: str
    title: str
    feature: str
    summary: str
    facts: Optional[List[SectionFact]] = None
    not_covered: Optional[List[str]] = None
    body: Dict[str, Any] = Field(..., description="The section's own content, described by `body_schema`")
    body_schema: Optional[str] = None
    level_cap: Optional[SectionLevelCap] = None


# -- the report -------------------------------------------------------------


class AssuranceReportDocument(BrutorModel):
    """`ai.brutor/ai-system-assurance-report`: the four guarantees with their
    evidence, and what the platform did not observe."""

    spec: str
    spec_version: str
    schema_version: Optional[int] = None
    generated_at: str
    period_hours: int
    verdict: ReportVerdict
    assurance_summary: Optional[AssuranceExecutiveSummary] = None
    contract_compliance: ContractCompliance
    exceptions: ReportExceptions
    changes: ReportChanges
    tool_spend: Optional[ToolSpend] = None
    run_policies: Optional[RunPoliciesSection] = None
    consumptions: Optional[List[ConsumptionFigures]] = None
    identity: ReportIdentity
    identity_assurance: Optional[IdentityAssurance] = None
    health: ReportHealth
    signal_basis: Optional[Literal["runs", "segments"]] = None
    service: Optional[ServiceFacts] = None
    delegate_outcome_basis: Optional[DelegateOutcomeBasis] = None
    dependency_health: Optional[List[DependencyHealthEntry]] = None
    composition: Optional[ReportComposition] = None
    human_review: Optional[ReportHumanReview] = None
    obligation_evidence: Optional[ReportObligationEvidence] = None
    bounded: ReportBounded
    baselines: Optional[ReportBaselines] = None
    non_drifting: ReportNonDrifting
    doing_its_job: ReportDoingItsJob
    alive: ReportAlive
    conformance: ReportConformance
    evidence: List[ExternalEvidence]
    recommended_controls: Optional[List[RecommendedControl]] = None
    judgement_exclusions: Optional[JudgementExclusions] = None
    coverage: Optional[ReportCoverage] = None
    not_covered: List[str]
    extension_sections: Optional[List[ExtensionSection]] = None


# -- the certificate --------------------------------------------------------


class CertificateIdentity(BrutorModel):
    snapshot_id: str
    captured_at: Optional[str] = None
    captured_by: Optional[str] = None
    trigger: str
    contract_version: Optional[int] = None
    contract_hash: Optional[str] = None


class Attestation(BrutorModel):
    """The manifest of the frozen report (its digest, system, period) and the
    deployment's signature over it, or the reason there is none. A snapshot
    captured before reports were signed carries only `signed` and `unsigned_reason`."""

    signed: bool
    unsigned_reason: Optional[str] = None
    kind: Optional[str] = None
    spec_version: Optional[str] = None
    report_sha256: Optional[str] = Field(None, description="hex SHA-256 of the canonical JSON of the report")
    tenant_id: Optional[str] = None
    ai_system_id: Optional[str] = None
    period_hours: Optional[int] = None
    generated_at: Optional[str] = None
    contract_version: Optional[int] = None
    contract_hash: Optional[str] = None
    signature: Optional[str] = None
    public_key: Optional[str] = None
    canonical_version: Optional[str] = None


class AssuranceCertificate(BrutorModel):
    """A captured snapshot as a portable, verifiable certificate: the report,
    its digest and (when the deployment has an audit key) the Ed25519 signature."""

    spec: str
    spec_version: str
    certificate: CertificateIdentity
    report: AssuranceReportDocument
    attestation: Attestation


class AssuranceSummary(BrutorModel):
    id: str
    ai_system_id: str
    period_hours: int
    health_state: Optional[str] = None
    contract_version: Optional[int] = None
    contract_hash: Optional[str] = None
    trigger: str
    captured_by: Optional[str] = None
    created_at: Optional[str] = None
    # Which snapshots are certificates, and what they concluded.
    signed: bool = False
    verdict_status: Optional[str] = None


class AssuranceHistory(OffsetPage):
    reports: List[AssuranceSummary]


__all__ = [
    "AssuranceCertificate",
    "AssuranceHistory",
    "AssuranceReportDocument",
    "AssuranceSummary",
    "RecentRun",
    "RecentRunsVerdict",
]
