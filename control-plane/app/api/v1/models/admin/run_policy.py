# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Request and response models of run policies, fact extractors and fact-source trust.

A rule's members are validated by `app/services/run_policies.py`, which
reports every problem at once with its path (`422 run_policy_invalid`). A
top-level member these models do not list is refused by the model (422).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Union

from pydantic import ConfigDict, Field, StrictFloat, StrictInt
from app.core.model_base import BrutorModel


class RunPolicyBody(BrutorModel):
    """A run policy as written: `kind` and its members, `effect`, `mode`."""

    model_config = ConfigDict(extra="forbid")

    id: Any = Field(None, description="Slug: 3 to 64 lower-case letters, digits and '-'; immutable")
    kind: Any = Field(None, description="requires, forbids_after, at_most, sum_at_most, exclusive, once_per or consumes")
    applies_to: Any = Field(None, description="{action}: the canonical action or a glob of one the rule judges")
    event: Any = Field(None, description="{action, phase, provenance?, where?}: the earlier event the rule reads")
    correlate: Any = Field(None, description="A pair (or up to 3) tying the event to the step's arguments")
    within: Any = Field(None, description="ISO 8601 duration, PT1S to PT24H")
    invalidated_by: Any = Field(None, description="requires only: a later event that undoes the earlier one")
    n: Any = Field(None, description="at_most only: the count, 1 to 10000")
    sum: Any = Field(None, description="sum_at_most only: JSON Pointer to the amount in the step's arguments")
    max: Any = Field(None, description="sum_at_most only: the largest total, a decimal above 0 up to 10^12")
    sides: Any = Field(None, description="exclusive only: the two events of which a run may take one")
    per: Any = Field(None, description="once_per only: the enabling event, one use for each")
    outcome: Any = Field(None, description="consumes only: {dependency, id} of the delegate outcome the step relies on")
    match: Any = Field(None, description="consumes only: {record: {kind, action_arg, version_arg?}, ruleset?}")
    max_age_seconds: Any = Field(None, description="consumes only: how old the delegate's data may be, 1 to 86400")
    effect: Any = Field(None, description="deny, approval_required or warn")
    mode: Any = Field(None, description="audit (default) or enforce")
    message: Any = Field(None, description="What the refused agent is told, 1 to 500 characters")
    condition: Any = Field(
        None, description="A CEL expression over the pending step (1 to 4096 bytes): the rule applies only where it holds"
    )
    enabled: bool = Field(True, description="A disabled policy is kept but never judged")

    def rule(self) -> Dict[str, Any]:
        """The rule members as sent, without `enabled`."""
        data = self.model_dump(exclude_unset=True)
        data.pop("enabled", None)
        return data


class BacktestBody(BrutorModel):
    """Start a backtest: a draft `definition` (required for an unsaved draft; for a
    stored policy it replaces the stored rule) over the last `window_days`."""

    model_config = ConfigDict(extra="forbid")

    definition: Optional[Dict[str, Any]] = Field(
        None, description="The full authoring form, with its id and kind; validated as at save"
    )
    window_days: StrictInt = Field(7, ge=1, le=30, description="How many days of the system's runs to replay, 1 to 30")


class ProposeBody(BrutorModel):
    """Draft policies from the system's observed baseline of one metric."""

    model_config = ConfigDict(extra="forbid")

    metric_key: str = Field(..., min_length=1, max_length=64, description="`tool_call_count`, `tool_mix` or `cost_per_run`")
    window_days: StrictInt = Field(14, ge=7, le=30, description="The days of runs the baseline is read over, 7 to 30")
    margin: Union[StrictInt, StrictFloat] = Field(0.2, ge=0, le=1, description="Headroom above the observed p99, 0 to 1")


class RunPolicyHits(BrutorModel):
    deny: int = 0
    approval_required: int = 0
    warn: int = 0
    audit: int = Field(0, description="Audit-mode verdicts other than pass")


class RunPolicyWarning(BrutorModel):
    path: str
    warning: str


class RunPolicyReferences(BrutorModel):
    """What one condition reads, as the core's compile answers it."""

    variables: List[str] = Field(default_factory=list, description="action, event, principal, chain, time")
    arg_paths: List[str] = Field(default_factory=list, description="JSON Pointers read under action.args")
    event_input_paths: List[str] = Field(default_factory=list, description="JSON Pointers read under event.inputs")
    event_facts: List[str] = Field(default_factory=list, description="Fact names read under event.facts")


class RunPolicyCheck(BrutorModel):
    """A save-time finding on a rule."""

    code: str = Field(..., description="unreachable_prerequisite, contradiction, never_applies, ... or a condition_* warning")
    severity: str = Field(..., description="blocking_in_enforce (refuses an enabled enforce rule) or warning")
    reason: Optional[str] = None
    message: str
    field: str = Field("", description="The JSON path in the rule the check is about")
    related_policy_ids: List[str] = Field(default_factory=list)
    docs_url: str


class RunPolicyResponse(BrutorModel):
    id: str
    ai_system_id: str
    kind: str
    applies_to: Optional[Dict[str, Any]] = None
    event: Optional[Dict[str, Any]] = None
    correlate: Any = None
    within: Optional[str] = None
    invalidated_by: Optional[Dict[str, Any]] = None
    n: Optional[int] = None
    sum: Optional[str] = None
    max: Optional[str] = None
    sides: Optional[List[Dict[str, Any]]] = None
    per: Optional[Dict[str, Any]] = None
    outcome: Optional[Dict[str, Any]] = None
    match: Optional[Dict[str, Any]] = None
    max_age_seconds: Optional[int] = None
    condition: Optional[str] = None
    effect: str
    mode: str
    message: Optional[str] = None
    enabled: bool
    version: int
    created_by: Optional[str] = None
    created_at: Optional[str] = None
    updated_by: Optional[str] = None
    updated_at: Optional[str] = None
    hits_7d: RunPolicyHits = Field(default_factory=RunPolicyHits, description="Non-pass verdicts of the last 7 days")
    applies_within_seconds: Optional[int] = Field(
        None, description="On a write: the core applies the change within this many seconds"
    )
    warnings: Optional[List[RunPolicyWarning]] = Field(
        None, description="On a write: advice that did not stop the save, `{path, warning}` each"
    )
    checks: Optional[List[RunPolicyCheck]] = Field(
        None, description="The rule's save-time checks now: on every write and read"
    )
    references: Optional[Dict[str, Optional[RunPolicyReferences]]] = Field(
        None, description="What each condition reads, by condition path (`/condition`, `/event/condition`, ...); "
                          "null for one the core could not compile")


class RunPolicyCheckBody(BrutorModel):
    """A draft rule to check (nothing is saved): its `id` names the rule it
    edits, which is then compared against the others, not itself."""

    model_config = ConfigDict(extra="forbid")

    definition: Dict[str, Any] = Field(..., description="The full authoring form, with its id and kind")
    enabled: bool = Field(True, description="Whether the rule would be enabled")


class RunPolicyCheckProblem(BrutorModel):
    path: str
    problem: str
    code: Optional[str] = None
    field: Optional[str] = None


class RunPolicyCheckResponse(BrutorModel):
    problems: List[RunPolicyCheckProblem] = Field(
        default_factory=list, description="What stops the save (`422 run_policy_invalid` on a save)")
    checks: List[RunPolicyCheck] = Field(default_factory=list)
    references: Dict[str, Optional[RunPolicyReferences]] = Field(
        default_factory=dict, description="What each condition of the draft reads, by condition path")
    save: str = Field(..., description="What a save would do: saved, run_policy_check_failed or run_policy_invalid")


class ConditionFact(BrutorModel):
    name: str
    type: Optional[str] = None
    sensitive: bool = False


class ConditionBoundAction(BrutorModel):
    action: str
    facts: Dict[str, List[ConditionFact]] = Field(
        default_factory=dict, description="By phase: the facts its extractors declare")
    arg_schema: Optional[Dict[str, Any]] = Field(None, description="The tool's input schema, when known")


class ConditionSchemaResponse(BrutorModel):
    """The core's condition profiles and, for this AI System, the actions its
    rules can name with their facts and argument schemas."""

    model_config = ConfigDict(extra="allow")

    profile_version: int
    profiles: List[Dict[str, Any]]
    functions: List[str]
    limits: Dict[str, Any]
    charge_time_variables: List[str] = Field(default_factory=list)
    bound_actions: List[ConditionBoundAction] = Field(default_factory=list)


class NamedAction(BrutorModel):
    pattern: str
    named_at: Optional[str] = None


class RunPolicyListResponse(BrutorModel):
    ai_system_id: str
    policies: List[RunPolicyResponse]
    named_actions: List[NamedAction] = Field(
        default_factory=list,
        description="The actions the policies name: their steps are written to the database before they act",
    )
    max_policies: int = 50


class FactDeclaration(BrutorModel):
    name: str
    path: str
    type: str
    sensitive: bool = False


class FactExtractorBody(BrutorModel):
    """A fact extractor as written; validated by `app/services/run_fact_extractors.py`."""

    model_config = ConfigDict(extra="forbid")

    name: Any = Field(
        None,
        description=(
            "The extractor's name, unique per AI System: a slug, ^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$. "
            "Omitted, a create derives it from the action and the phase (`mcp-crm-get-order-response`) "
            "and a replace keeps the stored one; a name another extractor has is 409 "
            "`fact_extractor_name_exists`."
        ),
    )
    action: Any = Field(None, description="Exact mcp:<server>/<tool>, skill:<name> or a2a:<card>")
    phase: Any = Field(None, description="response or error")
    facts: Any = Field(None, description="1 to 16 of {name, path, type, sensitive?}")

    def extractor(self) -> Dict[str, Any]:
        return self.model_dump(exclude_unset=True)


class FactExtractorResponse(BrutorModel):
    id: str
    ai_system_id: str
    name: str = Field(..., description="The extractor's name, unique per AI System")
    action: str
    phase: str
    facts: List[FactDeclaration]
    version: int
    created_by: Optional[str] = None
    created_at: Optional[str] = None
    updated_by: Optional[str] = None
    updated_at: Optional[str] = None
    applies_within_seconds: Optional[int] = None


class FactExtractorListResponse(BrutorModel):
    ai_system_id: str
    extractors: List[FactExtractorResponse]
    max_extractors: int = 32


class FactExtractorTestBody(BrutorModel):
    """An extractor and a result to try it on: pasted, or a recorded call of the system."""

    model_config = ConfigDict(extra="forbid")

    extractor: Dict[str, Any]
    result: Any = Field(None, description="The result as the gateway relayed it")
    proxy_log_id: Optional[str] = Field(None, description="A recorded call of this AI System")
    trusted: Optional[bool] = Field(
        None, description="Try the extractor as if the source were trusted (default: its current trust)"
    )


class AbsentFact(BrutorModel):
    name: str
    why: str = Field(..., description="missing, mistyped or oversize")


class FactExtractorTestResponse(BrutorModel):
    facts: Optional[Dict[str, Any]] = Field(None, description="Extracted facts; a sensitive one as \"(sensitive)\"")
    absent: List[AbsentFact] = Field(default_factory=list)
    facts_state: str
    source_trusted: bool


class ToolFactTrust(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(..., min_length=1, max_length=255, description="The exact MCP tool name")
    trusted: bool


class ToolFactTrustBody(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    overrides: List[ToolFactTrust] = Field(default_factory=list, description="At most 256; full replace")


class ToolFactTrustResponse(BrutorModel):
    mcp_server_id: str
    trusted_fact_source: bool = Field(..., description="The server's own trust")
    overrides: List[ToolFactTrust]
    applies_within_seconds: Optional[int] = None
