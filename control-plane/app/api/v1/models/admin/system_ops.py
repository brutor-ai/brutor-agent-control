# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Pydantic models for the System Operations Console REST endpoints.

Three model families live here:

  1. **SystemOperationLog** — list / filter / response shapes for the
     Audit tab. The endpoints write rows from inside the audit-row
     helper, never from a client-supplied request body, so there's no
     `Create` model.

  2. **SchedulerRuntimeState** — read shape (per-scheduler status) and
     the small action bodies for pause / resume / trigger.

  3. **Maintenance mode** — patch body + response shape for the
     PATCH /v1/admin/system/maintenance endpoint.

Filter envelopes follow the proxy-logs faceted-search pattern:
multi-value arrays for OR-within-field, single string for free text.
"""

from typing import Any, Dict, List, Literal, Optional

from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel


# ---------------------------------------------------------------------------
# Wire-format enums
# ---------------------------------------------------------------------------
# Kept Python-side as Literal types so the OpenAPI schema enumerates
# them explicitly. Drift between these and the model-level constants
# is caught by the regression test in test_system_ops_models.py.

# "system" is the platform acting on its own — the drift-response closed
# loop writes audit rows as `system:drift-response`. Pinned against the ORM
# by test_actor_type_literal_matches_orm.
ActorType = Literal["system_admin", "tenant_admin", "system"]

MaintenanceMode = Literal["off", "read_only", "drain", "paused"]


# ---------------------------------------------------------------------------
# system_operation_log — list / detail
# ---------------------------------------------------------------------------


class SystemOperationLogResponse(BrutorModel):
    """One audit row, surfaced to the Audit tab."""

    model_config = ConfigDict(extra="forbid")

    id: str
    tenant_id: Optional[str] = Field(
        default=None,
        description=(
            "Tenant this action targeted. NULL = global / cross-tenant "
            "action (only system admins emit these)."
        ),
    )
    actor_admin_id: str
    actor_type: ActorType
    action: str = Field(
        description=(
            "Action verb. See SystemOperationLog.ACTION_* constants for "
            "the canonical set; new actions are allowed without a "
            "schema change."
        ),
    )
    scope_kind: Optional[str] = None
    scope_id: Optional[str] = None
    payload: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Sanitised request body — secrets stripped at write time.",
    )
    before_state: Optional[Dict[str, Any]] = None
    after_state: Optional[Dict[str, Any]] = None
    ip: Optional[str] = None
    user_agent: Optional[str] = None
    created_at: Optional[str] = None


class SystemOperationLogListRequest(BrutorModel):
    """Query envelope for GET /v1/admin/system/audit.

    All filter fields are multi-value (OR-within-field, AND across
    fields) — same as the proxy-logs / admin-audit-logs viewer
    envelope so the FacetSidebar component can reuse its plural-key
    sync helper unchanged.
    """

    model_config = ConfigDict(extra="forbid")

    # Multi-value facet filters. Empty list = no constraint.
    tenant_ids: List[str] = Field(default_factory=list)
    actor_admin_ids: List[str] = Field(default_factory=list)
    actor_types: List[ActorType] = Field(default_factory=list)
    actions: List[str] = Field(default_factory=list)
    scope_kinds: List[str] = Field(default_factory=list)

    # Time range (ISO-8601 strings; UTC assumed when the offset is absent).
    start: Optional[str] = Field(
        default=None,
        description="Inclusive lower bound on created_at.",
    )
    end: Optional[str] = Field(
        default=None,
        description="Exclusive upper bound on created_at.",
    )

    # Free text against the JSONB payload (GIN-indexed).
    q: Optional[str] = Field(
        default=None,
        description="Free-text search against the payload JSONB tree.",
    )

    # Pagination — same shape as the rest of the admin API.
    limit: int = Field(default=50, ge=1, le=500)
    offset: int = Field(default=0, ge=0)


class SystemOperationLogListResponse(BrutorModel):
    """List wrapper with the audit rows + a total count for paging."""

    model_config = ConfigDict(extra="forbid")

    items: List[SystemOperationLogResponse]
    total: int = Field(
        description=(
            "Total rows matching the filter, regardless of limit/offset. "
            "Used by the Audit tab footer's page counter."
        ),
    )


# ---------------------------------------------------------------------------
# scheduler_runtime_state — read + control
# ---------------------------------------------------------------------------


class SchedulerStatusResponse(BrutorModel):
    """One row in the Background Tasks page table.

    The status fields are derived at read time by the endpoint — they
    aren't persisted columns. `last_run_at` / `last_run_result` come
    from the scheduler's own log channel; `next_run_eta` is computed
    from the scheduler's interval. The PERSISTED state is just the
    pause/resume pair.
    """

    model_config = ConfigDict(extra="forbid")

    scheduler_name: str
    paused: bool
    paused_at: Optional[str] = None
    paused_by: Optional[str] = None
    resumed_at: Optional[str] = None
    resumed_by: Optional[str] = None

    # Derived status fields.
    last_run_at: Optional[str] = Field(
        default=None,
        description="Most recent tick start (from the scheduler's status report).",
    )
    last_run_result: Optional[str] = Field(
        default=None,
        description="'success', 'error: <message>', or null if never run.",
    )
    next_run_eta: Optional[str] = Field(
        default=None,
        description="Approximate next-tick timestamp, computed from interval.",
    )


class SchedulerListResponse(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    items: List[SchedulerStatusResponse]


class SchedulerActionRequest(BrutorModel):
    """Body of `POST /v1/admin/system/tasks/pause`, `/tasks/resume` and
    `/tasks/trigger`: which scheduler, and optionally why."""

    model_config = ConfigDict(extra="forbid")

    scheduler_name: str = Field(
        ...,
        min_length=1,
        max_length=128,
        description=(
            "The scheduler to act on: a `scheduler_name` of "
            "`GET /v1/admin/system/tasks`. An unknown name is answered 404."
        ),
    )

    reason: Optional[str] = Field(
        default=None,
        max_length=4096,
        description=(
            "Why the scheduler is paused, resumed or triggered. Recorded in the "
            "system operation log; the reason of a pause is also shown as the "
            "scheduler's `pause_reason` while it is paused."
        ),
    )


# ---------------------------------------------------------------------------
# Maintenance mode
# ---------------------------------------------------------------------------


class MaintenanceStateResponse(BrutorModel):
    """Current per-tenant maintenance state."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    mode: MaintenanceMode
    maintenance_mode_at: Optional[str] = None
    maintenance_mode_by: Optional[str] = None
    drain_grace_secs: Optional[int] = Field(
        default=None,
        ge=0,
        le=3600,
        description="Per-tenant override (seconds). NULL = use global default.",
    )


class MaintenancePatchRequest(BrutorModel):
    """Body for PATCH /v1/admin/system/maintenance.

    A tenant administrator changes its own tenant; the system administrator
    names the tenant. The endpoint enforces it (`resolve_tenant_id`): another
    tenant named by a tenant administrator answers 403.
    """

    model_config = ConfigDict(extra="forbid")

    tenant_id: Optional[str] = Field(
        default=None,
        description=(
            "Target tenant. NULL = the caller's tenant. Only the system "
            "administrator may name another tenant."
        ),
    )
    mode: MaintenanceMode
    drain_grace_secs: Optional[int] = Field(
        default=None,
        ge=0,
        le=3600,
        description=(
            "Override the global drain grace for this tenant. Only "
            "meaningful when mode = 'drain'."
        ),
    )
    reason: Optional[str] = Field(
        default=None,
        max_length=4096,
        description=(
            "Operator-supplied reason. Persisted into the "
            "system_operation_log payload so the Audit tab shows it."
        ),
    )


# ---------------------------------------------------------------------------
# Counters
# ---------------------------------------------------------------------------


# Counter subject types. Matches the buckets the Rust proxy enforces.
# `mcp_server` was added when the MCP per-server rate-limit work
# (#801..#807) landed — the proxy already counts against it; this enum
# closes the gap so the deep-link contract can address MCP-server
# scoped counters from a Proxy Logs row or PagerDuty alert.
CounterScope = Literal[
    "tenant",
    "group",
    "user",
    "api_key",
    "model",
    "mcp_server",
]


#: The subjects a reset applies to: the gateway keeps rate-limit state per
#: tenant, resource group, model, MCP server and (the runs it started) API
#: key. It keeps none per user.
ResettableScope = Literal["tenant", "group", "api_key", "model", "mcp_server"]

#: The subjects a cooldown is kept for.
CooldownScope = Literal["tenant", "group", "model", "mcp_server"]

#: The kinds of limit a reset may name. In-flight slots (`llm_concurrent`)
#: belong to the calls holding them and end with them; there is no MCP
#: session rate state to reset.
ResettableCounterKind = Literal[
    "llm_request_rate",
    "llm_input_tokens",
    "llm_output_tokens",
    "llm_spend",
    "mcp_tool_rate",
]


class CounterResetRequest(BrutorModel):
    """Body for POST /v1/admin/system/counters/reset."""

    model_config = ConfigDict(extra="forbid")

    scope: ResettableScope = Field(
        description=(
            "The subject whose rate-limit state is reset: `tenant` (its own "
            "scopes and every resource group of it), `group`, `model`, "
            "`mcp_server`, or `api_key` (the runs the key started)."
        ),
    )
    id: str = Field(
        min_length=1,
        max_length=255,
        pattern=r"^[^:\s]+$",
        description=(
            "Identifier of the subject in the caller's tenant: the tenant "
            "id for `tenant`, the resource group, model, MCP server or API "
            "key id otherwise."
        ),
    )
    limit_types: Optional[List[ResettableCounterKind]] = Field(
        default=None,
        min_length=1,
        description=(
            "Kinds of limit to reset. NULL = every kind the subject has, the "
            "A2A rates and an API key's runs included."
        ),
    )
    reason: Optional[str] = Field(
        default=None,
        max_length=4096,
    )


class CounterReleaseCooldownRequest(BrutorModel):
    """Body for POST /v1/admin/system/counters/release-cooldown."""

    model_config = ConfigDict(extra="forbid")

    scope: CooldownScope
    id: str = Field(min_length=1, max_length=255, pattern=r"^[^:\s]+$")
    reason: Optional[str] = Field(default=None, max_length=4096)


class SharedCountersOutcome(BrutorModel):
    """What a reset or a release did on the shared counters, as one replica
    reports it."""

    model_config = ConfigDict(extra="forbid")

    outcome: Literal["applied", "already_applied", "unreachable"] = Field(
        description=(
            "`applied`: this replica's run of the atomic script reset them; "
            "`already_applied`: another replica's run had; `unreachable`: "
            "Redis could not be reached."
        ),
    )
    removed: Optional[int] = Field(default=None, description="Keys the script removed.")
    error: Optional[str] = None


class RecycledConnection(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    previous_client_id: int = Field(description="The connection's id on the Redis server before.")
    client_id: int = Field(description="The new connection's id.")


class ReplicaAnswer(BrutorModel):
    """One live gateway replica's part in an acknowledged action."""

    model_config = ConfigDict(extra="forbid")

    instance_id: str = Field(
        description="The replica's id (unique per process): what its listener connection is named."
    )
    answered: bool = Field(description="Whether it answered before the deadline.")
    applied: bool = Field(description="Whether it carried the action out.")
    shared: Optional[SharedCountersOutcome] = None
    local_removed: Optional[int] = Field(
        default=None, description="Keys removed from the replica's own state."
    )
    recycle: Optional[RecycledConnection] = None
    error: Optional[str] = Field(default=None, description="Why it did not carry it out.")


class ReplicaAcknowledgement(BrutorModel):
    """How the live gateway replicas answered an action. The action's
    audit record carries the same document."""

    model_config = ConfigDict(extra="forbid")

    correlation_id: str
    outcome: Literal["applied", "partial", "not_applied"] = Field(
        description=(
            "`applied`: every live replica carried it out; `partial`: some "
            "did, and `missing` / `failed` name the others; `not_applied`: "
            "none did (or no replica is live)."
        ),
    )
    replicas: int = Field(ge=0, description="Live replicas: counted before the action, and any that answered.")
    acknowledged: int = Field(ge=0, description="Replicas that answered before the deadline.")
    applied: int = Field(ge=0, description="Replicas that carried the action out.")
    missing: List[str] = Field(description="Instance ids of live replicas that did not answer in time.")
    failed: List[str] = Field(description="Instance ids of replicas that answered without carrying it out.")
    deadline_ms: int
    replica_answers: List[ReplicaAnswer]


class AcknowledgedActionResponse(BrutorModel):
    """The answer to a counter reset or a cooldown release."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["applied", "partial", "not_applied"]
    acknowledgement: ReplicaAcknowledgement


# ---------------------------------------------------------------------------
# Caches
# ---------------------------------------------------------------------------


CacheLayer = Literal[
    "semantic",
    "policy",
    "group",
    "tool",
    "response",
]

CacheScope = Literal["tenant", "group", "model", "mcp_server", "config"]


class CacheFlushRequest(BrutorModel):
    """Body for POST /v1/admin/system/caches/flush."""

    model_config = ConfigDict(extra="forbid")

    layer: CacheLayer = Field(
        description=(
            "Which cache to flush. Each layer's NOTIFY consumer in "
            "gateway-core handles its own dispatch."
        ),
    )
    scope: CacheScope = Field(
        description=(
            "What scope to flush. Shape pairs with layer — "
            "semantic supports tenant/group/model, policy and group "
            "support tenant only, tool supports mcp_server, response "
            "supports config."
        ),
    )
    id: str = Field(
        min_length=1,
        max_length=255,
        description="Identifier of the scoped subject.",
    )
    reason: Optional[str] = Field(default=None, max_length=4096)


# ---------------------------------------------------------------------------
# Overview
# ---------------------------------------------------------------------------
# The Overview tab is the at-a-glance health grid. The endpoint
# returns a list of `HealthCard` entries (one per dependency Brutor
# relies on at runtime) plus aggregate counters and the current
# maintenance state. The frontend renders one card per entry; status
# colour comes from `status`, the per-card "open details" deep-link
# from `target_route`.

HealthStatus = Literal["healthy", "degraded", "down", "unknown", "disabled"]
DependencyKind = Literal[
    "database",
    "redis",
    "qdrant",
    "llm_upstream",
    "mcp_server",
    "gateway_core",
    "skill_runner",
    "kb_connector_sync",
    "registry",
]


class HealthCard(BrutorModel):
    """One row in the Overview health grid.

    Every dependency Brutor talks to at runtime gets a card. Card
    `status` is the result of a cheap probe — TCP ping, vendor `/v1/models`
    list, MCP `tools/list` — capped at 2s per card. The probes run in
    parallel inside the endpoint.

    `target_route` lets the UI deep-link into the right sub-section
    (e.g. an unhealthy LLM upstream links to LLM Configuration; a
    saturated Postgres pool links to System → Connections).
    """

    model_config = ConfigDict(extra="forbid")

    kind: DependencyKind
    id: str = Field(
        description=(
            "Stable identifier for the dependency. For DB / Redis / Qdrant "
            "this is the literal kind. For LLM upstreams it's the model "
            "id; for MCP servers, the server id."
        ),
    )
    label: str = Field(
        description="Human-readable card title shown in the UI.",
    )
    status: HealthStatus
    detail: Optional[str] = Field(
        default=None,
        description=(
            "Short status reason — e.g. 'connection refused', '12/20 "
            "pool slots free', 'last probe 4m ago'. Surface verbatim "
            "in the card body."
        ),
    )
    latency_ms: Optional[int] = Field(
        default=None,
        ge=0,
        description=(
            "Round-trip latency of the probe in milliseconds. NULL "
            "if the probe didn't complete (status=down/unknown)."
        ),
    )
    target_route: Optional[str] = Field(
        default=None,
        description=(
            "Admin-UI tab id the card deep-links to. Frontend opens "
            "that tab on click. NULL means no drill-down."
        ),
    )
    last_checked_at: Optional[str] = Field(
        default=None,
        description="ISO-8601 timestamp of the probe.",
    )


class OverviewMaintenance(BrutorModel):
    """Maintenance state surface on the Overview tab.

    Duplicates a subset of `MaintenanceStateResponse` so the Overview
    page doesn't need a second round-trip just to colour the banner.
    """

    model_config = ConfigDict(extra="forbid")

    mode: MaintenanceMode
    since: Optional[str] = None
    drain_grace_secs: Optional[int] = None


class OverviewCounters(BrutorModel):
    """Aggregate counts surfaced as a single header strip."""

    model_config = ConfigDict(extra="forbid")

    healthy: int = Field(ge=0)
    degraded: int = Field(ge=0)
    down: int = Field(ge=0)
    unknown: int = Field(ge=0)
    disabled: int = Field(ge=0)


class OverviewWarningItem(BrutorModel):
    """One thing a warning is about (an Agent Card)."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    target_route: str = Field(description="Admin-UI tab id the item links to.")


class OverviewWarning(BrutorModel):
    """A readiness warning the Overview lists beside the health cards.

    A warning is not an outage: the platform works, and something should be
    changed before production. `items` names what it is about; `setting_route`
    is the tab that holds the setting that clears it.
    """

    model_config = ConfigDict(extra="forbid")

    code: str = Field(description="Stable identifier, e.g. `unsigned_agent_cards`.")
    title: str
    detail: str
    count: int = Field(ge=0)
    items: List[OverviewWarningItem]
    setting_route: str = Field(description="Admin-UI tab id of the setting that clears the warning.")


class OverviewResponse(BrutorModel):
    """GET /v1/admin/system/overview body."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(
        description=(
            "Tenant the cards were scoped to. Always equals the "
            "authenticated admin's tenant unless a system admin "
            "specified ?tenant_id="
        ),
    )
    generated_at: str = Field(
        description="ISO-8601 timestamp of the response.",
    )
    counters: OverviewCounters
    maintenance: OverviewMaintenance
    cards: List[HealthCard] = Field(
        description="One card per dependency, ordered by `kind` then `id`.",
    )
    warnings: List[OverviewWarning] = Field(
        default_factory=list,
        description="Readiness warnings, e.g. Agent Cards trusted with no signature. Empty when there are none.",
    )


# ---------------------------------------------------------------------------
# Counters
# ---------------------------------------------------------------------------
# A counter is one bucket — a rate limit's current state for a given
# (tenant, scope, subject, limit kind) combination. The proxy is the
# canonical owner; the control plane reads recent state from the
# `usage_logs` table for display, and writes RESET / RELEASE actions
# via NOTIFY so the proxy clears its in-memory state.

CounterKind = Literal[
    "llm_request_rate",
    "llm_input_tokens",
    "llm_output_tokens",
    "llm_concurrent",
    "llm_spend",
    "mcp_tool_rate",
    "mcp_session_rate",
]


class CounterEntry(BrutorModel):
    """One row in the Counters table."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    group_id: Optional[str] = Field(
        default=None,
        description="Resource group scope, or NULL for tenant-wide.",
    )
    subject_id: Optional[str] = Field(
        default=None,
        description=(
            "What the bucket is keyed against — model id for LLM "
            "counters, MCP server id (and optionally tool name) "
            "for MCP counters."
        ),
    )
    subject_label: Optional[str] = Field(
        default=None,
        description="Human-readable label, e.g. 'gpt-5.2' or 'jira (issue.create)'.",
    )
    kind: CounterKind
    window: str = Field(
        description=(
            "Window descriptor of the rate limit, e.g. '60s', '1d'. "
            "Free-text — defined by the rate-limit config."
        ),
    )
    used: int = Field(ge=0, description="Current usage in the window.")
    limit: int = Field(ge=0, description="Configured limit.")
    cooldown_active: bool = Field(
        description=(
            "True if the bucket entered cooldown — proxy is rejecting "
            "requests until the cooldown clears."
        ),
    )
    cooldown_until: Optional[str] = Field(
        default=None,
        description="ISO-8601 timestamp the cooldown expires.",
    )
    last_updated_at: Optional[str] = None


class CounterListResponse(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    generated_at: str
    counters: List[CounterEntry]


class CounterFilterQuery(BrutorModel):
    """Optional query params for the GET endpoint."""

    model_config = ConfigDict(extra="forbid")

    group_id: Optional[str] = None
    kind: Optional[CounterKind] = None
    subject_id: Optional[str] = None
    only_cooling_down: bool = Field(
        default=False,
        description="If true, return only buckets currently in cooldown.",
    )
