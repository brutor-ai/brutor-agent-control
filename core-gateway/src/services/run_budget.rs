// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Run-level caps — the gate that stops a runaway agent at its own expense.
//!
//! Every other spend control Brutor has is scoped to a tenant, a key, a
//! resource group or a model, over a daily or monthly window. Those all fire
//! during an agent loop, but none of them is scoped to the *loop*: a runaway
//! consumes the whole group's daily budget and then 429s every other system
//! bound to that group until UTC midnight. Rate limits don't help either —
//! they cap velocity, so a loop under its RPM just runs all day at exactly
//! the permitted rate.
//!
//! These caps are ceilings for ONE run, keyed on the `root_task_id` minted at
//! request entry (`a2a_delegation::parse_or_mint`), so the run that caused the
//! problem is the thing that stops.
//!
//! ## The cost ceiling follows the run
//!
//! A run spans every AI System it delegates to: a delegate on a verified
//! chain takes its steps on the root's run and adds to the run's counters.
//! Each system's caps are its own group's envelope, but the cost ceiling a
//! step is judged against is the STRICTEST of every system that has taken a
//! step in the run ([`run_caps`], `UsageState::run_strictest`): a
//! delegate that declares none is held to the root's, and a delegate that
//! declares a lower one lowers it for the root too. The other ceilings are
//! each system's own.
//!
//! ## Which envelope is enforced
//!
//! Enforcement reads the system's **live** `operating_envelope`, not the one
//! frozen in its active contract. That is deliberate and it differs from the
//! Assurance Report, which grades the *signed* envelope on purpose ("assurance
//! is against what was signed off"). If enforcement waited for a signature,
//! the systems that most need a runaway guard — the ones with no approved
//! contract at all — would have none. Loosening a live cap without approval
//! still shows up: the report flags `config_drifted` and the contract diff
//! shows the widening to the approver.
//!
//! ## Fail-open, deliberately
//!
//! An undeclared term is not a cap of zero. A system with no envelope is
//! ungated here, exactly as it is today — this feature can only ever *add*
//! refusals for operators who asked for them.

use crate::services::limits::LimitDim;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde_json::Value;

use crate::services::cache::usage_state::{RUN_TTL_SECS, RunUsage, UsageState, now_epoch_ms};

/// Envelope term keys. These MUST match `ENVELOPE_TERMS` in the control
/// plane's `app/services/ai_system_envelope.py` — one vocabulary, two
/// consumers. The control plane refuses unknown terms at write time, so a
/// typo here silently disables a cap rather than erroring; the
/// `term_names_match_the_control_plane` test pins them.
pub const TERM_MAX_COST_PER_RUN: &str = "max_cost_per_run_usd";
pub const TERM_MAX_CALLS_PER_RUN: &str = "max_llm_calls_per_run";
pub const TERM_MAX_TOKENS_PER_RUN: &str = "max_tokens_per_run";
/// The most governed steps that are not model calls (tool calls, skill
/// executions, agent-to-agent hops) one run may take. A model call is counted
/// by [`TERM_MAX_CALLS_PER_RUN`] and by nothing here.
pub const TERM_MAX_ACTIONS_PER_RUN: &str = "max_actions_per_run";
pub const TERM_MAX_DEPTH_PER_RUN: &str = "max_delegation_depth_per_run";
pub const TERM_MAX_DURATION_PER_RUN: &str = "max_duration_seconds_per_run";
/// The most distinct runs one principal (an agent, an API key, a person's
/// session) may START in a window while it acts in this group. Not a
/// ceiling of one run: it bounds how many runs there are, so a caller cannot
/// stay under every per-run ceiling by putting each step in a run of its
/// own. Always on: [`DEFAULT_MAX_NEW_RUNS_PER_WINDOW`] where the envelope
/// declares none.
pub const TERM_MAX_NEW_RUNS_PER_WINDOW: &str = "max_new_runs_per_window";
/// The length of that window in seconds; an hour when not declared.
pub const TERM_NEW_RUNS_WINDOW_SECONDS: &str = "new_runs_window_seconds";
pub const DEFAULT_NEW_RUNS_WINDOW_SECS: u64 = 3_600;
/// The most runs one principal may hold open at once while it acts in this
/// group (a run is open from its first step, or its opening, until it ends,
/// is finalised or aborted, or goes idle). Always on:
/// [`DEFAULT_MAX_OPEN_RUNS_PER_PRINCIPAL`] where the envelope declares none.
pub const TERM_MAX_OPEN_RUNS_PER_PRINCIPAL: &str = "max_open_runs_per_principal";
/// A flag: every tool call, skill invocation and A2A task of the run needs a
/// declared price (`tool_pricing`); an unpriced one is refused. Follows the
/// run: once a system that declares it has taken a step, every later step
/// of the run, on any hop, is held to it.
pub const TERM_REQUIRE_TOOL_PRICES: &str = "require_tool_prices";
/// A flag: every resource read and prompt get of the run needs a declared
/// price. Follows the run as [`TERM_REQUIRE_TOOL_PRICES`] does.
pub const TERM_REQUIRE_RESOURCE_PRICES: &str = "require_resource_prices";
/// The principal ceilings every group has when its envelope declares
/// nothing: conservative, far above what a person's chat or one agent's
/// work starts, and low enough that rotating run ids is stopped.
pub const DEFAULT_MAX_NEW_RUNS_PER_WINDOW: i64 = 200;
pub const DEFAULT_MAX_OPEN_RUNS_PER_PRINCIPAL: i64 = 50;
/// The largest open-runs ceiling an envelope may declare (the control
/// plane's bound for the term).
pub const MAX_OPEN_RUNS_PER_PRINCIPAL: i64 = 100_000;
/// The longest window the gateway keeps a set of runs for.
pub const MAX_NEW_RUNS_WINDOW_SECS: u64 = 31 * 86_400;
/// Not a ceiling: the run's counters could not be read, so no ceiling can be
/// checked and the call is refused (fail closed).
pub const TERM_RUN_USAGE_UNAVAILABLE: &str = "run_usage_unavailable";

/// How long a group's caps are cached. Same reasoning as the residency
/// profile cache: an envelope changes at human speed, and re-reading it per
/// request would put a query on the hot path for a value that is almost
/// always identical.
const CAPS_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RunCaps {
    pub max_cost_usd: Option<f64>,
    pub max_calls: Option<i64>,
    pub max_tokens: Option<i64>,
    pub max_actions: Option<i64>,
    pub max_depth: Option<i64>,
    pub max_duration_secs: Option<i64>,
    /// What one principal may start and hold open: always set, from the
    /// envelope or the defaults.
    pub principal: PrincipalCeilings,
    /// The price kinds a declared price is required for: this system's own
    /// flags ([`TERM_REQUIRE_TOOL_PRICES`], [`TERM_REQUIRE_RESOURCE_PRICES`]),
    /// and, from [`run_caps`], every kind any system of the run requires.
    pub required_kinds: crate::services::tool_pricing::KindSet,
    /// The conversation's cost ceiling the same envelope declares
    /// ([`TERM_MAX_COST_PER_SESSION`]): a priced step of a conversation is
    /// admitted against it with its run's terms, from the one envelope read.
    pub session: crate::services::session_budget::SessionCaps,
}

/// The conversation's cost ceiling term (`session_budget`), read with the
/// run's terms from the same envelope.
pub const TERM_MAX_COST_PER_SESSION: &str =
    crate::services::session_budget::TERM_MAX_COST_PER_SESSION;

/// Where a principal ceiling's value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeilingSource {
    /// The group's envelope declares it.
    Envelope,
    /// Nothing declares it: the platform's default.
    Default,
}

impl CeilingSource {
    pub fn as_str(self) -> &'static str {
        match self {
            CeilingSource::Envelope => "envelope",
            CeilingSource::Default => "default",
        }
    }
}

/// The ceilings on one principal's runs: how many it starts per window
/// ([`TERM_MAX_NEW_RUNS_PER_WINDOW`], [`TERM_NEW_RUNS_WINDOW_SECONDS`]) and
/// how many it holds open ([`TERM_MAX_OPEN_RUNS_PER_PRINCIPAL`]). Always on,
/// whatever the system's run continuity: a declared term wins, higher or
/// lower; an undeclared one is the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalCeilings {
    pub new_runs: NewRunLimit,
    pub new_runs_source: CeilingSource,
    pub window_source: CeilingSource,
    pub max_open_runs: i64,
    pub open_runs_source: CeilingSource,
}

impl Default for PrincipalCeilings {
    fn default() -> Self {
        Self {
            new_runs: NewRunLimit {
                max: DEFAULT_MAX_NEW_RUNS_PER_WINDOW,
                window_secs: DEFAULT_NEW_RUNS_WINDOW_SECS,
            },
            new_runs_source: CeilingSource::Default,
            window_source: CeilingSource::Default,
            max_open_runs: DEFAULT_MAX_OPEN_RUNS_PER_PRINCIPAL,
            open_runs_source: CeilingSource::Default,
        }
    }
}

/// `max` distinct runs started per window of `window_secs` seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewRunLimit {
    pub max: i64,
    pub window_secs: u64,
}

impl RunCaps {
    /// Parse the declared terms out of an operating envelope. Terms that are
    /// absent, null, non-numeric or non-positive are treated as undeclared —
    /// a malformed bound must never become a cap of zero that refuses every
    /// call on the system. An undeclared principal ceiling is its default.
    pub fn from_envelope(envelope: Option<&Value>) -> Self {
        let obj = match envelope.and_then(|v| v.as_object()) {
            Some(o) => o,
            None => return Self::default(),
        };
        let num = |key: &str| -> Option<f64> {
            obj.get(key)
                .and_then(|v| v.as_f64())
                .filter(|n| n.is_finite() && *n > 0.0)
        };
        let mut principal = PrincipalCeilings::default();
        if let Some(max) = num(TERM_MAX_NEW_RUNS_PER_WINDOW) {
            principal.new_runs.max = max as i64;
            principal.new_runs_source = CeilingSource::Envelope;
        }
        // A malformed window is the default one: the maximum still applies.
        if let Some(secs) = num(TERM_NEW_RUNS_WINDOW_SECONDS) {
            principal.new_runs.window_secs = (secs as u64).clamp(1, MAX_NEW_RUNS_WINDOW_SECS);
            principal.window_source = CeilingSource::Envelope;
        }
        if let Some(max) = num(TERM_MAX_OPEN_RUNS_PER_PRINCIPAL) {
            principal.max_open_runs = (max as i64).clamp(1, MAX_OPEN_RUNS_PER_PRINCIPAL);
            principal.open_runs_source = CeilingSource::Envelope;
        }
        // A flag counts only as JSON `true`; anything else is undeclared
        // (a malformed term never becomes a refusal of every call).
        let flag = |key: &str| obj.get(key) == Some(&Value::Bool(true));
        let mut required_kinds = crate::services::tool_pricing::KindSet::EMPTY;
        if flag(TERM_REQUIRE_TOOL_PRICES) {
            required_kinds =
                required_kinds.union(crate::services::tool_pricing::KindSet::TOOL_PRICES);
        }
        if flag(TERM_REQUIRE_RESOURCE_PRICES) {
            required_kinds =
                required_kinds.union(crate::services::tool_pricing::KindSet::RESOURCE_PRICES);
        }
        Self {
            max_cost_usd: num(TERM_MAX_COST_PER_RUN),
            max_calls: num(TERM_MAX_CALLS_PER_RUN).map(|n| n as i64),
            max_tokens: num(TERM_MAX_TOKENS_PER_RUN).map(|n| n as i64),
            max_actions: num(TERM_MAX_ACTIONS_PER_RUN).map(|n| n as i64),
            max_depth: num(TERM_MAX_DEPTH_PER_RUN).map(|n| n as i64),
            max_duration_secs: num(TERM_MAX_DURATION_PER_RUN).map(|n| n as i64),
            principal,
            required_kinds,
            session: crate::services::session_budget::SessionCaps::from_envelope(envelope),
        }
    }

    /// These caps with the run's price requirement in place of this
    /// system's own.
    pub fn with_run_required_kinds(
        mut self,
        kinds: crate::services::tool_pricing::KindSet,
    ) -> Self {
        self.required_kinds = kinds;
        self
    }

    /// These caps with the run's strictest cost ceiling (micro-USD) in
    /// place of this system's own.
    pub fn with_run_cost_ceiling(mut self, micros: Option<i64>) -> Self {
        self.max_cost_usd = micros.map(|m| m as f64 / 1_000_000.0);
        self
    }

    /// The declared cost ceiling in micro-USD, the unit of the run's cost
    /// counter.
    pub fn max_cost_micros(&self) -> Option<i64> {
        self.max_cost_usd
            .map(|usd| (usd * 1_000_000.0).round() as i64)
    }

    pub fn is_empty(&self) -> bool {
        !self.has_read_terms() && self.max_actions.is_none() && self.required_kinds.is_empty()
    }

    /// Whether any term is judged by reading the run's usage or its chain
    /// ([`evaluate`]: cost, model calls, tokens, depth, duration). The action
    /// ceiling is not: it is admitted, never read and compared, so a group
    /// that declares only that costs a step no read of the run's counters.
    pub fn has_read_terms(&self) -> bool {
        self.max_cost_usd.is_some()
            || self.max_calls.is_some()
            || self.max_tokens.is_some()
            || self.max_depth.is_some()
            || self.max_duration_secs.is_some()
    }
}

/// A refusal: which ceiling, what it was, and what the run had reached.
#[derive(Debug, Clone, PartialEq)]
pub struct RunCapBlock {
    pub term: &'static str,
    pub limit: f64,
    pub observed: f64,
    pub message: String,
}

/// Decide whether this run may make another call.
///
/// Pure — no I/O — so the whole decision table is unit-testable without a
/// Redis or a database. Order matters only for which term is *reported*
/// first; each is independently sufficient to refuse.
pub fn evaluate(caps: &RunCaps, usage: &RunUsage, depth: u32) -> Option<RunCapBlock> {
    if let Some(limit) = caps.max_calls
        && usage.calls >= limit
    {
        return Some(RunCapBlock {
            term: TERM_MAX_CALLS_PER_RUN,
            limit: limit as f64,
            observed: usage.calls as f64,
            message: format!(
                "This run has made {} model call(s), reaching its ceiling of {}. \
                     The run was stopped here rather than allowed to consume the \
                     group's budget.",
                usage.calls, limit
            ),
        });
    }
    if let Some(limit) = caps.max_tokens
        && usage.tokens >= limit
    {
        return Some(RunCapBlock {
            term: TERM_MAX_TOKENS_PER_RUN,
            limit: limit as f64,
            observed: usage.tokens as f64,
            message: format!(
                "This run has consumed {} token(s), reaching its ceiling of {}.",
                usage.tokens, limit
            ),
        });
    }
    if let Some(limit) = caps.max_cost_usd
        && usage.cost_usd >= limit
    {
        return Some(RunCapBlock {
            term: TERM_MAX_COST_PER_RUN,
            limit,
            observed: usage.cost_usd,
            message: format!(
                "This run has spent ${:.4}, reaching its ceiling of ${:.4}.",
                usage.cost_usd, limit
            ),
        });
    }
    if let Some(limit) = caps.max_depth {
        // Depth is inherent in the verified delegation chain, so this needs
        // no counter: hop N already knows it is hop N.
        if i64::from(depth) > limit {
            return Some(RunCapBlock {
                term: TERM_MAX_DEPTH_PER_RUN,
                limit: limit as f64,
                observed: f64::from(depth),
                message: format!(
                    "This call is delegation hop {}, beyond the ceiling of {} for \
                     this system.",
                    depth, limit
                ),
            });
        }
    }
    if let Some(limit) = caps.max_duration_secs
        && usage.age_secs >= limit
    {
        return Some(RunCapBlock {
            term: TERM_MAX_DURATION_PER_RUN,
            limit: limit as f64,
            observed: usage.age_secs as f64,
            message: format!(
                "This run has been open for {}s, reaching its ceiling of {}s.",
                usage.age_secs, limit
            ),
        });
    }
    None
}

// ---------------------------------------------------------------------------
// Caps lookup (TTL-cached)
// ---------------------------------------------------------------------------

struct CachedCaps {
    caps: RunCaps,
    at: Instant,
}

fn cache() -> &'static DashMap<String, CachedCaps> {
    static CACHE: OnceLock<DashMap<String, CachedCaps>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

/// Load the declared per-run caps for a resource group.
///
/// A DB error is cached as "no caps" for the TTL — the same fail-open choice
/// the rest of this module makes, and it keeps a database blip from turning
/// into a wall of 429s. `None` results are cached too, because the common
/// case is a system with no envelope and re-querying that every request is
/// exactly the hot-path cost this cache exists to avoid.
/// Scoped by tenant as well as id.
///
/// `resource_groups.id` is the primary key, so an unscoped lookup cannot
/// actually return another tenant's row by accident; you would need that
/// tenant's exact group id. The filter is here because every other read of
/// this table carries one, and a query that is correct only because of a
/// uniqueness property elsewhere in the schema is one schema change away from
/// being wrong. Callers already hold the tenant.
/// The run-cap verdict for any surface — LLM preflight and every action
/// surface reach this one function (through `run_controls::check`, which
/// pairs it with the abort check), so they cannot disagree about what a
/// run's age is. The ceiling guards ACTIONS as well as
/// inference — the ceiling that matters to a runaway is on what it *does*.
///
/// ## Time parked on a human is not runtime
///
/// The duration ceiling bounds the AGENT's own execution. A call held for
/// approval is retried on the same run once a person decides, possibly hours
/// later; counting that wait would refuse the approved retry for having been
/// approved slowly. So `usage.age_secs` is already net of the pause the run
/// clock knows about, and when the duration term would refuse, the pause is
/// reconciled from `tool_approval_requests` first — the retry that follows an
/// approval reaches this gate BEFORE its token is redeemed, so the clock
/// cannot have heard about that hold yet. The reconcile costs one indexed
/// query and only runs on that would-refuse path.
///
/// A failed reconcile keeps the refusal: the gate is no weaker than it was
/// before pauses existed, and a runaway guard should not relax on a
/// database error.
///
/// `caps` are the step's ([`run_caps`]): its system's own, with the run's
/// strictest cost ceiling.
pub async fn check_run_caps(
    state: &crate::services::SharedState,
    tenant_id: &str,
    caps: &RunCaps,
    run_id: &str,
    delegation_depth: u32,
) -> Option<RunCapBlock> {
    check_run_caps_with(
        state,
        tenant_id,
        caps,
        run_id,
        delegation_depth,
        Touch::Record,
    )
    .await
}

/// [`check_run_caps`] writing nothing: the run's clock is not started and
/// its pause is computed but not recorded. The verdict an evaluation of the
/// step (`action_gate::GateEffect::Evaluate`) reports.
pub async fn peek_check_run_caps(
    state: &crate::services::SharedState,
    tenant_id: &str,
    caps: &RunCaps,
    run_id: &str,
    delegation_depth: u32,
) -> Option<RunCapBlock> {
    check_run_caps_with(
        state,
        tenant_id,
        caps,
        run_id,
        delegation_depth,
        Touch::Read,
    )
    .await
}

async fn check_run_caps_with(
    state: &crate::services::SharedState,
    tenant_id: &str,
    caps: &RunCaps,
    run_id: &str,
    delegation_depth: u32,
    touch: Touch,
) -> Option<RunCapBlock> {
    let caps = *caps;
    if !caps.has_read_terms() {
        return None;
    }
    let read = match touch {
        Touch::Record => state.usage_state.run_usage(tenant_id, run_id).await,
        Touch::Read => state.usage_state.peek_run_usage(tenant_id, run_id).await,
    };
    let usage = match read {
        Ok(u) => u,
        Err(e) => {
            tracing::error!(error = %e, tenant_id, run_id, "run usage unreadable; refusing (fail closed)");
            return Some(RunCapBlock {
                term: TERM_RUN_USAGE_UNAVAILABLE,
                limit: 0.0,
                observed: 0.0,
                message: "Refused: this run's usage cannot be read, so its caps cannot be checked"
                    .to_string(),
            });
        }
    };
    let block = evaluate(&caps, &usage, delegation_depth)?;
    if block.term != TERM_MAX_DURATION_PER_RUN {
        return Some(block);
    }
    let paused = match touch {
        Touch::Record => sync_run_pause(state, tenant_id, run_id, usage.started_ms, None).await,
        Touch::Read => run_pause(&state.db, tenant_id, run_id, usage.started_ms).await,
    };
    match paused {
        Some(paused_ms) => {
            let usage = usage.with_paused(paused_ms, now_epoch_ms());
            evaluate(&caps, &usage, delegation_depth)
        }
        None => Some(block),
    }
}

/// Recompute how long this run has been parked on a human since its clock
/// started, from `tool_approval_requests`, and record it on the run clock.
///
/// `started_ms` is the clock's start (epoch ms) when the caller already holds
/// it; `None` reads it (without starting a clock). `keep_alive_secs` extends
/// the run's keys — pass the hold window when one was just raised.
///
/// Returns the merged pause, or `None` when there is no clock to pause or the
/// lookup failed.
pub async fn sync_run_pause(
    state: &crate::services::SharedState,
    tenant_id: &str,
    run_id: &str,
    started_ms: i64,
    keep_alive_secs: Option<u64>,
) -> Option<i64> {
    sync_run_pause_with(
        &state.db,
        &state.usage_state,
        tenant_id,
        run_id,
        Some(started_ms).filter(|t| *t > 0),
        keep_alive_secs,
    )
    .await
}

/// [`sync_run_pause`] for callers that hold the pool and the usage state
/// rather than the whole shared state (the approval lifecycle).
pub async fn sync_run_pause_with(
    db: &sqlx::PgPool,
    usage_state: &UsageState,
    tenant_id: &str,
    run_id: &str,
    started_ms: Option<i64>,
    keep_alive_secs: Option<u64>,
) -> Option<i64> {
    let started_ms = match started_ms {
        Some(t) => t,
        None => usage_state.run_started_ms(tenant_id, run_id).await?,
    };
    let from = brutor_time::UtcDateTime::from_unix_millis(started_ms)?;
    let now = brutor_time::UtcDateTime::now();
    match crate::services::run_ledger::held_ms_between(db, tenant_id, run_id, from, now).await {
        Ok(held) => {
            usage_state
                .run_record_paused(
                    tenant_id,
                    run_id,
                    held,
                    keep_alive_secs.unwrap_or(RUN_TTL_SECS),
                )
                .await;
            Some(held)
        }
        Err(e) => {
            tracing::warn!(run_id, error = %e, "run hold lookup failed; run clock not paused");
            None
        }
    }
}

/// How long the run has been parked on a human since its clock started
/// (`started_ms`, epoch ms; 0 when it has not started), recorded nowhere:
/// [`sync_run_pause_with`]'s reading for an evaluation. `None` when there is
/// no clock or the lookup failed, as there.
async fn run_pause(
    db: &sqlx::PgPool,
    tenant_id: &str,
    run_id: &str,
    started_ms: i64,
) -> Option<i64> {
    let from = brutor_time::UtcDateTime::from_unix_millis(Some(started_ms).filter(|t| *t > 0)?)?;
    match crate::services::run_ledger::held_ms_between(
        db,
        tenant_id,
        run_id,
        from,
        brutor_time::UtcDateTime::now(),
    )
    .await
    {
        Ok(held) => Some(held),
        Err(e) => {
            tracing::warn!(run_id, error = %e, "run hold lookup failed; run clock not paused");
            None
        }
    }
}

/// The run caps a group declares.
///
/// `Err` only when they cannot be read and nothing is cached: a failed lookup
/// used to read as "no caps" — and was CACHED, so every run in the group went
/// uncapped for the TTL after a database blip. A stale entry is served as the
/// last known good set; with none, the caller fails closed.
pub async fn caps_for_group(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    group_id: &str,
) -> Result<RunCaps, sqlx::Error> {
    if let Some(hit) = cache().get(group_id)
        && hit.at.elapsed() < CAPS_TTL
    {
        return Ok(hit.caps);
    }

    let row: Result<Option<(Option<Value>,)>, _> = sqlx::query_as(
        "SELECT operating_envelope FROM resource_groups WHERE id = $1 AND tenant_id = $2",
    )
    .bind(group_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await;

    let caps = match row {
        Ok(Some((envelope,))) => RunCaps::from_envelope(envelope.as_ref()),
        Ok(None) => RunCaps::default(),
        Err(e) => {
            return match cache().get(group_id) {
                Some(stale) => {
                    tracing::error!(group_id, error = %e, "run caps lookup failed; enforcing the last known caps");
                    Ok(stale.caps)
                }
                None => Err(e),
            };
        }
    };
    cache().insert(
        group_id.to_string(),
        CachedCaps {
            caps,
            at: Instant::now(),
        },
    );
    Ok(caps)
}

/// Drop a group's cached caps — called when the control plane signals a
/// config change, so a tightened ceiling takes effect without waiting out
/// the TTL.
pub fn invalidate(group_id: &str) {
    cache().remove(group_id);
    // A group's map terms are read through its parents too, so any group's
    // change may move another's.
    invalidate_call_caps();
}

pub fn invalidate_all() {
    cache().clear();
    invalidate_call_caps();
}

/// The caps one step of `run_id` is judged against: the caps of the system
/// taking it (its group's envelope; none without a group), with the cost
/// ceiling lowered to the strictest any system in the run has declared. The
/// step's own ceiling is recorded on the run in the same atomic step, so
/// every later step of the run, whichever system takes it, is held to it.
///
/// `Err` (fail closed) when the group's caps or the run's ceiling cannot be
/// read.
pub async fn run_caps(
    state: &crate::services::SharedState,
    tenant_id: &str,
    group_id: Option<&str>,
    run_id: &str,
) -> Result<RunCaps, RunCapBlock> {
    run_caps_with(state, tenant_id, group_id, run_id, Touch::Record).await
}

/// [`run_caps`] without recording the step's ceiling on the run: the caps an
/// evaluation of the step (`action_gate::GateEffect::Evaluate`) judges it
/// against, writing nothing.
pub async fn peek_run_caps(
    state: &crate::services::SharedState,
    tenant_id: &str,
    group_id: Option<&str>,
    run_id: &str,
) -> Result<RunCaps, RunCapBlock> {
    run_caps_with(state, tenant_id, group_id, run_id, Touch::Read).await
}

/// Whether a run read records what the step brings to its run (its ceiling,
/// its clock, its pause) or only reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Touch {
    Record,
    Read,
}

async fn run_caps_with(
    state: &crate::services::SharedState,
    tenant_id: &str,
    group_id: Option<&str>,
    run_id: &str,
    touch: Touch,
) -> Result<RunCaps, RunCapBlock> {
    let own = match group_id {
        Some(gid) => caps_for_group(&state.db, tenant_id, gid)
            .await
            .map_err(|e| caps_unavailable(tenant_id, gid, &e))?,
        None => RunCaps::default(),
    };
    let strictest = match touch {
        Touch::Record => {
            state
                .usage_state
                .run_strictest(tenant_id, run_id, own.max_cost_micros(), own.required_kinds)
                .await
        }
        Touch::Read => {
            state
                .usage_state
                .peek_run_strictest(tenant_id, run_id, own.max_cost_micros(), own.required_kinds)
                .await
        }
    };
    match strictest {
        Ok(strictest) => Ok(own
            .with_run_cost_ceiling(strictest.ceiling)
            .with_run_required_kinds(strictest.required)),
        Err(e) => {
            tracing::error!(error = %e, tenant_id, run_id, "run cost ceiling unreadable; refusing (fail closed)");
            Err(RunCapBlock {
                term: TERM_RUN_USAGE_UNAVAILABLE,
                limit: 0.0,
                observed: 0.0,
                message: "Refused: this run's ceilings cannot be read, so they cannot be checked"
                    .to_string(),
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Admission
// ---------------------------------------------------------------------------
//
// `check_run_caps` reads the run's counters and the commit used to add to
// them after the call COMPLETED, so every call that arrived before the first
// one finished read "under the cap". Proven: with max_llm_calls_per_run = 3,
// 15 parallel calls on one run all reached the upstream, and so did 16 split
// across two replicas sharing Redis.
//
// The run's counted terms (calls, tokens, cost) are now dimensions of the
// call's ONE admission (`limits::admit`), judged against the call's worst
// case together with every other limit, and settled with the call's hold —
// so the run's totals carry exactly what each call used, in place of what it
// reserved, the moment it reports. `check_run_caps` still judges depth and
// duration (they need no counter) and gives the read-only verdict.

/// The refusal when a group's caps cannot be read (fail closed).
fn caps_unavailable(tenant_id: &str, group_id: &str, e: &sqlx::Error) -> RunCapBlock {
    tracing::error!(tenant_id, group_id, error = %e, "run caps unreadable; refusing (fail closed)");
    RunCapBlock {
        term: TERM_RUN_USAGE_UNAVAILABLE,
        limit: 0.0,
        observed: 0.0,
        message: "Refused: this run's caps cannot be read, so they cannot be checked".to_string(),
    }
}

/// What a model call counts into its run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunAccounting {
    /// Calls, tokens and cost: a chat, responses or messages call.
    Full,
    /// Cost only: an embedding or media call. It is spend of the run, held
    /// to its cost ceiling, and not one of the model calls or tokens the
    /// operator sized the call and token ceilings for (the platform's own
    /// embeddings for the semantic cache and the Knowledge Base ride on the
    /// caller's run).
    Spend,
    /// Nothing: the run is checked, not charged (batch, whose spend is
    /// known only when the provider's batch completes).
    None,
}

/// The run's counted terms as admission dimensions: every term is accounted
/// (the run ledger and the duration clock read these counters), and limited
/// where `caps` cap it. `caps` carry the run's strictest cost ceiling
/// ([`run_caps`]). `accounting` says which terms the call counts into.
pub fn run_dims_for(
    caps: &RunCaps,
    tenant_id: &str,
    run_id: &str,
    accounting: RunAccounting,
) -> Vec<LimitDim> {
    use crate::services::cache::usage_state::{Dim, Measure, RUN_TTL_SECS, UsageState};
    use crate::services::limits::{DimRefusal, Unit};
    [
        (
            "calls",
            caps.max_calls,
            Measure::One,
            TERM_MAX_CALLS_PER_RUN,
            Unit::Count,
        ),
        (
            "tokens",
            caps.max_tokens,
            Measure::TotalTokens,
            TERM_MAX_TOKENS_PER_RUN,
            Unit::Tokens,
        ),
        (
            "cost",
            caps.max_cost_micros(),
            Measure::CostMicros,
            TERM_MAX_COST_PER_RUN,
            Unit::Micros,
        ),
    ]
    .into_iter()
    .filter(|(field, ..)| match accounting {
        RunAccounting::Full => true,
        RunAccounting::Spend => *field == "cost",
        RunAccounting::None => false,
    })
    .map(|(field, limit, measure, term, unit)| LimitDim {
        dim: Dim::counter(
            UsageState::run_counter_key(tenant_id, run_id, field),
            limit,
            RUN_TTL_SECS,
            measure,
        ),
        refusal: match limit {
            Some(limit) => DimRefusal::Run { term, limit, unit },
            None => DimRefusal::Accounting,
        },
    })
    .collect()
}

/// The run's action counter as an admission dimension: one unit for a
/// governed step that is not a model call. Every action of every run is
/// counted, whether or not a ceiling is declared: the run ledger, the run
/// detail and the per-action ceilings read the count. Limited where the
/// group's envelope declares [`TERM_MAX_ACTIONS_PER_RUN`].
pub fn action_dim_for(caps: &RunCaps, tenant_id: &str, run_id: &str) -> LimitDim {
    use crate::services::cache::usage_state::{Dim, Measure, RUN_TTL_SECS, UsageState};
    use crate::services::limits::{DimRefusal, Unit};
    LimitDim {
        dim: Dim::counter(
            UsageState::run_counter_key(tenant_id, run_id, RUN_FIELD_ACTIONS),
            caps.max_actions,
            RUN_TTL_SECS,
            Measure::One,
        ),
        refusal: match caps.max_actions {
            Some(limit) => DimRefusal::Run {
                term: TERM_MAX_ACTIONS_PER_RUN,
                limit,
                unit: Unit::Count,
            },
            None => DimRefusal::Accounting,
        },
    }
}

/// A priced step's price on the run's cost counter, as an admission
/// dimension limited by the run's cost ceiling (`caps` carry the run's
/// strictest, [`run_caps`]), accounting-only when the run has none. The
/// admission's shape carries the amount (`Shape::count().priced(micros)`).
/// `None` for a price of 0: a free call costs nothing and holds nothing.
pub fn price_dim_for(
    caps: &RunCaps,
    tenant_id: &str,
    run_id: &str,
    micros: i64,
) -> Option<LimitDim> {
    use crate::services::cache::usage_state::{Dim, Measure, RUN_TTL_SECS, UsageState};
    use crate::services::limits::{DimRefusal, Unit};
    if micros <= 0 {
        return None;
    }
    let limit = caps.max_cost_micros();
    Some(LimitDim {
        dim: Dim::counter(
            UsageState::run_counter_key(tenant_id, run_id, "cost"),
            limit,
            RUN_TTL_SECS,
            Measure::CostMicros,
        ),
        refusal: match limit {
            Some(limit) => DimRefusal::Run {
                term: TERM_MAX_COST_PER_RUN,
                limit,
                unit: Unit::Micros,
            },
            None => DimRefusal::Accounting,
        },
    })
}

/// Dollars of `micros`, to 6 decimals.
pub(crate) fn usd6(micros: i64) -> String {
    let m = micros.max(0);
    format!("{}.{:06}", m / 1_000_000, m % 1_000_000)
}

/// The block of a priced step refused at the run's cost ceiling: what the
/// run has spent (and holds for calls in flight), its ceiling, and the
/// price. The figures stay in the term's unit (USD).
pub fn price_refusal_block(
    limit_micros: i64,
    current_micros: f64,
    kind: crate::services::tool_pricing::PriceKind,
    price_micros: i64,
) -> RunCapBlock {
    let spent = current_micros.max(0.0).round() as i64;
    RunCapBlock {
        term: TERM_MAX_COST_PER_RUN,
        limit: limit_micros as f64 / 1_000_000.0,
        observed: spent as f64 / 1_000_000.0,
        message: format!(
            "Refused: this run has spent ${} of its ${} cost ceiling ({TERM_MAX_COST_PER_RUN}), \
             and this {} is priced at ${}",
            usd6(spent),
            usd6(limit_micros),
            kind.noun(),
            usd6(price_micros),
        ),
    }
}

/// The surface an action is booked under (`actions.<surface>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BookingSurface {
    /// A tool or resource of a registered MCP server.
    Mcp,
    /// A tool of one of the gateway's own system servers.
    System,
    /// A skill execution.
    Skill,
    /// An agent-to-agent message or task.
    A2a,
    /// A surface an extension adds, by its name (`actions.<name>`). Made
    /// only by [`Self::extension`], which checks the name.
    Extension(&'static str),
}

impl BookingSurface {
    pub fn as_str(self) -> &'static str {
        match self {
            BookingSurface::Mcp => "mcp",
            BookingSurface::System => "system",
            BookingSurface::Skill => "skill",
            BookingSurface::A2a => "a2a",
            BookingSurface::Extension(name) => name,
        }
    }

    /// The booking surface of an extension's steps, `None` for a name that
    /// is not `^[a-z][a-z_]{1,31}$` or that is one of the gateway's own
    /// surfaces (an extension cannot book under them).
    pub fn extension(name: &'static str) -> Option<Self> {
        let b = name.as_bytes();
        let well_formed = (2..=32).contains(&b.len())
            && b[0].is_ascii_lowercase()
            && b.iter().all(|c| c.is_ascii_lowercase() || *c == b'_');
        let own = ["mcp", "system", "skill", "a2a"].contains(&name);
        (well_formed && !own).then_some(BookingSurface::Extension(name))
    }
}

/// The canonical action of a step, keyed by the stable id of what it acts
/// on (a rename never splits a run's per-action count; the console shows
/// the name): `mcp:<server id>/<tool>`, `system:<tool>`, `skill:<skill id>`,
/// `a2a:<card id>`.
pub fn canonical_action(surface: BookingSurface, target_id: &str, name: Option<&str>) -> String {
    match (surface, name) {
        (BookingSurface::Mcp, Some(tool)) => format!("mcp:{target_id}/{tool}"),
        (BookingSurface::Mcp, None) => format!("mcp:{target_id}"),
        (surface, _) => format!("{}:{target_id}", surface.as_str()),
    }
}

/// A canonical action as a person reads it: the same shape, naming what the
/// step acts on by its name rather than its id (`mcp:<server name>/<tool>`,
/// `skill:<skill name>`, `a2a:<card name>`). Shown and logged; never a key.
pub fn display_action(surface: BookingSurface, target_name: &str, name: Option<&str>) -> String {
    canonical_action(surface, target_name, name)
}

/// The longest canonical action (UTF-8 bytes) a per-action counter is
/// keyed by as it is; a longer one is keyed by its hash.
pub const ACTION_KEY_MAX_BYTES: usize = 200;

/// The field of a run's per-action counter: `actions.a:<action>`, or
/// `actions.h:<the first 32 hex of its sha256>` for an action longer than
/// [`ACTION_KEY_MAX_BYTES`].
pub fn action_field(action: &str) -> String {
    use sha2::Digest as _;
    if action.len() <= ACTION_KEY_MAX_BYTES {
        format!("{RUN_FIELD_ACTIONS}.a:{action}")
    } else {
        let digest = hex::encode(sha2::Sha256::digest(action.as_bytes()));
        format!("{RUN_FIELD_ACTIONS}.h:{}", &digest[..32])
    }
}

/// The action a step is counted under: a skill's step by the skill's
/// name (`skill:<skill name>`, `named` — every version of a skill is one
/// action to an envelope's cap), any other by its canonical action.
pub fn counted_action<'a>(
    surface: BookingSurface,
    action: &'a str,
    named: Option<&'a str>,
) -> &'a str {
    match (surface, named) {
        (BookingSurface::Skill, Some(named)) if named.starts_with("skill:") => named,
        _ => action,
    }
}

/// The run's per-surface and per-action counters for one action, as
/// accounting dimensions (they refuse nothing; a per-action ceiling reads
/// them). Booked in the action's admission with [`action_dim_for`].
pub fn booking_dims_for(
    tenant_id: &str,
    run_id: &str,
    surface: BookingSurface,
    action: &str,
) -> [LimitDim; 2] {
    let [action, surface] = booking_dims_with(
        tenant_id,
        run_id,
        surface,
        action,
        &BookedCallCaps::default(),
    );
    [surface, action]
}

/// The limit on new runs as an admission dimension, for a step of `run_id`
/// that `principal` would be starting if the run is new. Always on (the
/// envelope's term, else the default).
pub fn new_runs_dim_for(
    caps: &RunCaps,
    tenant_id: &str,
    principal: &str,
    run_id: &str,
) -> LimitDim {
    let limit = caps.principal.new_runs;
    crate::services::limits::new_runs_dim(
        tenant_id,
        principal,
        run_id,
        limit.max,
        limit.window_secs,
        TERM_MAX_NEW_RUNS_PER_WINDOW,
    )
}

/// How a step touches its principal's open-run set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenEntry {
    /// A run opening (`POST /v1/runs`, an extension's opening): enters the
    /// set for the unused-run lifetime.
    Opening,
    /// A step that starts its run: enters the set for a run's lifetime.
    Start,
    /// A step that continues its run on the delegation chain: slides the
    /// entry of a run this principal holds open; adds nothing, refuses
    /// nothing (a delegate's steps never touch the opener's set).
    Continue,
    /// A step that continues its run by its own handle: the principal holds
    /// the run. Its entry slides; a run no longer counted open (closed as
    /// idle, then continued) is counted again, refused at the ceiling.
    Resume,
}

/// The principal's open runs as an admission dimension: the run `run_id`
/// enters, or refreshes its entry in, `principal`'s open-run set.
pub fn open_runs_dim_for(
    caps: &RunCaps,
    tenant_id: &str,
    principal: &str,
    run_id: &str,
    entry: OpenEntry,
) -> LimitDim {
    use crate::services::cache::usage_state::{Dim, OpenMode, UsageState};
    use crate::services::limits::{DimRefusal, Unit};
    let (ttl_secs, mode) = match entry {
        OpenEntry::Opening => (
            crate::services::run_identity::RUN_OPEN_UNUSED_TTL_SECS,
            OpenMode::Enter,
        ),
        OpenEntry::Start | OpenEntry::Resume => {
            (crate::services::run_identity::RUN_TTL_SECS, OpenMode::Enter)
        }
        OpenEntry::Continue => (
            crate::services::run_identity::RUN_TTL_SECS,
            OpenMode::Refresh,
        ),
    };
    let limit = caps.principal.max_open_runs;
    LimitDim {
        dim: Dim::open(
            UsageState::open_runs_key(tenant_id, principal),
            run_id.to_string(),
            limit,
            ttl_secs * 1000,
            mode,
        ),
        refusal: DimRefusal::Run {
            term: TERM_MAX_OPEN_RUNS_PER_PRINCIPAL,
            limit,
            unit: Unit::Count,
        },
    }
}

/// The field of a run's action counter (`UsageState::run_counter_key`).
pub const RUN_FIELD_ACTIONS: &str = "actions";

/// The operator-facing block for a run term refused at admission. The
/// figures are in the term's unit (micro-USD for cost).
pub fn refusal_block(term: &'static str, limit: i64, current: f64) -> RunCapBlock {
    if term == TERM_MAX_ACTIONS_PER_RUN {
        // Every admitted action is one unit, so the counter stands at the
        // ceiling when it refuses: what the run has taken, or holds for
        // steps in flight.
        let taken = current.max(limit as f64) as i64;
        return RunCapBlock {
            term,
            limit: limit as f64,
            observed: current,
            message: format!(
                "This run has taken {taken} governed action(s) that are not model calls, \
                 reaching its ceiling of {limit} ({TERM_MAX_ACTIONS_PER_RUN}; steps in flight \
                 are counted)."
            ),
        };
    }
    if term == TERM_MAX_OPEN_RUNS_PER_PRINCIPAL {
        let open = current.max(limit as f64) as i64;
        return RunCapBlock {
            term,
            limit: limit as f64,
            observed: current,
            message: format!(
                "This caller holds {open} open run(s), reaching its ceiling of {limit} \
                 ({TERM_MAX_OPEN_RUNS_PER_PRINCIPAL}). End a run with POST /v1/runs/{{run}}/end, \
                 or continue one it holds open by sending its X-Brutor-Run-Id handle."
            ),
        };
    }
    let (caps, usage) = match term {
        TERM_MAX_CALLS_PER_RUN => (
            RunCaps {
                max_calls: Some(limit),
                ..Default::default()
            },
            RunUsage {
                calls: current.max(limit as f64) as i64,
                ..Default::default()
            },
        ),
        TERM_MAX_TOKENS_PER_RUN => (
            RunCaps {
                max_tokens: Some(limit),
                ..Default::default()
            },
            RunUsage {
                tokens: current.max(limit as f64) as i64,
                ..Default::default()
            },
        ),
        _ => (
            RunCaps {
                max_cost_usd: Some(limit as f64 / 1_000_000.0),
                ..Default::default()
            },
            RunUsage {
                cost_usd: current.max(limit as f64) / 1_000_000.0,
                ..Default::default()
            },
        ),
    };
    let mut block = evaluate(&caps, &usage, 0).unwrap_or(RunCapBlock {
        term,
        limit: limit as f64,
        observed: current,
        message: String::new(),
    });
    // What the run had reached, and that this call's worst case did not fit.
    block.observed = match term {
        TERM_MAX_COST_PER_RUN => current / 1_000_000.0,
        _ => current,
    };
    block.message.push_str(
        " (counting what this run's calls in flight have reserved, this call's worst case does not fit)",
    );
    block
}

// ---------------------------------------------------------------------------
// Per-action and per-surface call ceilings (the envelope's map terms)
// ---------------------------------------------------------------------------

/// The most calls of one action a run may make: an object from canonical
/// action to a whole number.
pub const TERM_MAX_CALLS_PER_ACTION_PER_RUN: &str = "max_calls_per_action_per_run";
/// The most calls on one surface (`mcp`, `system`, `skill`, `a2a`) a run may
/// make: an object from surface to a whole number.
pub const TERM_MAX_CALLS_PER_SURFACE_PER_RUN: &str = "max_calls_per_surface_per_run";
/// Entries one map term may hold.
pub const CALL_MAP_MAX_ENTRIES: usize = 50;
/// The bounds of one entry's value.
pub const CALL_MAP_VALUE_MIN: i64 = 1;
pub const CALL_MAP_VALUE_MAX: i64 = 100_000;
/// The surfaces a surface map may name, as the booking counters name them.
pub const CALL_MAP_SURFACES: [&str; 4] = ["mcp", "system", "skill", "a2a"];
/// How far up its parents a group's map terms are read (a longer chain is a
/// configuration the control plane refuses; here it fails closed).
const CALL_CAPS_MAX_CHAIN: usize = 16;

fn call_map_value(v: &Value) -> Option<i64> {
    v.as_i64()
        .filter(|n| (CALL_MAP_VALUE_MIN..=CALL_MAP_VALUE_MAX).contains(n))
}

fn call_map_key_ok(term: &str, k: &str) -> bool {
    if term == TERM_MAX_CALLS_PER_SURFACE_PER_RUN {
        return CALL_MAP_SURFACES.contains(&k);
    }
    use crate::services::run_policy::{canonical_action_ok, glob_action_ok};
    canonical_action_ok(k)
        && glob_action_ok(k)
        && !k.contains(['*', '?'])
        && k.len() <= ACTION_KEY_MAX_BYTES
        && !k.starts_with("llm:")
        && !k.starts_with("model:")
}

/// The problem paths of one map term as written (`""` for the term itself,
/// `/<key>` for an entry), sorted; empty when it is valid. The same rules
/// as the control plane's at save.
pub fn validate_call_map(term: &str, value: &Value) -> Vec<String> {
    let Some(m) = value.as_object() else {
        return vec![String::new()];
    };
    let mut probs = std::collections::BTreeSet::new();
    if m.len() > CALL_MAP_MAX_ENTRIES {
        probs.insert(String::new());
    }
    for (k, v) in m {
        if !call_map_key_ok(term, k) || call_map_value(v).is_none() {
            probs.insert(format!("/{k}"));
        }
    }
    probs.into_iter().collect()
}

/// The effective map terms of a system: per key, the lowest value its
/// chain of envelopes declares (its own, then each parent it inherits
/// from). An entry that is not valid is not a ceiling (as a malformed scalar
/// term is not: it must never become a cap of zero).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallCaps {
    /// Canonical action (as written) → limit.
    pub per_action: std::collections::BTreeMap<String, i64>,
    /// Surface → limit.
    pub per_surface: std::collections::BTreeMap<String, i64>,
}

impl CallCaps {
    pub fn is_empty(&self) -> bool {
        self.per_action.is_empty() && self.per_surface.is_empty()
    }

    /// The minimum over `chain` (each an operating envelope).
    pub fn effective(chain: &[Option<&Value>]) -> Self {
        let mut out = Self::default();
        for env in chain.iter().flatten() {
            for (term, map) in [
                (TERM_MAX_CALLS_PER_ACTION_PER_RUN, &mut out.per_action),
                (TERM_MAX_CALLS_PER_SURFACE_PER_RUN, &mut out.per_surface),
            ] {
                let Some(m) = env.get(term).and_then(Value::as_object) else {
                    continue;
                };
                if m.len() > CALL_MAP_MAX_ENTRIES {
                    continue;
                }
                for (k, v) in m {
                    if let (true, Some(n)) = (call_map_key_ok(term, k), call_map_value(v)) {
                        let e = map.entry(k.clone()).or_insert(n);
                        *e = (*e).min(n);
                    }
                }
            }
        }
        out
    }
}

/// A step refused by a map term: which term, which key (as written) and its
/// limit. Its message is the run-cap message of the refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallCapRefusal {
    pub term: &'static str,
    pub key: String,
    pub limit: i64,
}

impl CallCapRefusal {
    pub fn message(&self) -> String {
        format!("{}[{}] ({}) reached", self.term, self.key, self.limit)
    }

    /// The operator-facing block (`429`, `run_cap_reached`).
    pub fn block(&self, observed: f64) -> RunCapBlock {
        RunCapBlock {
            term: self.term,
            limit: self.limit as f64,
            observed,
            message: self.message(),
        }
    }
}

/// The verdict the admission gives a step of `action` (`key` the way the
/// envelope names it, `surface` its booking surface) whose run already
/// counts `action_count` admitted steps of the action and `surface_count`
/// of the surface: the per-action term first. The same as an `at_most` of
/// `n = limit` over the run's `request`-phase steps of that action (or
/// surface), with no correlation. Pure; the admission enforces it
/// atomically ([`booking_dims_with`]).
pub fn call_cap_verdict(
    caps: &CallCaps,
    key: &str,
    surface: Option<&str>,
    action_count: i64,
    surface_count: i64,
) -> Option<CallCapRefusal> {
    if let Some(&limit) = caps.per_action.get(key)
        && action_count >= limit
    {
        return Some(CallCapRefusal {
            term: TERM_MAX_CALLS_PER_ACTION_PER_RUN,
            key: key.to_owned(),
            limit,
        });
    }
    if let Some(s) = surface
        && let Some(&limit) = caps.per_surface.get(s)
        && surface_count >= limit
    {
        return Some(CallCapRefusal {
            term: TERM_MAX_CALLS_PER_SURFACE_PER_RUN,
            key: s.to_owned(),
            limit,
        });
    }
    None
}

/// The map terms with the per-action keys in the form the booking counters
/// are keyed by (`canonical_action`: the stable id of the server, skill or
/// card), each beside the key as the operator wrote it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BookedCallCaps {
    /// Booked action → (limit, the action as written).
    pub per_action: std::collections::BTreeMap<String, (i64, String)>,
    pub per_surface: std::collections::BTreeMap<String, i64>,
    /// Whether every written action resolved. The set is otherwise read
    /// again on the next step, so a name that comes to exist is capped from
    /// its first call.
    pub complete: bool,
    /// The written actions that name nothing in the tenant (a server, a
    /// skill or a card that does not exist, a misspelt or an old name). A
    /// term that cannot say which steps it caps never caps nothing: every
    /// step of its surface is refused ([`Self::unresolved_for`]).
    pub unresolved: Vec<String>,
}

impl BookedCallCaps {
    /// The refusal of a step on `surface` while a per-action term of that
    /// surface names nothing in the tenant (fail closed), or `None`.
    pub fn unresolved_for(&self, surface: BookingSurface) -> Option<RunCapBlock> {
        let written = self.unresolved.iter().find(|w| {
            w.split_once(':')
                .is_some_and(|(family, _)| family == surface.as_str())
        })?;
        Some(RunCapBlock {
            term: TERM_MAX_CALLS_PER_ACTION_PER_RUN,
            limit: 0.0,
            observed: 0.0,
            message: format!(
                "{TERM_MAX_CALLS_PER_ACTION_PER_RUN}[{written}] names nothing in the tenant: the \
                 envelope cannot say which steps it caps, so every {} step is refused until the \
                 name exists or the term is removed",
                surface.as_str()
            ),
        })
    }

    /// The refusal for a step whose booked action is `booked` on `surface`
    /// that the admission refused on the map term `term`.
    pub fn refusal(
        &self,
        term: &str,
        booked: &str,
        surface: BookingSurface,
    ) -> Option<CallCapRefusal> {
        if term == TERM_MAX_CALLS_PER_ACTION_PER_RUN {
            let (limit, key) = self.per_action.get(booked)?;
            return Some(CallCapRefusal {
                term: TERM_MAX_CALLS_PER_ACTION_PER_RUN,
                key: key.clone(),
                limit: *limit,
            });
        }
        if term == TERM_MAX_CALLS_PER_SURFACE_PER_RUN {
            let limit = self.per_surface.get(surface.as_str())?;
            return Some(CallCapRefusal {
                term: TERM_MAX_CALLS_PER_SURFACE_PER_RUN,
                key: surface.as_str().to_owned(),
                limit: *limit,
            });
        }
        None
    }
}

/// The run's per-action and per-surface counters for one action with the
/// map terms as their limits: the per-action counter first, so a step both
/// terms refuse is reported against the per-action one. One counter each,
/// booked in the action's admission: the term is the counter's limit, never
/// a second count.
pub fn booking_dims_with(
    tenant_id: &str,
    run_id: &str,
    surface: BookingSurface,
    action: &str,
    caps: &BookedCallCaps,
) -> [LimitDim; 2] {
    use crate::services::cache::usage_state::{Dim, Measure, RUN_TTL_SECS, UsageState};
    use crate::services::limits::{DimRefusal, Unit};
    let counter = |field: String, limit: Option<i64>, term: &'static str| LimitDim {
        dim: Dim::counter(
            UsageState::run_counter_key(tenant_id, run_id, &field),
            limit,
            RUN_TTL_SECS,
            Measure::One,
        ),
        refusal: match limit {
            Some(limit) => DimRefusal::Run {
                term,
                limit,
                unit: Unit::Count,
            },
            None => DimRefusal::Accounting,
        },
    };
    [
        counter(
            action_field(action),
            caps.per_action.get(action).map(|(n, _)| *n),
            TERM_MAX_CALLS_PER_ACTION_PER_RUN,
        ),
        counter(
            format!("{RUN_FIELD_ACTIONS}.{}", surface.as_str()),
            caps.per_surface.get(surface.as_str()).copied(),
            TERM_MAX_CALLS_PER_SURFACE_PER_RUN,
        ),
    ]
}

struct CachedCallCaps {
    caps: std::sync::Arc<BookedCallCaps>,
    at: Instant,
}

fn call_caps_cache() -> &'static DashMap<String, CachedCallCaps> {
    static CACHE: OnceLock<DashMap<String, CachedCallCaps>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

/// The envelopes of `group_id` and of each parent it inherits from, nearest
/// first. `Err` on a read error, a group that does not exist in the tenant
/// part-way up, a cycle or a chain longer than [`CALL_CAPS_MAX_CHAIN`].
async fn envelope_chain(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    group_id: &str,
) -> Result<Vec<Option<Value>>, sqlx::Error> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut next = Some(group_id.to_owned());
    while let Some(gid) = next.take() {
        if !seen.insert(gid.clone()) || out.len() >= CALL_CAPS_MAX_CHAIN {
            return Err(sqlx::Error::Protocol(
                "the group's parent chain is cyclic or too long".into(),
            ));
        }
        let row: Option<(Option<Value>, Option<String>, bool)> = sqlx::query_as(
            "SELECT operating_envelope, parent_group_id, inherit_from_parent \
             FROM resource_groups WHERE id = $1 AND tenant_id = $2",
        )
        .bind(&gid)
        .bind(tenant_id)
        .fetch_optional(pool)
        .await?;
        let Some((env, parent, inherit)) = row else {
            if out.is_empty() {
                return Ok(out);
            }
            return Err(sqlx::Error::RowNotFound);
        };
        out.push(env);
        next = parent.filter(|_| inherit);
    }
    Ok(out)
}

/// The booked form of one written action: `mcp:<server name>/<tool>` and
/// `a2a:<card name>` resolved to the stable id the counters are keyed by;
/// `skill:<skill name>` as written, a skill's identity across its versions
/// (a step of a skill is counted by its name, [`counted_action`], so a cap
/// counts every version of it); `system:<tool>` as it is. `Ok(None)`: it
/// names nothing in the tenant, and the term fails closed
/// ([`BookedCallCaps::unresolved_for`]).
async fn booked_action(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    written: &str,
) -> Result<Option<String>, sqlx::Error> {
    let lookup = |sql: &'static str, name: String| async move {
        sqlx::query_scalar::<_, String>(sql)
            .bind(name)
            .bind(tenant_id)
            .fetch_optional(pool)
            .await
    };
    if let Some(rest) = written.strip_prefix("mcp:") {
        let Some((server, tool)) = rest.split_once('/') else {
            return Ok(None);
        };
        let id = lookup(
            "SELECT id FROM mcp_servers WHERE name = $1 AND tenant_id = $2",
            server.to_owned(),
        )
        .await?;
        return Ok(id.map(|id| canonical_action(BookingSurface::Mcp, &id, Some(tool))));
    }
    if let Some(name) = written.strip_prefix("skill:") {
        let any = lookup(
            "SELECT id FROM agent_skills WHERE name = $1 AND tenant_id = $2 LIMIT 1",
            name.to_owned(),
        )
        .await?;
        return Ok(any.map(|_| written.to_owned()));
    }
    if let Some(name) = written.strip_prefix("a2a:") {
        let id = lookup(
            "SELECT id FROM agent_cards WHERE name = $1 AND tenant_id = $2",
            name.to_owned(),
        )
        .await?;
        return Ok(id.map(|id| canonical_action(BookingSurface::A2a, &id, None)));
    }
    if let Some(tool) = written.strip_prefix("system:") {
        return Ok(Some(canonical_action(BookingSurface::System, tool, None)));
    }
    Ok(None)
}

/// The map terms a step of `group_id` is admitted against, cached per group
/// for the caps' TTL (dropped with them by [`invalidate`] — see
/// [`invalidate_call_caps`]). `Err` (fail closed) when they cannot be read
/// and nothing is cached; a stale entry is served as the last known good
/// set.
pub async fn call_caps_for_group(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    group_id: &str,
) -> Result<std::sync::Arc<BookedCallCaps>, sqlx::Error> {
    let key = format!("{tenant_id}\u{0}{group_id}");
    if let Some(hit) = call_caps_cache().get(&key)
        && hit.at.elapsed() < CAPS_TTL
    {
        return Ok(hit.caps.clone());
    }
    let built = async {
        let chain = envelope_chain(pool, tenant_id, group_id).await?;
        let refs: Vec<Option<&Value>> = chain.iter().map(Option::as_ref).collect();
        let eff = CallCaps::effective(&refs);
        let mut booked = BookedCallCaps {
            per_surface: eff.per_surface,
            complete: true,
            ..Default::default()
        };
        for (written, limit) in eff.per_action {
            match booked_action(pool, tenant_id, &written).await? {
                Some(b) => {
                    let e = booked
                        .per_action
                        .entry(b)
                        .or_insert((limit, written.clone()));
                    if limit < e.0 {
                        *e = (limit, written);
                    }
                }
                None => {
                    tracing::error!(group_id, action = %written, "an envelope per-action term names nothing in the tenant; the steps of its surface are refused (fail closed)");
                    booked.complete = false;
                    booked.unresolved.push(written);
                }
            }
        }
        Ok::<_, sqlx::Error>(booked)
    }
    .await;
    match built {
        Ok(b) => {
            let b = std::sync::Arc::new(b);
            if b.complete {
                call_caps_cache().insert(
                    key,
                    CachedCallCaps {
                        caps: b.clone(),
                        at: Instant::now(),
                    },
                );
            } else {
                call_caps_cache().remove(&key);
            }
            Ok(b)
        }
        Err(e) => match call_caps_cache().get(&key) {
            Some(stale) => {
                tracing::error!(group_id, error = %e, "per-action call ceilings unreadable; enforcing the last known ones");
                Ok(stale.caps.clone())
            }
            None => Err(e),
        },
    }
}

/// Drop every cached set of map terms (a group's envelope, a parent's or a
/// server's name changed).
pub fn invalidate_call_caps() {
    call_caps_cache().clear();
}

#[cfg(test)]
mod tests {
    use super::{BookedCallCaps, BookingSurface, counted_action};

    #[test]
    fn a_skill_step_is_counted_by_the_skills_name_every_other_by_its_action() {
        assert_eq!(
            counted_action(BookingSurface::Skill, "skill:sk-01", Some("skill:refunds")),
            "skill:refunds"
        );
        assert_eq!(
            counted_action(BookingSurface::Skill, "skill:sk-01", None),
            "skill:sk-01"
        );
        assert_eq!(
            counted_action(BookingSurface::Mcp, "mcp:ms-1/t", Some("mcp:crm/t")),
            "mcp:ms-1/t"
        );
    }

    #[test]
    fn an_unresolved_term_refuses_the_steps_of_its_surface_only() {
        let caps = BookedCallCaps {
            unresolved: vec!["mcp:gone/refund".into()],
            ..Default::default()
        };
        let block = caps.unresolved_for(BookingSurface::Mcp).expect("refused");
        assert!(
            block
                .message
                .contains("[mcp:gone/refund] names nothing in the tenant")
        );
        assert!(caps.unresolved_for(BookingSurface::Skill).is_none());
        assert!(
            BookedCallCaps::default()
                .unresolved_for(BookingSurface::Mcp)
                .is_none()
        );
    }

    /// An extension's step is booked as every surface's: the run's total,
    /// `actions.<extension>` and the action's own count.
    #[test]
    fn an_extension_step_is_booked_under_its_name() {
        use crate::services::cache::usage_state::UsageState;
        let surface = BookingSurface::extension("runtime_hooks").expect("a surface name");
        let keys: Vec<String> = booking_dims_for("t", "root", surface, "host:send_email")
            .iter()
            .map(|d| d.dim.kind.key().to_owned())
            .collect();
        assert_eq!(
            keys,
            vec![
                UsageState::run_counter_key("t", "root", "actions.runtime_hooks"),
                UsageState::run_counter_key("t", "root", &action_field("host:send_email")),
            ]
        );
        for own in ["mcp", "system", "skill", "a2a"] {
            assert_eq!(BookingSurface::extension(own), None, "{own}");
        }
    }

    /// An action is keyed by the id of what it acts on, so a rename never
    /// splits a run's per-action count, and shown by its name.
    #[test]
    fn an_action_is_keyed_by_id_and_shown_by_name() {
        let key = canonical_action(BookingSurface::Mcp, "ms-01J9", Some("verify_identity"));
        let shown = display_action(BookingSurface::Mcp, "kyc", Some("verify_identity"));
        assert_eq!(key, "mcp:ms-01J9/verify_identity");
        assert_eq!(shown, "mcp:kyc/verify_identity");
        assert_eq!(action_field(&key), "actions.a:mcp:ms-01J9/verify_identity");
        assert_eq!(
            display_action(BookingSurface::Skill, "score", None),
            "skill:score"
        );
        assert_eq!(
            canonical_action(BookingSurface::A2a, "card-7", None),
            "a2a:card-7"
        );
    }

    use super::*;
    use serde_json::json;

    #[test]
    fn call_map_validation_takes_the_control_planes_rules() {
        let t = TERM_MAX_CALLS_PER_ACTION_PER_RUN;
        assert!(validate_call_map(t, &json!({"mcp:s/t": 3, "skill:x": 1})).is_empty());
        assert!(validate_call_map(t, &json!({})).is_empty());
        for bad in ["llm:gpt-4o", "model:transfer", "mcp:crm/*", "crm/export"] {
            assert_eq!(
                validate_call_map(t, &json!({ bad: 3 })),
                vec![format!("/{bad}")]
            );
        }
        for v in [
            json!(0),
            json!(100_001),
            json!(true),
            json!("3"),
            json!(2.5),
        ] {
            assert_eq!(
                validate_call_map(t, &json!({"mcp:s/t": v})),
                vec!["/mcp:s/t"]
            );
        }
        assert_eq!(validate_call_map(t, &json!(["mcp:s/t"])), vec![""]);
        let s = TERM_MAX_CALLS_PER_SURFACE_PER_RUN;
        assert!(validate_call_map(s, &json!({"mcp": 5, "a2a": 1})).is_empty());
        assert_eq!(validate_call_map(s, &json!({"llm": 5})), vec!["/llm"]);
    }

    #[test]
    fn call_caps_are_min_wins_and_skip_malformed_entries() {
        let own = json!({"max_calls_per_action_per_run": {"mcp:s/t": 5, "mcp:s/u": 0},
                         "max_calls_per_surface_per_run": {"mcp": 10}});
        let parent = json!({"max_calls_per_action_per_run": {"mcp:s/t": 3},
                            "max_calls_per_surface_per_run": {"mcp": 12, "a2a": 1}});
        let eff = CallCaps::effective(&[Some(&own), None, Some(&parent)]);
        assert_eq!(eff.per_action.get("mcp:s/t"), Some(&3));
        assert_eq!(eff.per_action.get("mcp:s/u"), None, "a zero is never a cap");
        assert_eq!(eff.per_surface.get("mcp"), Some(&10));
        assert_eq!(eff.per_surface.get("a2a"), Some(&1));
        let r = call_cap_verdict(&eff, "mcp:s/t", Some("mcp"), 3, 3).unwrap();
        assert_eq!(
            r.message(),
            "max_calls_per_action_per_run[mcp:s/t] (3) reached"
        );
        assert_eq!(call_cap_verdict(&eff, "mcp:s/t", Some("mcp"), 2, 9), None);
        let r = call_cap_verdict(&eff, "mcp:s/t", Some("mcp"), 2, 10).unwrap();
        assert_eq!(r.term, TERM_MAX_CALLS_PER_SURFACE_PER_RUN);
    }

    #[test]
    fn the_map_terms_are_the_booking_counters_limits() {
        let mut caps = BookedCallCaps::default();
        caps.per_action
            .insert("mcp:srv-1/t".into(), (3, "mcp:kyc/t".into()));
        caps.per_surface.insert("mcp".into(), 10);
        let [action, surface] =
            booking_dims_with("t", "run", BookingSurface::Mcp, "mcp:srv-1/t", &caps);
        assert!(
            action
                .dim
                .kind
                .key()
                .ends_with(&action_field("mcp:srv-1/t"))
        );
        assert!(matches!(
            action.refusal,
            crate::services::limits::DimRefusal::Run {
                term: TERM_MAX_CALLS_PER_ACTION_PER_RUN,
                limit: 3,
                ..
            }
        ));
        assert!(matches!(
            surface.refusal,
            crate::services::limits::DimRefusal::Run {
                term: TERM_MAX_CALLS_PER_SURFACE_PER_RUN,
                limit: 10,
                ..
            }
        ));
        let [_, s2] = booking_dims_with("t", "run", BookingSurface::Skill, "skill:x", &caps);
        assert!(matches!(
            s2.refusal,
            crate::services::limits::DimRefusal::Accounting
        ));
        let r = caps
            .refusal(
                TERM_MAX_CALLS_PER_ACTION_PER_RUN,
                "mcp:srv-1/t",
                BookingSurface::Mcp,
            )
            .unwrap();
        assert_eq!(
            r.message(),
            "max_calls_per_action_per_run[mcp:kyc/t] (3) reached"
        );
    }

    fn usage(calls: i64, tokens: i64, cost_usd: f64, age_secs: i64) -> RunUsage {
        RunUsage {
            calls,
            tokens,
            cost_usd,
            age_secs,
            ..Default::default()
        }
    }

    // -- parsing ---------------------------------------------------------

    #[test]
    fn an_absent_envelope_declares_nothing() {
        assert!(RunCaps::from_envelope(None).is_empty());
        assert!(RunCaps::from_envelope(Some(&json!(null))).is_empty());
        assert!(RunCaps::from_envelope(Some(&json!({}))).is_empty());
    }

    #[test]
    fn only_declared_terms_become_caps() {
        let caps = RunCaps::from_envelope(Some(&json!({
            "max_llm_calls_per_run": 25,
            "min_completion_rate": 0.9
        })));
        assert_eq!(caps.max_calls, Some(25));
        assert_eq!(caps.max_tokens, None);
        assert_eq!(caps.max_cost_usd, None);
    }

    #[test]
    fn every_term_parses() {
        let caps = RunCaps::from_envelope(Some(&json!({
            "max_cost_per_run_usd": 1.25,
            "max_llm_calls_per_run": 40,
            "max_tokens_per_run": 500_000,
            "max_delegation_depth_per_run": 3,
            "max_duration_seconds_per_run": 900
        })));
        assert_eq!(caps.max_cost_usd, Some(1.25));
        assert_eq!(caps.max_calls, Some(40));
        assert_eq!(caps.max_tokens, Some(500_000));
        assert_eq!(caps.max_depth, Some(3));
        assert_eq!(caps.max_duration_secs, Some(900));
        assert!(!caps.is_empty());
    }

    #[test]
    fn a_malformed_bound_is_undeclared_never_a_zero_cap() {
        // A cap of zero would refuse every call on the system. Garbage in
        // the envelope must fail open, not brick the system.
        for bad in [
            json!({"max_llm_calls_per_run": 0}),
            json!({"max_llm_calls_per_run": -5}),
            json!({"max_llm_calls_per_run": "twenty"}),
            json!({"max_llm_calls_per_run": null}),
        ] {
            let caps = RunCaps::from_envelope(Some(&bad));
            assert!(caps.is_empty(), "{bad} should declare no cap");
        }
    }

    #[test]
    fn the_action_ceiling_parses_beside_the_model_call_ceiling() {
        let caps = RunCaps::from_envelope(Some(&json!({
            "max_llm_calls_per_run": 25,
            "max_actions_per_run": 40
        })));
        assert_eq!(caps.max_calls, Some(25));
        assert_eq!(caps.max_actions, Some(40));
        let only = RunCaps::from_envelope(Some(&json!({"max_actions_per_run": 3})));
        assert_eq!(only.max_actions, Some(3));
        assert_eq!(only.max_calls, None, "it is not the model-call ceiling");
        assert!(!only.is_empty(), "a group that caps only actions has caps");
        assert!(
            !only.has_read_terms(),
            "the action ceiling is admitted: nothing of the run is read for it"
        );
    }

    #[test]
    fn a_malformed_action_ceiling_is_undeclared_like_its_siblings() {
        for bad in [
            json!({"max_actions_per_run": 0}),
            json!({"max_actions_per_run": -5}),
            json!({"max_actions_per_run": "twenty"}),
            json!({"max_actions_per_run": null}),
            json!({"max_actions_per_run": [3]}),
        ] {
            let caps = RunCaps::from_envelope(Some(&bad));
            assert!(caps.is_empty(), "{bad} should declare no cap");
            // Still counted: an accounting counter, refusing nothing.
            assert_eq!(
                action_dim_for(&caps, "t", "r").refusal,
                crate::services::limits::DimRefusal::Accounting
            );
        }
    }

    #[test]
    fn the_action_dimension_is_one_unit_on_the_runs_own_counter() {
        use crate::services::cache::usage_state::{DimKind, Measure};
        use crate::services::limits::{DimRefusal, Unit};
        // Every run's actions are counted; without a ceiling nothing
        // refuses.
        let uncapped = action_dim_for(&RunCaps::default(), "t", "r");
        assert_eq!(uncapped.refusal, DimRefusal::Accounting);
        match &uncapped.dim.kind {
            DimKind::Counter { limit, .. } => assert_eq!(*limit, None),
            other => panic!("not a counter: {other:?}"),
        }
        let caps = RunCaps {
            max_actions: Some(7),
            max_calls: Some(2),
            ..Default::default()
        };
        let d = action_dim_for(&caps, "t-1", "run-1");
        assert_eq!(d.dim.measure, Measure::One);
        match &d.dim.kind {
            DimKind::Counter { key, limit, .. } => {
                assert_eq!(key, "brutor:run:t-1:run-1:actions");
                assert_eq!(*limit, Some(7));
            }
            other => panic!("not a counter: {other:?}"),
        }
        assert_eq!(
            d.refusal,
            DimRefusal::Run {
                term: TERM_MAX_ACTIONS_PER_RUN,
                limit: 7,
                unit: Unit::Count
            }
        );
        // The model-call dimensions do not move: an action is not a call.
        let model: Vec<String> = run_dims_for(&caps, "t-1", "run-1", RunAccounting::Full)
            .iter()
            .map(|d| d.dim.kind.key().to_string())
            .collect();
        assert!(model.iter().all(|k| !k.ends_with(":actions")), "{model:?}");
    }

    #[test]
    fn spend_only_counts_the_cost_and_nothing_counts_nothing() {
        let caps = RunCaps {
            max_cost_usd: Some(0.25),
            max_calls: Some(3),
            max_tokens: Some(100),
            ..Default::default()
        };
        let fields = |a| -> Vec<String> {
            run_dims_for(&caps, "t", "r", a)
                .iter()
                .map(|d| d.dim.kind.key().rsplit(':').next().unwrap().to_string())
                .collect()
        };
        assert_eq!(fields(RunAccounting::Full), ["calls", "tokens", "cost"]);
        assert_eq!(fields(RunAccounting::Spend), ["cost"]);
        assert!(fields(RunAccounting::None).is_empty());
    }

    #[test]
    fn the_run_cost_ceiling_replaces_the_systems_own() {
        use crate::services::cache::usage_state::DimKind;
        let own = RunCaps {
            max_cost_usd: Some(1.0),
            max_calls: Some(9),
            ..Default::default()
        };
        assert_eq!(own.max_cost_micros(), Some(1_000_000));
        let run = own.with_run_cost_ceiling(Some(4_000));
        assert_eq!(run.max_cost_usd, Some(0.004));
        assert_eq!(
            run.max_calls,
            Some(9),
            "the other ceilings are the system's own"
        );
        let cost = run_dims_for(&run, "t", "r", RunAccounting::Spend).remove(0);
        match cost.dim.kind {
            DimKind::Counter { limit, .. } => assert_eq!(limit, Some(4_000)),
            other => panic!("not a counter: {other:?}"),
        }
        // A system with no ceiling of its own, in a run that has one.
        let delegate = RunCaps::default().with_run_cost_ceiling(Some(5_000));
        assert!(
            delegate.has_read_terms(),
            "the run's ceiling is read for it"
        );
        assert_eq!(delegate.max_cost_micros(), Some(5_000));
        assert_eq!(
            RunCaps::default().with_run_cost_ceiling(None),
            RunCaps::default()
        );
    }

    #[test]
    fn an_action_refusal_names_its_own_term() {
        let b = refusal_block(TERM_MAX_ACTIONS_PER_RUN, 5, 5.0);
        assert_eq!(b.term, TERM_MAX_ACTIONS_PER_RUN);
        assert_eq!((b.limit, b.observed), (5.0, 5.0));
        assert!(b.message.contains("max_actions_per_run"), "{}", b.message);
        assert!(b.message.contains("ceiling of 5"), "{}", b.message);
        assert!(!b.message.contains("model call(s)"), "{}", b.message);
    }

    #[test]
    fn the_limit_on_new_runs_parses_with_its_window() {
        let caps = RunCaps::from_envelope(Some(&json!({
            "max_new_runs_per_window": 50,
            "new_runs_window_seconds": 600
        })));
        assert_eq!(
            caps.principal.new_runs,
            NewRunLimit {
                max: 50,
                window_secs: 600
            }
        );
        assert_eq!(caps.principal.new_runs_source, CeilingSource::Envelope);
        // No window declared: an hour, the default's.
        let caps = RunCaps::from_envelope(Some(&json!({"max_new_runs_per_window": 5})));
        assert_eq!(
            caps.principal.new_runs,
            NewRunLimit {
                max: 5,
                window_secs: DEFAULT_NEW_RUNS_WINDOW_SECS
            }
        );
        assert_eq!(caps.principal.window_source, CeilingSource::Default);
        // It is not a ceiling of one run: nothing of a run is read or
        // counted for it.
        assert!(caps.is_empty() && !caps.has_read_terms());
        assert!(
            run_dims_for(&caps, "t", "r", RunAccounting::Full)
                .iter()
                .all(|d| { matches!(d.refusal, crate::services::limits::DimRefusal::Accounting) })
        );
        assert_eq!(
            action_dim_for(&caps, "t", "r").refusal,
            crate::services::limits::DimRefusal::Accounting
        );
    }

    #[test]
    fn a_malformed_limit_on_new_runs_is_undeclared_and_a_malformed_window_the_default() {
        for bad in [
            json!({"max_new_runs_per_window": 0}),
            json!({"max_new_runs_per_window": -1}),
            json!({"max_new_runs_per_window": "many"}),
            json!({"max_new_runs_per_window": null}),
        ] {
            // Undeclared is the default, never no limit.
            let caps = RunCaps::from_envelope(Some(&bad));
            assert_eq!(caps.principal, PrincipalCeilings::default(), "{bad}");
        }
        // A window alone shortens the default maximum's window.
        let caps = RunCaps::from_envelope(Some(&json!({"new_runs_window_seconds": 60})));
        assert_eq!(
            caps.principal.new_runs,
            NewRunLimit {
                max: DEFAULT_MAX_NEW_RUNS_PER_WINDOW,
                window_secs: 60
            }
        );
        for (window, secs) in [
            (json!(0), DEFAULT_NEW_RUNS_WINDOW_SECS),
            (json!(-60), DEFAULT_NEW_RUNS_WINDOW_SECS),
            (json!("soon"), DEFAULT_NEW_RUNS_WINDOW_SECS),
            (json!(null), DEFAULT_NEW_RUNS_WINDOW_SECS),
            (json!(86_400), 86_400),
            (json!(0.4), 1),
            (json!(1e12), MAX_NEW_RUNS_WINDOW_SECS),
        ] {
            let caps = RunCaps::from_envelope(Some(&json!({
                "max_new_runs_per_window": 3,
                "new_runs_window_seconds": window
            })));
            assert_eq!(
                caps.principal.new_runs,
                NewRunLimit {
                    max: 3,
                    window_secs: secs
                },
                "{window}"
            );
        }
    }

    #[test]
    fn the_new_run_dimension_is_the_set_of_the_credentials_runs_in_the_window() {
        use crate::services::cache::usage_state::DimKind;
        let caps = RunCaps::from_envelope(Some(&json!({
            "max_new_runs_per_window": 4,
            "new_runs_window_seconds": 120
        })));
        let d = new_runs_dim_for(&caps, "t-1", "agent:a1", "run-9");
        match &d.dim.kind {
            DimKind::Members {
                key,
                member,
                max,
                ttl_secs,
            } => {
                assert!(key.starts_with("brutor:runs:t-1:agent:a1:120:"), "{key}");
                assert_eq!(member, "run-9");
                assert_eq!((*max, *ttl_secs), (4, 240));
            }
            other => panic!("not a member set: {other:?}"),
        }
        // Another credential, and another tenant, have their own set.
        let key_of = |tenant: &str, starter: &str| {
            new_runs_dim_for(&caps, tenant, starter, "run-9")
                .dim
                .kind
                .key()
                .to_string()
        };
        assert_ne!(key_of("t-1", "agent:a1"), key_of("t-1", "key:k1"));
        assert_ne!(key_of("t-1", "agent:a1"), key_of("t-2", "agent:a1"));
    }

    #[test]
    fn the_averaging_term_is_not_a_run_cap() {
        // `max_avg_cost_per_completed_task_usd` is graded over the window.
        // Enforcing a mean as a per-run ceiling would refuse calls on a
        // system that is behaving exactly as its envelope allows.
        let caps =
            RunCaps::from_envelope(Some(&json!({"max_avg_cost_per_completed_task_usd": 0.05})));
        assert!(caps.is_empty());
    }

    // -- the decision table ----------------------------------------------

    #[test]
    fn no_caps_never_blocks() {
        let caps = RunCaps::default();
        assert!(evaluate(&caps, &usage(9_999, 9_999_999, 500.0, 99_999), 31).is_none());
    }

    #[test]
    fn calls_block_on_reaching_the_ceiling_not_after_exceeding_it() {
        let caps = RunCaps {
            max_calls: Some(3),
            ..Default::default()
        };
        // Two calls made: the third is still allowed.
        assert!(evaluate(&caps, &usage(2, 0, 0.0, 0), 0).is_none());
        // Three made: the fourth is refused. Blocking at >= is what makes
        // the ceiling the number of calls actually permitted.
        let block = evaluate(&caps, &usage(3, 0, 0.0, 0), 0).expect("must block");
        assert_eq!(block.term, TERM_MAX_CALLS_PER_RUN);
        assert_eq!(block.limit, 3.0);
        assert_eq!(block.observed, 3.0);
    }

    #[test]
    fn tokens_block_independently_of_call_count() {
        // The failure a call-count cap misses: few calls, exploding context.
        let caps = RunCaps {
            max_calls: Some(100),
            max_tokens: Some(50_000),
            ..Default::default()
        };
        let block = evaluate(&caps, &usage(4, 50_000, 0.0, 0), 0).expect("must block");
        assert_eq!(block.term, TERM_MAX_TOKENS_PER_RUN);
    }

    #[test]
    fn cost_blocks_on_the_run_not_on_an_average() {
        let caps = RunCaps {
            max_cost_usd: Some(0.50),
            ..Default::default()
        };
        assert!(evaluate(&caps, &usage(1, 0, 0.49, 0), 0).is_none());
        let block = evaluate(&caps, &usage(1, 0, 0.50, 0), 0).expect("must block");
        assert_eq!(block.term, TERM_MAX_COST_PER_RUN);
    }

    #[test]
    fn depth_blocks_beyond_the_ceiling_and_needs_no_counter() {
        let caps = RunCaps {
            max_depth: Some(2),
            ..Default::default()
        };
        // Hop 2 is the last permitted one.
        assert!(evaluate(&caps, &usage(0, 0, 0.0, 0), 2).is_none());
        let block = evaluate(&caps, &usage(0, 0, 0.0, 0), 3).expect("must block");
        assert_eq!(block.term, TERM_MAX_DEPTH_PER_RUN);
        assert_eq!(block.observed, 3.0);
    }

    #[test]
    fn duration_blocks_the_stall_that_burns_nothing() {
        let caps = RunCaps {
            max_duration_secs: Some(600),
            ..Default::default()
        };
        // No calls, no tokens, no spend — only elapsed time.
        let block = evaluate(&caps, &usage(0, 0, 0.0, 601), 0).expect("must block");
        assert_eq!(block.term, TERM_MAX_DURATION_PER_RUN);
    }

    #[test]
    fn time_parked_on_a_human_is_not_run_age() {
        // A decision approved 13 h after it was held: 41 s of the
        // agent's own time, 13 h of a person's. The ceiling bounds the first.
        let caps = RunCaps {
            max_duration_secs: Some(300),
            ..Default::default()
        };
        let now = 2_000_000_000_000_i64;
        let elapsed = usage(0, 0, 0.0, 46_841);
        let elapsed = RunUsage {
            started_ms: now - 46_841_000,
            ..elapsed
        };
        assert!(
            evaluate(&caps, &elapsed, 0).is_some(),
            "on elapsed time the approved retry is refused — the defect"
        );
        let active = elapsed.with_paused(46_800_000, now);
        assert_eq!(active.age_secs, 41);
        assert!(evaluate(&caps, &active, 0).is_none());
        // Pause only grows: a stale, smaller figure never shrinks it back.
        assert_eq!(active.with_paused(1_000, now).paused_ms, 46_800_000);
    }

    #[test]
    fn a_runaway_with_no_hold_is_still_refused_after_reconcile() {
        let caps = RunCaps {
            max_duration_secs: Some(300),
            ..Default::default()
        };
        let now = 2_000_000_000_000_i64;
        let u = RunUsage {
            started_ms: now - 400_000,
            ..usage(0, 0, 0.0, 400)
        }
        .with_paused(0, now);
        assert_eq!(u.age_secs, 400);
        assert!(evaluate(&caps, &u, 0).is_some());
    }

    #[test]
    fn every_block_explains_itself() {
        let caps = RunCaps {
            max_cost_usd: Some(1.0),
            max_calls: Some(1),
            max_tokens: Some(1),
            max_actions: None,
            principal: PrincipalCeilings::default(),
            max_depth: Some(1),
            max_duration_secs: Some(1),
            required_kinds: Default::default(),
            session: Default::default(),
        };
        for (u, d) in [
            (usage(5, 0, 0.0, 0), 0),
            (usage(0, 5, 0.0, 0), 0),
            (usage(0, 0, 5.0, 0), 0),
            (usage(0, 0, 0.0, 0), 5),
            (usage(0, 0, 0.0, 5), 0),
        ] {
            let block = evaluate(&caps, &u, d).expect("must block");
            assert!(
                !block.message.is_empty(),
                "a refusal with no explanation is not actionable"
            );
            assert!(block.observed >= block.limit || block.term == TERM_MAX_DEPTH_PER_RUN);
        }
    }

    #[test]
    fn term_names_match_the_control_plane() {
        // One vocabulary, two consumers. A rename on either side that is not
        // mirrored here silently disables the cap, which is the worst
        // possible failure for a control an operator believes is armed.
        assert_eq!(TERM_MAX_COST_PER_RUN, "max_cost_per_run_usd");
        assert_eq!(TERM_MAX_CALLS_PER_RUN, "max_llm_calls_per_run");
        assert_eq!(TERM_MAX_TOKENS_PER_RUN, "max_tokens_per_run");
        assert_eq!(TERM_MAX_ACTIONS_PER_RUN, "max_actions_per_run");
        assert_eq!(TERM_MAX_NEW_RUNS_PER_WINDOW, "max_new_runs_per_window");
        assert_eq!(TERM_NEW_RUNS_WINDOW_SECONDS, "new_runs_window_seconds");
        assert_eq!(TERM_MAX_DEPTH_PER_RUN, "max_delegation_depth_per_run");
        assert_eq!(TERM_MAX_DURATION_PER_RUN, "max_duration_seconds_per_run");
        assert_eq!(
            TERM_MAX_CALLS_PER_ACTION_PER_RUN,
            "max_calls_per_action_per_run"
        );
        assert_eq!(
            TERM_MAX_CALLS_PER_SURFACE_PER_RUN,
            "max_calls_per_surface_per_run"
        );
        assert_eq!(TERM_REQUIRE_TOOL_PRICES, "require_tool_prices");
        assert_eq!(TERM_REQUIRE_RESOURCE_PRICES, "require_resource_prices");
        assert_eq!(TERM_MAX_COST_PER_SESSION, "max_cost_per_session_usd");
    }

    #[test]
    fn the_session_ceiling_is_read_with_the_run_terms() {
        let caps = RunCaps::from_envelope(Some(&json!({
            "max_cost_per_run_usd": 3.0, "max_cost_per_session_usd": 1.5
        })));
        assert_eq!(caps.session.max_cost_usd, Some(1.5));
        for bad in [json!(0), json!(-1), json!("1.5"), json!(null)] {
            let caps =
                RunCaps::from_envelope(Some(&json!({ "max_cost_per_session_usd": bad.clone() })));
            assert_eq!(caps.session.max_cost_usd, None, "{bad}");
        }
    }

    #[test]
    fn a_price_requirement_counts_only_as_true() {
        use crate::services::tool_pricing::{KindSet, PriceKind};
        let caps = RunCaps::from_envelope(Some(&json!({"require_tool_prices": true})));
        assert_eq!(caps.required_kinds, KindSet::TOOL_PRICES);
        assert!(!caps.is_empty());
        assert!(!caps.required_kinds.contains(PriceKind::Resource));
        let both = RunCaps::from_envelope(Some(&json!({
            "require_tool_prices": true, "require_resource_prices": true
        })));
        assert!(
            PriceKind::ALL
                .iter()
                .all(|k| both.required_kinds.contains(*k))
        );
        for v in [
            json!(false),
            json!("true"),
            json!(1),
            json!(null),
            json!({}),
        ] {
            let caps = RunCaps::from_envelope(Some(&json!({"require_tool_prices": v.clone()})));
            assert!(caps.required_kinds.is_empty(), "{v}");
            assert!(caps.is_empty(), "{v}");
        }
    }

    #[test]
    fn a_price_dimension_holds_the_price_against_the_run_ceiling() {
        use crate::services::limits::DimRefusal;
        let caps = RunCaps::default().with_run_cost_ceiling(Some(2_000_000));
        assert!(
            price_dim_for(&caps, "t", "r", 0).is_none(),
            "free: no dimension"
        );
        let dim = price_dim_for(&caps, "t", "r", 400_000).unwrap();
        assert!(matches!(
            dim.refusal,
            DimRefusal::Run {
                term: TERM_MAX_COST_PER_RUN,
                limit: 2_000_000,
                ..
            }
        ));
        let none = price_dim_for(&RunCaps::default(), "t", "r", 400_000).unwrap();
        assert!(
            matches!(none.refusal, DimRefusal::Accounting),
            "no ceiling: accounting only"
        );
    }

    #[test]
    fn a_price_refusal_names_spend_ceiling_and_price() {
        use crate::services::tool_pricing::PriceKind;
        let block = price_refusal_block(2_000_000, 1_600_001.0, PriceKind::Resource, 400_000);
        assert_eq!(block.term, TERM_MAX_COST_PER_RUN);
        assert_eq!(
            block.message,
            "Refused: this run has spent $1.600001 of its $2.000000 cost ceiling \
             (max_cost_per_run_usd), and this resource read is priced at $0.400000"
        );
        assert_eq!((block.limit, block.observed), (2.0, 1.600001));
    }
}
