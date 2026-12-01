// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # "Propose a policy" from the observed baseline
//!
//! Drafts run policies (or, for cost, an envelope ceiling) from what an AI
//! System's runs of the last 7 to 30 days did, each with its backtest
//! already run. Nothing is saved: a draft is reviewed, saved in `audit`
//! like any policy, and moved to `enforce` by a person.
//!
//! Counts come from the runs' recorded calls (every call of the four step
//! surfaces, whatever its decision), so a system that keeps no history can
//! be proposed for. Percentiles are nearest rank, a value that is in the
//! data: `sorted[ceil(p/100 × N) − 1]`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use super::backtest::{self, Body, Judging, RunRead, Tally};
use super::{CompiledPolicy, RecordKeys};
use crate::services::run_facts::FactsKeys;

pub const PROPOSE_MIN_RUNS: usize = 50;
pub const PROPOSE_MIN_WINDOW_DAYS: i64 = 7;
pub const PROPOSE_MAX_WINDOW_DAYS: i64 = 30;
pub const PROPOSE_DEFAULT_WINDOW_DAYS: i64 = 14;
pub const PROPOSE_DEFAULT_MARGIN: f64 = 0.2;
/// The share of the window's runs an action must appear in (percent).
pub const PROPOSE_MIN_SHARE_PERCENT: u64 = 5;
/// The drafts a proposal holds at most.
pub const PROPOSE_TOP: usize = 5;

/// The surfaces whose calls a proposal counts.
const SURFACES: [&str; 4] = ["mcp:", "system:", "skill:", "a2a:"];

/// The error codes of a proposal.
pub mod codes {
    pub const NOT_PROPOSABLE: &str = "metric_not_proposable";
    pub const NOT_ENOUGH_RUNS: &str = "not_enough_runs";
    pub const WINDOW: &str = "propose_window_invalid";
    pub const MARGIN: &str = "propose_margin_invalid";
    pub const UNAVAILABLE: &str = "propose_unavailable";
    pub const SKILL_REQUIRED: &str = "propose_skill_required";
    pub const SKILL_NOT_FOUND: &str = "propose_skill_not_found";
}

/// The baseline metrics a proposal drafts for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metric {
    /// Calls per run: an `at_most` per frequent action.
    ToolCallCount,
    /// Tools used together: an `exclusive` per pair never seen in one run.
    ToolMix,
    /// Cost per run: an envelope ceiling, not a run policy.
    CostPerRun,
    /// A skill's `allowed-tools`: a `confines` draft, in `audit`, for a
    /// person to review (`skill_allowed_tools_draft`). Not a baseline: no
    /// run is counted.
    SkillAllowedTools,
}

impl Metric {
    pub fn parse(key: &str) -> Option<Self> {
        match key {
            "tool_call_count" => Some(Self::ToolCallCount),
            "tool_mix" => Some(Self::ToolMix),
            "cost_per_run" => Some(Self::CostPerRun),
            "skill_allowed_tools" => Some(Self::SkillAllowedTools),
            _ => None,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::ToolCallCount => "tool_call_count",
            Self::ToolMix => "tool_mix",
            Self::CostPerRun => "cost_per_run",
            Self::SkillAllowedTools => "skill_allowed_tools",
        }
    }
}

/// One run as a proposal counts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedRun {
    pub root_task_id: String,
    /// The canonical actions of its calls (any surface; only the four step
    /// surfaces count).
    pub calls: Vec<String>,
    /// Its cost in cents, rounded up.
    pub cost_cents: i64,
}

/// A draft run policy and why it was drafted.
#[derive(Debug, Clone, PartialEq)]
pub struct Draft {
    pub definition: Value,
    pub rationale: Value,
}

/// A refused proposal: the coded detail of its `422`.
pub type Refusal = Value;

/// The nearest-rank 99th percentile of `values` (any order; not empty).
pub fn p99(values: &[i64]) -> i64 {
    let mut v = values.to_vec();
    v.sort_unstable();
    let n = v.len();
    let rank = (99 * n).div_ceil(100).max(1);
    v[rank - 1]
}

/// `margin` as integer millionths (exact arithmetic for the bounds).
fn micros(margin: f64) -> i64 {
    (margin * 1_000_000.0).round() as i64
}

/// `ceil(x × (1 + margin))`, exact.
fn with_margin(x: i64, margin: f64) -> i64 {
    let num = i128::from(x) * (1_000_000 + i128::from(micros(margin)));
    num.div_euclid(1_000_000) as i64 + i64::from(num.rem_euclid(1_000_000) != 0)
}

/// A share of the runs to 4 decimals, as ten-thousandths (half up).
fn share_e4(count: usize, runs: usize) -> u64 {
    ((count as u64) * 20_000 + runs as u64) / (2 * runs as u64)
}

fn share_value(e4: u64) -> f64 {
    e4 as f64 / 10_000.0
}

fn frequent(count: usize, runs: usize) -> bool {
    (count as u64) * 100 >= PROPOSE_MIN_SHARE_PERCENT * runs as u64
}

fn counted(action: &str) -> bool {
    SURFACES.iter().any(|s| action.starts_with(s))
}

/// The runs each counted action appears in, by action.
fn presence(runs: &[ObservedRun]) -> BTreeMap<&str, usize> {
    let mut out: BTreeMap<&str, usize> = BTreeMap::new();
    for r in runs {
        let seen: BTreeSet<&str> = r
            .calls
            .iter()
            .map(String::as_str)
            .filter(|a| counted(a))
            .collect();
        for a in seen {
            *out.entry(a).or_default() += 1;
        }
    }
    out
}

/// `tool_call_count`: per action seen in at least 5 % of the runs, the top
/// five by share, an `at_most` of `max(p99 + 1, ceil(p99 × (1 + margin)))`
/// on its request, p99 over every run's count (runs without it count 0).
pub fn tool_call_count_drafts(runs: &[ObservedRun], margin: f64) -> Vec<Draft> {
    let n = runs.len();
    let mut ranked: Vec<(&str, usize)> = presence(runs)
        .into_iter()
        .filter(|(_, c)| frequent(*c, n))
        .collect();
    ranked.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.as_bytes().cmp(b.0.as_bytes()))
    });
    ranked
        .into_iter()
        .take(PROPOSE_TOP)
        .enumerate()
        .map(|(i, (action, count))| {
            let per_run: Vec<i64> = runs
                .iter()
                .map(|r| r.calls.iter().filter(|c| c.as_str() == action).count() as i64)
                .collect();
            let p = p99(&per_run);
            let limit = (p + 1).max(with_margin(p, margin));
            Draft {
                definition: json!({
                    "id": format!("proposed-tool-call-count-{}", i + 1), "kind": "at_most",
                    "applies_to": {"action": action},
                    "event": {"action": action, "phase": "request"},
                    "n": limit, "effect": "deny", "mode": "audit",
                    "message": format!("Proposed from the observed baseline (p99 {p} over {n} runs); review before enforcing."),
                }),
                rationale: json!({"metric_key": Metric::ToolCallCount.key(), "p99": p,
                    "margin": margin, "share": share_value(share_e4(count, n))}),
            }
        })
        .collect()
}

/// `tool_mix`: pairs of side-effecting actions, each in at least 5 % of the
/// runs, that never occurred in one run: an `exclusive` on their requests,
/// the top five by the smaller share (ties by the pair in byte order).
pub fn tool_mix_drafts(
    runs: &[ObservedRun],
    side_effecting: &dyn Fn(&str) -> bool,
    margin: f64,
) -> Vec<Draft> {
    let n = runs.len();
    let present = presence(runs);
    let actions: Vec<&str> = present
        .iter()
        .filter(|(a, c)| frequent(**c, n) && side_effecting(a))
        .map(|(a, _)| *a)
        .collect();
    let sets: Vec<BTreeSet<&str>> = runs
        .iter()
        .map(|r| r.calls.iter().map(String::as_str).collect())
        .collect();
    let mut pairs: Vec<(u64, &str, &str)> = Vec::new();
    for (i, a) in actions.iter().enumerate() {
        for b in &actions[i + 1..] {
            if sets.iter().any(|s| s.contains(a) && s.contains(b)) {
                continue;
            }
            let smaller = present[a].min(present[b]);
            pairs.push((share_e4(smaller, n), a, b));
        }
    }
    pairs.sort_by(|x, y| {
        y.0.cmp(&x.0)
            .then_with(|| x.1.as_bytes().cmp(y.1.as_bytes()))
            .then_with(|| x.2.as_bytes().cmp(y.2.as_bytes()))
    });
    pairs
        .into_iter()
        .take(PROPOSE_TOP)
        .enumerate()
        .map(|(i, (e4, a, b))| Draft {
            definition: json!({
                "id": format!("proposed-tool-mix-{}", i + 1), "kind": "exclusive",
                "sides": [{"action": a, "phase": "request"}, {"action": b, "phase": "request"}],
                "effect": "deny", "mode": "audit",
                "message": format!(
                    "Proposed from the observed baseline (share {}.{:04} over {n} runs); review before enforcing.",
                    e4 / 10_000, e4 % 10_000),
            }),
            rationale: json!({"metric_key": Metric::ToolMix.key(), "p99": null, "margin": margin,
                "share": share_value(e4)}),
        })
        .collect()
}

/// `cost_per_run`: the envelope ceiling `ceil(p99 × (1 + margin))` cents,
/// with the window's runs above it.
pub fn cost_envelope(runs: &[ObservedRun], margin: f64) -> Value {
    let costs: Vec<i64> = runs.iter().map(|r| r.cost_cents).collect();
    let p = p99(&costs);
    let value = with_margin(p, margin).max(1);
    json!({"term": "max_cost_per_run", "value": value,
        "rationale": {"metric_key": Metric::CostPerRun.key(), "p99": p, "margin": margin},
        "runs_above": costs.iter().filter(|c| **c > value).count()})
}

/// Check a proposal's request: the metric, the window and the margin.
pub fn check_request(metric_key: &str, window_days: i64, margin: f64) -> Result<Metric, Refusal> {
    let Some(metric) = Metric::parse(metric_key) else {
        return Err(json!({"code": codes::NOT_PROPOSABLE}));
    };
    if !(PROPOSE_MIN_WINDOW_DAYS..=PROPOSE_MAX_WINDOW_DAYS).contains(&window_days) {
        return Err(
            json!({"code": codes::WINDOW, "min": PROPOSE_MIN_WINDOW_DAYS,
            "max": PROPOSE_MAX_WINDOW_DAYS}),
        );
    }
    if !margin.is_finite() || !(0.0..=1.0).contains(&margin) {
        return Err(json!({"code": codes::MARGIN}));
    }
    Ok(metric)
}

/// The drafts of a metric over `runs` (`Err`: fewer than fifty runs).
pub fn drafts(
    metric: Metric,
    runs: &[ObservedRun],
    side_effecting: &dyn Fn(&str) -> bool,
    margin: f64,
) -> Result<Result<Vec<Draft>, Value>, Refusal> {
    if runs.len() < PROPOSE_MIN_RUNS {
        return Err(json!({"code": codes::NOT_ENOUGH_RUNS, "runs": runs.len(),
            "needed": PROPOSE_MIN_RUNS}));
    }
    Ok(match metric {
        Metric::ToolCallCount => Ok(tool_call_count_drafts(runs, margin)),
        Metric::ToolMix => Ok(tool_mix_drafts(runs, side_effecting, margin)),
        Metric::CostPerRun => Err(cost_envelope(runs, margin)),
        // Drafted from the skill, never from runs (`skill_allowed_tools_draft`).
        Metric::SkillAllowedTools => Ok(Vec::new()),
    })
}

// ---------------------------------------------------------------------------
// A skill's `allowed-tools`
// ---------------------------------------------------------------------------

/// The skill verbs a confined skill uses on itself: always in its draft.
const SKILL_VERBS: [&str; 3] = [
    "system:skills__read_resource",
    "system:skills__run_script",
    "system:skills__render_template",
];

/// The canonical action an `allowed-tools` entry names, when it names one:
/// an entry already written as a canonical action (or a glob of one), or a
/// host's MCP tool name `mcp__<server>__<tool>`. A host tool (`Bash`,
/// `Read(...)`, `WebFetch`) names nothing this gateway governs: unmapped.
pub fn allowed_tool_action(entry: &str) -> Option<String> {
    if super::glob_action_ok(entry) {
        return Some(entry.to_owned());
    }
    let rest = entry.strip_prefix("mcp__")?;
    let (server, tool) = rest.split_once("__")?;
    let action = format!("mcp:{server}/{tool}");
    super::glob_action_ok(&action).then_some(action)
}

/// The entries of an `allowed-tools` string: space-separated, a
/// parenthesised argument (`Bash(git:*)`) kept with its tool.
pub fn allowed_tool_entries(allowed: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    for c in allowed.chars() {
        match c {
            '(' => {
                depth += 1;
                cur.push(c);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                cur.push(c);
            }
            c if c.is_whitespace() && depth == 0 => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The `confines` draft of a skill's `allowed-tools` (BEH-02): never read
/// at runtime, never granting anything. In `audit`, for a person to review
/// and move to `enforce`. It allows the skill's own verbs and every entry
/// that maps to a canonical action; every entry that does not is listed as
/// unmapped, never dropped silently.
pub fn skill_allowed_tools_draft(
    skill_name: &str,
    content_hash: Option<&str>,
    allowed_tools: Option<&str>,
) -> Draft {
    let entries = allowed_tools.map(allowed_tool_entries).unwrap_or_default();
    let mut allow: Vec<String> = SKILL_VERBS.iter().map(|v| (*v).to_owned()).collect();
    let mut unmapped = Vec::new();
    for e in &entries {
        match allowed_tool_action(e) {
            Some(a) if !allow.contains(&a) => allow.push(a),
            Some(_) => {}
            None => unmapped.push(e.clone()),
        }
    }
    allow.truncate(super::scoped::ALLOW_MAX);
    let mut id: String = format!("skill-{skill_name}")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    id.truncate(55);
    let id = format!("{}-confines", id.trim_end_matches('-'));
    let mut during = json!({"skill": skill_name});
    if let Some(h) = content_hash {
        during["content_hash"] = json!(h);
    }
    Draft {
        definition: json!({
            "id": id,
            "kind": "confines",
            "applies_to": {"action": "*"},
            "during": during,
            "allow": allow,
            "effect": "deny",
            "mode": "audit",
            "message": format!("While skill '{skill_name}' is active, only the tools it declares are allowed"),
        }),
        rationale: json!({
            "metric_key": Metric::SkillAllowedTools.key(),
            "source": "allowed-tools",
            "allowed_tools": entries,
            "unmapped": unmapped,
        }),
    }
}

/// Propose the `confines` draft of skill `skill_id`'s `allowed-tools`
/// (no backtest: no run is counted).
pub async fn skill_draft(
    state: &crate::services::AppState,
    tenant_id: &str,
    skill_id: &str,
) -> Result<Value, ProposeError> {
    let row: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT name, content_hash, allowed_tools FROM agent_skills WHERE id = $1 AND tenant_id = $2",
    )
    .bind(skill_id)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await?;
    let Some((name, hash, allowed)) = row else {
        return Err(ProposeError::Refused(
            json!({"code": codes::SKILL_NOT_FOUND}),
        ));
    };
    let d = skill_allowed_tools_draft(&name, hash.as_deref(), allowed.as_deref());
    let ctx = super::RuleCtx {
        extractors: &[],
        provenances: state.run_provenances.as_slice(),
        path_id: None,
        policy_count: 0,
    };
    if let Err(r) = super::validate_rule(&d.definition, &ctx) {
        return Err(ProposeError::Draft(json!({"problems": r.problems.iter()
            .map(|p| json!({"path": p.path, "problem": p.problem})).collect::<Vec<_>>()})));
    }
    Ok(json!({"drafts": [{"definition": d.definition, "rationale": d.rationale}]}))
}

/// The answer: the drafts with their backtests, or the envelope draft.
pub fn answer(window_days: i64, runs: usize, drafts: Result<Vec<(Draft, Value)>, Value>) -> Value {
    match drafts {
        Ok(list) => json!({"window_days": window_days, "runs": runs,
            "drafts": list.into_iter().map(|(d, bt)| json!({"definition": d.definition,
                "rationale": d.rationale, "backtest": bt})).collect::<Vec<_>>()}),
        Err(envelope) => json!({"window_days": window_days, "runs": runs,
            "envelope_draft": envelope}),
    }
}

// ---------------------------------------------------------------------------
// Reading the database
// ---------------------------------------------------------------------------

/// The recorded calls of the window's runs, any decision.
pub const CALLS_SQL: &str = "SELECT root_task_id, proxy_type, proxy_subtype, mcp_method, server_id, \
     mcp_capability_name, skill_id FROM proxy_logs \
     WHERE tenant_id = $1 AND root_task_id = ANY($2) ORDER BY timestamp, id";

/// Each run's cost in cents, rounded up.
pub const COSTS_SQL: &str = "SELECT root_task_id, CEIL(total_cost_usd * 100)::bigint FROM ai_system_runs \
     WHERE tenant_id = $1 AND ai_system_id = $2 AND root_task_id = ANY($3)";

/// A proposal that could not be answered.
#[derive(Debug)]
pub enum ProposeError {
    /// `422` with this detail.
    Refused(Value),
    Database(sqlx::Error),
    /// A draft the gateway's own validation refused (a defect).
    Draft(Value),
}

impl From<sqlx::Error> for ProposeError {
    fn from(e: sqlx::Error) -> Self {
        Self::Database(e)
    }
}

/// Whether a call of `action` can change the world (`autonomy::classify`,
/// with an MCP tool's risk classes from its definition).
async fn side_effecting(pool: &sqlx::PgPool, tenant_id: &str, action: &str) -> bool {
    use crate::services::autonomy::{CallKind, classify};
    let classes: Vec<String> = match action
        .strip_prefix("mcp:")
        .and_then(|rest| rest.split_once('/'))
    {
        Some((server, tool)) => {
            crate::services::tool_risk::resolve(pool, tenant_id, server, None, tool)
                .await
                .classes()
                .to_vec()
        }
        None => Vec::new(),
    };
    classify("mcp_tool", &classes) == CallKind::SideEffecting
}

/// Propose for `ai_system_id`: count the window's runs, draft, backtest
/// every draft over the same runs in one pass (each compiled with the
/// provenances the gateway's composition registers, as the live set is).
pub async fn propose(
    state: &crate::services::AppState,
    tenant_id: &str,
    ai_system_id: &str,
    metric_key: &str,
    window_days: i64,
    margin: f64,
    keys: &FactsKeys,
) -> Result<Value, ProposeError> {
    let pool = &state.db;
    let provenances = state.run_provenances.as_slice();
    let record_keys = crate::services::record_id::keys_of(&state.encryption);
    let metric = check_request(metric_key, window_days, margin).map_err(ProposeError::Refused)?;
    let (window, truncated) = backtest::window_runs(
        pool,
        tenant_id,
        ai_system_id,
        window_days,
        brutor_time::UtcDateTime::now(),
    )
    .await?;
    let roots: Vec<String> = window.iter().map(|(r, _)| r.clone()).collect();
    let mut calls: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if roots.len() >= PROPOSE_MIN_RUNS {
        let rows: Vec<(
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        )> = sqlx::query_as(CALLS_SQL)
            .bind(tenant_id)
            .bind(&roots)
            .fetch_all(pool)
            .await?;
        for (root, pt, sub, method, server, cap, skill) in rows {
            if let Some(a) = backtest::action_of_row(
                &pt,
                sub.as_deref(),
                method.as_deref(),
                server.as_deref(),
                cap.as_deref(),
                skill.as_deref(),
            ) {
                calls.entry(root).or_default().push(a);
            }
        }
    }
    let costs: BTreeMap<String, i64> =
        if metric == Metric::CostPerRun && roots.len() >= PROPOSE_MIN_RUNS {
            sqlx::query_as::<_, (String, i64)>(COSTS_SQL)
                .bind(tenant_id)
                .bind(ai_system_id)
                .bind(&roots)
                .fetch_all(pool)
                .await?
                .into_iter()
                .collect()
        } else {
            BTreeMap::new()
        };
    let runs: Vec<ObservedRun> = roots
        .iter()
        .map(|r| ObservedRun {
            root_task_id: r.clone(),
            calls: calls.remove(r).unwrap_or_default(),
            cost_cents: costs.get(r).copied().unwrap_or(0),
        })
        .collect();
    let mut effects: BTreeMap<String, bool> = BTreeMap::new();
    if metric == Metric::ToolMix {
        let actions: BTreeSet<&String> = runs.iter().flat_map(|r| r.calls.iter()).collect();
        for a in actions {
            effects.insert(a.clone(), side_effecting(pool, tenant_id, a).await);
        }
    }
    let is_effect = |a: &str| effects.get(a).copied().unwrap_or(true);
    let drafted = drafts(metric, &runs, &is_effect, margin).map_err(ProposeError::Refused)?;
    let list = match drafted {
        Err(envelope) => return Ok(answer(window_days, runs.len(), Err(envelope))),
        Ok(list) => list,
    };
    let (extractors, cards) =
        backtest::system_terms(pool, tenant_id, ai_system_id, provenances).await?;
    let compiled: Vec<CompiledPolicy> = list
        .iter()
        .map(|d| {
            backtest::candidate(
                &d.definition,
                &extractors,
                provenances,
                ai_system_id,
                keys,
                &cards,
            )
        })
        .collect::<Result<_, _>>()
        .map_err(ProposeError::Draft)?;
    let judgings: Vec<Judging<'_>> = compiled
        .iter()
        .map(|p| Judging {
            policies: vec![p],
            keys,
            records: RecordKeys {
                keys: &record_keys,
                tenant_id,
            },
        })
        .collect();
    let mut tallies: Vec<Tally> = compiled
        .iter()
        .map(|p| Tally::new(&p.id, window_days, truncated))
        .collect();
    for root in &roots {
        match backtest::read_run(pool, tenant_id, root).await? {
            RunRead::Unreadable => tallies.iter_mut().for_each(Tally::add_unreadable),
            RunRead::Events(events) => {
                let needed: BTreeSet<String> = judgings
                    .iter()
                    .flat_map(|j| backtest::needed_bodies(j, ai_system_id, &events))
                    .collect();
                let needed: Vec<String> = needed.into_iter().collect();
                let found = backtest::bodies(pool, tenant_id, &needed).await?;
                for (j, tally) in judgings.iter().zip(tallies.iter_mut()) {
                    let mut body = |e: &crate::services::run_history::RunEvent| {
                        found
                            .get(&e.proxy_log_id)
                            .cloned()
                            .unwrap_or(Body::Unreadable)
                    };
                    match backtest::backtest_run(j, ai_system_id, root, &events, &mut body) {
                        Err(_) => tally.add_unreadable(),
                        // A draft past the refused-step bound still reports
                        // its counts: a proposal has no samples route.
                        Ok(t) => {
                            let _ = tally.add(&t);
                        }
                    }
                }
            }
        }
    }
    let out = list
        .into_iter()
        .zip(tallies.iter().map(Tally::result))
        .collect();
    Ok(answer(window_days, runs.len(), Ok(out)))
}

#[cfg(test)]
mod skill_draft_tests {
    use super::*;

    #[test]
    fn allowed_tools_never_grant_and_every_entry_is_accounted_for() {
        let d = skill_allowed_tools_draft(
            "crm-export",
            Some(&"a".repeat(64)),
            Some("Bash(git:*) Read mcp__crm__read_account mcp:crm/list_* WebFetch"),
        );
        let def = &d.definition;
        assert_eq!(def["kind"], "confines");
        assert_eq!(def["mode"], "audit");
        assert_eq!(def["during"]["skill"], "crm-export");
        let allow: Vec<&str> = def["allow"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(allow.contains(&"mcp:crm/read_account"));
        assert!(allow.contains(&"mcp:crm/list_*"));
        assert!(allow.contains(&"system:skills__run_script"));
        // A host tool names nothing the gateway governs: no tool is gained.
        assert!(
            !allow
                .iter()
                .any(|a| a.contains("Bash") || a.contains("Read"))
        );
        assert_eq!(
            d.rationale["unmapped"],
            json!(["Bash(git:*)", "Read", "WebFetch"])
        );
        // The draft is a rule the gateway accepts.
        let ctx = crate::services::run_policy::RuleCtx {
            extractors: &[],
            provenances: &[],
            path_id: None,
            policy_count: 0,
        };
        assert!(crate::services::run_policy::validate_rule(def, &ctx).is_ok());
        // No allowed-tools: the skill's own verbs only.
        let bare = skill_allowed_tools_draft("x", None, None);
        assert_eq!(bare.definition["allow"].as_array().unwrap().len(), 3);
        assert!(bare.definition["during"].get("content_hash").is_none());
    }
}
