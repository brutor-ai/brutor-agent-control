// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Continuous Assurance Checks — tier-A evaluator.
//!
//! This is the bounded CEL profile, built ledger-first: expressions
//! evaluate against the pinned `run` facts object
//! ([`crate::services::run_ledger::RUN_FACT_KEYS`]) as a follower of run
//! finalization — read-only, off the hot path, backtestable.
//!
//! The trust boundary, enforced here and nowhere else:
//!
//! * **Profile, not CEL.** Result must be typed per the spec's declared
//!   output; only whitelisted functions; only the `run` variable; source
//!   length capped. An expression from an Istio config will not
//!   necessarily compile, by design.
//! * **One engine.** The control plane never evaluates CEL — it calls this
//!   process (`/v1/assurance/checks/compile|backtest`) so author-time
//!   validation and runtime evaluation can never disagree.
//! * **Bounded.** Comprehensions do not nest, a `matches` pattern is a
//!   literal, and an expression whose estimated worst case exceeds
//!   [`cel_profile::LEDGER_MAX_COST`] is refused when it is saved and
//!   skipped when it is loaded. A run fact larger than the profile presents
//!   is absent from the context, so the estimate bounds the evaluation; the
//!   checks of one run share [`cel_profile::LEDGER_RUN_COST_BUDGET`] and a
//!   backtest [`BACKTEST_COST_BUDGET`]. Evaluation runs on the blocking
//!   pool, never on a request's worker thread.
//! * **Fail-open toward the ledger.** A check failure (bad spec, DB error,
//!   the run's budget spent) logs and moves on, with no result for that
//!   run; finalization never breaks. Per the error taxonomy an
//!   operator-authored expression failing is WARN, not ERROR.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sqlx::PgPool;
use ulid::Ulid;

use crate::services::{cel_profile, run_ledger};

/// Max expression source length (bytes).
pub use crate::services::cel_profile::MAX_EXPRESSION_BYTES;

/// How long a tenant's compiled spec set is served before reloading.
/// Checks change rarely; ≤30 s propagation is the documented contract.
const SPEC_CACHE_TTL: Duration = Duration::from_secs(30);

/// Backtest bounds: window and per-run sample rows persisted.
pub const BACKTEST_MAX_RUNS: i64 = 10_000;
pub const BACKTEST_SAMPLE_ROWS: usize = 50;
/// What one backtest may spend on evaluation, in cost units: the runs past
/// it are not evaluated (`unevaluated` in the summary).
pub const BACKTEST_COST_BUDGET: u64 = 64 * cel_profile::LEDGER_RUN_COST_BUDGET;

/// The function list of the profile (`services::cel_profile`).
pub use crate::services::cel_profile::ALLOWED_FUNCTIONS;

/// The only variable an expression may reference.
pub const CONTEXT_VARIABLE: &str = "run";

pub const OUTPUT_BOOLEAN: &str = "boolean";
pub const OUTPUT_CLASSIFICATION: &str = "classification";
pub const OUTPUT_SCORE: &str = "score";
pub const OUTPUT_COUNT: &str = "count";

// ---------------------------------------------------------------------------
// Compile (profile enforcement)
// ---------------------------------------------------------------------------

/// Compile an expression under the bounded profile (`cel_profile::LEDGER`).
///
/// Errors are operator-facing sentences — they end up verbatim in the
/// authoring UI.
pub fn compile_expression(expression: &str) -> Result<cel_profile::Compiled, Vec<String>> {
    cel_profile::compile(&cel_profile::LEDGER, expression)
        .map_err(|errors| errors.into_iter().map(|e| e.message).collect())
}

/// Referenced `run.*` field check: every top-level member access on `run`
/// must be a pinned fact key. Best-effort — nested/dynamic access is let
/// through (the evaluator's always-present keys make NoSuchKey impossible
/// for the pinned set anyway).
pub fn unknown_fact_fields(expression: &str) -> Vec<String> {
    let mut unknown = Vec::new();
    let bytes = expression.as_bytes();
    let needle = b"run.";
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let start = i + needle.len();
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if end > start {
                let field = &expression[start..end];
                if !run_ledger::RUN_FACT_KEYS.contains(&field)
                    && !unknown.iter().any(|u| u == field)
                {
                    unknown.push(field.to_string());
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    unknown
}

/// Evaluate a compiled expression against a facts object.
pub fn evaluate(compiled: &cel_profile::Compiled, facts: &Value) -> Result<Value, String> {
    cel_profile::evaluate(compiled, facts)
}

/// Does a produced value match the spec's declared output type?
pub fn value_matches_output(value: &Value, output: &str) -> bool {
    match output {
        OUTPUT_BOOLEAN => value.is_boolean(),
        OUTPUT_COUNT => value.is_i64() || value.is_u64(),
        OUTPUT_SCORE => value.as_f64().is_some_and(|f| (0.0..=1.0).contains(&f)),
        OUTPUT_CLASSIFICATION => value.is_string(),
        // `extraction` is tier-B only; a deterministic spec declaring it is
        // refused upstream, but be permissive here.
        _ => true,
    }
}

// ---------------------------------------------------------------------------
// Thresholds
// ---------------------------------------------------------------------------

/// A value threshold, evaluated per result. (`rate_over` thresholds are
/// windowed aggregations, evaluated by the CP scheduler over stored
/// results — deliberately not here.)
#[derive(Debug, Clone)]
pub struct ValueThreshold {
    pub op: String,
    pub value: Value,
    pub severity: String,
}

pub fn parse_value_threshold(threshold: Option<&Value>) -> Option<ValueThreshold> {
    let t = threshold?;
    if t.get("kind").and_then(|k| k.as_str()) != Some("value") {
        return None;
    }
    Some(ValueThreshold {
        op: t
            .get("op")
            .and_then(|o| o.as_str())
            .unwrap_or("eq")
            .to_string(),
        value: t.get("value").cloned().unwrap_or(Value::Bool(true)),
        severity: t
            .get("severity")
            .and_then(|s| s.as_str())
            .unwrap_or("warning")
            .to_string(),
    })
}

pub fn threshold_breached(t: &ValueThreshold, value: &Value) -> bool {
    match t.op.as_str() {
        "eq" => value == &t.value,
        "ne" => value != &t.value,
        op => {
            let (Some(a), Some(b)) = (value.as_f64(), t.value.as_f64()) else {
                return false;
            };
            match op {
                "gt" => a > b,
                "gte" => a >= b,
                "lt" => a < b,
                "lte" => a <= b,
                _ => false,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Spec cache (per tenant, TTL)
// ---------------------------------------------------------------------------

/// One enabled, compiled, on-finalize deterministic check.
pub struct CompiledCheck {
    pub id: String,
    pub name: String,
    pub version: i32,
    pub spec_hash: String,
    pub output: String,
    pub route_to_inbox: bool,
    /// Empty = whole estate.
    pub scope_systems: Vec<String>,
    pub threshold: Option<ValueThreshold>,
    pub compiled: cel_profile::Compiled,
}

type SpecCache = RwLock<HashMap<String, (Instant, Arc<Vec<Arc<CompiledCheck>>>)>>;

fn spec_cache() -> &'static SpecCache {
    static CACHE: OnceLock<SpecCache> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Drop a tenant's cached specs.
///
/// Nothing calls this in the binary, and that is the honest state
/// rather than an oversight waiting to be wired: the control plane publishes
/// invalidations for `model`, `mcp_server`, `agent_card`, `guardrail`,
/// `resource_group`, `routing_group` and `llm_provider`, and a check-spec edit
/// is none of those. Adding a dispatcher arm for a message nobody sends would
/// look like coverage without being any. So a spec change rides the TTL, which
/// is the documented behaviour; this exists for tests and for the day the
/// control plane grows a publisher, and the moment it does, wire it here.
pub fn invalidate_tenant(tenant_id: &str) {
    let suffix = format!(":{tenant_id}");
    if let Ok(mut map) = spec_cache().write() {
        map.retain(|k, _| !k.ends_with(&suffix));
    }
}

#[derive(sqlx::FromRow)]
struct CheckRow {
    id: String,
    name: String,
    version: i32,
    spec_hash: String,
    scope: Value,
    evaluator: Value,
    output: String,
    threshold: Option<Value>,
    route_to_inbox: bool,
}

fn scope_systems(scope: &Value) -> Vec<String> {
    scope
        .get("ai_system_ids")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.as_str())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn compile_row(row: &CheckRow) -> Option<CompiledCheck> {
    let expression = row.evaluator.get("expression").and_then(|e| e.as_str())?;
    match compile_expression(expression) {
        Ok(compiled) => Some(CompiledCheck {
            id: row.id.clone(),
            name: row.name.clone(),
            version: row.version,
            spec_hash: row.spec_hash.clone(),
            output: row.output.clone(),
            route_to_inbox: row.route_to_inbox,
            scope_systems: scope_systems(&row.scope),
            threshold: parse_value_threshold(row.threshold.as_ref()),
            compiled,
        }),
        Err(errors) => {
            // A stored spec that no longer compiles is an operator-config
            // problem (or a profile regression): WARN and skip, never fail
            // finalization over it.
            tracing::warn!(
                check_id = %row.id,
                errors = ?errors,
                "assurance check: stored expression failed to compile; skipping"
            );
            None
        }
    }
}

/// Cache key: database + tenant. The database qualifier matters only for
/// the `#[sqlx::test]` harness (one process, one throwaway DB per test);
/// in production every pool points at the same database.
fn cache_key(db: &PgPool, tenant_id: &str) -> String {
    let dbname = db
        .connect_options()
        .get_database()
        .unwrap_or("")
        .to_string();
    format!("{dbname}:{tenant_id}")
}

async fn load_specs(db: &PgPool, tenant_id: &str) -> Arc<Vec<Arc<CompiledCheck>>> {
    let key = cache_key(db, tenant_id);
    if let Ok(map) = spec_cache().read()
        && let Some((at, specs)) = map.get(&key)
        && at.elapsed() < SPEC_CACHE_TTL
    {
        return Arc::clone(specs);
    }
    let rows: Vec<CheckRow> = sqlx::query_as(
        "SELECT id, name, version, spec_hash, scope, evaluator, output, \
                threshold, route_to_inbox \
           FROM assurance_checks \
          WHERE tenant_id = $1 AND enabled \
            AND tier = 'deterministic' AND trigger = 'on_finalize' \
          ORDER BY id",
    )
    .bind(tenant_id)
    .fetch_all(db)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(error = %e, tenant_id = %tenant_id,
            "assurance check: spec load failed; serving none this tick");
        Vec::new()
    });

    let specs: Arc<Vec<Arc<CompiledCheck>>> = Arc::new(
        rows.iter()
            .filter_map(|r| compile_row(r).map(Arc::new))
            .collect(),
    );
    if let Ok(mut map) = spec_cache().write() {
        map.insert(key, (Instant::now(), Arc::clone(&specs)));
    }
    specs
}

// ---------------------------------------------------------------------------
// Result persistence + inbox routing
// ---------------------------------------------------------------------------

const RESULT_UPSERT_SQL: &str = r#"
INSERT INTO assurance_check_results
    (id, tenant_id, check_id, check_version, run_id, value, evidence,
     evaluator_fingerprint, backtest, evaluated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, false, NOW())
ON CONFLICT (check_id, check_version, run_id)
    WHERE run_id IS NOT NULL AND NOT backtest
DO UPDATE SET value = EXCLUDED.value,
              evidence = EXCLUDED.evidence,
              evaluated_at = NOW()
RETURNING id
"#;

async fn record_result(
    db: &PgPool,
    tenant_id: &str,
    check: &CompiledCheck,
    run_id: &str,
    value: &Value,
) -> Option<String> {
    let row: Result<(String,), sqlx::Error> = sqlx::query_as(RESULT_UPSERT_SQL)
        .bind(format!("ckr-{}", Ulid::new()))
        .bind(tenant_id)
        .bind(&check.id)
        .bind(check.version)
        .bind(run_id)
        .bind(json!({ "value": value }))
        .bind(json!({ "run_id": run_id }))
        .bind(&check.spec_hash)
        .fetch_one(db)
        .await;
    match row {
        Ok((id,)) => Some(id),
        Err(e) => {
            tracing::warn!(error = %e, check_id = %check.id, run_id = %run_id,
                "assurance check: result insert failed");
            None
        }
    }
}

/// What evaluating one check over one run gave.
#[derive(Debug, Clone, PartialEq)]
pub enum CheckOutcome {
    Value(Value),
    Failed(String),
    /// The run's budget could not pay for it: not evaluated.
    OverBudget,
}

/// Evaluate `checks`, in order, over one run's facts while the run's budget
/// ([`cel_profile::LedgerBudget`]) pays for each; a check that does not fit
/// is not evaluated. CPU-bound: the caller runs it on the blocking pool.
pub fn evaluate_checks(
    checks: Vec<Arc<CompiledCheck>>,
    facts: &Value,
) -> Vec<(Arc<CompiledCheck>, CheckOutcome)> {
    let context = cel_profile::ledger_facts(facts);
    let mut budget = cel_profile::LedgerBudget::new();
    checks
        .into_iter()
        .map(|check| {
            let outcome = match &context {
                Err(e) => CheckOutcome::Failed(e.clone()),
                Ok(_) if !budget.try_spend(check.compiled.cost) => CheckOutcome::OverBudget,
                Ok(context) => match cel_profile::evaluate_ledger(&check.compiled, context) {
                    Ok(v) => CheckOutcome::Value(v),
                    Err(e) => CheckOutcome::Failed(e),
                },
            };
            (check, outcome)
        })
        .collect()
}

/// Evaluate every in-scope on-finalize check for a just-finalized run.
/// Never fails; the caller is `finalize_run`.
pub async fn evaluate_on_finalize(
    db: &PgPool,
    tenant_id: &str,
    ai_system_id: Option<&str>,
    run_id: &str,
    facts: &Value,
) {
    let specs = load_specs(db, tenant_id).await;
    // Scope filter: an estate-wide check sees everything, a scoped one only
    // runs attributed to one of its systems.
    let in_scope: Vec<Arc<CompiledCheck>> = specs
        .iter()
        .filter(|check| {
            check.scope_systems.is_empty()
                || ai_system_id.is_some_and(|sys| check.scope_systems.iter().any(|s| s == sys))
        })
        .cloned()
        .collect();
    if in_scope.is_empty() {
        return;
    }
    let run_facts = facts.clone();
    let evaluated =
        match tokio::task::spawn_blocking(move || evaluate_checks(in_scope, &run_facts)).await {
            Ok(evaluated) => evaluated,
            Err(e) => {
                tracing::warn!(error = %e, run_id = %run_id,
                    "assurance check: evaluation did not finish; no results for this run");
                return;
            }
        };
    for (check, outcome) in evaluated {
        let value = match outcome {
            CheckOutcome::Value(v) => v,
            CheckOutcome::Failed(e) => {
                tracing::warn!(check_id = %check.id, run_id = %run_id, error = %e,
                    "assurance check: evaluation failed; skipping run");
                continue;
            }
            CheckOutcome::OverBudget => {
                tracing::warn!(check_id = %check.id, run_id = %run_id,
                    cost = check.compiled.cost,
                    budget = cel_profile::LEDGER_RUN_COST_BUDGET,
                    "assurance check: the run's evaluation budget is spent; skipping run");
                continue;
            }
        };
        if !value_matches_output(&value, &check.output) {
            tracing::warn!(check_id = %check.id, run_id = %run_id,
                output = %check.output, value = %value,
                "assurance check: result type does not match declared output; skipping");
            continue;
        }
        let result_id = record_result(db, tenant_id, &check, run_id, &value).await;
        if check.route_to_inbox
            && let Some(t) = &check.threshold
            && threshold_breached(t, &value)
        {
            crate::services::assurance_inbox::raise_item(
                db,
                tenant_id,
                ai_system_id,
                "check_breach",
                &t.severity,
                &format!("check_breach:{}:v{}", check.id, check.version),
                &format!("Check breached: {}", check.name),
                json!({
                    "check_id": check.id,
                    "check_version": check.version,
                    "run_id": run_id,
                    "result_id": result_id,
                    "value": value,
                }),
            )
            .await;
        }
    }
}

// ---------------------------------------------------------------------------
// Backtest (review-the-compile safety valve)
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize)]
pub struct BacktestSample {
    pub run_id: String,
    pub value: Value,
    pub breached: bool,
}

#[derive(Debug, serde::Serialize)]
pub struct BacktestSummary {
    pub evaluated: usize,
    pub breaches: usize,
    pub errors: usize,
    /// In-scope runs past [`BACKTEST_COST_BUDGET`], not evaluated.
    pub unevaluated: usize,
    pub window_days: i32,
    /// Breaching runs first, capped at [`BACKTEST_SAMPLE_ROWS`].
    pub samples: Vec<BacktestSample>,
}

/// Evaluate a spec version against recent recorded runs. Dispatches
/// nothing; results are persisted `backtest = true` and NEVER raise inbox
/// items.
pub async fn backtest(
    db: &PgPool,
    tenant_id: &str,
    check_id: &str,
    version: i32,
    window_days: i32,
) -> Result<BacktestSummary, String> {
    // The immutable snapshot is the source of truth for a version, not the
    // live row (which may already be a later version).
    let snapshot: Option<(Value,)> = sqlx::query_as(
        "SELECT spec FROM assurance_check_versions \
          WHERE tenant_id = $1 AND check_id = $2 AND version = $3",
    )
    .bind(tenant_id)
    .bind(check_id)
    .bind(version)
    .fetch_optional(db)
    .await
    .map_err(|e| format!("version lookup failed: {e}"))?;
    let Some((spec,)) = snapshot else {
        return Err("check version not found".to_string());
    };
    if spec.get("tier").and_then(|t| t.as_str()) != Some("deterministic") {
        return Err("backtest is only defined for deterministic checks".to_string());
    }
    let expression = spec
        .get("evaluator")
        .and_then(|e| e.get("expression"))
        .and_then(|e| e.as_str())
        .ok_or_else(|| "spec has no expression".to_string())?;
    let compiled = compile_expression(expression)
        .map_err(|errors| format!("expression no longer compiles: {}", errors.join("; ")))?;
    let scope = spec.get("scope").cloned().unwrap_or_else(|| json!({}));
    let systems = scope_systems(&scope);
    let threshold = parse_value_threshold(spec.get("threshold"));
    let output = spec
        .get("output")
        .and_then(|o| o.as_str())
        .unwrap_or("boolean")
        .to_string();
    let spec_hash: String = sqlx::query_scalar(
        "SELECT spec_hash FROM assurance_check_versions \
          WHERE tenant_id = $1 AND check_id = $2 AND version = $3",
    )
    .bind(tenant_id)
    .bind(check_id)
    .bind(version)
    .fetch_one(db)
    .await
    .map_err(|e| format!("spec hash lookup failed: {e}"))?;

    let rows = run_ledger::load_run_facts_window(db, tenant_id, window_days, BACKTEST_MAX_RUNS)
        .await
        .map_err(|e| format!("run window load failed: {e}"))?;

    // In scope, in the window's order: evaluated on the blocking pool while
    // the backtest's budget pays for each run.
    let in_scope: Vec<_> = rows
        .into_iter()
        .filter(|row| {
            systems.is_empty()
                || row
                    .ai_system_id
                    .as_deref()
                    .is_some_and(|sys| systems.iter().any(|s| s == sys))
        })
        .collect();
    let in_scope_count = in_scope.len();
    let values = tokio::task::spawn_blocking(move || {
        let mut spent = 0u64;
        let charge = compiled
            .cost
            .saturating_add(cel_profile::LEDGER_EVAL_OVERHEAD);
        let mut values = Vec::new();
        for row in in_scope {
            if spent.saturating_add(charge) > BACKTEST_COST_BUDGET {
                break;
            }
            spent += charge;
            values.push((row.id.clone(), evaluate(&compiled, &row.to_facts())));
        }
        values
    })
    .await
    .map_err(|e| format!("backtest evaluation did not finish: {e}"))?;
    let unevaluated = in_scope_count - values.len();

    let mut evaluated = 0usize;
    let mut breaches = 0usize;
    let mut errors = 0usize;
    let mut breached_samples: Vec<BacktestSample> = Vec::new();
    let mut clean_samples: Vec<BacktestSample> = Vec::new();

    for (run_id, result) in values {
        let value = match result {
            Ok(v) if value_matches_output(&v, &output) => v,
            Ok(_) | Err(_) => {
                errors += 1;
                continue;
            }
        };
        evaluated += 1;
        let breached = threshold
            .as_ref()
            .is_some_and(|t| threshold_breached(t, &value));
        if breached {
            breaches += 1;
            if breached_samples.len() < BACKTEST_SAMPLE_ROWS {
                breached_samples.push(BacktestSample {
                    run_id: run_id.clone(),
                    value,
                    breached,
                });
            }
        } else if clean_samples.len() < BACKTEST_SAMPLE_ROWS {
            clean_samples.push(BacktestSample {
                run_id,
                value,
                breached,
            });
        }
    }

    // Breaching runs first; fill the remainder with clean ones.
    let mut samples = breached_samples;
    for s in clean_samples {
        if samples.len() >= BACKTEST_SAMPLE_ROWS {
            break;
        }
        samples.push(s);
    }

    // Persist the sample rows for evidence drill-in, replacing any prior
    // backtest of this version. Marked `backtest`, so they can never trip
    // the live unique key nor any threshold machinery.
    let _ = sqlx::query(
        "DELETE FROM assurance_check_results \
          WHERE check_id = $1 AND check_version = $2 AND backtest",
    )
    .bind(check_id)
    .bind(version)
    .execute(db)
    .await;
    for s in &samples {
        let _ = sqlx::query(
            "INSERT INTO assurance_check_results \
                (id, tenant_id, check_id, check_version, run_id, value, \
                 evidence, evaluator_fingerprint, backtest, evaluated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, NOW())",
        )
        .bind(format!("ckr-{}", Ulid::new()))
        .bind(tenant_id)
        .bind(check_id)
        .bind(version)
        .bind(&s.run_id)
        .bind(json!({ "value": s.value }))
        .bind(json!({ "run_id": s.run_id, "backtest": true }))
        .bind(&spec_hash)
        .execute(db)
        .await;
    }

    Ok(BacktestSummary {
        evaluated,
        breaches,
        errors,
        unevaluated,
        window_days,
        samples,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::run_ledger::{RUN_FACT_KEYS, sample_run_facts};

    #[test]
    fn sample_facts_match_the_pinned_contract() {
        let facts = sample_run_facts();
        let obj = facts.as_object().unwrap();
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys, RUN_FACT_KEYS,
            "sample facts drifted from RUN_FACT_KEYS"
        );
    }

    #[test]
    fn a_check_on_the_declared_release_compiles_and_evaluates() {
        // The release facts are tier-A vocabulary: the compile gate admits
        // them and they evaluate against a run's facts.
        let program = compile_expression(
            "run.agent_impl_version != \"1.0.0\" || run.agent_impl_trust != \"declared\" \
             || run.agent_impl_name == \"\" || run.agent_impl_build != \"\" \
             || size(run.implementation_fingerprints) != 0",
        )
        .expect("release facts compile");
        assert_eq!(
            evaluate(&program, &sample_run_facts()).unwrap(),
            serde_json::json!(false)
        );
        let mut facts = sample_run_facts();
        facts["agent_impl_version"] = serde_json::json!("1.4.2");
        assert_eq!(evaluate(&program, &facts).unwrap(), serde_json::json!(true));
    }

    #[test]
    fn compiles_customer_sentences() {
        // Each of these is a documented example — the suite doubles as the
        // docs example set.
        for expr in [
            // "Flag runs that were blocked by a guardrail"
            "run.guardrail_block_count > 0",
            // "Flag any run that exceeded 3 delegation hops"
            "run.max_delegation_depth > 3",
            // "Flag expensive runs outside production systems"
            "run.total_cost_usd > 5.0 && run.system_kind != \"integration\"",
            // "Flag runs that used a model outside the approved set"
            "!run.models.all(m, m.startsWith(\"approved-\"))",
            // "Flag failed runs with tool errors"
            "run.terminal_state == \"errored\" && run.tool_error_count > 0",
            // The Admin Console's function examples (`src/lib/runFacts.ts`),
            // within the bounded profile's cost cap.
            "size(run.models) > 1",
            "\"gpt-5.2\" in run.models",
            "run.models.exists(m, m.startsWith(\"claude\"))",
            "run.rag_collections.all(c, c.startsWith(\"public-\"))",
            "run.models.exists_one(m, m == \"gpt-5.2\")",
            "size(run.models.filter(m, m.contains(\"mini\"))) > 0",
            "run.models.map(m, m.size())",
            "run.agent_impl_version.matches(\"^1\\\\.\")",
            "has(run.models)",
            "double(run.error_count) / double(run.action_count)",
        ] {
            compile_expression(expr).unwrap_or_else(|e| panic!("'{expr}' should compile: {e:?}"));
        }
    }

    fn check(id: &str, expression: &str) -> Arc<CompiledCheck> {
        Arc::new(CompiledCheck {
            id: id.into(),
            name: id.into(),
            version: 1,
            spec_hash: String::new(),
            output: OUTPUT_BOOLEAN.into(),
            route_to_inbox: false,
            scope_systems: Vec::new(),
            threshold: None,
            compiled: compile_expression(expression).unwrap(),
        })
    }

    /// The checks of one run share its budget: they are evaluated in order
    /// while the next fits, the rest give no result; a fact larger than the
    /// profile presents fails only the checks that read it.
    #[test]
    fn the_checks_of_a_run_share_its_budget() {
        // About a quarter of the run's budget each.
        let costly = "run.tools.exists(t, t in run.models || t == \"x\")";
        let cost = compile_expression(costly).unwrap().cost;
        assert!(cost > cel_profile::LEDGER_RUN_COST_BUDGET / 16, "{cost}");
        let fits = (cel_profile::LEDGER_RUN_COST_BUDGET
            / (cost + cel_profile::LEDGER_EVAL_OVERHEAD)) as usize;
        let mut checks: Vec<_> = (0..fits + 2)
            .map(|i| check(&format!("ck-{i:02}"), costly))
            .collect();
        checks.push(check("ck-cheap", "run.llm_call_count > 0"));
        let mut facts = sample_run_facts();
        let out = evaluate_checks(checks, &facts);
        let over: Vec<_> = out
            .iter()
            .filter(|(_, o)| *o == CheckOutcome::OverBudget)
            .map(|(c, _)| c.id.as_str())
            .collect();
        assert_eq!(over.len(), 2, "{over:?}");
        assert!(
            out[..fits]
                .iter()
                .all(|(_, o)| *o == CheckOutcome::Value(json!(false)))
        );
        // What is left still pays for a cheap check.
        assert_eq!(out.last().unwrap().1, CheckOutcome::Value(json!(true)));

        facts["tools"] = json!(
            (0..=cel_profile::LEDGER_MAX_RANGE)
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
        );
        let out = evaluate_checks(
            vec![
                check("ck-tools", "size(run.tools) > 0"),
                check("ck-llm", "run.llm_call_count > 0"),
            ],
            &facts,
        );
        assert!(
            matches!(&out[0].1, CheckOutcome::Failed(e) if e.contains("tools")),
            "{:?}",
            out[0].1
        );
        assert_eq!(out[1].1, CheckOutcome::Value(json!(true)));
    }

    #[test]
    fn profile_refuses_unknown_variables_and_functions() {
        let err = compile_expression("request.model == \"gpt\"").unwrap_err();
        assert!(err[0].contains("unknown variable 'request'"), "{err:?}");

        let err = compile_expression("uuid() == \"x\"").unwrap_err();
        assert!(
            err.iter()
                .any(|e| e.contains("outside the bounded profile")),
            "{err:?}"
        );
    }

    #[test]
    fn profile_refuses_oversized_source() {
        let big = format!("run.action_count > 0 {}", " ".repeat(MAX_EXPRESSION_BYTES));
        let err = compile_expression(&big).unwrap_err();
        assert!(err[0].contains("caps source"), "{err:?}");
    }

    #[test]
    fn evaluates_against_sample_facts() {
        let p = compile_expression("run.turn_count >= 2 && run.contract_present").unwrap();
        let v = evaluate(&p, &sample_run_facts()).unwrap();
        assert_eq!(v, Value::Bool(true));

        let p = compile_expression("run.tool_call_count").unwrap();
        let v = evaluate(&p, &sample_run_facts()).unwrap();
        assert_eq!(v, json!(3));

        let p = compile_expression("run.models.exists(m, m == \"sample-model\")").unwrap();
        assert_eq!(
            evaluate(&p, &sample_run_facts()).unwrap(),
            Value::Bool(true)
        );
    }

    #[test]
    fn unknown_fields_are_reported() {
        let unknown = unknown_fact_fields(
            "run.total_cost_usd > 1.0 && run.no_such_thing == 2 && run.turn_count > 0",
        );
        assert_eq!(unknown, vec!["no_such_thing".to_string()]);
    }

    #[test]
    fn output_typing_is_enforced() {
        assert!(value_matches_output(&json!(true), OUTPUT_BOOLEAN));
        assert!(!value_matches_output(&json!(3), OUTPUT_BOOLEAN));
        assert!(value_matches_output(&json!(3), OUTPUT_COUNT));
        assert!(value_matches_output(&json!(0.5), OUTPUT_SCORE));
        assert!(!value_matches_output(&json!(1.5), OUTPUT_SCORE));
        assert!(value_matches_output(&json!("label"), OUTPUT_CLASSIFICATION));
    }

    #[test]
    fn thresholds_compare_values() {
        let t = parse_value_threshold(Some(&json!({
            "kind": "value", "op": "eq", "value": true, "severity": "critical"
        })))
        .unwrap();
        assert!(threshold_breached(&t, &json!(true)));
        assert!(!threshold_breached(&t, &json!(false)));

        let t = parse_value_threshold(Some(&json!({
            "kind": "value", "op": "gt", "value": 0.7, "severity": "warning"
        })))
        .unwrap();
        assert!(threshold_breached(&t, &json!(0.9)));
        assert!(!threshold_breached(&t, &json!(0.7)));

        // rate_over is the CP scheduler's job, never evaluated per run.
        assert!(
            parse_value_threshold(Some(&json!({
                "kind": "rate_over", "window_hours": 24, "op": "gt",
                "value": 0.05, "severity": "critical"
            })))
            .is_none()
        );
    }

    #[test]
    fn non_boolean_results_stay_typed() {
        // A classification expression: string result.
        let p =
            compile_expression("run.total_cost_usd > 1.0 ? \"expensive\" : \"normal\"").unwrap();
        let v = evaluate(&p, &sample_run_facts()).unwrap();
        assert_eq!(v, json!("normal"));
        assert!(value_matches_output(&v, OUTPUT_CLASSIFICATION));
    }
}
