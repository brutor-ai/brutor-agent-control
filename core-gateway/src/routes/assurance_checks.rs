// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Continuous Assurance Checks — the control plane's evaluator surface.
//!
//! Called by the **control plane** over the internal `BRUTOR_GATEWAY_INTERNAL_URL`
//! path (service key + `X-Tenant-ID`), the same way the admin API already
//! reaches model health checks and audit-chain verification. The CEL
//! engine lives here and only here — author-time validation and runtime
//! evaluation share one implementation, so a spec the CP accepted can
//! never behave differently at the ledger.
//!
//! The operations:
//!
//! * `POST /checks/compile` — parse + profile-check an expression, then
//!   sample-evaluate it against synthetic run facts so the author sees a
//!   verdict and a result type immediately.
//! * `POST /checks/backtest` — evaluate a published spec version against the
//!   last N days of recorded runs. Dispatches nothing, raises nothing; the
//!   returned counts + samples are the "what would this have flagged"
//!   evidence an operator reviews before enabling.
//! * `POST /conditions/compile` — compile a run policy's condition (a rule
//!   condition, or a matcher's event condition) under its profile: the
//!   codes, what it reads, its cost, and two sample evaluations. Stateless:
//!   the control plane sends everything the check needs.
//! * `GET /conditions/schema` — the run-policy profiles' variables, members,
//!   functions and limits, for the editor's help and autocomplete.

use crate::services::json_body::JsonBody;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::middleware::tenant::TenantContext;
use crate::routes::assurance_auth::authorised_tenant;
use crate::services::SharedState;
use crate::services::assurance_checks::{
    self, BACKTEST_MAX_RUNS, compile_expression, evaluate, unknown_fact_fields,
    value_matches_output,
};
use crate::services::cel_profile;
use crate::services::tenant_limits;

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/checks/compile", post(compile))
        .route("/checks/backtest", post(backtest))
        .route("/conditions/compile", post(compile_condition))
        .route("/conditions/schema", get(condition_schema))
}

#[derive(Deserialize)]
struct CompileRequest {
    expression: String,
    #[serde(default)]
    output: Option<String>,
}

/// `POST /v1/assurance/checks/compile`
async fn compile(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    tenant: Option<axum::Extension<TenantContext>>,
    JsonBody(req): JsonBody<CompileRequest>,
) -> Response {
    if let Err(resp) = authorised_tenant(&state, &headers, tenant.as_ref(), &caller.0).await {
        return resp.into();
    }
    let program = match compile_expression(&req.expression) {
        Ok(p) => p,
        Err(errors) => {
            return Json(json!({ "ok": false, "errors": errors })).into_response();
        }
    };
    let mut errors: Vec<String> = unknown_fact_fields(&req.expression)
        .into_iter()
        .map(|f| format!("unknown run fact '{f}' — not in the pinned context schema"))
        .collect();

    // Sample evaluation: the author sees a verdict immediately, and the
    // declared output type is checked against a real result rather than
    // guessed statically (CEL is untyped until evaluated).
    let sample = match evaluate(&program, &crate::services::run_ledger::sample_run_facts()) {
        Ok(v) => {
            if let Some(output) = req.output.as_deref()
                && !value_matches_output(&v, output)
            {
                errors.push(format!(
                    "expression produced {v} which is not a valid '{output}' result"
                ));
            }
            Some(v)
        }
        Err(e) => {
            errors.push(format!("sample evaluation failed: {e}"));
            None
        }
    };

    Json(json!({
        "ok": errors.is_empty(),
        "errors": errors,
        "sample_value": sample,
        "cost": program.cost,
        "max_cost": cel_profile::LEDGER_MAX_COST,
        "context_version": crate::services::run_ledger::RUN_FACTS_VERSION,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct BacktestRequest {
    check_id: String,
    version: i32,
    #[serde(default = "default_window_days")]
    window_days: i32,
}

fn default_window_days() -> i32 {
    7
}

/// `POST /v1/assurance/checks/backtest`
/// Backtests scan up to `BACKTEST_MAX_RUNS` rows each; a handful running
/// at once is a full-table read storm on `ai_system_runs`. Cap the
/// concurrency per process and answer 429 rather than queue.
const MAX_CONCURRENT_BACKTESTS: usize = 2;

fn backtest_slots() -> &'static tokio::sync::Semaphore {
    static SLOTS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    SLOTS.get_or_init(|| tokio::sync::Semaphore::new(MAX_CONCURRENT_BACKTESTS))
}

async fn backtest(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    tenant: Option<axum::Extension<TenantContext>>,
    JsonBody(req): JsonBody<BacktestRequest>,
) -> Response {
    let tenant_id = match authorised_tenant(&state, &headers, tenant.as_ref(), &caller.0).await {
        Ok(t) => t,
        Err(resp) => return resp.into(),
    };
    let _share = match tenant_limits::backtest_share(&state, &tenant_id).await {
        Ok(share) => share,
        Err(answer) => return answer.into(),
    };
    let Ok(_slot) = backtest_slots().try_acquire() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(axum::http::header::RETRY_AFTER, "5")],
            Json(json!({
                "ok": false,
                "error": format!("{MAX_CONCURRENT_BACKTESTS} backtests are already running; retry shortly")
            })),
        )
            .into_response();
    };
    let window_days = req.window_days.clamp(1, 90);
    match assurance_checks::backtest(
        &state.db,
        &tenant_id,
        &req.check_id,
        req.version,
        window_days,
    )
    .await
    {
        Ok(summary) => Json(json!({
            "ok": true,
            "evaluated": summary.evaluated,
            "breaches": summary.breaches,
            "errors": summary.errors,
            "unevaluated": summary.unevaluated,
            "window_days": summary.window_days,
            "max_runs": BACKTEST_MAX_RUNS,
            "samples": summary.samples,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Run-policy conditions
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ConditionCompileRequest {
    profile: String,
    expression: String,
    /// The surface of the actions the rule applies to (informational: every
    /// surface carries `action.args`).
    #[serde(default)]
    #[allow(dead_code)]
    applies_to_surface: Option<String>,
    #[serde(default)]
    matcher: Option<cel_profile::Matcher>,
    #[serde(default)]
    facts: Option<Vec<cel_profile::FactDecl>>,
    #[serde(default)]
    sensitive_args: Vec<String>,
    #[serde(default)]
    arg_schema: Option<serde_json::Value>,
}

fn sample_json(r: &Result<bool, cel_profile::EvalError>) -> serde_json::Value {
    match r {
        Ok(b) => json!(b),
        Err(_) => serde_json::Value::Null,
    }
}

/// The compile of one condition: `{ok, errors, warnings, references, …}`.
/// A bad expression is a 200 with `ok: false`; only a malformed request is
/// a 4xx.
pub fn condition_compile_response(
    profile: &'static cel_profile::Profile,
    expression: &str,
    input: &cel_profile::CompileInput<'_>,
    facts: &[cel_profile::FactDecl],
    arg_schema: Option<&serde_json::Value>,
) -> serde_json::Value {
    let compiled = match cel_profile::compile_with(profile, expression, input) {
        Ok(c) => c,
        Err(errors) => {
            return json!({
                "ok": false,
                "errors": errors,
                "warnings": [],
                "references": null,
                "samples": null,
                "source_sha256": cel_profile::source_sha256(expression),
                "profile": profile.name,
                "profile_version": profile.version,
            });
        }
    };
    let mut errors: Vec<cel_profile::ProfileError> = Vec::new();
    let mut warnings: Vec<serde_json::Value> = Vec::new();
    if let Some(schema) = arg_schema {
        for p in &compiled.refs.arg_paths {
            if cel_profile::schema_type_at(schema, p).is_none() {
                warnings.push(json!({
                    "code": "condition_argument_not_in_schema",
                    "message": format!("the tool's input schema declares no argument {p}"),
                }));
            }
        }
    }
    let samples = cel_profile::samples(&compiled, facts, arg_schema);
    if let Err(cel_profile::EvalError::NotBoolean(t)) = &samples.present {
        errors.push(cel_profile::ProfileError {
            code: "condition_not_boolean",
            message: format!("the condition gives a {t}, not a boolean"),
        });
    }
    if samples.absent.is_err() && !compiled.refs.variables.is_empty() {
        warnings.push(json!({
            "code": "condition_errors_when_absent",
            "message": "the condition errors when an argument, input or fact it reads is \
                        missing, and then resolves restrictively; guard it with has(…)",
        }));
    }
    if let Some(value) = cel_profile::constant_value(&compiled) {
        warnings.push(json!({
            "code": "condition_constant",
            "reason": if value { "always_true" } else { "always_false" },
            "message": format!("the condition reads nothing and is always {value}"),
        }));
    }
    let per_matcher = compiled.evaluations_per_matcher();
    let at_limits = compiled.evaluations_at_the_limits();
    if input.matcher.is_some() && at_limits < cel_profile::MIN_EVENT_CONDITION_EVALS {
        warnings.push(json!({
            "code": "condition_costly",
            "message": format!(
                "the condition is evaluated over at most {per_matcher} candidate events per \
                 decision, and {at_limits} when every rule of the AI System with an event \
                 condition takes part; older candidates resolve restrictively"
            ),
        }));
    }
    json!({
        "ok": errors.is_empty(),
        "errors": errors,
        "warnings": warnings,
        "references": compiled.refs,
        "samples": {
            "present": sample_json(&samples.present),
            "absent": sample_json(&samples.absent),
        },
        "cost": compiled.cost,
        "evaluations_per_matcher": input.matcher.map(|_| per_matcher),
        "evaluations_at_the_limits": input.matcher.map(|_| at_limits),
        "source_sha256": compiled.source_sha256,
        "profile": profile.name,
        "profile_version": profile.version,
    })
}

/// `POST /v1/assurance/conditions/compile`
async fn compile_condition(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    tenant: Option<axum::Extension<TenantContext>>,
    JsonBody(req): JsonBody<ConditionCompileRequest>,
) -> Response {
    if let Err(resp) = authorised_tenant(&state, &headers, tenant.as_ref(), &caller.0).await {
        return resp.into();
    }
    let Some(profile) = cel_profile::run_policy_profile(&req.profile) else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "ok": false,
                "error": "profile must be run_policy_rule or run_policy_event",
            })),
        )
            .into_response();
    };
    let event = profile.name == cel_profile::RUN_POLICY_EVENT.name;
    if event != req.matcher.is_some() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "ok": false,
                "error": "an event condition names its matcher (role and timing); a rule \
                          condition names none",
            })),
        )
            .into_response();
    }
    let facts = req.facts.clone().unwrap_or_default();
    let input = cel_profile::CompileInput {
        matcher: req.matcher,
        facts: req.facts.as_deref(),
        sensitive_args: &req.sensitive_args,
    };
    Json(condition_compile_response(
        profile,
        &req.expression,
        &input,
        &facts,
        req.arg_schema.as_ref(),
    ))
    .into_response()
}

/// `GET /v1/assurance/conditions/schema`
async fn condition_schema(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    tenant: Option<axum::Extension<TenantContext>>,
) -> Response {
    if let Err(resp) = authorised_tenant(&state, &headers, tenant.as_ref(), &caller.0).await {
        return resp.into();
    }
    Json(cel_profile::schema()).into_response()
}
