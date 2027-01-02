// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Run-policy assurance — the control plane's backtest and proposal surface.
//!
//! Internal routes (service key + `X-Tenant-ID`, as the rest of the
//! `/v1/assurance` nest):
//!
//! * `POST /run-policies/backtest-jobs` — start a backtest of a candidate
//!   run policy over the AI System's runs of the last 1 to 30 days: `202`
//!   the queued job. `429` with `Retry-After: 5` while the tenant holds 4
//!   queued or running jobs, or this process 16.
//! * `GET /run-policies/backtest-jobs/{job_id}` — the job: its state, its
//!   progress and, once it succeeded, its result.
//! * `GET /run-policies/backtest-jobs/{job_id}/samples?after=&limit=` —
//!   one page of every step the candidate would have refused; `409` until
//!   the job succeeded.
//! * `DELETE /run-policies/backtest-jobs/{job_id}` — cancel a queued or
//!   running job; a finished one is returned as it is.
//! * `POST /run-policies/propose` — drafts from the observed baseline, each
//!   with its backtest (synchronous; nothing is saved).
//!
//! A job of another tenant, or an unknown id, is `404
//! backtest_job_not_found`. Nothing here is persisted in Postgres.

use crate::services::err_response::ErrResponse;
use std::collections::HashMap;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::middleware::tenant::TenantContext;
use crate::routes::assurance_auth::authorised_tenant;
use crate::services::SharedState;
use crate::services::run_facts;
use crate::services::run_policy::backtest::{
    self, BACKTEST_MAX_WINDOW_DAYS, BACKTEST_MIN_WINDOW_DAYS, BACKTEST_START_RETRY_AFTER_SECS,
    JobSpec, JobStore, SAMPLES_PAGE_DEFAULT, SAMPLES_PAGE_MAX, StartRefused, codes,
};
use crate::services::run_policy::propose::{self, ProposeError};
use crate::services::tenant_limits::{self, Shares};
use crate::services::url_params::{Path, Query};

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/run-policies/backtest-jobs", post(start))
        .route(
            "/run-policies/backtest-jobs/{job_id}",
            get(read).delete(cancel),
        )
        .route("/run-policies/backtest-jobs/{job_id}/samples", get(samples))
        .route("/run-policies/propose", post(propose_route))
}

fn coded(status: StatusCode, detail: Value) -> Response {
    (status, Json(json!({ "detail": detail }))).into_response()
}

fn code(status: StatusCode, c: &str) -> Response {
    coded(status, json!({ "code": c }))
}

fn busy() -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(
            axum::http::header::RETRY_AFTER,
            BACKTEST_START_RETRY_AFTER_SECS.to_string(),
        )],
        Json(json!({"detail": {"code": "backtest_busy"}})),
    )
        .into_response()
}

fn unavailable(c: &str, what: &str, e: &dyn std::fmt::Display) -> Response {
    tracing::warn!(error = %e, "run-policy assurance: {what}");
    code(StatusCode::SERVICE_UNAVAILABLE, c)
}

fn store(state: &SharedState) -> Option<JobStore> {
    state.redis.clone().map(JobStore::new)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartRequest {
    ai_system_id: String,
    #[serde(default)]
    policy_id: Option<String>,
    definition: Value,
    window_days: i64,
}

/// `POST /v1/assurance/run-policies/backtest-jobs`
async fn start(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    tenant: Option<axum::Extension<TenantContext>>,
    Json(body): Json<Value>,
) -> Response {
    let tenant_id = match authorised_tenant(&state, &headers, tenant.as_ref(), &caller.0).await {
        Ok(t) => t,
        Err(resp) => return resp.into(),
    };
    let Ok(req) = serde_json::from_value::<StartRequest>(body) else {
        return code(StatusCode::UNPROCESSABLE_ENTITY, "backtest_request_invalid");
    };
    if !(BACKTEST_MIN_WINDOW_DAYS..=BACKTEST_MAX_WINDOW_DAYS).contains(&req.window_days) {
        return coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"code": codes::WINDOW, "min": BACKTEST_MIN_WINDOW_DAYS,
                "max": BACKTEST_MAX_WINDOW_DAYS}),
        );
    }
    if req.ai_system_id.is_empty() || req.ai_system_id.len() > 255 {
        return code(StatusCode::UNPROCESSABLE_ENTITY, "backtest_request_invalid");
    }
    let Some(store) = store(&state) else {
        return code(StatusCode::SERVICE_UNAVAILABLE, codes::UNAVAILABLE);
    };
    let keys = match run_facts::facts_keys(&state.encryption, &tenant_id) {
        Ok(k) => k,
        Err(e) => return unavailable(codes::UNAVAILABLE, "the fact keys cannot be read", &e),
    };
    let (extractors, cards) = match backtest::system_terms(
        &state.db,
        &tenant_id,
        &req.ai_system_id,
        state.run_provenances.as_slice(),
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            return unavailable(codes::UNAVAILABLE, "the system's terms cannot be read", &e);
        }
    };
    let candidate = match backtest::candidate(
        &req.definition,
        &extractors,
        state.run_provenances.as_slice(),
        &req.ai_system_id,
        &keys,
        &cards,
    ) {
        Ok(c) => c,
        Err(detail) => return coded(StatusCode::UNPROCESSABLE_ENTITY, detail),
    };
    if req.policy_id.as_deref().is_some_and(|p| p != candidate.id) {
        return code(StatusCode::UNPROCESSABLE_ENTITY, codes::POLICY_ID);
    }
    let spec = JobSpec {
        tenant_id,
        job_id: backtest::new_job_id(),
        ai_system_id: req.ai_system_id,
        window_days: req.window_days,
        candidate,
        keys,
        encryption: state.encryption.clone(),
    };
    match backtest::start_job(&store, &state.db, spec, Shares::of(&state)).await {
        Ok(job) => (StatusCode::ACCEPTED, Json(job)).into_response(),
        Err(StartRefused::Busy) => busy(),
        Err(StartRefused::Redis(e)) => unavailable(codes::UNAVAILABLE, "the job store", &e),
    }
}

/// The job store for `job_id`: an id that is not a job's is not found.
fn job_store(state: &SharedState, job_id: &str) -> Result<JobStore, ErrResponse> {
    if !backtest::job_id_ok(job_id) {
        return Err(code(StatusCode::NOT_FOUND, codes::NOT_FOUND).into());
    }
    store(state)
        .ok_or_else(|| code(StatusCode::SERVICE_UNAVAILABLE, codes::UNAVAILABLE))
        .map_err(Into::into)
}

/// `GET /v1/assurance/run-policies/backtest-jobs/{job_id}`
async fn read(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    tenant: Option<axum::Extension<TenantContext>>,
    Path(job_id): Path<String>,
) -> Response {
    let tenant_id = match authorised_tenant(&state, &headers, tenant.as_ref(), &caller.0).await {
        Ok(t) => t,
        Err(r) => return r.into(),
    };
    let store = match job_store(&state, &job_id) {
        Ok(s) => s,
        Err(r) => return r.into(),
    };
    match store.get(&tenant_id, &job_id).await {
        Ok(Some(job)) => Json(job).into_response(),
        Ok(None) => code(StatusCode::NOT_FOUND, codes::NOT_FOUND),
        Err(e) => unavailable(codes::UNAVAILABLE, "the job store", &e),
    }
}

/// `DELETE /v1/assurance/run-policies/backtest-jobs/{job_id}`
async fn cancel(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    tenant: Option<axum::Extension<TenantContext>>,
    Path(job_id): Path<String>,
) -> Response {
    let tenant_id = match authorised_tenant(&state, &headers, tenant.as_ref(), &caller.0).await {
        Ok(t) => t,
        Err(r) => return r.into(),
    };
    let store = match job_store(&state, &job_id) {
        Ok(s) => s,
        Err(r) => return r.into(),
    };
    match store.cancel(&tenant_id, &job_id).await {
        Ok(Some(job)) => Json(job).into_response(),
        Ok(None) => code(StatusCode::NOT_FOUND, codes::NOT_FOUND),
        Err(e) => unavailable(codes::UNAVAILABLE, "the job store", &e),
    }
}

/// `GET /v1/assurance/run-policies/backtest-jobs/{job_id}/samples`
async fn samples(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    tenant: Option<axum::Extension<TenantContext>>,
    Path(job_id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let tenant_id = match authorised_tenant(&state, &headers, tenant.as_ref(), &caller.0).await {
        Ok(t) => t,
        Err(r) => return r.into(),
    };
    let store = match job_store(&state, &job_id) {
        Ok(s) => s,
        Err(r) => return r.into(),
    };
    let limit = match q.get("limit") {
        None => SAMPLES_PAGE_DEFAULT,
        Some(l) => match l.parse::<usize>() {
            Ok(n) if (1..=SAMPLES_PAGE_MAX).contains(&n) => n,
            _ => {
                return coded(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    json!({"code": "backtest_limit_invalid", "min": 1, "max": SAMPLES_PAGE_MAX}),
                );
            }
        },
    };
    let offset = match q.get("after") {
        None => 0,
        Some(c) => match backtest::cursor_offset(&job_id, c) {
            Some(o) => o,
            None => return code(StatusCode::UNPROCESSABLE_ENTITY, codes::CURSOR),
        },
    };
    let job = match store.get(&tenant_id, &job_id).await {
        Ok(Some(job)) => job,
        Ok(None) => return code(StatusCode::NOT_FOUND, codes::NOT_FOUND),
        Err(e) => return unavailable(codes::UNAVAILABLE, "the job store", &e),
    };
    if job["state"] != backtest::state::SUCCEEDED {
        return code(StatusCode::CONFLICT, codes::NOT_FINISHED);
    }
    match store.samples(&tenant_id, &job_id, offset, limit).await {
        Ok((page, total)) => {
            let end = offset + page.len() as u64;
            let next = (end < total).then(|| backtest::cursor(&job_id, end));
            Json(json!({"samples": page, "next": next, "total": total})).into_response()
        }
        Err(e) => unavailable(codes::UNAVAILABLE, "the job store", &e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposeRequest {
    ai_system_id: String,
    metric_key: String,
    #[serde(default = "default_window")]
    window_days: i64,
    #[serde(default = "default_margin")]
    margin: f64,
    /// The skill a `skill_allowed_tools` draft is made from.
    #[serde(default)]
    skill_id: Option<String>,
}

fn default_window() -> i64 {
    propose::PROPOSE_DEFAULT_WINDOW_DAYS
}

fn default_margin() -> f64 {
    propose::PROPOSE_DEFAULT_MARGIN
}

/// `POST /v1/assurance/run-policies/propose`
async fn propose_route(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    tenant: Option<axum::Extension<TenantContext>>,
    Json(body): Json<Value>,
) -> Response {
    let tenant_id = match authorised_tenant(&state, &headers, tenant.as_ref(), &caller.0).await {
        Ok(t) => t,
        Err(resp) => return resp.into(),
    };
    let Ok(req) = serde_json::from_value::<ProposeRequest>(body) else {
        return code(StatusCode::UNPROCESSABLE_ENTITY, "propose_request_invalid");
    };
    if let Err(detail) = propose::check_request(&req.metric_key, req.window_days, req.margin) {
        return coded(StatusCode::UNPROCESSABLE_ENTITY, detail);
    }
    // A skill's `allowed-tools` draft reads the skill, never a run.
    if propose::Metric::parse(&req.metric_key) == Some(propose::Metric::SkillAllowedTools) {
        let Some(skill_id) = req.skill_id.as_deref() else {
            return code(
                StatusCode::UNPROCESSABLE_ENTITY,
                propose::codes::SKILL_REQUIRED,
            );
        };
        return match propose::skill_draft(&state, &tenant_id, skill_id).await {
            Ok(answer) => Json(answer).into_response(),
            Err(ProposeError::Refused(detail)) => coded(StatusCode::UNPROCESSABLE_ENTITY, detail),
            Err(ProposeError::Database(e)) => {
                unavailable(propose::codes::UNAVAILABLE, "the skill cannot be read", &e)
            }
            Err(ProposeError::Draft(detail)) => {
                tracing::error!(%detail, "a proposed draft does not validate");
                code(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    propose::codes::UNAVAILABLE,
                )
            }
        };
    }
    let _share = match tenant_limits::backtest_share(&state, &tenant_id).await {
        Ok(share) => share,
        Err(answer) => return answer.into(),
    };
    // The proposer backtests on the backtests' own slots.
    let Ok(_slot) = backtest::slots().runs.clone().try_acquire_owned() else {
        return busy();
    };
    let keys = match run_facts::facts_keys(&state.encryption, &tenant_id) {
        Ok(k) => k,
        Err(e) => {
            return unavailable(
                propose::codes::UNAVAILABLE,
                "the fact keys cannot be read",
                &e,
            );
        }
    };
    match propose::propose(
        &state,
        &tenant_id,
        &req.ai_system_id,
        &req.metric_key,
        req.window_days,
        req.margin,
        &keys,
    )
    .await
    {
        Ok(answer) => Json(answer).into_response(),
        Err(ProposeError::Refused(detail)) => coded(StatusCode::UNPROCESSABLE_ENTITY, detail),
        Err(ProposeError::Database(e)) => {
            unavailable(propose::codes::UNAVAILABLE, "the runs cannot be read", &e)
        }
        Err(ProposeError::Draft(detail)) => {
            tracing::error!(%detail, "a proposed draft does not validate");
            code(
                StatusCode::INTERNAL_SERVER_ERROR,
                propose::codes::UNAVAILABLE,
            )
        }
    }
}
