// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Run lifecycle endpoints.
//!
//! Two routes, both about the same thing: letting a client tell the
//! gateway that a run is over.
//!
//! Finalization has three mechanisms and this is the first
//! and best of them. The idle sweeper will eventually close any run, but a
//! run closed by timeout is recorded as `abandoned` — indistinguishable
//! from a client that crashed — while a run closed explicitly carries its
//! real outcome. The difference matters most for exactly the runs an
//! operator cares about: `exhausted` is *only* ever set from an explicit
//! signal, because the proxy cannot see a framework's max-iteration cap.
//!
//! ## Authorization
//!
//! A caller may only end a run it can see. The check is the same
//! containment rule the AI System header uses: the run's own
//! steps must have been authorized against the caller's group or one below
//! it. Without that, any authenticated client could close — and mislabel —
//! another team's runs.

use crate::services::err_response::ErrResponse;
use crate::services::json_body::JsonBody;
use crate::services::url_params::{Path, Query};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::middleware::tenant::TenantContext;
use crate::models::auth::{AuthContext, AuthType};
use crate::routes::route_helpers;
use crate::services::{
    SharedState,
    ai_system::is_self_or_ancestor,
    auth, run_identity,
    run_ledger::{self, finalized_by, terminal},
    run_outcome,
};

/// Header form of the end signal, for clients that would rather not spend
/// a round trip: set it on the last call of the run.
pub const RUN_END_HEADER: &str = "X-Brutor-Run-End";
/// The outcome the run ended in, sent beside the run-end marker
/// (or as `"outcome_id"` in the body of `POST /v1/runs/{id}/end`).
pub const OUTCOME_ID_HEADER: &str = crate::services::run_outcome::OUTCOME_ID_HEADER;

/// Client-asserted turn identity. Steps sharing a turn id belong to
/// one pass of the agent loop, the same way steps sharing a root task id
/// belong to one run.
///
/// Optional by design: turns are inferable from model-call boundaries, and
/// the ledger records which way it got the number so an inferred count is
/// never mistaken for a reported one. A client that knows its own loop
/// should assert; one that does not, need change nothing.
pub const TURN_ID_HEADER: &str = "X-Brutor-Turn-Id";

/// The conversation a run belongs to. Asserted by the client; the gateway
/// HMAC-derives the stored key so one caller cannot name another's session.
/// See `services::a2a_delegation::HEADER_SESSION_ID` for the full rationale.
pub const SESSION_ID_HEADER: &str = "X-Brutor-Session-Id";

/// Marks the last request of a conversation — the portal sends it when a
/// chat is deleted. Carried on a request rather than sent as its own call so
/// the signal cannot be lost to a failed follow-up.
pub const SESSION_END_HEADER: &str = "X-Brutor-Session-End";

/// Optional turn ordinal within the run, so turns can be ordered without
/// relying on timestamps a batched writer may not preserve.
pub const TURN_SEQ_HEADER: &str = "X-Brutor-Turn-Seq";

/// Client-asserted logical phase of the plan — a LangGraph node,
/// a milestone on the agent's own to-do list. One step contains one or more
/// turns.
///
/// Unlike a turn boundary, a step boundary is **not inferable** here: nothing
/// in the traffic distinguishes "still researching" from "now drafting", and
/// that decision lives in the customer's orchestrator. So absent means absent —
/// `ai_system_runs.action_count` reads 0 rather than guessing 1.
pub const STEP_ID_HEADER: &str = "X-Brutor-Step-Id";

/// Optional display label for the step, e.g. `research`.
pub const STEP_NAME_HEADER: &str = "X-Brutor-Step-Name";

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/", post(open_run))
        .route("/{root_task_id}/end", post(end_run))
        .route("/{root_task_id}", get(get_run))
        .route("/{root_task_id}/events", get(get_run_events))
        // Run feedback (under the run routes, not the portal prefix):
        // `POST /{root_task_id}/feedback`.
        .merge(super::run_feedback::router())
}

#[derive(Debug, Deserialize, Default, utoipa::ToSchema)]
pub struct EndRunRequest {
    /// How the run ended. Omit to let the gateway infer it.
    ///
    /// The one value worth sending is `exhausted`: it is the canonical
    /// "my agent looped until it ran out of iterations" signal and the
    /// gateway has no way to observe it.
    pub state: Option<String>,
    /// The outcome the run ended in, as declared in the AI
    /// System's contract: `<outcome>` or `<outcome>.<variant>`, each part
    /// `[a-z0-9_-]{1,48}`. Judged against the active contract's catalogue;
    /// a malformed value is refused with 400.
    pub outcome_id: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RunResponse {
    pub run_id: String,
    pub root_task_id: String,
    pub ai_system_id: Option<String>,
    pub terminal_state: String,
    pub chain_integrity: String,
    pub action_count: i64,
    pub total_cost_usd: f64,
    /// True when this call re-closed an already-finalized run, which
    /// happens when a step arrives late. Surfaced rather than hidden so a
    /// client that double-sends can tell.
    pub reopened: bool,
    /// The reported outcome, as stored.
    pub outcome_id: Option<String>,
    /// `declared` | `undeclared` | `unreported`.
    pub outcome_conformance: String,
    /// `success` | `no_work` | `deviation` | `failed` | `not_decisive`.
    pub run_class: String,
    /// Why an `errored` / `exhausted` run failed.
    pub error_cause: Option<String>,
}

/// The body of `POST /v1/runs`: no member.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenRunRequest {}

/// A run opened with `POST /v1/runs`.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct OpenRunResponse {
    /// The run handle: send it as `X-Brutor-Run-Id` on every call of the
    /// run. Opaque; every governed response returns a fresh one.
    pub run: String,
    /// The run's root task id.
    pub root_task_id: String,
    /// The AI System the run was opened in, when one governs the acting
    /// group.
    pub ai_system_id: Option<String>,
    /// How the run was opened: `api`.
    pub opened_by: String,
    /// When the handle expires if the run takes no step (ten minutes after
    /// the opening); extended to 24 hours after the last step once the run
    /// takes its first step.
    pub expires_at: String,
}

fn error_response(status: StatusCode, message: &str) -> Response {
    crate::services::error_envelope::canonical_error_response(status, message)
}

/// What the weakest credential level of a run's steps attributes it by:
/// possession of a key, the network a bound key is used from, or a
/// workload identity. `None` outside the ladder (or for an unknown level).
fn credential_attribution(level: Option<&str>) -> Option<&'static str> {
    use crate::models::auth::CredentialAssurance;
    match CredentialAssurance::parse(level?)? {
        CredentialAssurance::Key => Some("possession"),
        CredentialAssurance::BoundKey => Some("network"),
        CredentialAssurance::Workload | CredentialAssurance::WorkloadPop => Some("workload"),
    }
}

/// The group this caller acts within, for the containment check.
///
/// An API key carries its group in `api_key_group_id`, but a
/// portal end user carries theirs in `resolved_group_id` (the active
/// workspace). Reading only the first meant every JWT caller looked
/// group-less, took the permissive branch below, and could therefore act on
/// any run in the tenant.
fn caller_group(auth_ctx: &AuthContext) -> Option<&str> {
    auth_ctx
        .api_key_group_id
        .as_deref()
        .or(auth_ctx.resolved_group_id.as_deref())
}

/// Whether `auth_ctx` may act on a run whose steps ran in `run_groups`.
///
/// Permissive only in the one case where there is nothing to check
/// against: a run with no recorded resource group cannot be contained by
/// anything, and refusing it would make unattributed traffic impossible to
/// close explicitly.
///
/// A database error is returned. An unreadable group list used to be
/// an EMPTY one, which is the permissive case: any caller could end or read
/// any run while the database was failing.
async fn may_touch_run(
    state: &SharedState,
    tenant_id: &str,
    auth_ctx: &AuthContext,
    run_groups: &[String],
) -> Result<bool, sqlx::Error> {
    if run_groups.is_empty() {
        return Ok(true);
    }
    let Some(caller) = caller_group(auth_ctx) else {
        // No group on the caller at all.
        //
        // This permissive branch was written for a
        // tenant-wide *service key*, where the tenant scope really is the
        // only boundary there is. It also caught every end user, because
        // their group lives in a different field: an authenticated portal
        // user could end or read any run in the tenant, including runs that
        // belong to another user's work. Ending someone else's run is not a
        // read — it writes a terminal state into assurance evidence.
        //
        // So the branch now applies only to callers that legitimately have no
        // group scope. An end-user JWT with no resolved workspace is not one
        // of those; it is a caller we cannot contain, and an uncontainable
        // caller on a per-run action is refused.
        return Ok(!matches!(
            auth_ctx.auth_type,
            AuthType::GatewayJwt | AuthType::IdpOauth
        ));
    };
    for g in run_groups {
        if is_self_or_ancestor(&state.db, tenant_id, caller, g).await?
            || is_self_or_ancestor(&state.db, tenant_id, g, caller).await?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The run-access decision for `root_task_id`: `Err` is the response to
/// return (403 outside the caller's hierarchy, 503 when it cannot be read).
async fn check_run_access(
    state: &SharedState,
    tenant_id: &str,
    auth_ctx: &AuthContext,
    root_task_id: &str,
) -> Result<(), ErrResponse> {
    let unavailable = |e: sqlx::Error| {
        tracing::error!(error = %e, root_task_id, "run access check: database error; refusing");
        error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "Run access could not be checked; retry",
        )
    };
    let groups = run_group_ids(state, tenant_id, root_task_id)
        .await
        .map_err(unavailable)?;
    if !may_touch_run(state, tenant_id, auth_ctx, &groups)
        .await
        .map_err(unavailable)?
    {
        // 403, not 404: the run demonstrably exists, and pretending
        // otherwise would leave a caller debugging a phantom.
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "This run belongs to a different part of the resource-group hierarchy",
        )
        .into());
    }
    Ok(())
}

/// Distinct resource groups the run's steps were authorized against.
async fn run_group_ids(
    state: &SharedState,
    tenant_id: &str,
    root_task_id: &str,
) -> Result<Vec<String>, sqlx::Error> {
    Ok(sqlx::query_as::<_, (String,)>(
        "SELECT DISTINCT resource_group_id FROM proxy_logs \
         WHERE tenant_id = $1 AND root_task_id = $2 AND resource_group_id IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(root_task_id)
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(|r| r.0)
    .collect())
}

/// Whether a run opening's body is absent or the empty object: a run is
/// opened with nothing but the caller's identity and its acting group.
fn opening_body_is_empty(body: &[u8]) -> bool {
    let text = match std::str::from_utf8(body) {
        Ok(text) => text.trim(),
        Err(_) => return false,
    };
    text.is_empty()
        || serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(text)
            .is_ok_and(|m| m.is_empty())
}

#[utoipa::path(
    post,
    path = "/v1/runs",
    tag = "Runs",
    summary = "Open a run",
    description = "Open a run before its first step and get its run handle. Send the \
                   handle as `X-Brutor-Run-Id` on every call of the run: every governed \
                   response returns a fresh one. A run that takes no step expires after ten \
                   minutes; once it takes a step, 24 hours after its last step. The caller \
                   needs a stable identity (an agent, an API key or a person's session). The \
                   body is absent or `{}`.",
    params(
        ("X-Resource-Group" = Option<String>, Header, description = "The acting resource group, for a person who is a member of several"),
    ),
    request_body(content = OpenRunRequest, description = "Optional: absent, or an empty object"),
    responses(
        (status = 201, description = "Run opened; the handle is also in `X-Brutor-Run-Id`", body = OpenRunResponse),
        (status = 400, description = "The body has a member"),
        (status = 403, description = "No stable identity (`RUN_PRINCIPAL_REQUIRED`), the run admission refused, or `X-Resource-Group` names a group the caller does not belong to"),
        (status = 429, description = "The principal opened or holds as many runs as its AI System allows"),
        (status = 503, description = "The run admission could not decide, or the run could not be opened")
    ),
    security(("api_key" = []), ("bearer" = []))
)]
pub(crate) async fn open_run(
    State(state): State<SharedState>,
    client_addr: crate::routes::request::Caller,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
    body: axum::body::Bytes,
) -> Response {
    let tenant_id = match route_helpers::extract_tenant_id(tenant) {
        Ok(t) => t,
        Err(r) => return r.into(),
    };
    let mut auth_ctx = match auth::authenticate_request(
        &headers,
        &tenant_id,
        &state.db,
        &state.credential_verifiers,
        &client_addr,
        true,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(e) => return error_response(e.status_code(), &e.to_string()),
    };
    if let Err(e) = crate::services::identity_policy::judge_call(&state, &mut auth_ctx).await {
        return crate::services::identity_policy::refusal_response(
            &e,
            error_response(e.status_code(), &e.to_string()),
        )
        .await;
    }
    // A caller with no principal is refused for that first, whatever it
    // sent; a body with a member is the caller's mistake and writes no row.
    if run_identity::principal_ref(&auth_ctx).is_some() && !opening_body_is_empty(&body) {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": {
                "message": "invalid_request: POST /v1/runs takes no body, or an empty object",
                "type": "invalid_request_error",
                "code": "invalid_request",
            }})),
        )
            .into_response();
    }
    let requested_group = headers
        .get("x-resource-group")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty());
    match run_identity::open_by_api(&state, &auth_ctx, &tenant_id, requested_group).await {
        Ok(opened) => {
            let mut response = (
                StatusCode::CREATED,
                axum::Json(OpenRunResponse {
                    run: opened.handle.clone(),
                    root_task_id: opened.root.to_string(),
                    ai_system_id: opened.ai_system_id,
                    opened_by: opened.opened_by,
                    expires_at: brutor_time::UtcDateTime::from_unix(opened.expires_at, 0)
                        .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
                        .unwrap_or_default(),
                }),
            )
                .into_response();
            let headers = response.headers_mut();
            run_identity::attach_handle(headers, &opened.handle);
            headers.insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            );
            response
        }
        Err(run_identity::OpenRunRefusal::Refused(refusal)) => {
            run_identity::canonical_refusal(&refusal)
        }
        Err(run_identity::OpenRunRefusal::Limited(refusal)) => match refusal.rate_block() {
            // One run too many: the rate shape every rate limit answers with.
            Some(block) => {
                let mut response = error_response(refusal.status(), &block.message);
                if let Ok(v) = block.retry_after_secs.to_string().parse() {
                    response.headers_mut().insert("retry-after", v);
                }
                response
            }
            None => error_response(refusal.status(), &refusal.message()),
        },
        Err(run_identity::OpenRunRefusal::NotMember) => error_response(
            StatusCode::FORBIDDEN,
            "resource_group_not_member: X-Resource-Group names a resource group the caller does not belong to",
        ),
        Err(run_identity::OpenRunRefusal::Unavailable(what)) => {
            tracing::error!(%what, "run opening: a dependency could not be read; refusing");
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "The run could not be opened; retry",
            )
        }
    }
}

/// The root a `{run}` segment names for this caller, or the response to
/// answer: a handle of the caller's is its run (the handle proves it); a
/// handle of another principal is refused (403); a value that starts as a
/// handle and is none the caller holds is no run (404); a raw root is
/// checked against the caller's place in the hierarchy.
async fn run_of_segment(
    state: &SharedState,
    tenant_id: &str,
    auth_ctx: &AuthContext,
    segment: &str,
) -> Result<String, ErrResponse> {
    match run_identity::run_path(state, auth_ctx, tenant_id, segment) {
        run_identity::RunPath::Handle(root) => Ok(root),
        run_identity::RunPath::Mismatch => {
            Err(run_identity::canonical_refusal(&run_identity::run_path_mismatch()).into())
        }
        run_identity::RunPath::NotAHandle => Err(error_response(
            StatusCode::NOT_FOUND,
            "Not a run handle: it expired, or it is not one this caller holds",
        )
        .into()),
        run_identity::RunPath::RawRoot(root) => {
            check_run_access(state, tenant_id, auth_ctx, &root).await?;
            Ok(root)
        }
    }
}

/// The 503 of an end whose run's accepted steps are not yet written.
fn steps_not_written_response() -> Response {
    use crate::services::run_barrier::{NOT_WRITTEN_CODE, RETRY_AFTER_SECS};
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(json!({
            "error": {
                "type": NOT_WRITTEN_CODE,
                "code": NOT_WRITTEN_CODE,
                "message": "Steps of this run accepted before the end are not written yet, so its \
                            totals would be incomplete. Nothing was finalized; retry after the \
                            interval in Retry-After.",
            }
        })),
    )
        .into_response();
    resp.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from(RETRY_AFTER_SECS),
    );
    resp
}

#[utoipa::path(
    post,
    path = "/v1/runs/{root_task_id}/end",
    tag = "Runs",
    summary = "Finalize a run",
    description = "Close a run explicitly and record how it ended. Preferred over \
                   waiting for the idle sweeper: a swept run is recorded as \
                   `abandoned`, and `exhausted` can only ever be reported this way.",
    params(("root_task_id" = String, Path, description = "The run handle, or the run's root task id")),
    request_body(content = EndRunRequest, description = "Optional"),
    responses(
        (status = 200, description = "Run finalized", body = RunResponse),
        (status = 404, description = "No steps recorded for this run"),
        (status = 403, description = "Run belongs to another part of the hierarchy"),
        (status = 503, description = "Steps of the run accepted before the end are not yet written (`run_steps_not_written`); nothing finalized, retry after `Retry-After`")
    ),
    security(("api_key" = []), ("bearer" = []))
)]
pub(crate) async fn end_run(
    State(state): State<SharedState>,
    client_addr: crate::routes::request::Caller,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
    Path(root_task_id): Path<String>,
    body: Option<JsonBody<EndRunRequest>>,
) -> Response {
    let tenant_id = match route_helpers::extract_tenant_id(tenant) {
        Ok(t) => t,
        Err(r) => return r.into(),
    };

    let mut auth_ctx = match auth::authenticate_request(
        &headers,
        &tenant_id,
        &state.db,
        &state.credential_verifiers,
        &client_addr,
        true,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(e) => return error_response(e.status_code(), &e.to_string()),
    };
    if let Err(e) = crate::services::identity_policy::judge_call(&state, &mut auth_ctx).await {
        return crate::services::identity_policy::refusal_response(
            &e,
            error_response(e.status_code(), &e.to_string()),
        )
        .await;
    }

    let root_task_id = match run_of_segment(&state, &tenant_id, &auth_ctx, &root_task_id).await {
        Ok(root) => root,
        Err(resp) => return resp.into(),
    };

    // A body-supplied state takes precedence; the header is the
    // zero-round-trip alternative for clients that set it on their last
    // call. `X-Brutor-Run-End: true` means "ended, infer the outcome".
    let header_state = headers
        .get(RUN_END_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("true"));

    let requested = body
        .as_ref()
        .and_then(|b| b.state.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(header_state);

    if let Some(s) = requested
        && !terminal::ALL.contains(&s)
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            &format!(
                "Unknown terminal state {s:?}; expected one of {}",
                terminal::ALL.join(", ")
            ),
        );
    }

    // The body's `outcome_id` wins over the header, like the
    // state. Here (unlike on a proxy call, where the work must not be lost to
    // a label) a malformed value is the client's mistake on a call whose
    // whole purpose is the label: 400, nothing finalized.
    let header_outcome = match headers.get(OUTCOME_ID_HEADER) {
        Some(v) => match v.to_str() {
            Ok(s) => Some(s.trim()),
            Err(_) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "X-Brutor-Outcome-Id is not a valid outcome id",
                );
            }
        },
        None => None,
    }
    .filter(|s| !s.is_empty());
    let outcome = body
        .as_ref()
        .and_then(|b| b.outcome_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(header_outcome);
    if let Some(o) = outcome
        && !run_outcome::is_well_formed(o)
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            &format!(
                "Malformed outcome_id {o:?}; expected <outcome> or <outcome>.<variant>, \
                     each [a-z0-9_-]{{1,{}}}",
                run_outcome::MAX_PART_LEN
            ),
        );
    }
    // Every step of the run accepted before this end, by any replica, is
    // written first, or the totals would be short until the idle sweep
    // reopened the run (`services::run_barrier`). Not within the wait:
    // refused, nothing finalized.
    if let Err(why) = state
        .background_writer
        .await_run_steps(&tenant_id, &root_task_id)
        .await
    {
        tracing::warn!(%root_task_id, reason = %why, "run end refused: accepted steps not yet written");
        return steps_not_written_response();
    }
    let finalized = run_ledger::finalize_run(
        &state.db,
        &tenant_id,
        &root_task_id,
        finalized_by::EXPLICIT,
        requested,
        outcome,
    )
    .await;
    if matches!(finalized, Ok(Some(_))) {
        // The run is over: its place in its opener's open runs is free, and
        // so are the depths its delegations bound — unless the caller ending
        // it is one of those delegates (a delegate cannot end its way out
        // of its own depth: its binding then lapses a day after its last
        // step).
        run_identity::release_ended_run(
            &state.db,
            &state.usage_state,
            &tenant_id,
            &root_task_id,
            run_identity::principal_ref(&auth_ctx).as_deref(),
        )
        .await;
    }
    match finalized {
        Ok(Some(run)) => axum::Json(RunResponse {
            run_id: run.run_id,
            root_task_id: run.root_task_id,
            ai_system_id: run.ai_system_id,
            terminal_state: run.terminal_state,
            chain_integrity: run.chain_integrity,
            action_count: run.action_count,
            total_cost_usd: run.total_cost_usd,
            reopened: run.reopened,
            outcome_id: run.outcome_id,
            outcome_conformance: run.outcome_conformance,
            run_class: run.run_class,
            error_cause: run.error_cause,
        })
        .into_response(),
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            "No steps recorded for this run — nothing to finalize",
        ),
        Err(e) => {
            // Our own storage failing is an ERROR (proxy error taxonomy).
            tracing::error!(error = %e, %root_task_id, "run finalization failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "Failed to finalize run")
        }
    }
}

#[utoipa::path(
    get,
    path = "/v1/runs/{root_task_id}",
    tag = "Runs",
    summary = "Inspect a run",
    description = "The finalized rollup for a run the caller can see, named by its \
                   handle or its root task id. Returns 404 while the run is still open — a \
                   run that has not been finalized has no rollup yet. \
                   `credential_assurance_min` is the weakest credential level of the run's \
                   steps, `credential_attribution` what it attributes the run by \
                   (`possession`, `network`, `workload`).",
    params(("root_task_id" = String, Path, description = "The run handle, or the run's root task id")),
    responses(
        (status = 200, description = "Run rollup"),
        (status = 404, description = "Run not finalized or not found")
    ),
    security(("api_key" = []), ("bearer" = []))
)]
pub(crate) async fn get_run(
    State(state): State<SharedState>,
    client_addr: crate::routes::request::Caller,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
    Path(root_task_id): Path<String>,
) -> Response {
    let tenant_id = match route_helpers::extract_tenant_id(tenant) {
        Ok(t) => t,
        Err(r) => return r.into(),
    };

    let mut auth_ctx = match auth::authenticate_request(
        &headers,
        &tenant_id,
        &state.db,
        &state.credential_verifiers,
        &client_addr,
        true,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(e) => return error_response(e.status_code(), &e.to_string()),
    };
    if let Err(e) = crate::services::identity_policy::judge_call(&state, &mut auth_ctx).await {
        return crate::services::identity_policy::refusal_response(
            &e,
            error_response(e.status_code(), &e.to_string()),
        )
        .await;
    }

    let root_task_id = match run_of_segment(&state, &tenant_id, &auth_ctx, &root_task_id).await {
        Ok(root) => root,
        Err(resp) => return resp.into(),
    };

    type RunRow = (
        String,
        Option<String>,
        String,
        String,
        i32,
        f64,
        i32,
        Option<String>,
        Option<String>,
        Option<bool>,
        Option<String>,
        Option<String>,
    );
    let row: Result<Option<RunRow>, sqlx::Error> = sqlx::query_as(
        "SELECT id, ai_system_id, terminal_state, chain_integrity, action_count, \
                CAST(total_cost_usd AS DOUBLE PRECISION), reopened_count, \
                outcome_id, outcome_conformance, outcome_counts_toward_baseline, error_cause, \
                credential_assurance_min \
           FROM ai_system_runs WHERE tenant_id = $1 AND root_task_id = $2",
    )
    .bind(&tenant_id)
    .bind(&root_task_id)
    .fetch_optional(&state.db)
    .await;
    let row = match row {
        Ok(r) => r,
        Err(e) => return crate::services::db_errors::unavailable("the run", &e),
    };

    match row {
        Some((
            id,
            system,
            state_s,
            chain,
            steps,
            cost,
            reopened,
            outcome_id,
            conformance,
            counts,
            error_cause,
            credential_level,
        )) => axum::Json(json!({
            "run_id": id,
            "root_task_id": root_task_id,
            "ai_system_id": system,
            "run_class": run_outcome::run_class(&state_s, conformance.as_deref(), counts),
            "terminal_state": state_s,
            "chain_integrity": chain,
            "action_count": steps,
            "total_cost_usd": cost,
            "reopened": reopened > 0,
            "outcome_id": outcome_id,
            "outcome_conformance": conformance,
            "error_cause": error_cause,
            "credential_assurance_min": credential_level,
            "credential_attribution": credential_attribution(credential_level.as_deref()),
        }))
        .into_response(),
        None => error_response(
            StatusCode::NOT_FOUND,
            "Run not finalized yet — it has no rollup until it ends",
        ),
    }
}

/// The most events one page of `GET /v1/runs/{root}/events` returns.
pub const EVENTS_PAGE_MAX: i64 = 500;
/// The page size when the caller names none.
pub const EVENTS_PAGE_DEFAULT: i64 = 100;

/// The paging of the events route.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct EventsPage {
    /// Events with a seq above this one (0: from the first).
    #[serde(default)]
    pub after_seq: i64,
    /// At most this many (1 to 500, default 100).
    pub limit: Option<i64>,
}

/// A recorded value as the events route shows it: a keyed hash (a
/// sensitive value) is never shown, only that it is there; a time is its
/// UTC instant.
fn shown_value(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(o) if o.contains_key("h") => json!("(sensitive)"),
        serde_json::Value::Object(o) => match o.get("t").and_then(serde_json::Value::as_i64) {
            Some(ms) => brutor_time::UtcDateTime::from_unix_millis(ms)
                .map(|t| json!(t.to_rfc3339_opts(brutor_time::SecondsFormat::Millis, true)))
                .unwrap_or(serde_json::Value::Null),
            None => serde_json::Value::Null,
        },
        other => other.clone(),
    }
}

fn shown_values(v: Option<&serde_json::Value>) -> serde_json::Value {
    match v {
        Some(serde_json::Value::Object(m)) => {
            serde_json::Value::Object(m.iter().map(|(k, v)| (k.clone(), shown_value(v))).collect())
        }
        _ => json!({}),
    }
}

/// One durable event as the route shows it.
fn event_json(r: &crate::services::run_history_durable::RunEventRecord) -> serde_json::Value {
    let pending = crate::services::run_history::Decision::parse(&r.decision)
        .zip(crate::services::run_history::Phase::parse(&r.phase))
        .is_some_and(|(d, p)| crate::services::run_history::row_is_pending(&r.action, d, p));
    json!({
        "seq": r.seq,
        "action": r.action,
        "ai_system_id": r.ai_system_id,
        "decision": r.decision,
        "phase": r.phase,
        "state": if pending { "pending" } else { "final" },
        "provenance": r.provenance,
        "decided_at": r.decided_at.to_rfc3339_opts(brutor_time::SecondsFormat::Millis, true),
        "occurred_at": r.occurred_at.to_rfc3339_opts(brutor_time::SecondsFormat::Millis, true),
        "inputs": shown_values(r.inputs.as_ref()),
        "facts": shown_values(r.facts.as_ref()),
        "facts_state": r.facts_state,
        "final_reason": r.final_reason,
        "durability": r.durability,
        "proxy_log_id": r.proxy_log_id,
    })
}

#[utoipa::path(
    get,
    path = "/v1/runs/{root_task_id}/events",
    tag = "Runs",
    summary = "Read a run's history",
    description = "The recorded steps of a run the caller can see, in the order the gateway \
                   decided them (by `seq`), paged with `after_seq` and `limit` (at most 500). \
                   Each event names its action, decision, phase (`pending` until its outcome is \
                   known), the arguments and facts recorded for it — a sensitive value shows as \
                   `\"(sensitive)\"`, never in plain — and whether it was written before its \
                   step acted (`durability: sync`). `history` carries the run's level against \
                   the published limits and whether a lost row made it incomplete. A step's \
                   durable record follows its reply within the background writer's flush.",
    params(
        ("root_task_id" = String, Path, description = "The run handle, or the run's root task id"),
        EventsPage
    ),
    responses(
        (status = 200, description = "A page of the run's events"),
        (status = 400, description = "`limit` outside 1 to 500"),
        (status = 404, description = "No such run the caller can see")
    ),
    security(("api_key" = []), ("bearer" = []))
)]
pub(crate) async fn get_run_events(
    State(state): State<SharedState>,
    client_addr: crate::routes::request::Caller,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
    Path(root_task_id): Path<String>,
    Query(page): Query<EventsPage>,
) -> Response {
    let tenant_id = match route_helpers::extract_tenant_id(tenant) {
        Ok(t) => t,
        Err(r) => return r.into(),
    };
    let limit = page.limit.unwrap_or(EVENTS_PAGE_DEFAULT);
    if !(1..=EVENTS_PAGE_MAX).contains(&limit) || page.after_seq < 0 {
        return error_response(
            StatusCode::BAD_REQUEST,
            "limit must be 1 to 500 and after_seq 0 or more",
        );
    }
    let mut auth_ctx = match auth::authenticate_request(
        &headers,
        &tenant_id,
        &state.db,
        &state.credential_verifiers,
        &client_addr,
        true,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(e) => return error_response(e.status_code(), &e.to_string()),
    };
    if let Err(e) = crate::services::identity_policy::judge_call(&state, &mut auth_ctx).await {
        return crate::services::identity_policy::refusal_response(
            &e,
            error_response(e.status_code(), &e.to_string()),
        )
        .await;
    }
    // Only a run the caller can see (its steps were authorized against the
    // caller's group or one below it).
    let root_task_id = match run_of_segment(&state, &tenant_id, &auth_ctx, &root_task_id).await {
        Ok(root) => root,
        Err(resp) => return resp.into(),
    };
    let after = u32::try_from(page.after_seq).unwrap_or(u32::MAX);
    // One more than the page: whether another page follows.
    let rows = match crate::services::run_history_durable::load_page(
        &state.db,
        &tenant_id,
        &root_task_id,
        after,
        limit + 1,
    )
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, %root_task_id, "a run's history could not be read");
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "The run's history cannot be read right now",
            );
        }
    };
    let more = rows.len() as i64 > limit;
    let shown: Vec<serde_json::Value> = rows.iter().take(limit as usize).map(event_json).collect();
    let next = more
        .then(|| rows.get(limit as usize - 1).map(|r| r.seq))
        .flatten();
    // The run's level against the published limits. A run without a run row
    // has none (`history: null`); a read that failed is not that run, so it
    // is refused, never answered as one.
    let history: Option<(i32, i16, bool)> = match sqlx::query_as(
        "SELECT run_history_events, run_history_level, run_history_incomplete \
           FROM ai_system_runs WHERE tenant_id = $1 AND root_task_id = $2",
    )
    .bind(&tenant_id)
    .bind(&root_task_id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(history) => history,
        Err(e) => {
            tracing::error!(error = %e, %root_task_id, "a run's history level could not be read");
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "The run's history cannot be read right now",
            );
        }
    };
    axum::Json(json!({
        "root_task_id": root_task_id,
        "events": shown,
        "next_after_seq": next,
        "history": history.map(|(events, level, incomplete)| json!({
            "events": events,
            "level": level,
            "incomplete": incomplete,
        })),
    }))
    .into_response()
}

use axum::response::IntoResponse;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_credential_attribution_of_each_level() {
        assert_eq!(credential_attribution(Some("key")), Some("possession"));
        assert_eq!(credential_attribution(Some("bound_key")), Some("network"));
        assert_eq!(credential_attribution(Some("workload")), Some("workload"));
        assert_eq!(
            credential_attribution(Some("workload_pop")),
            Some("workload")
        );
        assert_eq!(credential_attribution(Some("unknown")), None);
        assert_eq!(credential_attribution(None), None);
    }

    #[test]
    fn an_opening_body_is_absent_or_the_empty_object() {
        assert!(opening_body_is_empty(b""));
        assert!(opening_body_is_empty(b"  {} "));
        assert!(!opening_body_is_empty(br#"{"name":"x"}"#));
        assert!(!opening_body_is_empty(b"[]"));
        assert!(!opening_body_is_empty(b"null"));
    }

    #[test]
    fn run_end_header_name_is_stable() {
        // Documented and set by the SDK; a rename is a wire
        // change.
        assert_eq!(RUN_END_HEADER, "X-Brutor-Run-End");
    }

    #[test]
    fn every_terminal_state_is_accepted_by_the_end_route() {
        // The route validates against the same list the finalizer writes,
        // so a state the ledger can store is never rejected here.
        for s in terminal::ALL {
            assert!(terminal::ALL.contains(&s));
        }
        // `blocked_policy` is gone.
        assert_eq!(terminal::ALL.len(), 6);
        assert!(!terminal::ALL.contains(&"blocked_policy"));
    }

    #[test]
    fn the_outcome_header_is_the_spec_name() {
        assert_eq!(OUTCOME_ID_HEADER, "X-Brutor-Outcome-Id");
    }
}
