// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! HTTP API: `POST /v1/runner/execute`, `POST /v1/runner/run_script`,
//! `POST /v1/runner/scan` (the skill scans the Core Gateway's scan worker
//! runs, `scan.rs`),
//! `GET /health`, `GET /metrics`.
//!
//! No other routes exist by design — every extra endpoint is a
//! potential attack surface and we want this binary to do exactly
//! one job.

use std::sync::Arc;
use std::time::Instant;

use axum::body::Bytes;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;

use crate::admission::{Admission, QUEUE_WAIT};
use crate::auth::{
    AuthError, Claims, ReplayGuard, RunnerInstance, check_binding, verify_bearer, verify_bearer_for,
};
use crate::config::Config;
use crate::egress::ProtectedAddresses;
use crate::executor::{self, ExecutorTuning};
use crate::metrics::Metrics;
use crate::quota::{Exceeded, Quotas};
use crate::sandbox::{Sandbox, SandboxStatus, all_checks};
use crate::scan::{self, SCAN_AUDIENCE, ScanRequest, Scanners};
use crate::scanner_check::{self, ScannerChecks};
use crate::types::{ErrorEnvelope, ExecuteRequest, ExecuteResponse, RunScriptRequest};
use crate::verify::{self, Refusal};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub metrics: Arc<Metrics>,
    pub tuning: ExecutorTuning,
    pub sandbox: Arc<Sandbox>,
    /// This runner process: the only instance its tokens are good at.
    pub instance: Arc<RunnerInstance>,
    /// Execution and scan tokens already used (each is good for one
    /// request): one ledger, as one key signs both.
    pub replay: Arc<ReplayGuard>,
    /// How many requests run at once.
    pub admission: Arc<Admission>,
    /// How long a request waits for a slot ([`QUEUE_WAIT`]).
    pub queue_wait: std::time::Duration,
    /// What runs and tenants hold in the workspaces (`quota.rs`).
    pub quotas: Arc<Quotas>,
    /// The scanners installed in the image (`scan.rs`), read at start.
    pub scanners: Arc<Scanners>,
    /// Whether each scanner works here (`scanner_check.rs`).
    pub scanner_checks: Arc<ScannerChecks>,
    /// Scans that run at once ([`scan::SCANS_AT_ONCE`]).
    pub scan_slots: Arc<tokio::sync::Semaphore>,
}

impl AppState {
    /// The state for `config`, with the runner binary at `init_program` as
    /// the sandboxes' init. Executions are refused until a self-test passes
    /// ([`AppState::self_test`]).
    pub fn new(config: Config, init_program: std::path::PathBuf) -> Self {
        let tuning = ExecutorTuning {
            sandbox_timeout_secs: config.sandbox_timeout_secs,
            trusted_timeout_secs: config.trusted_timeout_secs,
            trusted_env: config.trusted_env.clone(),
        };
        let sandbox = Arc::new(Sandbox::new(
            init_program,
            config.workspace_root.clone(),
            Arc::new(ProtectedAddresses::of_this_host()),
            Arc::new(config.egress_private_networks.clone()),
            config.listen_addr.port(),
            config.sandbox_backend,
            config.script_limits,
        ));
        let admission = Arc::new(Admission::new(
            config.max_concurrent_runs,
            config.max_concurrent_runs_per_tenant,
        ));
        let quotas = Arc::new(Quotas::new(
            config.workspace_root.clone(),
            config.workspace_limits,
        ));
        let scanners = Scanners::load(std::path::Path::new(scan::SCANNERS_DIR));
        for (scanner, why) in &scanners.refused {
            tracing::error!(scanner, refused = %why, "a scanner installed in the image was refused: scans with it answer scanner_unavailable");
        }
        let state = Self {
            quotas,
            scanner_checks: Arc::new(ScannerChecks::of(&scanners)),
            scanners: Arc::new(scanners),
            scan_slots: Arc::new(tokio::sync::Semaphore::new(scan::SCANS_AT_ONCE)),
            config: Arc::new(config),
            metrics: Arc::new(Metrics::new()),
            tuning,
            sandbox,
            instance: Arc::new(RunnerInstance::new()),
            replay: Arc::new(ReplayGuard::default()),
            admission,
            queue_wait: QUEUE_WAIT,
        };
        state.publish_status(&state.sandbox.status());
        state.publish_scanners();
        state
    }

    /// Run the sandbox self-test, record it on `/health` and the gauge.
    pub async fn self_test(&self) -> bool {
        // One of the runs (`Admission::self_test_slot`): its probes start as
        // many processes as a run may.
        let _slot = self.admission.self_test_slot().await;
        let ready = self.sandbox.self_test().await;
        self.publish_status(&self.sandbox.status());
        ready
    }

    /// Record `status` (the self-test's result) as the sandbox's.
    pub fn set_sandbox_status(&self, status: SandboxStatus) {
        self.sandbox.set_status(status.clone());
        self.publish_status(&status);
    }

    /// Try each installed scanner that is due ([`ScannerChecks::due`]), one
    /// after the other. Nothing is tried without a working sandbox, or while
    /// the slots are taken: the next look does.
    pub async fn check_scanners(&self) {
        for id in self.scanner_checks.due(Instant::now()) {
            let Some(installed) = self.scanners.get(id).cloned() else {
                continue;
            };
            if !self.sandbox.status().ready() {
                return;
            }
            // A scan or a run that waits comes first: the check stops, and
            // its sandbox with it.
            let wanted = self.admission.wanted();
            tokio::pin!(wanted);
            let response = tokio::select! {
                biased;
                () = &mut wanted => None,
                r = self.scan_sample(&installed) => r,
            };
            let Some(response) = response else {
                tracing::info!(
                    scanner = id,
                    "the check of a scanner waits: the runner is busy"
                );
                return;
            };
            let verdict = scanner_check::verdict(&response);
            match verdict {
                Ok(()) => tracing::info!(
                    scanner = id,
                    duration_ms = response.duration_ms,
                    "the scanner works here"
                ),
                Err(reason) => tracing::error!(
                    scanner = id,
                    reason,
                    duration_ms = response.duration_ms,
                    "the scanner does not work here: scans with it fail (scanner_broken), and no \
                     version that needs one can be published; scripts run as usual"
                ),
            }
            self.scanner_checks.record(id, verdict, Instant::now());
            self.publish_scanners();
        }
    }

    /// Scan the runner's own sample. `None`: no slot is free now.
    async fn scan_sample(&self, installed: &scan::Installed) -> Option<scan::ScanResponse> {
        let _scan = self.scan_slots.clone().try_acquire_owned().ok()?;
        let _slot = self.admission.idle_slot()?;
        let files = scanner_check::SAMPLE
            .iter()
            .map(|(path, text)| ((*path).to_string(), text.as_bytes().to_vec()))
            .collect();
        let who = scan::Asker {
            scan_id: "scanner-check",
            // Not a tenant's: only what the scan writes is counted under it.
            tenant_id: "brutor:scanner-check",
            content_hash: "",
        };
        let root = &self.config.workspace_root;
        Some(scan::scan_files(who, installed, files, &self.sandbox, root, &self.quotas).await)
    }

    fn publish_scanners(&self) {
        for s in self.scanner_checks.all() {
            let works = match s.state {
                scanner_check::State::Works => 1,
                scanner_check::State::Broken => 0,
                scanner_check::State::NotChecked | scanner_check::State::NotInstalled => continue,
            };
            self.metrics
                .scanner_works
                .with_label_values(&[s.id])
                .set(works);
        }
    }

    fn publish_status(&self, status: &SandboxStatus) {
        // Every backend's check names, so a check of the other backend reads
        // 0 rather than a stale value.
        for check in all_checks() {
            let pass = status
                .checks
                .get(check)
                .is_some_and(|v| v.starts_with("pass"));
            self.metrics
                .sandbox_ready
                .with_label_values(&[check])
                .set(i64::from(pass && status.checked_at.is_some()));
        }
        for m in crate::memcap::Mechanism::ALL {
            self.metrics
                .memory_limit_mechanism
                .with_label_values(&[m.as_str()])
                .set(i64::from(status.memory_limit.mechanism == m));
        }
    }
}

/// The address a request came from, when the server records it (the Core
/// Gateway's address, which the egress proxy then never connects to).
pub struct PeerAddr(pub Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for PeerAddr {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(PeerAddr(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|c| c.0),
        ))
    }
}

/// Build the axum router. Public so the integration tests can mount
/// the same routes against a TestClient.
pub fn build_router(state: AppState) -> Router {
    let max_bytes = crate::config::MAX_REQUEST_BYTES;
    Router::new()
        .route("/v1/runner/execute", post(execute_handler))
        .route("/v1/runner/run_script", post(run_script_handler))
        .route("/v1/runner/scan", post(scan_handler))
        .route("/health", get(health_handler))
        .route("/metrics", get(metrics_handler))
        // Body cap is a load-shedding control — refuses oversized
        // requests with HTTP 413 before they hit our executor.
        .layer(DefaultBodyLimit::max(max_bytes))
        .with_state(state)
}

// ============================================================================
// Handlers
// ============================================================================

/// `200 {"status": "ok", "instance": ..., "sandbox": ...}` while every sandbox check passes;
/// `503 {"status": "unavailable", "sandbox": ...}` otherwise. Public (a
/// probe): the sandbox's checks say why it is not ready; no service name and
/// no version of its own, which fingerprint the build. `scanners` says of
/// each skill scanner whether it works here, and never changes the status:
/// scripts run without one.
async fn health_handler(State(state): State<AppState>) -> Response {
    let status = state.sandbox.status();
    let ready = status.ready();
    let body = serde_json::json!({
        "status": if ready { "ok" } else { "unavailable" },
        // The instance execution tokens must name (`aud`): new at every start.
        "instance": state.instance.id(),
        "sandbox": status,
        "scanners": state.scanner_checks.all(),
    });
    let code = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(body)).into_response()
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    let (content_type, body) = state.metrics.encode_text();
    ([(axum::http::header::CONTENT_TYPE, content_type)], body)
}

async fn execute_handler(
    State(state): State<AppState>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Auth — bail before doing any work if the token is bad or is not this
    // request's.
    let (claims, req) = match authorise::<ExecuteRequest>(&state, &headers, &body, |c, r| {
        check_binding(c, &r.execution_id, &r.tenant_id, &r.skill_id, None)
    }) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Some(signed) = signed_hash(&claims) else {
        return content_hash_missing(&state, &claims);
    };
    remember_core(&state, peer);
    let verified = match verify::verify_execute(&req, &signed) {
        Ok(v) => v,
        Err(r) => return content_refusal(&state, &req.execution_id, &signed, r),
    };
    if let Some(r) = sandbox_unavailable(&state) {
        return r;
    }
    tracing::info!(execution_id = %req.execution_id, content_hash = %verified.content_hash, "content verified");
    let Some(_slot) = state.admission.slot(&req.tenant_id, state.queue_wait).await else {
        return runner_busy(&state, &req.tenant_id);
    };

    // Execute.
    let started = Instant::now();

    let response = executor::execute(
        req,
        &state.tuning,
        &state.config.workspace_root,
        &state.sandbox,
        &verified,
        &state.quotas,
    )
    .await;

    observe_duration_ms(&state, "pending", started);

    let outcome_label = if response.success {
        "success"
    } else if response
        .error
        .as_deref()
        .is_some_and(|e| e.starts_with(Exceeded::CODE))
    {
        Exceeded::CODE
    } else {
        "script_failure"
    };
    state
        .metrics
        .executions_total
        .with_label_values(&[outcome_label])
        .inc();

    for sr in response.script_results.values() {
        let label = if sr.success {
            "success"
        } else if sr.exit_code == -9 {
            "timeout"
        } else {
            "failure"
        };
        state
            .metrics
            .script_executions_total
            .with_label_values(&[sr.language.as_str(), label])
            .inc();
    }

    (StatusCode::OK, Json(response)).into_response()
}

/// L3 (act) — run ONE named script in a per-session workspace.
/// Same token model as `/v1/runner/execute`, with the session bound too
/// (`ses`); returns only the script's output, never its source.
async fn run_script_handler(
    State(state): State<AppState>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (claims, req) = match authorise::<RunScriptRequest>(&state, &headers, &body, |c, r| {
        check_binding(
            c,
            &r.execution_id,
            &r.tenant_id,
            &r.skill_id,
            Some(&r.session_id),
        )
    }) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    // The session is the Core Gateway's workspace key, exactly: the folder
    // it names is always that key's (`workspace::is_session_key`).
    if !crate::workspace::is_session_key(&req.session_id) {
        return envelope(
            StatusCode::BAD_REQUEST,
            "session_id_invalid",
            format!(
                "session_id must be a session workspace key: ws- and 64 lowercase hex digits \
                 ({} characters)",
                crate::workspace::SESSION_KEY_LEN
            ),
            Default::default(),
        );
    }
    let Some(signed) = signed_hash(&claims) else {
        return content_hash_missing(&state, &claims);
    };
    remember_core(&state, peer);
    let verified = match verify::verify_run_script(&req, &signed) {
        Ok(v) => v,
        Err(r) => return content_refusal(&state, &req.execution_id, &signed, r),
    };
    if let Some(r) = sandbox_unavailable(&state) {
        return r;
    }
    tracing::info!(execution_id = %req.execution_id, content_hash = %verified.content_hash, "content verified");
    let Some(_slot) = state.admission.slot(&req.tenant_id, state.queue_wait).await else {
        return runner_busy(&state, &req.tenant_id);
    };

    let started = Instant::now();

    let response = executor::run_named_script(
        req,
        &state.tuning,
        &state.config.workspace_root,
        crate::config::WORKSPACE_TTL_SECS,
        &state.sandbox,
        &verified,
        &state.quotas,
    )
    .await;

    observe_duration_ms(&state, "run_script", started);

    let outcome = if response.success {
        "success"
    } else if response
        .error
        .as_deref()
        .is_some_and(|e| e.starts_with(Exceeded::CODE))
    {
        Exceeded::CODE
    } else if response.exit_code == -9 {
        "timeout"
    } else {
        "script_failure"
    };
    state
        .metrics
        .executions_total
        .with_label_values(&[outcome])
        .inc();

    (StatusCode::OK, Json(response)).into_response()
}

/// The request's token, verified against its exact body, then held against
/// the parsed request (`bind`), then spent. Returns the claims and the
/// request, or the refusal.
fn authorise<T: serde::de::DeserializeOwned>(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
    bind: impl Fn(&Claims, &T) -> Result<(), AuthError>,
) -> Result<(Claims, T), Box<Response>> {
    let Some(auth_header) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(Box::new(auth_failure(state, AuthError::MissingHeader)));
    };
    let claims = verify_bearer(
        auth_header,
        &state.config.jwt_secret,
        crate::config::JWT_LEEWAY_SECS,
        body,
        state.instance.id(),
    )
    .map_err(|e| Box::new(auth_failure(state, e)))?;
    let req: T = serde_json::from_slice(body).map_err(|e| {
        Box::new(envelope(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("the request body is not a valid request: {e}"),
            Default::default(),
        ))
    })?;
    bind(&claims, &req).map_err(|e| Box::new(auth_failure(state, e)))?;
    state
        .replay
        .spend(&claims, crate::config::JWT_LEEWAY_SECS)
        .map_err(|e| Box::new(auth_failure(state, e)))?;
    Ok((claims, req))
}

/// Scan one verified version with an installed scanner (`scan.rs`). The
/// token is the Core Gateway's (its runner credential, the scan audience
/// [`SCAN_AUDIENCE`], this runner instance in `ins`), bound to the body, the
/// scan, the tenant, the skill row and the content hash, and good once. The
/// gateway's scan worker asks, for the scans the Control Plane queued; the
/// Control Plane itself has no way to the runner.
async fn scan_handler(
    State(state): State<AppState>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let claims = match headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(AuthError::MissingHeader)
        .and_then(|h| {
            verify_bearer_for(
                h,
                &state.config.jwt_secret,
                crate::config::JWT_LEEWAY_SECS,
                &body,
                SCAN_AUDIENCE,
                state.instance.id(),
            )
        }) {
        Ok(c) => c,
        Err(e) => return scan_auth_failure(&state, e),
    };
    let req: ScanRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return scan_refusal(
                &state,
                "-",
                StatusCode::BAD_REQUEST,
                "bad_request",
                format!("the request body is not a valid scan request: {e}"),
            );
        }
    };
    if let Err(e) = check_binding(&claims, &req.scan_id, &req.tenant_id, &req.skill_id, None) {
        return scan_auth_failure(&state, e);
    }
    if let Err(e) = state.replay.spend(&claims, crate::config::JWT_LEEWAY_SECS) {
        return scan_auth_failure(&state, e);
    }
    let Some(signed) = signed_hash(&claims) else {
        return scan_refusal(
            &state,
            &req.scanner,
            StatusCode::UNAUTHORIZED,
            "content_hash_missing",
            "the scan token carries no content hash (claim sha)".into(),
        );
    };
    // The Core Gateway's address: no skill's egress ever reaches it.
    remember_core(&state, peer);
    if scan::Adapter::parse_id(&req.scanner).is_none() {
        return scan_refusal(
            &state,
            "-",
            StatusCode::BAD_REQUEST,
            "unknown_scanner",
            "the runner has no adapter of that name".into(),
        );
    }
    let Some(installed) = state.scanners.get(&req.scanner).cloned() else {
        return scan_refusal(
            &state,
            &req.scanner,
            StatusCode::SERVICE_UNAVAILABLE,
            "scanner_unavailable",
            "the scanner is not installed in this runner's image".into(),
        );
    };
    let verified = match verify::verify_scan(&req, &signed) {
        Ok(v) => v,
        Err(r) => {
            tracing::warn!(scan_id = %req.scan_id, content_hash = %signed, code = r.code, "scan content refused");
            state
                .metrics
                .scans_total
                .with_label_values(&[req.scanner.as_str(), "content_refused"])
                .inc();
            return envelope(
                StatusCode::from_u16(r.status).unwrap_or(StatusCode::UNPROCESSABLE_ENTITY),
                r.code,
                r.message,
                r.details,
            );
        }
    };
    if !state.sandbox.status().ready() {
        return scan_refusal(
            &state,
            &req.scanner,
            StatusCode::SERVICE_UNAVAILABLE,
            "sandbox_unavailable",
            sandbox_unavailable_message(&state.sandbox.status()),
        );
    }
    if state.scan_slots.available_permits() == 0 {
        // A check of a scanner that holds it stops.
        state.admission.want();
    }
    let scan_slot = match tokio::time::timeout(
        state.queue_wait,
        state.scan_slots.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        _ => return runner_busy(&state, &req.tenant_id),
    };
    let Some(_slot) = state.admission.slot(&req.tenant_id, state.queue_wait).await else {
        return runner_busy(&state, &req.tenant_id);
    };
    let mut response = scan::scan(
        &req,
        &installed,
        &verified,
        &state.sandbox,
        &state.config.workspace_root,
        &state.quotas,
    )
    .await;
    drop(scan_slot);
    if state.scanner_checks.heard(&mut response, Instant::now()) {
        state.publish_scanners();
    }
    let outcome = serde_json::to_value(response.status)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    state
        .metrics
        .scans_total
        .with_label_values(&[req.scanner.as_str(), outcome.as_str()])
        .inc();
    // Codes, counts and the hash only: never a finding's location or the
    // scanner's output.
    tracing::info!(
        scan_id = %req.scan_id,
        tenant_id = %req.tenant_id,
        skill_id = %req.skill_id,
        content_hash = %response.content_hash,
        scanner = %response.scanner.id,
        scanner_version = %response.scanner.version,
        status = %outcome,
        error = response.error.unwrap_or(""),
        findings_count = response.findings_count,
        duration_ms = response.duration_ms,
        "scan finished"
    );
    (StatusCode::OK, Json(response)).into_response()
}

fn scan_refusal(
    state: &AppState,
    scanner: &str,
    status: StatusCode,
    code: &'static str,
    message: String,
) -> Response {
    tracing::warn!(code, "scan refused");
    state
        .metrics
        .scans_total
        .with_label_values(&[scanner, code])
        .inc();
    envelope(status, code, message, Default::default())
}

fn scan_auth_failure(state: &AppState, err: AuthError) -> Response {
    tracing::warn!(error = %err, code = err.code(), "scan token refused");
    state
        .metrics
        .scans_total
        .with_label_values(&["-", "auth_error"])
        .inc();
    let (status, details) = refusal_of(state, &err);
    envelope(status, err.code(), err.to_string(), details)
}

/// The status of a token refusal and, for `token_wrong_instance`, the
/// instance that answered (nothing ran or was spent: the Core Gateway mints
/// again for it).
fn refusal_of(
    state: &AppState,
    err: &AuthError,
) -> (StatusCode, serde_json::Map<String, serde_json::Value>) {
    let mut details = serde_json::Map::new();
    let status = match err {
        AuthError::ReplayRecordFull => StatusCode::SERVICE_UNAVAILABLE,
        AuthError::WrongInstance => {
            details.insert("instance".into(), state.instance.id().into());
            StatusCode::MISDIRECTED_REQUEST
        }
        _ => StatusCode::UNAUTHORIZED,
    };
    (status, details)
}

/// Record how long a run took, in milliseconds: the unit the histogram's
/// name and buckets state. (The library's own timer observes seconds.)
fn observe_duration_ms(state: &AppState, label: &str, started: Instant) {
    state
        .metrics
        .execution_duration_ms
        .with_label_values(&[label])
        .observe(started.elapsed().as_secs_f64() * 1000.0);
}

fn envelope(
    status: StatusCode,
    error: &str,
    message: String,
    details: serde_json::Map<String, serde_json::Value>,
) -> Response {
    let body = ErrorEnvelope {
        error: error.to_string(),
        message,
        details,
    };
    (status, Json(body)).into_response()
}

/// The token's content hash, if it has one.
fn signed_hash(claims: &Claims) -> Option<String> {
    claims.sha.clone().filter(|sha| !sha.is_empty())
}

/// `401 content_hash_missing`: the token has no `sha` claim.
fn content_hash_missing(state: &AppState, claims: &Claims) -> Response {
    tracing::warn!(execution_id = %claims.exec, "token without a content hash");
    state
        .metrics
        .executions_total
        .with_label_values(&["content_refused"])
        .inc();
    envelope(
        StatusCode::UNAUTHORIZED,
        "content_hash_missing",
        "the execution token carries no content hash (claim sha)".into(),
        Default::default(),
    )
}

/// The Core Gateway's address is one the egress proxy never connects to.
fn remember_core(state: &AppState, peer: Option<SocketAddr>) {
    if let Some(peer) = peer {
        state.sandbox.protected.add(peer.ip());
    }
}

fn content_refusal(state: &AppState, execution_id: &str, signed: &str, r: Refusal) -> Response {
    // Codes and the hash only; never a file's content.
    tracing::warn!(
        execution_id,
        content_hash = signed,
        code = r.code,
        details = %serde_json::Value::Object(r.details.clone()),
        "content refused"
    );
    state
        .metrics
        .executions_total
        .with_label_values(&["content_refused"])
        .inc();
    envelope(
        StatusCode::from_u16(r.status).unwrap_or(StatusCode::UNPROCESSABLE_ENTITY),
        r.code,
        r.message,
        r.details,
    )
}

/// The message of a `sandbox_unavailable` refusal: that nothing runs, and
/// why ([`SandboxStatus::cause`], whose reasons name their remedy).
pub fn sandbox_unavailable_message(status: &crate::sandbox::SandboxStatus) -> String {
    format!(
        "the runner's sandbox self-test has not passed; nothing runs until it does ({})",
        status
            .cause()
            .unwrap_or_else(|| "the self-test has not run yet".to_string())
    )
}

/// `503 sandbox_unavailable` (with the failed checks) while the self-test
/// has not passed.
fn sandbox_unavailable(state: &AppState) -> Option<Response> {
    let status = state.sandbox.status();
    if status.ready() {
        return None;
    }
    state
        .metrics
        .executions_total
        .with_label_values(&["sandbox_unavailable"])
        .inc();
    let mut details = serde_json::Map::new();
    details.insert(
        "checks".into(),
        serde_json::to_value(status.failed()).unwrap_or_default(),
    );
    Some(envelope(
        StatusCode::SERVICE_UNAVAILABLE,
        "sandbox_unavailable",
        sandbox_unavailable_message(&status),
        details,
    ))
}

/// `503 runner_busy`: no slot freed up in time; nothing ran.
fn runner_busy(state: &AppState, tenant_id: &str) -> Response {
    tracing::warn!(tenant_id, "no run slot freed up in time");
    state
        .metrics
        .executions_total
        .with_label_values(&["runner_busy"])
        .inc();
    let mut r = envelope(
        StatusCode::SERVICE_UNAVAILABLE,
        "runner_busy",
        "the skill runner is running as many scripts as it may (for this tenant, or in all); \
         nothing ran, try again"
            .into(),
        Default::default(),
    );
    r.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from_static("1"),
    );
    r
}

fn auth_failure(state: &AppState, err: AuthError) -> Response {
    tracing::warn!(error = %err, code = err.code(), "execution token refused");
    state
        .metrics
        .executions_total
        .with_label_values(&["auth_error"])
        .inc();
    // Nothing ran: the Core Gateway mints again for the instance named.
    let (status, details) = refusal_of(state, &err);
    envelope(status, err.code(), err.to_string(), details)
}

// Custom IntoResponse for the success path that lets us bypass the
// otherwise-correct default serializer. Used implicitly above —
// kept explicit for the type signature on `ExecuteResponse`.
impl IntoResponse for ExecuteResponse {
    fn into_response(self) -> Response {
        (StatusCode::OK, Json(self)).into_response()
    }
}
