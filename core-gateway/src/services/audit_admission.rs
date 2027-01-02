// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Audit admission: no governed call without a place for its evidence
//!
//! Every governed call leaves a proxy_logs row: the audit record, the hash
//! chain and the source of run evidence. This module makes the writer's
//! capacity a condition of the call, decided before anything leaves the
//! gateway.
//!
//! ## Where the evidence is, at each point of a call
//!
//! 1. **Admission, before any upstream side effect.** The call takes an
//!    *audit slot*: one unit of the writer's [`Custody`]. It waits for one,
//!    up to `BRUTOR_AUDIT_ADMISSION_WAIT_MS`, while the writer's capacity is
//!    held by rows that are not yet durable. When the wait runs out, or at
//!    once when the writer can make nothing durable (Postgres, the Redis
//!    spool and the local spill all refusing), the call is refused with 503
//!    and `Retry-After`, and the upstream never sees it.
//! 2. **Hand-off, once the row is built.** For a plain response that is
//!    before the response is returned; for a streamed one, when the stream
//!    ends (the row carries what the stream carried). The row takes over the
//!    call's slot, so a call that was admitted always has its place: the
//!    hand-off never fails and never drops. The slot of a streamed response
//!    lives as long as its body.
//! 3. **Durable.** The writer lands the row in Postgres, or spools it to
//!    Redis, or appends it to the local spill (fsync'd). Only then is its
//!    unit given back. So the writer's capacity is spent on rows that are
//!    not yet durable, and a writer that cannot make rows durable stops
//!    admitting calls instead of piling them up.
//!
//! The response is not held until step 3. Holding it would put a database
//! (or fsync) round trip in front of every plain response, could not apply
//! to a streamed one (its content is with the client before its row
//! exists), and on a failure would turn an upstream side effect that did
//! happen into an error the client may retry. Between steps 2 and 3 the row
//! is in the writer's memory only: a process that is killed then (SIGKILL,
//! out of memory, power) loses it. That is reported, not silent: the
//! process's spill directory has no `CLEAN` marker, and the process that
//! adopts it raises a critical alert with the number of rows the stopped
//! one last reported in memory (`services::audit_wal`). A graceful stop
//! drains every row to one of the three stores.
//!
//! ## Policy
//!
//! `BRUTOR_AUDIT_LOSS_POLICY`:
//!
//! * `fail_closed` (the default): admission as above; a row is never
//!   discarded while the process runs. A row the writer holds while every
//!   store refuses waits in memory and is retried, and no new call is
//!   admitted meanwhile.
//! * `shed`: availability over evidence, an operator's explicit choice,
//!   logged at every start. Calls are admitted without a slot; a row the
//!   writer has no room for, or cannot make durable, is discarded. Every
//!   discarded row is counted (`brutor_audit_rows_lost_total`), logged, and
//!   raised as a critical Inbox item for its tenant; a discarded row that
//!   was already chain-stamped is declared, so the chain verifier reports
//!   the gap.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use futures::future::BoxFuture;
use tower::{Layer, Service};

use crate::services::SharedState;
use crate::services::audit_wal::{Intent, IntentLog};
use crate::services::tenant_limits::{self, NotNow, Place, Places, Taken};

/// What the writer does when it cannot keep a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LossPolicy {
    /// Refuse calls rather than lose evidence (the default).
    #[default]
    FailClosed,
    /// Lose evidence rather than refuse calls, reporting every loss.
    Shed,
}

impl LossPolicy {
    pub const ACCEPTED: &'static str = "fail_closed or shed";

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "fail_closed" => Some(Self::FailClosed),
            "shed" => Some(Self::Shed),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::FailClosed => "fail_closed",
            Self::Shed => "shed",
        }
    }
}

/// Why a call was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Every slot was held for the whole wait.
    Busy,
    /// The writer can make nothing durable right now.
    Unavailable,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Unavailable => "unavailable",
        }
    }

    /// Seconds a client should wait before trying again.
    pub fn retry_after_secs(self) -> u32 {
        match self {
            Self::Busy => 1,
            Self::Unavailable => 5,
        }
    }
}

/// The writer's capacity, in rows it holds that are not yet durable plus
/// the slots of calls in flight. Shared by the admission layer and the
/// writer: a slot is taken at admission, carried over to the call's row at
/// hand-off, and given back when that row is durable.
pub struct Custody {
    capacity: usize,
    outstanding: AtomicUsize,
    notify: tokio::sync::Notify,
    /// Set while a batch finds no store that takes it; cleared by the first
    /// store that does.
    failing: AtomicBool,
    policy: LossPolicy,
    refused_busy: AtomicU64,
    refused_unavailable: AtomicU64,
    peak: AtomicUsize,
    /// Where admitted calls' intents go: the spill directory's intent log.
    intents: std::sync::OnceLock<Arc<IntentLog>>,
}

impl Custody {
    pub fn new(capacity: usize, policy: LossPolicy) -> Self {
        Self {
            capacity: capacity.max(1),
            outstanding: AtomicUsize::new(0),
            notify: tokio::sync::Notify::new(),
            failing: AtomicBool::new(false),
            policy,
            refused_busy: AtomicU64::new(0),
            refused_unavailable: AtomicU64::new(0),
            peak: AtomicUsize::new(0),
            intents: std::sync::OnceLock::new(),
        }
    }

    /// Record every admitted call's intent in `log` before it proceeds.
    pub fn set_intent_log(&self, log: Arc<IntentLog>) {
        let _ = self.intents.set(log);
    }

    pub fn intent_log(&self) -> Option<&Arc<IntentLog>> {
        self.intents.get()
    }

    pub fn policy(&self) -> LossPolicy {
        self.policy
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Slots held plus rows not yet durable.
    pub fn outstanding(&self) -> usize {
        self.outstanding.load(Ordering::Acquire)
    }

    /// The most [`Self::outstanding`] has been.
    pub fn peak(&self) -> usize {
        self.peak.load(Ordering::Relaxed)
    }

    pub fn is_failing(&self) -> bool {
        self.failing.load(Ordering::Acquire)
    }

    pub fn refused(&self, why: Refusal) -> u64 {
        match why {
            Refusal::Busy => self.refused_busy.load(Ordering::Relaxed),
            Refusal::Unavailable => self.refused_unavailable.load(Ordering::Relaxed),
        }
    }

    /// The writer found no store for a batch (`true`) or a store took one
    /// (`false`).
    pub fn set_failing(&self, failing: bool) {
        let was = self.failing.swap(failing, Ordering::AcqRel);
        if was != failing {
            metrics::gauge!("brutor_audit_persist_failing").set(if failing { 1.0 } else { 0.0 });
            if failing {
                tracing::error!(
                    "audit writer: no store takes evidence (Postgres, the Redis spool and the \
                     local spill all refuse); governed calls are refused until one does"
                );
            } else {
                tracing::info!("audit writer: evidence is being persisted again");
                // Waiters re-check: admission is possible again.
                self.notify.notify_waiters();
            }
        }
    }

    fn note(&self, now: usize) {
        self.peak.fetch_max(now, Ordering::Relaxed);
        metrics::gauge!("brutor_audit_outstanding").set(now as f64);
    }

    /// Take one unit if there is room, without waiting.
    fn try_take(&self) -> bool {
        let mut cur = self.outstanding.load(Ordering::Acquire);
        loop {
            if cur >= self.capacity {
                return false;
            }
            match self.outstanding.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.note(cur + 1);
                    return true;
                }
                Err(now) => cur = now,
            }
        }
    }

    /// Admit one call: a slot, waiting up to `wait` for room.
    pub async fn admit(self: &Arc<Self>, wait: Duration) -> Result<Arc<AuditSlot>, Refusal> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if self.is_failing() {
                self.refused_unavailable.fetch_add(1, Ordering::Relaxed);
                return Err(Refusal::Unavailable);
            }
            // Register before the check, so a release between the check and
            // the wait is not missed.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.try_take() {
                return Ok(Arc::new(AuditSlot {
                    custody: self.clone(),
                    unit: AtomicBool::new(true),
                    intent: std::sync::OnceLock::new(),
                    open: std::sync::OnceLock::new(),
                    call: Default::default(),
                }));
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                self.refused_busy.fetch_add(1, Ordering::Relaxed);
                return Err(Refusal::Busy);
            }
        }
    }

    /// Charge one row that came without a slot (a second row of a call, a
    /// row built after its call's scope ended, a background job's row).
    /// Under `fail_closed` it is always accepted (the call already
    /// happened), so `outstanding` may pass the capacity for a moment;
    /// admission stops until it is back under. Under `shed` a row past the
    /// capacity is refused: the caller discards it as a loss.
    pub fn charge(&self) -> bool {
        match self.policy {
            LossPolicy::FailClosed => {
                let now = self.outstanding.fetch_add(1, Ordering::AcqRel) + 1;
                self.note(now);
                true
            }
            LossPolicy::Shed => self.try_take(),
        }
    }

    /// `n` rows are durable (or, under `shed`, discarded): their units come
    /// back.
    pub fn release(&self, n: usize) {
        if n == 0 {
            return;
        }
        let prev = self.outstanding.fetch_sub(n, Ordering::AcqRel);
        debug_assert!(prev >= n, "audit custody released more than it held");
        self.note(prev.saturating_sub(n));
        self.notify.notify_waiters();
    }
}

/// One admitted call's unit of [`Custody`]. Handed to the call's first row
/// (see [`take_scope_unit`]); given back when dropped unused.
pub struct AuditSlot {
    custody: Arc<Custody>,
    unit: AtomicBool,
    /// The call's durable intent, once written.
    intent: std::sync::OnceLock<Arc<IntentHandle>>,
    /// The open call it is of its tenant's.
    open: std::sync::OnceLock<OpenCall>,
    /// The governed call it is for the tenant's plan.
    call: crate::services::governed_calls::CallOfRequest,
}

impl AuditSlot {
    /// The slot of a call that takes no unit (`shed`): its rows are charged
    /// one by one, and it holds what else belongs to the call.
    fn without_unit(custody: Arc<Custody>) -> Arc<Self> {
        Arc::new(Self {
            custody,
            unit: AtomicBool::new(false),
            intent: std::sync::OnceLock::new(),
            open: std::sync::OnceLock::new(),
            call: Default::default(),
        })
    }

    pub fn call(&self) -> &crate::services::governed_calls::CallOfRequest {
        &self.call
    }

    /// Move the unit to a row. `false` when it already moved.
    pub fn take_unit(&self) -> bool {
        self.unit.swap(false, Ordering::AcqRel)
    }

    pub fn intent(&self) -> Option<&Arc<IntentHandle>> {
        self.intent.get()
    }
}

impl Drop for AuditSlot {
    fn drop(&mut self) {
        if self.unit.swap(false, Ordering::AcqRel) {
            self.custody.release(1);
        }
        // Every holder of the slot is gone: the handler, its body, the tasks
        // it spawned in the call. No row of the call is still to be built.
        if let Some(i) = self.intent.get() {
            i.call_ended();
        }
    }
}

/// An admitted call's intent: done once the call has ended and every row it
/// built is durable. A row that is lost keeps the intent open, so the next
/// process records the call as interrupted.
pub struct IntentHandle {
    id: String,
    file: u64,
    log: Arc<IntentLog>,
    rows: AtomicUsize,
    ended: AtomicBool,
    failed: AtomicBool,
    done: AtomicBool,
}

impl IntentHandle {
    pub fn id(&self) -> &str {
        &self.id
    }

    /// A row of the call was handed to the writer.
    pub fn row_started(&self) {
        self.rows.fetch_add(1, Ordering::AcqRel);
    }

    /// A row of the call is durable (`true`) or lost (`false`).
    pub fn row_settled(&self, durable: bool) {
        if !durable {
            self.failed.store(true, Ordering::Release);
        }
        self.rows.fetch_sub(1, Ordering::AcqRel);
        self.maybe_done();
    }

    fn call_ended(&self) {
        self.ended.store(true, Ordering::Release);
        self.maybe_done();
    }

    fn maybe_done(&self) {
        if self.ended.load(Ordering::Acquire)
            && self.rows.load(Ordering::Acquire) == 0
            && !self.failed.load(Ordering::Acquire)
            && !self.done.swap(true, Ordering::AcqRel)
        {
            self.log.done(&self.id, self.file);
        }
    }
}

impl IntentHandle {
    /// The call was classified further once its request was read: its
    /// intent records the subtype, so the row of the call as interrupted, if
    /// it comes to that, carries it (`IntentLog::classify`).
    pub fn classify(&self, proxy_subtype: &str) {
        self.log.classify(&self.id, proxy_subtype);
    }
}

/// Classify the call being handled further, once its request was read
/// (`IntentHandle::classify`). Nothing outside an admitted call.
pub fn classify_call(proxy_subtype: &'static str) {
    if let Some(i) = current_intent() {
        i.classify(proxy_subtype);
    }
}

/// The intent of the call being handled, for a row of it.
pub fn current_intent() -> Option<Arc<IntentHandle>> {
    AUDIT_SLOT.try_with(|s| s.intent().cloned()).ok().flatten()
}

/// The slot of the call being handled.
pub fn current_call() -> Option<Arc<AuditSlot>> {
    AUDIT_SLOT.try_with(Arc::clone).ok()
}

/// `tokio::spawn`, as part of the current call: the task's rows carry the
/// call's intent and the call is not over until the task is. In a file that
/// writes audit rows a task is spawned with this
/// (`tests/audit_admission_guard.rs`).
pub fn spawn_in_call<F>(fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    // Under the outbound policy of the call's tenant, as the call is.
    let fut = crate::services::outbound_policy::under(
        crate::services::outbound_policy::of_this_work(),
        fut,
    );
    match AUDIT_SLOT.try_with(|s| s.clone()) {
        Ok(slot) => tokio::spawn(AUDIT_SLOT.scope(slot, fut)),
        Err(_) => tokio::spawn(fut),
    }
}

tokio::task_local! {
    /// The admitted call's slot, for the rows built while it is handled.
    static AUDIT_SLOT: Arc<AuditSlot>;
}

/// Run `fut` as part of the call that holds `slot`.
pub async fn scope<F: std::future::Future>(slot: Arc<AuditSlot>, fut: F) -> F::Output {
    AUDIT_SLOT.scope(slot, fut).await
}

/// Take the current call's unit for a row being handed to the writer:
/// `true` when the row now carries it, `false` outside an admitted call or
/// once its unit has gone to an earlier row.
pub fn take_scope_unit() -> bool {
    AUDIT_SLOT.try_with(|s| s.take_unit()).unwrap_or(false)
}

// ---------------------------------------------------------------------------
// The layer
// ---------------------------------------------------------------------------

/// Paths that are not governed calls: probes, the audit and evidence
/// readers (an operator reads them during the very incident that fills the
/// writer), the public documents and the media links. Everything else is
/// admitted through [`Custody`]. `tests/audit_admission_guard.rs` holds that
/// no route that writes a proxy_logs row is mounted under one of these.
pub const NOT_GOVERNED: &[&str] = &[
    "/health",
    "/healthz",
    "/v1/audit/",
    "/v1/evidence/",
    "/.well-known/brutor-evidence-keys.json",
    "/v1/assets/",
    "/v1/media/",
    "/v1/runs/",
    "/v1/assurance/",
    "/docs",
    "/api-docs/",
];

/// Whether a request is a governed call, admitted through the writer's
/// custody.
pub fn is_governed(method: &Method, path: &str) -> bool {
    if method == Method::OPTIONS {
        return false;
    }
    !NOT_GOVERNED.iter().any(|p| {
        if p.ends_with('/') {
            path.starts_with(p) || path == &p[..p.len() - 1]
        } else {
            path == *p || path.starts_with(&format!("{p}/"))
        }
    })
}

// ---------------------------------------------------------------------------
// The route's classification
// ---------------------------------------------------------------------------

/// What a governed route is, as its rows record it: the proxy type and, for
/// a credential exchange, the subtype.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteClass {
    pub proxy_type: &'static str,
    pub proxy_subtype: Option<&'static str>,
}

/// The surface a governed path belongs to.
const SURFACES: &[(&str, &str)] = &[
    ("/v1/proxy/llm", "llm"),
    ("/v1/proxy/files", "llm"),
    ("/v1/messages", "llm"),
    ("/v1beta/", "llm"),
    ("/v1/proxy/vmcp", "virtual-mcp"),
    ("/v1/proxy/mcp", "mcp"),
    ("/v1/proxy/skills", "skill"),
    ("/v1/proxy/oauth", "oauth"),
    ("/v1/proxy/a2a", "a2a"),
    ("/a2a/", "a2a"),
    ("/v1/portal", "portal"),
    ("/v1/approvals", "approval"),
    ("/v1/internal/approvals", "approval"),
];

/// Classify a governed call's route when it is admitted, before any of it
/// runs: the classification its intent records, and so the row of the call
/// as interrupted if the gateway stops while it is in flight.
///
/// A credential exchange is classified as one here, by its route, not when
/// it completes:
///
/// * `POST /v1/auth/token`: type `oauth`, subtype `token_exchange`;
/// * `POST /v1/proxy/oauth/{server}/{idp}/token`: type `oauth`, subtype
///   `token_request` (`proxy_subtype::TOKEN_REQUEST`). The grant is in the
///   body, which is read by the handler, not here: once it is parsed the
///   handler classifies the call by it ([`classify_call`]). Until then every
///   request to that endpoint asks for a credential, so the row is a
///   credential exchange whichever grant it would have run, and the identity
///   views leave it out of an AI System's calls by type and subtype;
/// * `POST /v1/portal/oauth/{server}/{idp}/connect` (a person connecting a
///   server in the Portal): type `oauth`, subtype `authorization_code`.
///
/// The gateway's client-credentials grant for an MCP server's service token
/// is not a route: it runs inside the MCP call it serves, which is that
/// call's row (`proxy_logger::ExchangeInFlight` types the grant's own row).
pub fn classify_route(method: &str, path: &str) -> RouteClass {
    use crate::constants::{proxy, proxy_subtype};
    let exchange = |subtype| RouteClass {
        proxy_type: proxy::OAUTH,
        proxy_subtype: Some(subtype),
    };
    if method == "POST" {
        if path == crate::routes::auth_token::PATH {
            return exchange(proxy_subtype::TOKEN_EXCHANGE);
        }
        let under = |prefix: &str, last: &str| {
            path.strip_prefix(prefix).is_some_and(|rest| {
                let parts: Vec<&str> = rest.split('/').collect();
                matches!(parts.as_slice(), [server, idp, l]
                    if !server.is_empty() && !idp.is_empty() && *l == last)
            })
        };
        if under("/v1/proxy/oauth/", "token") {
            return exchange(proxy_subtype::TOKEN_REQUEST);
        }
        if under("/v1/portal/oauth/", "connect") {
            return exchange(proxy_subtype::AUTHORIZATION_CODE);
        }
    }
    RouteClass {
        proxy_type: SURFACES
            .iter()
            .find(|(p, _)| path.starts_with(p))
            .map(|(_, s)| *s)
            .unwrap_or("gateway"),
        proxy_subtype: None,
    }
}

/// The 503 a call gets when it is not admitted.
pub fn refusal_response(why: Refusal) -> Response {
    let message = match why {
        Refusal::Busy => {
            "The gateway is not admitting governed calls right now: its audit writer is at \
             capacity. Nothing was sent upstream; retry after the interval in Retry-After."
        }
        Refusal::Unavailable => {
            "The gateway is not admitting governed calls right now: it cannot record their \
             evidence (the audit store, its spool and its local spill are all unavailable). \
             Nothing was sent upstream; retry after the interval in Retry-After."
        }
    };
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(serde_json::json!({
            "error": {
                "type": "audit_unavailable",
                "code": format!("audit_{}", why.as_str()),
                "message": message,
            }
        })),
    )
        .into_response();
    resp.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        HeaderValue::from(why.retry_after_secs()),
    );
    resp
}

#[derive(Clone)]
pub struct AuditAdmissionLayer {
    state: SharedState,
    arriving: Arc<Places>,
}

impl AuditAdmissionLayer {
    pub fn new(state: SharedState) -> Self {
        // A quarter of the places of this process.
        let capacity = state.background_writer.custody().capacity();
        Self {
            state,
            arriving: Arc::new(Places::new(capacity / 4)),
        }
    }
}

impl<S> Layer<S> for AuditAdmissionLayer {
    type Service = AuditAdmission<S>;
    fn layer(&self, inner: S) -> Self::Service {
        AuditAdmission {
            inner,
            state: self.state.clone(),
            arriving: self.arriving.clone(),
        }
    }
}

#[derive(Clone)]
pub struct AuditAdmission<S> {
    inner: S,
    state: SharedState,
    arriving: Arc<Places>,
}

impl<S> Service<Request<Body>> for AuditAdmission<S>
where
    S: Service<Request<Body>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        // The clone that was readied is the one called.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let custody = self.state.background_writer.custody().clone();
        let usage_gate = self.state.background_writer.usage_gate().clone();
        let wait = self.state.config.audit_admission_wait;
        let state = self.state.clone();
        let arriving = self.arriving.clone();
        Box::pin(async move {
            if !is_governed(req.method(), req.uri().path()) {
                return inner.call(req).await;
            }
            // The usage ledger first, under either policy: a call whose usage
            // row would have no place is not made (`services::usage_spool`).
            if usage_gate.is_refusing() {
                usage_gate.note_refused();
                tracing::warn!(
                    path = %req.uri().path(),
                    "governed call refused: the usage ledger holds rows no store takes"
                );
                return Ok(crate::services::usage_spool::refusal_response());
            }
            let open = match OpenCall::arrives(&state, &arriving).await {
                Ok(open) => open,
                // Its body is not read for an id: there is too much of it.
                Err(over) => {
                    let answer = over.answer(req.uri().path(), serde_json::Value::Null);
                    // The tenant layer answers it, and knows of the refusal.
                    crate::services::tenant_gate::refuse(over.block());
                    return Ok(answer);
                }
            };
            if custody.policy() == LossPolicy::Shed {
                let slot = AuditSlot::without_unit(custody);
                slot.of(open);
                return serve_in(slot, inner.call(req)).await;
            }
            let refuse = |why: Refusal, req: &Request<Body>| {
                metrics::counter!("brutor_audit_admission_refused_total", "reason" => why.as_str())
                    .increment(1);
                tracing::warn!(
                    reason = why.as_str(),
                    path = %req.uri().path(),
                    "governed call refused: no audit slot"
                );
                refusal_response(why)
            };
            let mut req = req;
            let slot = match custody.admit(wait).await {
                Ok(slot) => slot,
                Err(why) => return Ok(refuse(why, &req)),
            };
            slot.of(open);
            // The call's intent, on the device before anything of the call
            // runs: who called, with what, on which route.
            if let Some(log) = custody.intent_log() {
                // The client's address as every row records it: the one
                // extractor that reads the peer (`BRUTOR_TRUSTED_PROXIES`).
                let (mut parts, body) = req.into_parts();
                let client_ip = {
                    use axum::extract::FromRequestParts;
                    crate::routes::request::Caller::from_request_parts(&mut parts, &state)
                        .await
                        .ok()
                        .and_then(|c| c.ip())
                };
                let req_rebuilt = Request::from_parts(parts, body);
                let intent = intent_of(&req_rebuilt, client_ip);
                req = req_rebuilt;
                let written = match tokio::time::timeout(wait, log.begin(&intent)).await {
                    Ok(r) => r,
                    Err(_) => Err("not on the device within the admission wait".to_string()),
                };
                match written {
                    Ok(file) => {
                        let _ = slot.intent.set(Arc::new(IntentHandle {
                            id: intent.id,
                            file,
                            log: log.clone(),
                            rows: AtomicUsize::new(0),
                            ended: AtomicBool::new(false),
                            failed: AtomicBool::new(false),
                            done: AtomicBool::new(false),
                        }));
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "audit intent not written; refusing the call");
                        metrics::counter!("brutor_audit_intent_failures_total").increment(1);
                        return Ok(refuse(Refusal::Unavailable, &req));
                    }
                }
            }
            serve_in(slot, inner.call(req)).await
        })
    }
}

/// Serve a call that holds `slot`. The slot lives as long as the body: a
/// streamed response keeps its place until it ends.
async fn serve_in<E>(
    slot: Arc<AuditSlot>,
    call: impl std::future::Future<Output = Result<Response, E>>,
) -> Result<Response, E> {
    let resp = scope(slot.clone(), call).await?;
    let (parts, body) = resp.into_parts();
    Ok(Response::from_parts(
        parts,
        Body::new(SlotBody {
            body: Some(body),
            slot,
        }),
    ))
}

// ---------------------------------------------------------------------------
// The tenant's share of open calls
// ---------------------------------------------------------------------------

/// A call at a tenant's address, which is one of its open calls
/// (`services::tenant_limits`) from the moment authentication lets it pass
/// ([`take_share`]) until it is over. A call of this gateway to itself is part
/// of the call it serves; one of the installation's own services or staff is
/// nobody's.
///
/// Until then it is only arriving: its body may still be on its way, and
/// nobody knows who sends it. Of those each tenant has a part of this
/// process's places, so that slow senders do not take everybody's.
struct OpenCall {
    state: SharedState,
    tenant_id: String,
    arriving: std::sync::Mutex<Option<Place>>,
    share: tokio::sync::OnceCell<Taken>,
}

impl OpenCall {
    async fn arrives(
        state: &SharedState,
        places: &Places,
    ) -> Result<Option<Self>, tenant_limits::Over> {
        use crate::services::address;
        let tenant = address::tenant().filter(|_| address::is_public());
        let Some(tenant_id) = tenant.filter(|_| state.tenant_limits.on()) else {
            return Ok(None);
        };
        let Some(place) = places.enter(&tenant_id, Duration::ZERO).await else {
            return Err(tenant_limits::Over::arriving());
        };
        Ok(Some(Self {
            state: state.clone(),
            tenant_id,
            arriving: std::sync::Mutex::new(Some(place)),
            share: tokio::sync::OnceCell::new(),
        }))
    }

    async fn take(&self) -> Result<Taken, NotNow> {
        let take = || {
            tenant_limits::take(
                self.state.tenant_limits.as_ref(),
                &self.state.db,
                &self.state.usage_state,
                &self.tenant_id,
                tenant_limits::Share::OPEN_CALLS,
            )
        };
        match take().await {
            // A call that has just been answered gives its slot back a moment
            // later: a client that calls one by one is not over its share.
            Err(NotNow::Over(_)) => {
                tokio::time::sleep(Duration::from_millis(30)).await;
                take().await
            }
            taken => taken,
        }
    }
}

impl AuditSlot {
    fn of(&self, open: Option<OpenCall>) {
        if let Some(open) = open {
            let _ = self.open.set(open);
        }
    }
}

/// The call being handled takes its part of its tenant's share, once. Asked by
/// authentication when nothing else refuses the caller
/// (`tenant_gate::judge_caller`).
pub async fn take_share() -> Result<(), NotNow> {
    let slot = current_call();
    let Some(open) = slot.as_ref().and_then(|slot| slot.open.get()) else {
        return Ok(());
    };
    open.share.get_or_try_init(|| open.take()).await?;
    open.arriving
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    Ok(())
}

/// A response body that holds its call's slot until it is dropped, and is
/// polled (and dropped) inside the call's scope, so a row a streamed body
/// builds belongs to the call.
struct SlotBody {
    body: Option<Body>,
    slot: Arc<AuditSlot>,
}

impl http_body::Body for SlotBody {
    type Data = axum::body::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        let slot = this.slot.clone();
        match this.body.as_mut() {
            Some(b) => AUDIT_SLOT.sync_scope(slot, || std::pin::Pin::new(b).poll_frame(cx)),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.as_ref().is_none_or(|b| b.is_end_stream())
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body
            .as_ref()
            .map(|b| b.size_hint())
            .unwrap_or_else(|| http_body::SizeHint::with_exact(0))
    }
}

impl Drop for SlotBody {
    fn drop(&mut self) {
        if let Some(body) = self.body.take() {
            let slot = self.slot.clone();
            AUDIT_SLOT.sync_scope(slot, move || drop(body));
        }
    }
}

/// What the request says about the call, before any of it runs.
fn intent_of(req: &Request<Body>, client_ip: Option<String>) -> Intent {
    use sha2::{Digest, Sha256};
    let h = req.headers();
    let header = |name: &str| {
        h.get(name)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let digest = |v: &str| format!("{:x}", Sha256::digest(v.as_bytes()));
    let bearer =
        header("authorization").and_then(|a| a.strip_prefix("Bearer ").map(str::to_string));
    let (credential_kind, credential_digest) = if let Some(v) = bearer {
        (Some("bearer".to_string()), Some(digest(&v)))
    } else if let Some(v) = header(crate::constants::headers::X_API_KEY) {
        (Some("api_key_header".to_string()), Some(digest(&v)))
    } else if let Some(v) = header(crate::constants::headers::X_GATEWAY_AUTHORIZATION) {
        let v = v.strip_prefix("Bearer ").unwrap_or(&v).to_string();
        (Some("gateway_jwt".to_string()), Some(digest(&v)))
    } else {
        (None, None)
    };
    let class = classify_route(req.method().as_str(), req.uri().path());
    Intent {
        proxy_type: class.proxy_type.to_string(),
        proxy_subtype: class.proxy_subtype.map(str::to_string),
        id: format!("intent-{}", ulid::Ulid::new()),
        tenant_id: req
            .extensions()
            .get::<crate::middleware::tenant::TenantContext>()
            .map(|c| c.tenant_id.clone())
            .or_else(|| header("x-tenant-id")),
        method: req.method().as_str().to_string(),
        path: req.uri().path().to_string(),
        client_ip,
        user_agent: header("user-agent"),
        credential_kind,
        credential_digest,
        run_id: crate::services::run_identity::presented_run_id(header),
        correlation_id: header(crate::constants::headers::X_CORRELATION_ID),
        admitted_at: brutor_time::UtcDateTime::now(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_policy_reads_its_two_values_and_nothing_else() {
        assert_eq!(
            LossPolicy::parse("fail_closed"),
            Some(LossPolicy::FailClosed)
        );
        assert_eq!(LossPolicy::parse("shed"), Some(LossPolicy::Shed));
        assert_eq!(LossPolicy::parse("drop"), None);
        assert_eq!(LossPolicy::parse(""), None);
        assert_eq!(LossPolicy::parse("FAIL_CLOSED"), None);
    }

    #[test]
    fn governed_paths_are_everything_but_the_readers_and_probes() {
        for p in [
            "/v1/proxy/llm/chat/completions",
            "/v1/proxy/mcp/s1",
            "/v1/messages",
            "/v1beta/models/gemini:generateContent",
            "/a2a/t/card/message:send",
            "/v1/approvals/x/approve",
            "/v1/portal/chat",
            "/v1/ingest/otel/v1/traces",
            "/v1/healthx",
        ] {
            assert!(is_governed(&Method::POST, p), "{p}");
        }
        for p in [
            "/health",
            "/healthz",
            "/v1/audit/chains",
            "/v1/audit",
            "/v1/evidence/verify",
            "/.well-known/brutor-evidence-keys.json",
            "/v1/runs/r1",
            "/v1/media/abc",
        ] {
            assert!(!is_governed(&Method::GET, p), "{p}");
        }
        assert!(!is_governed(
            &Method::OPTIONS,
            "/v1/proxy/llm/chat/completions"
        ));
    }

    #[tokio::test]
    async fn a_slot_comes_back_when_its_call_ends_without_a_row() {
        let c = Arc::new(Custody::new(1, LossPolicy::FailClosed));
        let s = c.admit(Duration::from_millis(10)).await.unwrap();
        assert_eq!(c.outstanding(), 1);
        drop(s);
        assert_eq!(c.outstanding(), 0);
    }

    #[tokio::test]
    async fn a_slot_moves_to_the_first_row_only() {
        let c = Arc::new(Custody::new(4, LossPolicy::FailClosed));
        let s = c.admit(Duration::from_millis(10)).await.unwrap();
        let (first, second) =
            scope(s.clone(), async { (take_scope_unit(), take_scope_unit()) }).await;
        assert!(first && !second);
        drop(s);
        // The unit went with the row: still held until the row is durable.
        assert_eq!(c.outstanding(), 1);
        c.release(1);
        assert_eq!(c.outstanding(), 0);
        assert!(!take_scope_unit(), "no unit outside a call");
    }

    #[tokio::test]
    async fn a_full_custody_makes_a_call_wait_and_then_refuses_it() {
        let c = Arc::new(Custody::new(1, LossPolicy::FailClosed));
        let held = c.admit(Duration::from_millis(10)).await.unwrap();
        let t0 = tokio::time::Instant::now();
        let r = c.admit(Duration::from_millis(150)).await;
        assert_eq!(r.err(), Some(Refusal::Busy));
        assert!(
            t0.elapsed() >= Duration::from_millis(150),
            "it waited the bound"
        );
        // Room comes back during the wait: admitted.
        let c2 = c.clone();
        let waiter = tokio::spawn(async move { c2.admit(Duration::from_secs(5)).await.is_ok() });
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(held);
        assert!(waiter.await.unwrap());
        assert_eq!(c.refused(Refusal::Busy), 1);
    }

    #[tokio::test]
    async fn nothing_is_admitted_while_no_store_takes_evidence() {
        let c = Arc::new(Custody::new(100, LossPolicy::FailClosed));
        c.set_failing(true);
        let t0 = tokio::time::Instant::now();
        assert_eq!(
            c.admit(Duration::from_secs(5)).await.err(),
            Some(Refusal::Unavailable)
        );
        assert!(t0.elapsed() < Duration::from_secs(1), "refused at once");
        c.set_failing(false);
        assert!(c.admit(Duration::from_millis(10)).await.is_ok());
    }

    #[test]
    fn fail_closed_never_refuses_a_row_and_shed_refuses_past_capacity() {
        let fc = Custody::new(1, LossPolicy::FailClosed);
        assert!(
            fc.charge() && fc.charge(),
            "a row of a call that happened is kept"
        );
        assert_eq!(fc.outstanding(), 2);
        let shed = Custody::new(1, LossPolicy::Shed);
        assert!(shed.charge());
        assert!(!shed.charge(), "past capacity: discarded (and reported)");
    }

    #[test]
    fn a_refusal_is_a_503_with_retry_after() {
        for why in [Refusal::Busy, Refusal::Unavailable] {
            let r = refusal_response(why);
            assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                r.headers().get("retry-after").unwrap(),
                &why.retry_after_secs().to_string()
            );
        }
    }

    /// Every credential exchange that is a route is classified as one when
    /// it is admitted, by its route: the row of the call as interrupted
    /// carries the subtype the identity views leave out. Anything else on
    /// those paths keeps its surface and no subtype.
    #[test]
    fn a_credential_exchange_is_classified_by_its_route_at_admission() {
        use crate::constants::{proxy::OAUTH, proxy_subtype as st};
        let class = |m: &str, p: &str| {
            let c = classify_route(m, p);
            (c.proxy_type, c.proxy_subtype)
        };
        assert_eq!(
            class("POST", "/v1/auth/token"),
            (OAUTH, Some(st::TOKEN_EXCHANGE))
        );
        // The grant is read from the body later: until then, a token request.
        assert_eq!(
            class("POST", "/v1/proxy/oauth/srv-1/idp-1/token"),
            (OAUTH, Some(st::TOKEN_REQUEST))
        );
        assert_eq!(
            class("POST", "/v1/portal/oauth/srv-1/idp-1/connect"),
            (OAUTH, Some(st::AUTHORIZATION_CODE))
        );
        // Other routes of the proxy, other methods and other shapes are not
        // exchanges.
        assert_eq!(class("GET", "/v1/auth/token"), ("gateway", None));
        for (m, p) in [
            ("GET", "/v1/proxy/oauth/srv-1/idp-1/token"),
            ("POST", "/v1/proxy/oauth/srv-1/idp-1/revoke"),
            ("POST", "/v1/proxy/oauth/srv-1/idp-1/register"),
            ("POST", "/v1/proxy/oauth/srv-1/token"),
            ("POST", "/v1/proxy/oauth//idp-1/token"),
            ("POST", "/v1/proxy/oauth/srv-1/idp-1/token/x"),
        ] {
            assert_eq!(class(m, p), (OAUTH, None), "{m} {p}");
        }
        assert_eq!(class("POST", "/v1/auth/token/x"), ("gateway", None));
        assert_eq!(class("POST", "/v1/proxy/mcp/srv-1"), ("mcp", None));
        assert_eq!(
            class("POST", "/v1/proxy/llm/chat/completions"),
            ("llm", None)
        );
        assert_eq!(class("DELETE", "/v1/portal/oauth/srv-1"), ("portal", None));
    }

    /// Every subtype the classification writes is a credential exchange.
    #[test]
    fn the_route_classification_writes_only_credential_exchange_subtypes() {
        for p in [
            "/v1/auth/token",
            "/v1/proxy/oauth/a/b/token",
            "/v1/portal/oauth/a/b/connect",
        ] {
            let c = classify_route("POST", p);
            assert!(
                crate::constants::proxy_subtype::CREDENTIAL_EXCHANGES
                    .contains(&c.proxy_subtype.unwrap()),
                "{p}"
            );
        }
    }
}
