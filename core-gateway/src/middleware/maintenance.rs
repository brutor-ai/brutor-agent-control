// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//
// Rust-side maintenance gate, the counterpart of the control plane's.
//
// Reads `tenants.maintenance_mode` for the request's tenant via a
// tiny per-tenant TTL cache (1s). The brutor:maintenance NOTIFY
// consumer (wired in main.rs) drops the cached row so a toggle on
// the control plane propagates within milliseconds.
//
// Modes mirror the Python contract:
//   * off       — passthrough
//   * read_only — 503 on POST/PATCH/PUT/DELETE
//   * drain     — same as read_only PLUS Connection: close header
//   * paused    — 503 on every request
//
// Always-allowed prefixes: /health, /healthz, /v1/admin/system/maintenance.
//
// When the mode cannot be read the gate never fails open (the control
// plane's contract, `app/middleware/maintenance.py`):
//   * a read that fails answers with the last mode read for the tenant,
//     however old (an expired entry stays as the last known mode;
//     `invalidate` drops it, because a dropped entry is known to be out of
//     date);
//   * with no last known mode the mode is `unknown`: reads pass, writes are
//     refused with 503 `maintenance_mode_unknown` and `Retry-After: 5`, until
//     a read succeeds. A stored value outside the four modes is `unknown` in
//     the same way;
//   * one warning per failure streak, not one per request.
//
// A refusal is the gateway's coded refusal:
//   {"error": {"type": "maintenance", "code": "maintenance_mode" |
//    "maintenance_mode_unknown", "message": "<a sentence>", "mode": "<mode>"}}
//
// Installed in `main.rs` INSIDE the TenantLayer, because the gate reads
// `TenantContext` out of the request extensions and TenantLayer is what
// puts it there. A request with no tenant context (health probes, the
// OAuth proxy — every path whose rule in `services::tenant_paths` is open) passes
// through ungated, which is deliberate: those paths are how an operator
// reaches a paused deployment.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use futures::future::BoxFuture;
use sqlx::PgPool;
use tower::{Layer, Service};

use crate::services::SharedState;

const CACHE_TTL: Duration = Duration::from_secs(1);

/// The code of the 503 a tenant in maintenance answers; its `mode` says which.
pub const MAINTENANCE_CODE: &str = "maintenance_mode";
/// The code of the 503 a write gets while the tenant's mode is unknown.
pub const MAINTENANCE_UNKNOWN_CODE: &str = "maintenance_mode_unknown";
/// `Retry-After` on that refusal: about how long a read takes to be retried.
pub const UNKNOWN_RETRY_AFTER_SECS: u32 = 5;

/// A tenant's maintenance mode as the gate knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    ReadOnly,
    Drain,
    Paused,
    /// Not a mode an operator sets: the gate could not read the tenant's mode
    /// and has no earlier reading, or read a value that is not a mode.
    Unknown,
}

impl Mode {
    /// The stored value; anything but the four modes is [`Mode::Unknown`].
    pub fn parse(stored: &str) -> Self {
        match stored {
            "off" => Self::Off,
            "read_only" => Self::ReadOnly,
            "drain" => Self::Drain,
            "paused" => Self::Paused,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::ReadOnly => "read_only",
            Self::Drain => "drain",
            Self::Paused => "paused",
            Self::Unknown => "unknown",
        }
    }
}

/// What the tenants table answers for a tenant: `None` when there is no
/// row, else its `(maintenance_mode, drain_grace_secs)`.
pub type ModeRow = Option<(String, Option<i32>)>;

/// Where the gate reads a tenant's mode from. Production reads Postgres
/// ([`PgModeReader`]); a test answers what it is told to.
pub trait ModeReader: Send + Sync + 'static {
    fn read(&self, tenant_id: &str) -> BoxFuture<'static, Result<ModeRow, String>>;
}

/// The tenants table.
pub struct PgModeReader(pub PgPool);

impl ModeReader for PgModeReader {
    fn read(&self, tenant_id: &str) -> BoxFuture<'static, Result<ModeRow, String>> {
        let pool = self.0.clone();
        let tid = tenant_id.to_string();
        Box::pin(async move {
            sqlx::query_as::<_, (String, Option<i32>)>(
                "SELECT maintenance_mode, drain_grace_secs FROM tenants WHERE id = $1",
            )
            .bind(&tid)
            .fetch_optional(&pool)
            .await
            .map_err(|e| e.to_string())
        })
    }
}

#[derive(Clone)]
struct ModeEntry {
    mode: Mode,
    drain_grace_secs: Option<i32>,
    /// Fresh until then; kept after it as the last known mode.
    expires_at: Instant,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<String, ModeEntry>,
    /// Tenants whose last read failed (one warning per failure streak).
    failing: HashSet<String>,
}

#[derive(Clone)]
pub struct MaintenanceCache {
    inner: Arc<RwLock<Inner>>,
    ttl: Duration,
}

impl Default for MaintenanceCache {
    fn default() -> Self {
        Self::new()
    }
}

impl MaintenanceCache {
    pub fn new() -> Self {
        Self::with_ttl(CACHE_TTL)
    }

    /// A cache whose entries are fresh for `ttl` (a test passes zero to read
    /// on every request).
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Inner::default())),
            ttl,
        }
    }

    /// Drop the cached entry for one tenant (or all, for `None`); the next
    /// request re-reads the row. A dropped entry is known to be out of date,
    /// so it does not answer as the last known mode if the next read fails.
    pub fn invalidate(&self, tenant_id: Option<&str>) {
        // A poisoned lock (a writer panicked holding it) is recovered rather
        // than skipped: skipping would keep an entry an invalidation said is
        // out of date.
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        match tenant_id {
            Some(t) => {
                guard.entries.remove(t);
            }
            None => guard.entries.clear(),
        }
    }

    /// The entry for `tid`, fresh or not.
    fn entry(&self, tid: &str) -> Option<ModeEntry> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.entries.get(tid).cloned()
    }

    fn record(&self, tid: &str, mode: Mode, drain: Option<i32>) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.entries.insert(
            tid.to_string(),
            ModeEntry {
                mode,
                drain_grace_secs: drain,
                expires_at: Instant::now() + self.ttl,
            },
        );
        guard.failing.remove(tid);
    }

    /// A read for `tid` failed: whether it is the first of a streak (the one
    /// that is logged).
    pub fn note_failure(&self, tid: &str) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.failing.insert(tid.to_string())
    }

    /// The tenant's mode and drain grace: a fresh entry, else a read. A
    /// read that fails answers the last mode read, else [`Mode::Unknown`];
    /// never [`Mode::Off`] for a mode that could not be read.
    pub async fn lookup(&self, reader: &dyn ModeReader, tid: &str) -> (Mode, Option<i32>) {
        let last = self.entry(tid);
        if let Some(e) = &last
            && e.expires_at > Instant::now()
        {
            return (e.mode, e.drain_grace_secs);
        }
        match reader.read(tid).await {
            Ok(row) => {
                // No row: TenantLayer answers 404 for a tenant that does not
                // exist, so reaching this gate implies it existed a moment ago.
                let (mode, drain) = match row {
                    None => (Mode::Off, None),
                    Some((stored, drain)) => {
                        let mode = Mode::parse(&stored);
                        if mode == Mode::Unknown {
                            tracing::error!(
                                tenant_id = %tid,
                                mode = %stored.chars().take(64).collect::<String>(),
                                "stored maintenance_mode is not a mode; writes are refused until it is"
                            );
                        }
                        (mode, drain)
                    }
                };
                self.record(tid, mode, drain);
                (mode, drain)
            }
            Err(e) => {
                if self.note_failure(tid) {
                    match &last {
                        Some(l) => tracing::warn!(
                            error = %e,
                            tenant_id = %tid,
                            last_known_mode = l.mode.as_str(),
                            "maintenance lookup failed; answering with the last known mode"
                        ),
                        None => tracing::warn!(
                            error = %e,
                            tenant_id = %tid,
                            "maintenance lookup failed and no mode was read before; writes are refused"
                        ),
                    }
                }
                match last {
                    Some(l) => (l.mode, l.drain_grace_secs),
                    None => (Mode::Unknown, None),
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct MaintenanceLayer {
    reader: Arc<dyn ModeReader>,
    cache: MaintenanceCache,
}

impl MaintenanceLayer {
    pub fn new(state: SharedState, cache: MaintenanceCache) -> Self {
        Self::with_reader(Arc::new(PgModeReader(state.db.clone())), cache)
    }

    /// The gate over `reader` (a test's).
    pub fn with_reader(reader: Arc<dyn ModeReader>, cache: MaintenanceCache) -> Self {
        Self { reader, cache }
    }
}

impl<S> Layer<S> for MaintenanceLayer {
    type Service = MaintenanceMiddleware<S>;
    fn layer(&self, inner: S) -> Self::Service {
        MaintenanceMiddleware {
            inner,
            reader: self.reader.clone(),
            cache: self.cache.clone(),
        }
    }
}

#[derive(Clone)]
pub struct MaintenanceMiddleware<S> {
    inner: S,
    reader: Arc<dyn ModeReader>,
    cache: MaintenanceCache,
}

fn is_always_allowed(path: &str) -> bool {
    path == "/health"
        || path == "/healthz"
        || path == "/ready"
        || path.starts_with("/v1/admin/system/maintenance")
}

fn is_write(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PATCH | Method::PUT | Method::DELETE
    )
}

/// The 503 of a refused request.
///
/// * `X-Brutor-Maintenance-Mode`: the mode token, for the clients' banners.
/// * `Connection: close` in drain.
/// * `Retry-After`: the drain grace when there is one; for an unknown mode,
///   [`UNKNOWN_RETRY_AFTER_SECS`].
fn block_response(mode: Mode, method: &Method, drain_grace_secs: Option<i32>) -> Response {
    let (code, message, retry_after) = match mode {
        Mode::Unknown => (
            MAINTENANCE_UNKNOWN_CODE,
            format!(
                "The tenant's maintenance mode cannot be read right now. {method} is rejected \
                 until it can; reads remain available."
            ),
            Some(UNKNOWN_RETRY_AFTER_SECS),
        ),
        Mode::Paused => (
            MAINTENANCE_CODE,
            "Tenant is in 'paused' maintenance mode. All requests are rejected until an \
             operator toggles it off."
                .to_string(),
            None,
        ),
        _ => (
            MAINTENANCE_CODE,
            format!(
                "Tenant is in '{}' maintenance mode. {method} is rejected; reads remain \
                 available.",
                mode.as_str()
            ),
            if mode == Mode::Drain {
                drain_grace_secs
                    .filter(|s| *s > 0)
                    .and_then(|s| u32::try_from(s).ok())
            } else {
                None
            },
        ),
    };
    let body = serde_json::json!({
        "error": {
            "type": "maintenance",
            "code": code,
            "message": message,
            "mode": mode.as_str(),
        }
    });
    let mut resp = (StatusCode::SERVICE_UNAVAILABLE, axum::Json(body)).into_response();
    let h = resp.headers_mut();
    h.insert(
        "x-brutor-maintenance-mode",
        HeaderValue::from_static(mode.as_str()),
    );
    if mode == Mode::Drain {
        h.insert("connection", HeaderValue::from_static("close"));
    }
    if let Some(secs) = retry_after {
        h.insert("retry-after", HeaderValue::from(secs));
    }
    resp
}

/// Tag `Connection: close` when drain began while the request ran: a
/// request in flight when an operator switched drain on otherwise kept its
/// keep-alive socket on the draining replica, and the client's next write
/// there was refused where a fresh connection would have reached a healthy
/// one. The re-read goes through the same TTL cache as the arrival lookup.
async fn close_if_drain_started(
    cache: &MaintenanceCache,
    reader: &dyn ModeReader,
    tid: &str,
    resp: &mut Response,
) {
    if cache.lookup(reader, tid).await.0 == Mode::Drain {
        resp.headers_mut()
            .insert("connection", HeaderValue::from_static("close"));
    }
}

impl<S> Service<Request<Body>> for MaintenanceMiddleware<S>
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
        let mut inner = self.inner.clone();
        let reader = self.reader.clone();
        let cache = self.cache.clone();
        Box::pin(async move {
            let path = req.uri().path();
            if is_always_allowed(path) {
                return inner.call(req).await;
            }
            let tenant_id = req
                .extensions()
                .get::<crate::middleware::tenant::TenantContext>()
                .map(|c| c.tenant_id.clone());
            let Some(tid) = tenant_id else {
                return inner.call(req).await;
            };
            let (mode, drain_grace_secs) = cache.lookup(reader.as_ref(), &tid).await;
            let write = is_write(req.method());
            match mode {
                Mode::Paused => Ok(block_response(mode, req.method(), None)),
                Mode::Unknown | Mode::ReadOnly | Mode::Drain if write => {
                    Ok(block_response(mode, req.method(), drain_grace_secs))
                }
                Mode::Drain => {
                    // A read passes; the client is told to close the socket.
                    let mut resp = inner.call(req).await?;
                    resp.headers_mut()
                        .insert("connection", HeaderValue::from_static("close"));
                    Ok(resp)
                }
                Mode::Off | Mode::ReadOnly => {
                    let mut resp = inner.call(req).await?;
                    close_if_drain_started(&cache, reader.as_ref(), &tid, &mut resp).await;
                    Ok(resp)
                }
                // Unknown, a read: it passes.
                Mode::Unknown => inner.call(req).await,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    //! The gate when the tenant's mode cannot be read, its refusal body, and
    //! drain. A failed read never lets a write through as if maintenance were
    //! off: the gate answers with the last mode it read for the tenant
    //! (however old); with none, the mode is unknown and writes are refused
    //! until a read succeeds. A stored value that is not a mode is unknown in
    //! the same way.
    use super::*;
    use crate::middleware::tenant::TenantContext;
    use std::convert::Infallible;
    use std::sync::Mutex;
    use tower::ServiceExt;

    const TENANT: &str = "tenant-maintenance";

    /// What the tenants table answers: a row, no row, or a failure. Each
    /// answer is taken in turn; the last one repeats.
    #[derive(Default)]
    struct Table {
        answers: Mutex<Vec<Result<ModeRow, String>>>,
        reads: Mutex<usize>,
    }

    impl Table {
        fn new(answers: Vec<Result<ModeRow, String>>) -> Arc<Self> {
            Arc::new(Self {
                answers: Mutex::new(answers),
                reads: Mutex::new(0),
            })
        }
        fn set(&self, answers: Vec<Result<ModeRow, String>>) {
            *self.answers.lock().unwrap() = answers;
        }
        fn reads(&self) -> usize {
            *self.reads.lock().unwrap()
        }
    }

    impl ModeReader for Table {
        fn read(&self, _tenant_id: &str) -> BoxFuture<'static, Result<ModeRow, String>> {
            *self.reads.lock().unwrap() += 1;
            let mut a = self.answers.lock().unwrap();
            let next = if a.len() > 1 {
                a.remove(0)
            } else {
                a[0].clone()
            };
            Box::pin(async move { next })
        }
    }

    fn row(mode: &str, drain: Option<i32>) -> Result<ModeRow, String> {
        Ok(Some((mode.to_string(), drain)))
    }

    fn down() -> Result<ModeRow, String> {
        Err("connection refused".into())
    }

    /// One request through the gate, with the tenant attached (or not), to
    /// a handler that answers 200.
    async fn send(
        table: &Arc<Table>,
        cache: &MaintenanceCache,
        method: Method,
        path: &str,
        tenant: bool,
    ) -> Response {
        let handler = tower::service_fn(|_req: Request<Body>| async {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::from("ok"))
                    .unwrap(),
            )
        });
        let svc = MaintenanceLayer::with_reader(table.clone(), cache.clone()).layer(handler);
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap();
        if tenant {
            req.extensions_mut().insert(TenantContext {
                tenant_id: TENANT.into(),
                suspended: false,
            });
        }
        svc.oneshot(req).await.unwrap()
    }

    async fn json(resp: Response) -> serde_json::Value {
        let b = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    fn header<'a>(resp: &'a Response, name: &str) -> Option<&'a str> {
        resp.headers().get(name).and_then(|v| v.to_str().ok())
    }

    fn uncached() -> MaintenanceCache {
        MaintenanceCache::with_ttl(Duration::ZERO)
    }

    #[tokio::test]
    async fn with_no_mode_read_a_failed_read_refuses_writes_and_passes_reads() {
        let t = Table::new(vec![down()]);
        let c = uncached();
        let get = send(&t, &c, Method::GET, "/v1/chat/completions", true).await;
        assert_eq!(
            get.status(),
            StatusCode::OK,
            "a read passes while the mode is unknown"
        );
        for m in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            let r = send(&t, &c, m.clone(), "/v1/chat/completions", true).await;
            assert_eq!(
                r.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "{m} with the mode unknown"
            );
            assert_eq!(header(&r, "x-brutor-maintenance-mode"), Some("unknown"));
            assert_eq!(header(&r, "retry-after"), Some("5"));
            let body = json(r).await;
            assert_eq!(body["error"]["code"], "maintenance_mode_unknown", "{body}");
            assert_eq!(body["error"]["mode"], "unknown", "{body}");
        }
    }

    #[tokio::test]
    async fn a_failed_read_answers_the_last_mode_read_however_old() {
        let t = Table::new(vec![row("read_only", None)]);
        let c = uncached();
        // The read succeeds once: read_only, cached with a zero TTL (so
        // expired at once).
        assert_eq!(
            send(&t, &c, Method::GET, "/v1/models", true).await.status(),
            StatusCode::OK
        );
        t.set(vec![down()]);
        let w = send(&t, &c, Method::POST, "/v1/chat/completions", true).await;
        assert_eq!(w.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(header(&w, "x-brutor-maintenance-mode"), Some("read_only"));
        let body = json(w).await;
        assert_eq!(body["error"]["code"], "maintenance_mode");
        assert_eq!(body["error"]["mode"], "read_only");
        assert_eq!(
            send(&t, &c, Method::GET, "/v1/models", true).await.status(),
            StatusCode::OK
        );
        assert!(
            t.reads() >= 3,
            "every request re-read once the entry expired"
        );
    }

    #[tokio::test]
    async fn a_last_known_off_keeps_writes_flowing_through_a_failed_read() {
        let t = Table::new(vec![row("off", None), down()]);
        let c = uncached();
        assert_eq!(
            send(&t, &c, Method::POST, "/v1/chat/completions", true)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            send(&t, &c, Method::POST, "/v1/chat/completions", true)
                .await
                .status(),
            StatusCode::OK,
            "the last mode read was off"
        );
    }

    #[tokio::test]
    async fn an_invalidated_entry_is_not_a_last_known_mode() {
        let t = Table::new(vec![row("off", None), down()]);
        let c = uncached();
        send(&t, &c, Method::GET, "/v1/models", true).await;
        c.invalidate(Some(TENANT));
        let r = send(&t, &c, Method::POST, "/v1/chat/completions", true).await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json(r).await["error"]["code"], "maintenance_mode_unknown");
        // Dropping every tenant does the same.
        let t = Table::new(vec![row("off", None), down()]);
        let c = uncached();
        send(&t, &c, Method::GET, "/v1/models", true).await;
        c.invalidate(None);
        let r = send(&t, &c, Method::POST, "/v1/chat/completions", true).await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn a_stored_value_that_is_not_a_mode_is_unknown_until_a_mode_is_read() {
        let t = Table::new(vec![row("readonly", None)]);
        let c = uncached();
        let r = send(&t, &c, Method::POST, "/v1/chat/completions", true).await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json(r).await["error"]["code"], "maintenance_mode_unknown");
        assert_eq!(
            send(&t, &c, Method::GET, "/v1/models", true).await.status(),
            StatusCode::OK
        );
        // A later failure answers that last reading: still unknown.
        t.set(vec![down()]);
        let r = send(&t, &c, Method::POST, "/v1/chat/completions", true).await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        // A real mode read again lifts it.
        t.set(vec![row("off", None)]);
        assert_eq!(
            send(&t, &c, Method::POST, "/v1/chat/completions", true)
                .await
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn recovery_after_an_outage_follows_the_mode_read() {
        let t = Table::new(vec![down()]);
        let c = uncached();
        assert_eq!(
            send(&t, &c, Method::POST, "/x", true).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        t.set(vec![row("paused", None)]);
        let r = send(&t, &c, Method::GET, "/x", true).await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(header(&r, "x-brutor-maintenance-mode"), Some("paused"));
        t.set(vec![row("off", None)]);
        assert_eq!(
            send(&t, &c, Method::POST, "/x", true).await.status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn a_missing_tenant_row_is_off() {
        let t = Table::new(vec![Ok(None)]);
        let c = uncached();
        assert_eq!(
            send(&t, &c, Method::POST, "/x", true).await.status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn a_refusal_is_the_coded_refusal_shape() {
        for (mode, method) in [
            ("paused", Method::GET),
            ("read_only", Method::POST),
            ("drain", Method::DELETE),
        ] {
            let t = Table::new(vec![row(mode, Some(30))]);
            let c = uncached();
            let r = send(&t, &c, method, "/x", true).await;
            assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(header(&r, "content-type"), Some("application/json"));
            let body = json(r).await;
            let obj = body.as_object().unwrap();
            assert_eq!(obj.keys().collect::<Vec<_>>(), vec!["error"], "{body}");
            let e = &body["error"];
            assert_eq!(e["code"], "maintenance_mode", "{body}");
            assert_eq!(e["type"], "maintenance", "{body}");
            assert_eq!(e["mode"], mode, "{body}");
            let msg = e["message"].as_str().unwrap_or_default();
            assert!(
                msg.contains(mode) && msg.ends_with('.'),
                "a sentence: {msg}"
            );
        }
    }

    #[tokio::test]
    async fn drain_refuses_writes_with_its_grace_and_closes_reads() {
        let t = Table::new(vec![row("drain", Some(30))]);
        let c = uncached();
        let w = send(&t, &c, Method::POST, "/x", true).await;
        assert_eq!(w.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(header(&w, "connection"), Some("close"));
        assert_eq!(header(&w, "retry-after"), Some("30"));
        let r = send(&t, &c, Method::GET, "/x", true).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(header(&r, "connection"), Some("close"));
        // read_only and paused carry no Retry-After of their own.
        let t = Table::new(vec![row("read_only", Some(30))]);
        let w = send(&t, &c, Method::POST, "/x", true).await;
        assert_eq!(header(&w, "retry-after"), None);
        assert_eq!(header(&w, "connection"), None);
    }

    #[tokio::test]
    async fn a_request_in_flight_when_drain_starts_is_told_to_close() {
        // Arrival reads off; by the time the response is ready the tenant is
        // draining.
        let t = Table::new(vec![row("off", None), row("drain", Some(10))]);
        let c = uncached();
        let r = send(&t, &c, Method::GET, "/x", true).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(header(&r, "connection"), Some("close"));
        // read_only at arrival, drain by the end: the same.
        let t = Table::new(vec![row("read_only", None), row("drain", Some(10))]);
        let r = send(&t, &c, Method::GET, "/x", true).await;
        assert_eq!(header(&r, "connection"), Some("close"));
        // Still off at the end: no header.
        let t = Table::new(vec![row("off", None)]);
        let r = send(&t, &c, Method::GET, "/x", true).await;
        assert_eq!(header(&r, "connection"), None);
    }

    #[tokio::test]
    async fn probes_the_maintenance_endpoints_and_tenantless_requests_are_never_gated() {
        let t = Table::new(vec![row("paused", None)]);
        let c = uncached();
        for p in [
            "/health",
            "/healthz",
            "/ready",
            "/v1/admin/system/maintenance",
        ] {
            assert_eq!(
                send(&t, &c, Method::POST, p, true).await.status(),
                StatusCode::OK,
                "{p}"
            );
        }
        let t = Table::new(vec![down()]);
        assert_eq!(
            send(&t, &c, Method::POST, "/oauth/token", false)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(t.reads(), 0, "nothing to read without a tenant");
    }

    #[tokio::test]
    async fn one_warning_per_failure_streak() {
        let c = uncached();
        let t = Table::new(vec![down()]);
        assert!(c.note_failure(TENANT), "the first failure of a streak");
        assert!(!c.note_failure(TENANT), "the second is the same streak");
        t.set(vec![row("off", None)]);
        c.lookup(t.as_ref(), TENANT).await;
        assert!(c.note_failure(TENANT), "a success ends the streak");
    }

    #[tokio::test]
    async fn a_fresh_entry_answers_without_a_read() {
        let t = Table::new(vec![row("off", None)]);
        let c = MaintenanceCache::with_ttl(Duration::from_secs(60));
        send(&t, &c, Method::POST, "/x", true).await;
        send(&t, &c, Method::POST, "/x", true).await;
        // One read at arrival, then the drain re-check and the second
        // request are served from the entry.
        assert_eq!(t.reads(), 1);
    }
}
