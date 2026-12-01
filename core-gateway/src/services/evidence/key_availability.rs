// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # A tenant's own evidence key: signing, or the tenant is refused
//!
//! A tenant with its own evidence key has every governed call sealed under
//! that key and no other. While the key cannot sign, the gateway does not
//! serve the tenant's governed calls unsealed: it refuses them, that tenant
//! only, before anything goes upstream.
//!
//! * **Detected** at start ([`super::key::probe_tenant_keys`] tries every
//!   active tenant key), when a resolution fails (the seed does not decrypt,
//!   the backend key does not connect or fails its probe), and when a key
//!   that was in use fails a signature (a backend key disabled, deleted or
//!   re-pointed behind the gateway's back: [`Watched`] checks every
//!   signature under the key's public half).
//! * **Refused**: a governed call of the tenant answers 503 with the code
//!   `evidence_key_unavailable` and `Retry-After` ([`EvidenceKeyAdmissionLayer`]),
//!   before the audit admission and the handler. Other tenants are served.
//! * **Reported**: the `/health` critical `evidence_tenant_key_unusable`
//!   (counting the tenants), and one critical Inbox item per tenant
//!   (`system_alerts`, error code `evidence_key_unavailable`).
//! * **Retried** in the background, with exponential backoff (2 s doubling
//!   to 60 s, jittered), by a worker that runs while any tenant is out. The
//!   retry resolves the key afresh (a backend key is connected and probed
//!   again). Once it signs, the tenant is served again and the Inbox item is
//!   resolved. A rotation (`POST /v1/evidence/keys/{tenant}/rotate`) is the
//!   way out of a key that never will sign again, and brings the tenant back
//!   at once.
//!
//! The state is per process: each replica detects, refuses and recovers on
//! its own evidence, and a replica that still fails re-raises the tenant's
//! Inbox item on each retry.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use brutor_cose::key::SignFuture;
use brutor_cose::{CoseError, CoseSigner, PublicKey};
use futures::future::BoxFuture;
use sqlx::PgPool;
use tower::{Layer, Service};

use super::key::{self, Signer, TenantKeyError};
use crate::services::SharedState;
use crate::services::system_alerts::{AlertCategory, Severity, SystemAlertInput};

/// The refusal's code, and the Inbox item's error code.
pub const ERROR_CODE: &str = "evidence_key_unavailable";
/// The Inbox item's source.
const ALERT_SOURCE: &str = "evidence_key";
/// The first retry comes this long after the key failed.
pub const FIRST_RETRY: Duration = Duration::from_secs(2);
/// Retries are never further apart than this.
pub const MAX_RETRY: Duration = Duration::from_secs(60);
/// How often the worker looks for retries that are due.
const WORKER_TICK: Duration = Duration::from_millis(250);

/// What failed: a sealed seed (it does not decrypt or match its kid) or a
/// key on the key backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    Sealed,
    Backend,
}

#[derive(Debug, Clone)]
struct Outage {
    kid: String,
    cause: Cause,
    reason: String,
    since: brutor_time::UtcDateTime,
    attempts: u32,
    next_retry: Instant,
}

/// A tenant whose own key does not sign, as reported.
#[derive(Debug, Clone, serde::Serialize)]
pub struct KeyOutage {
    pub tenant_id: String,
    pub kid: String,
    pub cause: Cause,
    pub reason: String,
    pub since: brutor_time::UtcDateTime,
    /// Background retries made so far.
    pub attempts: u32,
    /// Until the next retry.
    #[serde(skip)]
    pub retry_in: Duration,
}

impl KeyOutage {
    /// The `Retry-After` of a refusal: the seconds until the next retry,
    /// between 1 and 60.
    pub fn retry_after_secs(&self) -> u64 {
        retry_after_secs(self.retry_in)
    }
}

fn retry_after_secs(d: Duration) -> u64 {
    d.as_millis()
        .div_ceil(1000)
        .clamp(1, MAX_RETRY.as_secs() as u128) as u64
}

/// The delay before retry `attempts + 1` (no jitter): [`FIRST_RETRY`]
/// doubling, at most [`MAX_RETRY`].
pub fn backoff(attempts: u32) -> Duration {
    FIRST_RETRY
        .saturating_mul(1u32 << attempts.min(16))
        .min(MAX_RETRY)
}

/// [`backoff`] with jitter: between 80 % and 100 % of it, so replicas that
/// lost a key at the same moment do not retry the backend in step.
pub fn jittered(attempts: u32) -> Duration {
    backoff(attempts).mul_f64(rand::random_range(0.8..=1.0))
}

type Key = (String, String);

fn registry() -> &'static RwLock<HashMap<Key, Outage>> {
    static R: OnceLock<RwLock<HashMap<Key, Outage>>> = OnceLock::new();
    R.get_or_init(|| RwLock::new(HashMap::new()))
}

fn read() -> std::sync::RwLockReadGuard<'static, HashMap<Key, Outage>> {
    registry().read().unwrap_or_else(|p| p.into_inner())
}

fn write() -> std::sync::RwLockWriteGuard<'static, HashMap<Key, Outage>> {
    registry().write().unwrap_or_else(|p| p.into_inner())
}

/// The database a pool serves: the state is per database, so tests on
/// databases of their own (and a process with two pools) never mix.
fn db_of(pool: &PgPool) -> String {
    pool.connect_options()
        .get_database()
        .unwrap_or("")
        .to_owned()
}

fn view(tenant: &str, o: &Outage, now: Instant) -> KeyOutage {
    KeyOutage {
        tenant_id: tenant.to_owned(),
        kid: o.kid.clone(),
        cause: o.cause,
        reason: o.reason.clone(),
        since: o.since,
        attempts: o.attempts,
        retry_in: o.next_retry.saturating_duration_since(now),
    }
}

/// The outage of `tenant`'s key, if its key does not sign.
pub fn outage(pool: &PgPool, tenant: &str) -> Option<KeyOutage> {
    let now = Instant::now();
    read()
        .get(&(db_of(pool), tenant.to_owned()))
        .map(|o| view(tenant, o, now))
}

/// Every tenant of `pool`'s database whose key does not sign.
pub fn outages(pool: &PgPool) -> Vec<KeyOutage> {
    let db = db_of(pool);
    let now = Instant::now();
    let mut out: Vec<KeyOutage> = read()
        .iter()
        .filter(|((d, _), _)| *d == db)
        .map(|((_, t), o)| view(t, o, now))
        .collect();
    out.sort_by(|a, b| a.tenant_id.cmp(&b.tenant_id));
    out
}

/// The error a resolution of `tenant`'s key answers while it is out: the
/// key is not tried again outside the background retry (no request, seal
/// or backfill hits a failing backend).
pub(crate) fn outage_error(pool: &PgPool, tenant: &str) -> Option<TenantKeyError> {
    let o = read().get(&(db_of(pool), tenant.to_owned())).cloned()?;
    Some(match o.cause {
        Cause::Sealed => TenantKeyError::Unusable { kid: o.kid },
        Cause::Backend => TenantKeyError::Backend {
            kid: o.kid,
            reason: o.reason,
        },
    })
}

fn cause_of(e: &TenantKeyError) -> Option<(String, Cause, String)> {
    match e {
        TenantKeyError::Lookup(_) => None,
        TenantKeyError::Unusable { kid } => Some((kid.clone(), Cause::Sealed, e.to_string())),
        TenantKeyError::Backend { kid, reason } => {
            Some((kid.clone(), Cause::Backend, reason.clone()))
        }
    }
}

/// `tenant`'s key does not sign (`e`): refuse the tenant from now on, raise
/// its Inbox item, and retry the key in the background on `backend`. A
/// lookup error (the database) is not a key that does not sign: nothing is
/// recorded, and the caller refuses what it was doing.
pub(crate) async fn report(
    pool: &PgPool,
    tenant: &str,
    e: &TenantKeyError,
    backend: Option<Arc<dyn brutor_keyring::KeyBackend>>,
) {
    let Some((kid, cause, reason)) = cause_of(e) else {
        return;
    };
    let new = match write().entry((db_of(pool), tenant.to_owned())) {
        std::collections::hash_map::Entry::Occupied(_) => false,
        std::collections::hash_map::Entry::Vacant(v) => {
            v.insert(Outage {
                kid: kid.clone(),
                cause,
                reason: reason.clone(),
                since: brutor_time::UtcDateTime::now(),
                attempts: 0,
                next_retry: Instant::now() + jittered(0),
            });
            true
        }
    };
    if !new {
        return;
    }
    metrics::counter!("brutor_evidence_tenant_key_outages_total").increment(1);
    tracing::error!(
        target = "brutor::evidence",
        tenant_id = %tenant,
        kid = %kid,
        error = %e,
        "a tenant's evidence key does not sign: the tenant's governed calls are refused \
         (evidence_key_unavailable) until it signs again or is rotated; retrying in the background",
    );
    // The key is not used again until the retry has it sign.
    key::forget_tenant_key(pool, tenant, &kid).await;
    raise(pool, tenant, &kid, &reason, 0).await;
    ensure_worker(pool, backend);
}

/// `tenant`'s key signs (or it has none of its own any more): serve the
/// tenant again and resolve its Inbox item. Resolves an item left by an
/// earlier process too.
pub(crate) async fn recovered(pool: &PgPool, tenant: &str) {
    let was = write().remove(&(db_of(pool), tenant.to_owned()));
    if let Some(o) = &was {
        tracing::info!(
            target = "brutor::evidence",
            tenant_id = %tenant,
            kid = %o.kid,
            attempts = o.attempts,
            "the tenant's evidence key signs again: its governed calls are served",
        );
    }
    if let Err(e) = resolve(pool, tenant).await {
        tracing::warn!(
            target = "brutor::evidence",
            tenant_id = %tenant,
            error = %e,
            "the tenant's evidence-key Inbox item could not be resolved",
        );
    }
}

/// The tenant's critical Inbox item.
pub fn alert(tenant: &str, kid: &str, reason: &str, attempts: u32) -> SystemAlertInput {
    SystemAlertInput {
        tenant_id: Some(tenant.to_owned()),
        severity: Severity::Critical,
        category: AlertCategory::ResourceHealth,
        source: ALERT_SOURCE.to_owned(),
        resource_type: Some("evidence_signing_key".to_owned()),
        resource_id: Some(kid.to_owned()),
        resource_name: None,
        error_code: Some(ERROR_CODE.to_owned()),
        title: "Evidence key unavailable".to_owned(),
        message: format!(
            "The tenant's evidence signing key {kid} does not sign: {reason}. The tenant's \
             governed calls are refused (503 evidence_key_unavailable) until it signs again, \
             which the gateway retries in the background, or until the key is rotated \
             (POST /v1/evidence/keys/{tenant}/rotate). Other tenants are served."
        ),
        context: Some(serde_json::json!({ "kid": kid, "retries": attempts })),
    }
}

async fn raise(pool: &PgPool, tenant: &str, kid: &str, reason: &str, attempts: u32) {
    if let Err(e) =
        crate::services::system_alerts::raise(pool, alert(tenant, kid, reason, attempts)).await
    {
        tracing::error!(
            target = "brutor::evidence",
            tenant_id = %tenant,
            error = %e,
            "the tenant's evidence-key Inbox item could not be raised",
        );
    }
}

/// Resolve the tenant's open evidence-key Inbox item: recovery is the
/// key's own signature (a probe), not a quiet period, so an acknowledged
/// item is resolved too.
async fn resolve(pool: &PgPool, tenant: &str) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE system_alerts SET status = 'resolved', resolved_at = NOW(), \
             resolved_by = 'evidence-key-monitor', \
             resolution_note = 'resolved: the evidence key signs again' \
         WHERE tenant_id = $1 AND source = $2 AND error_code = $3 \
           AND status IN ('active', 'acknowledged')",
    )
    .bind(tenant)
    .bind(ALERT_SOURCE)
    .bind(ERROR_CODE)
    .execute(pool)
    .await?
    .rows_affected())
}

/// At start, after every tenant key was tried: resolve the items of tenants
/// that are not out (an earlier process stopped while their key failed).
pub(crate) async fn resolve_stale(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let out: Vec<String> = outages(pool).into_iter().map(|o| o.tenant_id).collect();
    Ok(sqlx::query(
        "UPDATE system_alerts SET status = 'resolved', resolved_at = NOW(), \
             resolved_by = 'evidence-key-monitor', \
             resolution_note = 'resolved: the evidence key signs again' \
         WHERE source = $1 AND error_code = $2 AND status IN ('active', 'acknowledged') \
           AND tenant_id IS NOT NULL AND NOT (tenant_id = ANY($3))",
    )
    .bind(ALERT_SOURCE)
    .bind(ERROR_CODE)
    .bind(&out)
    .execute(pool)
    .await?
    .rows_affected())
}

// ---------------------------------------------------------------------------
// The background retry
// ---------------------------------------------------------------------------

fn workers() -> &'static Mutex<HashMap<String, tokio::task::JoinHandle<()>>> {
    static W: OnceLock<Mutex<HashMap<String, tokio::task::JoinHandle<()>>>> = OnceLock::new();
    W.get_or_init(|| Mutex::new(HashMap::new()))
}

/// A worker for `pool`'s database, unless one runs. An outage is recorded
/// before this is called, and a worker exits only under the workers' lock
/// after seeing no outage of its database: an outage never goes unretried.
fn ensure_worker(pool: &PgPool, backend: Option<Arc<dyn brutor_keyring::KeyBackend>>) {
    let db = db_of(pool);
    let mut w = workers().lock().unwrap_or_else(|p| p.into_inner());
    if w.get(&db).is_some_and(|h| !h.is_finished()) {
        return;
    }
    let pool = pool.clone();
    let handle = tokio::spawn(async move {
        loop {
            tokio::time::sleep(WORKER_TICK).await;
            {
                let mut w = workers().lock().unwrap_or_else(|p| p.into_inner());
                let db = db_of(&pool);
                if !read().keys().any(|(d, _)| *d == db) {
                    w.remove(&db);
                    return;
                }
            }
            retry_due(&pool, backend.clone(), Instant::now()).await;
        }
    });
    w.insert(db, handle);
}

/// Retry every key of `pool`'s database whose retry is due at `now`, on
/// `backend`; the number that sign again.
pub async fn retry_due(
    pool: &PgPool,
    backend: Option<Arc<dyn brutor_keyring::KeyBackend>>,
    now: Instant,
) -> usize {
    let db = db_of(pool);
    let due: Vec<(String, String)> = read()
        .iter()
        .filter(|((d, _), o)| *d == db && o.next_retry <= now)
        .map(|((_, t), o)| (t.clone(), o.kid.clone()))
        .collect();
    let mut back = 0;
    for (tenant, kid) in due {
        key::forget_tenant_key(pool, &tenant, &kid).await;
        match key::load_tenant_key_on(pool, &tenant, backend.clone()).await {
            Ok(_) => {
                recovered(pool, &tenant).await;
                back += 1;
            }
            Err(e) => {
                let attempts = {
                    let mut reg = write();
                    let Some(o) = reg.get_mut(&(db.clone(), tenant.clone())) else {
                        continue;
                    };
                    o.attempts += 1;
                    o.next_retry = Instant::now() + jittered(o.attempts);
                    if let Some((kid, cause, reason)) = cause_of(&e) {
                        (o.kid, o.cause, o.reason) = (kid, cause, reason);
                    }
                    o.attempts
                };
                tracing::warn!(
                    target = "brutor::evidence",
                    tenant_id = %tenant,
                    kid = %kid,
                    attempts,
                    error = %e,
                    "the tenant's evidence key still does not sign",
                );
                if let Some((kid, _, reason)) = cause_of(&e) {
                    raise(pool, &tenant, &kid, &reason, attempts).await;
                }
            }
        }
    }
    back
}

// ---------------------------------------------------------------------------
// Every signature checked
// ---------------------------------------------------------------------------

/// A tenant key as it is used: every signature it makes is checked under
/// its public half, and a key that fails one is reported ([`report`]), so a
/// key that stops signing while in use takes its tenant out at once.
pub(crate) struct Watched {
    inner: Signer,
    pool: PgPool,
    tenant: String,
}

impl Watched {
    pub(crate) fn wrap(inner: Signer, pool: &PgPool, tenant: &str) -> Signer {
        Arc::new(Self {
            inner,
            pool: pool.clone(),
            tenant: tenant.to_owned(),
        })
    }
}

impl CoseSigner for Watched {
    fn public_key(&self) -> &PublicKey {
        self.inner.public_key()
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
        Box::pin(async move {
            let key = self.inner.public_key();
            let checked = match self.inner.sign(message).await {
                Ok(sig) => {
                    let sig = if key.alg() == brutor_cose::sign1::alg::ES256 && sig.len() == 64 {
                        brutor_cose::key::normalize_es256(&sig)?
                    } else {
                        sig
                    };
                    key.verify(message, &sig)
                        .map(|()| sig)
                        .map_err(|_| CoseError::UnverifiableSignature)
                }
                Err(e) => Err(e),
            };
            if let Err(e) = &checked {
                let failed = TenantKeyError::Backend {
                    kid: key.kid_hex(),
                    reason: format!("it stopped signing: {e}"),
                };
                report(&self.pool, &self.tenant, &failed, key::tenant_backend()).await;
            }
            checked
        })
    }
}

// ---------------------------------------------------------------------------
// The admission of a governed call
// ---------------------------------------------------------------------------

/// Whether `tenant`'s governed calls may be served: `Err(retry_after_secs)`
/// while its own key does not sign (or cannot be looked up).
pub async fn admit(pool: &PgPool, tenant: &str) -> Result<(), u64> {
    if let Some(o) = outage(pool, tenant) {
        return Err(o.retry_after_secs());
    }
    match key::signing_key_for(pool, tenant).await {
        Ok(_) => Ok(()),
        Err(_) => Err(outage(pool, tenant)
            .map(|o| o.retry_after_secs())
            .unwrap_or_else(|| retry_after_secs(FIRST_RETRY))),
    }
}

/// The 503 of a governed call whose tenant's key does not sign.
pub fn refusal_response(retry_after_secs: u64) -> Response {
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(serde_json::json!({
            "error": {
                "type": "evidence_unavailable",
                "code": ERROR_CODE,
                "message": "This tenant's governed calls are refused: its evidence signing key \
                            does not sign, so the call could not be sealed. Nothing was sent \
                            upstream. The gateway retries the key in the background; retry \
                            after the interval in Retry-After.",
            }
        })),
    )
        .into_response();
    resp.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        HeaderValue::from(retry_after_secs),
    );
    resp
}

/// Refuses a governed call of a tenant whose own evidence key does not
/// sign ([`admit`]). Inside the tenant layer (it reads the resolved
/// tenant) and outside the audit admission (a refused call takes no audit
/// slot and leaves no intent).
#[derive(Clone)]
pub struct EvidenceKeyAdmissionLayer {
    state: SharedState,
}

impl EvidenceKeyAdmissionLayer {
    pub fn new(state: SharedState) -> Self {
        Self { state }
    }
}

impl<S> Layer<S> for EvidenceKeyAdmissionLayer {
    type Service = EvidenceKeyAdmission<S>;
    fn layer(&self, inner: S) -> Self::Service {
        EvidenceKeyAdmission {
            inner,
            state: self.state.clone(),
        }
    }
}

#[derive(Clone)]
pub struct EvidenceKeyAdmission<S> {
    inner: S,
    state: SharedState,
}

impl<S> Service<Request<Body>> for EvidenceKeyAdmission<S>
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
        let state = self.state.clone();
        Box::pin(async move {
            let tenant = req
                .extensions()
                .get::<crate::middleware::tenant::TenantContext>()
                .map(|t| t.tenant_id.clone());
            let governed =
                crate::services::audit_admission::is_governed(req.method(), req.uri().path());
            // No tenant: nothing of the call is sealed for a tenant (probes,
            // the OAuth paths the tenant layer does not resolve).
            if let (true, Some(tenant)) = (governed, tenant)
                && let Err(retry) = admit(&state.db, &tenant).await
            {
                metrics::counter!("brutor_evidence_key_refused_total").increment(1);
                tracing::warn!(
                    target = "brutor::evidence",
                    tenant_id = %tenant,
                    path = %req.uri().path(),
                    "governed call refused: the tenant's evidence key does not sign",
                );
                return Ok(refusal_response(retry));
            }
            inner.call(req).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_backoff_doubles_from_two_seconds_to_a_minute() {
        let secs: Vec<u64> = (0..8).map(|n| backoff(n).as_secs()).collect();
        assert_eq!(secs, vec![2, 4, 8, 16, 32, 60, 60, 60]);
        assert_eq!(backoff(u32::MAX), MAX_RETRY);
    }

    #[test]
    fn the_jitter_stays_within_eighty_and_a_hundred_percent() {
        for n in 0..10 {
            for _ in 0..200 {
                let j = jittered(n);
                assert!(j <= backoff(n), "{j:?}");
                assert!(j >= backoff(n).mul_f64(0.8), "{j:?}");
            }
        }
    }

    #[test]
    fn retry_after_is_whole_seconds_from_one_to_sixty() {
        assert_eq!(retry_after_secs(Duration::ZERO), 1);
        assert_eq!(retry_after_secs(Duration::from_millis(1)), 1);
        assert_eq!(retry_after_secs(Duration::from_millis(1001)), 2);
        assert_eq!(retry_after_secs(Duration::from_secs(600)), 60);
    }

    #[tokio::test]
    async fn the_refusal_is_a_coded_503_with_retry_after() {
        let r = refusal_response(7);
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r.headers()["retry-after"], "7");
        let b = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["error"]["code"], ERROR_CODE);
        assert_eq!(v["error"]["type"], "evidence_unavailable");
    }

    #[test]
    fn the_inbox_item_is_one_critical_per_tenant() {
        let a = alert("t-a", "kid1", "down", 0);
        let a2 = alert("t-a", "kid2", "still down", 3);
        let b = alert("t-b", "kid1", "down", 0);
        let key = |x: &SystemAlertInput| {
            crate::services::system_alerts::compute_dedup_key(
                x.tenant_id.as_deref(),
                x.category,
                &x.source,
                x.error_code.as_deref(),
            )
        };
        assert_eq!(a.severity, Severity::Critical);
        assert_eq!(key(&a), key(&a2), "re-raised, not a second item");
        assert_ne!(key(&a), key(&b), "one item per tenant");
    }
}
