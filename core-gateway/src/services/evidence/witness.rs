// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Witness registration.
//!
//! A tree head is POSTed to every enabled witness for its tenant (platform
//! witnesses plus the tenant's own). The `scitt` adapter speaks RFC 9943
//! registration as `capsule-anchor` / `brutor-witness` expose it
//! (`POST /transparency/register-statement` with the statement base64 in
//! JSON, receipt base64 back); the receipt is verified offline under the
//! witness's **pinned** key — a key learned from the witness itself is
//! display only, never a trust anchor. Grades never go up: an unpinned
//! witness yields `unverified` (not evidence of forgery), a same-operator
//! witness can only ever make a head `self_witnessed`, and `plural` needs
//! two independently operated witnesses.
//!
//! The `rfc3161` adapter (RFC 3161 Time-Stamp Protocol) POSTs a DER
//! `TimeStampReq` over SHA-256 of the head statement bytes to the TSA's
//! URL and stores the returned `TimeStampToken` as the receipt (kind
//! `rfc3161`). It is verified offline by `brutor-tsp` against the TSA
//! certificate pinned in `witnesses.pinned_key` — either the PEM
//! certificate (the column is TEXT) or the SHA-256 of its
//! DER (64 hex), in which case the certificate is taken from the token and
//! trusted only because its hash matches. Per receipt: `timestamped` /
//! `invalid` / `unverified`.
//!
//! # Head grades
//!
//! `standalone` → `witnessed` (one verified scitt receipt from an
//! independent operator) → `plural` (two or more distinct independent
//! operators); `self_witnessed` when only same-operator witnesses verified.
//! An RFC 3161 token proves *when* a head existed, not that anyone else
//! holds it in an append-only structure, so a `timestamped` receipt never
//! raises the grade: an rfc3161-only head stays `standalone` and the
//! timestamp is surfaced alongside it (its `evidence_receipts` row with
//! verdict `timestamped`, `witness_iat` = genTime, and the bundle's
//! per-head `receipts[]`). The `evidence_unwitnessed` alert therefore still
//! fires for a head that is only timestamped — deliberately.
//!
//! Unwitnessed alerting input (for the control plane, no schema change):
//! `SELECT … FROM evidence_tree_heads WHERE tenant_id = $1 AND issued_at <
//! now() - interval '1 hour' AND grade IN ('standalone','self_witnessed')`
//! — served by `ix_evidence_tree_heads_tenant (tenant_id, issued_at)`.
//!
//! Fail-open for traffic, fail-loud for evidence: nothing here runs on the
//! request path; a witness outage leaves the head `standalone` and the
//! retry loop tries again.

use crate::services::db_errors::DbResultExt;
use crate::services::outbound_policy;
use crate::services::tenant_limits::TenantLimits;
use base64::Engine as _;
use brutor_cose::sign1::CoseSign1;
/// Receipt grading is pure and lives in `brutor-verify`, so the gateway,
/// the offline CLI and the wasm verifier page grade a receipt identically
/// (tests: `crates/brutor-verify/src/receipt.rs`).
pub use brutor_verify::receipt::{Graded, grade_rfc3161, grade_scitt, head_grade};
use sqlx::PgPool;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};
use std::time::Duration;

pub const RETRY_INTERVAL_SECS: u64 = 300;

/// Verdict of the receipt row that records a head was NOT submitted to a
/// witness because witness registration is switched off. It is no receipt:
/// it never raises a grade and never goes into a bundle; it says why the
/// head is unwitnessed.
pub const VERDICT_SKIPPED: &str = "skipped";

/// Why: the text of a [`VERDICT_SKIPPED`] row and of its log line.
pub const SKIPPED_REASON: &str = "not submitted: witness registration is switched off \
     (BRUTOR_EVIDENCE_WITNESS_ENABLED=false); the head stays unwitnessed until it is switched \
     on again, when the retry loop submits it";

/// Whether `env` registers heads with witnesses
/// (`BRUTOR_EVIDENCE_WITNESS_ENABLED`, on unless it says otherwise).
pub fn egress_enabled_in(env: &crate::env_registry::Env) -> bool {
    env.flag(&crate::env_vars::BRUTOR_EVIDENCE_WITNESS_ENABLED)
}

/// Whether this process registers heads with witnesses.
pub fn egress_enabled() -> bool {
    egress_enabled_in(&crate::env_vars::process())
}

/// How heads reach witnesses: whether registration is switched on, the
/// outbound policy a witness URL is checked against, and the client the
/// request goes out on (built under that policy). Every registration takes
/// one explicitly, so nothing below reads the process environment; the
/// process's own is [`Egress::process`].
#[derive(Clone)]
pub struct Egress {
    enabled: bool,
    policy: Arc<outbound_policy::OutboundPolicy>,
    client: reqwest::Client,
}

impl std::fmt::Debug for Egress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Egress")
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

impl Egress {
    /// Registration switched on or off, under `policy`.
    pub fn new(enabled: bool, policy: outbound_policy::OutboundPolicy) -> Self {
        let client = outbound_policy::client_builder_with(policy.clone())
            .timeout(Duration::from_secs(20))
            .build()
            .expect("witness http client");
        Self {
            enabled,
            policy: Arc::new(policy),
            client,
        }
    }

    /// What `env` configures: the switch and the outbound policy.
    pub fn from_env(env: &crate::env_registry::Env) -> Self {
        Self::new(
            egress_enabled_in(env),
            outbound_policy::OutboundPolicy::from_env(env),
        )
    }

    /// The process's: the switch as configured now, the policy of work of no
    /// tenant as it is now, and its client (built again when that changes).
    pub fn process() -> Self {
        static BASE: RwLock<Option<Egress>> = RwLock::new(None);
        let policy = outbound_policy::now();
        let held = BASE.read().unwrap_or_else(PoisonError::into_inner).clone();
        let base = held
            .filter(|base| base.policy == policy)
            .unwrap_or_else(|| {
                let base = Egress::new(true, policy.as_ref().clone());
                *BASE.write().unwrap_or_else(PoisonError::into_inner) = Some(base.clone());
                base
            });
        Self {
            enabled: egress_enabled(),
            ..base
        }
    }

    /// The way to `witness` for a head of `tenant_id`, where each tenant has
    /// an outbound policy of its own ([`of_tenants`]): the tenant's, for a
    /// witness of the tenant's; for the installation's own, that witness.
    async fn towards(&self, pool: &PgPool, tenant_id: &str, witness: &WitnessRow) -> Self {
        let Some(limits) = LIMITS.get().filter(|limits| limits.on()) else {
            return self.clone();
        };
        let policy = if witness.of_the_platform {
            let host = reqwest::Url::parse(&witness.url)
                .ok()
                .and_then(|url| url.host_str().map(str::to_string));
            outbound_policy::OutboundPolicy::with_allowed(host.as_slice()).unwrap_or_default()
        } else {
            let read = limits.allowance(pool, tenant_id).await;
            let own = read.ok().and_then(|allowance| allowance.outbound.clone());
            let own = own.unwrap_or_else(|| limits.outbound_unread());
            own.as_ref().clone()
        };
        Self::new(self.enabled, policy)
    }

    /// Whether heads are submitted.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    fn check_url(&self, url: &str) -> Result<(), String> {
        self.policy
            .check_url(url)
            .map_err(|d| format!("outbound policy: {d:?}"))
    }
}

static LIMITS: OnceLock<Arc<dyn TenantLimits>> = OnceLock::new();

/// Reach each tenant's witnesses under the tenant's own outbound policy.
pub fn of_tenants(limits: Arc<dyn TenantLimits>) {
    let _ = LIMITS.set(limits);
}

#[derive(Debug, sqlx::FromRow)]
struct WitnessRow {
    id: String,
    kind: String,
    url: String,
    pinned_key: Option<String>,
    of_the_platform: bool,
}

#[derive(Debug, Clone)]
pub struct Registered {
    pub receipt: Vec<u8>,
    pub leaf_index: Option<i64>,
    pub tree_size: Option<i64>,
}

/// Register one head with every enabled witness, as the process is
/// configured ([`Egress::process`]). Idempotent per (head, witness): an
/// existing `witnessed` receipt is left alone.
pub async fn register_head(pool: PgPool, head_id: String) {
    register_head_with(&Egress::process(), pool, head_id).await
}

/// [`register_head`] through `egress`.
pub async fn register_head_with(egress: &Egress, pool: PgPool, head_id: String) {
    if !egress.enabled() {
        record_skipped(&pool, &head_id).await;
        return;
    }
    let head: Option<(String, String, Vec<u8>)> = sqlx::query_as(
        "SELECT log_id, tenant_id, statement FROM evidence_tree_heads WHERE id = $1",
    )
    .bind(&head_id)
    .fetch_optional(&pool)
    .await
    // Degrade (logged and counted): background; retry_loop re-drives the head.
    .ok_logged()
    .flatten();
    let Some((_log_id, tenant_id, statement)) = head else {
        return;
    };
    // Background work: a failed read is logged and counted and this head is
    // left for `retry_loop`, which re-drives every unwitnessed head.
    let witnesses: Vec<WitnessRow> = sqlx::query_as(
        "SELECT id, kind, url, pinned_key, scope = 'platform' AS of_the_platform FROM witnesses \
         WHERE enabled AND (scope = 'platform' OR tenant_id = $1)",
    )
    .bind(&tenant_id)
    .fetch_all(&pool)
    .await
    // Degrade (logged and counted): background; retry_loop re-drives the head.
    .or_logged_default();
    if witnesses.is_empty() {
        return;
    }
    for w in witnesses {
        let already: Option<(String,)> = match sqlx::query_as(
            "SELECT verdict FROM evidence_receipts WHERE tree_head_id = $1 AND witness_id = $2 \
             AND verdict IN ('witnessed','timestamped') LIMIT 1",
        )
        .bind(&head_id)
        .bind(&w.id)
        .fetch_optional(&pool)
        .await
        {
            Ok(found) => found,
            Err(e) => {
                // Unknown is not "not yet witnessed": skip, and the
                // retry loop comes back to this head, rather than submitting
                // it to the witness a second time.
                crate::services::db_errors::record(&e);
                continue;
            }
        };
        if already.is_some() {
            continue;
        }
        let of_its_owner = egress.towards(&pool, &tenant_id, &w).await;
        let outcome = async {
            match w.kind.as_str() {
                "scitt" => scitt_register(&of_its_owner, &w.url, &statement).await,
                "rfc3161" => rfc3161_register(&of_its_owner, &w.url, &statement).await,
                other => Err(format!("witness kind {other} not supported")),
            }
        }
        .await;
        match outcome {
            Ok(reg) => {
                let graded = if w.kind == "rfc3161" {
                    grade_rfc3161(&reg.receipt, &statement, w.pinned_key.as_deref())
                } else {
                    grade_scitt(&reg.receipt, &statement, w.pinned_key.as_deref())
                };
                let _ = sqlx::query(
                    "INSERT INTO evidence_receipts \
                     (id, tree_head_id, witness_id, kind, receipt, leaf_index, tree_size, verdict, verified_at, vendor_ext, error, witness_iat) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CASE WHEN $8 IN ('witnessed','timestamped') THEN now() END, $9, $10, $11)",
                )
                .bind(format!("rcp-{}", ulid::Ulid::new()))
                .bind(&head_id)
                .bind(&w.id)
                .bind(&w.kind)
                .bind(&reg.receipt)
                .bind(reg.leaf_index.or(graded.leaf_index))
                .bind(reg.tree_size.or(graded.tree_size))
                .bind(graded.verdict)
                .bind(graded.vendor_ext)
                .bind(graded.errors.first().cloned())
                .bind(graded.iat)
                .execute(&pool)
                .await;
            }
            Err(e) => {
                tracing::warn!(
                    target = "brutor::evidence",
                    witness = %w.id,
                    head = %head_id,
                    error = %e,
                    "witness registration failed; head stays unwitnessed until the retry loop succeeds",
                );
                let _ = sqlx::query(
                    "INSERT INTO evidence_receipts (id, tree_head_id, witness_id, kind, receipt, verdict, error) \
                     VALUES ($1, $2, $3, $4, ''::bytea, 'invalid', $5)",
                )
                .bind(format!("rcp-{}", ulid::Ulid::new()))
                .bind(&head_id)
                .bind(&w.id)
                .bind(&w.kind)
                .bind(format!("registration failed: {e}"))
                .execute(&pool)
                .await;
            }
        }
    }
    let _ = regrade(&pool, &head_id, &statement).await;
}

/// With the kill switch off: record, once per (head, enabled witness of its
/// tenant), that the head was not submitted and why, and log it. Background
/// work: a failed write is logged and counted, never raised.
async fn record_skipped(pool: &PgPool, head_id: &str) {
    let recorded = sqlx::query(
        "INSERT INTO evidence_receipts (id, tree_head_id, witness_id, kind, receipt, verdict, error) \
         SELECT 'rcp-' || md5(h.id || ':' || w.id || ':skipped'), h.id, w.id, w.kind, ''::bytea, $2, $3 \
         FROM evidence_tree_heads h \
         JOIN witnesses w ON w.enabled AND (w.scope = 'platform' OR w.tenant_id = h.tenant_id) \
         WHERE h.id = $1 AND NOT EXISTS (SELECT 1 FROM evidence_receipts r \
             WHERE r.tree_head_id = h.id AND r.witness_id = w.id AND r.verdict = $2)",
    )
    .bind(head_id)
    .bind(VERDICT_SKIPPED)
    .bind(SKIPPED_REASON)
    .execute(pool)
    .await;
    match recorded {
        Ok(done) if done.rows_affected() > 0 => tracing::warn!(
            target = "brutor::evidence",
            head = %head_id,
            witnesses = done.rows_affected(),
            "evidence tree head recorded as unwitnessed: {SKIPPED_REASON}",
        ),
        Ok(_) => {}
        // Background work with no caller to answer: counted, and the head
        // is said to be unwitnessed in the log at least.
        Err(e) => {
            crate::services::db_errors::record(&e);
            tracing::warn!(
                target = "brutor::evidence",
                head = %head_id,
                "evidence tree head left unwitnessed and the record of why could not be \
                 written: {SKIPPED_REASON}",
            );
        }
    }
}

async fn scitt_register(
    egress: &Egress,
    url: &str,
    statement: &[u8],
) -> Result<Registered, String> {
    egress.check_url(url)?;
    let endpoint = format!(
        "{}/transparency/register-statement",
        url.trim_end_matches('/')
    );
    let body = serde_json::json!({
        "signed_statement_b64": base64::engine::general_purpose::STANDARD.encode(statement),
    });
    let resp = egress
        .client
        .post(&endpoint)
        .json(&body)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    let text = resp.text().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!(
            "HTTP {status}: {}",
            text.chars().take(200).collect::<String>()
        ));
    }
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let receipt_b64 = v
        .get("receipt_b64")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "response has no receipt_b64".to_string())?;
    let receipt = base64::engine::general_purpose::STANDARD
        .decode(receipt_b64)
        .map_err(|e| format!("receipt_b64: {e}"))?;
    Ok(Registered {
        receipt,
        leaf_index: v.get("leaf_index").and_then(serde_json::Value::as_i64),
        tree_size: v.get("tree_size").and_then(serde_json::Value::as_i64),
    })
}

/// POST a `TimeStampReq` over SHA-256(statement) and return the token.
async fn rfc3161_register(
    egress: &Egress,
    url: &str,
    statement: &[u8],
) -> Result<Registered, String> {
    egress.check_url(url)?;
    let nonce: u64 = rand::random();
    let req = brutor_tsp::build_request(statement, nonce).map_err(|e| e.to_string())?;
    let resp = egress
        .client
        .post(url)
        .header(
            reqwest::header::CONTENT_TYPE,
            brutor_tsp::REQUEST_CONTENT_TYPE,
        )
        .header(reqwest::header::ACCEPT, brutor_tsp::RESPONSE_CONTENT_TYPE)
        .body(req)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    let body = resp.bytes().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }
    let token = brutor_tsp::token_from_response(&body).map_err(|e| e.to_string())?;
    // The nonce binds the reply to this request (RFC 3161 §2.4.2); checked
    // here, where the request is known — the stored token is graded later
    // against the pin alone.
    let echoed = brutor_tsp::verify_token(&token, statement, None)
        .info
        .and_then(|i| i.nonce_hex);
    if echoed.as_deref() != Some(hex::encode(brutor_tsp::nonce_bytes(nonce)).as_str()) {
        return Err("TSA reply nonce does not match the request".into());
    }
    Ok(Registered {
        receipt: token,
        leaf_index: None,
        tree_size: None,
    })
}

/// Recompute the head's grade from its receipts and rebuild the
/// Transparent Statement (receipts at label 394).
pub async fn regrade(pool: &PgPool, head_id: &str, statement: &[u8]) -> Result<(), sqlx::Error> {
    let rows: Vec<(String, String, bool, Vec<u8>)> = sqlx::query_as(
        "SELECT COALESCE(r.witness_id, ''), r.verdict, COALESCE(w.same_operator, true), r.receipt \
         FROM evidence_receipts r LEFT JOIN witnesses w ON w.id = r.witness_id \
         WHERE r.tree_head_id = $1",
    )
    .bind(head_id)
    .fetch_all(pool)
    .await?;
    // Only scitt receipts are COSE receipts and go at label 394; an RFC 3161
    // token is carried beside the head, never inside it.
    let receipts: Vec<Vec<u8>> = rows
        .iter()
        .filter(|(_, v, _, _)| v == "witnessed")
        .map(|(_, _, _, r)| r.clone())
        .collect();
    let graded: Vec<(String, String, bool)> = rows
        .iter()
        .map(|(w, v, s, _)| (w.clone(), v.clone(), *s))
        .collect();
    let grade = head_grade(&graded);
    let transparent: Option<Vec<u8>> = if receipts.is_empty() {
        None
    } else {
        CoseSign1::decode(statement).ok().and_then(|mut s| {
            s.attach_receipts(&receipts);
            s.encode().ok()
        })
    };
    sqlx::query(
        "UPDATE evidence_tree_heads SET grade = $2, transparent_statement = $3 WHERE id = $1",
    )
    .bind(head_id)
    .bind(grade)
    .bind(transparent)
    .execute(pool)
    .await?;
    Ok(())
}

/// Periodic retry: every head without a verified receipt from every
/// enabled witness is re-registered. Runs forever; call from a spawned task.
pub async fn retry_loop(pool: PgPool) {
    let mut tick = tokio::time::interval(Duration::from_secs(RETRY_INTERVAL_SECS));
    loop {
        tick.tick().await;
        retry_pending(&pool).await;
    }
}

/// The heads one query of a retry pass reads; the pass reads on until every
/// head due has been re-driven.
const RETRY_BATCH: i64 = 200;

/// One pass of [`retry_loop`], as the process is configured.
pub async fn retry_pending(pool: &PgPool) {
    retry_pending_with(&Egress::process(), pool).await
}

/// [`retry_pending`] through `egress`.
pub async fn retry_pending_with(egress: &Egress, pool: &PgPool) {
    if !egress.enabled() {
        return;
    }
    // Each tenant's heads by themselves: a witness that never answers holds
    // up its own tenant's heads and nobody else's.
    use futures::StreamExt as _;
    let tenants: Result<Vec<String>, sqlx::Error> = sqlx::query_scalar(
        "SELECT DISTINCT tenant_id FROM evidence_tree_heads \
          WHERE issued_at > now() - interval '30 days'",
    )
    .fetch_all(pool)
    .await;
    let tenants = match tenants {
        Ok(tenants) => tenants,
        Err(e) => {
            // The next pass reads again.
            crate::services::db_errors::record(&e);
            return;
        }
    };
    futures::stream::iter(tenants)
        .for_each_concurrent(TENANTS_AT_ONCE, |tenant_id| async move {
            retry_tenant(egress, pool, &tenant_id).await;
        })
        .await;
}

/// How many tenants' heads a pass re-drives at the same time.
const TENANTS_AT_ONCE: usize = 16;

async fn retry_tenant(egress: &Egress, pool: &PgPool, tenant_id: &str) {
    // Every head due, oldest first, in batches walked by (issued_at, id): a
    // head a witness keeps refusing stays due, so a pass that took only the
    // oldest batch would never reach a newer head while those stood.
    let mut after: Option<(brutor_time::UtcDateTime, String)> = None;
    loop {
        let (after_at, after_id) = after.clone().unzip();
        let pending: Vec<(String, brutor_time::UtcDateTime)> = sqlx::query_as(
            "SELECT h.id, h.issued_at FROM evidence_tree_heads h \
             WHERE h.tenant_id = $4 AND h.issued_at > now() - interval '30 days' \
               AND ($1::timestamptz IS NULL OR (h.issued_at, h.id) > ($1, $2)) \
               AND EXISTS (SELECT 1 FROM witnesses w WHERE w.enabled \
                           AND (w.scope = 'platform' OR w.tenant_id = h.tenant_id) \
                           AND NOT EXISTS (SELECT 1 FROM evidence_receipts r \
                                           WHERE r.tree_head_id = h.id AND r.witness_id = w.id \
                                             AND r.verdict IN ('witnessed','timestamped'))) \
             ORDER BY h.issued_at ASC, h.id ASC LIMIT $3",
        )
        .bind(after_at)
        .bind(after_id)
        .bind(RETRY_BATCH)
        .bind(tenant_id)
        .fetch_all(pool)
        .await
        // Degrade (logged and counted): background; retry_loop re-drives the head.
        .or_logged_default();
        let full = pending.len() as i64 == RETRY_BATCH;
        after = pending.last().map(|(id, at)| (*at, id.clone()));
        for (id, _) in pending {
            register_head_with(egress, pool.clone(), id).await;
        }
        if !full {
            break;
        }
    }
}
