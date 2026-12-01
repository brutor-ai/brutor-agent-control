// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Audit-chain verification, export and sealing endpoints.
//!
//! Called by the **control plane**, not by end users, over the internal
//! `BRUTOR_GATEWAY_INTERNAL_URL` path the admin API already uses for model health
//! checks and cache invalidation. Verification recomputes the canonical row
//! bytes, so it has to live where that function lives; a second copy of the
//! format in Python would drift, and honest rows would start failing
//! verification with no way to tell that apart from a real tamper.
//!
//! ## Why this is not tenant-scoped
//!
//! A hash chain belongs to a *writer process*, and one chain interleaves rows
//! from every tenant that process served. There is no meaningful per-tenant
//! view of it: a tenant admin verifying a chain would learn the sequence
//! ranges, and therefore the traffic volume, of everyone else on the same
//! proxy.
//!
//! So these routes are **system-admin only**, enforced on the control-plane
//! side where admin identity lives, and enforced again here: every route
//! requires the control plane's global-scope service key or a system admin
//! session (`services::service_auth`). Before that gate existed the routes
//! were reachable by anyone on the proxy port, which made
//! `export-manifest/sign` a signing oracle for forged evidence. They deliberately return no row contents — only counts,
//! sequence numbers and verdicts — so even the internal surface leaks nothing
//! about what any tenant did.

use crate::services::err_response::ErrResponse;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;

use crate::routes::route_helpers::openai_error;
use crate::services::SharedState;
use crate::services::audit_chain::{self, ExportManifest};
use crate::services::audit_verify::{self, DEFAULT_SCAN_LIMIT};
use crate::services::service_auth::require_service_principal;
use crate::services::url_params::{Path, Query};

/// System-scoped gate shared by every route in this module.
async fn require_system_caller(
    state: &SharedState,
    headers: &HeaderMap,
    caller: &crate::routes::request::Caller,
) -> Result<(), ErrResponse> {
    let (_ctx, principal) = require_service_principal(state, headers, "n/a", caller).await?;
    principal.require_system_scope()
}

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/chains", get(list_chains))
        .route("/chains/{chain_id}/verify", post(verify))
        .route("/chains/{chain_id}/export", get(export_chain))
        .route("/export-manifest/sign", post(sign_export_manifest))
        .route("/prunes/seal", post(seal_prune))
}

/// Most removed runs one seal request may declare. A tenant's retention
/// pass declares one record per chain per batch, well under this.
pub const MAX_PRUNE_RUNS: usize = 10_000;

/// What the control plane asks to have sealed before it deletes rows.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PruneSealRequest {
    pub chain_id: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub runs: Vec<brutor_verify::audit::PrunedRun>,
    /// `retention`, `erasure` or `manual`.
    pub reason: String,
    /// Who asked: an administrator's id, or the retention sweeper.
    pub actor: String,
}

/// `POST /v1/audit/prunes/seal` — seal a prune record before the rows go.
///
/// Not a signing oracle: the gateway seals only what it checked. Every
/// declared row must still exist on the chain (for a tenant prune, belong
/// to that tenant), each run's tail hash must be the stored `row_hash` of
/// its last row, and the reason must be a policy's (the writer's own
/// declarations are sealed inside the gateway). The gateway assigns the
/// record's id and time. The caller stores the record with its seal, then
/// deletes the rows; a record whose rows were not deleted reads as a
/// declaration over rows that are still there, which no gap ever consults.
async fn seal_prune(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::Caller,
    body: axum::body::Bytes,
) -> Response {
    use axum::http::StatusCode;
    use brutor_verify::audit::{POLICY_REASONS, PruneRecord, check_prune_record};
    if let Err(resp) = require_system_caller(&state, &headers, &caller).await {
        return resp.into();
    }
    let req: PruneSealRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => {
            return openai_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "body is not a prune record",
            );
        }
    };
    if !POLICY_REASONS.contains(&req.reason.as_str()) || req.actor == audit_verify::WRITER_ACTOR {
        return openai_error(StatusCode::UNPROCESSABLE_ENTITY, "prune_reason_refused");
    }
    if req.runs.is_empty() || req.runs.len() > MAX_PRUNE_RUNS {
        return openai_error(StatusCode::UNPROCESSABLE_ENTITY, "prune_runs_out_of_bounds");
    }
    let record = PruneRecord {
        id: format!("prune-{}", ulid::Ulid::new()),
        chain_id: req.chain_id,
        tenant_id: req.tenant_id,
        seq_min: req.runs.first().map(|r| r.from).unwrap_or(0),
        seq_max: req.runs.last().map(|r| r.to).unwrap_or(0),
        row_count: req
            .runs
            .iter()
            .map(|r| r.to.saturating_sub(r.from).saturating_add(1))
            .fold(0i64, i64::saturating_add),
        runs: req.runs,
        reason: req.reason,
        actor: req.actor,
        pruned_at: audit_chain::seal_time(brutor_time::UtcDateTime::now()),
    };
    let defects = check_prune_record(&record);
    if !defects.is_empty() {
        return openai_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("prune_record_malformed: {}", defects.join("; ")),
        );
    }
    match audit_verify::declared_rows_exist(&state.db, &record).await {
        Ok(None) => {}
        Ok(Some(why)) => {
            return openai_error(
                StatusCode::CONFLICT,
                &format!("prune_rows_do_not_match: {why}"),
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "prune seal: the declared rows could not be read");
            return openai_error(StatusCode::SERVICE_UNAVAILABLE, "prune_rows_unreadable");
        }
    }
    match audit_chain::seal_prune(&record).await {
        Ok((signature, public_key)) => Json(serde_json::json!({
            "record": record,
            "signature": signature,
            "public_key": public_key,
        }))
        .into_response_ok(),
        Err(e) => signing_failed(e),
    }
}

/// The answer when the audit key did not sign: 501 when no key is
/// configured (nothing failed; the caller records the act unsealed and the
/// health report shows the chain unsigned), 503 when the key's backend did
/// not answer (retry).
fn signing_failed(e: audit_chain::SignError) -> Response {
    use axum::http::StatusCode;
    match e {
        audit_chain::SignError::NotConfigured => {
            openai_error(StatusCode::NOT_IMPLEMENTED, "audit_signing_not_configured")
        }
        other => {
            tracing::error!(error = %other, "the audit key did not sign");
            openai_error(StatusCode::SERVICE_UNAVAILABLE, "audit_signing_unavailable")
        }
    }
}

/// `GET /v1/audit/chains/{chain_id}/export` — the chain in the form the
/// offline verifier reads (`brutor-verify audit-chain`, the verifier page):
/// each row's sequence and hashes (no contents), the checkpoints, the prune
/// records with their seals, and the chain's known end.
async fn export_chain(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::Caller,
    Path(chain_id): Path<String>,
    Query(q): Query<VerifyQuery>,
) -> Response {
    if let Err(resp) = require_system_caller(&state, &headers, &caller).await {
        return resp.into();
    }
    let from = q.from_seq.unwrap_or(0);
    let limit = q.limit.unwrap_or(DEFAULT_SCAN_LIMIT);
    match audit_verify::export_chain(&state.db, &chain_id, from, limit).await {
        Ok(v) => Json(v).into_response_ok(),
        Err(e) => {
            tracing::error!(error = %e, chain_id = %chain_id, "audit chain export failed");
            openai_error(
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "audit_chain_export_failed",
            )
        }
    }
}

/// `POST /v1/audit/export-manifest/sign` — sign an export manifest.
///
/// Deliberately **not** a "sign these bytes" endpoint. A general signing
/// oracle would let anyone who reached it have the audit key sign anything,
/// including a chain checkpoint — which is precisely the forgery the trust
/// anchor exists to prevent. This accepts the manifest's fields and signs a
/// canonical serialisation of them, so the key can only ever produce the two
/// shapes the verifier understands.
///
/// The control plane calls this because the signing key lives here, with the
/// rest of the audit-chain machinery, rather than being distributed to every
/// service that might want an attestation.
async fn sign_export_manifest(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    body: axum::body::Bytes,
) -> Response {
    // Authenticate before parsing: a `Json<_>` extractor would answer 422
    // to an anonymous caller with a malformed body, which both leaks the
    // schema and reorders the contract (credentials first, always).
    if let Err(resp) = require_system_caller(&state, &headers, &caller.0).await {
        return resp.into();
    }
    let manifest: SignableManifest = match serde_json::from_slice(&body) {
        Ok(m) => m,
        Err(_) => {
            return openai_error(
                axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                "body is not an export or report manifest",
            );
        }
    };
    // Still not a signing oracle: two fixed shapes, each with its own
    // domain-tagged canonical serialisation, and nothing else. A report
    // manifest whose `kind` is not the pinned spec id is refused — the key
    // signs shapes we defined, never shapes the caller describes.
    let signed = match &manifest {
        SignableManifest::Export(m) => audit_chain::sign_manifest(m).await,
        SignableManifest::Report(m) => {
            if m.kind != audit_chain::REPORT_MANIFEST_KIND {
                return openai_error(
                    axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                    "unknown_manifest_kind",
                );
            }
            audit_chain::sign_report_manifest(m).await
        }
    };
    match signed {
        Ok((signature, public_key)) => Json(serde_json::json!({
            "signature": signature,
            "public_key": public_key,
            // The tag inside the signed manifest bytes — the signed-shape
            // version, not the row format (the two are separate).
            "canonical_version": audit_chain::SIGNED_SHAPE_VERSION,
        }))
        .into_response_ok(),
        Err(e) => signing_failed(e),
    }
}

/// The two attestation shapes the audit key will produce. Untagged: an
/// export manifest carries `object_key`/`byte_size`/… and a report manifest
/// carries `report_sha256`/`kind` — the field sets are disjoint enough that
/// a document can only ever match one arm.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum SignableManifest {
    Export(ExportManifest),
    Report(audit_chain::ReportManifest),
}

#[derive(Debug, Deserialize, Default)]
pub struct VerifyQuery {
    /// First sequence to check. Lets a caller walk a long chain in pages
    /// rather than asking for an unbounded scan.
    #[serde(default)]
    pub from_seq: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, Default)]
pub struct ListQuery {
    /// Chains per page, 1 to 1000 (default 100).
    pub limit: Option<i64>,
    /// Chains to skip, 0 or more (default 0).
    pub offset: Option<i64>,
}

/// `GET /v1/audit/chains` — chains present in `proxy_logs`, one page:
/// `{chains, total, limit, offset}`. A page size or offset outside its range
/// is a 400, never a quietly narrowed page.
async fn list_chains(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(resp) = require_system_caller(&state, &headers, &caller.0).await {
        return resp.into();
    }
    let limit = q.limit.unwrap_or(audit_verify::CHAIN_PAGE_DEFAULT);
    if !(1..=audit_verify::CHAIN_PAGE_MAX).contains(&limit) {
        return openai_error(axum::http::StatusCode::BAD_REQUEST, "invalid_limit");
    }
    let offset = q.offset.unwrap_or(0);
    if offset < 0 {
        return openai_error(axum::http::StatusCode::BAD_REQUEST, "invalid_offset");
    }
    match audit_verify::list_chains(&state.db, limit, offset).await {
        Ok(page) => Json(serde_json::json!({
            "chains": page.chains,
            "total": page.total,
            "limit": limit,
            "offset": offset,
        }))
        .into_response_ok(),
        Err(e) => {
            tracing::warn!(error = %e, "audit chain listing failed");
            openai_error(
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "audit_chain_listing_failed",
            )
        }
    }
}

/// `POST /v1/audit/chains/{chain_id}/verify` — walk a range and report.
///
/// A failure to *run* the check is a 500, deliberately distinct from a check
/// that ran and found a problem (200 with a `broken` verdict). Collapsing the
/// two would let an outage read as a clean bill of health.
async fn verify(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    Path(chain_id): Path<String>,
    Query(q): Query<VerifyQuery>,
) -> Response {
    if let Err(resp) = require_system_caller(&state, &headers, &caller.0).await {
        return resp.into();
    }
    let from = q.from_seq.unwrap_or(0);
    let limit = q.limit.unwrap_or(DEFAULT_SCAN_LIMIT);

    match audit_verify::verify_chain(&state.db, &chain_id, from, limit).await {
        Ok(report) => {
            if !report.verdict.is_intact() {
                // An operator-visible signal on anything short of a clean
                // verdict: a chain that has been tampered with is not a
                // reporting detail, and it must not be discoverable only by
                // whoever happened to open the page.
                tracing::warn!(
                    chain_id = %report.chain_id,
                    verdict = %report.verdict.as_str(),
                    rows = report.rows_checked,
                    first_bad_seq = ?report.first_bad_seq,
                    gaps = report.gaps.len(),
                    "audit chain verification did not return a clean verdict",
                );
            }
            Json(report).into_response_ok()
        }
        Err(e) => {
            tracing::error!(error = %e, chain_id = %chain_id, "audit chain verification failed to run");
            openai_error(
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "audit_verification_failed",
            )
        }
    }
}

/// Small helper so both handlers return the same shape without repeating the
/// `IntoResponse` dance.
trait IntoOkResponse {
    fn into_response_ok(self) -> Response;
}

impl<T: serde::Serialize> IntoOkResponse for Json<T> {
    fn into_response_ok(self) -> Response {
        use axum::response::IntoResponse;
        self.into_response()
    }
}
