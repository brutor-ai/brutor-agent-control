// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Signals of a trust bundle
//!
//! The Assurance Inbox items of a provider's bundles, and the bundle
//! metrics. No other module builds these fingerprints
//! (`tests/proof_of_possession_guard.rs`).
//!
//! | When | Fingerprint | Severity |
//! |---|---|---|
//! | the first failed refresh of an episode | `identity:trust_bundle_refresh_failed:<idp_server_id>` | critical |
//! | the provider stops serving (fewer than quorum sources) | `identity:trust_bundle_stale:<idp_server_id>` | critical |
//! | one source goes stale while the provider still serves | `identity:trust_bundle_source_stale:<source_id>` | warning |
//! | a success ends the episode | the items raised in it get `recovered_at` merged into their evidence, while open | unchanged |
//!
//! Items are raised through `assurance_inbox::raise_item`, whose open-item
//! dedup makes one item per episode across replicas (each replica raises
//! once per episode; the item counts them). A new episode while the item is
//! open bumps it and clears its `recovered_at`. Category `identity`, no AI
//! system (a tenant-level item). The evidence holds identifiers, times and
//! an error code, never a body, URL query or response bytes. Raising never
//! fails its caller.
//!
//! Metrics (no tenant id or trust domain as a label: the provider id is
//! enough): `brutor_trust_bundle_state{idp_server_id, state}` (1 for the
//! current state, 0 for the others), `brutor_trust_bundle_seconds_since_success{idp_server_id}`,
//! `brutor_trust_bundle_refresh_failures_total{idp_server_id, error}`,
//! `brutor_trust_bundle_distrusted_refusals_total{idp_server_id}`, and
//! `brutor_certificate_denied_total{idp_server_id}`.

use brutor_time::UtcDateTime;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::bundle_fetch::FetchError;
use super::bundles::{BundleState, Signal, SignalKind};
use crate::services::assurance_inbox::{SEV_CRITICAL, SEV_WARNING, raise_item};

/// The Inbox category of every item here.
pub const CATEGORY: &str = "identity";

/// The fingerprint of a provider's refresh-failed item.
pub fn refresh_failed_fingerprint(idp_server_id: &str) -> String {
    format!("identity:trust_bundle_refresh_failed:{idp_server_id}")
}

/// The fingerprint of a provider's stale item.
pub fn stale_fingerprint(idp_server_id: &str) -> String {
    format!("identity:trust_bundle_stale:{idp_server_id}")
}

/// The fingerprint of a source's stale warning.
pub fn source_stale_fingerprint(source_id: &str) -> String {
    format!("identity:trust_bundle_source_stale:{source_id}")
}

/// Merge `recovered_at` into an open item's evidence, without counting an
/// occurrence. Resolved items are left alone.
const RECOVERED_SQL: &str = "\
UPDATE assurance_inbox_items SET evidence = evidence || $3 \
 WHERE tenant_id = $1 AND fingerprint = $2 AND state <> 'resolved'";

fn evidence(signal: &Signal) -> Value {
    let mut evidence = json!({
        "idp_server_id": signal.idp_server_id,
        "trust_domain": signal.trust_domain,
        "source_id": signal.source_id,
        "source_kind": signal.source_kind.as_str(),
        "last_error": signal.last_error,
        "first_failure_at": signal.first_failure_at,
        "stale_after": signal.stale_after,
        "grace_s": signal.grace_s,
        "source": "url",
        // A new episode of an item still open clears the previous
        // recovery.
        "recovered_at": Value::Null,
    });
    if signal.kind != SignalKind::RefreshFailed {
        evidence["stale_since"] = json!(signal.at);
    }
    evidence
}

/// The item the first failed refresh of an episode raises.
pub async fn raise_refresh_failed(db: &PgPool, signal: &Signal) {
    raise_item(
        db,
        &signal.tenant_id,
        None,
        CATEGORY,
        SEV_CRITICAL,
        &refresh_failed_fingerprint(&signal.idp_server_id),
        &format!(
            "The trust bundle of {} could not be refreshed",
            signal.trust_domain
        ),
        evidence(signal),
    )
    .await;
}

/// The item a provider that stopped serving raises.
pub async fn raise_stale(db: &PgPool, signal: &Signal) {
    raise_item(
        db,
        &signal.tenant_id,
        None,
        CATEGORY,
        SEV_CRITICAL,
        &stale_fingerprint(&signal.idp_server_id),
        &format!(
            "The trust bundle of {} is stale: its credentials are refused",
            signal.trust_domain
        ),
        evidence(signal),
    )
    .await;
}

/// The warning a source that went stale raises while its provider serves.
pub async fn raise_source_stale(db: &PgPool, signal: &Signal) {
    raise_item(
        db,
        &signal.tenant_id,
        None,
        CATEGORY,
        SEV_WARNING,
        &source_stale_fingerprint(&signal.source_id),
        &format!(
            "A trust bundle source of {} is stale; the trust domain is still served",
            signal.trust_domain
        ),
        evidence(signal),
    )
    .await;
}

/// `recovered_at` merged into the items a success ended.
pub async fn note_recovered(db: &PgPool, signal: &Signal, at: UtcDateTime) {
    let mut fingerprints = Vec::new();
    if signal.recovers_refresh_failed {
        fingerprints.push(refresh_failed_fingerprint(&signal.idp_server_id));
    }
    if signal.recovers_stale {
        fingerprints.push(stale_fingerprint(&signal.idp_server_id));
    }
    fingerprints.extend(
        signal
            .recovers_source_stale
            .iter()
            .map(|s| source_stale_fingerprint(s)),
    );
    for fingerprint in fingerprints {
        let done = sqlx::query(RECOVERED_SQL)
            .bind(&signal.tenant_id)
            .bind(&fingerprint)
            .bind(json!({"recovered_at": at}))
            .execute(db)
            .await;
        if let Err(e) = done {
            tracing::warn!(error = %e, fingerprint = %fingerprint, "assurance inbox: recovery not noted");
        }
    }
}

/// Raise every signal, in order. Never fails.
pub async fn raise_all(db: &PgPool, signals: Vec<Signal>) {
    for signal in signals {
        match signal.kind {
            SignalKind::RefreshFailed => raise_refresh_failed(db, &signal).await,
            SignalKind::Stale => raise_stale(db, &signal).await,
            SignalKind::SourceStale => raise_source_stale(db, &signal).await,
            SignalKind::Recovered => note_recovered(db, &signal, signal.at).await,
        }
    }
}

// ── metrics ────────────────────────────────────────────────────────────────

/// `brutor_trust_bundle_state`: 1 for `state`, 0 for every other.
pub fn record_state(idp_server_id: &str, state: BundleState) {
    for each in BundleState::ALL {
        metrics::gauge!(
            "brutor_trust_bundle_state",
            "idp_server_id" => idp_server_id.to_string(),
            "state" => each.as_str()
        )
        .set(if each == state { 1.0 } else { 0.0 });
    }
}

/// `brutor_trust_bundle_seconds_since_success` (of the latest success of
/// any source; absent before the first).
pub fn record_seconds_since_success(
    idp_server_id: &str,
    last_success: Option<UtcDateTime>,
    now: UtcDateTime,
) {
    if let Some(last) = last_success {
        metrics::gauge!(
            "brutor_trust_bundle_seconds_since_success",
            "idp_server_id" => idp_server_id.to_string()
        )
        .set((now - last).as_secs().max(0) as f64);
    }
}

/// `brutor_trust_bundle_refresh_failures_total`: one failed load.
pub fn refresh_failure(idp_server_id: &str, error: FetchError) {
    metrics::counter!(
        "brutor_trust_bundle_refresh_failures_total",
        "idp_server_id" => idp_server_id.to_string(),
        "error" => error.code()
    )
    .increment(1);
}

/// `brutor_trust_bundle_distrusted_refusals_total`: a credential of a
/// distrusted (or not yet re-loaded) trust domain was refused.
pub fn distrusted_refusal(idp_server_id: &str) {
    metrics::counter!(
        "brutor_trust_bundle_distrusted_refusals_total",
        "idp_server_id" => idp_server_id.to_string()
    )
    .increment(1);
}

/// `brutor_certificate_denied_total`: a denied certificate was refused.
pub fn certificate_denied(idp_server_id: &str) {
    metrics::counter!(
        "brutor_certificate_denied_total",
        "idp_server_id" => idp_server_id.to_string()
    )
    .increment(1);
}
