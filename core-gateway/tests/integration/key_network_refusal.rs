// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The refused network classes of API keys on the request path: what
//! `identity_policy::judge_call` does with a group policy's
//! `key_refused_network_classes`, against a real store and the gateway's
//! loaded classification.
//!
//! * enforce mode refuses (403 through the refusal envelope) and writes one
//!   `proxy_logs` row however often the context is judged, with error type
//!   `credential_network` and the `refused` verdict;
//! * audit mode serves the call, records the audit verdict on the context
//!   (`below_policy`) and writes no refusal row;
//! * an address the rule cannot verify (none, or cloud ranges the gateway
//!   has not loaded) is refused as unverified;
//! * a class the rule does not name, and a rule naming nothing, decide
//!   nothing.

use axum::http::HeaderMap;
use brutor_gateway_core::models::auth::AuthContext;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::auth::{AuthError, authenticate_request};
use brutor_gateway_core::services::identity_policy::{IdentityVerdict, Outcome, judge_call};
use brutor_gateway_core::services::source_network::{Settings, Snapshot, cloud_ranges};
use serde_json::json;
use sqlx::PgPool;

use crate::common;

pub(crate) const T: &str = "tenant-key-network";
const FIXTURE: &str = include_str!("../fixtures/source_network_cases.json");

fn bearer(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    headers
}

async fn authenticate(state: &SharedState, raw_key: &str, ip: Option<&str>) -> AuthContext {
    authenticate_request(
        &bearer(raw_key),
        T,
        &state.db,
        &state.credential_verifiers,
        &common::caller(ip.map(str::to_string)),
        true,
    )
    .await
    .expect("the key authenticates")
}

/// A development AI System (no production floor) whose own policy is
/// `mode` at level `key` and refuses `classes`.
pub(crate) async fn system_refusing(
    pool: &PgPool,
    id: &str,
    mode: &str,
    classes: serde_json::Value,
) {
    common::seed_resource_group(pool, id, T).await;
    common::make_ai_system_in_stage(pool, id, None, "approved").await;
    sqlx::query(
        "UPDATE resource_groups SET display_name = 'Claims Triage', identity_policy = $2 \
         WHERE id = $1",
    )
    .bind(id)
    .bind(json!({
        "mode": mode,
        "min_assurance": "key",
        "allow_user_keys": true,
        "allowed_issuers": null,
        "max_token_lifetime_s": 3600,
        "max_key_ttl_days": null,
        "network_findings_include_workload": false,
        "key_refused_network_classes": classes,
    }))
    .execute(pool)
    .await
    .expect("system_refusing");
}

/// The fixture's cloud ranges, fetched a day ago, loaded from a directory
/// of their own (returned, for the caller to remove).
pub(crate) fn fixture_ranges() -> (Snapshot, std::path::PathBuf) {
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "pc-key-network-{}-{}",
        std::process::id(),
        crate::common::db_now().unix_nanos().unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut files = Vec::new();
    for provider in cloud_ranges::Provider::ALL {
        let text = fixture["cloud_range_files"][provider.file_name()]
            .as_str()
            .unwrap();
        std::fs::write(dir.join(provider.file_name()), text).unwrap();
        files.push(json!({
            "provider": provider.as_str(),
            "file": provider.file_name(),
            "source_url": "file:operator-supplied",
            "fetched_at": (crate::common::db_now() - brutor_time::days(1)).to_rfc3339(),
            "sha256": cloud_ranges::sha256_hex(text.as_bytes()),
        }));
    }
    std::fs::write(
        dir.join(cloud_ranges::PROVENANCE_FILE),
        serde_json::to_vec(&json!({ "files": files })).unwrap(),
    )
    .unwrap();
    let settings = Settings {
        ranges_dir: Some(dir.clone()),
        mmdb_paths: vec![],
    };
    (Snapshot::load(&settings, crate::common::db_now()), dir)
}

/// Install the fixture's cloud ranges, fetched a day ago, as the loaded
/// classification.
fn load_ranges(state: &SharedState) -> std::path::PathBuf {
    let (snapshot, dir) = fixture_ranges();
    state.network_classification.install(snapshot);
    dir
}

pub(crate) async fn judged(
    state: &SharedState,
    group: &str,
    ip: Option<&str>,
) -> (AuthContext, Result<IdentityVerdict, AuthError>) {
    let raw = common::seed_shared_group_api_key(&state.db, T, group, "k").await;
    let mut auth = authenticate(state, &raw, ip).await;
    let verdict = judge_call(state, &mut auth).await;
    (auth, verdict)
}

/// The refusal's code and its message (`<CODE>: <sentence>`).
pub(crate) fn network_refusal<T: std::fmt::Debug>(
    result: &Result<T, AuthError>,
) -> (String, String) {
    match result {
        Err(e @ AuthError::NetworkPolicyRefused(refusal)) => {
            assert_eq!(e.status_code().as_u16(), 403);
            (refusal.code.to_string(), e.to_string())
        }
        other => panic!("expected a network refusal, got {other:?}"),
    }
}

type Row = (
    i32,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// The tenant's rows, once the background writer landed `want` of them
/// (and after a pause in which a further row would have landed).
async fn rows(pool: &PgPool, want: usize) -> Vec<Row> {
    let read = || async {
        sqlx::query_as::<_, Row>(
            "SELECT http_status_code, proxy_subtype, error_type, error_message, \
                    resource_group_id, credential_kind, credential_policy_outcome \
               FROM proxy_logs WHERE tenant_id = $1 ORDER BY created_at",
        )
        .bind(T)
        .fetch_all(pool)
        .await
        .expect("rows")
    };
    for _ in 0..80 {
        if read().await.len() >= want {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    read().await
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn enforce_refuses_a_key_from_a_refused_network_and_writes_one_row(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    system_refusing(&pool, "rg-sys", "enforce", json!(["cloud"])).await;
    let state = common::build_community_test_state(pool.clone());
    let dir = load_ranges(&state);

    let (mut auth, first) = judged(&state, "rg-sys", Some("198.51.100.7")).await;
    let (code, message) = network_refusal(&first);
    assert_eq!(code, "API_KEY_NETWORK_CLASS_REFUSED");
    assert_eq!(
        message,
        "API_KEY_NETWORK_CLASS_REFUSED: AI System 'Claims Triage' refuses API keys used from \
         cloud networks"
    );
    let verdict = auth.identity_verdict.expect("stored on the context");
    assert_eq!(verdict.outcome, Outcome::Refused);

    // Judged again (a surface that judges twice): the same refusal, no
    // second row.
    let second = judge_call(&state, &mut auth).await;
    assert_eq!(network_refusal(&second), (code, message.clone()));

    let rows = rows(&pool, 1).await;
    assert_eq!(rows.len(), 1, "one refusal, one row: {rows:?}");
    let row = &rows[0];
    assert_eq!(row.0, 403);
    assert_eq!(row.1.as_deref(), Some("access_denied"));
    assert_eq!(row.2.as_deref(), Some("credential_network"));
    assert_eq!(row.3.as_deref(), Some(message.as_str()));
    assert_eq!(row.4.as_deref(), Some("rg-sys"));
    assert_eq!(row.5.as_deref(), Some("api_key"));
    assert_eq!(row.6.as_deref(), Some("refused"));
    std::fs::remove_dir_all(dir).ok();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn audit_mode_serves_the_key_and_records_the_audit_verdict(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    system_refusing(&pool, "rg-audit", "audit", json!(["cloud"])).await;
    let state = common::build_community_test_state(pool.clone());
    let dir = load_ranges(&state);

    let (auth, verdict) = judged(&state, "rg-audit", Some("198.51.100.7")).await;
    let verdict = verdict.expect("audit mode serves the call");
    assert_eq!(verdict.outcome, Outcome::BelowPolicy, "would refuse");
    assert_eq!(auth.identity_verdict, Some(verdict));
    let network = verdict.network.expect("the network verdict is kept");
    assert!(!network.enforced());
    assert_eq!(network.code(), "API_KEY_NETWORK_CLASS_REFUSED");

    // Unverified in audit mode: served too.
    let (_, verdict) = judged(&state, "rg-audit", None).await;
    let verdict = verdict.expect("served");
    assert_eq!(verdict.outcome, Outcome::BelowPolicy);
    assert_eq!(
        verdict.network.map(|n| n.code()),
        Some("API_KEY_NETWORK_CLASS_UNVERIFIED")
    );

    // A class the rule does not name: met, nothing recorded.
    let (_, verdict) = judged(&state, "rg-audit", Some("8.8.8.8")).await;
    let verdict = verdict.expect("served");
    assert_eq!(verdict.outcome, Outcome::Met);
    assert!(verdict.network.is_none());

    assert!(
        rows(&pool, 0).await.is_empty(),
        "audit mode writes no refusal row"
    );
    std::fs::remove_dir_all(dir).ok();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_address_the_rule_cannot_verify_is_refused_as_unverified(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    system_refusing(&pool, "rg-other", "enforce", json!(["other"])).await;
    system_refusing(&pool, "rg-private", "enforce", json!(["private"])).await;
    let state = common::build_community_test_state(pool.clone());

    // No cloud ranges loaded: `other` cannot be told from `cloud`.
    let (_, verdict) = judged(&state, "rg-other", Some("8.8.8.8")).await;
    assert_eq!(
        network_refusal(&verdict).0,
        "API_KEY_NETWORK_CLASS_UNVERIFIED"
    );
    // No client address at all.
    let (_, verdict) = judged(&state, "rg-private", None).await;
    assert_eq!(
        network_refusal(&verdict).0,
        "API_KEY_NETWORK_CLASS_UNVERIFIED"
    );
    // A special class needs no range data.
    let (_, verdict) = judged(&state, "rg-private", Some("10.1.2.3")).await;
    assert_eq!(network_refusal(&verdict).0, "API_KEY_NETWORK_CLASS_REFUSED");
    let (_, verdict) = judged(&state, "rg-private", Some("8.8.8.8")).await;
    assert_eq!(verdict.expect("not refused").outcome, Outcome::Met);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_rule_naming_nothing_decides_nothing(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    system_refusing(&pool, "rg-open", "enforce", json!([])).await;
    let state = common::build_community_test_state(pool.clone());
    for ip in [None, Some("8.8.8.8"), Some("10.0.0.1")] {
        let (_, verdict) = judged(&state, "rg-open", ip).await;
        let verdict = verdict.expect("not refused");
        assert_eq!(verdict.outcome, Outcome::Met);
        assert!(verdict.network.is_none());
    }
}
