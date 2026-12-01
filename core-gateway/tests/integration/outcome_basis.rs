// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A delegate's outcome basis through the real outbound A2A route, against a
//! real Postgres and a mock delegate.
//!
//! The gateway reads the basis from the carrier the outcome id came from,
//! judges it against the delegate's contract, seals it (record ids and the
//! raw text only as keyed hashes, the delegate's signature only as its
//! verdict), keeps the clear values in the erasable column, hands the caller
//! its own text and verdict in both carriers, and never changes the call's
//! status over it. At finalize the segment re-judges the sealed basis
//! against the segment's contract; the outbound row keeps its call-time
//! verdict; the run counts its basis deviations.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::middleware;
use brutor_gateway_core::routes;
use brutor_gateway_core::services::run_ledger::{finalize_run, finalized_by};
use brutor_gateway_core::services::{SharedState, record_id};

use super::common;

pub(crate) const T: &str = "t-basis";
pub(crate) const SYS: &str = "sys-screening";
pub(crate) const FRAUD: &str = "sys-fraud";
pub(crate) const CARD: &str = "card-fraud";
/// The card's name: run policies name an A2A step `a2a:<card name>`.
pub(crate) const CARD_NAME: &str = "fraud-agent";
pub(crate) const OID: &str = "screening_completed.clear";
pub(crate) const APP: &str = "APP-20261118-0001";

fn rec() -> String {
    format!("record=application:{APP}@14")
}

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[0x40; 32])
}

fn jwks() -> Value {
    json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "delegate-ed-1",
                     "x": URL_SAFE_NO_PAD.encode(signer().verifying_key().as_bytes())}]})
}

/// A detached JWS over `payload` for outcome `oid`.
pub(crate) fn signature(payload: &str, oid: &str) -> String {
    let header = json!({"alg": "EdDSA", "kid": "delegate-ed-1", "typ": "brutor-outcome-basis+jws", "oid": oid});
    let prot = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let input = format!("{prot}.{}", URL_SAFE_NO_PAD.encode(payload));
    format!(
        "{prot}..{}",
        URL_SAFE_NO_PAD.encode(signer().sign(input.as_bytes()).to_bytes())
    )
}

/// Now, in the delegate's basis grammar (whole seconds), `secs` from now.
pub(crate) fn ts(secs: i64) -> String {
    (crate::common::db_now() + brutor_time::SignedDuration::from_secs(secs))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

fn catalogue(max_validity: i64) -> Value {
    json!([{
        "id": "screening_completed", "label": "Applicant screened", "counts_toward_baseline": true,
        "variants": [{"id": "clear", "label": "c"}, {"id": "review", "label": "r"}, {"id": "hit", "label": "h"}],
        "basis": {"require": ["record", "as_of", "ruleset"], "max_validity_seconds": max_validity}
    }])
}

async fn seed_system(pool: &PgPool, id: &str) {
    sqlx::query(
        "INSERT INTO resource_groups (id, tenant_id, hierarchy_level, inherit_from_parent, \
         name, is_active, is_system, group_type, system_kind) \
         VALUES ($1, $2, 0, true, $1, true, false, 'AI_SYSTEM', 'agent') ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(T)
    .execute(pool)
    .await
    .unwrap();
}

async fn seed_contract(pool: &PgPool, id: &str, version: i32, status: &str, outcomes: Value) {
    sqlx::query(
        "INSERT INTO ai_system_contracts \
         (id, tenant_id, ai_system_id, version, contract_hash, resolved_closure, status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(T)
    .bind(FRAUD)
    .bind(version)
    .bind(format!("sha256:{id}"))
    .bind(json!({"outcomes": outcomes}))
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

/// The screening agent delegates to the fraud screener's card; the
/// screener is an AI System with a contract whose outcome declares a basis
/// (unless `delegate_is_a_system` is false), and the card registers the
/// screener's outcome-signing key.
pub(crate) async fn topology(pool: &PgPool, upstream: &str, delegate_is_a_system: bool) -> String {
    common::seed_tenant(pool, T).await;
    seed_system(pool, SYS).await;
    seed_system(pool, FRAUD).await;
    seed_contract(pool, "ctr-f1", 1, "active", catalogue(900)).await;
    common::seed_agent_card(pool, CARD, T, CARD_NAME).await;
    sqlx::query("UPDATE agent_cards SET card_json = $2, outcome_signing_jwks = $3 WHERE id = $1")
        .bind(CARD)
        .bind(json!({"name": CARD_NAME, "url": upstream, "capabilities": [{"name": "screen"}]}))
        .bind(jwks())
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO agent_card_capabilities (id, agent_card_id, capability_name, handler_type, enabled) \
         VALUES ('cap-screen', $1, 'screen', 'noop', true)",
    )
    .bind(CARD)
    .execute(pool)
    .await
    .unwrap();
    for g in [SYS, FRAUD] {
        common::bind_agent_card_to_rg(pool, CARD, g).await;
    }
    if delegate_is_a_system {
        sqlx::query(
            "INSERT INTO ai_system_dependencies \
             (id, tenant_id, ai_system_id, role, depends_on_system_id, agent_card_id) \
             VALUES ('dep-fraud', $1, $2, 'shared_service', $3, $4)",
        )
        .bind(T)
        .bind(SYS)
        .bind(FRAUD)
        .bind(CARD)
        .execute(pool)
        .await
        .unwrap();
    }
    common::seed_api_key(pool, T, SYS, None, "k-basis").await
}

pub(crate) fn app(state: &SharedState) -> axum::Router {
    axum::Router::new()
        .nest("/v1/proxy/a2a", routes::a2a::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .with_state(state.clone())
}

pub(crate) fn outbound(key: &str) -> Request<Body> {
    let mut req = common::build_post_request(
        "/v1/proxy/a2a/outbound",
        json!({"target_card_id": CARD, "capability": "screen", "message": {"text": "x"}}),
        Some(key),
        Some(T),
    );
    // A caller-sent basis on the request is ignored and stored nowhere.
    req.headers_mut().insert(
        "X-Brutor-Outcome-Basis",
        "record=application:CALLER-1@1".parse().unwrap(),
    );
    req
}

/// The outbound row as the writer stored it.
#[derive(Debug)]
struct Row {
    root: String,
    status: Option<i32>,
    outcome_id: Option<String>,
    basis: Option<Value>,
    clear: Option<Value>,
    conformance: Option<String>,
}

type RowTuple = (
    String,
    Option<i32>,
    Option<String>,
    Option<Value>,
    Option<Value>,
    Option<String>,
);

async fn row(pool: &PgPool) -> Row {
    for _ in 0..100 {
        let r: Option<RowTuple> =
            sqlx::query_as(
                "SELECT root_task_id, http_status_code, outcome_id, outcome_basis, outcome_basis_clear, \
                        outcome_basis_conformance \
                   FROM proxy_logs WHERE tenant_id = $1 AND proxy_subtype = 'outbound' \
                  ORDER BY timestamp DESC LIMIT 1",
            )
            .bind(T)
            .fetch_optional(pool)
            .await
            .unwrap();
        if let Some(r) = r {
            return Row {
                root: r.0,
                status: r.1,
                outcome_id: r.2,
                basis: r.3,
                clear: r.4,
                conformance: r.5,
            };
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no outbound row")
}

struct Trip {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
    row: Row,
}

async fn trip_on(pool: &PgPool, reply: ResponseTemplate, delegate_is_a_system: bool) -> Trip {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(reply)
        .mount(&upstream)
        .await;
    let key = topology(pool, &upstream.uri(), delegate_is_a_system).await;
    let state = common::build_test_state(pool.clone());
    let resp = app(&state).oneshot(outbound(&key)).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec();
    Trip {
        status,
        headers,
        body,
        row: row(pool).await,
    }
}

async fn trip(pool: &PgPool, reply: ResponseTemplate) -> Trip {
    trip_on(pool, reply, true).await
}

pub(crate) fn task() -> Value {
    json!({"task": {"id": "t1", "status": {"state": "TASK_STATE_COMPLETED"}}})
}

pub(crate) fn header(h: &axum::http::HeaderMap, k: &str) -> Option<String> {
    h.get(k).and_then(|v| v.to_str().ok()).map(str::to_string)
}

async fn has_no_clear_id(pool: &PgPool, id: &str) -> bool {
    let (pos,): (i32,) = sqlx::query_as(
        "SELECT position($2 in outcome_basis::text) FROM proxy_logs \
          WHERE tenant_id = $1 AND proxy_subtype = 'outbound' ORDER BY timestamp DESC LIMIT 1",
    )
    .bind(T)
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap();
    pos == 0
}

async fn finalize(pool: &PgPool, root: &str) -> (Option<Value>, Option<String>, i32) {
    finalize_run(
        pool,
        T,
        root,
        finalized_by::EXPLICIT,
        Some("completed"),
        None,
    )
    .await
    .unwrap();
    let (basis, conformance): (Option<Value>, Option<String>) = sqlx::query_as(
        "SELECT outcome_basis, outcome_basis_conformance FROM ai_system_run_segments \
          WHERE tenant_id = $1 AND root_task_id = $2 AND segment_system_id = $3",
    )
    .bind(T)
    .bind(root)
    .bind(FRAUD)
    .fetch_one(pool)
    .await
    .expect("the delegate's segment");
    let (deviations,): (i32,) = sqlx::query_as(
        "SELECT delegate_basis_deviation_count FROM ai_system_runs WHERE tenant_id = $1 AND root_task_id = $2",
    )
    .bind(T)
    .bind(root)
    .fetch_one(pool)
    .await
    .unwrap();
    (basis, conformance, deviations)
}

// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_header_basis_is_sealed_judged_and_handed_to_the_caller(pool: PgPool) {
    let value = format!("{}; as_of={}; ruleset=fc-rules@2026.11.3", rec(), ts(-5));
    let reply = ResponseTemplate::new(200)
        .insert_header("X-Brutor-Outcome-Id", OID)
        .insert_header("X-Brutor-Outcome-Basis", value.as_str())
        .insert_header(
            "X-Brutor-Outcome-Basis-Signature",
            signature(&value, OID).as_str(),
        )
        .set_body_json(task());
    let t = trip(&pool, reply).await;
    assert_eq!(t.status, StatusCode::OK);
    assert_eq!(
        header(&t.headers, "X-Brutor-Outcome-Basis-Conformance").as_deref(),
        Some("ok")
    );
    let text = header(&t.headers, "X-Brutor-Outcome-Basis").unwrap();
    assert!(
        text.starts_with(&format!("{}; as_of=", rec())) && text.contains("; expires="),
        "{text}"
    );
    assert!(
        header(&t.headers, "X-Brutor-Outcome-Basis-Signature").is_none(),
        "never relayed"
    );
    let v: Value = serde_json::from_slice(&t.body).unwrap();
    assert_eq!(v["task"]["metadata"]["brutor.outcome.basis"], text.as_str());
    assert_eq!(
        v["task"]["metadata"]["brutor.outcome.basis_conformance"],
        "ok"
    );
    // The row: sealed, no clear id in it; the clear id in the erasable column.
    assert_eq!(t.row.conformance.as_deref(), Some("ok"));
    let sealed = t.row.basis.clone().unwrap();
    assert!(
        sealed["records"][0]["id_hmac"]
            .as_str()
            .unwrap()
            .starts_with("rid1:")
    );
    assert_eq!(
        sealed["basis_signature"],
        json!({"verdict": "verified", "kid": "delegate-ed-1"})
    );
    assert!(has_no_clear_id(&pool, APP).await);
    assert!(
        has_no_clear_id(&pool, "CALLER-1").await,
        "the caller's basis header is stored nowhere"
    );
    let clear = t.row.clear.clone().unwrap();
    assert_eq!(clear["records"][0]["id"], APP);
    assert_eq!(clear["raw"], value.as_str());
    // The sealed hash is the record-id key's, and recomputes from the id.
    let state = common::build_test_state(pool.clone());
    let keys = record_id::keys(&state);
    let id_hmac =
        record_id::SealedRecordId::parse(sealed["records"][0]["id_hmac"].as_str().unwrap())
            .unwrap();
    assert_eq!(
        record_id::matches(&keys, T, "application", APP, &id_hmac),
        record_id::MatchResult::Match
    );
    // After finalize the segment carries the sealed basis, re-judged.
    let (seg, seg_conf, deviations) = finalize(&pool, &t.row.root).await;
    assert_eq!(seg_conf.as_deref(), Some("ok"));
    assert_eq!(seg.unwrap()["records"], sealed["records"]);
    assert_eq!(deviations, 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_header_basis_beside_a_metadata_id_is_ignored(pool: PgPool) {
    let value = format!("{}; as_of={}; ruleset=fc-rules@1", rec(), ts(-5));
    let reply = ResponseTemplate::new(200)
        .insert_header("X-Brutor-Outcome-Basis", value.as_str())
        .set_body_json(
            json!({"task": {"id": "t1", "status": {"state": "TASK_STATE_COMPLETED"},
                                       "metadata": {"brutor.outcome.id": OID}}}),
        );
    let t = trip(&pool, reply).await;
    assert_eq!(
        header(&t.headers, "X-Brutor-Outcome-Basis-Conformance").as_deref(),
        Some("missing")
    );
    let sealed = t.row.basis.unwrap();
    assert_eq!(sealed["carrier"], "metadata");
    assert_eq!(sealed["missing"], json!(["record", "as_of", "ruleset"]));
    assert!(t.row.clear.is_none());
    // A missing basis is a deviation the run counts.
    let (_, seg_conf, deviations) = finalize(&pool, &t.row.root).await;
    assert_eq!(seg_conf.as_deref(), Some("missing"));
    assert_eq!(deviations, 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_ten_kib_basis_never_changes_the_calls_status(pool: PgPool) {
    let huge = format!("{}; ruleset={}", rec(), "x".repeat(10 * 1024));
    let reply = ResponseTemplate::new(202)
        .insert_header("X-Brutor-Outcome-Id", OID)
        .insert_header("X-Brutor-Outcome-Basis", huge.as_str())
        .set_body_json(task());
    let t = trip(&pool, reply).await;
    assert_eq!(t.status, StatusCode::ACCEPTED, "the delegate's status");
    assert_eq!(t.row.status, Some(202));
    assert_eq!(
        header(&t.headers, "X-Brutor-Outcome-Basis-Conformance").as_deref(),
        Some("invalid")
    );
    assert!(header(&t.headers, "X-Brutor-Outcome-Basis").is_none());
    assert_eq!(t.row.basis.unwrap()["problem"], "too_long");
    assert_eq!(
        t.row.clear.unwrap()["raw"]
            .as_str()
            .unwrap()
            .chars()
            .count(),
        1024
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_delegates_own_verdict_never_reaches_the_caller(pool: PgPool) {
    let reply = ResponseTemplate::new(200)
        .insert_header("X-Brutor-Outcome-Id", OID)
        .insert_header("X-Brutor-Outcome-Basis", "record=application:A@1; as_of=yesterday")
        .insert_header("X-Brutor-Outcome-Basis-Conformance", "ok")
        .set_body_json(json!({"task": {"id": "t1", "status": {"state": "TASK_STATE_COMPLETED"},
            "metadata": {"brutor.outcome.basis_conformance": "ok", "brutor.outcome.basis": "trust me"}}}));
    let t = trip(&pool, reply).await;
    assert_eq!(
        header(&t.headers, "X-Brutor-Outcome-Basis-Conformance").as_deref(),
        Some("invalid")
    );
    let v: Value = serde_json::from_slice(&t.body).unwrap();
    assert_eq!(
        v["task"]["metadata"]["brutor.outcome.basis_conformance"],
        "invalid"
    );
    assert!(v["task"]["metadata"].get("brutor.outcome.basis").is_none());
    assert_eq!(t.row.basis.unwrap()["problem"], "bad_timestamp");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tampered_signature_makes_the_basis_invalid(pool: PgPool) {
    let signed = format!("{}; as_of={}; ruleset=fc-rules@1", rec(), ts(-5));
    let sent = signed.replace("@14", "@15");
    let reply = ResponseTemplate::new(200)
        .insert_header("X-Brutor-Outcome-Id", OID)
        .insert_header("X-Brutor-Outcome-Basis", sent.as_str())
        .insert_header(
            "X-Brutor-Outcome-Basis-Signature",
            signature(&signed, OID).as_str(),
        )
        .set_body_json(task());
    let t = trip(&pool, reply).await;
    assert_eq!(t.status, StatusCode::OK);
    assert_eq!(
        header(&t.headers, "X-Brutor-Outcome-Basis-Conformance").as_deref(),
        Some("invalid")
    );
    let sealed = t.row.basis.unwrap();
    assert_eq!(sealed["problem"], "signature_invalid");
    assert_eq!(
        sealed["basis_signature"],
        json!({"verdict": "invalid", "kid": "delegate-ed-1"})
    );
    assert!(
        !sealed.to_string().contains(".."),
        "the token is never sealed"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_card_in_no_ai_system_gets_no_basis_verdict(pool: PgPool) {
    let value = format!("{}; as_of={}; ruleset=fc-rules@1", rec(), ts(-5));
    let reply = ResponseTemplate::new(200)
        .insert_header("X-Brutor-Outcome-Id", OID)
        .insert_header("X-Brutor-Outcome-Basis", value.as_str())
        .set_body_json(task());
    let t = trip_on(&pool, reply, false).await;
    assert_eq!(
        header(&t.headers, "X-Brutor-Outcome-Conformance").as_deref(),
        Some("undeclared")
    );
    assert!(header(&t.headers, "X-Brutor-Outcome-Basis-Conformance").is_none());
    assert!(header(&t.headers, "X-Brutor-Outcome-Basis").is_none());
    assert_eq!(t.row.outcome_id.as_deref(), Some(OID));
    assert!(
        t.row.conformance.is_none(),
        "an undeclared outcome's basis is not judged"
    );
    let sealed = t.row.basis.unwrap();
    assert!(sealed.get("records").is_some() && sealed.get("expires_effective").is_none());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_segment_re_judges_under_a_re_promoted_contract_while_the_row_keeps_its_verdict(
    pool: PgPool,
) {
    // Valid for 10 minutes: within 900 s, beyond 300 s.
    let value = format!(
        "{}; as_of={}; ruleset=fc-rules@1; expires={}",
        rec(),
        ts(-5),
        ts(595)
    );
    let reply = ResponseTemplate::new(200)
        .insert_header("X-Brutor-Outcome-Id", OID)
        .insert_header("X-Brutor-Outcome-Basis", value.as_str())
        .set_body_json(task());
    let t = trip(&pool, reply).await;
    assert_eq!(t.row.conformance.as_deref(), Some("ok"));
    // The delegate's contract is re-promoted with a shorter validity.
    sqlx::query("UPDATE ai_system_contracts SET status = 'superseded' WHERE id = 'ctr-f1'")
        .execute(&pool)
        .await
        .unwrap();
    seed_contract(&pool, "ctr-f2", 2, "active", catalogue(300)).await;
    let (seg, seg_conf, deviations) = finalize(&pool, &t.row.root).await;
    assert_eq!(seg_conf.as_deref(), Some("capped"));
    let seg = seg.unwrap();
    let row_basis = t.row.basis.unwrap();
    assert_eq!(
        seg["expires"], row_basis["expires"],
        "the reported expiry is copied"
    );
    assert_ne!(seg["expires_effective"], row_basis["expires_effective"]);
    assert_eq!(deviations, 0, "capped is not a deviation");
    let (kept,): (Option<String>,) = sqlx::query_as(
        "SELECT outcome_basis_conformance FROM proxy_logs WHERE tenant_id = $1 AND proxy_subtype = 'outbound'",
    )
    .bind(T)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        kept.as_deref(),
        Some("ok"),
        "the call-time verdict stays on the row"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_streamed_reply_is_annotated_on_its_final_frame(pool: PgPool) {
    let value = format!("{}; as_of={}; ruleset=fc-rules@1", rec(), ts(-5));
    let final_frame = json!({"statusUpdate": {"taskId": "t1", "status": {"state": "TASK_STATE_COMPLETED"}, "final": true,
        "metadata": {"brutor.outcome.id": OID, "brutor.outcome.basis": value}}});
    let sse = format!(
        "data: {{\"task\":{{\"id\":\"t1\",\"status\":{{\"state\":\"TASK_STATE_WORKING\"}}}}}}\n\ndata: {final_frame}\n\n"
    );
    let reply = ResponseTemplate::new(200)
        .insert_header("content-type", "text/event-stream")
        .set_body_string(sse);
    let t = trip(&pool, reply).await;
    assert_eq!(
        header(&t.headers, "X-Brutor-Outcome-Basis-Conformance").as_deref(),
        Some("ok")
    );
    let text = String::from_utf8(t.body).unwrap();
    assert!(
        text.contains("\"brutor.outcome.basis_conformance\":\"ok\""),
        "{text}"
    );
    assert_eq!(t.row.basis.unwrap()["carrier"], "metadata");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_key_that_cannot_be_had_raises_one_critical_alert_per_tenant(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    let state = common::build_test_state(pool.clone());
    let tenant = T.to_string();
    let why = record_id::KeyUnavailable::Unavailable("the keyring does not derive".into());
    record_id::record_key_unavailable(&state, &tenant, &why);
    record_id::record_key_unavailable(&state, &tenant, &why);
    let mut n = 0i64;
    for _ in 0..100 {
        let (c,): (i64,) = sqlx::query_as(
            "SELECT COALESCE(SUM(occurrence_count), 0)::bigint FROM system_alerts \
              WHERE tenant_id = $1 AND error_code = 'record_id_key_unavailable' AND severity = 'critical'",
        )
        .bind(&tenant)
        .fetch_one(&pool)
        .await
        .unwrap();
        n = c;
        if n > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let (c,): (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(occurrence_count), 0)::bigint FROM system_alerts WHERE tenant_id = $1",
    )
    .bind(&tenant)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((n, c), (1, 1), "raised once within the hour");
}

// ---------------------------------------------------------------------------
// The record-id key: unavailable, and rotated
// ---------------------------------------------------------------------------

/// A delegate's reply naming record `application:<id>`, signed.
pub(crate) fn reply_naming(id: &str) -> (ResponseTemplate, String) {
    let value = format!(
        "record=application:{id}@14; as_of={}; ruleset=fc-rules@2026.11.3",
        ts(-5)
    );
    let reply = ResponseTemplate::new(200)
        .insert_header("X-Brutor-Outcome-Id", OID)
        .insert_header("X-Brutor-Outcome-Basis", value.as_str())
        .insert_header(
            "X-Brutor-Outcome-Basis-Signature",
            signature(&value, OID).as_str(),
        )
        .set_body_json(task());
    (reply, value)
}

/// The delegate answers the next call with `reply`, and the caller sends it.
pub(crate) async fn delegate_once(
    state: &SharedState,
    upstream: &MockServer,
    key: &str,
    reply: ResponseTemplate,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    upstream.reset().await;
    Mock::given(method("POST"))
        .respond_with(reply)
        .mount(upstream)
        .await;
    let resp = app(state).oneshot(outbound(key)).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, headers, serde_json::from_slice(&body).unwrap())
}

/// The outbound rows, oldest first, once `n` are written: id, sealed basis,
/// clear basis, conformance, chain.
type OutboundRow = (
    String,
    Option<Value>,
    Option<Value>,
    Option<String>,
    Option<String>,
);

async fn outbound_rows(pool: &PgPool, n: usize) -> Vec<OutboundRow> {
    for _ in 0..100 {
        let rows: Vec<OutboundRow> = sqlx::query_as(
            "SELECT id, outcome_basis, outcome_basis_clear, outcome_basis_conformance, chain_id \
               FROM proxy_logs WHERE tenant_id = $1 AND proxy_subtype = 'outbound' \
              ORDER BY chain_seq NULLS LAST, timestamp",
        )
        .bind(T)
        .fetch_all(pool)
        .await
        .unwrap();
        if rows.len() >= n {
            assert_eq!(rows.len(), n, "one row per delegation");
            return rows;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("fewer than {n} outbound rows")
}

/// The occurrences of the record-id key alert for the tenant, once raised.
async fn key_alerts(pool: &PgPool) -> i64 {
    let mut n = 0;
    for _ in 0..100 {
        let (c,): (i64,) = sqlx::query_as(
            "SELECT COALESCE(SUM(occurrence_count), 0)::bigint FROM system_alerts \
              WHERE tenant_id = $1 AND error_code = 'record_id_key_unavailable' AND severity = 'critical'",
        )
        .bind(T)
        .fetch_one(pool)
        .await
        .unwrap();
        n = c;
        if n > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    n
}

/// The record-id key cannot be had (the test seam replaces the state's
/// keyring keys; a release build has no such seam): the delegate's reply is
/// handed on unchanged in status, the basis is `invalid`
/// `record_key_unavailable` in both carriers, nothing is sealed under some
/// other key and no clear id reaches the sealed basis, the clear value stays
/// only in the erasable column, and the critical alert is raised once.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_record_id_key_that_cannot_be_had_fails_closed_on_the_outbound_route(pool: PgPool) {
    let upstream = MockServer::start().await;
    let key = topology(&pool, &upstream.uri(), true).await;
    let state = common::build_test_state(pool.clone());
    record_id::keys_for_test::install(
        &state,
        std::sync::Arc::new(record_id::UnavailableRecordIdKeys),
    );

    for call in 1..=2usize {
        let (reply, value) = reply_naming(APP);
        let (status, headers, body) = delegate_once(&state, &upstream, &key, reply).await;
        assert_eq!(status, StatusCode::OK, "the delegate's status, unchanged");
        assert_eq!(
            header(&headers, "X-Brutor-Outcome-Basis-Conformance").as_deref(),
            Some("invalid")
        );
        assert!(
            header(&headers, "X-Brutor-Outcome-Basis").is_none(),
            "nothing unsealable is handed on"
        );
        assert_eq!(
            body["task"]["metadata"]["brutor.outcome.basis_conformance"],
            "invalid"
        );
        assert!(
            body["task"]["metadata"]
                .get("brutor.outcome.basis")
                .is_none()
        );

        let rows = outbound_rows(&pool, call).await;
        let (_, sealed, clear, conformance, _) = rows.last().unwrap().clone();
        assert_eq!(conformance.as_deref(), Some("invalid"));
        let sealed = sealed.expect("a sealed basis");
        assert_eq!(sealed["problem"], "record_key_unavailable");
        assert_eq!(sealed["carrier"], "header");
        for member in [
            "records",
            "raw_hmac",
            "as_of",
            "ruleset",
            "expires_effective",
        ] {
            assert!(
                sealed.get(member).is_none(),
                "no {member} without the key: {sealed}"
            );
        }
        let text = sealed.to_string();
        assert!(
            !text.contains("rid1:") && !text.contains("rraw1:"),
            "sealed under no key: {text}"
        );
        assert!(
            has_no_clear_id(&pool, APP).await,
            "no clear id in the sealed basis"
        );
        assert!(
            !text.contains("fc-rules"),
            "no clear basis text in the sealed basis"
        );
        // The clear value, only in the erasable column.
        let clear = clear.expect("the received value is kept for erasure");
        assert_eq!(clear["raw"], value.as_str());
        assert_eq!(clear["records"][0]["id"], APP);
    }
    assert_eq!(key_alerts(&pool).await, 1, "raised, critical");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        key_alerts(&pool).await,
        1,
        "once per tenant within the hour"
    );

    // The seam is the state's: another state seals under its keyring.
    let other = common::build_test_state(pool.clone());
    assert!(record_id::RecordIdKeys::current(&record_id::keys(&other), T, 0).is_ok());
    record_id::keys_for_test::remove(&state);
    assert!(record_id::RecordIdKeys::current(&record_id::keys(&state), T, 0).is_ok());
}

/// A rotation between two delegations: the rows sealed under the old and
/// the new key version both match the record; erasure by record (the
/// lookup and the row writes the control plane makes, over every key
/// version the keyring retains) finds and clears exactly those rows; the
/// chain still verifies and still covers the sealed basis.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_rotation_between_two_delegations_keeps_both_rows_matchable_and_erasable(pool: PgPool) {
    use brutor_gateway_core::services::audit_verify::verify_chain;
    use brutor_gateway_core::services::encryption::keyring::{
        self, Backends, Keyring, LocalBackend, MemorySink, rotation,
    };
    const OTHER: &str = "APP-20261118-0002";

    let upstream = MockServer::start().await;
    let key = topology(&pool, &upstream.uri(), true).await;
    let state = common::build_test_state(pool.clone());
    let first = state
        .encryption
        .keyring()
        .current()
        .encrypting_kid(keyring::now())
        .to_owned();

    let (reply, _) = reply_naming(APP);
    assert_eq!(
        delegate_once(&state, &upstream, &key, reply).await.0,
        StatusCode::OK
    );
    outbound_rows(&pool, 1).await;

    // The rotation, while running: the first version is kept for matching.
    let local = LocalBackend::new(state.config.encryption_key.as_bytes()).unwrap();
    let sink = MemorySink::new();
    let now = keyring::now();
    let mut doc = rotation::init_from_bootstrap(&local, &local, local.key_ref(), now, 0, &sink)
        .await
        .unwrap();
    assert_eq!(doc.versions[0].kid, first);
    let second = rotation::activate(&mut doc, now, &sink).unwrap().unwrap();
    let backends = Backends::new().with(std::sync::Arc::new(local));
    let ring = Keyring::load(&doc, &backends, "test", &sink).await.unwrap();
    state.encryption.keyring().install(ring, now).unwrap();
    assert_ne!(first, second);

    for id in [APP, OTHER] {
        let (reply, _) = reply_naming(id);
        assert_eq!(
            delegate_once(&state, &upstream, &key, reply).await.0,
            StatusCode::OK
        );
    }
    let rows = outbound_rows(&pool, 3).await;
    let sealed_id = |r: &OutboundRow| {
        let b = r.1.as_ref().expect("a sealed basis");
        assert_eq!(r.3.as_deref(), Some("ok"));
        record_id::SealedRecordId::parse(b["records"][0]["id_hmac"].as_str().unwrap()).unwrap()
    };
    let sealed: Vec<_> = rows.iter().map(sealed_id).collect();
    assert_eq!(sealed[0].kid(), first, "sealed before the rotation");
    assert_eq!(sealed[1].kid(), second, "sealed after it");
    assert_eq!(sealed[2].kid(), second);
    for r in &rows {
        let raw = r.1.as_ref().unwrap()["raw_hmac"].as_str().unwrap();
        assert_eq!(
            record_id::key_kid(raw),
            Some(sealed_id(r).kid()),
            "the raw digest under the same version"
        );
    }

    // Both versions match the record afterwards; neither matches another.
    let keys = record_id::keys(&state);
    for s in &sealed[..2] {
        assert_eq!(
            record_id::matches(&keys, T, "application", APP, s),
            record_id::MatchResult::Match
        );
        assert_eq!(
            record_id::matches(&keys, T, "application", OTHER, s),
            record_id::MatchResult::NoMatch
        );
        assert_eq!(
            record_id::matches(&keys, T, "applicant", APP, s),
            record_id::MatchResult::NoMatch,
            "the kind is inside the MAC"
        );
    }
    assert_eq!(
        record_id::matches(&keys, T, "application", OTHER, &sealed[2]),
        record_id::MatchResult::Match
    );

    // Erasure by record: the record sealed under every retained version,
    // and the rows whose sealed basis names one of them.
    let retained: Vec<String> = state
        .encryption
        .keyring()
        .current()
        .status(keyring::now())
        .into_iter()
        .map(|v| v.kid)
        .collect();
    assert_eq!(retained.len(), 2, "{retained:?}");
    let mut found: Vec<String> = Vec::new();
    for kid in &retained {
        let k = record_id::RecordIdKeys::key(&keys, T, kid).expect("a retained version derives");
        let h = record_id::seal_record(&k, T, "application", APP).into_string();
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM proxy_logs WHERE tenant_id = $1 AND outcome_basis IS NOT NULL \
               AND outcome_basis @> $2",
        )
        .bind(T)
        .bind(json!({"records": [{"kind": "application", "id_hmac": h}]}))
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(ids.len(), 1, "one row per version names the record");
        found.extend(ids);
    }
    found.sort();
    let mut want = vec![rows[0].0.clone(), rows[1].0.clone()];
    want.sort();
    assert_eq!(found, want, "both rows, and not the other record's");

    // The row writes of an erasure (the control plane's, column for column).
    let erased = sqlx::query(
        "UPDATE proxy_logs SET request_body_preview = NULL, response_body_preview = NULL, \
                request_headers = NULL, response_headers = NULL, idp_user_email = NULL, \
                idp_user_username = NULL, gateway_user_username = NULL, client_ip = NULL, \
                user_agent = NULL, source_network = NULL, network_label = NULL, \
                outcome_basis_clear = NULL, erased_at = now() \
          WHERE tenant_id = $1 AND id = ANY($2) AND erased_at IS NULL",
    )
    .bind(T)
    .bind(&found)
    .execute(&pool)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(erased, 2);
    let after = outbound_rows(&pool, 3).await;
    assert!(
        after[0].2.is_none() && after[1].2.is_none(),
        "the clear ids are gone"
    );
    assert_eq!(
        after[2].2.as_ref().unwrap()["records"][0]["id"],
        OTHER,
        "the other record's stays"
    );
    for (a, b) in after.iter().zip(&rows) {
        assert_eq!(a.1, b.1, "the sealed basis stays");
    }
    assert!(has_no_clear_id(&pool, APP).await);
    // Still consumable by hash.
    assert_eq!(
        record_id::matches(&keys, T, "application", APP, &sealed[0]),
        record_id::MatchResult::Match
    );

    // The chain verifies after the erasure …
    let chain = rows[0].4.clone().expect("the outbound rows are chained");
    assert!(rows.iter().all(|r| r.4.as_deref() == Some(chain.as_str())));
    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert!(r.rows_checked >= 3, "{r:?}");
    assert!(r.gaps.is_empty(), "{r:?}");
    assert_eq!(r.first_bad_seq, None, "{r:?}");
    // … and still covers the sealed basis: rewriting a sealed hash breaks it.
    sqlx::query(
        "UPDATE proxy_logs SET outcome_basis = jsonb_set(outcome_basis, '{records,0,id_hmac}', to_jsonb($2::text)) \
          WHERE id = $1",
    )
    .bind(&rows[0].0)
    .bind(sealed[2].as_str())
    .execute(&pool)
    .await
    .unwrap();
    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert!(
        r.first_bad_seq.is_some(),
        "a rewritten sealed hash is caught: {r:?}"
    );
}
