// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

// The administrator's guardrail Test: the production verdict, nothing written.

//! `POST /v1/internal/guardrails/test` (the platform service key only) runs a
//! saved configuration of the caller's tenant, enabled or not, against
//! content on one check surface in the production orchestrator, and answers
//! the verdict the control plane's `core_test.py` reads: `action`,
//! `violations`, `redacted_content`, `notes`, `duration_ms`. A provider the
//! gateway does not have is refused by name; nothing is written.

use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use brutor_gateway_core::middleware;
use brutor_gateway_core::routes::guardrails_internal;
use brutor_gateway_core::services::SharedState;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::common;

const T: &str = "tenant-guardrail-test";
const OTHER: &str = "tenant-guardrail-test-other";

fn app(state: SharedState) -> Router {
    Router::new()
        .merge(guardrails_internal::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .with_state(state)
}

async fn ask(state: &SharedState, key: &str, body: Value) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri(guardrails_internal::TEST_PATH)
        .header("X-Tenant-ID", T)
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:55556".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let response = app(state.clone()).oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

struct World {
    state: SharedState,
    platform_key: String,
}

async fn world(pool: &PgPool) -> World {
    common::seed_tenant(pool, T).await;
    common::seed_tenant(pool, OTHER).await;
    let platform_key = common::seed_key(pool, T, None, true, "platform").await;
    World {
        state: common::build_test_state(pool.clone()),
        platform_key,
    }
}

async fn proxy_log_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM proxy_logs WHERE tenant_id = $1")
        .bind(T)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn disable(pool: &PgPool, id: &str) {
    sqlx::query("UPDATE guardrail_configs SET enabled = false WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_disabled_pii_config_redacts_with_keyed_placeholders(pool: PgPool) {
    let w = world(&pool).await;
    common::seed_llm_pii_guardrail(&pool, "gr-pii", T, "redact", true, false).await;
    disable(&pool, "gr-pii").await;
    let content = "mail jane.doe@example.com now";
    let (status, v) = ask(
        &w.state,
        &w.platform_key,
        json!({"config_id": "gr-pii", "surface": "chat_input", "content": content}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["action"], "redact");
    assert_eq!(v["violations"][0]["check"], "pii");
    assert_eq!(v["violations"][0]["config_id"], "gr-pii");
    let redacted = v["redacted_content"].as_str().unwrap();
    assert!(!redacted.contains("jane.doe"), "{redacted}");
    assert!(redacted.starts_with("mail [REDACTED-EMAIL:"), "{redacted}");
    assert!(v["notes"].as_array().unwrap().is_empty(), "{v}");
    assert!(v["duration_ms"].as_f64().unwrap() >= 0.0);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        proxy_log_rows(&pool).await,
        0,
        "a test writes no traffic row"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_banned_word_blocks(pool: PgPool) {
    let w = world(&pool).await;
    common::seed_llm_banned_words_guardrail(&pool, "gr-bw", T, &["forbidden"], true, false).await;
    let (status, v) = ask(
        &w.state,
        &w.platform_key,
        json!({"config_id": "gr-bw", "surface": "chat_input", "content": "a forbidden thing"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["action"], "block");
    assert_eq!(v["violations"].as_array().unwrap().len(), 1);
    assert!(v["redacted_content"].is_null());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_surface_the_config_does_not_run_on_is_a_note(pool: PgPool) {
    let w = world(&pool).await;
    common::seed_llm_banned_words_guardrail(&pool, "gr-bw", T, &["forbidden"], true, false).await;
    let (status, v) = ask(
        &w.state,
        &w.platform_key,
        json!({"config_id": "gr-bw", "surface": "chat_output", "content": "forbidden"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["action"], "allow");
    assert_eq!(v["notes"][0]["kind"], "surface_off");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unknown_provider_is_refused_by_name(pool: PgPool) {
    let w = world(&pool).await;
    common::seed_llm_banned_words_guardrail(&pool, "gr-bw", T, &["x"], true, false).await;
    sqlx::query(
        "UPDATE guardrail_configs SET providers = '[{\"provider\": \"acme_guard\", \"enabled\": false}]'::json \
         WHERE id = 'gr-bw'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (status, v) = ask(
        &w.state,
        &w.platform_key,
        json!({"config_id": "gr-bw", "surface": "chat_input", "content": "hello"}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["error"]["code"], "guardrail_provider_unknown");
    assert_eq!(
        v["error"]["providers"],
        json!([{"where": "providers[0].provider", "provider": "acme_guard"}])
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn another_tenants_config_is_not_found(pool: PgPool) {
    let w = world(&pool).await;
    common::seed_llm_banned_words_guardrail(&pool, "gr-other", OTHER, &["x"], true, false).await;
    let (status, v) = ask(
        &w.state,
        &w.platform_key,
        json!({"config_id": "gr-other", "surface": "chat_input", "content": "x"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
    assert_eq!(v["error"]["code"], "guardrail_config_not_found");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_request_is_checked_and_never_echoed(pool: PgPool) {
    let w = world(&pool).await;
    for (body, code) in [
        (
            json!({"config_id": "c", "surface": "mcp", "content": "x"}),
            "guardrail_surface_unknown",
        ),
        (
            json!({"config_id": "c", "surface": "mcp_registration", "content": "x"}),
            "guardrail_surface_unknown",
        ),
        (
            json!({"config_id": "c", "surface": "chat_input", "content": ""}),
            "guardrail_test_malformed",
        ),
        (
            json!({"config_id": "c", "surface": "chat_input", "content": "secret-text", "x": 1}),
            "guardrail_test_malformed",
        ),
    ] {
        let (status, v) = ask(&w.state, &w.platform_key, body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
        assert_eq!(v["error"]["code"], code);
        assert!(!v.to_string().contains("secret-text"));
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tenant_key_is_not_the_platform_key(pool: PgPool) {
    let w = world(&pool).await;
    common::seed_llm_banned_words_guardrail(&pool, "gr-bw", T, &["x"], true, false).await;
    let tenant_key = common::seed_key(&pool, T, None, false, "tenant").await;
    let (status, _) = ask(
        &w.state,
        &tenant_key,
        json!({"config_id": "gr-bw", "surface": "chat_input", "content": "x"}),
    )
    .await;
    assert!(
        status == StatusCode::FORBIDDEN || status == StatusCode::UNAUTHORIZED,
        "{status}"
    );
}

/// A Bedrock guardrail the provider intervenes on blocks: the Test runs the
/// real provider (signed with the row's own sealed credential), never a
/// simulator that passes what it does not implement. The content goes to
/// the provider and nowhere else: no traffic row, no evidence row.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bedrock_guardrail_the_provider_intervenes_on_blocks(pool: PgPool) {
    use wiremock::matchers::{header_exists, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let w = world(&pool).await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(header_exists("authorization"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "action": "GUARDRAIL_INTERVENED",
            "assessments": [{"contentPolicy": {"filters": []}}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    common::seed_llm_banned_words_guardrail(&pool, "gr-bedrock", T, &["unused-word"], true, false)
        .await;
    disable(&pool, "gr-bedrock").await;
    let row = brutor_gateway_core::services::encryption::Row::new(
        "guardrail_configs",
        "providers",
        "gr-bedrock",
        Some(T),
    );
    let secret = w
        .state
        .encryption
        .encrypt_row(
            row.at("/0/config/aws_secret_access_key"),
            "made-up-secret-for-the-stub-only",
        )
        .unwrap();
    let providers = json!([{
        "provider": "bedrock",
        "enabled": true,
        "endpoint": server.uri(),
        "config": {
            "guardrail_id": "gr-stub",
            "region": "us-east-1",
            "aws_access_key_id": "AKIAMADEUPFORSTUB000",
            "aws_secret_access_key": secret,
        }
    }]);
    sqlx::query("UPDATE guardrail_configs SET providers = $1::json WHERE id = 'gr-bedrock'")
        .bind(providers.to_string())
        .execute(&pool)
        .await
        .unwrap();
    let evidence_before = evidence_rows(&pool).await;
    let (status, v) = ask(
        &w.state,
        &w.platform_key,
        json!({"config_id": "gr-bedrock", "surface": "chat_input", "content": "something bedrock refuses"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["action"], "block", "{v}");
    assert_eq!(v["violations"][0]["config_id"], "gr-bedrock");
    assert!(!v.to_string().contains("something bedrock refuses"), "{v}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        proxy_log_rows(&pool).await,
        0,
        "a test writes no traffic row"
    );
    assert_eq!(evidence_rows(&pool).await, evidence_before, "nor evidence");
}

/// The rows a call would leave as guardrail evidence or audit, all tables.
async fn evidence_rows(pool: &PgPool) -> i64 {
    let mut total = 0i64;
    for table in [
        "proxy_logs",
        "audit_logs",
        "evidence_log_entries",
        "evidence_receipts",
    ] {
        let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
            .bind(format!("public.{table}"))
            .fetch_one(pool)
            .await
            .unwrap();
        if exists {
            // The test's own SQL text.
            let n: i64 =
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
                    .fetch_one(pool)
                    .await
                    .unwrap();
            total += n;
        }
    }
    total
}

/// No credential at all is 401: the route is the control plane's only.
#[sqlx::test(migrations = "./tests/migrations")]
async fn no_credential_is_unauthorized(pool: PgPool) {
    let w = world(&pool).await;
    common::seed_llm_banned_words_guardrail(&pool, "gr-bw", T, &["x"], true, false).await;
    let mut req = Request::builder()
        .method("POST")
        .uri(guardrails_internal::TEST_PATH)
        .header("X-Tenant-ID", T)
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"config_id": "gr-bw", "surface": "chat_input", "content": "x"}).to_string(),
        ))
        .unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:55557".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let response = app(w.state.clone()).oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
