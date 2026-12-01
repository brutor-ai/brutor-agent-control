// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A guardrail annotation writes nothing.
//!
//! `GuardrailOrchestrator::annotate` returns what a guardrail's detectors
//! find and applies nothing. Here it runs against a real database with every
//! kind of detector a governed call would use, a built-in one that hits, a
//! provider (a custom webhook) that hits, and a provider that fails under a
//! fail-closed rule, and the row count of every table of the database is the
//! same before and after: no alert, no Inbox item, no audit row, no counter.
//! The same configuration on a governed call blocks.

use serde_json::json;
use sqlx::PgPool;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::models::db::GuardrailConfig;
use brutor_gateway_core::services::guardrails::detector::CheckOutcome;
use brutor_gateway_core::services::guardrails::orchestrator::{GuardrailOrchestrator, SurfaceKind};

/// Every table of the public schema with its row count.
async fn digest(pool: &PgPool) -> Vec<(String, i64)> {
    let tables: Vec<(String,)> = sqlx::query_as(
        "SELECT table_name::text FROM information_schema.tables \
          WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut out = Vec::new();
    for (t,) in tables {
        // The test's own SQL text.
        let (n,): (i64,) =
            sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM \"{t}\"")))
                .fetch_one(pool)
                .await
                .unwrap();
        out.push((t, n));
    }
    out
}

fn config(hit: &str, down: &str) -> GuardrailConfig {
    GuardrailConfig {
        id: "g-annotate".into(),
        tenant_id: "default".into(),
        name: "annotate".into(),
        enabled: true,
        pii_detection_enabled: true,
        pii_action: Some("block".into()),
        banned_words: Some(json!(["forbidden"])),
        fail_open: false,
        providers: Some(json!([
            { "provider": "custom", "endpoint": hit },
            { "provider": "custom", "endpoint": down },
        ])),
        ..Default::default()
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_annotation_writes_no_row_anywhere(pool: PgPool) {
    let hit = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "flagged": true,
            "violations": [{ "category": "self_harm", "message": "m", "score": 0.9 }]
        })))
        .mount(&hit)
        .await;
    let down = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&down)
        .await;
    let cfg = config(&hit.uri(), &down.uri());
    let content = "mail alice@example.com about the forbidden plan";

    let before = digest(&pool).await;
    let (orch, warnings) = GuardrailOrchestrator::from_config(
        &cfg,
        reqwest::Client::new(),
        SurfaceKind::Annotator,
        None,
    );
    let out = orch.annotate(content).await;
    // Background writers have nothing to flush; give any stray task a moment.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let after = digest(&pool).await;

    assert!(warnings.is_empty(), "{warnings:?}");
    let checks: Vec<&str> = out.detections.iter().map(|d| d.check).collect();
    for check in ["pii", "banned_words", "custom_webhook"] {
        assert!(checks.contains(&check), "{check} missing: {checks:?}");
    }
    assert_eq!(out.failed.len(), 1, "{out:?}");
    assert!(
        out.fail_closed,
        "a fail-closed provider that fails: the caller must refuse"
    );
    assert!(
        before.len() > 50,
        "the digest read the schema: {}",
        before.len()
    );
    assert_eq!(before, after, "an annotation wrote a row");

    // The same configuration on a governed call blocks.
    let (governed, _) = GuardrailOrchestrator::from_config(
        &cfg,
        reqwest::Client::new(),
        SurfaceKind::Input,
        Some("chat_input"),
    );
    assert!(matches!(
        governed.run(content, "chat_input").await,
        CheckOutcome::Block(_)
    ));
}
