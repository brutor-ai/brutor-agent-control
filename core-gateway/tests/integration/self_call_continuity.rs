// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The platform's self-calls made for a caller's step (the semantic-policy
//! judge's chat call, the semantic cache's and the Knowledge Base's
//! embedding calls) join the caller's run as the caller's own request did.
//!
//! A self-call carries a signed child of the step's delegation chain, so it
//! is recorded as a step of the caller's run. A verified chain is the
//! strongest proof of a run, but this one proves only that the *gateway*
//! made the call: read as a chain, every self-call of a run that presented
//! no handle (or only a run id of its own) became a verified step, the rows
//! the run's continuity is counted from read `verified`, and a step the
//! run-continuity floor protects passed without the proof it asks for. The
//! self-call therefore carries, beside the chain, how the caller's request
//! joined its run (`services::carried_continuity`), as a virtual server's
//! delegated call does.

use axum::http::{HeaderMap, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::routes::llm_helpers;
use brutor_gateway_core::services::run_identity;

use super::semantic_judge_run as sjr;
use crate::common;

/// `(trace_continuity, root_task_id)` of the served rows of `model`.
fn of<'a>(rows: &'a [Value], model: &str) -> &'a Value {
    rows.iter()
        .find(|r| r["llm_model_used"] == model)
        .unwrap_or_else(|| panic!("no served row of {model}: {rows:?}"))
}

/// The judge's chat call for a caller's chat call is recorded with the
/// continuity the caller presented, in the caller's run: no run (`minted`)
/// and a run id of the caller's own (`client_asserted`) never become a
/// verified chain by way of the judge.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_judges_call_keeps_the_callers_continuity(pool: PgPool) {
    let w = sjr::world(&pool).await;
    let asserted = ulid::Ulid::new().to_string();
    for (run, expected) in [
        (None, "minted"),
        (Some(asserted.as_str()), "client_asserted"),
    ] {
        sqlx::query("DELETE FROM proxy_logs WHERE tenant_id = $1")
            .bind(sjr::T)
            .execute(&pool)
            .await
            .unwrap();
        let mut req = common::build_post_request(
            "/v1/proxy/llm/chat/completions",
            // Content of its own: the judge rules on each content once.
            json!({"model_id": sjr::MODEL,
                   "messages": [{"role": "user", "content": format!("hello, {expected}")}]}),
            Some(&w.key),
            Some(sjr::T),
        );
        if let Some(run) = run {
            req.headers_mut()
                .insert("x-brutor-run-id", run.parse().unwrap());
        }
        let resp = w.app.clone().oneshot(req).await.expect("router");
        assert_eq!(resp.status(), StatusCode::OK);
        let rows = sjr::rows(&pool, 2).await;
        let (caller, judge) = (of(&rows, "test-gpt"), of(&rows, "test-judge"));
        assert_eq!(caller["trace_continuity"], expected, "{caller}");
        assert_eq!(
            judge["trace_continuity"], expected,
            "the judge's call reads another continuity than its caller's: {judge}"
        );
        assert_eq!(judge["root_task_id"], caller["root_task_id"], "{judge}");
        assert_eq!(
            judge["parent_task_id"], caller["current_task_id"],
            "{judge}"
        );
    }
}

// ---------------------------------------------------------------------------
// The embedding self-call
// ---------------------------------------------------------------------------

const T: &str = "tenant-scc";
const RG: &str = "rg-scc";
const EMBED: &str = "m-scc-embed";

async fn embedding_world(pool: &PgPool) -> (wiremock::MockServer, String) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list", "model": "text-embed",
            "data": [{"object": "embedding", "index": 0, "embedding": [0.1, 0.2]}],
            "usage": {"prompt_tokens": 7, "total_tokens": 7}
        })))
        .mount(&mock)
        .await;
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_llm_provider(pool, "prov-scc", T, "openai").await;
    common::seed_llm_model_with_api_url(pool, EMBED, T, "prov-scc", "text-embed", &mock.uri())
        .await;
    common::bind_llm_model_to_rg(pool, EMBED, RG).await;
    let key = common::seed_api_key(pool, T, RG, None, "scc-key").await;
    (mock, key)
}

/// The served embedding row of [`T`].
async fn embedding_row(pool: &PgPool) -> Value {
    for _ in 0..120 {
        let found = sqlx::query_scalar::<_, sqlx::types::Json<Value>>(
            "SELECT to_jsonb(p.*) FROM proxy_logs p WHERE tenant_id = $1 \
                AND http_status_code = 200 ORDER BY timestamp DESC LIMIT 1",
        )
        .bind(T)
        .fetch_optional(pool)
        .await
        .expect("proxy_logs");
        if let Some(j) = found {
            return j.0;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no served row of {T}");
}

/// The embedding self-call made for a caller's step (the headers the
/// semantic cache and the Knowledge Base send:
/// `llm_helpers::self_call_headers` then `embedding_self_call_headers`) is
/// recorded on the caller's run, as a child of its step, with the
/// continuity the caller presented: `minted` for no run, `client_asserted`
/// for a run id of its own; never `verified`.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_embedding_self_call_keeps_the_callers_continuity(pool: PgPool) {
    let (_mock, key) = embedding_world(&pool).await;
    let state = common::build_test_state(pool.clone());
    let app = common::build_llm_app(state.clone());
    let asserted = ulid::Ulid::new().to_string();
    for (run, expected) in [
        (None, "minted"),
        (Some(asserted.as_str()), "client_asserted"),
    ] {
        sqlx::query("DELETE FROM proxy_logs WHERE tenant_id = $1")
            .bind(T)
            .execute(&pool)
            .await
            .unwrap();
        // The caller's step, resolved as its route resolves it.
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {key}").parse().unwrap());
        headers.insert("x-tenant-id", T.parse().unwrap());
        if let Some(run) = run {
            headers.insert("x-brutor-run-id", run.parse().unwrap());
        }
        let caller = brutor_gateway_core::routes::request::Caller::detached(
            Some("127.0.0.1".into()),
            axum::http::Method::POST,
            "/v1/proxy/llm/chat/completions",
            state.pop.clone(),
        );
        let auth = brutor_gateway_core::services::auth::authenticate_request(
            &headers,
            T,
            &state.db,
            &state.credential_verifiers,
            &caller,
            true,
        )
        .await
        .expect("the key authenticates");
        let step = run_identity::resolve(&state, &auth, &headers, T)
            .await
            .expect("the caller's run");
        assert_eq!(step.trace_continuity.as_str(), expected);

        // The platform's embedding call for that step.
        let forwarded = llm_helpers::embedding_self_call_headers(&llm_helpers::self_call_headers(
            &state, &headers, &step,
        ));
        let mut req = common::build_post_request(
            "/v1/proxy/llm/embeddings",
            json!({"model_id": EMBED, "input": "what is in the handbook"}),
            None,
            None,
        );
        for (name, value) in &forwarded {
            req.headers_mut().insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        let resp = app.clone().oneshot(req).await.expect("router");
        let status = resp.status();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

        let row = embedding_row(&pool).await;
        assert_eq!(
            row["trace_continuity"], expected,
            "the embedding self-call reads another continuity than its caller's: {row}"
        );
        assert_eq!(row["root_task_id"], step.root_task_id(), "{row}");
        assert_eq!(
            row["parent_task_id"],
            step.current_task_id.to_string(),
            "{row}"
        );
    }
}
