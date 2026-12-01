// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `GET /v1/audit/chains` is a paged list: `limit` and `offset` in, the page
//! with the `total` of every chain out. Nothing past the first page is out of
//! reach, and a page size outside its range is refused, never quietly cut.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::middleware;
use brutor_gateway_core::routes;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::audit_verify;

use super::common::{self, build_test_state, seed_resource_group, seed_tenant};

const TENANT: &str = "t-chain-pages";

fn build_app(state: SharedState) -> Router {
    Router::new()
        .nest("/v1/audit", routes::audit::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .with_state(state)
}

/// Five chains, `chain-0` .. `chain-4`, one row each. The rows are written by
/// the real writer and relabelled, so every NOT NULL column holds what the
/// gateway writes.
async fn seed_chains(pool: &PgPool, n: usize) -> Vec<String> {
    let writer = brutor_gateway_core::services::background_writer::BackgroundWriter::new();
    for _ in 0..n {
        let auth = super::background_writer_chain::test_auth(TENANT);
        let log = brutor_gateway_core::services::proxy_logger::build_proxy_log(
            "llm",
            &auth,
            "POST",
            "/v1/chat/completions",
            None,
            None,
            200,
            3.0,
            true,
            None,
            &format!("corr-{}", ulid::Ulid::new()),
        );
        writer.write_proxy_log(pool.clone(), log);
    }
    for _ in 0..80 {
        let (count,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM proxy_logs WHERE tenant_id = $1 AND chain_id IS NOT NULL",
        )
        .bind(TENANT)
        .fetch_one(pool)
        .await
        .expect("count");
        if count as usize >= n {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    sqlx::query(
        "UPDATE proxy_logs p SET chain_id = 'chain-' || (r.n - 1) \
         FROM (SELECT id, row_number() OVER (ORDER BY id) AS n FROM proxy_logs \
               WHERE tenant_id = $1 AND chain_id IS NOT NULL) r \
         WHERE p.id = r.id",
    )
    .bind(TENANT)
    .execute(pool)
    .await
    .expect("relabel");
    let mut ids: Vec<String> = (0..n).map(|i| format!("chain-{i}")).collect();
    ids.reverse(); // newest (highest) first, the listing's order
    ids
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn every_chain_is_reachable_page_by_page(pool: PgPool) {
    seed_tenant(&pool, TENANT).await;
    let all = seed_chains(&pool, 5).await;

    let mut seen = Vec::new();
    for offset in [0, 2, 4] {
        let page = audit_verify::list_chains(&pool, 2, offset)
            .await
            .expect("list");
        assert_eq!(page.total, 5, "the total counts every chain, not the page");
        seen.extend(page.chains);
    }
    assert_eq!(
        seen, all,
        "pages are disjoint, ordered, and cover every chain"
    );

    let past = audit_verify::list_chains(&pool, 2, 10).await.expect("list");
    assert!(past.chains.is_empty());
    assert_eq!(past.total, 5);
}

async fn get(app: &Router, path: &str, key: &str) -> (StatusCode, serde_json::Value) {
    let mut req = Request::builder()
        .method("GET")
        .uri(path)
        .header("authorization", format!("Bearer {key}"))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, body)
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_route_answers_a_page_with_its_total(pool: PgPool) {
    seed_tenant(&pool, TENANT).await;
    seed_resource_group(&pool, "chain-pages-rg", TENANT).await;
    let key = common::seed_key(&pool, TENANT, None, true, "system-health-check").await;
    let all = seed_chains(&pool, 5).await;
    let app = build_app(build_test_state(pool.clone()));

    let (status, body) = get(&app, "/v1/audit/chains?limit=2&offset=4", &key).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["chains"], serde_json::json!([all[4]]));
    assert_eq!(body["total"], 5);
    assert_eq!(body["limit"], 2);
    assert_eq!(body["offset"], 4);

    let (status, body) = get(&app, "/v1/audit/chains", &key).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["limit"], 100, "the default page size");
    assert_eq!(body["offset"], 0);
    assert_eq!(body["chains"].as_array().map(Vec::len), Some(5));

    // A page size outside 1..=1000 or a negative offset is refused: a
    // silently clamped page would read as the whole list.
    for bad in ["limit=0", "limit=1001", "offset=-1"] {
        let (status, body) = get(&app, &format!("/v1/audit/chains?{bad}"), &key).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
}

/// A query parameter the route cannot read is refused by its name, never
/// by its value: the route answers through `url_params::Query`.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_query_parameter_it_cannot_read_never_comes_back(pool: PgPool) {
    seed_tenant(&pool, TENANT).await;
    seed_resource_group(&pool, "chain-pages-rg", TENANT).await;
    let key = common::seed_key(&pool, TENANT, None, true, "system-health-check").await;
    let app = build_app(build_test_state(pool.clone()));
    for (path, name) in [
        ("/v1/audit/chains?limit=hunter2-secret", "limit"),
        ("/v1/audit/chains?offset=hunter2-secret", "offset"),
    ] {
        let mut req = Request::builder()
            .method("GET")
            .uri(path)
            .header("authorization", format!("Bearer {key}"))
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                40000,
            ))));
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {text}");
        assert!(
            !text.contains("hunter2"),
            "{path} repeated the value: {text}"
        );
        assert!(
            text.starts_with(&format!("Failed to deserialize query string: {name}: ")),
            "{path}: the refusal names the parameter: {text}"
        );
    }
}
