// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `GET /v1/proxy/llm/models` and `GET /v1/proxy/skills/catalog` answer what
//! the API document declares, and page by the shared offset contract.
//!
//! The real handlers, a real database: the served JSON has no member the
//! declared schema lacks, `limit` and `offset` are honoured, `total` counts
//! every item, pages concatenate to the whole list with no duplicate and no
//! gap, and `limit` above 1000, `limit` 0 and `offset` below 0 are 400.

use axum::Router;
use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;

use crate::common;

#[path = "../support/openapi_declared.rs"]
pub(crate) mod openapi_declared;

const T: &str = "t-lists";
const RG: &str = "rg-lists";
const N: usize = 5;

async fn seed(pool: &PgPool) -> String {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_llm_provider(pool, "prov-lists", T, "openai").await;
    for i in 0..N {
        let id = format!("m-lists-{i}");
        common::seed_llm_model(pool, &id, T, "prov-lists", &format!("lists-model-{i}")).await;
        common::bind_llm_model_to_rg(pool, &id, RG).await;
        let skill = format!("sk-lists-{i}");
        common::seed_agent_skill(
            pool,
            &skill,
            T,
            &format!("lists-skill-{i}"),
            "# s",
            "a skill",
        )
        .await;
        common::bind_skill_to_rg(pool, &skill, RG).await;
    }
    common::seed_api_key(pool, T, RG, None, "key-lists").await
}

async fn get(app: &Router, key: &str, uri: &str) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(common::build_get_request(uri, Some(key), Some(T)))
        .await
        .expect("router");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn declared(path: &str, served: &Value) {
    let document =
        brutor_gateway_core::builder::GatewayBuilder::openapi_document(&[]).expect("document");
    let schema = openapi_declared::answer_schema(&document, path, "get", "200").expect("schema");
    let gaps = openapi_declared::gaps(&document, schema, served);
    assert!(gaps.is_empty(), "{path}: {gaps:?} in {served}");
}

/// Walk the pages of `path` by `step`; the concatenated item keys.
async fn walk(
    app: &Router,
    key: &str,
    path: &str,
    items: &str,
    name: &str,
    step: usize,
) -> Vec<String> {
    let mut seen = Vec::new();
    let mut offset = 0usize;
    loop {
        let (status, body) = get(app, key, &format!("{path}?limit={step}&offset={offset}")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        declared(path, &body);
        assert_eq!(body["total"], N, "{body}");
        assert_eq!(body["limit"], step);
        assert_eq!(body["offset"], offset);
        let page = body[items].as_array().expect("items");
        assert!(page.len() <= step);
        seen.extend(
            page.iter()
                .map(|m| m[name].as_str().expect("key").to_string()),
        );
        offset += step;
        if offset >= N {
            return seen;
        }
    }
}

async fn contract(path: &str, items: &str, name: &str, pool: PgPool) {
    let key = seed(&pool).await;
    let app = common::edition_app(pool.clone());

    // Unpaged: the whole list, the defaults stated.
    let (status, body) = get(&app, &key, path).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    declared(path, &body);
    assert_eq!(body["total"], N);
    assert_eq!(body["limit"], 1000);
    assert_eq!(body["offset"], 0);
    let whole: Vec<String> = body[items]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m[name].as_str().unwrap().to_string())
        .collect();
    assert_eq!(whole.len(), N);
    let mut sorted = whole.clone();
    sorted.sort();
    assert_eq!(whole, sorted, "name order");

    // Pages (a step that does not divide the list) concatenate to it.
    for step in [1, 2, 3] {
        assert_eq!(
            walk(&app, &key, path, items, name, step).await,
            whole,
            "step {step}"
        );
    }
    // Beyond the end: empty, total unchanged.
    let (status, body) = get(&app, &key, &format!("{path}?offset=99")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body[items].as_array().unwrap().is_empty());
    assert_eq!(body["total"], N);

    for bad in ["limit=1001", "limit=0", "limit=-1", "offset=-1"] {
        let (status, _) = get(&app, &key, &format!("{path}?{bad}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}?{bad}");
    }
    let (status, _) = get(&app, &key, &format!("{path}?limit=1000&offset=0")).await;
    assert_eq!(status, StatusCode::OK);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_model_list_is_declared_and_paged(pool: PgPool) {
    contract("/v1/proxy/llm/models", "data", "id", pool).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_skill_catalog_is_declared_and_paged(pool: PgPool) {
    contract("/v1/proxy/skills/catalog", "skills", "name", pool).await;
}
