// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A2A agent cards are denied by default, as MCP servers and models are.
//!
//! A caller reaches only the cards bound to its group, or inherited from an
//! ancestor. Before this, every route that calls a card (the outbound and
//! inbound proxy routes, A2A v1 `message:send`) let a group with no card
//! binding at all call every card of the tenant, skipped the check for a
//! caller with no group, read a failed group lookup as "no group", and read
//! a missing binding table as "no binding".

use axum::http::StatusCode;
use axum::{body::Body, http::Request};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::cache::ResourceGroupCache;
use brutor_gateway_core::{middleware, routes};

use crate::common;

const T: &str = "t-a2add";
/// Holds [`CARD`].
const BOUND: &str = "rg-a2add-bound";
/// Inherits from [`BOUND`]; no card binding of its own.
const CHILD: &str = "rg-a2add-child";
/// No card binding and no parent.
const EMPTY: &str = "rg-a2add-empty";
const UNBOUND: &str = "rg-a2add-unbound";
const CARD: &str = "card-a2add";
const CARD_NAME: &str = "a2add-agent";
const CAP: &str = "echo";

#[derive(Clone, Copy, Debug)]
enum Route {
    Outbound,
    LegacyInbound,
    V1Send,
}

const ROUTES: [Route; 3] = [Route::Outbound, Route::LegacyInbound, Route::V1Send];

struct World {
    upstream: MockServer,
    keys: std::collections::HashMap<&'static str, String>,
}

async fn seed(pool: &PgPool) -> World {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"task": {"id": "t1", "status": {"state": "TASK_STATE_COMPLETED"}}}),
        ))
        .mount(&upstream)
        .await;
    common::seed_tenant(pool, T).await;
    for group in [BOUND, CHILD, EMPTY] {
        common::seed_resource_group(pool, group, T).await;
    }
    common::seed_unbound_system_group(pool, UNBOUND, T).await;
    common::set_group_parent(pool, CHILD, BOUND, "/b/c", 1).await;
    common::seed_agent_card(pool, CARD, T, CARD_NAME).await;
    sqlx::query("UPDATE agent_cards SET card_json = $2 WHERE id = $1")
        .bind(CARD)
        .bind(json!({"name": CARD_NAME, "url": upstream.uri(), "capabilities": [{"name": CAP}]}))
        .execute(pool)
        .await
        .expect("card url");
    sqlx::query(
        "INSERT INTO agent_card_capabilities \
         (id, agent_card_id, capability_name, handler_type, data_classification, enabled) \
         VALUES ('cap-a2add', $1, $2, 'noop', '[]'::json, true)",
    )
    .bind(CARD)
    .bind(CAP)
    .execute(pool)
    .await
    .expect("capability");
    // The handler a v1 message runs (the legacy route's capability above
    // binds none): the built-in demonstration, enabled for the suite.
    sqlx::query(
        "INSERT INTO agent_card_capabilities \
         (id, agent_card_id, capability_name, handler_type, handler_ref, data_classification, \
          enabled) VALUES ('cap-a2add-v1', $1, 'v1-demo', 'multi_turn_demo', 'demo', '[]'::json, true)",
    )
    .bind(CARD)
    .execute(pool)
    .await
    .expect("v1 capability");
    common::bind_agent_card_to_rg(pool, CARD, BOUND).await;
    let mut keys = std::collections::HashMap::new();
    for (n, group) in [(1, BOUND), (2, CHILD), (3, EMPTY)] {
        keys.insert(
            group,
            common::seed_api_key(pool, T, group, None, &format!("a2add-key-{n}")).await,
        );
    }
    keys.insert(
        UNBOUND,
        common::seed_key(pool, T, None, true, "a2add-platform").await,
    );
    World { upstream, keys }
}

fn legacy_app(state: &SharedState) -> axum::Router {
    axum::Router::new()
        .nest("/v1/proxy/a2a", routes::a2a::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .with_state(state.clone())
}

fn request(route: Route, key: &str) -> Request<Body> {
    let legacy = json!({"target_card_id": CARD, "capability": CAP, "message": {"text": "hi"}});
    match route {
        Route::Outbound => {
            common::build_post_request("/v1/proxy/a2a/outbound", legacy, Some(key), Some(T))
        }
        Route::LegacyInbound => {
            common::build_post_request("/v1/proxy/a2a/inbound", legacy, Some(key), Some(T))
        }
        Route::V1Send => common::build_post_request(
            &format!("/a2a/{T}/{CARD_NAME}/message:send"),
            json!({"message": {"messageId": ulid::Ulid::new().to_string(), "role": "ROLE_USER",
                               "parts": [{"text": "hi"}]}}),
            Some(key),
            Some(T),
        ),
    }
}

async fn call(pool: &PgPool, route: Route, key: &str) -> (StatusCode, Value) {
    let state = common::build_test_state(pool.clone());
    let app = match route {
        Route::V1Send => common::build_a2a_v1_app(state),
        _ => legacy_app(&state),
    };
    let resp = app.oneshot(request(route, key)).await.expect("router");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn hits(upstream: &MockServer) -> usize {
    upstream.received_requests().await.map_or(0, |r| r.len())
}

/// Every route refuses `key` with `status`, and the card is never called.
async fn refused(pool: &PgPool, world: &World, key: &str, status: StatusCode, label: &str) {
    for route in ROUTES {
        let before = hits(&world.upstream).await;
        let (got, body) = call(pool, route, key).await;
        assert_eq!(got, status, "{label}: {route:?}: {body}");
        assert_eq!(
            hits(&world.upstream).await,
            before,
            "{label}: {route:?}: the card was called"
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_group_with_no_card_binding_calls_no_card(pool: PgPool) {
    let world = seed(&pool).await;
    refused(
        &pool,
        &world,
        &world.keys[EMPTY],
        StatusCode::FORBIDDEN,
        "no binding",
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_platform_service_key_calls_no_card(pool: PgPool) {
    let world = seed(&pool).await;
    refused(
        &pool,
        &world,
        &world.keys[UNBOUND],
        StatusCode::FORBIDDEN,
        "platform key",
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bound_group_and_an_inheriting_child_call_the_card(pool: PgPool) {
    let world = seed(&pool).await;
    for group in [BOUND, CHILD] {
        for route in [Route::Outbound, Route::V1Send] {
            let before = hits(&world.upstream).await;
            let (status, body) = call(&pool, route, &world.keys[group]).await;
            assert_eq!(status, StatusCode::OK, "{group}: {route:?}: {body}");
            // The v1 route takes the message itself; the outbound
            // route sends to the card's address.
            if matches!(route, Route::Outbound) {
                assert_eq!(
                    hits(&world.upstream).await,
                    before + 1,
                    "{group}: {route:?}: the card was not called"
                );
            }
        }
    }
}

/// A caller's group that cannot be read is refused as unavailable, never read
/// as "no group" (which skipped the binding check): a server error on every
/// route (the v1 route answers an unavailable judgement as A2A's
/// `INVALID_AGENT_RESPONSE`, 502, carrying code 503), and the card is never
/// called. Which reading fails first (the identity judge reads the group
/// too) is not the question; `a2a_governance_guard` pins that the routes
/// resolve the group with the reading that reports a failure.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unreadable_caller_group_is_unavailable(pool: PgPool) {
    let world = seed(&pool).await;
    // The group row no longer decodes into a resource group; the key's own
    // authentication reads only what it needs and still succeeds.
    sqlx::query("ALTER TABLE resource_groups RENAME COLUMN a2a_global_limits TO a2a_unreadable")
        .execute(&pool)
        .await
        .expect("break the group row");
    for route in ROUTES {
        let before = hits(&world.upstream).await;
        let (status, body) = call(&pool, route, &world.keys[BOUND]).await;
        assert!(status.is_server_error(), "{route:?}: {status} {body}");
        assert_eq!(
            hits(&world.upstream).await,
            before,
            "{route:?}: the card was called"
        );
    }
}

/// A binding table that cannot be read fails the group load: never "no
/// binding", never cached.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unreadable_card_binding_table_fails_the_group_load(pool: PgPool) {
    let _world = seed(&pool).await;
    sqlx::query("ALTER TABLE resource_group_agent_cards RENAME TO resource_group_agent_cards_x")
        .execute(&pool)
        .await
        .expect("break the bindings");
    let cache = ResourceGroupCache::new(pool.clone());
    assert!(
        cache.try_get_effective_group(T, BOUND).await.is_err(),
        "a missing binding table must fail the load"
    );
}
