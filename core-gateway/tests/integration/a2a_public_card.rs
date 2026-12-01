// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The card the gateway publishes is exactly an A2A v1.0 AgentCard, and the
//! gateway's own settings of it are read from where the administrator keeps
//! them, never from the card.
//!
//! * Unauthenticated discovery (`/.well-known/agent-card/{tenant}/{card}`)
//!   and the extended card (`/a2a/{tenant}/{card}/extendedAgentCard`) serve
//!   a body that parses as the strict type (`deny_unknown_fields` at every
//!   level) and names no gateway setting anywhere (`region`, a handler, a
//!   rate, a timeout, a classification, risk classes). A stored card that
//!   carries one is not published at all.
//! * The region an outbound call's residency is judged by is the card's
//!   `region` column; a `region` member smuggled into the card is ignored.
//! * The handler, rate and data classification of a skill are those of its
//!   capability row (derived from `skill_settings`); the same members in the
//!   card body bind, limit and classify nothing.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::a2a_v1::AgentCard;
use brutor_gateway_core::{middleware, routes};

use crate::common;

const CARD: &str = "card-pubcard";
const CARD_NAME: &str = "pubcard-agent";
const RG: &str = "rg-pubcard";
const CAP: &str = "Look up an invoice";

/// The words no member of a published card may be named with.
const GATEWAY_SETTINGS: [&str; 6] = [
    "region",
    "handler",
    "rate",
    "timeout",
    "classification",
    "risk",
];

fn strict_card(url: &str) -> Value {
    json!({
        "name": CARD_NAME,
        "description": "Reads invoices",
        "version": "1.0.0",
        "supportedInterfaces": [{"url": url, "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "capabilities": {"streaming": true},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "invoice.lookup", "name": CAP, "description": "Reads one invoice",
                    "tags": ["billing"]}],
    })
}

/// Every member name anywhere in `v`.
fn keys(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                out.push(k.clone());
                keys(x, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| keys(x, out)),
        _ => {}
    }
}

/// `card` is exactly a strict A2A v1.0 AgentCard and names no gateway setting.
fn assert_public(card: &Value) {
    let parsed: AgentCard = serde_json::from_value(card.clone())
        .unwrap_or_else(|e| panic!("not a strict A2A v1.0 AgentCard: {e}: {card}"));
    assert_eq!(
        &serde_json::to_value(&parsed).expect("serialise"),
        card,
        "the body holds exactly the strict type's members"
    );
    assert_no_setting(card);
}

fn assert_no_setting(v: &Value) {
    let mut all = Vec::new();
    keys(v, &mut all);
    let leaked: Vec<_> = all
        .iter()
        .filter(|k| {
            let k = k.to_lowercase();
            GATEWAY_SETTINGS.iter().any(|w| k.contains(w))
        })
        .collect();
    assert!(leaked.is_empty(), "gateway settings published: {leaked:?}");
}

/// Tenant `t`, a group, a key and the card bound to the group, with one
/// capability row (the skill's settings): bound to the demonstration
/// handler, tagged `FINANCE`, 30 s, at most 100 an hour.
async fn topology(pool: &PgPool, t: &str, card: Value) -> String {
    common::seed_tenant(pool, t).await;
    common::seed_resource_group(pool, RG, t).await;
    common::seed_end_user(pool, 9961, t).await;
    common::add_direct_membership(pool, 9961, RG, t).await;
    common::seed_agent_card(pool, CARD, t, CARD_NAME).await;
    sqlx::query("UPDATE agent_cards SET card_json = $2, region = 'eu-west-1' WHERE id = $1")
        .bind(CARD)
        .bind(card)
        .execute(pool)
        .await
        .expect("card body");
    common::bind_agent_card_to_rg(pool, CARD, RG).await;
    sqlx::query(
        "INSERT INTO agent_card_capabilities \
         (id, agent_card_id, capability_name, handler_type, handler_ref, timeout_secs, \
          rate_limit_per_hour, data_classification, risk_classes, enabled) \
         VALUES ('cap-pubcard', $1, $2, 'multi_turn_demo', 'demo', 30, 100, $3, $4, true)",
    )
    .bind(CARD)
    .bind(CAP)
    .bind(json!(["FINANCE"]))
    .bind(json!(["read_only"]))
    .execute(pool)
    .await
    .expect("capability");
    common::seed_api_key(pool, t, RG, Some(9961), &format!("{t}-key")).await
}

async fn get(state: SharedState, path: &str, key: Option<&str>, t: &str) -> (StatusCode, Value) {
    let app = axum::Router::new()
        .merge(routes::a2a::discovery_router().with_state(state.clone()))
        .merge(common::build_a2a_v1_app(state));
    let req = match key {
        Some(k) => common::build_get_request(path, Some(k), Some(t)),
        None => Request::get(path).body(Body::empty()).expect("request"),
    };
    let resp = app.oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn discover(pool: &PgPool, t: &str) -> (StatusCode, Value) {
    get(
        common::build_test_state(pool.clone()),
        &format!("/.well-known/agent-card/{t}/{CARD_NAME}"),
        None,
        t,
    )
    .await
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn discovery_serves_exactly_the_strict_card_and_no_setting(pool: PgPool) {
    let t = "t-pubcard-disc";
    topology(&pool, t, strict_card("https://agents.test/a2a")).await;
    let (status, body) = discover(&pool, t).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_public(&body["card"]);
    // The wrapper names none either: the registry identity and nothing else.
    let mut wrapper: Vec<_> = body.as_object().expect("object").keys().cloned().collect();
    wrapper.sort();
    assert_eq!(
        wrapper,
        [
            "a2a_version",
            "card",
            "id",
            "name",
            "tenant_id",
            "trust_tier",
            "version"
        ]
    );
    assert_no_setting(&body);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stored_card_carrying_a_gateway_setting_is_not_published(pool: PgPool) {
    let t = "t-pubcard-leak";
    topology(&pool, t, strict_card("https://agents.test/a2a")).await;
    let smuggled = [
        ("handler_type", json!("multi_turn_demo")),
        ("handler_ref", json!("demo")),
        ("timeout_secs", json!(5)),
        ("rate_limit_per_hour", json!(1)),
        ("data_classification", json!(["PII"])),
        ("risk_classes", json!(["destructive"])),
        ("enabled", json!(false)),
    ];
    for (member, value) in smuggled {
        let mut card = strict_card("https://agents.test/a2a");
        card["skills"][0][member] = value;
        sqlx::query("UPDATE agent_cards SET card_json = $2 WHERE id = $1")
            .bind(CARD)
            .bind(&card)
            .execute(&pool)
            .await
            .expect("card body");
        let (status, body) = discover(&pool, t).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{member}: {body}");
        assert_no_setting(&body);
    }
    let mut card = strict_card("https://agents.test/a2a");
    card["region"] = json!("eu-west-1");
    sqlx::query("UPDATE agent_cards SET card_json = $2 WHERE id = $1")
        .bind(CARD)
        .bind(&card)
        .execute(&pool)
        .await
        .expect("card body");
    let (status, body) = discover(&pool, t).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_signed_card_carrying_a_gateway_setting_is_not_published(pool: PgPool) {
    let t = "t-pubcard-signed";
    topology(&pool, t, strict_card("https://agents.test/a2a")).await;
    let mut signed = strict_card("https://agents.test/a2a");
    signed["signatures"] = json!([{"protected": "eyJhbGciOiJFUzI1NiJ9", "signature": "c2ln"}]);
    sqlx::query(
        "UPDATE agent_cards SET trust_tier = 'tenant_signed', signed_card_json = $2 WHERE id = $1",
    )
    .bind(CARD)
    .bind(&signed)
    .execute(&pool)
    .await
    .expect("sign");
    let (status, body) = discover(&pool, t).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_public(&body["card"]);
    assert_eq!(body["card"], signed, "published exactly as signed");

    signed["skills"][0]["handler_type"] = json!("multi_turn_demo");
    sqlx::query("UPDATE agent_cards SET signed_card_json = $2 WHERE id = $1")
        .bind(CARD)
        .bind(&signed)
        .execute(&pool)
        .await
        .expect("sign");
    let (status, _) = discover(&pool, t).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// The extended card
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_extended_card_is_the_strict_type_and_never_carries_a_setting(pool: PgPool) {
    let t = "t-pubcard-ext";
    let key = topology(&pool, t, strict_card("https://agents.test/a2a")).await;
    let path = format!("/a2a/{t}/{CARD_NAME}/extendedAgentCard");
    let mut ext = strict_card("https://agents.test/a2a");
    ext["description"] = json!("The authenticated view");
    sqlx::query("UPDATE agent_cards SET extended_card_json = $2 WHERE id = $1")
        .bind(CARD)
        .bind(&ext)
        .execute(&pool)
        .await
        .expect("extended card");
    let (status, body) = get(common::build_test_state(pool.clone()), &path, Some(&key), t).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_public(&body);

    ext["skills"][0]["rate_limit_per_hour"] = json!(1);
    ext["region"] = json!("eu-west-1");
    sqlx::query("UPDATE agent_cards SET extended_card_json = $2 WHERE id = $1")
        .bind(CARD)
        .bind(&ext)
        .execute(&pool)
        .await
        .expect("extended card");
    let (status, body) = get(common::build_test_state(pool.clone()), &path, Some(&key), t).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_no_setting(&body);
}

// ---------------------------------------------------------------------------
// Residency reads the card's region column
// ---------------------------------------------------------------------------

fn outbound_app(state: &SharedState) -> axum::Router {
    axum::Router::new()
        .nest("/v1/proxy/a2a", routes::a2a::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .with_state(state.clone())
}

async fn outbound(pool: &PgPool, t: &str, key: &str) -> (StatusCode, Value) {
    let state = common::build_test_state(pool.clone());
    let req = common::build_post_request(
        "/v1/proxy/a2a/outbound",
        json!({"target_card_id": CARD, "capability": CAP, "message": {"text": "hi"}}),
        Some(key),
        Some(t),
    );
    let resp = outbound_app(&state).oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn upstream() -> MockServer {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"task": {"id": "t1", "status": {"state": "TASK_STATE_COMPLETED"}}}),
        ))
        .mount(&upstream)
        .await;
    upstream
}

async fn set_region(pool: &PgPool, region: Option<&str>, smuggled: Option<&str>, url: &str) {
    let mut card = strict_card(url);
    if let Some(r) = smuggled {
        card["region"] = json!(r);
    }
    sqlx::query("UPDATE agent_cards SET region = $2, card_json = $3 WHERE id = $1")
        .bind(CARD)
        .bind(region)
        .bind(card)
        .execute(pool)
        .await
        .expect("region");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn residency_is_judged_by_the_cards_region_column(pool: PgPool) {
    let t = "t-pubcard-res";
    let remote = upstream().await;
    let key = topology(&pool, t, strict_card(&remote.uri())).await;
    common::set_tenant_residency(
        &pool,
        t,
        json!({"allowed_regions": ["eu-west-1"], "block_global": true}),
    )
    .await;

    // The administrator's region: allowed.
    set_region(&pool, Some("eu-west-1"), None, &remote.uri()).await;
    let (status, body) = outbound(&pool, t, &key).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Another region: refused before the call leaves.
    set_region(&pool, Some("us-east-1"), None, &remote.uri()).await;
    let (status, body) = outbound(&pool, t, &key).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains("region_not_allowed"), "{body}");

    // A region smuggled into the card is no region: the column is
    // unspecified, which block_global refuses.
    set_region(&pool, None, Some("eu-west-1"), &remote.uri()).await;
    let (status, body) = outbound(&pool, t, &key).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains("region_not_allowed"), "{body}");

    assert_eq!(remote.received_requests().await.map_or(0, |r| r.len()), 1);
}

// ---------------------------------------------------------------------------
// Handler, rate and classification are the capability row's
// ---------------------------------------------------------------------------

async fn send(pool: &PgPool, t: &str, key: &str) -> (StatusCode, Value) {
    send_on(&common::build_test_state(pool.clone()), t, key).await
}

async fn send_on(state: &SharedState, t: &str, key: &str) -> (StatusCode, Value) {
    common::ok_skill_runner().await;
    let req = common::build_post_request(
        &format!("/a2a/{t}/{CARD_NAME}/message:send"),
        json!({"message": {"messageId": ulid::Ulid::new().to_string(), "role": "ROLE_USER",
                           "parts": [{"text": "hi"}]}}),
        Some(key),
        Some(t),
    );
    let app = common::build_a2a_v1_app(state.clone());
    let resp = app.oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A card body that says how to run, limit and classify its skill: the
/// gateway reads none of it.
fn card_claiming_settings() -> Value {
    let mut card = strict_card("https://agents.test/a2a");
    let skill = &mut card["skills"][0];
    skill["handler_type"] = json!("multi_turn_demo");
    skill["handler_ref"] = json!("demo");
    skill["rate_limit_per_hour"] = json!(1);
    skill["data_classification"] = json!(["PII"]);
    card
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_handler_in_the_card_body_binds_nothing(pool: PgPool) {
    let t = "t-pubcard-handler";
    let key = topology(&pool, t, card_claiming_settings()).await;
    sqlx::query(
        "UPDATE agent_card_capabilities SET handler_type = NULL, handler_ref = NULL \
         WHERE id = 'cap-pubcard'",
    )
    .execute(&pool)
    .await
    .expect("unbind");
    let (status, body) = send(&pool, t, &key).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert!(
        body.to_string().contains("binds no capability"),
        "dispatched by the card body: {body}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_rate_in_the_card_body_limits_nothing_and_the_rows_does(pool: PgPool) {
    let t = "t-pubcard-rate";
    let key = topology(&pool, t, card_claiming_settings()).await;
    sqlx::query(
        "UPDATE agent_card_capabilities SET rate_limit_per_hour = 2 WHERE id = 'cap-pubcard'",
    )
    .execute(&pool)
    .await
    .expect("row rate");
    let state = common::build_test_state(pool.clone());
    for _ in 0..2 {
        let (status, body) = send_on(&state, t, &key).await;
        assert_eq!(status, StatusCode::OK, "limited by the card body: {body}");
    }
    let (status, body) = send_on(&state, t, &key).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_classification_in_the_card_body_classifies_nothing_and_the_rows_does(pool: PgPool) {
    let t = "t-pubcard-class";
    let key = topology(&pool, t, card_claiming_settings()).await;
    sqlx::query("UPDATE resource_groups SET a2a_global_governance = $2 WHERE id = $1")
        .bind(RG)
        .bind(json!({"data": {"deny_classifications": ["PII"]}}))
        .execute(&pool)
        .await
        .expect("policy");
    let (status, body) = send(&pool, t, &key).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "classified by the card body: {body}"
    );
    sqlx::query("UPDATE resource_groups SET a2a_global_governance = $2 WHERE id = $1")
        .bind(RG)
        .bind(json!({"data": {"deny_classifications": ["FINANCE"]}}))
        .execute(&pool)
        .await
        .expect("policy");
    let (status, body) = send(&pool, t, &key).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}
