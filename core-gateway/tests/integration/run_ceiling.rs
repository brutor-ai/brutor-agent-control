// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The cost ceiling follows the run.
//!
//! A run spans every AI System it delegates to: a delegate that receives a
//! verified chain takes its steps on the root's run, and they add to the
//! run's one cost counter. Each step used to be judged against the ceiling of
//! the system taking it and nothing else, so a delegate whose envelope has no
//! `max_cost_per_run_usd` spent without limit inside a run whose root had
//! one: the root's ceiling refused only the root's own next step. Every step
//! of a run is now judged against the strictest ceiling of every system that
//! has taken a step in it.
//!
//! And a run's spend is all of its model spend: an embedding call and a
//! media call (image, speech, transcription, video) cost money too, and were
//! not booked to the run, so neither moved its cost towards the ceiling.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use ulid::Ulid;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::a2a_delegation::CallChain;

use crate::common;

/// 2000 prompt and 40 completion tokens: at $1 / $3 per 1M tokens, $0.00212
/// a call. The requests below are sized so that their worst case (input bound
/// plus `max_tokens`) covers this, as a real prompt's would: about $0.0022.
fn chat_fixture() -> Value {
    json!({
        "id": "chatcmpl-run-ceiling",
        "object": "chat.completion",
        "created": 1_700_000_000,
        "model": "test-gpt",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "ok"},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 2000, "completion_tokens": 40, "total_tokens": 2040}
    })
}

async fn chat_upstream() -> MockServer {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(chat_fixture()))
        .mount(&mock)
        .await;
    mock
}

/// A request to `path` with `key`, on the step of `chain` (signed with the
/// tenant's key, as the gateway signs the chain it hands a delegate).
fn on_chain(
    path: &str,
    body: Value,
    key: &str,
    tenant: &str,
    chain: &CallChain,
    tenant_key: &brutor_gateway_core::services::encryption::keyring::DerivedKey,
) -> Request<Body> {
    let mut req = common::build_post_request(path, body, Some(key), Some(tenant));
    // Issued for the caller presenting it, as the gateway issues the chain
    // it hands a delegate.
    let principal = common::seeded_key_principal(key);
    for (name, value) in common::chain_headers_for(chain, tenant_key, &principal) {
        req.headers_mut().insert(
            axum::http::HeaderName::from_bytes(name.as_bytes()).expect("name"),
            value.parse().expect("value"),
        );
    }
    req
}

fn chat(
    key: &str,
    tenant: &str,
    chain: &CallChain,
    tenant_key: &brutor_gateway_core::services::encryption::keyring::DerivedKey,
) -> Request<Body> {
    on_chain(
        "/v1/proxy/llm/chat/completions",
        json!({
            "model_id": "m-rc",
            "max_tokens": 50,
            "messages": [{"role": "user", "content": "hello ".repeat(170)}],
        }),
        key,
        tenant,
        chain,
        tenant_key,
    )
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, String) {
    let resp = app.clone().oneshot(req).await.expect("router call");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// `n` chat calls of `key` on `chain`, one after another; the status of each.
/// Each call's spend is settled before the next one asks.
async fn drive(
    state: &SharedState,
    key: &str,
    tenant: &str,
    chain: &CallChain,
    n: usize,
) -> Vec<StatusCode> {
    let tenant_key = brutor_gateway_core::services::run_identity::chain_signing_key(state, tenant)
        .expect("a call-chain key");
    let app = common::build_llm_app(state.clone());
    let mut out = Vec::new();
    for _ in 0..n {
        let (status, _) = send(&app, chat(key, tenant, chain, &tenant_key)).await;
        out.push(status);
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    out
}

/// A tenant with one priced chat model bound to two AI Systems: the root's
/// and the delegate's, each with its own key. Returns (root key, delegate key).
async fn two_systems(pool: &PgPool, tenant: &str, mock: &MockServer) -> (String, String) {
    common::seed_tenant(pool, tenant).await;
    common::seed_llm_provider(pool, "prov-rc", tenant, "openai").await;
    common::seed_llm_model_with_api_url(pool, "m-rc", tenant, "prov-rc", "test-gpt", &mock.uri())
        .await;
    common::set_llm_model_costs(pool, "m-rc", 1.0, 3.0).await;
    let mut keys = Vec::new();
    for rg in [root_rg(tenant), delegate_rg(tenant)] {
        common::seed_resource_group(pool, &rg, tenant).await;
        common::bind_llm_model_to_rg(pool, "m-rc", &rg).await;
        keys.push(common::seed_api_key(pool, tenant, &rg, None, &format!("{rg}-key")).await);
    }
    (keys.remove(0), keys.remove(0))
}

fn root_rg(tenant: &str) -> String {
    format!("{tenant}-root")
}

fn delegate_rg(tenant: &str) -> String {
    format!("{tenant}-delegate")
}

/// The run's cost counter once it reads `expected` (within `tolerance`):
/// the call's reservation is settled to its actual after the answer.
async fn run_cost(
    state: &SharedState,
    tenant: &str,
    run: &str,
    expected: f64,
    tolerance: f64,
) -> f64 {
    let mut cost = 0.0;
    for _ in 0..60 {
        cost = state
            .usage_state
            .run_usage(tenant, run)
            .await
            .expect("run usage")
            .cost_usd;
        if (cost - expected).abs() < tolerance {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    cost
}

/// The root declares a $0.005 ceiling, takes one step ($0.00212) and
/// delegates. The delegate declares no ceiling. Its calls on the root's run
/// are refused once the next one no longer fits the root's ceiling: one more
/// call fits. It used to be served every time.
async fn a_delegate_without_a_ceiling_is_held_to_the_roots(state: SharedState, pool: &PgPool) {
    let mock = chat_upstream().await;
    let t = "t-rc-deleg";
    let (root_key, delegate_key) = two_systems(pool, t, &mock).await;
    common::set_rg_operating_envelope(pool, &root_rg(t), json!({"max_cost_per_run_usd": 0.005}))
        .await;

    let run = Ulid::new();
    let root = CallChain::root(run);
    assert_eq!(
        drive(&state, &root_key, t, &root, 1).await,
        [StatusCode::OK],
        "the root's first step is within its ceiling"
    );
    let delegated = root.fork_child(Ulid::new()).expect("the delegate's step");
    let statuses = drive(&state, &delegate_key, t, &delegated, 6).await;
    let served = statuses.iter().filter(|s| **s == StatusCode::OK).count();
    assert!(
        statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
        "the delegate spends inside the root's run and is held to the root's ceiling; \
         got {statuses:?}"
    );
    assert_eq!(
        served, 1,
        "after the root's $0.00212, one more call fits under $0.005; ({statuses:?})"
    );
    let first_refused = statuses
        .iter()
        .position(|s| *s == StatusCode::TOO_MANY_REQUESTS)
        .expect("refused");
    assert!(
        statuses[first_refused..]
            .iter()
            .all(|s| *s == StatusCode::TOO_MANY_REQUESTS),
        "once refused, every further step of the delegate is refused; {statuses:?}"
    );
    // The root's call and the delegate's one call: $0.00424.
    let cost = run_cost(&state, t, &run.to_string(), 0.00424, 1e-9).await;
    assert!(
        cost <= 0.005 + 1e-9,
        "the run's spend stays under the root's ceiling: ${cost}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_delegate_without_a_ceiling_is_held_to_the_roots_ceiling(pool: PgPool) {
    let state = common::build_test_state(pool.clone());
    a_delegate_without_a_ceiling_is_held_to_the_roots(state, &pool).await;
}

/// The same across two replicas sharing one Redis: the run's strictest
/// ceiling is in the shared keyspace, not in a replica's memory.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_delegate_without_a_ceiling_is_held_to_the_roots_ceiling_with_shared_redis(pool: PgPool) {
    let mock = chat_upstream().await;
    let t = "t-rc-deleg-redis";
    let (root_key, delegate_key) = two_systems(&pool, t, &mock).await;
    common::set_rg_operating_envelope(&pool, &root_rg(t), json!({"max_cost_per_run_usd": 0.005}))
        .await;
    // The root's step on one replica, the delegate's on another.
    let a = redis_state(&pool).await;
    let b = redis_state(&pool).await;
    let run = Ulid::new();
    let root = CallChain::root(run);
    assert_eq!(drive(&a, &root_key, t, &root, 1).await, [StatusCode::OK]);
    let delegated = root.fork_child(Ulid::new()).expect("the delegate's step");
    let statuses = drive(&b, &delegate_key, t, &delegated, 6).await;
    let served = statuses.iter().filter(|s| **s == StatusCode::OK).count();
    assert!(
        served == 1 && statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
        "the root's ceiling, recorded on one replica, binds the delegate on another; \
         {statuses:?}"
    );
}

/// The delegate fans out: eight calls at once, split across two replicas,
/// against an upstream slow enough that none has answered when the others
/// are admitted. After the root's $0.00212, one $0.0022 worst case fits the
/// root's $0.005: exactly one reaches the upstream.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_delegates_parallel_calls_cannot_pass_the_roots_ceiling(pool: PgPool) {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(chat_fixture())
                .set_delay(std::time::Duration::from_millis(400)),
        )
        .mount(&mock)
        .await;
    let t = "t-rc-par";
    let (root_key, delegate_key) = two_systems(&pool, t, &mock).await;
    common::set_rg_operating_envelope(&pool, &root_rg(t), json!({"max_cost_per_run_usd": 0.005}))
        .await;
    let a = redis_state(&pool).await;
    let b = redis_state(&pool).await;
    let run = Ulid::new();
    let root = CallChain::root(run);
    assert_eq!(drive(&a, &root_key, t, &root, 1).await, [StatusCode::OK]);
    let delegated = root.fork_child(Ulid::new()).expect("the delegate's step");
    let tenant_key = brutor_gateway_core::services::run_identity::chain_signing_key(&a, t)
        .expect("a call-chain key");
    let mut tasks = Vec::new();
    for i in 0..8 {
        let app = common::build_llm_app(if i % 2 == 0 { a.clone() } else { b.clone() });
        let req = chat(&delegate_key, t, &delegated, &tenant_key);
        tasks.push(tokio::spawn(async move {
            app.oneshot(req).await.expect("router call").status()
        }));
    }
    for task in tasks {
        task.await.expect("task");
    }
    let upstream = mock.received_requests().await.unwrap().len();
    assert_eq!(
        upstream, 2,
        "the root's call and exactly one of the delegate's eight: {upstream} reached the upstream"
    );
}

/// The ceiling is the STRICTEST of the run's systems: a delegate that
/// declares a lower ceiling than the root's lowers it for the whole run,
/// root included.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_delegates_stricter_ceiling_binds_the_root_too(pool: PgPool) {
    let mock = chat_upstream().await;
    let t = "t-rc-strict";
    let (root_key, delegate_key) = two_systems(&pool, t, &mock).await;
    common::set_rg_operating_envelope(&pool, &root_rg(t), json!({"max_cost_per_run_usd": 1.0}))
        .await;
    common::set_rg_operating_envelope(
        &pool,
        &delegate_rg(t),
        json!({"max_cost_per_run_usd": 0.005}),
    )
    .await;

    let state = common::build_test_state(pool.clone());
    let run = Ulid::new();
    let root = CallChain::root(run);
    let delegated = root.fork_child(Ulid::new()).expect("the delegate's step");
    assert_eq!(
        drive(&state, &root_key, t, &root, 1).await,
        [StatusCode::OK]
    );
    assert_eq!(
        drive(&state, &delegate_key, t, &delegated, 1).await,
        [StatusCode::OK],
        "$0.00212 spent, a call fits the delegate's $0.005"
    );
    // $0.00424 spent: no call fits the delegate's ceiling any more, while
    // hundreds would fit the root's.
    let statuses = drive(&state, &root_key, t, &root, 2).await;
    assert_eq!(
        statuses,
        [StatusCode::TOO_MANY_REQUESTS, StatusCode::TOO_MANY_REQUESTS],
        "the run took a step under a $0.005 ceiling; the root's own $1.00 does not loosen it"
    );
}

/// A run whose systems declare no cost ceiling is not gated by one.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_run_with_no_ceiling_is_never_refused_for_cost(pool: PgPool) {
    let mock = chat_upstream().await;
    let t = "t-rc-open";
    let (root_key, delegate_key) = two_systems(&pool, t, &mock).await;
    let state = common::build_test_state(pool.clone());
    let root = CallChain::root(Ulid::new());
    let delegated = root.fork_child(Ulid::new()).expect("the delegate's step");
    let mut statuses = drive(&state, &root_key, t, &root, 2).await;
    statuses.extend(drive(&state, &delegate_key, t, &delegated, 3).await);
    assert!(
        statuses.iter().all(|s| *s == StatusCode::OK),
        "{statuses:?}"
    );
}

/// Another run is not held to this run's ceiling.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_ceiling_follows_its_own_run_only(pool: PgPool) {
    let mock = chat_upstream().await;
    let t = "t-rc-other";
    let (root_key, delegate_key) = two_systems(&pool, t, &mock).await;
    common::set_rg_operating_envelope(&pool, &root_rg(t), json!({"max_cost_per_run_usd": 0.003}))
        .await;
    let state = common::build_test_state(pool.clone());
    let root = CallChain::root(Ulid::new());
    assert_eq!(
        drive(&state, &root_key, t, &root, 1).await,
        [StatusCode::OK]
    );
    // The delegate in a run of its own: no ceiling there.
    let own = CallChain::root(Ulid::new());
    assert_eq!(
        drive(&state, &delegate_key, t, &own, 3).await,
        [StatusCode::OK; 3]
    );
}

// ---------------------------------------------------------------------------
// Embeddings and media are model spend
// ---------------------------------------------------------------------------

/// An embedding answer reporting 3000 prompt tokens: at $2 per 1M, $0.006.
async fn embedding_upstream() -> MockServer {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/embeddings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list", "model": "text-embed",
            "data": [{"object": "embedding", "index": 0, "embedding": [0.1, 0.2]}],
            "usage": {"prompt_tokens": 3000, "total_tokens": 3000}
        })))
        .mount(&mock)
        .await;
    mock
}

async fn embedding_system(pool: &PgPool, tenant: &str, rg: &str, mock: &MockServer) -> String {
    common::seed_tenant(pool, tenant).await;
    common::seed_resource_group(pool, rg, tenant).await;
    common::seed_llm_provider(pool, "prov-rc-emb", tenant, "openai").await;
    common::seed_llm_model_with_api_url(
        pool,
        "m-rc-emb",
        tenant,
        "prov-rc-emb",
        "text-embed",
        &mock.uri(),
    )
    .await;
    common::set_llm_model_costs(pool, "m-rc-emb", 2.0, 0.0).await;
    common::bind_llm_model_to_rg(pool, "m-rc-emb", rg).await;
    common::seed_api_key(pool, tenant, rg, None, &format!("{rg}-key")).await
}

fn embed(
    key: &str,
    tenant: &str,
    chain: &CallChain,
    tenant_key: &brutor_gateway_core::services::encryption::keyring::DerivedKey,
) -> Request<Body> {
    on_chain(
        "/v1/proxy/llm/embeddings",
        // About 2000 tokens bound the input; with the gateway's prompt
        // allowance the worst case covers the 3000 tokens the answer reports.
        json!({"model_id": "m-rc-emb", "input": "word ".repeat(400)}),
        key,
        tenant,
        chain,
        tenant_key,
    )
}

/// The first embedding costs $0.006 and fits a $0.01 ceiling; it is booked to
/// the run, so the second, whose worst case no longer fits, is refused.
/// Embeddings used to cost the run nothing.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_embedding_counts_towards_the_runs_cost_ceiling(pool: PgPool) {
    let mock = embedding_upstream().await;
    let (t, rg) = ("t-rc-emb", "rg-rc-emb");
    let key = embedding_system(&pool, t, rg, &mock).await;
    common::set_rg_operating_envelope(&pool, rg, json!({"max_cost_per_run_usd": 0.01})).await;
    let state = common::build_test_state(pool.clone());
    let tenant_key = brutor_gateway_core::services::run_identity::chain_signing_key(&state, t)
        .expect("a call-chain key");
    let app = common::build_llm_app(state.clone());
    let run = Ulid::new();
    let chain = CallChain::root(run);

    let (status, body) = send(&app, embed(&key, t, &chain, &tenant_key)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cost = run_cost(&state, t, &run.to_string(), 0.006, 1e-9).await;
    assert!(
        (cost - 0.006).abs() < 1e-9,
        "the embedding's $0.006 is the run's spend; the run shows ${cost}"
    );
    let (status, body) = send(&app, embed(&key, t, &chain, &tenant_key)).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "$0.006 spent: another $0.006 does not fit the $0.01 ceiling: {body}"
    );
    assert!(body.contains("max_cost_per_run_usd"), "{body}");
    assert_eq!(mock.received_requests().await.unwrap().len(), 1);
}

/// An embedding is spend, not a model call of the run's call ceiling, nor
/// tokens of its token ceiling: the platform's own embeddings (the semantic
/// cache, the Knowledge Base) ride on the caller's run, and must not use up
/// the calls the operator sized for the agent's own model calls.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_embedding_is_not_a_model_call_of_the_run(pool: PgPool) {
    let mock = embedding_upstream().await;
    let (t, rg) = ("t-rc-emb-calls", "rg-rc-emb-calls");
    let key = embedding_system(&pool, t, rg, &mock).await;
    common::set_rg_operating_envelope(
        &pool,
        rg,
        json!({"max_llm_calls_per_run": 1, "max_tokens_per_run": 100}),
    )
    .await;
    let state = common::build_test_state(pool.clone());
    let tenant_key = brutor_gateway_core::services::run_identity::chain_signing_key(&state, t)
        .expect("a call-chain key");
    let app = common::build_llm_app(state.clone());
    let run = Ulid::new();
    let chain = CallChain::root(run);
    for _ in 0..3 {
        let (status, body) = send(&app, embed(&key, t, &chain, &tenant_key)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let usage = state
        .usage_state
        .run_usage(t, &run.to_string())
        .await
        .expect("run usage");
    assert_eq!((usage.calls, usage.tokens), (0, 0), "{usage:?}");
    assert!(usage.cost_usd > 0.0, "{usage:?}");
}

/// An image from a token-priced model: 30 text input tokens at $5, 20 image
/// input tokens at $8 and 4,160 output tokens at $30, per 1M: $0.12511.
async fn image_upstream() -> MockServer {
    let png =
        base64::engine::general_purpose::STANDARD.encode(b"\x89PNG\r\n\x1a\nnot-a-real-image");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/v1/images/generations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "created": 1_700_000_000,
            "data": [{"b64_json": png}],
            "usage": {
                "input_tokens": 50,
                "input_tokens_details": {"text_tokens": 30, "image_tokens": 20},
                "output_tokens": 4160,
                "total_tokens": 4210
            }
        })))
        .mount(&server)
        .await;
    server
}

/// A media call's cost is booked to the run: after an image of $0.12511 a
/// run with a $0.10 ceiling takes no further step. Media used to cost the
/// run nothing.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_media_call_counts_towards_the_runs_cost_ceiling(pool: PgPool) {
    let upstream = image_upstream().await;
    let (t, rg, model) = ("t-rc-img", "rg-rc-img", "img-rc");
    common::seed_tenant(&pool, t).await;
    common::seed_resource_group(&pool, rg, t).await;
    common::seed_llm_provider(&pool, "prov-rc-img", t, "openai").await;
    common::seed_llm_model_with_api_url(
        &pool,
        model,
        t,
        "prov-rc-img",
        "gpt-image-2.6-flare",
        &upstream.uri(),
    )
    .await;
    common::set_model_mode(&pool, model, "image_generation").await;
    common::set_model_api_key(&pool, model, "sk-test").await;
    sqlx::query(
        "UPDATE llm_model SET max_images_per_request = 10, cost_per_image = NULL, \
         cost_per_input_token = 5.0, cost_per_output_token = 30.0, \
         capabilities = '{\"token_priced\": true, \"cost_per_image_input_token\": 8.0}'::jsonb, \
         additional_drop_params = '[\"response_format\", \"style\"]' WHERE id = $1",
    )
    .bind(model)
    .execute(&pool)
    .await
    .expect("token-priced image model");
    common::bind_llm_model_to_rg(&pool, model, rg).await;
    let key = common::seed_api_key(&pool, t, rg, None, "k-rc-img").await;
    common::set_rg_operating_envelope(&pool, rg, json!({"max_cost_per_run_usd": 0.10})).await;

    let state = common::build_test_state(pool.clone());
    let tenant_key = brutor_gateway_core::services::run_identity::chain_signing_key(&state, t)
        .expect("a call-chain key");
    let app = common::build_multimodal_app(state.clone());
    let run = Ulid::new();
    let chain = CallChain::root(run);
    let image = || {
        on_chain(
            "/v1/proxy/llm/images/generations",
            json!({"model": model, "prompt": "a red apple", "n": 1, "response_format": "b64_json"}),
            &key,
            t,
            &chain,
            &tenant_key,
        )
    };
    let (status, body) = send(&app, image()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let expected = (30.0 * 5.0 + 20.0 * 8.0 + 4160.0 * 30.0) / 1_000_000.0;
    let cost = run_cost(&state, t, &run.to_string(), expected, 1e-6).await;
    assert!(
        (cost - expected).abs() < 1e-6,
        "the image's ${expected} is the run's spend; the run shows ${cost}"
    );
    let (status, body) = send(&app, image()).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "the run has spent past its $0.10 ceiling: {body}"
    );
    assert_eq!(upstream.received_requests().await.unwrap().len(), 1);
}

/// A state whose usage counters live in a REAL Redis, as in a cluster.
async fn redis_state(pool: &PgPool) -> SharedState {
    let url = common::test_redis_url();
    let client = redis::Client::open(url.as_str()).expect("redis url");
    let conn = redis::aio::ConnectionManager::new(client)
        .await
        .unwrap_or_else(|e| panic!("connect to the test Redis at {url} (set TEST_REDIS_URL): {e}"));
    let config = brutor_gateway_core::config::AppConfig::for_test(
        "postgresql://placeholder/replaced".to_string(),
    );
    std::sync::Arc::new(brutor_gateway_core::services::AppState::new(
        config,
        pool.clone(),
        Some(conn),
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        brutor_gateway_core::services::telemetry::TelemetryState {
            prometheus_handle: None,
        },
    ))
}
