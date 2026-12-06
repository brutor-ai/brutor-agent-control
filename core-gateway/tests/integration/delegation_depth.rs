// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Delegation depth from verified state, against a real Postgres and a real
//! Redis.
//!
//! A principal bound to a delegation at depth `d` acts at depth `d` or
//! deeper until that delegation's run ends, whatever it presents. The
//! scenario is the documented one: agent A delegates to B, B to C, with a
//! chain limit of 2 on every card. C (depth 2) then tries to delegate to D:
//!
//! * with its chain dropped, never sent at all, an older depth-0 handle
//!   echoed, a handle of its own from `POST /v1/runs`, or a tampered
//!   chain: refused at depth 3, the refusal naming the floor;
//! * the sealed `delegation_depth` of each step is the effective depth;
//! * a target served by no agent identity is refused under a depth limit
//!   (`DELEGATION_TARGET_UNBOUND`) and reached without one;
//! * A2A v1 reads the chain: an inbound message on a depth-2 chain acts at
//!   depth 2, and a grant capped at 2 refuses one at depth 3;
//! * only an admitted step binds its principal at the depth its chain
//!   presented: a step refused over the cap leaves the floor as it was (the
//!   store's value asserted), and an admitted one raises it, so a shallower
//!   re-entry is judged at the floor;
//! * the run's end (by its opener, not by a delegate) and an abort release
//!   the floor; two replicas see one floor; concurrent steps cannot race
//!   below it; a store that cannot be reached refuses with 503, never
//!   depth 0.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::cache::usage_state::UsageState;
use brutor_gateway_core::services::cache::usage_state::depth_floor::FloorBinding;
use brutor_gateway_core::services::call_chain::{CallChain, HEADER_DEPTH};
use brutor_gateway_core::services::run_identity::{self, DepthSource, HandleCheck};
use brutor_gateway_core::{middleware, routes};

use crate::common;

const CAP: &str = "echo";
const DAY: u64 = 86_400;

/// The agents of the scenario, and the cards that front them (`x` is
/// served by no agent identity).
const AGENTS: [&str; 5] = ["a", "b", "c", "d", "e"];
const CARDS: [(&str, Option<&str>); 4] = [
    ("card-b", Some("b")),
    ("card-c", Some("c")),
    ("card-d", Some("d")),
    ("card-x", None),
];

// ---------------------------------------------------------------------------
// The world
// ---------------------------------------------------------------------------

/// A real-Redis connection.
async fn redis() -> redis::aio::ConnectionManager {
    let url = common::test_redis_url();
    let client = redis::Client::open(url.as_str()).expect("redis url");
    redis::aio::ConnectionManager::new(client)
        .await
        .unwrap_or_else(|e| panic!("connect to the test Redis at {url} (set TEST_REDIS_URL): {e}"))
}

/// A gateway replica over `pool` whose counters are `usage`.
async fn replica(pool: &PgPool, usage: Arc<UsageState>) -> SharedState {
    let mut state = common::new_state(pool.clone());
    state.usage_state = usage;
    let state = common::compose(state, crate::composition::extensions()).state;
    common::install_issuing_keyring(&state).await;
    state
}

/// One test's tenant (the floor's keys are per tenant on a shared Redis),
/// its agents' keys and its remote.
struct World {
    t: String,
    keys: BTreeMap<&'static str, String>,
    remote: MockServer,
}

impl World {
    fn key(&self, agent: &str) -> &str {
        &self.keys[agent]
    }
}

/// Tenant, AI System, five agents with a key each, four cards (all at the
/// remote, bound to the system, `card-x` served by no identity), each card
/// limited to delegation depth 2 when `limited`.
async fn world(pool: &PgPool, limited: bool) -> World {
    let t = format!("t-depth-{}", ulid::Ulid::new().to_string().to_lowercase());
    let remote = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"task": {"id": "t1", "status": {"state": "TASK_STATE_COMPLETED"}}}),
        ))
        .mount(&remote)
        .await;
    common::seed_tenant(pool, &t).await;
    let sys = format!("sys-{t}");
    sqlx::query(
        "INSERT INTO resource_groups (id, tenant_id, hierarchy_level, inherit_from_parent, \
         name, is_active, is_system) \
         VALUES ($1, $2, 0, true, 'Depth System', true, false)",
    )
    .bind(&sys)
    .bind(&t)
    .execute(pool)
    .await
    .expect("seed system");
    common::make_ai_system(pool, &sys, Some("agent")).await;
    let mut keys = BTreeMap::new();
    for agent in AGENTS {
        sqlx::query(
            "INSERT INTO agent_identities (id, tenant_id, name, source, enabled, status, \
             default_deny) VALUES ($1, $2, $1, 'manual', true, 'active', false)",
        )
        .bind(agent)
        .bind(&t)
        .execute(pool)
        .await
        .expect("seed agent");
        let name = format!("{agent}-key");
        let key = common::seed_api_key(pool, &t, &sys, None, &name).await;
        sqlx::query("UPDATE api_keys SET agent_id = $1 WHERE tenant_id = $2 AND name = $3")
            .bind(agent)
            .bind(&t)
            .bind(&name)
            .execute(pool)
            .await
            .expect("bind key to agent");
        keys.insert(agent, key);
    }
    for (card, serving) in CARDS {
        let id = format!("{card}-{t}");
        common::seed_agent_card(pool, &id, &t, card).await;
        let limits = limited.then(|| json!({"chain": {"max_delegation_depth": 2}}));
        sqlx::query(
            "UPDATE agent_cards SET card_json = $2, serving_agent_id = $3, tenant_limits = $4 \
             WHERE id = $1",
        )
        .bind(&id)
        .bind(json!({"name": card, "url": remote.uri(), "capabilities": [{"name": CAP}]}))
        .bind(serving)
        .bind(limits)
        .execute(pool)
        .await
        .expect("card");
        common::bind_agent_card_to_rg(pool, &id, &sys).await;
        sqlx::query(
            "INSERT INTO agent_card_capabilities \
             (id, agent_card_id, capability_name, handler_type, enabled) \
             VALUES ($1, $2, $3, 'noop', true)",
        )
        .bind(format!("cap-{id}"))
        .bind(&id)
        .bind(CAP)
        .execute(pool)
        .await
        .expect("capability");
        // The handler a v1 message runs (the capability above binds none, and
        // a message no handler runs is refused UNSUPPORTED_OPERATION): the
        // built-in demonstration, enabled for the suite.
        sqlx::query(
            "INSERT INTO agent_card_capabilities \
             (id, agent_card_id, capability_name, handler_type, handler_ref, enabled) \
             VALUES ($1, $2, 'v1-demo', 'multi_turn_demo', 'demo', true)",
        )
        .bind(format!("cap-v1-{id}"))
        .bind(&id)
        .execute(pool)
        .await
        .expect("v1 capability");
    }
    World { t, keys, remote }
}

fn app(state: &SharedState) -> axum::Router {
    axum::Router::new()
        .nest("/v1/runs", routes::runs::router())
        .nest("/v1/proxy/a2a", routes::a2a::router())
        .nest("/a2a", routes::a2a_v1::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .with_state(state.clone())
}

/// A response: status, headers, body.
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    fn text(&self) -> String {
        self.body.to_string()
    }
}

async fn send(state: &SharedState, req: Request<Body>) -> Answer {
    let resp = app(state).oneshot(req).await.expect("router");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    Answer {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

/// A legacy outbound delegation by `agent` to `card`, presenting `extra`
/// (a chain, a run handle).
async fn delegate(
    state: &SharedState,
    w: &World,
    agent: &str,
    card: &str,
    extra: &[(String, String)],
) -> Answer {
    let mut req = common::build_post_request(
        "/v1/proxy/a2a/outbound",
        json!({"target_card_id": format!("{card}-{}", w.t), "capability": CAP,
               "message": {"text": "hi"}}),
        Some(w.key(agent)),
        Some(&w.t),
    );
    for (k, v) in extra {
        req.headers_mut().insert(
            axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    send(state, req).await
}

/// The delegation headers of the last message the remote received.
async fn last_chain(w: &World) -> Vec<(String, String)> {
    let received = w.remote.received_requests().await.expect("recording");
    let last = received.last().expect("the remote was reached");
    last.headers
        .iter()
        .filter(|(k, _)| k.as_str().starts_with("x-brutor-delegation-"))
        .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap().to_owned()))
        .collect()
}

fn depth_of(chain: &[(String, String)]) -> u32 {
    chain
        .iter()
        .find(|(k, _)| k == HEADER_DEPTH)
        .expect("a depth header")
        .1
        .parse()
        .unwrap()
}

/// The `dep` of the handle a response carries, opened for `agent`.
fn handle_dep(state: &SharedState, w: &World, agent: &str, answer: &Answer) -> (u32, String) {
    let handle = answer
        .headers
        .get("x-brutor-run-id")
        .unwrap_or_else(|| panic!("a run handle: {}", answer.text()))
        .to_str()
        .unwrap()
        .to_owned();
    match run_identity::verify(
        state,
        &w.t,
        &handle,
        Some(&format!("agent:{agent}")),
        run_identity::now_secs(),
    ) {
        HandleCheck::Valid(v) => (v.dep, handle),
        other => panic!("the handle: {other:?}"),
    }
}

/// A builds A → B → C on legacy A2A, each delegate presenting the chain it
/// received. Returns C's chain (depth 2).
async fn a_to_b_to_c(state: &SharedState, w: &World) -> Vec<(String, String)> {
    let a = delegate(state, w, "a", "card-b", &[]).await;
    assert_eq!(a.status, StatusCode::OK, "A → B: {}", a.text());
    let to_b = last_chain(w).await;
    assert_eq!(depth_of(&to_b), 1, "B is sent depth 1");
    let b = delegate(state, w, "b", "card-c", &to_b).await;
    assert_eq!(b.status, StatusCode::OK, "B → C: {}", b.text());
    let to_c = last_chain(w).await;
    assert_eq!(depth_of(&to_c), 2, "C is sent depth 2");
    to_c
}

fn assert_floor_refusal(answer: &Answer, what: &str) {
    assert_eq!(
        answer.status,
        StatusCode::FORBIDDEN,
        "{what}: {}",
        answer.text()
    );
    let text = answer.text();
    assert!(
        text.contains("max_delegation_depth 2 exceeded (chain depth 3)"),
        "{what}: {text}"
    );
    assert!(text.contains("depth_source: floor"), "{what}: {text}");
}

/// The sealed depth of the rows of `agent`'s calls, newest last, once
/// `n` are written.
async fn sealed_depths(pool: &PgPool, w: &World, agent: &str, n: usize) -> Vec<Option<i32>> {
    for _ in 0..100 {
        let rows: Vec<(Option<i32>,)> = sqlx::query_as(
            "SELECT delegation_depth FROM proxy_logs \
              WHERE tenant_id = $1 AND api_key_name = $2 AND proxy_type = 'a2a' \
              ORDER BY timestamp, id",
        )
        .bind(&w.t)
        .bind(format!("{agent}-key"))
        .fetch_all(pool)
        .await
        .unwrap();
        if rows.len() >= n {
            return rows.into_iter().map(|(d,)| d).collect();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{n} rows of {agent} were not written");
}

async fn floor_of(usage: &UsageState, w: &World, principal: &str) -> u32 {
    usage
        .depth_floor_step(
            &w.t,
            principal,
            "",
            FloorBinding::ReadOnly,
            DAY,
            crate::common::db_now().unix_millis(),
        )
        .await
        .expect("the floor")
}

// ---------------------------------------------------------------------------
// The scenario on legacy A2A
// ---------------------------------------------------------------------------

/// C was bound at depth 2 when B's delegation left for it. Whatever C
/// presents next (nothing, its chain, an older depth-0 handle, a handle
/// from `POST /v1/runs`, a tampered chain) it acts at depth 2, and its
/// delegation to D (depth 3) is refused by the chain limit of 2, naming
/// the floor. Each refused step is sealed at depth 2.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_delegate_cannot_lower_its_depth_by_what_it_presents(pool: PgPool) {
    let w = world(&pool, true).await;
    let state = replica(&pool, Arc::new(UsageState::new(Some(redis().await)))).await;

    // Before it is bound, C's own run is at depth 0: the handle it gets
    // then is the "older" one.
    let early = send(
        &state,
        common::build_post_request("/v1/runs", json!({}), Some(w.key("c")), Some(&w.t)),
    )
    .await;
    assert_eq!(early.status, StatusCode::CREATED, "{}", early.text());
    let (early_dep, early_handle) = handle_dep(&state, &w, "c", &early);
    assert_eq!(early_dep, 0);

    let to_c = a_to_b_to_c(&state, &w).await;
    assert_eq!(floor_of(&state.usage_state, &w, "agent:c").await, 2);
    // B was bound at 1 when A's delegation left for it.
    assert_eq!(floor_of(&state.usage_state, &w, "agent:b").await, 1);

    // The chain dropped (never sent at all).
    let dropped = delegate(&state, &w, "c", "card-d", &[]).await;
    assert_floor_refusal(&dropped, "chain dropped");

    // The older depth-0 handle echoed.
    let echoed = delegate(
        &state,
        &w,
        "c",
        "card-d",
        &[("x-brutor-run-id".into(), early_handle.clone())],
    )
    .await;
    assert_floor_refusal(&echoed, "an older dep-0 handle");

    // A run of its own: its handle carries the floor, and delegating on it
    // is refused all the same.
    let opened = send(
        &state,
        common::build_post_request("/v1/runs", json!({}), Some(w.key("c")), Some(&w.t)),
    )
    .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.text());
    let (opened_dep, opened_handle) = handle_dep(&state, &w, "c", &opened);
    assert_eq!(
        opened_dep, 2,
        "POST /v1/runs by a principal holding a floor"
    );
    let on_own_run = delegate(
        &state,
        &w,
        "c",
        "card-d",
        &[("x-brutor-run-id".into(), opened_handle)],
    )
    .await;
    // The handle presents the floor's depth itself (its source is then the
    // handle): refused at 3 all the same.
    assert_eq!(
        on_own_run.status,
        StatusCode::FORBIDDEN,
        "{}",
        on_own_run.text()
    );
    assert!(
        on_own_run.text().contains("(chain depth 3)"),
        "{}",
        on_own_run.text()
    );

    // A tampered chain: the outbound route refuses a chain that does not
    // verify outright; the step is still sealed at the floor.
    let tampered: Vec<(String, String)> = to_c
        .iter()
        .map(|(k, v)| {
            if k == HEADER_DEPTH {
                (k.clone(), "0".into())
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect();
    let tamper = delegate(&state, &w, "c", "card-d", &tampered).await;
    assert_eq!(tamper.status, StatusCode::FORBIDDEN, "{}", tamper.text());

    // Its own chain (depth 2) is refused too: the limit is real.
    let honest = delegate(&state, &w, "c", "card-d", &to_c).await;
    assert_eq!(honest.status, StatusCode::FORBIDDEN, "{}", honest.text());
    assert!(
        honest.text().contains("(chain depth 3)"),
        "{}",
        honest.text()
    );

    // Every step of C is sealed at its effective depth, 2.
    let depths = sealed_depths(&pool, &w, "c", 5).await;
    assert!(depths.iter().all(|d| *d == Some(2)), "C's rows: {depths:?}");
}

/// A tampered chain on a surface that reads it as a new root: the step is
/// at the floor, not at 0.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tampered_or_dropped_chain_resolves_at_the_floor(pool: PgPool) {
    let w = world(&pool, true).await;
    let state = replica(&pool, Arc::new(UsageState::new(Some(redis().await)))).await;
    let to_c = a_to_b_to_c(&state, &w).await;
    let auth = authenticated(&state, &w, "c").await;

    let mut tampered = HeaderMap::new();
    for (k, v) in &to_c {
        let v = if k.ends_with("-sig") {
            "AAAA".to_string()
        } else {
            v.clone()
        };
        tampered.insert(
            axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    let run = run_identity::resolve(&state, &auth, &tampered, &w.t)
        .await
        .expect("resolved");
    assert_eq!(run.trace_continuity.as_str(), "sig_failed");
    assert_eq!((run.depth(), run.depth_source()), (2, DepthSource::Floor));
    assert_eq!(run.forwarded_depth(), 3);

    let run = run_identity::resolve(&state, &auth, &HeaderMap::new(), &w.t)
        .await
        .expect("resolved");
    assert_eq!((run.depth(), run.depth_source()), (2, DepthSource::Floor));

    // A deeper verified chain wins over the floor. Resolving it binds
    // nothing; the step's admission binds it deeper.
    let tk = brutor_gateway_core::services::run_identity::chain_signing_key(&state, &w.t)
        .expect("a call-chain key");
    let mut deeper = CallChain::root(ulid::Ulid::new());
    deeper.depth = 4;
    let deeper = deeper.fork_child(ulid::Ulid::new()).unwrap();
    let mut h = HeaderMap::new();
    for (k, v) in common::chain_headers_for(&deeper, &tk, "agent:c") {
        h.insert(k, v.parse().unwrap());
    }
    let run = run_identity::resolve(&state, &auth, &h, &w.t)
        .await
        .expect("resolved");
    assert_eq!((run.depth(), run.depth_source()), (5, DepthSource::Chain));
    assert_eq!(floor_of(&state.usage_state, &w, "agent:c").await, 2);
    let binding = run
        .run_scope(None)
        .depth_binding
        .expect("a verified chain at depth 5 binds once admitted");
    let admitted = brutor_gateway_core::services::limits::admit(
        &state.usage_state,
        None,
        vec![binding.dim(&w.t)],
        brutor_gateway_core::services::cache::usage_state::Shape::count(),
    )
    .await
    .expect("the store answers");
    assert!(admitted.is_ok(), "{admitted:?}");
    assert_eq!(floor_of(&state.usage_state, &w, "agent:c").await, 5);
}

/// A card served by no agent identity cannot be bound: under a depth limit
/// the delegation to it is refused with `DELEGATION_TARGET_UNBOUND`, naming
/// the card; with no limit it leaves, and its delegate is bound on its
/// first step with the chain (next test).
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unbound_target_is_refused_under_a_depth_limit(pool: PgPool) {
    let limited = world(&pool, true).await;
    let state = replica(&pool, Arc::new(UsageState::new(Some(redis().await)))).await;
    let refused = delegate(&state, &limited, "a", "card-x", &[]).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
    assert!(
        refused.text().contains("DELEGATION_TARGET_UNBOUND"),
        "{}",
        refused.text()
    );
    assert!(refused.text().contains("card-x"), "{}", refused.text());
    assert_eq!(limited.remote.received_requests().await.unwrap().len(), 0);
}

/// With no depth limit, a delegation to a card served by no identity
/// leaves, and its delegate is bound on its first step with the chain.
/// A card served by no agent identity can be reached without a depth limit,
/// but its delegate has no principal the chain could be issued for: it gets
/// a chain issued for nobody (correlation only, chain format v3), and no
/// gateway trusts that chain from anyone. Presented by the delegate (or by
/// any other agent), it is a spoofed chain: a new root at depth 0
/// (`sig_failed`), never the caller's run.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unbound_target_is_reached_without_a_limit_and_its_chain_is_trusted_from_no_one(
    pool: PgPool,
) {
    let state = replica(&pool, Arc::new(UsageState::new(Some(redis().await)))).await;
    let open = world(&pool, false).await;
    let reached = delegate(&state, &open, "a", "card-x", &[]).await;
    assert_eq!(reached.status, StatusCode::OK, "{}", reached.text());
    let chain = last_chain(&open).await;
    assert_eq!(depth_of(&chain), 1);
    let root = chain
        .iter()
        .find(|(k, _)| k == "x-brutor-delegation-root")
        .map(|(_, v)| v.clone())
        .expect("a root");
    let mut h = HeaderMap::new();
    for (k, v) in &chain {
        h.insert(
            axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    for agent in ["e", "a", "b"] {
        let auth = authenticated(&state, &open, agent).await;
        let run = run_identity::resolve(&state, &auth, &h, &open.t)
            .await
            .expect("resolved");
        assert_eq!(run.trace_continuity.as_str(), "sig_failed", "{agent}");
        assert_eq!(run.depth(), 0, "{agent}");
        assert_ne!(run.root_task_id(), root, "{agent}");
    }
    // Delegating onwards with it is refused, as any chain that does not
    // verify is on the A2A routes, and nothing is sent.
    let before = open
        .remote
        .received_requests()
        .await
        .unwrap_or_default()
        .len();
    let onwards = delegate(&state, &open, "e", "card-d", &chain).await;
    assert_eq!(onwards.status, StatusCode::FORBIDDEN, "{}", onwards.text());
    assert!(
        onwards.text().contains("does not verify"),
        "{}",
        onwards.text()
    );
    assert_eq!(
        open.remote
            .received_requests()
            .await
            .unwrap_or_default()
            .len(),
        before
    );
}

// ---------------------------------------------------------------------------
// A2A v1
// ---------------------------------------------------------------------------

/// An inbound v1 message on a depth-2 chain acts at depth 2 (its row and
/// its handle say so), and a grant capped at depth 2 refuses the same
/// message on a depth-3 chain without raising C's floor.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a2a_v1_reads_the_chain(pool: PgPool) {
    let w = world(&pool, false).await;
    let state = replica(&pool, Arc::new(UsageState::new(Some(redis().await)))).await;
    let tk = brutor_gateway_core::services::run_identity::chain_signing_key(&state, &w.t)
        .expect("a call-chain key");
    let chain_at = |depth: u32| {
        let mut c = CallChain::root(ulid::Ulid::new());
        c.depth = depth - 1;
        c.fork_child(ulid::Ulid::new()).unwrap()
    };
    let v1 = |chain: &CallChain| {
        let mut req = common::build_post_request(
            &format!("/a2a/{}/card-d/message:send", w.t),
            json!({"message": {"messageId": ulid::Ulid::new().to_string(), "role": "ROLE_USER",
                               "parts": [{"text": "hi"}]}}),
            Some(w.key("c")),
            Some(&w.t),
        );
        for (k, v) in common::chain_headers_for(chain, &tk, "agent:c") {
            req.headers_mut().insert(k, v.parse().unwrap());
        }
        req
    };

    let at_2 = send(&state, v1(&chain_at(2))).await;
    assert!(at_2.status.is_success(), "{}", at_2.text());
    assert_eq!(
        handle_dep(&state, &w, "c", &at_2).0,
        2,
        "the v1 step is at depth 2"
    );
    let rows: Vec<(Option<i32>,)> = {
        let mut rows = Vec::new();
        for _ in 0..100 {
            rows = sqlx::query_as(
                "SELECT delegation_depth FROM proxy_logs WHERE tenant_id = $1 \
                   AND api_key_name = 'c-key' AND proxy_type = 'a2a'",
            )
            .bind(&w.t)
            .fetch_all(&pool)
            .await
            .unwrap();
            if !rows.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        rows
    };
    assert!(
        !rows.is_empty() && rows.iter().all(|(d,)| *d == Some(2)),
        "{rows:?}"
    );

    // The docs' example: a grant of C capped at depth 2.
    sqlx::query(
        "UPDATE agent_identities SET default_deny = true WHERE id = 'c' AND tenant_id = $1",
    )
    .bind(&w.t)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, \
         constraints, enabled) VALUES ('g-c', $1, 'c', 'a2a_call', '*', 'allow', $2, true)",
    )
    .bind(&w.t)
    .bind(json!({"max_delegation_depth": 2}))
    .execute(&pool)
    .await
    .unwrap();
    let at_3 = send(&state, v1(&chain_at(3))).await;
    assert!(!at_3.status.is_success(), "{}", at_3.text());
    assert!(
        at_3.text().contains("delegation depth 3 exceeds cap 2"),
        "{}",
        at_3.text()
    );
    // The refused depth-3 step bound nothing: the floor is still the one
    // the admitted depth-2 step bound, and without the chain C acts there.
    assert_eq!(floor_of(&state.usage_state, &w, "agent:c").await, 2);
    let dropped = send(&state, without_chain(v1(&chain_at(1)))).await;
    assert!(dropped.status.is_success(), "{}", dropped.text());
    assert_eq!(
        handle_dep(&state, &w, "c", &dropped).0,
        2,
        "the chain-dropped step acts at the floor"
    );

    // With Redis down the v1 surface reads no chain and no floor: refused,
    // in its own envelope (`UNAVAILABLE`).
    let answer = refused_while_redis_down(&pool, |down| {
        without_chain(v1_message(down, &w, "c", &chain_at(1)))
    })
    .await;
    assert_eq!(
        answer.body["error"]["status"],
        "UNAVAILABLE",
        "{}",
        answer.text()
    );
    assert_eq!(floor_of(&state.usage_state, &w, "agent:c").await, 2);
}

/// `req` with its delegation chain removed.
fn without_chain(mut req: Request<Body>) -> Request<Body> {
    for name in [
        "x-brutor-delegation-root",
        "x-brutor-delegation-parent",
        "x-brutor-delegation-depth",
        "x-brutor-delegation-sig",
    ] {
        req.headers_mut().remove(name);
    }
    req
}

/// A v1 `message:send` by `agent` to `card-d` on `chain`.
fn v1_message(state: &SharedState, w: &World, agent: &str, chain: &CallChain) -> Request<Body> {
    let tk = brutor_gateway_core::services::run_identity::chain_signing_key(state, &w.t)
        .expect("a call-chain key");
    let mut req = common::build_post_request(
        &format!("/a2a/{}/card-d/message:send", w.t),
        json!({"message": {"messageId": ulid::Ulid::new().to_string(), "role": "ROLE_USER",
                           "parts": [{"text": "hi"}]}}),
        Some(w.key(agent)),
        Some(&w.t),
    );
    for (k, v) in common::chain_headers_for(chain, &tk, &format!("agent:{agent}")) {
        req.headers_mut().insert(k, v.parse().unwrap());
    }
    req
}

/// A verified chain at `depth` (at least 1) on a root of its own.
fn chain_at_depth(depth: u32) -> CallChain {
    let mut c = CallChain::root(ulid::Ulid::new());
    c.depth = depth - 1;
    c.fork_child(ulid::Ulid::new()).unwrap()
}

/// Agent C's grants: default deny, one `a2a_call` grant capped at `cap`.
async fn cap_c_at(pool: &PgPool, w: &World, cap: u32) {
    sqlx::query(
        "UPDATE agent_identities SET default_deny = true WHERE id = 'c' AND tenant_id = $1",
    )
    .bind(&w.t)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, \
         constraints, enabled) VALUES ('g-c', $1, 'c', 'a2a_call', '*', 'allow', $2, true) \
         ON CONFLICT (id) DO UPDATE SET constraints = EXCLUDED.constraints",
    )
    .bind(&w.t)
    .bind(json!({"max_delegation_depth": cap}))
    .execute(pool)
    .await
    .unwrap();
}

/// What the shared store holds for `principal`'s binding in the run `root`:
/// its depth (the hash) and whether it has a member (the sorted set), read
/// raw, as no gateway code reads it.
async fn stored_binding(w: &World, principal: &str, root: &str) -> (Option<i64>, bool) {
    let mut conn = redis().await;
    let dep: Option<i64> = redis::cmd("HGET")
        .arg(UsageState::depth_floor_dep_key(&w.t, principal))
        .arg(root)
        .query_async(&mut conn)
        .await
        .unwrap();
    let score: Option<f64> = redis::cmd("ZSCORE")
        .arg(UsageState::depth_floor_key(&w.t, principal))
        .arg(root)
        .query_async(&mut conn)
        .await
        .unwrap();
    (dep, score.is_some())
}

/// A step refused over the depth cap never raises its principal's floor:
/// with no binding before it, the store holds none after it, and the next,
/// shallower step is judged at its own depth; with a binding before it, the
/// floor is the one it was.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_step_never_raises_the_floor(pool: PgPool) {
    let w = world(&pool, false).await;
    let state = replica(&pool, Arc::new(UsageState::new(Some(redis().await)))).await;
    cap_c_at(&pool, &w, 2).await;

    let deep = chain_at_depth(3);
    let refused = send(&state, v1_message(&state, &w, "c", &deep)).await;
    assert!(!refused.status.is_success(), "{}", refused.text());
    assert!(
        refused.text().contains("delegation depth 3 exceeds cap 2"),
        "{}",
        refused.text()
    );
    let root = deep.root_task_id.to_string();
    assert_eq!(stored_binding(&w, "agent:c", &root).await, (None, false));
    assert_eq!(floor_of(&state.usage_state, &w, "agent:c").await, 0);

    // The legitimate depth-2 step is admitted at depth 2 and binds there.
    let at_2 = chain_at_depth(2);
    let admitted = send(&state, v1_message(&state, &w, "c", &at_2)).await;
    assert!(admitted.status.is_success(), "{}", admitted.text());
    assert_eq!(handle_dep(&state, &w, "c", &admitted).0, 2);
    let root_2 = at_2.root_task_id.to_string();
    assert_eq!(
        stored_binding(&w, "agent:c", &root_2).await,
        (Some(2), true)
    );

    // Refused again over the cap: the floor stays at 2, nothing is added.
    let deeper = chain_at_depth(3);
    let again = send(&state, v1_message(&state, &w, "c", &deeper)).await;
    assert!(!again.status.is_success(), "{}", again.text());
    let root_3 = deeper.root_task_id.to_string();
    assert_eq!(stored_binding(&w, "agent:c", &root_3).await, (None, false));
    assert_eq!(
        stored_binding(&w, "agent:c", &root_2).await,
        (Some(2), true)
    );
    assert_eq!(floor_of(&state.usage_state, &w, "agent:c").await, 2);

    // With Redis down the floor fails closed: the step is refused, and
    // neither it nor the refusal raises or lowers the floor.
    let deepest = chain_at_depth(3);
    refused_while_redis_down(&pool, |down| v1_message(down, &w, "c", &deepest)).await;
    let root_down = deepest.root_task_id.to_string();
    assert_eq!(
        stored_binding(&w, "agent:c", &root_down).await,
        (None, false)
    );
    assert_eq!(floor_of(&state.usage_state, &w, "agent:c").await, 2);
}

/// A step `make` builds on a replica whose Redis has just gone away, under
/// the default `BRUTOR_LIMITS_WITHOUT_REDIS=refuse`: the delegated floor
/// cannot be read, so the step is refused `503 RUN_ADMISSION_UNAVAILABLE`,
/// its refusal saying the limits store is unavailable
/// (`limit_type: limits_unavailable`), and never judged at depth 0.
async fn refused_while_redis_down(
    pool: &PgPool,
    make: impl FnOnce(&SharedState) -> Request<Body>,
) -> Answer {
    let relay = Relay::start().await;
    let client = redis::Client::open(relay.url.as_str()).unwrap();
    let conn = redis::aio::ConnectionManager::new(client)
        .await
        .expect("relay");
    let down = replica(pool, Arc::new(UsageState::new(Some(conn)))).await;
    relay.cut();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let refused = send(&down, make(&down)).await;
    assert_eq!(
        refused.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        refused.text()
    );
    let text = refused.text();
    assert!(text.contains("RUN_ADMISSION_UNAVAILABLE"), "{text}");
    assert!(
        text.contains("delegation depth cannot be checked"),
        "{text}"
    );
    assert!(text.contains("limits_unavailable"), "{text}");
    refused
}

/// An admitted step within the cap still raises the floor: C's depth-3
/// step under a cap of 3 binds it at 3, and once the cap is 2, a shallower
/// re-entry (a depth-2 chain, or none at all) acts at the floor and is
/// refused, the refusal naming the floor.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_admitted_step_raises_the_floor_and_the_floor_refuses_a_shallower_reentry(pool: PgPool) {
    let w = world(&pool, false).await;
    let state = replica(&pool, Arc::new(UsageState::new(Some(redis().await)))).await;
    cap_c_at(&pool, &w, 3).await;

    let deep = chain_at_depth(3);
    let admitted = send(&state, v1_message(&state, &w, "c", &deep)).await;
    assert!(admitted.status.is_success(), "{}", admitted.text());
    let root = deep.root_task_id.to_string();
    assert_eq!(stored_binding(&w, "agent:c", &root).await, (Some(3), true));
    assert_eq!(floor_of(&state.usage_state, &w, "agent:c").await, 3);

    cap_c_at(&pool, &w, 2).await;
    for (what, req) in [
        (
            "a depth-2 chain",
            v1_message(&state, &w, "c", &chain_at_depth(2)),
        ),
        (
            "no chain",
            without_chain(v1_message(&state, &w, "c", &chain_at_depth(1))),
        ),
    ] {
        let reentry = send(&state, req).await;
        assert!(!reentry.status.is_success(), "{what}: {}", reentry.text());
        let text = reentry.text();
        assert!(
            text.contains("delegation depth 3 exceeds cap 2"),
            "{what}: {text}"
        );
        assert!(text.contains("depth_source: floor"), "{what}: {text}");
    }
    // The refused re-entries left the floor as the admitted step made it.
    assert_eq!(stored_binding(&w, "agent:c", &root).await, (Some(3), true));
    assert_eq!(floor_of(&state.usage_state, &w, "agent:c").await, 3);

    // With Redis down a shallower re-entry is not judged at depth 0 either:
    // the floor cannot be read, and the step is refused.
    refused_while_redis_down(&pool, |down| {
        without_chain(v1_message(down, &w, "c", &chain_at_depth(1)))
    })
    .await;
    assert_eq!(stored_binding(&w, "agent:c", &root).await, (Some(3), true));
}

/// Under `BRUTOR_LIMITS_WITHOUT_REDIS=divide_by_replicas` with Redis down,
/// adversarially: C, bound at depth 3 while Redis answered, drops its chain
/// on a replica that never saw it. The replica reads the floor from the
/// durable run ledger (the deepest depth C acted at in a run still open), so
/// C acts at 3 and is refused under a cap of 2: it cannot shed its depth
/// while the store is away. A step that would make a new binding is
/// refused (a binding is shared state no replica makes alone), and an agent
/// that never acted is judged at 0, as the ledger knows.
#[sqlx::test(migrations = "./tests/migrations")]
async fn under_divide_by_replicas_the_floor_is_the_ledgers_and_never_shed(pool: PgPool) {
    use brutor_gateway_core::services::cache::usage_state::store::WithoutRedis;
    let w = world(&pool, false).await;
    let state = replica(&pool, Arc::new(UsageState::new(Some(redis().await)))).await;
    cap_c_at(&pool, &w, 3).await;
    let deep = chain_at_depth(3);
    let admitted = send(&state, v1_message(&state, &w, "c", &deep)).await;
    assert!(admitted.status.is_success(), "{}", admitted.text());
    assert_eq!(floor_of(&state.usage_state, &w, "agent:c").await, 3);
    // C's step is in the audit trail.
    let mut landed = 0i64;
    for _ in 0..200 {
        landed = sqlx::query_scalar(
            "SELECT count(*) FROM proxy_logs WHERE tenant_id = $1 \
               AND actor_agent_id = 'c' AND delegation_depth = 3",
        )
        .bind(&w.t)
        .fetch_one(&pool)
        .await
        .unwrap();
        if landed > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(landed > 0, "C's depth-3 step landed");
    cap_c_at(&pool, &w, 2).await;

    let relay = Relay::start().await;
    let client = redis::Client::open(relay.url.as_str()).unwrap();
    let conn = redis::aio::ConnectionManager::new(client)
        .await
        .expect("relay");
    let usage = Arc::new(UsageState::new(Some(conn)).without_redis(WithoutRedis::DivideByReplicas));
    usage.record_replica_census(2);
    let down = replica(&pool, usage).await;
    relay.cut();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let shed = send(
        &down,
        without_chain(v1_message(&down, &w, "c", &chain_at_depth(1))),
    )
    .await;
    assert!(!shed.status.is_success(), "{}", shed.text());
    let text = shed.text();
    assert!(text.contains("delegation depth 3 exceeds cap 2"), "{text}");
    assert!(text.contains("depth_source: floor"), "{text}");
    assert!(down.usage_state.store().is_degraded());
    assert_eq!(
        down.usage_state.degraded_floor(&w.t, "agent:c"),
        Some(3),
        "the ledger's floor"
    );
    assert_eq!(down.usage_state.degraded_floor(&w.t, "agent:e"), Some(0));

    // C's verified depth-2 chain is judged at its floor of 3, still refused.
    let deeper_than_presented = send(&down, v1_message(&down, &w, "c", &chain_at_depth(2))).await;
    assert!(
        deeper_than_presented
            .text()
            .contains("delegation depth 3 exceeds cap 2"),
        "{}",
        deeper_than_presented.text()
    );
    // E never acted: its floor is 0, and a verified depth-2 chain would bind
    // it anew, which no replica does on its own.
    let bind = send(&down, v1_message(&down, &w, "e", &chain_at_depth(2))).await;
    assert_eq!(
        bind.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        bind.text()
    );
    assert_eq!(
        stored_binding(&w, "agent:e", &chain_at_depth(2).root_task_id.to_string()).await,
        (None, false)
    );

    // The binding made while Redis answered is untouched.
    let root = deep.root_task_id.to_string();
    assert_eq!(stored_binding(&w, "agent:c", &root).await, (Some(3), true));
}

// ---------------------------------------------------------------------------
// Release
// ---------------------------------------------------------------------------

/// The opener ending the run releases its delegates' floors: C's own next
/// run is at depth 0. A delegate ending the run releases nothing.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_runs_end_releases_the_floor_and_a_delegate_cannot_end_its_way_out(pool: PgPool) {
    let w = world(&pool, true).await;
    let state = replica(&pool, Arc::new(UsageState::new(Some(redis().await)))).await;
    let a = delegate(&state, &w, "a", "card-b", &[]).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    let (_, a_handle) = handle_dep(&state, &w, "a", &a);
    let to_b = last_chain(&w).await;
    let b = delegate(&state, &w, "b", "card-c", &to_b).await;
    assert_eq!(b.status, StatusCode::OK, "{}", b.text());
    assert_eq!(floor_of(&state.usage_state, &w, "agent:c").await, 2);

    // C holds a handle of its own for the run (its first step with it):
    // ending the run with it keeps the floor.
    let to_c = last_chain(&w).await;
    let c_step = delegate(&state, &w, "c", "card-d", &to_c).await;
    let (c_dep, c_handle) = handle_dep(&state, &w, "c", &c_step);
    assert_eq!(c_dep, 2);
    let end = |handle: String, key: String| {
        common::build_post_request(
            &format!("/v1/runs/{handle}/end"),
            json!({}),
            Some(&key),
            Some(&w.t),
        )
    };
    // The run's rows are written (the end aggregates them).
    sealed_depths(&pool, &w, "c", 1).await;
    let by_c = send(&state, end(c_handle, w.key("c").to_owned())).await;
    assert!(by_c.status.is_success(), "{}: {}", by_c.status, by_c.text());
    assert_eq!(
        floor_of(&state.usage_state, &w, "agent:c").await,
        2,
        "a delegate ends nothing"
    );

    let by_a = send(&state, end(a_handle, w.key("a").to_owned())).await;
    assert!(by_a.status.is_success(), "{}: {}", by_a.status, by_a.text());
    assert_eq!(floor_of(&state.usage_state, &w, "agent:c").await, 0);
    assert_eq!(floor_of(&state.usage_state, &w, "agent:b").await, 0);
    let auth = authenticated(&state, &w, "c").await;
    let fresh = run_identity::resolve(&state, &auth, &HeaderMap::new(), &w.t)
        .await
        .expect("resolved");
    assert_eq!(
        (fresh.depth(), fresh.depth_source()),
        (0, DepthSource::Root)
    );
}

/// An abort (and an idle finalisation, on the same path) releases the
/// run's floors.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_abort_releases_the_floor(pool: PgPool) {
    let w = world(&pool, true).await;
    let state = replica(&pool, Arc::new(UsageState::new(Some(redis().await)))).await;
    let a = delegate(&state, &w, "a", "card-b", &[]).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    let root = last_chain(&w)
        .await
        .into_iter()
        .find(|(k, _)| k == "x-brutor-delegation-root")
        .unwrap()
        .1;
    assert_eq!(floor_of(&state.usage_state, &w, "agent:b").await, 1);
    run_identity::release_open_run(&state.db, &state.usage_state, &w.t, &root).await;
    assert_eq!(floor_of(&state.usage_state, &w, "agent:b").await, 0);
}

// ---------------------------------------------------------------------------
// Replicas, concurrency, an unavailable store
// ---------------------------------------------------------------------------

/// A floor bound through one replica binds every replica: two gateways on
/// one Redis see one floor.
#[sqlx::test(migrations = "./tests/migrations")]
async fn two_replicas_see_one_floor(pool: PgPool) {
    let w = world(&pool, true).await;
    let one = replica(&pool, Arc::new(UsageState::new(Some(redis().await)))).await;
    let two = replica(&pool, Arc::new(UsageState::new(Some(redis().await)))).await;
    a_to_b_to_c(&one, &w).await;
    let refused = delegate(&two, &w, "c", "card-d", &[]).await;
    assert_floor_refusal(&refused, "on the other replica");
}

/// Concurrent steps of one principal on two replicas: bindings of every
/// depth and plain steps race, and no step ever reads a floor below the
/// deepest binding that completed before it started, and the floor ends at
/// the deepest.
#[tokio::test]
async fn concurrent_steps_cannot_race_below_the_floor() {
    let one = Arc::new(UsageState::new(Some(redis().await)));
    let two = Arc::new(UsageState::new(Some(redis().await)));
    let t = format!("t-depth-race-{}", ulid::Ulid::new());
    let p = "agent:c";
    let now = || crate::common::db_now().unix_millis();
    // A first binding completes before the race: every step reads ≥ 2.
    one.depth_floor_step(&t, p, "r0", FloorBinding::Bind(2), DAY, now())
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for i in 0..40u32 {
        let us = if i % 2 == 0 { one.clone() } else { two.clone() };
        let t = t.clone();
        tasks.push(tokio::spawn(async move {
            let binding = if i % 4 == 0 {
                FloorBinding::Bind(3 + i / 4)
            } else {
                FloorBinding::Refresh
            };
            let root = format!("r{}", i % 5);
            us.depth_floor_step(
                &t,
                p,
                &root,
                binding,
                DAY,
                crate::common::db_now().unix_millis(),
            )
            .await
            .unwrap()
        }));
    }
    for task in tasks {
        let floor = task.await.unwrap();
        assert!(
            floor >= 2,
            "a step read {floor}, below the floor bound before it"
        );
    }
    let last = two
        .depth_floor_step(&t, p, "", FloorBinding::ReadOnly, DAY, now())
        .await
        .unwrap();
    assert_eq!(last, 3 + 36 / 4, "the deepest binding wins");
    // Releasing one run leaves the others' bindings.
    one.release_depth_floors(&t, "r0").await.unwrap();
    let after = two
        .depth_floor_step(&t, p, "", FloorBinding::ReadOnly, DAY, now())
        .await
        .unwrap();
    assert_eq!(after, last);
}

/// A TCP relay to the test Redis that can be cut, so a replica loses its
/// store mid-life the way a network partition takes it.
struct Relay {
    url: String,
    tasks: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    accept: tokio::task::JoinHandle<()>,
}

impl Relay {
    async fn start() -> Self {
        let target = common::test_redis_url();
        // `redis://host:port/db`: the address, and the database path kept.
        let rest = target.strip_prefix("redis://").expect("a redis:// URL");
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let upstream = if authority.contains(':') {
            authority.to_owned()
        } else {
            format!("{authority}:6379")
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tasks: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>> = Arc::default();
        let held = tasks.clone();
        let accept = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let upstream = upstream.clone();
                held.lock().unwrap().push(tokio::spawn(async move {
                    if let Ok(mut out) = tokio::net::TcpStream::connect(upstream).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut out).await;
                    }
                }));
            }
        });
        let url = format!("redis://{addr}/{path}");
        Self { url, tasks, accept }
    }

    /// Cut every connection and refuse new ones.
    fn cut(&self) {
        self.accept.abort();
        for task in self.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
    }
}

/// A replica whose store cannot be reached refuses every step `503
/// RUN_ADMISSION_UNAVAILABLE` with a refused row: the depth is never read
/// as 0.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unreachable_store_refuses_and_never_reads_depth_zero(pool: PgPool) {
    let w = world(&pool, true).await;
    let relay = Relay::start().await;
    let client = redis::Client::open(relay.url.as_str()).unwrap();
    let conn = redis::aio::ConnectionManager::new(client)
        .await
        .expect("relay");
    let state = replica(&pool, Arc::new(UsageState::new(Some(conn)))).await;
    a_to_b_to_c(&state, &w).await;
    relay.cut();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let auth = authenticated(&state, &w, "c").await;
    let refused = run_identity::resolve(&state, &auth, &HeaderMap::new(), &w.t)
        .await
        .expect_err("the floor cannot be read");
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        refused.message().starts_with("RUN_ADMISSION_UNAVAILABLE"),
        "{}",
        refused.message()
    );

    let answer = delegate(&state, &w, "c", "card-d", &[]).await;
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        answer.text()
    );
    assert!(
        answer.text().contains("RUN_ADMISSION_UNAVAILABLE"),
        "{}",
        answer.text()
    );
    // Nothing was sent on to D.
    assert_eq!(w.remote.received_requests().await.unwrap().len(), 2);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn authenticated(
    state: &SharedState,
    w: &World,
    agent: &str,
) -> brutor_gateway_core::models::auth::AuthContext {
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        format!("Bearer {}", w.key(agent)).parse().unwrap(),
    );
    let caller = brutor_gateway_core::routes::request::Caller::detached(
        Some("127.0.0.1".into()),
        axum::http::Method::POST,
        "/v1/proxy/a2a/outbound",
        state.pop.clone(),
    );
    let auth = brutor_gateway_core::services::auth::authenticate_request(
        &headers,
        &w.t,
        &state.db,
        &state.credential_verifiers,
        &caller,
        true,
    )
    .await
    .expect("the key authenticates");
    assert_eq!(
        run_identity::principal_ref(&auth).as_deref(),
        Some(format!("agent:{agent}").as_str())
    );
    auth
}
