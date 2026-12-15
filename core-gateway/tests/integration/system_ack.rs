// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Operator actions on the replicas' limit state, acknowledged per replica.
//!
//! The System console's reset, release and Redis recycle used to be heard
//! and logged ("mutation pending") while the console said they ran. Now
//! every live replica carries the action out and answers on the
//! acknowledgement channel, and the control plane counts the live replicas
//! by the application names of their listener connections.
//!
//! Two gateway replicas in one process (each its own state, its own Redis
//! connection and its own listener), on the test database and the REAL test
//! Redis; the control plane's side is played as it plays it: count the
//! names in `pg_stat_activity`, LISTEN on the acknowledgement channel,
//! NOTIFY the action, collect until every replica answered or the deadline.

use std::collections::BTreeSet;
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio_util::sync::CancellationToken;

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::system_notify::SystemNotifyListener;

const ACK: &str = "brutor:system:ack";
const RESET: &str = "brutor:counters:reset";
const RECYCLE: &str = "brutor:redis:recycle";

fn database_url(pool: &PgPool) -> String {
    use sqlx::ConnectOptions;
    pool.connect_options().to_url_lossy().to_string()
}

async fn redis_conn() -> redis::aio::ConnectionManager {
    let client = redis::Client::open(crate::common::test_redis_url().as_str()).unwrap();
    redis::aio::ConnectionManager::new(client).await.unwrap()
}

async fn replica(pool: &PgPool) -> SharedState {
    let config = brutor_gateway_core::config::AppConfig::for_test(
        "postgresql://placeholder/replaced".to_string(),
    );
    std::sync::Arc::new(brutor_gateway_core::services::AppState::new(
        config,
        pool.clone(),
        Some(redis_conn().await),
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        brutor_gateway_core::services::telemetry::TelemetryState {
            prometheus_handle: None,
        },
    ))
}

/// The application names of the replicas whose listener is connected to
/// this test's database: what the control plane counts.
async fn live_names(pool: &PgPool) -> BTreeSet<String> {
    sqlx::query_scalar(
        "SELECT DISTINCT application_name FROM pg_stat_activity \
          WHERE datname = current_database() AND application_name LIKE 'brutor-core/%'",
    )
    .fetch_all(pool)
    .await
    .unwrap()
    .into_iter()
    .collect()
}

/// Start the listeners of `states` and wait until `expect` replicas are
/// live (listening, named).
async fn listening(pool: &PgPool, states: &[SharedState], expect: usize) -> CancellationToken {
    let shutdown = CancellationToken::new();
    for state in states {
        SystemNotifyListener {
            database_url: database_url(pool),
            state: state.clone(),
        }
        .spawn(shutdown.clone());
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while live_names(pool).await.len() < expect {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the replicas' listeners never showed under their names: {:?}",
            live_names(pool).await
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // LISTEN is issued right after the connection opens.
    tokio::time::sleep(Duration::from_millis(300)).await;
    shutdown
}

/// Publish `payload` on `channel` and collect the acknowledgements of its
/// correlation id until `expect` arrived or `deadline` passed.
async fn acknowledged(
    pool: &PgPool,
    channel: &str,
    payload: Value,
    expect: usize,
    deadline: Duration,
) -> Vec<Value> {
    let mut collector = PgListener::connect(&database_url(pool)).await.unwrap();
    collector.listen(ACK).await.unwrap();
    let correlation = payload["correlation_id"].clone();
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(channel)
        .bind(payload.to_string())
        .execute(pool)
        .await
        .unwrap();
    let until = tokio::time::Instant::now() + deadline;
    let mut acks = Vec::new();
    while acks.len() < expect {
        match tokio::time::timeout_at(until, collector.recv()).await {
            Ok(Ok(n)) => {
                let ack: Value = serde_json::from_str(n.payload()).unwrap();
                if ack["correlation_id"] == correlation {
                    acks.push(ack);
                }
            }
            _ => break,
        }
    }
    acks
}

fn cid() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

async fn set(keys: &[&str]) {
    let mut c = redis_conn().await;
    for k in keys {
        let _: () = redis::cmd("SET")
            .arg(k)
            .arg(5)
            .arg("EX")
            .arg(600)
            .query_async(&mut c)
            .await
            .unwrap();
    }
}

async fn exists(key: &str) -> bool {
    let mut c = redis_conn().await;
    redis::cmd("EXISTS")
        .arg(key)
        .query_async::<i64>(&mut c)
        .await
        .unwrap()
        == 1
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn every_replica_acknowledges_a_reset_and_the_shared_counters_drop_once(pool: PgPool) {
    let g = format!("g{}", cid());
    let other = format!("g{}", cid());
    let dropped = [
        format!("llm:g:{g}:rpm"),
        format!("llm:gm:{g}:m1:itpm"),
        format!("g:{g}:s:srv:t:tool"),
        format!("brutor:mcp:q:d:g:{g}:20000"),
    ];
    let kept = [
        format!("llm:g:{other}:rpm"),
        format!("brutor:mcp:cd:g:{g}"),
        format!("brutor:llm_slot:llm:g:{g}"),
    ];
    let all: Vec<&str> = dropped.iter().chain(&kept).map(String::as_str).collect();
    set(&all).await;

    let states = vec![replica(&pool).await, replica(&pool).await];
    let shutdown = listening(&pool, &states, 2).await;
    let names = live_names(&pool).await;
    assert_eq!(names.len(), 2, "{names:?}");

    let c = cid();
    let acks = acknowledged(
        &pool,
        RESET,
        json!({"correlation_id": c, "tenant_id": "t1", "scope": "group", "id": g}),
        2,
        Duration::from_secs(5),
    )
    .await;
    shutdown.cancel();
    assert_eq!(acks.len(), 2, "both replicas answered: {acks:?}");
    let answered: BTreeSet<String> = acks
        .iter()
        .map(|a| format!("brutor-core/{}", a["instance_id"].as_str().unwrap()))
        .collect();
    assert_eq!(
        answered, names,
        "each live replica, by the name it is counted by"
    );
    assert!(
        acks.iter()
            .all(|a| a["action"] == "counters_reset" && a["applied"] == true)
    );
    let mut outcomes: Vec<&str> = acks
        .iter()
        .map(|a| a["shared"]["outcome"].as_str().unwrap())
        .collect();
    outcomes.sort();
    assert_eq!(
        outcomes,
        ["already_applied", "applied"],
        "the shared counters are reset once: {acks:?}"
    );
    assert!(acks.iter().all(|a| a["shared"]["removed"] == 4), "{acks:?}");
    for k in &dropped {
        assert!(!exists(k).await, "{k} is reset");
    }
    for k in &kept {
        assert!(exists(k).await, "{k} is not a counter of the reset");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_release_ends_the_cooldowns_and_the_routers_own(pool: PgPool) {
    let m = format!("m{}", cid());
    let keys = [
        format!("brutor:mcp:cd:llm:t:t1:m:{m}"),
        format!("brutor:mcp:cd:llm:gm:g1:{m}"),
        format!("brutor:cooldown:{m}"),
        format!("cooldown:{m}"),
    ];
    let counter = format!("llm:gm:g1:{m}:rpm");
    let mut all: Vec<&str> = keys.iter().map(String::as_str).collect();
    all.push(&counter);
    set(&all).await;
    let states = vec![replica(&pool).await, replica(&pool).await];
    states[0]
        .router_state
        .set_cooldown(&m, Duration::from_secs(600), 429, "test");
    assert!(states[0].router_state.is_cooled_down(&m));
    let shutdown = listening(&pool, &states, 2).await;

    let acks = acknowledged(
        &pool,
        RESET,
        json!({"correlation_id": cid(), "tenant_id": "t1", "scope": "model", "id": m,
               "release_cooldown": true}),
        2,
        Duration::from_secs(5),
    )
    .await;
    shutdown.cancel();
    assert_eq!(acks.len(), 2, "{acks:?}");
    assert!(
        acks.iter()
            .all(|a| a["action"] == "cooldown_release" && a["applied"] == true)
    );
    for k in &keys {
        assert!(!exists(k).await, "{k} released");
    }
    assert!(exists(&counter).await, "a release is not a reset");
    assert!(
        !states[0].router_state.is_cooled_down(&m),
        "the router's own cooldown on the replica that held it"
    );
}

/// A replica that is live but does not answer: counted, and missing from
/// the answers. What the control plane reports as a partial count.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_lost_replica_is_counted_and_does_not_answer(pool: PgPool) {
    use sqlx::Connection;
    let states = vec![replica(&pool).await, replica(&pool).await];
    // The third replica: its listener connection is open (it is live), and
    // it is wedged (it answers nothing).
    let lost_id = cid();
    let mut lost = sqlx::postgres::PgConnection::connect_with(
        &pool
            .connect_options()
            .as_ref()
            .clone()
            .application_name(&format!("brutor-core/{lost_id}")),
    )
    .await
    .unwrap();
    let _ = lost.ping().await;
    let shutdown = listening(&pool, &states, 3).await;
    let names = live_names(&pool).await;
    assert_eq!(names.len(), 3, "{names:?}");

    let acks = acknowledged(
        &pool,
        RESET,
        json!({"correlation_id": cid(), "tenant_id": "t1", "scope": "group", "id": "g-lost"}),
        3,
        // The deadline passes in full (one replica never answers), and the
        // two live ones answer within it: as long as the other cases' (a
        // second and a half was shorter than two replicas' answers take on a
        // loaded machine).
        Duration::from_secs(5),
    )
    .await;
    shutdown.cancel();
    assert_eq!(
        acks.len(),
        2,
        "the deadline passes with two answers: {acks:?}"
    );
    let answered: BTreeSet<String> = acks
        .iter()
        .map(|a| format!("brutor-core/{}", a["instance_id"].as_str().unwrap()))
        .collect();
    let silent: Vec<&String> = names.difference(&answered).collect();
    assert_eq!(silent, [&format!("brutor-core/{lost_id}")]);
    drop(lost);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_recycle_reopens_every_replicas_connection(pool: PgPool) {
    let states = vec![replica(&pool).await, replica(&pool).await];
    let shutdown = listening(&pool, &states, 2).await;
    let acks = acknowledged(
        &pool,
        RECYCLE,
        json!({"correlation_id": cid()}),
        2,
        Duration::from_secs(10),
    )
    .await;
    shutdown.cancel();
    assert_eq!(acks.len(), 2, "{acks:?}");
    for a in &acks {
        assert_eq!(a["action"], "redis_recycle");
        assert_eq!(a["applied"], true, "{a}");
        assert_ne!(
            a["recycle"]["previous_client_id"], a["recycle"]["client_id"],
            "a new connection on the server: {a}"
        );
    }
    // The replicas' limits work on the new connections.
    for s in &states {
        assert!(s.usage_state.probe_store().await);
        s.usage_state
            .seed_key_if_absent(&format!("recycled:{}", cid()), 1, 60)
            .await
            .unwrap();
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_action_that_cannot_be_carried_out_is_answered_not_applied(pool: PgPool) {
    let states = vec![replica(&pool).await];
    let shutdown = listening(&pool, &states, 1).await;
    for payload in [
        json!({"correlation_id": cid(), "tenant_id": "t1", "scope": "user", "id": "u1"}),
        json!({"correlation_id": cid(), "tenant_id": "t1", "scope": "group", "id": "g1",
               "limit_types": ["llm_concurrent"]}),
    ] {
        let acks = acknowledged(&pool, RESET, payload.clone(), 1, Duration::from_secs(5)).await;
        assert_eq!(acks.len(), 1, "{payload}");
        assert_eq!(acks[0]["applied"], false, "{}", acks[0]);
        assert!(acks[0]["error"].as_str().is_some(), "{}", acks[0]);
    }
    shutdown.cancel();
}
