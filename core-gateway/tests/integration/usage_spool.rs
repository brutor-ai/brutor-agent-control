// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! usage_logs rows the database cannot take are spooled durably and
//! written back, never held in an unbounded queue or dropped.
//!
//! The spool lists are this run's own (`common::test_redis_namespace`): a
//! replayer in another test process, or another worktree's suite on the same
//! Redis, must not take this test's rows.

use std::time::{Duration, Instant};

use brutor_gateway_core::models::db::UsageLogInsert;
use brutor_gateway_core::services::background_writer::BackgroundWriter;
use brutor_gateway_core::services::cache::usage_state::store::StoreConn;
use brutor_gateway_core::services::spool_claim::SpoolWorker;
use brutor_gateway_core::services::usage_spool::{
    self, DeadEntry, DeadLetterPolicy, Retry, SpoolError, SpoolKeys,
};
use redis::AsyncCommands;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::common;

const T: &str = "t-usage-spool";

/// The tests here clear this run's spool lists on start, and any writer's
/// replayer of this run takes rows from them. `.config/nextest.toml` serialises
/// them across processes; this lock does it under `cargo test` (one process).
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn redis() -> StoreConn {
    let client = redis::Client::open(common::test_redis_url().as_str()).unwrap();
    StoreConn::standalone(redis::aio::ConnectionManager::new(client).await.unwrap())
}

/// This run's spool lists, and a writer that uses them.
fn keys() -> SpoolKeys {
    SpoolKeys::namespaced(&common::test_redis_namespace())
}

fn spool_writer(r: &StoreConn) -> BackgroundWriter {
    BackgroundWriter::new()
        .with_shadow_redis(Some(r.clone()))
        .with_spool_namespace(&common::test_redis_namespace())
}

fn row(request_id: &str, resource_id: Option<&str>) -> UsageLogInsert {
    UsageLogInsert {
        tenant_id: T.into(),
        user_id: None,
        group_id: None,
        ancestry_path: None,
        group_name: None,
        resource_type: "llm".into(),
        resource_id: resource_id.map(String::from),
        resource_name: None,
        prompt_tokens: Some(10),
        completion_tokens: Some(5),
        total_tokens: Some(15),
        model_name: None,
        provider: None,
        mcp_tool_name: None,
        mcp_call_count: None,
        mcp_execution_time_ms: None,
        mcp_data_size_bytes: None,
        estimated_cost: Some(0.01),
        currency: None,
        prompt_cost: None,
        completion_cost: None,
        request_id: request_id.into(),
        status_code: Some(200),
        response_time_ms: None,
        http_method: None,
        endpoint: None,
        client_ip: None,
        user_agent: None,
        is_inherited: false,
        inherited_from_group_id: None,
        created_at: crate::common::db_now(),
    }
}

async fn written(pool: &PgPool, request_id: &str) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM usage_logs WHERE request_id = $1")
        .bind(request_id)
        .fetch_one(pool)
        .await
        .unwrap()
        == 1
}

async fn until(what: &str, secs: u64, mut ok: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !ok().await {
        assert!(Instant::now() < deadline, "{what} within {secs}s");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_row_the_database_cannot_take_is_spooled_and_replayed(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    common::seed_tenant(&pool, T).await;
    let mut r = redis().await;
    let _: () = r.del(&[keys().spool, keys().dead]).await.unwrap();

    // A database that is not taking writes: the writer's pool is closed.
    let connect = pool.connect_options();
    let down = PgPoolOptions::new().connect_lazy_with((*connect).clone());
    down.close().await;
    let writer = spool_writer(&r);
    writer.write_usage_log(down.clone(), row("req-spooled", Some("m1")));
    until("the row is spooled", 15, async || {
        let n: u64 = r.clone().llen(keys().spool).await.unwrap();
        n == 1
    })
    .await;
    assert_eq!(
        writer
            .stats()
            .total_spooled
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert!(!written(&pool, "req-spooled").await);
    // Stop this replica (its replayer would only push the row back).
    writer.drain(Duration::from_secs(10)).await;

    // A replica whose database works writes the spool back.
    let live = spool_writer(&r);
    live.write_usage_log(pool.clone(), row("req-live", Some("m1")));
    until("the spooled row is written back", 30, async || {
        written(&pool, "req-spooled").await
    })
    .await;
    assert!(written(&pool, "req-live").await);
    let left: u64 = r.llen(keys().spool).await.unwrap();
    assert_eq!(left, 0, "the spool is empty after replay");
    live.drain(Duration::from_secs(10)).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_row_the_database_refuses_is_dead_lettered_not_lost(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    common::seed_tenant(&pool, T).await;
    let mut r = redis().await;
    let _: () = r.del(&[keys().spool, keys().dead]).await.unwrap();
    let writer = spool_writer(&r);

    // `resource_id` is NOT NULL: the database refuses this row. Its
    // batch-mate is fine and must still be written.
    writer.write_usage_log(pool.clone(), row("req-good", Some("m1")));
    writer.write_usage_log(pool.clone(), row("req-bad", None));
    writer.drain(Duration::from_secs(15)).await;

    assert!(written(&pool, "req-good").await, "the good row is written");
    let dead: Vec<String> = r.lrange(keys().dead, 0, -1).await.unwrap();
    assert_eq!(dead.len(), 1, "{dead:?}");
    let entry: DeadEntry = serde_json::from_str(&dead[0]).unwrap();
    assert_eq!(entry.row["request_id"], "req-bad");
    assert_eq!(entry.attempts, 1);
    assert!(entry.error.contains("resource_id"), "{}", entry.error);
    assert!(
        entry.next_attempt_at > entry.first_failed_at,
        "not retried at once"
    );
    let spooled: u64 = r.llen(keys().spool).await.unwrap();
    assert_eq!(spooled, 0, "a refused row is not replayed forever");
}

/// The overflow path never spawns per row (the old shape grew without
/// bound under a stall).
#[test]
fn a_full_usage_channel_never_spawns_a_task_per_row() {
    let src = std::fs::read_to_string(
        crate::common::community_root().join("src/services/background_writer.rs"),
    )
    .unwrap();
    let start = src.find("pub fn write_usage_log").unwrap();
    let body = &src[start..start + src[start..].find("\n    }\n").unwrap()];
    assert!(
        !body.contains("tokio::spawn"),
        "write_usage_log spawns:\n{body}"
    );
}

// ---------------------------------------------------------------------------
// The bound, the gate and the dead list
// ---------------------------------------------------------------------------

/// A database that can go down and come back: a TCP relay in front of the
/// test server. Down, it cuts every relayed connection and refuses new ones
/// (what the gateway sees when Postgres stops: I/O errors, then connect
/// failures); up, it relays again.
struct Outage {
    up: std::sync::Arc<std::sync::atomic::AtomicBool>,
    cut: tokio::sync::watch::Sender<u64>,
    port: u16,
}

impl Outage {
    async fn start(target: std::net::SocketAddr) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let up = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (cut, _) = tokio::sync::watch::channel(0u64);
        let (up2, cut2) = (up.clone(), cut.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else {
                    return;
                };
                if !up2.load(std::sync::atomic::Ordering::Acquire) {
                    drop(inbound);
                    continue;
                }
                let mut stop = cut2.subscribe();
                tokio::spawn(async move {
                    let Ok(mut outbound) = tokio::net::TcpStream::connect(target).await else {
                        return;
                    };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                        _ = stop.changed() => {}
                    }
                });
            }
        });
        Self { up, cut, port }
    }

    fn down(&self) {
        self.up.store(false, std::sync::atomic::Ordering::Release);
        self.cut.send_modify(|n| *n += 1);
    }

    fn up(&self) {
        self.up.store(true, std::sync::atomic::Ordering::Release);
    }
}

/// The test server's address, and a pool to it through `outage`.
async fn through(pool: &PgPool) -> (Outage, PgPool) {
    let opts = (*pool.connect_options()).clone();
    let host = opts.get_host().to_string();
    let host = if host == "localhost" {
        "127.0.0.1".to_string()
    } else {
        host
    };
    let target: std::net::SocketAddr = format!("{host}:{}", opts.get_port()).parse().unwrap();
    let outage = Outage::start(target).await;
    let relayed = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(1))
        .connect_lazy_with(opts.host("127.0.0.1").port(outage.port));
    (outage, relayed)
}

fn bounded_writer(r: &StoreConn, max: u64) -> BackgroundWriter {
    spool_writer(r).with_spool_limits(max, DeadLetterPolicy::default())
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_push_past_the_bound_is_refused_whole_and_nothing_is_evicted(_pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let mut r = redis().await;
    let k = keys();
    let _: () = r.del(&k.spool).await.unwrap();
    usage_spool::push(&mut r, &k.spool, &["a", "b"], 3)
        .await
        .unwrap();
    let refused = usage_spool::push(&mut r, &k.spool, &["c", "d"], 3).await;
    assert_eq!(
        refused,
        Err(SpoolError::Full {
            len: 2,
            adding: 2,
            max: 3
        })
    );
    let held: Vec<String> = r.lrange(&k.spool, 0, -1).await.unwrap();
    assert_eq!(
        held,
        vec!["\"a\"", "\"b\""],
        "nothing evicted, nothing half-pushed"
    );
    usage_spool::push(&mut r, &k.spool, &["c"], 3)
        .await
        .unwrap();
    // Items just claimed go back whatever the bound.
    let w = SpoolWorker::new(std::sync::Arc::new(k.clone()), Duration::from_secs(30));
    let claim = w.claim(&mut r, &k.spool, 2).await.unwrap();
    let taken = claim.items().to_vec();
    usage_spool::push(&mut r, &k.spool, &["x", "y"], 3)
        .await
        .unwrap();
    claim.settle(&mut r, &k.spool, &taken).await.unwrap();
    assert_eq!(usage_spool::len(&mut r, &k.spool).await.unwrap(), 5);
    let _: () = r.del(&k.workers).await.unwrap();
    // Independent rows fill the list to its bound; the rest stay the caller's.
    let _: () = r.del(&k.spool).await.unwrap();
    usage_spool::push(&mut r, &k.spool, &["a"], 3)
        .await
        .unwrap();
    let pushed = usage_spool::push_up_to(&mut r, &k.spool, &["b", "c", "d"], 3)
        .await
        .unwrap();
    assert_eq!(pushed, 2);
    let held: Vec<String> = r.lrange(&k.spool, 0, -1).await.unwrap();
    assert_eq!(
        held,
        vec!["\"a\"", "\"b\"", "\"c\""],
        "the first ones, in order"
    );
    assert_eq!(
        usage_spool::push_up_to(&mut r, &k.spool, &["e"], 3)
            .await
            .unwrap(),
        0
    );
    // A large push goes in chunks, atomically.
    let _: () = r.del(&k.spool).await.unwrap();
    let many: Vec<u32> = (0..2500).collect();
    usage_spool::push(&mut r, &k.spool, &many, 2500)
        .await
        .unwrap();
    assert_eq!(usage_spool::len(&mut r, &k.spool).await.unwrap(), 2500);
    let _: () = r.del(&k.spool).await.unwrap();
}

/// The database goes down for longer than the spool holds: no row is
/// dropped. The spool fills to its bound and stops; the rows past it are
/// held, and the gate refuses new governed calls. The database comes back:
/// every row lands, the spool empties and the gate opens.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_outage_past_the_spool_bound_holds_rows_and_refuses_calls_until_every_row_lands(
    pool: PgPool,
) {
    let _serial = SERIAL.lock().await;
    common::seed_tenant(&pool, T).await;
    let mut r = redis().await;
    let k = keys();
    let _: () = r.del(&[&k.spool, &k.dead]).await.unwrap();
    let (outage, relayed) = through(&pool).await;
    outage.down();

    let writer = bounded_writer(&r, 5);
    for i in 0..8 {
        writer.write_usage_log(relayed.clone(), row(&format!("req-outage-{i}"), Some("m1")));
    }
    until("the spool is full and the gate closed", 30, async || {
        let n: u64 = r.clone().llen(&k.spool).await.unwrap();
        n == 5 && writer.usage_gate().is_refusing()
    })
    .await;
    let stats = writer.stats();
    let lost = |s: &std::sync::atomic::AtomicU64| s.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(lost(&stats.total_failed), 0, "nothing lost");
    assert_eq!(lost(&stats.total_dropped), 0, "nothing dropped");
    assert_eq!(writer.usage_losses().pending(), 0);
    assert_eq!(lost(&stats.total_spooled), 5);
    // Still bounded a while later: the held rows wait, they do not grow it.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(usage_spool::len(&mut r, &k.spool).await.unwrap(), 5);
    assert!(writer.usage_gate().is_refusing());

    outage.up();
    until("every row lands", 60, async || {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM usage_logs WHERE request_id LIKE 'req-outage-%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        n == 8
    })
    .await;
    until("the gate opens and the spool empties", 30, async || {
        let n: u64 = r.clone().llen(&k.spool).await.unwrap();
        n == 0 && !writer.usage_gate().is_refusing()
    })
    .await;
    let dupes: i64 = sqlx::query_scalar(
        "SELECT count(*) - count(DISTINCT request_id) FROM usage_logs WHERE request_id LIKE 'req-outage-%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(dupes, 0, "each row once");
    writer.drain(Duration::from_secs(10)).await;
    assert_eq!(lost(&stats.total_failed), 0);
}

/// While the gate is closed a governed call is refused before anything runs;
/// a probe is not; the call is admitted again once the gate opens.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_closed_usage_gate_refuses_governed_calls_with_a_coded_503(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    use tower::{Layer, ServiceExt};
    let state = common::build_test_state(pool);
    let reached = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let svc = {
        let reached = reached.clone();
        brutor_gateway_core::services::audit_admission::AuditAdmissionLayer::new(state.clone())
            .layer(tower::service_fn(
                move |_req: axum::http::Request<axum::body::Body>| {
                    reached.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async {
                        Ok::<_, std::convert::Infallible>(axum::response::Response::new(
                            axum::body::Body::from("ok"),
                        ))
                    }
                },
            ))
    };
    let call = |path: &str| {
        axum::http::Request::builder()
            .method("POST")
            .uri(path)
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let gate = state.background_writer.usage_gate().clone();
    gate.report("test", 3);
    let r = svc
        .clone()
        .oneshot(call("/v1/chat/completions"))
        .await
        .unwrap();
    assert_eq!(r.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.headers().get("retry-after").unwrap(), "5");
    let b = axum::body::to_bytes(r.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["error"]["code"], "usage_unavailable", "{v}");
    assert_eq!(
        reached.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nothing ran"
    );
    assert_eq!(gate.refused(), 1);
    let probe = svc.clone().oneshot(call("/health")).await.unwrap();
    assert_eq!(
        probe.status(),
        axum::http::StatusCode::OK,
        "probes are not governed"
    );
    gate.report("test", 0);
    let r = svc
        .clone()
        .oneshot(call("/v1/chat/completions"))
        .await
        .unwrap();
    assert_eq!(r.status(), axum::http::StatusCode::OK);
}

fn entry(request_id: &str, attempts: u32, first_failed_secs_ago: i64) -> DeadEntry {
    let now = crate::common::db_now();
    DeadEntry {
        row: serde_json::to_value(row(request_id, Some("m1"))).unwrap(),
        error: "violates check constraint".into(),
        attempts,
        first_failed_at: now - brutor_time::SignedDuration::from_secs(first_failed_secs_ago),
        next_attempt_at: now - brutor_time::SignedDuration::from_secs(1),
    }
}

/// A consumer of this run's dead list.
fn dead_worker(k: &SpoolKeys) -> SpoolWorker {
    SpoolWorker::new(std::sync::Arc::new(k.clone()), Duration::from_secs(30))
}

fn quick() -> DeadLetterPolicy {
    DeadLetterPolicy {
        ttl: Duration::from_secs(3600),
        max_attempts: 3,
        first_backoff: Duration::ZERO,
        max_backoff: Duration::ZERO,
    }
}

async fn dead_entries(r: &mut StoreConn) -> Vec<DeadEntry> {
    let raw: Vec<String> = r.lrange(keys().dead, 0, -1).await.unwrap();
    raw.iter()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect()
}

/// A row the database keeps refusing is retried until its policy runs out,
/// then recorded as terminal and raised in its tenant's Inbox; the dead
/// list drains.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_dead_list_retries_then_records_a_terminal_row_and_raises_the_inbox(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    common::seed_tenant(&pool, T).await;
    let mut r = redis().await;
    let k = keys();
    let _: () = r.del(&k.dead).await.unwrap();
    usage_spool::push(&mut r, &k.dead, &[entry("req-dead-1", 1, 10)], k.max_items)
        .await
        .unwrap();
    let tries = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let refuse = |_row: UsageLogInsert| {
        let tries = tries.clone();
        async move {
            tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Retry::Refused("still violates check constraint".into())
        }
    };
    let now = crate::common::db_now();
    let first = usage_spool::drain_dead(&mut r, &pool, &dead_worker(&k), &k, &quick(), now, refuse)
        .await
        .unwrap();
    assert_eq!(first.retry_later, 1, "{first:?}");
    let left = dead_entries(&mut r).await;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].attempts, 2);
    assert_eq!(left[0].error, "still violates check constraint");

    let second =
        usage_spool::drain_dead(&mut r, &pool, &dead_worker(&k), &k, &quick(), now, refuse)
            .await
            .unwrap();
    assert_eq!(second.terminal, 1, "{second:?}");
    assert_eq!(tries.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(
        dead_entries(&mut r).await.is_empty(),
        "the dead list drains"
    );

    let (tenant, request, attempts, error, kept): (
        Option<String>,
        Option<String>,
        i32,
        String,
        serde_json::Value,
    ) = sqlx::query_as(
        "SELECT tenant_id, request_id, attempts, error, usage_row FROM usage_log_dead_letters",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(tenant.as_deref(), Some(T));
    assert_eq!(request.as_deref(), Some("req-dead-1"));
    assert_eq!(attempts, 3);
    assert_eq!(error, "still violates check constraint");
    assert_eq!(kept["prompt_tokens"], 10, "the row as it was");
    let (category, severity, evidence): (String, String, serde_json::Value) = sqlx::query_as(
        "SELECT category, severity, evidence FROM assurance_inbox_items \
         WHERE tenant_id = $1 AND fingerprint = 'capture_gap:usage_dead_letter'",
    )
    .bind(T)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (category.as_str(), severity.as_str()),
        ("capture_gap", "critical")
    );
    assert_eq!(evidence["usage_dead_letters"], 1);
    assert_eq!(evidence["table"], "usage_log_dead_letters");
}

/// A row past its TTL is recorded without another try; one the database
/// takes on a retry is written; one not yet due waits; while the database
/// is down nothing is spent.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_dead_list_honours_ttl_due_time_and_outages(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    common::seed_tenant(&pool, T).await;
    let mut r = redis().await;
    let k = keys();
    let _: () = r.del(&k.dead).await.unwrap();
    let mut not_due = entry("req-later", 1, 5);
    not_due.next_attempt_at = crate::common::db_now() + brutor_time::SignedDuration::from_hours(1);
    usage_spool::push(
        &mut r,
        &k.dead,
        &[
            entry("req-expired", 1, 7200),
            not_due.clone(),
            entry("req-retried", 1, 5),
        ],
        k.max_items,
    )
    .await
    .unwrap();
    let pool2 = pool.clone();
    let insert = move |row: UsageLogInsert| {
        let pool = pool2.clone();
        async move {
            assert_ne!(
                row.request_id, "req-expired",
                "an expired row is not retried"
            );
            assert_ne!(row.request_id, "req-later", "a row not due is not retried");
            Retry::of(
                sqlx::query("INSERT INTO usage_logs (tenant_id, resource_type, resource_id, request_id, is_inherited, created_at) VALUES ($1, 'llm', 'm1', $2, false, now())")
                    .bind(&row.tenant_id)
                    .bind(&row.request_id)
                    .execute(&pool)
                    .await
                    .map(|_| ()),
            )
        }
    };
    let report = usage_spool::drain_dead(
        &mut r,
        &pool,
        &dead_worker(&k),
        &k,
        &quick(),
        crate::common::db_now(),
        insert,
    )
    .await
    .unwrap();
    assert_eq!(
        (report.terminal, report.written, report.not_due),
        (1, 1, 1),
        "{report:?}"
    );
    assert!(written(&pool, "req-retried").await);
    let left = dead_entries(&mut r).await;
    assert_eq!(
        left,
        vec![not_due.clone()],
        "only the row not yet due is left"
    );

    // The database is down: the entry goes back as it was, no try spent.
    let _: () = r.del(&k.dead).await.unwrap();
    let due = entry("req-down", 1, 5);
    usage_spool::push(
        &mut r,
        &k.dead,
        &[due.clone(), entry("req-down-2", 1, 5)],
        k.max_items,
    )
    .await
    .unwrap();
    let down = |_row: UsageLogInsert| async { Retry::Unavailable("connection refused".into()) };
    let report = usage_spool::drain_dead(
        &mut r,
        &pool,
        &dead_worker(&k),
        &k,
        &quick(),
        crate::common::db_now(),
        down,
    )
    .await
    .unwrap();
    assert!(report.database_down);
    assert_eq!(report.terminal, 0);
    let left = dead_entries(&mut r).await;
    assert_eq!(left.len(), 2);
    assert!(
        left.iter().all(|e| e.attempts == 1),
        "no try spent: {left:?}"
    );
    let _: () = r.del(&k.dead).await.unwrap();
}

/// A list past 80 % raises a system alert, and a full one a critical alert.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_filling_spool_is_sampled_and_raised(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let mut r = redis().await;
    let k = keys().with_max_items(10);
    let _: () = r.del(&[&k.spool, &k.dead]).await.unwrap();
    let eight: Vec<u32> = (0..8).collect();
    usage_spool::push(&mut r, &k.spool, &eight, 10)
        .await
        .unwrap();
    let sampled = usage_spool::sample(&mut r, &pool, &k).await;
    assert!(sampled.contains(&("usage_logs", 8)), "{sampled:?}");
    let (severity,): (String,) = sqlx::query_as(
        "SELECT severity FROM system_alerts WHERE source = 'monitor.spool.usage_logs'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(severity, "high");
    usage_spool::push(&mut r, &k.spool, &[8u32, 9], 10)
        .await
        .unwrap();
    usage_spool::sample(&mut r, &pool, &k).await;
    let (severity,): (String,) = sqlx::query_as(
        "SELECT severity FROM system_alerts WHERE source = 'monitor.spool.usage_logs' AND status = 'active'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(severity, "critical");
    let _: () = r.del(&[&k.spool, &k.dead]).await.unwrap();
}

// ---------------------------------------------------------------------------
// A replayer killed mid-batch loses nothing, and what replays twice is
// written once
// ---------------------------------------------------------------------------

/// A writer that consumes this run's spool with a short claim lease, so a
/// killed one's batch is reaped within the test.
fn leased_writer(r: &StoreConn) -> BackgroundWriter {
    spool_writer(r).with_spool_lease(Duration::from_secs(1))
}

/// Statements of this database waiting on a lock whose text starts as
/// `prefix`.
pub(crate) async fn waiting_on_lock(pool: &PgPool, prefix: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
         AND wait_event_type = 'Lock' AND query ILIKE $1",
    )
    .bind(format!("%{prefix}%"))
    .fetch_one(pool)
    .await
    .unwrap()
}

/// End the backends of statements waiting on a lock whose text starts as
/// `prefix`: what was sent never commits, as when a process dies before its
/// write reaches the database.
pub(crate) async fn terminate_waiting(pool: &PgPool, prefix: &str) {
    let _: Vec<(bool,)> = sqlx::query_as(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
         WHERE datname = current_database() AND wait_event_type = 'Lock' AND query ILIKE $1",
    )
    .bind(format!("%{prefix}%"))
    .fetch_all(pool)
    .await
    .unwrap();
}

async fn usage_rows_like(pool: &PgPool, pattern: &str) -> (i64, i64) {
    sqlx::query_as(
        "SELECT count(*), count(DISTINCT request_id) FROM usage_logs WHERE request_id LIKE $1",
    )
    .bind(pattern)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Was: the replayer took a batch off the spool with `LPOP` and held it in
/// memory until the database took it; a process killed in that moment lost
/// the whole batch. The batch now waits on the replayer's processing list:
/// the killed writer's lease runs out, another writer reaps the list and
/// writes every row, once, including the rows the killed one had written
/// without acknowledging them.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_usage_replayer_killed_mid_batch_loses_no_row_and_writes_each_once(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    common::seed_tenant(&pool, T).await;
    let mut r = redis().await;
    let k = keys();
    let _: () = r.del(&[&k.spool, &k.dead, &k.workers]).await.unwrap();
    const N: usize = 120;
    let rows: Vec<UsageLogInsert> = (0..N)
        .map(|i| row(&format!("req-kill-{i:03}"), Some("m1")))
        .collect();
    usage_spool::push(&mut r, &k.spool, &rows, k.max_items)
        .await
        .unwrap();

    // The database holds the replayer's insert: a lock it waits behind.
    let mut lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE usage_logs IN EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let killed = leased_writer(&r);
    killed.start_for_test(&pool);
    until("the replayer is mid-batch", 30, async || {
        waiting_on_lock(&pool, "INSERT INTO usage_logs").await > 0
    })
    .await;
    let left: u64 = r.llen(&k.spool).await.unwrap();
    assert_eq!(left, 0, "the whole spool was taken in one batch");

    // Killed: no drain, no release, and its insert never commits.
    killed.kill_for_test();
    terminate_waiting(&pool, "INSERT INTO usage_logs").await;
    lock.rollback().await.unwrap();
    // Some rows of the batch were written before the process died, their
    // acknowledgement never sent.
    for row in rows.iter().take(40) {
        sqlx::query(
            "INSERT INTO usage_logs (tenant_id, resource_type, resource_id, request_id, \
             is_inherited, created_at) VALUES ($1, 'llm', 'm1', $2, false, now())",
        )
        .bind(&row.tenant_id)
        .bind(&row.request_id)
        .execute(&pool)
        .await
        .unwrap();
    }
    assert_eq!(usage_rows_like(&pool, "req-kill-%").await, (40, 40));

    // Another writer reaps the killed one's batch once its lease runs out.
    let survivor = leased_writer(&r);
    survivor.start_for_test(&pool);
    until("every row of the killed batch lands", 40, async || {
        usage_rows_like(&pool, "req-kill-%").await.0 == N as i64
    })
    .await;
    // Nothing more arrives: each row once.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        usage_rows_like(&pool, "req-kill-%").await,
        (N as i64, N as i64),
        "every row exactly once"
    );
    let left: u64 = r.llen(&k.spool).await.unwrap();
    assert_eq!(left, 0, "the spool is empty");
    survivor.drain(Duration::from_secs(10)).await;
    let claimed: Vec<String> = r.keys(format!("{}:processing:*", k.spool)).await.unwrap();
    assert!(claimed.is_empty(), "no batch is left claimed: {claimed:?}");
    let workers: u64 = r.zcard(&k.workers).await.unwrap();
    assert_eq!(
        workers, 0,
        "the killed worker was reaped, the survivor released"
    );
}

/// One dead-list pass, through a helper, so the crash test reads the same
/// whichever consumer identity the pass takes.
async fn drain<F, Fut>(
    r: &mut StoreConn,
    pool: &PgPool,
    worker: &SpoolWorker,
    k: &SpoolKeys,
    insert: F,
) -> Result<usage_spool::DrainReport, String>
where
    F: Fn(UsageLogInsert) -> Fut,
    Fut: std::future::Future<Output = Retry>,
{
    usage_spool::drain_dead(
        r,
        pool,
        worker,
        k,
        &quick(),
        crate::common::db_now(),
        insert,
    )
    .await
}

/// Was: a dead-list pass took its batch with `LPOP` and put back only what
/// it got through; a process killed mid-pass lost the rest. The pass now
/// works on a claim: killed mid-pass, its batch is reaped and passed over
/// again, and every row is written once.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_dead_list_pass_killed_mid_batch_loses_no_entry(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    common::seed_tenant(&pool, T).await;
    let mut r = redis().await;
    let k = keys();
    let _: () = r.del(&[&k.dead, &k.workers]).await.unwrap();
    let entries: Vec<DeadEntry> = (0..10)
        .map(|i| entry(&format!("req-dead-kill-{i}"), 1, 5))
        .collect();
    usage_spool::push(&mut r, &k.dead, &entries, k.max_items)
        .await
        .unwrap();
    let insert_row = |pool: PgPool| {
        move |row: UsageLogInsert| {
            let pool = pool.clone();
            async move {
                Retry::of(
                    sqlx::query(
                        "INSERT INTO usage_logs (tenant_id, resource_type, resource_id, \
                         request_id, is_inherited, created_at) \
                         VALUES ($1, 'llm', 'm1', $2, false, now()) \
                         ON CONFLICT (request_id) DO NOTHING",
                    )
                    .bind(&row.tenant_id)
                    .bind(&row.request_id)
                    .execute(&pool)
                    .await
                    .map(|_| ()),
                )
            }
        }
    };

    // The pass writes four rows, then the process dies at the fifth.
    let killed = SpoolWorker::new(std::sync::Arc::new(k.clone()), Duration::from_millis(500));
    let done = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let first = insert_row(pool.clone());
    let dying = {
        let done = done.clone();
        move |row: UsageLogInsert| {
            let n = done.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let write = first(row);
            async move {
                if n >= 4 {
                    std::future::pending::<()>().await;
                }
                write.await
            }
        }
    };
    let pass = tokio::time::timeout(
        Duration::from_secs(2),
        drain(&mut r, &pool, &killed, &k, dying),
    )
    .await;
    assert!(pass.is_err(), "the pass was killed mid-batch");
    assert_eq!(usage_rows_like(&pool, "req-dead-kill-%").await.0, 4);

    // Another worker, once the killed one's lease ran out.
    let survivor = SpoolWorker::new(std::sync::Arc::new(k.clone()), Duration::from_secs(5));
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(
        survivor.reap(&mut r).await.unwrap(),
        10,
        "the whole claimed batch goes back, written or not"
    );
    let report = drain(&mut r, &pool, &survivor, &k, insert_row(pool.clone()))
        .await
        .unwrap();
    assert_eq!(report.written, 10, "{report:?}");
    assert_eq!(
        usage_rows_like(&pool, "req-dead-kill-%").await,
        (10, 10),
        "every row exactly once"
    );
    assert!(
        dead_entries(&mut r).await.is_empty(),
        "the dead list drains"
    );
}

/// The claim mechanics: a batch moves to the worker's processing list; a
/// worker's next claim returns what its last one left unacknowledged; a live
/// worker is never reaped, an expired one is, its batch back at the head of
/// the list in order; a clean stop releases at once.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_claim_is_held_until_acknowledged_and_reaped_only_when_its_lease_ran_out(_pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let mut r = redis().await;
    let k = keys();
    let _: () = r.del(&[&k.spool, &k.dead, &k.workers]).await.unwrap();
    let keys = std::sync::Arc::new(k.clone());
    usage_spool::push(&mut r, &k.spool, &["a", "b", "c", "d", "e"], k.max_items)
        .await
        .unwrap();
    let a = SpoolWorker::new(keys.clone(), Duration::from_millis(400));
    let b = SpoolWorker::new(keys.clone(), Duration::from_secs(30));

    let claim = a.claim(&mut r, &k.spool, 2).await.unwrap();
    assert_eq!(claim.items(), ["\"a\"", "\"b\""]);
    let held: Vec<String> = r.lrange(a.processing_key(&k.spool), 0, -1).await.unwrap();
    assert_eq!(held, ["\"a\"", "\"b\""], "on the processing list, not gone");
    assert_eq!(usage_spool::len(&mut r, &k.spool).await.unwrap(), 3);
    // Not acknowledged (its acknowledgement lost): the next claim returns it.
    drop(claim);
    let claim = a.claim(&mut r, &k.spool, 3).await.unwrap();
    assert_eq!(
        claim.items(),
        ["\"a\"", "\"b\"", "\"c\""],
        "leftovers first, in order"
    );
    // Live: b's reaper leaves it alone.
    a.heartbeat(&mut r).await.unwrap();
    assert_eq!(
        b.reap(&mut r).await.unwrap(),
        0,
        "a live worker is not reaped"
    );
    // a stops answering: once its lease runs out, b returns its batch to the
    // head of the list.
    std::mem::forget(claim);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(b.reap(&mut r).await.unwrap(), 3);
    let list: Vec<String> = r.lrange(&k.spool, 0, -1).await.unwrap();
    assert_eq!(
        list,
        ["\"a\"", "\"b\"", "\"c\"", "\"d\"", "\"e\""],
        "back at the head, in order"
    );
    let a_listed: Option<f64> = r.zscore(&k.workers, a.id()).await.unwrap();
    assert!(a_listed.is_none(), "the reaped worker is dropped");

    // Settled: the batch leaves the processing list and what still waits
    // goes back, re-encoded, in one step.
    let claim = b.claim(&mut r, &k.spool, 2).await.unwrap();
    claim
        .settle(&mut r, &k.spool, &["\"b2\"".to_string()])
        .await
        .unwrap();
    let held: u64 = r.llen(b.processing_key(&k.spool)).await.unwrap();
    assert_eq!(held, 0);
    let list: Vec<String> = r.lrange(&k.spool, 0, -1).await.unwrap();
    assert_eq!(list, ["\"c\"", "\"d\"", "\"e\"", "\"b2\""]);
    // Acknowledged: gone.
    let claim = b.claim(&mut r, &k.spool, 1).await.unwrap();
    claim.ack(&mut r).await.unwrap();
    assert_eq!(usage_spool::len(&mut r, &k.spool).await.unwrap(), 3);
    // A clean stop releases what is claimed at once, whatever the lease.
    let claim = b.claim(&mut r, &k.spool, 2).await.unwrap();
    std::mem::forget(claim);
    assert_eq!(b.release(&mut r).await.unwrap(), 2);
    assert_eq!(usage_spool::len(&mut r, &k.spool).await.unwrap(), 3);
    let workers: u64 = r.zcard(&k.workers).await.unwrap();
    assert_eq!(workers, 0);
    let _: () = r.del(&k.spool).await.unwrap();
}

/// A spooled item that no longer decodes leaves the processing list for the
/// dead list in one step; the rows beside it are claimed as usual.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_undecodable_spooled_row_is_diverted_to_the_dead_list_in_one_step(_pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let mut r = redis().await;
    let k = keys();
    let _: () = r.del(&[&k.spool, &k.dead, &k.workers]).await.unwrap();
    let good = row("req-decodes", Some("m1"));
    let _: () = r
        .rpush(
            &k.spool,
            vec![
                serde_json::to_string(&good).unwrap(),
                "{not a row".to_string(),
            ],
        )
        .await
        .unwrap();
    let w = SpoolWorker::new(std::sync::Arc::new(k.clone()), Duration::from_secs(30));
    let (claim, rows) = usage_spool::pop(&mut r, &w, &k, 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].request_id, "req-decodes");
    assert_eq!(
        claim.items().len(),
        1,
        "the undecodable item is no longer claimed"
    );
    let held: u64 = r.llen(w.processing_key(&k.spool)).await.unwrap();
    assert_eq!(held, 1);
    let dead = dead_entries(&mut r).await;
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].row, serde_json::json!("{not a row"));
    claim.ack(&mut r).await.unwrap();
    let held: u64 = r.llen(w.processing_key(&k.spool)).await.unwrap();
    assert_eq!(held, 0);
    let _: () = r.del(&[&k.dead, &k.workers]).await.unwrap();
}

/// Recording the same row as terminal twice (a pass killed after it recorded
/// and before it settled, passed over again) is one record and one Inbox
/// raise.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_terminal_record_is_written_once_per_row(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    common::seed_tenant(&pool, T).await;
    let e = entry("req-terminal-once", 8, 10);
    let first = usage_spool::record_terminal(&pool, &e).await.unwrap();
    let mut again = e.clone();
    again.attempts = 9;
    again.first_failed_at = crate::common::db_now();
    let second = usage_spool::record_terminal(&pool, &again).await.unwrap();
    let id = usage_spool::dead_letter_id(&e.row);
    assert_eq!(first, usage_spool::Recorded::New(id.clone()));
    assert_eq!(second, usage_spool::Recorded::Already(id.clone()));
    assert!(id.starts_with("udl-") && id.len() <= 64, "{id}");
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM usage_log_dead_letters WHERE request_id = $1")
            .bind("req-terminal-once")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 1);
}

/// The places in `src` that take items off a list without a claim: an
/// `LPOP`/`RPOP` family command outside the claim module's scripts.
fn unclaimed_takes(src: &str) -> Vec<String> {
    src.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .filter(|l| {
            let lower = l.to_ascii_lowercase();
            [
                ".lpop(", ".rpop(", ".blpop(", ".brpop(", ".lmpop(", "\"lpop\"", "\"rpop\"",
            ]
            .iter()
            .any(|p| lower.contains(p))
        })
        .map(str::to_string)
        .collect()
}

/// Guard: every spool consumer takes items through a claim. A bare pop is
/// the shape that lost a batch on a crash.
#[test]
fn spool_consumers_never_pop_without_a_claim() {
    let root = crate::common::community_root();
    for file in [
        "src/services/usage_spool.rs",
        "src/services/background_writer.rs",
        "src/services/audit_admission.rs",
    ] {
        let src = std::fs::read_to_string(root.join(file)).unwrap();
        let found = unclaimed_takes(&src);
        assert!(
            found.is_empty(),
            "{file} takes spool items without a claim: {found:?}"
        );
    }
    // The guard sees the shape it forbids.
    let plant =
        "    let raw: Option<Vec<String>> = redis\n        .lpop(&keys.dead, Some(count))\n";
    assert_eq!(
        unclaimed_takes(plant).len(),
        1,
        "the guard misses a bare LPOP"
    );
    assert!(unclaimed_takes("// .lpop( in a comment").is_empty());
}
