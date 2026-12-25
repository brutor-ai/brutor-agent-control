// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A governed call never succeeds without its evidence in the writer's
//! custody, and the writer never discards that evidence.
//!
//! * Admission: a governed call takes an audit slot before any upstream side
//!   effect. When the writer cannot make evidence durable (no database, no
//!   spool, no spill), or every slot is taken past the bound, the call is
//!   refused with 503 and `Retry-After` and the upstream never sees it.
//! * Custody: a row handed to the writer waits, in order, for Postgres, the
//!   Redis spool or the local WAL. It is never counted lost under the
//!   default policy (`fail_closed`).
//! * The chain verifier reports every missing sequence number, at the head,
//!   in the middle and at the tail of a chain, and tells a row the writer
//!   could not write apart from one a retention policy removed.
//!
//! Spools under this run's own Redis keys (`common::test_redis_namespace`),
//! on the database `TEST_REDIS_URL` names.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde_json::json;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use ulid::Ulid;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::models::db::ProxyLogInsert;
use brutor_gateway_core::services::audit_verify::{ChainVerdict, verify_chain};
use brutor_gateway_core::services::background_writer::BackgroundWriter;
use brutor_gateway_core::services::proxy_logger;

use crate::background_writer_chain::test_auth;
use crate::common;

/// Serialises the tests that share the audit spool's Redis keys and the
/// shadow Redis: these and `audit_watermark_hook`'s, which clear and fill the
/// same lists.
pub(crate) static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(crate) fn row(tenant: &str) -> ProxyLogInsert {
    proxy_logger::build_proxy_log(
        "llm",
        &test_auth(tenant),
        "POST",
        "/v1/proxy/llm/chat/completions",
        None,
        None,
        200,
        5.0,
        true,
        None,
        &format!("corr-{}", Ulid::new()),
    )
}

/// A pool whose database is "not taking writes": closed.
async fn down(pool: &PgPool) -> PgPool {
    let p = PgPoolOptions::new().connect_lazy_with((*pool.connect_options()).clone());
    p.close().await;
    p
}

pub(crate) async fn landed(pool: &PgPool, ids: &[String]) -> usize {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM proxy_logs WHERE id = ANY($1)")
        .bind(ids)
        .fetch_one(pool)
        .await
        .unwrap() as usize
}

pub(crate) async fn until(what: &str, secs: u64, mut ok: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !ok().await {
        assert!(Instant::now() < deadline, "{what} within {secs}s");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn openai_fixture() -> serde_json::Value {
    json!({
        "id": "chatcmpl-audit",
        "object": "chat.completion",
        "created": 1_700_000_000,
        "model": "test-gpt",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "ok"},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    })
}

/// A tenant with one chat model at `upstream` and a key that may use it.
async fn seed_llm(pool: &PgPool, tenant: &str, upstream: &str) -> String {
    common::seed_tenant(pool, tenant).await;
    common::seed_resource_group(pool, "g1", tenant).await;
    common::seed_llm_provider(pool, "p1", tenant, "openai").await;
    common::seed_llm_model_with_api_url(pool, "m1", tenant, "p1", "test-gpt", upstream).await;
    common::bind_llm_model_to_rg(pool, "m1", "g1").await;
    common::seed_api_key(pool, tenant, "g1", None, "k-audit").await
}

fn chat(key: &str, tenant: &str) -> axum::http::Request<axum::body::Body> {
    // A prompt of its own per call: a composition with a response cache
    // would answer a repeated one without the upstream.
    common::build_post_request(
        "/v1/proxy/llm/chat/completions",
        json!({"model_id": "m1", "messages": [{"role": "user", "content": format!("hi {}", Ulid::new())}]}),
        Some(key),
        Some(tenant),
    )
}

// ---------------------------------------------------------------------------
// Admission
// ---------------------------------------------------------------------------

/// Was: the writer could persist nothing (its database down, no spool, no
/// spill), the call went to the upstream and succeeded, and its audit row
/// was dropped.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_call_whose_evidence_cannot_be_made_durable_is_refused_before_the_upstream(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-audit-adm";
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(openai_fixture()))
        .mount(&upstream)
        .await;
    let key = seed_llm(&pool, t, &upstream.uri()).await;

    let gateway = common::edition_gateway(pool.clone());
    // The writer's database is down and it has neither the Redis spool nor a
    // local spill: nothing it is given can be made durable.
    let db_down = down(&pool).await;
    gateway
        .state
        .background_writer
        .write_proxy_log(db_down, row(t));
    tokio::time::sleep(Duration::from_millis(500)).await;

    let res = gateway.app.clone().oneshot(chat(&key, t)).await.unwrap();
    let status = res.status();
    let retry_after = res.headers().get("retry-after").cloned();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        status,
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert!(retry_after.is_some(), "a 503 here says when to come back");
    let seen = upstream.received_requests().await.unwrap_or_default();
    assert!(
        seen.is_empty(),
        "the upstream saw {} call(s) the gateway could not record",
        seen.len()
    );
}

// ---------------------------------------------------------------------------
// Custody
// ---------------------------------------------------------------------------

/// Was: with the database stalled and no Redis, the audit channel and its
/// overflow filled and every further row was counted in `audit_lost` and
/// dropped.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stalled_database_costs_no_audit_row(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-audit-stall";
    common::seed_tenant(&pool, t).await;
    // Hold every insert into proxy_logs until the lock goes.
    let mut lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE proxy_logs IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();

    let writer = BackgroundWriter::with_log_channel_capacity(1);
    let n = 10_100;
    let mut ids = Vec::with_capacity(n);
    for _ in 0..n {
        let l = row(t);
        ids.push(l.id.clone());
        writer.write_proxy_log(pool.clone(), l);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        writer.stats().audit_lost.load(Ordering::Relaxed),
        0,
        "rows were dropped while the database stalled"
    );

    lock.rollback().await.unwrap();
    until("every row lands", 120, async || {
        landed(&pool, &ids).await == n
    })
    .await;
    assert_eq!(writer.stats().audit_lost.load(Ordering::Relaxed), 0);
    writer.drain(Duration::from_secs(10)).await;
}

// ---------------------------------------------------------------------------
// The chain verifier reports every gap.
// ---------------------------------------------------------------------------

/// Write `n` rows through the writer; the chain they landed on and its
/// first sequence number.
async fn seed_chain(pool: &PgPool, tenant: &str, n: usize) -> (String, i64) {
    common::seed_tenant(pool, tenant).await;
    let writer = BackgroundWriter::new();
    for _ in 0..n {
        writer.write_proxy_log(pool.clone(), row(tenant));
    }
    writer.drain(Duration::from_secs(10)).await;
    for _ in 0..100 {
        let r: Option<(String, i64, i64)> = sqlx::query_as(
            "SELECT chain_id, min(chain_seq), count(*) FROM proxy_logs \
             WHERE tenant_id = $1 AND chain_id IS NOT NULL GROUP BY chain_id LIMIT 1",
        )
        .bind(tenant)
        .fetch_optional(pool)
        .await
        .unwrap();
        if let Some((c, min, count)) = r
            && count as usize >= n
        {
            return (c, min);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("chain never reached {n} rows");
}

async fn delete_seq(pool: &PgPool, chain: &str, seq: i64) {
    sqlx::query("DELETE FROM proxy_logs WHERE chain_id = $1 AND chain_seq = $2")
        .bind(chain)
        .bind(seq)
        .execute(pool)
        .await
        .unwrap();
}

/// Was: the walk started at the first row it found, so rows deleted from the
/// head of a chain left no trace in the report.
#[sqlx::test(migrations = "./tests/migrations")]
async fn rows_missing_at_the_head_of_a_chain_are_a_gap(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let (chain, first) = seed_chain(&pool, "t-audit-head", 4).await;
    delete_seq(&pool, &chain, first).await;
    let r = verify_chain(&pool, &chain, first, 100).await.unwrap();
    assert_eq!(r.verdict, ChainVerdict::Gap, "{r:?}");
    assert!(!r.gaps.is_empty(), "{r:?}");
}

/// Was: rows deleted after the last surviving row left no trace, even when a
/// signed checkpoint named a later sequence number.
#[sqlx::test(migrations = "./tests/migrations")]
async fn rows_missing_at_the_tail_of_a_chain_are_a_gap(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let (chain, first) = seed_chain(&pool, "t-audit-tail", 4).await;
    // The chain's extent, as its writer declared it: a checkpoint through
    // the last row (the test server may run without a signing key, so the
    // extent is written as the writer would).
    sqlx::query(
        "INSERT INTO audit_chain_checkpoints \
         (id, chain_id, seq_start, seq_end, head_hash, signature, public_key) \
         VALUES ($1, $2, $3, $4, 'h', 's', 'k')",
    )
    .bind(format!("ckpt-{}", Ulid::new()))
    .bind(&chain)
    .bind(first)
    .bind(first + 3)
    .execute(&pool)
    .await
    .unwrap();
    delete_seq(&pool, &chain, first + 3).await;
    let r = verify_chain(&pool, &chain, first, 100).await.unwrap();
    assert_eq!(r.verdict, ChainVerdict::Gap, "{r:?}");
}

/// Was: a row the database refused was declared `write_failed` and the
/// chain read `pruned`, the verdict of a retention policy, so lost evidence
/// was reported as policy.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_row_the_writer_could_not_write_is_a_gap_not_a_prune(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    // The writer's declaration is sealed with the audit key.
    super::audit_verify::audit_key();
    let t = "t-audit-unwritten";
    common::seed_tenant(&pool, t).await;
    let writer = BackgroundWriter::new();
    let mut ids = Vec::new();
    for i in 0..4 {
        let mut l = row(t);
        if i == 2 {
            // Longer than the column: the database refuses this one row.
            l.proxy_subtype = Some("x".repeat(200));
        } else {
            ids.push(l.id.clone());
        }
        writer.write_proxy_log(pool.clone(), l);
    }
    until("three rows land and the fourth is declared", 30, async || {
        let declared: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_chain_prunes WHERE tenant_id = $1 AND reason = 'write_failed'",
        )
        .bind(t)
        .fetch_one(&pool)
        .await
        .unwrap();
        landed(&pool, &ids).await == 3 && declared == 1
    })
    .await;
    writer.drain(Duration::from_secs(10)).await;
    let (chain, first): (String, i64) = sqlx::query_as(
        "SELECT chain_id, min(chain_seq) FROM proxy_logs WHERE id = ANY($1) GROUP BY chain_id",
    )
    .bind(&ids)
    .fetch_one(&pool)
    .await
    .unwrap();
    let r = verify_chain(&pool, &chain, first, 100).await.unwrap();
    assert_eq!(r.verdict, ChainVerdict::Gap, "{r:?}");
    assert!(
        r.undeclared_gaps.is_empty(),
        "declared, not undeclared: {r:?}"
    );
    assert_eq!(r.pruned_rows, 0, "no policy removed it: {r:?}");
}

// ---------------------------------------------------------------------------
// Fault injection: a TCP proxy in front of Postgres or Redis that can be
// taken down (connections refused and cut), paused (connections held, no
// bytes forwarded) and brought back.
// ---------------------------------------------------------------------------

pub(crate) struct FaultProxy {
    pub(crate) addr: std::net::SocketAddr,
    target: std::net::SocketAddr,
    paused: std::sync::Arc<tokio::sync::watch::Sender<bool>>,
    running: std::sync::Mutex<Option<tokio_util::sync::CancellationToken>>,
}

impl FaultProxy {
    pub(crate) async fn start(target: std::net::SocketAddr) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, _) = tokio::sync::watch::channel(false);
        let p = Self {
            addr,
            target,
            paused: std::sync::Arc::new(tx),
            running: std::sync::Mutex::new(None),
        };
        p.serve(listener);
        p
    }

    fn serve(&self, listener: tokio::net::TcpListener) {
        let token = tokio_util::sync::CancellationToken::new();
        *self.running.lock().unwrap() = Some(token.clone());
        let target = self.target;
        let paused = self.paused.clone();
        tokio::spawn(async move {
            loop {
                let (client, _) = tokio::select! {
                    _ = token.cancelled() => return,
                    c = listener.accept() => match c { Ok(c) => c, Err(_) => return },
                };
                let token = token.clone();
                let paused = paused.clone();
                tokio::spawn(async move {
                    let Ok(server) = tokio::net::TcpStream::connect(target).await else {
                        return;
                    };
                    let (cr, cw) = client.into_split();
                    let (sr, sw) = server.into_split();
                    let a = pump(cr, sw, paused.subscribe());
                    let b = pump(sr, cw, paused.subscribe());
                    tokio::select! {
                        _ = token.cancelled() => {}
                        _ = async { tokio::join!(a, b) } => {}
                    }
                });
            }
        });
    }

    /// Refuse new connections and cut the open ones.
    pub(crate) fn down(&self) {
        if let Some(t) = self.running.lock().unwrap().take() {
            t.cancel();
        }
    }

    pub(crate) async fn up(&self) {
        let listener = loop {
            match tokio::net::TcpListener::bind(self.addr).await {
                Ok(l) => break l,
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        };
        self.serve(listener);
    }

    /// Hold every byte until [`Self::resume`].
    pub(crate) fn pause(&self) {
        self.paused.send_replace(true);
    }

    pub(crate) fn resume(&self) {
        self.paused.send_replace(false);
    }
}

async fn pump(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    mut paused: tokio::sync::watch::Receiver<bool>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        while *paused.borrow_and_update() {
            if paused.changed().await.is_err() {
                return;
            }
        }
        if to.write_all(&buf[..n]).await.is_err() {
            return;
        }
    }
}

/// A pool to the test's database through `proxy`, failing fast while it is
/// down.
pub(crate) async fn pool_through(pool: &PgPool, proxy: &FaultProxy) -> PgPool {
    let opts = (*pool.connect_options())
        .clone()
        .host("127.0.0.1")
        .port(proxy.addr.port());
    PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(2))
        .connect_lazy_with(opts)
}

pub(crate) fn pg_addr(pool: &PgPool) -> std::net::SocketAddr {
    let o = pool.connect_options();
    let host = if o.get_host() == "localhost" {
        "127.0.0.1"
    } else {
        o.get_host()
    };
    format!("{host}:{}", o.get_port()).parse().unwrap()
}

pub(crate) fn redis_addr() -> std::net::SocketAddr {
    // redis://host:port/db
    let url = common::test_redis_url();
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(&url);
    let authority = rest.split('/').next().unwrap();
    let authority = authority.rsplit('@').next().unwrap();
    let (host, port) = authority.rsplit_once(':').unwrap_or((authority, "6379"));
    let host = if host == "localhost" {
        "127.0.0.1"
    } else {
        host
    };
    format!("{host}:{port}").parse().unwrap()
}

/// The suite's Redis through `proxy`, this run's spool lists cleared.
async fn redis_through(proxy: &FaultProxy) -> redis::aio::ConnectionManager {
    use redis::AsyncCommands;
    // The database the suite's URL names, through the proxy.
    let db = common::test_redis_url()
        .rsplit_once('/')
        .and_then(|(_, d)| d.parse::<u32>().ok())
        .unwrap_or(0);
    let url = format!("redis://127.0.0.1:{}/{db}", proxy.addr.port());
    let cfg = redis::aio::ConnectionManagerConfig::new()
        .set_response_timeout(Duration::from_secs(1))
        .set_connection_timeout(Duration::from_secs(1))
        .set_number_of_retries(1);
    let mut r = redis::aio::ConnectionManager::new_with_config(
        redis::Client::open(url.as_str()).unwrap(),
        cfg,
    )
    .await
    .unwrap();
    let k = brutor_gateway_core::services::usage_spool::SpoolKeys::namespaced(
        &common::test_redis_namespace(),
    );
    let _: () = r
        .del(&[k.audit_spool, k.audit_stamped, k.audit_dead])
        .await
        .unwrap();
    r
}

pub(crate) fn spill_root() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("brutor-audit-spill-{}", Ulid::new()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub(crate) fn open_spill(
    root: &std::path::Path,
    max: u64,
) -> std::sync::Arc<brutor_gateway_core::services::audit_wal::AuditWal> {
    std::sync::Arc::new(
        brutor_gateway_core::services::audit_wal::AuditWal::open(root, max).unwrap(),
    )
}

/// The chains `ids` landed on, each verified from its first sequence.
async fn chains_of(
    pool: &PgPool,
    ids: &[String],
) -> Vec<brutor_gateway_core::services::audit_verify::ChainReport> {
    let chains: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT chain_id FROM proxy_logs WHERE id = ANY($1) AND chain_id IS NOT NULL",
    )
    .bind(ids)
    .fetch_all(pool)
    .await
    .unwrap();
    let mut out = Vec::new();
    for (c,) in chains {
        out.push(verify_chain(pool, &c, 0, 10_000).await.unwrap());
    }
    out
}

fn lost(w: &BackgroundWriter) -> u64 {
    w.stats().audit_lost.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Fault: Redis down
// ---------------------------------------------------------------------------

/// Postgres and Redis both go down while rows are in flight: every row goes
/// to the local spill, nothing is lost, and once Postgres is back the spill
/// lands every row exactly once with an intact chain.
#[sqlx::test(migrations = "./tests/migrations")]
async fn with_postgres_and_redis_down_rows_go_to_the_spill_and_land_later(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-audit-redis-down";
    common::seed_tenant(&pool, t).await;
    let pg = FaultProxy::start(pg_addr(&pool)).await;
    let rp = FaultProxy::start(redis_addr()).await;
    let redis = redis_through(&rp).await;
    let root = spill_root();
    let writer_pool = pool_through(&pool, &pg).await;
    let writer = BackgroundWriter::with_log_channel_capacity(8)
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(redis),
        ))
        .with_spool_namespace(&common::test_redis_namespace())
        .with_wal(Some(open_spill(&root, 64 * 1024 * 1024)));

    pg.down();
    rp.down();
    let n = 300;
    let mut ids = Vec::new();
    for _ in 0..n {
        let l = row(t);
        ids.push(l.id.clone());
        writer.write_proxy_log(writer_pool.clone(), l);
    }
    until("every row is in the spill", 60, async || {
        writer.stats().audit_spilled.load(Ordering::Relaxed) as usize >= n
    })
    .await;
    assert_eq!(lost(&writer), 0);
    assert_eq!(
        writer.custody().outstanding(),
        0,
        "spilled rows gave their units back"
    );
    assert!(
        !writer.custody().is_failing(),
        "the spill takes rows: calls are admitted"
    );

    pg.up().await;
    until("every row lands", 90, async || {
        landed(&pool, &ids).await == n
    })
    .await;
    writer.drain(Duration::from_secs(10)).await;
    rp.up().await;
    assert_eq!(lost(&writer), 0);
    for r in chains_of(&pool, &ids).await {
        assert!(r.first_bad_seq.is_none(), "{r:?}");
        assert!(
            r.undeclared_gaps.is_empty() && r.unwritten_gaps.is_empty(),
            "{r:?}"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

// ---------------------------------------------------------------------------
// Fault: disk full
// ---------------------------------------------------------------------------

/// The spill fills while Postgres is down and there is no Redis: under
/// fail_closed the writer holds what it cannot place, refuses new calls at
/// once, loses nothing, and lands everything when Postgres returns.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_full_spill_refuses_calls_and_loses_nothing(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-audit-disk-full";
    common::seed_tenant(&pool, t).await;
    let pg = FaultProxy::start(pg_addr(&pool)).await;
    let root = spill_root();
    let writer_pool = pool_through(&pool, &pg).await;
    // Room for some records, not for all of them.
    let writer =
        BackgroundWriter::with_log_channel_capacity(8).with_wal(Some(open_spill(&root, 64 * 1024)));
    pg.down();
    let n = 200;
    let mut ids = Vec::new();
    // In small groups, so the spill is offered records that fit.
    for i in 0..n {
        let l = row(t);
        ids.push(l.id.clone());
        writer.write_proxy_log(writer_pool.clone(), l);
        if i % 5 == 4 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    until(
        "the writer reports that no store takes rows",
        60,
        async || writer.custody().is_failing(),
    )
    .await;
    assert_eq!(
        writer.custody().admit(Duration::from_secs(2)).await.err(),
        Some(brutor_gateway_core::services::audit_admission::Refusal::Unavailable),
        "a governed call is refused at once"
    );
    assert_eq!(lost(&writer), 0, "nothing is discarded under fail_closed");
    assert!(
        writer.stats().audit_spilled.load(Ordering::Relaxed) > 0,
        "the spill took what it could"
    );

    pg.up().await;
    until("every row lands", 90, async || {
        landed(&pool, &ids).await == n
    })
    .await;
    until("calls are admitted again", 30, async || {
        !writer.custody().is_failing()
    })
    .await;
    assert!(writer.custody().admit(Duration::from_secs(1)).await.is_ok());
    writer.drain(Duration::from_secs(10)).await;
    assert_eq!(lost(&writer), 0);
    for r in chains_of(&pool, &ids).await {
        assert!(r.first_bad_seq.is_none(), "{r:?}");
        assert!(
            r.undeclared_gaps.is_empty() && r.unwritten_gaps.is_empty(),
            "{r:?}"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

/// The same under `shed`: calls are never refused, the rows no store takes
/// are discarded, and every one is counted and raised as a critical Inbox
/// item once the database is back.
#[sqlx::test(migrations = "./tests/migrations")]
async fn under_shed_a_full_spill_discards_and_reports_every_row(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    use brutor_gateway_core::services::audit_admission::LossPolicy;
    let t = "t-audit-shed";
    common::seed_tenant(&pool, t).await;
    let pg = FaultProxy::start(pg_addr(&pool)).await;
    let root = spill_root();
    let writer_pool = pool_through(&pool, &pg).await;
    let writer = BackgroundWriter::with_log_channel_capacity(8)
        .with_loss_policy(LossPolicy::Shed)
        .with_wal(Some(open_spill(&root, 64 * 1024)));
    pg.down();
    let n = 200;
    let mut ids = Vec::new();
    for i in 0..n {
        let l = row(t);
        ids.push(l.id.clone());
        writer.write_proxy_log(writer_pool.clone(), l);
        if i % 5 == 4 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    until("some rows are discarded", 60, async || lost(&writer) > 0).await;
    assert!(!writer.custody().is_failing(), "shed never stops admitting");
    pg.up().await;
    // Everything is either in Postgres or counted lost: nothing silent.
    until("every row is landed or counted", 90, async || {
        landed(&pool, &ids).await as u64 + lost(&writer) == n as u64
    })
    .await;
    until("the loss is a critical Inbox item", 30, async || {
        let rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM assurance_inbox_items \
             WHERE tenant_id = $1 AND category = 'capture_gap' AND severity = 'critical' \
               AND fingerprint LIKE 'capture_gap:audit_rows_lost:%'",
        )
        .bind(t)
        .fetch_one(&pool)
        .await
        .unwrap();
        rows >= 1
    })
    .await;
    writer.drain(Duration::from_secs(10)).await;
    let _ = std::fs::remove_dir_all(root);
}

// ---------------------------------------------------------------------------
// Fault: a crash mid-write, then replay
// ---------------------------------------------------------------------------

/// A process spills rows and is killed (no drain: no CLEAN marker) while a
/// record is half written. The next process adopts its directory, lands
/// every whole record, skips the torn one, and raises the unclean stop and
/// the damage as critical system alerts.
#[sqlx::test(migrations = "./tests/migrations")]
async fn after_a_crash_the_next_process_replays_the_spill_and_reports_the_crash(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-audit-crash";
    common::seed_tenant(&pool, t).await;
    let root = spill_root();
    let pg = FaultProxy::start(pg_addr(&pool)).await;
    let writer_pool = pool_through(&pool, &pg).await;
    let spill = open_spill(&root, 64 * 1024 * 1024);
    let crashed_dir = spill.dir().to_path_buf();
    let crashed = BackgroundWriter::with_log_channel_capacity(8).with_wal(Some(spill.clone()));
    pg.down();
    let n = 40;
    let mut ids = Vec::new();
    for _ in 0..n {
        let l = row(t);
        ids.push(l.id.clone());
        crashed.write_proxy_log(writer_pool.clone(), l);
    }
    until("every row is in the spill", 60, async || {
        crashed.stats().audit_spilled.load(Ordering::Relaxed) as usize >= n
    })
    .await;
    // The crash: a record half written, then the process gone without a
    // drain (its tasks are dropped with it; the lock goes with the file).
    let seg = std::fs::read_dir(&crashed_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "wal"))
        .max()
        .unwrap();
    {
        use std::io::Write;
        let torn = brutor_gateway_core::services::audit_wal::encode(
            brutor_gateway_core::services::audit_wal::RecordKind::Queued,
            b"[{\"half\":",
        );
        let mut f = std::fs::OpenOptions::new().append(true).open(&seg).unwrap();
        f.write_all(&torn[..torn.len() - 4]).unwrap();
    }
    // Its tasks run in this test process: stop them without a drain, so
    // nothing marks the directory drained, and let go of the spill.
    crashed.abandon_for_test();
    drop(crashed);
    drop(spill);
    tokio::time::sleep(Duration::from_millis(500)).await;

    pg.up().await;
    let next = BackgroundWriter::new().with_wal(Some(open_spill(&root, 64 * 1024 * 1024)));
    next.write_proxy_log(pool.clone(), row(t));
    until("every spilled row lands", 90, async || {
        landed(&pool, &ids).await == n
    })
    .await;
    until("the crash and the torn record are raised", 30, async || {
        let codes: Vec<(String,)> = sqlx::query_as(
            "SELECT error_code FROM system_alerts WHERE source = 'audit_writer' AND severity = 'critical'",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        let codes: Vec<&str> = codes.iter().map(|(c,)| c.as_str()).collect();
        codes.contains(&"audit_unclean_stop") && codes.contains(&"audit_spill_damaged")
    })
    .await;
    until("the adopted directory is retired", 30, async || {
        !crashed_dir.exists()
    })
    .await;
    next.drain(Duration::from_secs(10)).await;
    for r in chains_of(&pool, &ids).await {
        assert!(r.first_bad_seq.is_none(), "{r:?}");
    }
    let _ = std::fs::remove_dir_all(root);
}

// ---------------------------------------------------------------------------
// Fault: concurrent replicas
// ---------------------------------------------------------------------------

/// Two replicas share Redis, Postgres and a spill volume. Both spool and
/// spill while Postgres is down; then both replay at once. Every row lands
/// exactly once, and each replica's chain closes.
#[sqlx::test(migrations = "./tests/migrations")]
async fn two_replicas_replay_a_shared_spool_and_volume_without_loss_or_duplicates(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-audit-replicas";
    common::seed_tenant(&pool, t).await;
    let pg = FaultProxy::start(pg_addr(&pool)).await;
    let rp = FaultProxy::start(redis_addr()).await;
    let root = spill_root();
    let writer_pool = pool_through(&pool, &pg).await;
    let a = BackgroundWriter::with_log_channel_capacity(4)
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                redis_through(&rp).await,
            ),
        ))
        .with_spool_namespace(&common::test_redis_namespace())
        .with_wal(Some(open_spill(&root, 64 * 1024 * 1024)));
    let b = BackgroundWriter::with_log_channel_capacity(4)
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                redis_through(&rp).await,
            ),
        ))
        .with_spool_namespace(&common::test_redis_namespace())
        .with_wal(Some(open_spill(&root, 64 * 1024 * 1024)));
    pg.down();
    let n = 400;
    let mut ids = Vec::new();
    // Half the time Redis is down too, so both stores fill.
    for i in 0..n {
        if i == n / 2 {
            rp.down();
        }
        let l = row(t);
        ids.push(l.id.clone());
        if i % 2 == 0 {
            a.write_proxy_log(writer_pool.clone(), l);
        } else {
            b.write_proxy_log(writer_pool.clone(), l);
        }
    }
    until("every row is spooled or spilled", 60, async || {
        let parked = |w: &BackgroundWriter| {
            w.stats().audit_spooled.load(Ordering::Relaxed)
                + w.stats().audit_spilled.load(Ordering::Relaxed)
        };
        (parked(&a) + parked(&b)) as usize >= n
    })
    .await;
    rp.up().await;
    pg.up().await;
    until("every row lands", 120, async || {
        landed(&pool, &ids).await == n
    })
    .await;
    a.drain(Duration::from_secs(10)).await;
    b.drain(Duration::from_secs(10)).await;
    assert_eq!(lost(&a) + lost(&b), 0);
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM proxy_logs WHERE tenant_id = $1")
        .bind(t)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(total as usize, n, "no row written twice");
    for r in chains_of(&pool, &ids).await {
        assert!(r.first_bad_seq.is_none(), "{r:?}");
        if std::env::var_os("NEXTEST").is_some() {
            assert!(r.gaps.is_empty(), "{r:?}");
        }
    }
    let _ = std::fs::remove_dir_all(root);
}

// ---------------------------------------------------------------------------
// Load: fill the writer through the HTTP surface
// ---------------------------------------------------------------------------

/// Many governed calls at once against a writer whose database has stalled:
/// the writer fills, further calls wait their bound and are refused with
/// 503 before the upstream; every call the upstream saw has its row once
/// the database moves again, and no row was lost.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_flood_against_a_stalled_writer_loses_no_evidence(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-audit-flood";
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(openai_fixture()))
        .mount(&upstream)
        .await;
    let key = seed_llm(&pool, t, &upstream.uri()).await;
    let pg = FaultProxy::start(pg_addr(&pool)).await;
    let writer_pool = pool_through(&pool, &pg).await;

    let mut state = common::new_state(pool.clone());
    state.config.audit_admission_wait = Duration::from_millis(200);
    state.background_writer = BackgroundWriter::with_log_channel_capacity(16);
    let gateway = common::compose(state, crate::composition::extensions());
    // The writer works through the proxy, which now holds every byte.
    let warm = row(t);
    let warm_id = warm.id.clone();
    gateway
        .state
        .background_writer
        .write_proxy_log(writer_pool, warm);
    tokio::time::sleep(Duration::from_millis(300)).await;
    pg.pause();

    let calls = 300;
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..calls {
        let app = gateway.app.clone();
        let req = chat(&key, t);
        tasks.spawn(async move { app.oneshot(req).await.unwrap().status() });
    }
    let (mut ok, mut refused, mut other) = (0usize, 0usize, 0usize);
    while let Some(s) = tasks.join_next().await {
        match s.unwrap() {
            axum::http::StatusCode::OK => ok += 1,
            axum::http::StatusCode::SERVICE_UNAVAILABLE => refused += 1,
            _ => other += 1,
        }
    }
    let seen = upstream.received_requests().await.unwrap_or_default().len();
    let custody = gateway.state.background_writer.custody();
    eprintln!(
        "flood: {calls} calls, {ok} ok, {refused} refused (503), {other} other; upstream saw {seen}; \
         custody peak {} of {}",
        custody.peak(),
        custody.capacity()
    );
    assert!(refused > 0, "the writer filled and calls were refused");
    assert!(ok > 0, "calls were admitted while there was room");
    assert_eq!(seen, ok + other, "the upstream saw only admitted calls");
    assert_eq!(lost(&gateway.state.background_writer), 0);

    pg.resume();
    until("every admitted call has its row", 120, async || {
        let rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM proxy_logs WHERE tenant_id = $1 AND proxy_type = 'llm' AND id <> $2",
        )
        .bind(t)
        .bind(&warm_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        rows as usize >= ok.max(seen)
    })
    .await;
    gateway
        .state
        .background_writer
        .drain(Duration::from_secs(20))
        .await;
    assert_eq!(lost(&gateway.state.background_writer), 0);
}

// ---------------------------------------------------------------------------
// A crash while a call is with its upstream
// ---------------------------------------------------------------------------

/// `(endpoint, http_method, api_key_id, success, custom_metadata)`.
type InterruptedRow = (
    String,
    String,
    Option<String>,
    bool,
    Option<serde_json::Value>,
);

/// The child half of [`a_call_in_flight_at_a_crash_is_recorded_as_interrupted`]:
/// a gateway on the given database and spill sends one call to an upstream
/// that never answers, and is killed while it waits.
#[tokio::test]
async fn interrupted_call_child() {
    let _serial = SERIAL.lock().await;
    let (Ok(db), Ok(root), Ok(key), Ok(tenant)) = (
        std::env::var("BRUTOR_INTR_CHILD_DB"),
        std::env::var("BRUTOR_INTR_CHILD_ROOT"),
        std::env::var("BRUTOR_INTR_CHILD_KEY"),
        std::env::var("BRUTOR_INTR_CHILD_TENANT"),
    ) else {
        return; // only ever run as the child of the crash test
    };
    let pool = PgPoolOptions::new().connect(&db).await.unwrap();
    let mut state = common::new_state(pool);
    state.background_writer = BackgroundWriter::new().with_wal(Some(open_spill(
        std::path::Path::new(&root),
        64 * 1024 * 1024,
    )));
    let gateway = common::compose(state, crate::composition::extensions());
    println!("ready");
    // The call: a chat completion, or (`BRUTOR_INTR_CHILD_EXCHANGE`) a
    // credential exchange whose body never arrives.
    let req = match std::env::var("BRUTOR_INTR_CHILD_EXCHANGE").ok() {
        Some(path) => hanging_post(&path, &tenant),
        None => chat(&key, &tenant),
    };
    let res = gateway.app.oneshot(req).await;
    println!("returned {:?}", res.map(|r| r.status()));
}

/// A form POST of `tenant` to `path` whose body never arrives.
fn hanging_post(path: &str, tenant: &str) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("x-tenant-id", tenant)
        .body(axum::body::Body::from_stream(futures::stream::pending::<
            Result<axum::body::Bytes, std::io::Error>,
        >()))
        .unwrap()
}

/// The open intents of every process directory under `root`.
fn open_intents_under(
    root: &std::path::Path,
) -> Vec<brutor_gateway_core::services::audit_wal::Intent> {
    let Ok(dirs) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    dirs.filter_map(Result::ok)
        .filter(|d| d.path().is_dir())
        .filter_map(|d| brutor_gateway_core::services::audit_wal::open_intents(&d.path()).ok())
        .flat_map(|(intents, _)| intents)
        .collect()
}

/// `(proxy_type, proxy_subtype, oauth_flow_type, endpoint)` of an
/// interrupted row.
type InterruptedExchange = (String, Option<String>, Option<String>, String);

/// Was: a gateway killed while a credential exchange was in flight left a
/// row the next process recorded as `interrupted` with the surface of its
/// path and no subtype (`/v1/auth/token` even as `gateway`), which the
/// identity views counted as a call. Now the exchange is classified when its
/// route is, at admission: the intent carries the subtype, and so does the
/// row the next process writes. Before its grant is read, a request to the
/// MCP OAuth proxy's token endpoint is a `token_request`.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_exchange_in_flight_at_a_crash_is_recorded_as_an_interrupted_exchange(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    use brutor_gateway_core::constants::proxy_subtype;
    use sqlx::ConnectOptions;
    let t = "t-audit-intr-ex";
    common::seed_tenant(&pool, t).await;
    common::seed_mcp_server_with_base_url(&pool, "srv-intr", t, "oauth", "https://mcp.example")
        .await;
    for (path, subtype) in [
        ("/v1/auth/token", proxy_subtype::TOKEN_EXCHANGE),
        (
            "/v1/proxy/oauth/srv-intr/idp-intr/token",
            proxy_subtype::TOKEN_REQUEST,
        ),
    ] {
        let root = spill_root();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!(
                    "{}::interrupted_call_child",
                    module_path!()
                        .split_once("::")
                        .map(|(_, p)| p)
                        .unwrap_or(module_path!())
                ),
                "--nocapture",
                "--test-threads",
                "1",
            ])
            .env(
                "BRUTOR_INTR_CHILD_DB",
                pool.connect_options().to_url_lossy().to_string(),
            )
            .env("BRUTOR_INTR_CHILD_ROOT", &root)
            .env("BRUTOR_INTR_CHILD_KEY", "none")
            .env("BRUTOR_INTR_CHILD_TENANT", t)
            .env("BRUTOR_INTR_CHILD_EXCHANGE", path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // The intent is durable before the handler runs: what the child
        // admitted, and how it classified it.
        until("the exchange is admitted", 120, async || {
            open_intents_under(&root).iter().any(|i| i.path == path)
        })
        .await;
        let intent = open_intents_under(&root)
            .into_iter()
            .find(|i| i.path == path)
            .unwrap();
        assert_eq!(intent.proxy_type, "oauth");
        assert_eq!(intent.proxy_subtype.as_deref(), Some(subtype));
        child.kill().unwrap(); // SIGKILL: no drain, no destructor
        let _ = child.wait();

        // The next process on the same spill volume.
        let next = BackgroundWriter::new().with_wal(Some(open_spill(&root, 64 * 1024 * 1024)));
        next.write_proxy_log(pool.clone(), row(t));
        let found = std::sync::Arc::new(std::sync::Mutex::new(None));
        until("the interrupted exchange is recorded", 60, async || {
            let r: Option<InterruptedExchange> = sqlx::query_as(
                "SELECT proxy_type, proxy_subtype, oauth_flow_type, endpoint                    FROM proxy_logs WHERE tenant_id = $1 AND error_type = 'interrupted'                     AND endpoint = $2",
            )
            .bind(t)
            .bind(path)
            .fetch_optional(&pool)
            .await
            .unwrap();
            let got = r.is_some();
            *found.lock().unwrap() = r;
            got
        })
        .await;
        let (proxy_type, got_subtype, flow, _) = found.lock().unwrap().take().unwrap();
        assert_eq!(proxy_type, "oauth", "{path}");
        assert_eq!(got_subtype.as_deref(), Some(subtype), "{path}");
        assert_eq!(flow, None, "{path}: neither is a grant of the OAuth flow");
        assert!(proxy_subtype::CREDENTIAL_EXCHANGES.contains(&subtype));
        next.drain(Duration::from_secs(10)).await;
        let _ = std::fs::remove_dir_all(root);
    }
}

/// Was: a gateway killed while a governed call was with its upstream left no
/// trace of the call: its row did not exist yet, and nothing said it had
/// been admitted. Now the call's intent is durable before it is sent, and
/// the next process records the call as `interrupted`.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_call_in_flight_at_a_crash_is_recorded_as_interrupted(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    use sqlx::ConnectOptions;
    let t = "t-audit-intr";
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(openai_fixture())
                .set_delay(Duration::from_secs(300)),
        )
        .mount(&upstream)
        .await;
    let key = seed_llm(&pool, t, &upstream.uri()).await;
    let key_id: String = sqlx::query_scalar("SELECT id FROM api_keys WHERE tenant_id = $1")
        .bind(t)
        .fetch_one(&pool)
        .await
        .unwrap();
    let root = spill_root();

    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            // The test's path in whichever binary runs it (the Enterprise
            // workspace runs this file as `community::audit_durable`).
            &format!(
                "{}::interrupted_call_child",
                module_path!()
                    .split_once("::")
                    .map(|(_, p)| p)
                    .unwrap_or(module_path!())
            ),
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(
            "BRUTOR_INTR_CHILD_DB",
            pool.connect_options().to_url_lossy().to_string(),
        )
        .env("BRUTOR_INTR_CHILD_ROOT", &root)
        .env("BRUTOR_INTR_CHILD_KEY", &key)
        .env("BRUTOR_INTR_CHILD_TENANT", t)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    until("the call reaches its upstream", 120, async || {
        !upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty()
    })
    .await;
    child.kill().unwrap(); // SIGKILL: no drain, no destructor
    let _ = child.wait();

    // The next process on the same spill volume.
    let next = BackgroundWriter::new().with_wal(Some(open_spill(&root, 64 * 1024 * 1024)));
    next.write_proxy_log(pool.clone(), row(t));
    let found = std::sync::Arc::new(std::sync::Mutex::new(None));
    until("the interrupted call is recorded", 60, async || {
        let r: Option<InterruptedRow> = sqlx::query_as(
            "SELECT endpoint, http_method, api_key_id, success, custom_metadata \
                 FROM proxy_logs WHERE tenant_id = $1 AND error_type = 'interrupted'",
        )
        .bind(t)
        .fetch_optional(&pool)
        .await
        .unwrap();
        let got = r.is_some();
        *found.lock().unwrap() = r;
        got
    })
    .await;
    let (endpoint, http_method, api_key, success, meta) = found.lock().unwrap().take().unwrap();
    assert_eq!(endpoint, "/v1/proxy/llm/chat/completions");
    assert_eq!(http_method, "POST");
    assert_eq!(
        api_key.as_deref(),
        Some(key_id.as_str()),
        "the caller's key"
    );
    assert!(!success);
    assert!(
        meta.as_ref()
            .and_then(|m| m.get("audit_intent_id"))
            .is_some(),
        "{meta:?}"
    );
    // Once, however often the spill is replayed.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM proxy_logs WHERE tenant_id = $1 AND error_type = 'interrupted'",
    )
    .bind(t)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
    // The verifier reports it as a recorded interruption, not as a gap.
    let (chain, seq): (String, i64) = sqlx::query_as(
        "SELECT chain_id, chain_seq FROM proxy_logs WHERE tenant_id = $1 AND error_type = 'interrupted'",
    )
    .bind(t)
    .fetch_one(&pool)
    .await
    .unwrap();
    let r = verify_chain(&pool, &chain, 0, 10_000).await.unwrap();
    assert_eq!(r.interrupted_rows, 1, "{r:?}");
    assert!(r.first_bad_seq.is_none(), "{r:?}");
    assert!(r.unwritten_gaps.is_empty(), "{r:?}");
    let _ = seq;
    next.drain(Duration::from_secs(10)).await;
    let _ = std::fs::remove_dir_all(root);
}

/// A stop that does not wait for a call any longer (`stop::serve_within`)
/// writes the other calls' rows, reports nothing lost, and leaves the open
/// call's intent for the next process, also when the call is dropped as the
/// process ends.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_call_cut_by_a_stop_keeps_its_intent_and_nothing_is_reported_lost(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-audit-cut";
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(openai_fixture())
                .set_delay(Duration::from_secs(300)),
        )
        .mount(&upstream)
        .await;
    let key = seed_llm(&pool, t, &upstream.uri()).await;
    let root = spill_root();
    let mut state = common::new_state(pool.clone());
    state.background_writer =
        BackgroundWriter::new().with_wal(Some(open_spill(&root, 64 * 1024 * 1024)));
    let gateway = common::compose(state, crate::composition::extensions());
    let call = tokio::spawn(gateway.app.clone().oneshot(chat(&key, t)));
    until("the call reaches its upstream", 60, async || {
        !upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty()
    })
    .await;
    let writer = &gateway.state.background_writer;
    writer.write_proxy_log(pool.clone(), row(t));

    writer.cut_open_calls();
    writer.drain(Duration::from_secs(10)).await;
    call.abort();
    let _ = call.await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM proxy_logs WHERE tenant_id = $1")
        .bind(t)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1, "the other call's row is written");
    let dir = std::fs::read_dir(&root)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(dir.join("CLEAN").exists(), "no row was lost in memory");
    let (open, _) = brutor_gateway_core::services::audit_wal::open_intents(&dir).unwrap();
    assert_eq!(open.len(), 1, "the call is recorded by the next process");
    let _ = std::fs::remove_dir_all(root);
}

/// A call that completes leaves no open intent: its row names the intent,
/// and once the row is durable the intent is done. The same for a streamed
/// response, whose row is built after the handler returned.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_completed_call_completes_its_intent(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-audit-intent-done";
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(openai_fixture()))
        .mount(&upstream)
        .await;
    let key = seed_llm(&pool, t, &upstream.uri()).await;
    let root = spill_root();
    let mut state = common::new_state(pool.clone());
    state.background_writer =
        BackgroundWriter::new().with_wal(Some(open_spill(&root, 64 * 1024 * 1024)));
    let gateway = common::compose(state, crate::composition::extensions());
    let res = gateway.app.clone().oneshot(chat(&key, t)).await.unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let _ = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let log = gateway
        .state
        .background_writer
        .custody()
        .intent_log()
        .cloned()
        .expect("a spill brings an intent log");
    until("the intent is done", 30, async || log.open_intents() == 0).await;
    let (commits, intents) = log.commit_stats();
    assert!(intents >= 1 && commits >= 1);
    let named: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM proxy_logs WHERE tenant_id = $1 \
         AND custom_metadata->>'audit_intent_id' LIKE 'intent-%'",
    )
    .bind(t)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(named >= 1, "the call's row names its intent");
    gateway
        .state
        .background_writer
        .drain(Duration::from_secs(10))
        .await;
    let _ = std::fs::remove_dir_all(root);
}

/// A streamed response's row is built by a task the handler spawned, after
/// it returned: it still names the call's intent, and the intent is done only
/// once that row is durable.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_streamed_call_completes_its_intent_with_its_row(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-audit-intent-stream";
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n",
                ),
        )
        .mount(&upstream)
        .await;
    let key = seed_llm(&pool, t, &upstream.uri()).await;
    let root = spill_root();
    let mut state = common::new_state(pool.clone());
    state.background_writer =
        BackgroundWriter::new().with_wal(Some(open_spill(&root, 64 * 1024 * 1024)));
    let gateway = common::compose(state, crate::composition::extensions());
    let req = common::build_post_request(
        "/v1/proxy/llm/chat/completions",
        json!({"model_id": "m1", "stream": true,
               "messages": [{"role": "user", "content": format!("hi {}", Ulid::new())}]}),
        Some(&key),
        Some(t),
    );
    let res = gateway.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let _ = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let log = gateway
        .state
        .background_writer
        .custody()
        .intent_log()
        .cloned()
        .unwrap();
    until("the streamed row lands", 30, async || {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM proxy_logs WHERE tenant_id = $1 AND proxy_type = 'llm' \
             AND custom_metadata->>'audit_intent_id' LIKE 'intent-%'",
        )
        .bind(t)
        .fetch_one(&pool)
        .await
        .unwrap();
        n >= 1
    })
    .await;
    until("the intent is done", 30, async || log.open_intents() == 0).await;
    gateway
        .state
        .background_writer
        .drain(Duration::from_secs(10))
        .await;
    let _ = std::fs::remove_dir_all(root);
}

// ---------------------------------------------------------------------------
// The start
// ---------------------------------------------------------------------------

/// Under fail_closed a governed call proceeds only once its intent is on
/// this host's disk, so a gateway with nowhere to write intents does not
/// start. Under shed it starts (and says what it gives up).
#[sqlx::test(migrations = "./tests/migrations")]
async fn fail_closed_does_not_start_without_a_spill_directory(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    use brutor_gateway_core::builder::GatewayBuilder;
    use brutor_gateway_core::services::audit_admission::LossPolicy;
    let mut config = common::connectable_config(&pool);
    config.audit_wal_dir = None;
    let refused = GatewayBuilder::new(config.clone())
        .instance_lease(common::test_lease())
        .build()
        .await
        .err()
        .expect("refused");
    assert!(
        refused.to_string().contains("BRUTOR_AUDIT_WAL_DIR"),
        "{refused}"
    );
    config.audit_loss_policy = LossPolicy::Shed;
    let gateway = GatewayBuilder::new(config)
        .instance_lease(common::test_lease())
        .build()
        .await
        .expect("starts under shed");
    assert!(
        gateway
            .state
            .background_writer
            .custody()
            .intent_log()
            .is_none()
    );
    if let Some(lease) = &gateway.state.instance_lease {
        lease.release().await;
    }
}
