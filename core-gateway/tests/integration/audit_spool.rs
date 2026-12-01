// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! proxy_logs (the audit record) rows the writer cannot take now are spooled
//! durably and written back, never dropped. These rows are the audit
//! trail, the source of run evidence (run ledger, segments) and the cold
//! seed of the media-quota and conversation-budget counters, so a dropped
//! row was missing evidence and an under-counted limit.
//!
//! The spool lists are this run's own (`common::test_redis_namespace`): a
//! replayer in another test process, or another worktree's suite on the same
//! Redis, must not take this test's rows.

use std::time::{Duration, Instant};

use redis::AsyncCommands;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use ulid::Ulid;

use brutor_gateway_core::models::db::ProxyLogInsert;
use brutor_gateway_core::services::audit_verify;
use brutor_gateway_core::services::background_writer::BackgroundWriter;
use brutor_gateway_core::services::proxy_logger;
use brutor_gateway_core::services::source_network::{
    Classification, NetworkClass, NetworkFacts, NetworkStamp,
};

use crate::background_writer_chain::test_auth;
use crate::common;

const T: &str = "t-audit-spool";
// The production names (`usage_spool::AUDIT_*_KEY`, pinned by
// `the_spool_keys_are_the_writers`); the tests spool under this run's
// namespace of them (`keys`).
const RAW: &str = "brutor:spool:proxy_logs";
const STAMPED: &str = "brutor:spool:proxy_logs:stamped";
const DEAD: &str = "brutor:spool:proxy_logs:dead";

/// This run's spool lists.
fn keys() -> brutor_gateway_core::services::usage_spool::SpoolKeys {
    brutor_gateway_core::services::usage_spool::SpoolKeys::namespaced(
        &common::test_redis_namespace(),
    )
}

/// The tests here clear this run's spool lists on start, and any writer's
/// replayer of this run takes rows from them. `.config/nextest.toml` serialises
/// them across processes; this lock does it under `cargo test` (one process).
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn redis() -> redis::aio::ConnectionManager {
    let client = redis::Client::open(common::test_redis_url().as_str()).unwrap();
    let mut r = redis::aio::ConnectionManager::new(client).await.unwrap();
    let k = keys();
    let _: () = r
        .del(&[k.audit_spool, k.audit_stamped, k.audit_dead])
        .await
        .unwrap();
    r
}

fn row() -> ProxyLogInsert {
    proxy_logger::build_proxy_log(
        "llm",
        &test_auth(T),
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

/// The facts a row is stamped with.
fn stamp(network: &str, class: NetworkClass, label: Option<&str>) -> NetworkStamp {
    NetworkStamp::Facts(NetworkFacts {
        source_network: network.to_string(),
        network_class: class,
        network_label: label.map(std::sync::Arc::from),
    })
}

/// A pool whose database is "not taking writes": closed.
async fn down(pool: &PgPool) -> PgPool {
    let p = PgPoolOptions::new().connect_lazy_with((*pool.connect_options()).clone());
    p.close().await;
    p
}

async fn landed(pool: &PgPool, ids: &[String]) -> usize {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM proxy_logs WHERE id = ANY($1)")
        .bind(ids)
        .fetch_one(pool)
        .await
        .unwrap() as usize
}

/// Rows waiting in the spool: raw rows, plus every row of every stamped batch.
async fn spooled_rows(r: &mut redis::aio::ConnectionManager) -> usize {
    let raw: usize = r.llen(keys().audit_spool).await.unwrap();
    let batches: Vec<String> = r.lrange(keys().audit_stamped, 0, -1).await.unwrap();
    raw + batches
        .iter()
        .map(|b| {
            serde_json::from_str::<serde_json::Value>(b).unwrap()["rows"]
                .as_array()
                .unwrap()
                .len()
        })
        .sum::<usize>()
}

async fn until(what: &str, secs: u64, mut ok: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !ok().await {
        assert!(Instant::now() < deadline, "{what} within {secs}s");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Was: the batch was stamped, its insert failed, the per-row retry failed,
/// and the `write_failed` declaration failed too (same database): the rows
/// were gone and the chain held an undeclared gap.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_batch_the_database_cannot_take_is_spooled_and_lands_with_its_chain(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    common::seed_tenant(&pool, T).await;
    let mut r = redis().await;
    // Rows of a key used from a client address: the replay sights them.
    let rows: Vec<ProxyLogInsert> = (0..3)
        .map(|_| {
            let mut l = row();
            l.credential_ref = Some("api_key:spooled".into());
            l.client_ip = Some("203.0.113.40".into());
            l
        })
        .collect();
    let ids: Vec<String> = rows.iter().map(|l| l.id.clone()).collect();

    let writer = BackgroundWriter::new()
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
        ))
        .with_spool_namespace(&common::test_redis_namespace());
    let db_down = down(&pool).await;
    for l in rows {
        writer.write_proxy_log(db_down.clone(), l);
    }
    until("the rows are spooled", 20, async || {
        spooled_rows(&mut r.clone()).await == 3
    })
    .await;
    assert_eq!(landed(&pool, &ids).await, 0);
    // Stop this replica (its replayer would only push the batch back).
    writer.drain(Duration::from_secs(10)).await;

    // A replica whose database works writes the spool back.
    let live = BackgroundWriter::new()
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
        ))
        .with_spool_namespace(&common::test_redis_namespace());
    let control = row();
    let mut all = ids.clone();
    all.push(control.id.clone());
    live.write_proxy_log(pool.clone(), control);
    until("the spooled rows land", 40, async || {
        landed(&pool, &all).await == 4
    })
    .await;
    assert_eq!(spooled_rows(&mut r).await, 0, "the spool is empty");
    live.drain(Duration::from_secs(10)).await;

    // Sighted once, when they landed on replay; never while they waited.
    let sighted: (String, i64) = sqlx::query_as(
        "SELECT source_network, calls FROM credential_network_sightings \
          WHERE tenant_id = $1 AND credential_ref = 'api_key:spooled'",
    )
    .bind(T)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sighted, ("203.0.113.0/24".to_string(), 3));

    // The chain closes: no gap, nothing declared unwritten.
    let (chain_id, from): (String, i64) = sqlx::query_as(
        "SELECT chain_id, min(chain_seq) FROM proxy_logs WHERE id = ANY($1) GROUP BY chain_id",
    )
    .bind(&all)
    .fetch_one(&pool)
    .await
    .unwrap();
    let report = audit_verify::verify_chain(&pool, &chain_id, from, 100)
        .await
        .unwrap();
    // `audit_chain::reserve_seq` is per process. Under `cargo test` every test
    // in this binary stamps from one counter into its own database, so any
    // overlap shows here as a gap that is not this test's. Only nextest (one
    // process per test, what CI and prepush-check run) can assert the chain
    // has none.
    if std::env::var_os("NEXTEST").is_some() {
        assert!(report.gaps.is_empty(), "{report:?}");
    }
    assert!(report.first_bad_seq.is_none(), "{report:?}");
    let declared: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_chain_prunes WHERE reason = 'write_failed'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(declared, 0, "a spooled batch is not declared unwritten");
}

/// Was: `write_proxy_log` dropped the row when the channel was full.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_full_channel_spools_audit_rows_instead_of_dropping_them(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    common::seed_tenant(&pool, T).await;
    let mut r = redis().await;
    let rows: Vec<ProxyLogInsert> = (0..200).map(|_| row()).collect();
    let ids: Vec<String> = rows.iter().map(|l| l.id.clone()).collect();

    // A one-row channel in front of a database that is down: almost every
    // row finds the channel full.
    let writer = BackgroundWriter::with_log_channel_capacity(1)
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
        ))
        .with_spool_namespace(&common::test_redis_namespace());
    let db_down = down(&pool).await;
    for l in rows {
        writer.write_proxy_log(db_down.clone(), l);
    }
    until("every row is spooled", 30, async || {
        spooled_rows(&mut r.clone()).await == 200
    })
    .await;
    let raw: usize = r.llen(keys().audit_spool).await.unwrap();
    assert!(raw > 0, "the full-channel path was exercised");
    let stats = writer.stats();
    assert_eq!(
        stats.audit_lost.load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    writer.drain(Duration::from_secs(10)).await;

    let live = BackgroundWriter::new()
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
        ))
        .with_spool_namespace(&common::test_redis_namespace());
    live.write_proxy_log(pool.clone(), row());
    until("every spooled row lands", 60, async || {
        landed(&pool, &ids).await == 200
    })
    .await;
    live.drain(Duration::from_secs(10)).await;
}

#[test]
fn the_spool_keys_are_the_writers() {
    use brutor_gateway_core::services::usage_spool as s;
    assert_eq!(s::AUDIT_SPOOL_KEY, RAW);
    assert_eq!(s::AUDIT_STAMPED_KEY, STAMPED);
    assert_eq!(s::AUDIT_DEAD_KEY, DEAD);
}

/// Guard: the enqueue never counts a full channel as a drop and never spawns
/// per row.
#[test]
fn write_proxy_log_never_drops_a_row_for_want_of_room() {
    let src = std::fs::read_to_string(
        crate::common::community_root().join("src/services/background_writer.rs"),
    )
    .unwrap();
    let start = src.find("pub fn write_proxy_log").unwrap();
    let body = &src[start..start + src[start..].find("\n    }\n").unwrap()];
    assert!(
        !body.contains("total_dropped"),
        "write_proxy_log sheds rows:\n{body}"
    );
    assert!(
        body.contains("log_overflow_tx"),
        "no overflow path:\n{body}"
    );
    let enqueue = &body[body.find("total_scheduled").unwrap()..];
    assert!(
        !enqueue.contains("tokio::spawn"),
        "the enqueue spawns per row:\n{enqueue}"
    );
}

// ---------------------------------------------------------------------------
// Every column lands on every path
// ---------------------------------------------------------------------------
//
// The declared price of a call, the client's network, what a delegate
// reported with its outcome and the run-policy decisions on the step are
// bound by one INSERT, whichever path a row takes: the batch, the spool and
// its replay, and the per-row retry that isolates a row the database
// refuses. A bind out of place would put a value in the wrong column, or
// none at all.

/// The sealed form of a delegate's basis (the `ok_header` case of the
/// outcome basis fixture).
const SEALED_BASIS: &str = r#"{"carrier":"header","received_at":"2026-11-18T10:02:12.000000Z","raw_hmac":"rraw1:kr-000000000001:582a71ab5cc9a80144b9735dffe7660dba7ab413f4af53749bb5485b8a9fb91e","records":[{"kind":"application","id_hmac":"rid1:kr-000000000001:d9f22b621a734e223eaaccbd19c2a4530084e13991cfba78587f0a0eb38d260f","version":"14"}],"as_of":"2026-11-18T10:02:11.000000Z","ruleset":"fc-rules@2026.11.3","expires_effective":"2026-11-18T10:17:11.000000Z"}"#;

/// A row with every one of those columns set; `i` picks the price state
/// (priced, unpriced, or a charge waived on an error).
fn row_with_every_column(i: usize) -> ProxyLogInsert {
    let mut l = row();
    match i % 3 {
        0 => {
            l.tool_cost_usd = Some(0.125);
            l.priced_kind = Some("tool".into());
            // Declared in euros: the list price it was declared as.
            l.tool_list_currency = Some("EUR".into());
            l.tool_list_price = Some("0.1155".into());
            l.tool_fx_rate = Some("1.0823".into());
        }
        1 => {
            l.tool_unpriced = Some(true);
            l.priced_kind = Some("skill".into());
        }
        _ => {
            l.tool_charge_waived = Some(true);
            l.priced_kind = Some("a2a_task".into());
            // A waived charge still records the price it waived.
            l.tool_list_currency = Some("USD".into());
            l.tool_list_price = Some("0.5".into());
            l.tool_fx_rate = Some("1".into());
        }
    }
    l.network = stamp("203.0.113.0/24", NetworkClass::Other, Some("as64500:DE"));
    l.outcome_id = Some("screening_completed.clear".into());
    l.outcome_basis = Some(serde_json::from_str(SEALED_BASIS).unwrap());
    l.outcome_basis_clear = Some(serde_json::json!({
        "raw": "record=application:APP-20261118-0001@14; as_of=2026-11-18T10:02:11Z; ruleset=fc-rules@2026.11.3",
        "records": [{"kind": "application", "id": "APP-20261118-0001", "version": "14"}]
    }));
    l.outcome_basis_conformance = Some("ok".into());
    l.run_policy_decisions = Some(serde_json::json!([{
        "seq": i + 1, "policy_id": "kyc-before-credit", "policy_version": 2,
        "ai_system_id": "sys-loans", "kind": "requires", "mode": "audit", "verdict": "pass",
        "reason": "history_unavailable", "relied_on_seqs": [],
        "decided_at": "2026-11-20T10:00:00.000000Z"
    }]));
    l
}

type Columns = (
    Option<f64>,
    Option<bool>,
    Option<String>,
    Option<bool>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<serde_json::Value>,
    Option<serde_json::Value>,
    Option<String>,
    Option<serde_json::Value>,
);

/// Each row landed with exactly the values it was written with.
async fn assert_every_column_landed(pool: &PgPool, rows: &[ProxyLogInsert]) {
    for l in rows {
        let got: Columns = sqlx::query_as(
            "SELECT tool_cost_usd::float8, tool_unpriced, priced_kind, tool_charge_waived, \
                    source_network, network_class, network_label, \
                    outcome_id, outcome_basis, outcome_basis_clear, outcome_basis_conformance, \
                    run_policy_decisions \
               FROM proxy_logs WHERE id = $1",
        )
        .bind(&l.id)
        .fetch_one(pool)
        .await
        .unwrap();
        let want: Columns = (
            l.tool_cost_usd,
            l.tool_unpriced,
            l.priced_kind.clone(),
            l.tool_charge_waived,
            l.network.columns().0.map(str::to_string),
            l.network.columns().1.map(str::to_string),
            l.network.columns().2.map(str::to_string),
            l.outcome_id.clone(),
            l.outcome_basis.clone(),
            l.outcome_basis_clear.clone(),
            l.outcome_basis_conformance.clone(),
            l.run_policy_decisions.clone(),
        );
        assert_eq!(got, want, "row {}", l.id);
        // The declared list price, as the numbers it was written as.
        let list_landed: bool = sqlx::query_scalar(
            "SELECT tool_list_currency IS NOT DISTINCT FROM $2 \
                AND tool_list_price IS NOT DISTINCT FROM $3::numeric \
                AND tool_fx_rate IS NOT DISTINCT FROM $4::numeric \
               FROM proxy_logs WHERE id = $1",
        )
        .bind(&l.id)
        .bind(&l.tool_list_currency)
        .bind(&l.tool_list_price)
        .bind(&l.tool_fx_rate)
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(list_landed, "row {}: the list price", l.id);
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn every_column_lands_through_the_batch(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    common::seed_tenant(&pool, T).await;
    let r = redis().await;
    let rows: Vec<ProxyLogInsert> = (0..6).map(row_with_every_column).collect();
    let ids: Vec<String> = rows.iter().map(|l| l.id.clone()).collect();
    let writer = BackgroundWriter::new()
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(r),
        ))
        .with_spool_namespace(&common::test_redis_namespace());
    for l in rows.clone() {
        writer.write_proxy_log(pool.clone(), l);
    }
    until("the rows land", 20, async || landed(&pool, &ids).await == 6).await;
    writer.drain(Duration::from_secs(10)).await;
    assert_every_column_landed(&pool, &rows).await;

    // The chain verifies over what was stored.
    let (chain_id, from): (String, i64) = sqlx::query_as(
        "SELECT chain_id, min(chain_seq) FROM proxy_logs WHERE id = ANY($1) GROUP BY chain_id",
    )
    .bind(&ids)
    .fetch_one(&pool)
    .await
    .unwrap();
    let report = audit_verify::verify_chain(&pool, &chain_id, from, 100)
        .await
        .unwrap();
    assert!(report.first_bad_seq.is_none(), "{report:?}");
}

/// The spool carries every column (the clear basis too, under the spool's
/// own protection), its replay binds them, and a row the database refuses
/// in the replayed batch is isolated by the per-row retry while the others
/// land whole.
#[sqlx::test(migrations = "./tests/migrations")]
async fn every_column_lands_through_the_spool_and_the_per_row_retry(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    common::seed_tenant(&pool, T).await;
    let mut r = redis().await;
    let rows: Vec<ProxyLogInsert> = (0..6).map(row_with_every_column).collect();
    let ids: Vec<String> = rows.iter().map(|l| l.id.clone()).collect();
    // A poison row: a clear record id in the sealed column, which the
    // database refuses whatever the writer does.
    let mut poison = row_with_every_column(0);
    poison.outcome_basis = Some(serde_json::json!({
        "carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z",
        "records": [{"kind": "application", "id": "APP-20261118-0001", "version": "14"}]
    }));

    let writer = BackgroundWriter::new()
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
        ))
        .with_spool_namespace(&common::test_redis_namespace());
    let db_down = down(&pool).await;
    for l in rows.iter().cloned().chain([poison.clone()]) {
        writer.write_proxy_log(db_down.clone(), l);
    }
    until("the rows are spooled", 20, async || {
        spooled_rows(&mut r.clone()).await == 7
    })
    .await;
    writer.drain(Duration::from_secs(10)).await;

    // What the spool holds is every column, as written.
    let batches: Vec<String> = r.lrange(keys().audit_stamped, 0, -1).await.unwrap();
    let raw: Vec<String> = r.lrange(keys().audit_spool, 0, -1).await.unwrap();
    let mut spooled: Vec<ProxyLogInsert> = raw
        .iter()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    for b in &batches {
        let v: serde_json::Value = serde_json::from_str(b).unwrap();
        for row in v["rows"].as_array().unwrap() {
            spooled.push(serde_json::from_value(row.clone()).unwrap());
        }
    }
    for l in &rows {
        let s = spooled.iter().find(|s| s.id == l.id).expect("spooled");
        assert_eq!(s.outcome_basis_clear, l.outcome_basis_clear);
        assert_eq!(s.run_policy_decisions, l.run_policy_decisions);
        assert_eq!(s.tool_charge_waived, l.tool_charge_waived);
        assert_eq!(s.network, l.network);
    }

    let live = BackgroundWriter::new()
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
        ))
        .with_spool_namespace(&common::test_redis_namespace());
    live.write_proxy_log(pool.clone(), row());
    until("the good rows land", 40, async || {
        landed(&pool, &ids).await == 6
    })
    .await;
    until("the poison row leaves the spool", 40, async || {
        spooled_rows(&mut r.clone()).await == 0
    })
    .await;
    live.drain(Duration::from_secs(10)).await;
    assert_every_column_landed(&pool, &rows).await;
    assert_eq!(
        landed(&pool, std::slice::from_ref(&poison.id)).await,
        0,
        "the refused row is not written"
    );
    let dead: usize = r.llen(keys().audit_dead).await.unwrap();
    assert_eq!(dead, 1, "the refused row is dead-lettered, not lost");
}

/// The INSERT the writer runs, prepared on the live schema: every column
/// exists and every bind has a type.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_insert_prepares_on_the_live_schema(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    use brutor_gateway_core::services::background_writer::PROXY_LOG_INSERT_COLUMNS;
    let columns: Vec<&str> = PROXY_LOG_INSERT_COLUMNS
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .collect();
    for c in [
        "tool_cost_usd",
        "tool_unpriced",
        "priced_kind",
        "tool_charge_waived",
        "source_network",
        "network_class",
        "network_label",
        "outcome_basis",
        "outcome_basis_clear",
        "outcome_basis_conformance",
        "run_policy_decisions",
    ] {
        assert!(columns.contains(&c), "{c} is not inserted");
    }
    let binds: Vec<String> = (1..=columns.len()).map(|i| format!("${i}")).collect();
    let sql = format!(
        "PREPARE pc_proxy_log_insert AS INSERT INTO proxy_logs ({}) VALUES ({})",
        columns.join(", "),
        binds.join(", ")
    );
    // The test's own SQL text.
    sqlx::raw_sql(sqlx::AssertSqlSafe(&*sql))
        .execute(&pool)
        .await
        .expect("PREPARE");
    let select = format!(
        "PREPARE pc_covered_select AS SELECT {} FROM proxy_logs WHERE chain_id = $1",
        brutor_gateway_core::services::audit_chain::COVERED_SELECT
    );
    // The test's own SQL text.
    sqlx::raw_sql(sqlx::AssertSqlSafe(&*select))
        .execute(&pool)
        .await
        .expect("PREPARE");
}

/// A row's run history rides the spool with it: replayed, its events and
/// decisions land once, in the row's transaction, and a second replay of
/// the same rows writes nothing new (the upsert and `ON CONFLICT DO
/// NOTHING`).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_spooled_rows_run_history_lands_once_with_it(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    use brutor_gateway_core::services::run_history::{
        Decision, FactsState, Phase, Provenance, RunEvent, State,
    };
    use brutor_gateway_core::services::run_history_durable::{ASYNC, RunEventRecord};
    common::seed_tenant(&pool, T).await;
    let mut r = redis().await;
    let root = format!("root-{}", Ulid::new());
    let rows: Vec<ProxyLogInsert> = (1..=3u32)
        .map(|seq| {
            let mut l = row();
            let e = RunEvent {
                seq,
                action: "mcp:crm/get".into(),
                ai_system_id: "sys".into(),
                decision: Decision::Allowed,
                phase: Phase::Response,
                state: State::Final,
                provenance: Provenance::GatewayObserved,
                requested_at_ms: 1_796_126_400_000,
                completed_at_ms: Some(1_796_126_400_100),
                inputs: Default::default(),
                facts: Default::default(),
                facts_state: FactsState::None,
                proxy_log_id: l.id.clone(),
                inputs_hmac_kid: None,
                facts_hmac_kid: None,
                final_reason: None,
                activation_ids: Vec::new(),
            };
            l.root_task_id = Some(root.clone());
            l.run_events = vec![RunEventRecord::of(T, &root, &e, ASYNC)];
            l.run_policy_decision_records = vec![
                serde_json::from_value(serde_json::json!({
                    "seq": seq, "policy_id": "kyc-first", "policy_version": 1,
                    "ai_system_id": "sys", "kind": "requires", "mode": "audit",
                    "verdict": "pass", "relied_on_seqs": [],
                    "decided_at": "2026-12-01T12:00:00.000000Z",
                }))
                .unwrap(),
            ];
            l
        })
        .collect();
    let ids: Vec<String> = rows.iter().map(|l| l.id.clone()).collect();
    let writer = BackgroundWriter::new()
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
        ))
        .with_spool_namespace(&common::test_redis_namespace());
    let db_down = down(&pool).await;
    for l in rows.clone() {
        writer.write_proxy_log(db_down.clone(), l);
    }
    until("the rows are spooled", 20, async || {
        spooled_rows(&mut r.clone()).await == 3
    })
    .await;
    writer.drain(Duration::from_secs(10)).await;
    let live = BackgroundWriter::new()
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
        ))
        .with_spool_namespace(&common::test_redis_namespace());
    // A write wakes the replica's replayer.
    let control = row();
    let mut all = ids.clone();
    all.push(control.id.clone());
    live.write_proxy_log(pool.clone(), control);
    until("the spooled rows land", 40, async || {
        landed(&pool, &all).await == 4
    })
    .await;
    assert_eq!(spooled_rows(&mut r).await, 0, "the spool is empty");
    // The same rows again (a replay whose acknowledgement was lost).
    for l in rows {
        live.write_proxy_log(pool.clone(), l);
    }
    live.drain(Duration::from_secs(10)).await;
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM run_event_facts WHERE tenant_id = $1 AND root_task_id = $2",
    )
    .bind(T)
    .bind(&root)
    .fetch_one(&pool)
    .await
    .unwrap();
    let decisions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM run_policy_decisions WHERE tenant_id = $1 AND root_task_id = $2",
    )
    .bind(T)
    .bind(&root)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((events, decisions), (3, 3));
    let linked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM run_event_facts e JOIN proxy_logs p ON p.id = e.proxy_log_id \
          WHERE e.root_task_id = $1",
    )
    .bind(&root)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(linked, 3, "each event names its row");
}

/// What the landed row `id` carries: its network, class and label.
async fn network_columns(
    pool: &PgPool,
    id: &str,
) -> (Option<String>, Option<String>, Option<String>) {
    sqlx::query_as(
        "SELECT source_network, network_class, network_label FROM proxy_logs WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The fixture's cloud ranges as a classification.
fn cloud_classification() -> (Classification, std::path::PathBuf) {
    let (snapshot, dir) = super::key_network_refusal::fixture_ranges();
    (Classification::with(snapshot), dir)
}

/// A row the full channel moved to the spool waits there unstamped (the
/// writer has not taken it yet) and is stamped when it is replayed, by the
/// replaying writer's classification.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_row_spooled_from_a_full_channel_is_stamped_on_replay(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    common::seed_tenant(&pool, T).await;
    let mut r = redis().await;
    let rows: Vec<ProxyLogInsert> = (0..50)
        .map(|_| {
            let mut l = row();
            l.client_ip = Some("198.51.100.7".into());
            l
        })
        .collect();
    let ids: Vec<String> = rows.iter().map(|l| l.id.clone()).collect();
    let writer = BackgroundWriter::with_log_channel_capacity(1)
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
        ))
        .with_spool_namespace(&common::test_redis_namespace());
    let db_down = down(&pool).await;
    for l in rows {
        writer.write_proxy_log(db_down.clone(), l);
    }
    until("every row is spooled", 30, async || {
        spooled_rows(&mut r.clone()).await == 50
    })
    .await;
    writer.drain(Duration::from_secs(10)).await;
    // Rows the full channel moved to the spool were never taken by the
    // writer: unstamped. The ones it took were stamped under its own (empty)
    // classification and spooled as stamped batches when the database
    // refused them.
    let raw: Vec<String> = r.lrange(keys().audit_spool, 0, -1).await.unwrap();
    assert!(!raw.is_empty(), "the full-channel path was exercised");
    let mut unstamped: Vec<String> = Vec::new();
    for s in &raw {
        let l: ProxyLogInsert = serde_json::from_str(s).unwrap();
        assert_eq!(
            l.network,
            NetworkStamp::Unstamped,
            "spooled before the writer took it"
        );
        unstamped.push(l.id);
    }
    let mut taken: Vec<String> = Vec::new();
    for b in r
        .lrange::<_, Vec<String>>(keys().audit_stamped, 0, -1)
        .await
        .unwrap()
    {
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        for row in v["rows"].as_array().unwrap() {
            let l: ProxyLogInsert = serde_json::from_value(row.clone()).unwrap();
            assert_eq!(
                l.network,
                stamp("198.51.100.0/24", NetworkClass::Other, None)
            );
            taken.push(l.id);
        }
    }
    assert_eq!(unstamped.len() + taken.len(), 50);

    let (classification, dir) = cloud_classification();
    let live = BackgroundWriter::new()
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
        ))
        .with_spool_namespace(&common::test_redis_namespace())
        .with_classification(classification);
    live.write_proxy_log(pool.clone(), row());
    until("every spooled row lands", 60, async || {
        landed(&pool, &ids).await == 50
    })
    .await;
    live.drain(Duration::from_secs(10)).await;
    // Stamped on replay by the replaying writer's classification.
    for id in &unstamped {
        assert_eq!(
            network_columns(&pool, id).await,
            (
                Some("198.51.100.0/24".into()),
                Some("cloud".into()),
                Some("aws:eu-west-1".into())
            ),
            "row {id}"
        );
    }
    // Landed with the stamp they were spooled with.
    for id in &taken {
        assert_eq!(
            network_columns(&pool, id).await,
            (Some("198.51.100.0/24".into()), Some("other".into()), None),
            "row {id}"
        );
    }
    std::fs::remove_dir_all(dir).ok();
}

/// A batch stamped and then spooled whole (the database was down) lands
/// with the facts it was stamped with: the replaying writer, whose
/// classification has changed since, does not recompute them.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stamped_batch_lands_with_the_facts_it_was_stamped_with(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    common::seed_tenant(&pool, T).await;
    let mut r = redis().await;
    let rows: Vec<ProxyLogInsert> = (0..3)
        .map(|_| {
            let mut l = row();
            l.client_ip = Some("198.51.100.7".into());
            l
        })
        .collect();
    let ids: Vec<String> = rows.iter().map(|l| l.id.clone()).collect();
    let (classification, dir) = cloud_classification();
    let writer = BackgroundWriter::new()
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
        ))
        .with_spool_namespace(&common::test_redis_namespace())
        .with_classification(classification);
    let db_down = down(&pool).await;
    for l in rows {
        writer.write_proxy_log(db_down.clone(), l);
    }
    until("the rows are spooled", 20, async || {
        spooled_rows(&mut r.clone()).await == 3
    })
    .await;
    writer.drain(Duration::from_secs(10)).await;
    let batches: Vec<String> = r.lrange(keys().audit_stamped, 0, -1).await.unwrap();
    assert!(!batches.is_empty(), "spooled as a stamped batch");
    for b in &batches {
        let v: serde_json::Value = serde_json::from_str(b).unwrap();
        for row in v["rows"].as_array().unwrap() {
            let l: ProxyLogInsert = serde_json::from_value(row.clone()).unwrap();
            assert_eq!(
                l.network,
                stamp(
                    "198.51.100.0/24",
                    NetworkClass::Cloud,
                    Some("aws:eu-west-1")
                )
            );
        }
    }

    // Replayed by a writer that has no ranges loaded: under its snapshot
    // the address would be `other`.
    let live = BackgroundWriter::new()
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
        ))
        .with_spool_namespace(&common::test_redis_namespace())
        .with_classification(Classification::unconfigured());
    live.write_proxy_log(pool.clone(), row());
    until("the spooled rows land", 40, async || {
        landed(&pool, &ids).await == 3
    })
    .await;
    live.drain(Duration::from_secs(10)).await;
    for id in &ids {
        assert_eq!(
            network_columns(&pool, id).await,
            (
                Some("198.51.100.0/24".into()),
                Some("cloud".into()),
                Some("aws:eu-west-1".into())
            ),
            "row {id}"
        );
    }
    std::fs::remove_dir_all(dir).ok();
}

/// Was: the audit replayer took queued rows off the spool with `LPOP` and
/// held them in memory until they landed; a process killed in that moment
/// lost them. They now wait on the replayer's processing list: the killed
/// writer's lease runs out, another writer reaps the list, and every row
/// lands once.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_audit_replayer_killed_mid_batch_loses_no_row(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    use super::usage_spool::{terminate_waiting, waiting_on_lock};
    common::seed_tenant(&pool, T).await;
    let mut r = redis().await;
    let k = keys();
    let _: () = r.del(&k.workers).await.unwrap();
    let rows: Vec<ProxyLogInsert> = (0..25).map(|_| row()).collect();
    let ids: Vec<String> = rows.iter().map(|l| l.id.clone()).collect();
    let mut store =
        brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(r.clone());
    brutor_gateway_core::services::usage_spool::push(
        &mut store,
        &k.audit_spool,
        &rows,
        k.max_items,
    )
    .await
    .unwrap();
    let handle = store;
    let writer = move || {
        BackgroundWriter::new()
            .with_shadow_redis(Some(handle.clone()))
            .with_spool_namespace(&common::test_redis_namespace())
            .with_spool_lease(Duration::from_secs(1))
    };

    let mut lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE proxy_logs IN EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let killed = writer();
    killed.start_for_test(&pool);
    until("the audit replayer is mid-batch", 30, async || {
        waiting_on_lock(&pool, "INSERT INTO proxy_logs").await > 0
    })
    .await;
    assert_eq!(spooled_rows(&mut r).await, 0, "the rows were taken");
    killed.kill_for_test();
    terminate_waiting(&pool, "INSERT INTO proxy_logs").await;
    lock.rollback().await.unwrap();
    assert_eq!(
        landed(&pool, &ids).await,
        0,
        "nothing landed before the kill"
    );

    let survivor = writer();
    survivor.start_for_test(&pool);
    until("every row of the killed batch lands", 40, async || {
        landed(&pool, &ids).await == ids.len()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM proxy_logs WHERE id = ANY($1)")
        .bind(&ids)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(total, ids.len() as i64, "every row exactly once");
    survivor.drain(Duration::from_secs(10)).await;
    assert_eq!(spooled_rows(&mut r).await, 0);
    let claimed: Vec<String> = r
        .keys(format!("{}:processing:*", k.audit_spool))
        .await
        .unwrap();
    assert!(claimed.is_empty(), "no batch is left claimed: {claimed:?}");
}
