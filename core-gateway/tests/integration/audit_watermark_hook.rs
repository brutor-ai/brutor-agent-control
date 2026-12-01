// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The audit writer publishes its watermark: a time before which every
//! audit row this replica holds is in Postgres. The control plane closes a
//! day's cost roll-up only once the lowest live watermark is past it.
//!
//! * A replica holding a row Postgres has not taken (in memory, in its
//!   spill) publishes that row's time, and keeps doing so until it lands.
//! * A replica that stops publishing drops out when its lease ends.
//! * A process that starts on a stopped process's spill publishes nothing
//!   later than the oldest row in it (the epoch while it reads it), until
//!   the rows land.
//! * A row handed to the shared Redis spool leaves the replica's custody
//!   (the day close reads the spool itself), and the replica that takes it
//!   from there holds it until it lands.
//!
//! Real Postgres (through a fault proxy) and the real Redis.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use sqlx::PgPool;

use brutor_gateway_core::services::background_writer::BackgroundWriter;
use brutor_gateway_core::services::cache::usage_state::UsageState;
use brutor_gateway_core::services::cache::usage_state::audit_watermark::watermark_key;

use crate::audit_durable::{
    FaultProxy, SERIAL, landed, open_spill, pg_addr, pool_through, row, spill_root, until,
};
use crate::common;

const INTERVAL: Duration = Duration::from_millis(100);

async fn redis_conn() -> redis::aio::ConnectionManager {
    let url = common::test_redis_url();
    let client = redis::Client::open(url.as_str()).expect("redis url");
    redis::aio::ConnectionManager::new(client)
        .await
        .unwrap_or_else(|e| panic!("connect to the test Redis at {url} (set TEST_REDIS_URL): {e}"))
}

async fn usage_state() -> Arc<UsageState> {
    Arc::new(UsageState::new(Some(redis_conn().await)))
}

fn instance_id(name: &str) -> String {
    format!("{name}-{}", ulid::Ulid::new())
}

/// The watermark `replica` last published, if its key is live.
async fn published(replica: &str) -> Option<i64> {
    let mut c = redis_conn().await;
    redis::cmd("GET")
        .arg(watermark_key(replica))
        .query_async(&mut c)
        .await
        .unwrap()
}

fn writer_with_watermark(capacity: usize, us: &Arc<UsageState>, replica: &str) -> BackgroundWriter {
    BackgroundWriter::with_log_channel_capacity(capacity).with_audit_watermark(
        us.clone(),
        replica.to_string(),
        INTERVAL,
    )
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_replica_holding_a_row_not_yet_in_postgres_holds_its_watermark(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-wm-lag";
    common::seed_tenant(&pool, t).await;
    let us = usage_state().await;
    let lagging = instance_id("wm-lag");
    let root = spill_root();
    let pg = FaultProxy::start(pg_addr(&pool)).await;
    let writer_pool = pool_through(&pool, &pg).await;
    let w = writer_with_watermark(8, &us, &lagging).with_wal(Some(open_spill(&root, 64 << 20)));
    pg.down();
    let rows: Vec<_> = (0..5).map(|_| row(t)).collect();
    let oldest = rows
        .iter()
        .map(|r| r.timestamp.unix_millis())
        .min()
        .unwrap();
    let newest = rows
        .iter()
        .map(|r| r.timestamp.unix_millis())
        .max()
        .unwrap();
    let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    for r in rows {
        w.write_proxy_log(writer_pool.clone(), r);
    }
    until("the rows are in the spill", 60, async || {
        w.stats().audit_spilled.load(Ordering::Relaxed) >= 5
    })
    .await;
    // A replica with nothing pending publishes the present: the lagging one
    // is what the cluster's watermark is.
    let healthy = instance_id("wm-ok");
    us.publish_audit_watermark(&healthy, crate::common::db_now().unix_millis(), 5_000)
        .await
        .unwrap();
    for _ in 0..10 {
        tokio::time::sleep(INTERVAL).await;
        let wm = published(&lagging)
            .await
            .expect("the lagging replica publishes");
        assert!(
            wm <= oldest,
            "a row from {oldest} is not in Postgres; the replica published {wm}"
        );
        let cluster = us
            .audit_watermark()
            .await
            .unwrap()
            .expect("two live replicas");
        assert!(
            cluster <= oldest,
            "the cluster's watermark {cluster} waits for {oldest}"
        );
    }
    assert_eq!(
        w.watermark_tracker().pending(),
        5,
        "the spilled rows are held"
    );

    pg.up().await;
    until("the rows land", 90, async || {
        landed(&pool, &ids).await == ids.len()
    })
    .await;
    until("the watermark moves past them", 30, async || {
        published(&lagging).await.is_some_and(|wm| wm > newest)
    })
    .await;
    assert_eq!(w.watermark_tracker().pending(), 0);
    w.drain(Duration::from_secs(10)).await;
    let _ = std::fs::remove_dir_all(root);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_replica_that_stops_publishing_drops_out_when_its_lease_ends(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let us = usage_state().await;
    let dead = instance_id("wm-dead");
    let w = writer_with_watermark(8, &us, &dead);
    w.start(&pool);
    until("the replica publishes", 10, async || {
        published(&dead).await.is_some()
    })
    .await;
    // The crash: its tasks stop, nothing publishes again.
    w.abandon_for_test();
    until("its key lapses (three intervals)", 5, async || {
        published(&dead).await.is_none()
    })
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_restarted_replica_holds_the_watermark_at_its_spilled_rows_until_they_land(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-wm-restart";
    common::seed_tenant(&pool, t).await;
    let us = usage_state().await;
    let root = spill_root();
    let pg = FaultProxy::start(pg_addr(&pool)).await;
    let writer_pool = pool_through(&pool, &pg).await;

    let first = instance_id("wm-first");
    let spill = open_spill(&root, 64 << 20);
    let crashed = writer_with_watermark(8, &us, &first).with_wal(Some(spill.clone()));
    pg.down();
    let rows: Vec<_> = (0..6).map(|_| row(t)).collect();
    let oldest = rows
        .iter()
        .map(|r| r.timestamp.unix_millis())
        .min()
        .unwrap();
    let newest = rows
        .iter()
        .map(|r| r.timestamp.unix_millis())
        .max()
        .unwrap();
    let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    for r in rows {
        crashed.write_proxy_log(writer_pool.clone(), r);
    }
    until("the rows are in the spill", 60, async || {
        crashed.stats().audit_spilled.load(Ordering::Relaxed) >= 6
    })
    .await;
    crashed.abandon_for_test();
    drop(crashed);
    drop(spill);
    until("the stopped process's key lapses", 5, async || {
        published(&first).await.is_none()
    })
    .await;

    // The next process, on the same spill volume, with Postgres still down.
    let next_id = instance_id("wm-next");
    let next = writer_with_watermark(8, &us, &next_id).with_wal(Some(open_spill(&root, 64 << 20)));
    next.start(&writer_pool);
    until("the next process publishes", 10, async || {
        published(&next_id).await.is_some()
    })
    .await;
    // From its first publication on, never later than the stopped process's
    // oldest row; once it has read the spill, exactly that row's time.
    let mut seen_exact = false;
    for _ in 0..30 {
        let wm = published(&next_id).await.expect("live");
        assert!(
            wm <= oldest,
            "published {wm} with a row from {oldest} unwritten"
        );
        if wm == oldest {
            seen_exact = true;
        }
        tokio::time::sleep(INTERVAL).await;
    }
    assert!(
        seen_exact,
        "once the spill is read the watermark is its oldest row"
    );

    pg.up().await;
    until("the adopted rows land", 90, async || {
        landed(&pool, &ids).await == ids.len()
    })
    .await;
    until("the watermark moves past them", 30, async || {
        published(&next_id).await.is_some_and(|wm| wm > newest)
    })
    .await;
    next.drain(Duration::from_secs(10)).await;
    let _ = std::fs::remove_dir_all(root);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_row_handed_to_the_shared_spool_is_held_by_the_replica_that_lands_it(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-wm-spool";
    common::seed_tenant(&pool, t).await;
    let us = usage_state().await;
    let ns = common::test_redis_namespace();
    let pg = FaultProxy::start(pg_addr(&pool)).await;
    let down_pool = pool_through(&pool, &pg).await;
    let (ra, rb) = (instance_id("wm-a"), instance_id("wm-b"));
    let a = writer_with_watermark(2, &us, &ra)
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                redis_conn().await,
            ),
        ))
        .with_spool_namespace(&ns);
    pg.down();
    let rows: Vec<_> = (0..6).map(|_| row(t)).collect();
    let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    for r in rows {
        a.write_proxy_log(down_pool.clone(), r);
    }
    until("the rows are on the shared spool", 60, async || {
        a.stats().audit_spooled.load(Ordering::Relaxed) >= 6
    })
    .await;
    until("the replica no longer holds them", 10, async || {
        a.watermark_tracker().pending() == 0
    })
    .await;
    // Another replica, whose database is up, takes them and lands them.
    let b = writer_with_watermark(64, &us, &rb)
        .with_shadow_redis(Some(
            brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                redis_conn().await,
            ),
        ))
        .with_spool_namespace(&ns);
    b.start(&pool);
    until("the spooled rows land", 90, async || {
        landed(&pool, &ids).await == ids.len()
    })
    .await;
    until("the replica that landed them holds none", 10, async || {
        b.watermark_tracker().pending() == 0
    })
    .await;
    a.abandon_for_test();
    b.drain(Duration::from_secs(10)).await;
}
