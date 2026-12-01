// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every key the run state and the admission engine write expires.
//!
//! The real test Redis. A key without an expiry outlives everything that
//! reads it, and under `noeviction` it is never reclaimed:
//!
//! * a run's pause time (`brutor:run:…:paused`) was written by a `SET` that
//!   dropped the key's expiry, and a second call put one back afterwards: in
//!   between, and for good when that second call failed, the key lived for
//!   ever. It is now written in one script that keeps (or gives) its expiry;
//! * an in-flight slot set had no expiry at all: the set of a scope nobody
//!   calls again stayed, its members long dead. It now expires with the
//!   lease of its last member, plus one lease.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use brutor_gateway_core::services::cache::usage_state::{
    Admission, Dim, Finish, HOLD_LEASE_MS, RUN_TTL_SECS, Shape, UsageState, Verdict,
};

async fn conn() -> redis::aio::ConnectionManager {
    let client = redis::Client::open(crate::common::test_redis_url().as_str()).expect("url");
    redis::aio::ConnectionManager::new(client)
        .await
        .expect("a Redis at TEST_REDIS_URL")
}

async fn replica() -> Arc<UsageState> {
    Arc::new(UsageState::new(Some(conn().await)))
}

fn ns() -> String {
    format!("expiry-{}", uuid::Uuid::new_v4().simple())
}

async fn pttl(c: &mut redis::aio::ConnectionManager, key: &str) -> i64 {
    redis::cmd("PTTL")
        .arg(key)
        .query_async(c)
        .await
        .expect("PTTL")
}

fn paused_key(tenant: &str, run: &str) -> String {
    format!("brutor:run:{tenant}:{run}:paused")
}

#[tokio::test]
async fn a_first_pause_writes_its_key_with_an_expiry() {
    let us = replica().await;
    let (t, run) = ("t-expiry", ns());
    us.run_record_paused(t, &run, 1_500, 60).await;
    let ttl = pttl(&mut conn().await, &paused_key(t, &run)).await;
    assert!(
        ttl > 0 && ttl <= RUN_TTL_SECS as i64 * 1000,
        "the pause key expires with the run: PTTL {ttl}"
    );
}

#[tokio::test]
async fn a_pause_never_leaves_its_key_without_an_expiry() {
    let us = replica().await;
    let (t, run) = (String::from("t-expiry"), ns());
    // The run exists: its clock and its pause key.
    us.run_usage(&t, &run).await.expect("run usage");
    us.run_record_paused(&t, &run, 1, 60).await;

    // Another client watches the key's expiry while the pause grows.
    let key = paused_key(&t, &run);
    let stop = Arc::new(AtomicBool::new(false));
    let (bare, looks) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let watcher = {
        let (stop, bare, looks, key) = (stop.clone(), bare.clone(), looks.clone(), key.clone());
        tokio::spawn(async move {
            let mut c = conn().await;
            while !stop.load(Ordering::Acquire) {
                // -1: the key exists and has no expiry.
                if pttl(&mut c, &key).await == -1 {
                    bare.fetch_add(1, Ordering::Relaxed);
                }
                looks.fetch_add(1, Ordering::Relaxed);
            }
        })
    };
    for paused in 2..400 {
        us.run_record_paused(&t, &run, paused, 60).await;
    }
    stop.store(true, Ordering::Release);
    watcher.await.unwrap();
    assert!(looks.load(Ordering::Relaxed) > 50, "the watcher looked");
    assert_eq!(
        bare.load(Ordering::Relaxed),
        0,
        "the pause key existed without an expiry"
    );
}

#[tokio::test]
async fn a_pause_keeps_a_longer_expiry_it_finds() {
    let us = replica().await;
    let (t, run) = ("t-expiry", ns());
    let key = paused_key(t, &run);
    let mut c = conn().await;
    // Kept alive for a long approval window.
    let long = RUN_TTL_SECS * 3;
    let _: () = redis::cmd("SET")
        .arg(&key)
        .arg(5)
        .arg("EX")
        .arg(long)
        .query_async(&mut c)
        .await
        .unwrap();
    us.run_record_paused(t, &run, 9_000, 60).await;
    let v: i64 = redis::cmd("GET")
        .arg(&key)
        .query_async(&mut c)
        .await
        .unwrap();
    assert_eq!(v, 9_000, "the pause only grows");
    let ttl = pttl(&mut c, &key).await;
    assert!(
        ttl > (RUN_TTL_SECS as i64 * 2) * 1000,
        "the longer expiry is kept: PTTL {ttl}"
    );
    // A smaller figure changes nothing, the expiry included.
    us.run_record_paused(t, &run, 10, 60).await;
    let v: i64 = redis::cmd("GET")
        .arg(&key)
        .query_async(&mut c)
        .await
        .unwrap();
    assert_eq!(v, 9_000);
    assert!(pttl(&mut c, &key).await > (RUN_TTL_SECS as i64 * 2) * 1000);
}

#[tokio::test]
async fn an_abandoned_slot_set_expires_with_its_last_lease() {
    let us = replica().await;
    let slot = format!("{}:slot", ns());
    let adm = |id: &str| Admission {
        hold_id: Some(id.to_string()),
        dims: vec![Dim::slot(slot.clone(), 2)],
        shape: Shape::count(),
    };
    let mut c = conn().await;
    let bound = 2 * HOLD_LEASE_MS;

    // A holder takes a slot and is never heard of again.
    let held = format!("{slot}-gone");
    assert!(matches!(
        us.admit(&adm(&held)).await.unwrap(),
        Verdict::Admitted { .. }
    ));
    let ttl = pttl(&mut c, &slot).await;
    assert!(
        ttl > HOLD_LEASE_MS && ttl <= bound,
        "the slot set expires one lease after its last member's: PTTL {ttl}"
    );

    // A renewal moves the members' leases: the set's expiry follows.
    let _: () = redis::cmd("PEXPIRE")
        .arg(&slot)
        .arg(HOLD_LEASE_MS / 2)
        .query_async(&mut c)
        .await
        .unwrap();
    us.renew_live_holds().await.unwrap();
    let ttl = pttl(&mut c, &slot).await;
    assert!(
        ttl > HOLD_LEASE_MS && ttl <= bound,
        "renewed, the set lives as long as its newest lease: PTTL {ttl}"
    );

    // A second holder; the first ends. The set lives for the one left.
    let other = format!("{slot}-other");
    assert!(matches!(
        us.admit(&adm(&other)).await.unwrap(),
        Verdict::Admitted { .. }
    ));
    us.finish_hold(&held, Finish::Release, &[]).await.unwrap();
    let ttl = pttl(&mut c, &slot).await;
    assert!(ttl > 0 && ttl <= bound, "PTTL {ttl}");

    // The last one ends: no set is left.
    us.finish_hold(&other, Finish::Release, &[]).await.unwrap();
    let exists: i64 = redis::cmd("EXISTS")
        .arg(&slot)
        .query_async(&mut c)
        .await
        .unwrap();
    assert_eq!(exists, 0, "an empty slot set is gone");
}
