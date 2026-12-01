// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Network and client sightings, written by the audit writer.
//!
//! Every audit row that lands with a credential on the ladder and a client
//! address is sighted: its network (/24 or /48) and its client label are
//! upserted per tenant and credential into `credential_network_sightings`
//! and `credential_client_sightings`, which the control plane's identity
//! detector reads. These tests drive the production writer and read the
//! tables back.

use std::time::Duration;

use sqlx::PgPool;
use ulid::Ulid;

use brutor_gateway_core::models::auth::CredentialKind;
use brutor_gateway_core::models::db::ProxyLogInsert;
use brutor_gateway_core::services::background_writer::BackgroundWriter;
use brutor_gateway_core::services::network_sightings::Intervals;
use brutor_gateway_core::services::proxy_logger;
use brutor_gateway_core::services::source_network::Classification;

use crate::background_writer_chain::test_auth;
use crate::common;

const TENANT: &str = "tenant-sight";

fn row(
    kind: CredentialKind,
    credential_ref: &str,
    ip: Option<&str>,
    ua: Option<&str>,
) -> ProxyLogInsert {
    let mut auth = test_auth(TENANT);
    auth.credential_kind = kind;
    auth.credential_ref = Some(credential_ref.to_string());
    let mut log = proxy_logger::build_proxy_log(
        "llm",
        &auth,
        "POST",
        "/v1/chat/completions",
        None,
        None,
        200,
        5.0,
        true,
        None,
        &format!("corr-{}", Ulid::new()),
    );
    log.client_ip = ip.map(str::to_string);
    log.user_agent = ua.map(str::to_string);
    log
}

fn key_row(key: &str, ip: &str) -> ProxyLogInsert {
    row(
        CredentialKind::ApiKey,
        &format!("api_key:{key}"),
        Some(ip),
        Some("curl/8.7.1"),
    )
}

type NetworkRow = (String, String, String, i64);

async fn networks(pool: &PgPool) -> Vec<NetworkRow> {
    sqlx::query_as(
        "SELECT credential_ref, source_network, network_class, calls \
           FROM credential_network_sightings WHERE tenant_id = $1 \
          ORDER BY credential_ref, source_network",
    )
    .bind(TENANT)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn clients(pool: &PgPool) -> Vec<(String, String, i64)> {
    sqlx::query_as(
        "SELECT credential_ref, client_label, calls FROM credential_client_sightings \
          WHERE tenant_id = $1 ORDER BY credential_ref, client_label",
    )
    .bind(TENANT)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Poll until `networks` returns `n` rows, or give up after `secs`.
async fn wait_for_networks(pool: &PgPool, n: usize, secs: u64) -> Vec<NetworkRow> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        let rows = networks(pool).await;
        if rows.len() >= n || tokio::time::Instant::now() > deadline {
            return rows;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_landed_key_call_is_sighted_within_seconds(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    let writer = BackgroundWriter::new();
    writer.write_proxy_log(pool.clone(), key_row("k1", "203.0.113.77"));

    // A new pair reaches the tables on the next tick of the sightings
    // flusher (every 5 seconds in production). The network and the client
    // pairs are two writes of that flush, each retried on its own: the test
    // waits for both before it compares them.
    let rows = wait_for_networks(&pool, 1, 12).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    while clients(&pool).await.is_empty() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        rows,
        vec![(
            "api_key:k1".to_string(),
            "203.0.113.0/24".to_string(),
            "other".to_string(),
            1
        )]
    );
    let clients = clients(&pool).await;
    assert_eq!(
        clients,
        vec![("api_key:k1".to_string(), "curl/8".to_string(), 1)]
    );
}

/// A writer whose sightings flush every few hundred milliseconds.
fn fast_writer() -> BackgroundWriter {
    BackgroundWriter::new().with_sighting_intervals(Intervals {
        new_pairs: Duration::from_millis(200),
        all_pairs: Duration::from_millis(400),
    })
}

/// Write `rows` and wait until the network sightings hold `calls` calls.
async fn land(pool: &PgPool, rows: Vec<ProxyLogInsert>, calls: i64) -> Vec<NetworkRow> {
    let writer = fast_writer();
    for row in rows {
        writer.write_proxy_log(pool.clone(), row);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let got = networks(pool).await;
        if got.iter().map(|r| r.3).sum::<i64>() >= calls {
            writer.drain(Duration::from_secs(10)).await;
            return networks(pool).await;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{calls} sighted calls within 15 s; have {got:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn r(key: &str, net: &str, class: &str, calls: i64) -> NetworkRow {
    (key.to_string(), net.to_string(), class.to_string(), calls)
}

/// A copied key: the same key used from two networks at the same moment is
/// two sightings, each with its own first and last use.
#[sqlx::test(migrations = "./tests/migrations")]
async fn one_key_from_two_networks_at_once_is_two_sightings(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    let mut rows = Vec::new();
    for i in 0..10 {
        rows.push(key_row("k1", &format!("203.0.113.{i}")));
        rows.push(key_row("k1", &format!("198.51.100.{i}")));
    }
    let got = land(&pool, rows, 20).await;
    assert_eq!(
        got,
        vec![
            r("api_key:k1", "198.51.100.0/24", "other", 10),
            r("api_key:k1", "203.0.113.0/24", "other", 10),
        ]
    );
    let overlap: bool = sqlx::query_scalar(
        "SELECT max(first_seen) <= min(last_seen) FROM credential_network_sightings WHERE tenant_id = $1",
    )
    .bind(TENANT)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(overlap, "the two networks' use overlaps in time");
}

/// Rapid alternation between two networks, across many flushes, never makes
/// more than the two pairs and loses no call.
#[sqlx::test(migrations = "./tests/migrations")]
async fn rapid_alternation_is_two_pairs_and_every_call(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    let writer = fast_writer();
    for i in 0..300 {
        let ip = if i % 2 == 0 {
            "203.0.113.5"
        } else {
            "10.1.2.3"
        };
        writer.write_proxy_log(pool.clone(), key_row("k1", ip));
        if i % 50 == 0 {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    writer.drain(Duration::from_secs(20)).await;
    assert_eq!(
        networks(&pool).await,
        vec![
            r("api_key:k1", "10.1.2.0/24", "private", 150),
            r("api_key:k1", "203.0.113.0/24", "other", 150),
        ]
    );
}

/// The addresses of one IPv6 site are one network: temporary addresses
/// rotating inside a /64, and the /64s of one /48. Another /48 is another.
#[sqlx::test(migrations = "./tests/migrations")]
async fn ipv6_addresses_group_by_their_site(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    let rows = vec![
        key_row("k6", "2001:db8:aa:1:1111:2222:3333:4444"),
        key_row("k6", "2001:db8:aa:1:9e3f:12:ab:7"),
        key_row("k6", "2001:db8:aa:2::1"),
        key_row("k6", "::ffff:203.0.113.9"),
        key_row("k6", "2001:db8:ab:1::1"),
    ];
    assert_eq!(
        land(&pool, rows, 5).await,
        vec![
            r("api_key:k6", "2001:db8:aa::/48", "other", 3),
            r("api_key:k6", "2001:db8:ab::/48", "other", 1),
            r("api_key:k6", "203.0.113.0/24", "other", 1),
        ]
    );
}

/// What is sighted: every credential on the ladder with an address, refused
/// calls included, a Brutor token under its parent. What is not: platform
/// service keys, sessions, callers with no credential, and rows with no
/// address or an address that does not parse.
#[sqlx::test(migrations = "./tests/migrations")]
async fn what_is_sighted_and_what_is_not(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    let mut refused = key_row("k2", "192.0.2.1");
    refused.error_type = Some("credential_network".into());
    refused.credential_policy_outcome = Some("refused".into());
    refused.http_status_code = Some(403);
    let rows = vec![
        refused,
        row(
            CredentialKind::WorkloadToken,
            "token:idp-1:spiffe://e.org/a",
            Some("10.0.0.1"),
            None,
        ),
        row(
            CredentialKind::BrutorToken,
            "brutor_token:jti-1\u{2190}token:idp-1:spiffe://e.org/a",
            Some("10.0.0.2"),
            None,
        ),
        row(
            CredentialKind::PlatformService,
            "api_key:platform",
            Some("10.9.9.9"),
            None,
        ),
        row(
            CredentialKind::HumanSession,
            "session:u1",
            Some("10.9.9.9"),
            None,
        ),
        row(CredentialKind::ApiKey, "api_key:k3", None, None),
        row(
            CredentialKind::ApiKey,
            "api_key:k4",
            Some("not-an-address"),
            None,
        ),
    ];
    assert_eq!(
        land(&pool, rows, 3).await,
        vec![
            r("api_key:k2", "192.0.2.0/24", "other", 1),
            r("token:idp-1:spiffe://e.org/a", "10.0.0.0/24", "private", 2),
        ]
    );
    assert_eq!(
        clients(&pool).await,
        vec![
            ("api_key:k2".to_string(), "curl/8".to_string(), 1),
            (
                "token:idp-1:spiffe://e.org/a".to_string(),
                "none".to_string(),
                2
            ),
        ]
    );
}

/// A row the database refuses is not a call on the record and is not
/// sighted; the rest of its batch, landed one by one, is.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_row_the_database_refuses_is_not_sighted(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    let mut bad = key_row("bad", "203.0.113.1");
    bad.http_method = "X".repeat(40);
    let writer = fast_writer();
    // One batch: queue all three before the consumer starts taking them.
    writer.write_proxy_log(pool.clone(), key_row("good1", "203.0.113.1"));
    writer.write_proxy_log(pool.clone(), bad);
    writer.write_proxy_log(pool.clone(), key_row("good2", "203.0.113.1"));
    tokio::time::sleep(Duration::from_secs(2)).await;
    writer.drain(Duration::from_secs(10)).await;
    let keys: Vec<String> = networks(&pool).await.into_iter().map(|r| r.0).collect();
    assert_eq!(keys, vec!["api_key:good1", "api_key:good2"]);
}

/// A sighting of a tenant that no longer exists is skipped, and does not
/// hold back the others written with it.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_missing_tenant_does_not_hold_back_the_others(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    let mut ghost = key_row("g", "203.0.113.1");
    ghost.tenant_id = "tenant-gone".into();
    let got = land(&pool, vec![ghost, key_row("k1", "203.0.113.1")], 1).await;
    assert_eq!(got, vec![r("api_key:k1", "203.0.113.0/24", "other", 1)]);
}

/// The 30-day return rule: a network the credential was silent on for 30
/// days or more is noticed again (database time) with the row time of the
/// return; within 30 days nothing is noticed again.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_return_after_thirty_days_is_noticed_again(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    for (key, net, days) in [
        ("api_key:back", "203.0.113.0/24", 40),
        ("api_key:near", "198.51.100.0/24", 10),
    ] {
        sqlx::query(
            "INSERT INTO credential_network_sightings \
               (tenant_id, credential_ref, source_network, network_class, first_seen, last_seen, calls, noticed_at) \
             VALUES ($1, $2, $3, 'other', now() - make_interval(days => $4 + 5), \
                     now() - make_interval(days => $4), 7, now() - make_interval(days => $4 + 5))",
        )
        .bind(TENANT)
        .bind(key)
        .bind(net)
        .bind(days)
        .execute(&pool)
        .await
        .unwrap();
    }
    let back = key_row("back", "203.0.113.50");
    let back_at = back.timestamp;
    land(&pool, vec![back, key_row("near", "198.51.100.50")], 16).await;
    let rows: Vec<(String, Option<brutor_time::UtcDateTime>, bool, i64)> = sqlx::query_as(
        "SELECT credential_ref, returned_at, noticed_at > now() - interval '1 minute', calls \
           FROM credential_network_sightings WHERE tenant_id = $1 ORDER BY credential_ref",
    )
    .bind(TENANT)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows[0].0, "api_key:back");
    assert_eq!(
        rows[0].1.map(|t| t.unix_micros()),
        Some(back_at.unix_micros())
    );
    assert!(rows[0].2, "noticed again");
    assert_eq!(rows[0].3, 8);
    assert_eq!(rows[1], ("api_key:near".to_string(), None, false, 8));
}

/// Shutdown writes what is pending, after the audit rows it came from.
#[sqlx::test(migrations = "./tests/migrations")]
async fn shutdown_writes_the_pending_sightings(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    // Ticks far longer than the test: only the shutdown flush can write.
    let writer = BackgroundWriter::new().with_sighting_intervals(Intervals {
        new_pairs: Duration::from_secs(3600),
        all_pairs: Duration::from_secs(3600),
    });
    writer.write_proxy_log(pool.clone(), key_row("k1", "203.0.113.1"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    writer.drain(Duration::from_secs(10)).await;
    assert_eq!(
        networks(&pool).await,
        vec![r("api_key:k1", "203.0.113.0/24", "other", 1)]
    );
}

type GapRow = (String, String, i64, bool);

/// The gaps recorded for `TENANT`: (tenant, reason, dropped, window covers `at`).
async fn gaps_covering(pool: &PgPool, at: brutor_time::UtcDateTime) -> Vec<GapRow> {
    sqlx::query_as(
        "SELECT tenant_id, reason, dropped, (window_from <= $2 AND window_to >= $2) \
           FROM sighting_gaps WHERE tenant_id = $1 ORDER BY recorded_at",
    )
    .bind(TENANT)
    .bind(at)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// A burst from a new network overflows the hand-off to the sightings
/// writer. The audit rows land; the sightings that did not fit are not
/// silently lost: the window they cover is recorded, durably and at once,
/// for the detector to rescan.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_full_hand_off_records_the_window_it_lost(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    // A one-place hand-off whose writer flushes only on the hour: the burst
    // cannot fit.
    let writer = BackgroundWriter::new()
        .with_sightings_channel_capacity(1)
        .with_sighting_intervals(Intervals {
            new_pairs: Duration::from_secs(3600),
            all_pairs: Duration::from_secs(3600),
        });
    let burst: Vec<ProxyLogInsert> = (0..200)
        .map(|i| key_row("burst", &format!("198.51.100.{}", i % 250)))
        .collect();
    let at = burst[100].timestamp;
    for row in burst {
        writer.write_proxy_log(pool.clone(), row);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let gaps = loop {
        let landed: i64 =
            sqlx::query_scalar("SELECT count(*) FROM proxy_logs WHERE tenant_id = $1")
                .bind(TENANT)
                .fetch_one(&pool)
                .await
                .unwrap();
        let gaps = gaps_covering(&pool, at).await;
        if landed == 200 && gaps.iter().map(|g| g.2).sum::<i64>() >= 150 {
            break gaps;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "200 rows landed and their lost sightings recorded within 15 s; have {landed} rows, {gaps:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(gaps.iter().all(|g| g.1 == "channel_full"), "{gaps:?}");
    assert!(gaps.iter().any(|g| g.3), "a gap covers the burst: {gaps:?}");
    writer.drain(Duration::from_secs(10)).await;
}

/// The writer's marker: (window_from, window_to, renewed in the last minute).
async fn marker(
    pool: &PgPool,
) -> Option<(brutor_time::UtcDateTime, brutor_time::UtcDateTime, bool)> {
    sqlx::query_as(
        "SELECT window_from, window_to, updated_at > now() - interval '1 minute' \
           FROM sighting_gaps WHERE reason = 'writer'",
    )
    .fetch_optional(pool)
    .await
    .unwrap()
}

/// A running writer keeps a marker over what it holds unwritten, so a crash
/// leaves a window to rescan; a row older than the marker (a replayed batch)
/// widens it before its sighting is handed over, and the marker covers that
/// row for as long as its sighting is unwritten; a clean stop with nothing
/// unwritten removes it.
///
/// The sightings writer flushes and renews only at its interval, here an
/// hour: nothing it does moves the marker while the test looks, so what the
/// test sees is the hand-off's doing alone. (The rows land before their
/// sightings are handed over, `network_sightings::observe`: a check made the
/// moment the second row landed raced the hand-off, and a check after the
/// writer's next flush raced the renewal that legitimately moves the marker
/// past a written sighting.)
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_writer_keeps_a_marker_over_what_it_holds_and_removes_it_at_a_clean_stop(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    let writer = BackgroundWriter::new().with_sighting_intervals(Intervals {
        new_pairs: Duration::from_secs(3600),
        all_pairs: Duration::from_secs(3600),
    });
    writer.write_proxy_log(pool.clone(), key_row("k1", "203.0.113.1"));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while marker(&pool).await.is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "a marker within 10 s"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(marker(&pool).await.unwrap().2, "renewed");

    // A row from an hour ago: the marker reaches back to it before the
    // row's sighting is handed over.
    let mut old = key_row("k1", "198.51.100.1");
    old.timestamp = common::db_now() - brutor_time::SignedDuration::from_hours(1);
    let old_at = old.timestamp;
    writer.write_proxy_log(pool.clone(), old);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let landed: i64 =
            sqlx::query_scalar("SELECT count(*) FROM proxy_logs WHERE tenant_id = $1")
                .bind(TENANT)
                .fetch_one(&pool)
                .await
                .unwrap();
        let (from, _, _) = marker(&pool).await.expect("the marker");
        if landed == 2 && from.unix_micros() <= old_at.unix_micros() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "2 rows, and the marker over the old one, within 10 s: {landed} rows, the marker from {from}, \
             the old row at {old_at}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Its sighting is unwritten, and the marker keeps covering it.
    for _ in 0..5 {
        let written = networks(&pool).await;
        assert!(
            written.iter().all(|n| !n.1.starts_with("198.51.100.")),
            "the old row's sighting is not written before the flush: {written:?}"
        );
        let (from, _, renewed) = marker(&pool).await.expect("the marker");
        assert!(
            from.unix_micros() <= old_at.unix_micros() && renewed,
            "the marker covers the unwritten old row: {from} > {old_at}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    writer.drain(Duration::from_secs(10)).await;
    assert_eq!(marker(&pool).await, None, "a clean stop removes the marker");
    assert_eq!(networks(&pool).await.len(), 2);
}

/// A writer that stops without a clean drain (a crash, as far as the
/// database can tell) leaves its marker behind, no longer renewed.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_writer_that_never_drains_leaves_its_marker(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    {
        let writer = BackgroundWriter::new().with_sighting_intervals(Intervals {
            new_pairs: Duration::from_millis(200),
            all_pairs: Duration::from_secs(3600),
        });
        writer.write_proxy_log(pool.clone(), key_row("k1", "203.0.113.1"));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while marker(&pool).await.is_none() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "a marker within 10 s"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    assert!(marker(&pool).await.is_some());
}

/// The label of a network (a cloud region, an ASN) is the latest address's,
/// as its class is: a flush of an older sighting does not overwrite it, and
/// a pair without a label clears it only when it is the later one.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_network_label_is_the_latest_addresss(pool: PgPool) {
    use brutor_gateway_core::services::network_sightings::{Aggregator, Sighting, Take};
    use brutor_gateway_core::services::sighting_gaps::GapBook;
    use std::sync::Arc;

    common::seed_tenant(&pool, TENANT).await;
    let at = |secs: i64| brutor_time::UtcDateTime::from_unix(1_800_000_000 + secs, 0).unwrap();
    let sighting = |label: Option<&str>, class: &'static str, secs: i64| Sighting {
        tenant_id: TENANT.to_string(),
        key: "api_key:labelled".to_string(),
        source_network: "198.51.100.0/24".to_string(),
        network_class: class,
        network_label: label.map(Arc::from),
        client_label: "curl/8".to_string(),
        at: at(secs),
    };
    let label = || async {
        sqlx::query_as::<_, (String, Option<String>, i64)>(
            "SELECT network_class, network_label, calls FROM credential_network_sightings \
              WHERE tenant_id = $1 AND credential_ref = 'api_key:labelled'",
        )
        .bind(TENANT)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let mut agg = Aggregator::new(Arc::new(GapBook::new()));
    agg.add(&sighting(Some("aws:eu-west-1"), "cloud", 10));
    agg.flush(&pool, Take::All).await.unwrap();
    assert_eq!(
        label().await,
        ("cloud".into(), Some("aws:eu-west-1".into()), 1)
    );

    // An older row flushed later (a replayed batch) keeps the newer label.
    agg.add(&sighting(Some("as64500:DE"), "other", 5));
    agg.flush(&pool, Take::All).await.unwrap();
    assert_eq!(
        label().await,
        ("cloud".into(), Some("aws:eu-west-1".into()), 2)
    );

    // A later row without a label: the network's label is now none.
    agg.add(&sighting(None, "other", 20));
    agg.flush(&pool, Take::All).await.unwrap();
    assert_eq!(label().await, ("other".into(), None, 3));
}

// ---------------------------------------------------------------------------
// The writer stamps the network facts, one snapshot per batch
// ---------------------------------------------------------------------------

/// What the landed row `id` carries: its network, class and label.
async fn stamped(pool: &PgPool, id: &str) -> (Option<String>, Option<String>, Option<String>) {
    sqlx::query_as(
        "SELECT source_network, network_class, network_label FROM proxy_logs WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn some(
    network: &str,
    class: &str,
    label: Option<&str>,
) -> (Option<String>, Option<String>, Option<String>) {
    (
        Some(network.to_string()),
        Some(class.to_string()),
        label.map(str::to_string),
    )
}

/// The writer of the gateway, classifying with `classification`.
fn classifying_writer(classification: Classification) -> BackgroundWriter {
    fast_writer().with_classification(classification)
}

/// A landed row carries its client address's network facts as the loaded
/// classification gives them: a cloud address its class and region label,
/// a private one its class, a row with no address none; and the sighting of
/// the cloud row is the class and label the row was stamped with.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_landed_row_carries_the_network_facts_of_the_loaded_classification(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    let (snapshot, dir) = super::key_network_refusal::fixture_ranges();
    let writer = classifying_writer(Classification::with(snapshot));
    let cloud = key_row("cloud", "198.51.100.7");
    let private = key_row("private", "10.1.2.3");
    let none = row(CredentialKind::ApiKey, "api_key:none", None, None);
    let ids = [cloud.id.clone(), private.id.clone(), none.id.clone()];
    for l in [cloud, private, none] {
        writer.write_proxy_log(pool.clone(), l);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while networks(&pool).await.len() < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "sighted within 15 s"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    writer.drain(Duration::from_secs(10)).await;
    assert_eq!(
        stamped(&pool, &ids[0]).await,
        some("198.51.100.0/24", "cloud", Some("aws:eu-west-1"))
    );
    assert_eq!(
        stamped(&pool, &ids[1]).await,
        some("10.1.2.0/24", "private", None)
    );
    assert_eq!(stamped(&pool, &ids[2]).await, (None, None, None));
    let sighted: (String, Option<String>) = sqlx::query_as(
        "SELECT network_class, network_label FROM credential_network_sightings \
          WHERE tenant_id = $1 AND credential_ref = 'api_key:cloud'",
    )
    .bind(TENANT)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sighted, ("cloud".into(), Some("aws:eu-west-1".into())));
    std::fs::remove_dir_all(dir).ok();
}

/// The classification the writer reads is the one the gateway loads: a
/// reload installed after the writer was made is what the next batch is
/// stamped with.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_reloaded_classification_stamps_the_next_batch(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    let classification = Classification::unconfigured();
    let writer = classifying_writer(classification.clone());
    let before = key_row("before", "198.51.100.7");
    let before_id = before.id.clone();
    writer.write_proxy_log(pool.clone(), before);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while networks(&pool).await.is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "landed within 15 s");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (snapshot, dir) = super::key_network_refusal::fixture_ranges();
    classification.install(snapshot);
    let after = key_row("after", "198.51.100.7");
    let after_id = after.id.clone();
    writer.write_proxy_log(pool.clone(), after);
    while networks(&pool).await.len() < 2 {
        assert!(tokio::time::Instant::now() < deadline, "landed within 15 s");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    writer.drain(Duration::from_secs(10)).await;
    assert_eq!(
        stamped(&pool, &before_id).await,
        some("198.51.100.0/24", "other", None)
    );
    assert_eq!(
        stamped(&pool, &after_id).await,
        some("198.51.100.0/24", "cloud", Some("aws:eu-west-1"))
    );
    std::fs::remove_dir_all(dir).ok();
}

/// The per-row fallback lands the rows of a batch the database refused
/// whole with the stamp of that batch.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_per_row_fallback_lands_each_row_stamped(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    let (snapshot, dir) = super::key_network_refusal::fixture_ranges();
    let writer = classifying_writer(Classification::with(snapshot));
    let mut bad = key_row("bad", "198.51.100.7");
    bad.http_method = "X".repeat(40);
    let good1 = key_row("good1", "198.51.100.7");
    let good2 = key_row("good2", "192.0.2.200");
    let (id1, id2) = (good1.id.clone(), good2.id.clone());
    writer.write_proxy_log(pool.clone(), good1);
    writer.write_proxy_log(pool.clone(), bad);
    writer.write_proxy_log(pool.clone(), good2);
    tokio::time::sleep(Duration::from_secs(2)).await;
    writer.drain(Duration::from_secs(10)).await;
    assert_eq!(
        stamped(&pool, &id1).await,
        some("198.51.100.0/24", "cloud", Some("aws:eu-west-1"))
    );
    assert_eq!(
        stamped(&pool, &id2).await,
        some("192.0.2.0/24", "other", None)
    );
    std::fs::remove_dir_all(dir).ok();
}

/// A client address that does not parse lands with no network facts (and
/// is not sighted); the row itself is on the record.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unparsable_address_lands_without_network_facts(pool: PgPool) {
    common::seed_tenant(&pool, TENANT).await;
    let writer = fast_writer();
    let garbage = key_row("garbage", "not-an-address");
    let control = key_row("control", "203.0.113.5");
    let id = garbage.id.clone();
    writer.write_proxy_log(pool.clone(), garbage);
    writer.write_proxy_log(pool.clone(), control);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while networks(&pool).await.is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "landed within 15 s");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    writer.drain(Duration::from_secs(10)).await;
    assert_eq!(stamped(&pool, &id).await, (None, None, None));
    let keys: Vec<String> = networks(&pool).await.into_iter().map(|r| r.0).collect();
    assert_eq!(keys, vec!["api_key:control"]);
}
