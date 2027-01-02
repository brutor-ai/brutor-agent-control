// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Several trust bundle sources of one trust domain, against a live
//! Postgres and real endpoints: quorum 1 (the union; a source down shows
//! `degraded` and is still served), quorum 2 (an authority one source alone
//! publishes is not trusted; a source down is `stale`, 503), a PEM source
//! beside an endpoint, a changed source loaded from scratch, a source of a
//! provider that is not an enabled `spiffe` one authenticating nothing, and
//! the snapshots: written after a fetch, read at start (served within the
//! grace with the endpoint down), ignored when older than the re-trust, and
//! the monotonic upsert.

use brutor_gateway_core::mtls::bundles::{BundleState, TrustBundles};
use brutor_gateway_core::mtls::{BundleRefusal, CertificateTrust};
use brutor_time::{SignedDuration, UtcDateTime};
use sqlx::PgPool;

use super::trust_bundles::rig::{self, Answer, Ca, P256, Pki, bundle_json, seed_idp, seed_source};

const TD: &str = "example.org";

/// Two endpoint sources of `idp-a` with `quorum`.
async fn two_endpoints(
    pool: &PgPool,
    pki: &Pki,
    quorum: i16,
    grace: i32,
) -> (rig::Endpoint, rig::Endpoint) {
    let (one, two) = (pki.web_endpoint().await, pki.web_endpoint().await);
    seed_idp(pool, "idp-a", "tenant-a", TD, grace, quorum).await;
    seed_source(
        pool,
        "tbsrc-1",
        "idp-a",
        "tenant-a",
        "https_web",
        Some(&one.url()),
        None,
        None,
        None,
    )
    .await;
    seed_source(
        pool,
        "tbsrc-2",
        "idp-a",
        "tenant-a",
        "https_web",
        Some(&two.url()),
        None,
        None,
        None,
    )
    .await;
    (one, two)
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn quorum_one_merges_the_union_and_a_source_down_is_degraded_and_served(pool: PgPool) {
    let pki = Pki::new();
    let (a, b) = (Ca::root("root a", P256, 30), Ca::root("root b", P256, 30));
    let (one, two) = two_endpoints(&pool, &pki, 1, 0).await;
    one.serve(bundle_json(&[&a], &[], None));
    two.serve(bundle_json(&[&b], &[], None));
    let replica = pki.replica("r1");
    replica.sync(&pool).await;
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Ok
    );
    assert_eq!(
        replica
            .bundles
            .authenticates("idp-a", crate::common::db_now())
            .expect("served")
            .authorities
            .len(),
        2
    );

    // Source 2 down, grace 0: stale at its first failure; the provider is
    // degraded and still serves source 1's authority.
    two.answer(Answer::Status(500));
    replica.bundles.make_due();
    let signals = replica.fetch(&pool).await;
    let signals = [signals, replica.bundles.tick(crate::common::db_now())].concat();
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Degraded
    );
    let served = replica
        .bundles
        .authenticates("idp-a", crate::common::db_now())
        .expect("still served");
    assert_eq!(served.authorities.len(), 1);
    assert_eq!(served.authorities[0].der().as_ref(), a.der.as_ref());
    brutor_gateway_core::mtls::bundle_signals::raise_all(&pool, signals).await;
    let warning = rig::inbox(
        &pool,
        "tenant-a",
        "identity:trust_bundle_source_stale:tbsrc-2",
    )
    .await;
    assert_eq!(warning.len(), 1);
    assert_eq!(warning[0].2, "warning");
    assert!(
        rig::inbox(&pool, "tenant-a", "identity:trust_bundle_stale:idp-a")
            .await
            .is_empty()
    );
    let status = replica
        .bundles
        .status("idp-a", crate::common::db_now())
        .expect("status");
    assert_eq!(status["state"], "degraded");
    assert_eq!(status["sources"][1]["state"], "stale");
    assert_eq!(replica.bundles.health(crate::common::db_now()).degraded, 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn quorum_two_trusts_what_both_publish_and_a_source_down_is_stale(pool: PgPool) {
    let pki = Pki::new();
    let (shared, only_one) = (
        Ca::root("shared", P256, 30),
        Ca::root("one's own", P256, 30),
    );
    let (one, two) = two_endpoints(&pool, &pki, 2, 0).await;
    one.serve(bundle_json(&[&shared, &only_one], &[], None));
    two.serve(bundle_json(&[&shared], &[], None));
    let replica = pki.replica("r1");
    replica.sync(&pool).await;
    let served = replica
        .bundles
        .authenticates("idp-a", crate::common::db_now())
        .expect("served");
    assert_eq!(served.authorities.len(), 1, "only the agreed authority");
    assert_eq!(served.authorities[0].der().as_ref(), shared.der.as_ref());
    let union = replica.bundles.union();
    assert_eq!(
        union.authorities.len(),
        1,
        "the handshake's union holds only the merged set"
    );

    two.answer(Answer::Status(404));
    replica.bundles.make_due();
    let signals = [
        replica.fetch(&pool).await,
        replica.bundles.tick(crate::common::db_now()),
    ]
    .concat();
    brutor_gateway_core::mtls::bundle_signals::raise_all(&pool, signals).await;
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Stale
    );
    assert!(matches!(
        replica
            .bundles
            .authenticates("idp-a", crate::common::db_now()),
        Err(BundleRefusal::Unavailable)
    ));
    assert_eq!(
        rig::inbox(&pool, "tenant-a", "identity:trust_bundle_stale:idp-a")
            .await
            .len(),
        1
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_pem_source_beside_an_endpoint_and_a_changed_source_loaded_from_scratch(pool: PgPool) {
    let pki = Pki::new();
    let (web_root, pem_root) = (Ca::root("web", P256, 30), Ca::root("pem", P256, 30));
    let endpoint = pki.web_endpoint().await;
    endpoint.serve(bundle_json(&[&web_root], &[], None));
    seed_idp(&pool, "idp-a", "tenant-a", TD, 14_400, 1).await;
    seed_source(
        &pool,
        "tbsrc-web",
        "idp-a",
        "tenant-a",
        "https_web",
        Some(&endpoint.url()),
        None,
        None,
        None,
    )
    .await;
    seed_source(
        &pool,
        "tbsrc-pem",
        "idp-a",
        "tenant-a",
        "pem",
        None,
        None,
        None,
        Some(&pem_root.pem()),
    )
    .await;
    let replica = pki.replica("r1");
    replica.sync(&pool).await;
    assert_eq!(
        replica
            .bundles
            .authenticates("idp-a", crate::common::db_now())
            .expect("served")
            .authorities
            .len(),
        2
    );
    let status = replica
        .bundles
        .status("idp-a", crate::common::db_now())
        .expect("status");
    assert_eq!(status["sources"][1]["verified_with"], "pem");
    assert!(
        status["sources"][1]["refresh_hint_s"].is_null(),
        "a PEM is not refreshed"
    );

    // The PEM is replaced (updated_at moves): the old authority goes.
    let next = Ca::root("pem next", P256, 30);
    sqlx::query("UPDATE idp_trust_bundle_sources SET pem = $1, updated_at = now() + interval '1 second' WHERE id = 'tbsrc-pem'")
        .bind(next.pem())
        .execute(&pool)
        .await
        .expect("update");
    replica.load(&pool).await;
    let ders: Vec<Vec<u8>> = replica
        .bundles
        .authenticates("idp-a", crate::common::db_now())
        .expect("served")
        .authorities
        .iter()
        .map(|a| a.der().to_vec())
        .collect();
    assert!(ders.contains(&next.der.to_vec()));
    assert!(
        !ders.contains(&pem_root.der.to_vec()),
        "the replaced PEM's authority stays"
    );

    // A PEM that does not read: that source authenticates nothing (the
    // endpoint still serves).
    sqlx::query("UPDATE idp_trust_bundle_sources SET pem = '-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n', updated_at = now() + interval '2 seconds' WHERE id = 'tbsrc-pem'")
        .execute(&pool)
        .await
        .expect("update");
    replica.load(&pool).await;
    let status = replica
        .bundles
        .status("idp-a", crate::common::db_now())
        .expect("status");
    assert_eq!(status["sources"][1]["state"], "error");
    assert_eq!(status["sources"][1]["last_error"], "pem_invalid");
    assert_eq!(status["state"], "degraded");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_source_of_a_disabled_or_other_provider_authenticates_nothing(pool: PgPool) {
    let pki = Pki::new();
    let root = Ca::root("root", P256, 30);
    seed_idp(&pool, "idp-a", "tenant-a", TD, 14_400, 1).await;
    seed_source(
        &pool,
        "tbsrc-pem",
        "idp-a",
        "tenant-a",
        "pem",
        None,
        None,
        None,
        Some(&root.pem()),
    )
    .await;
    sqlx::query("UPDATE idp_servers SET enabled = false WHERE id = 'idp-a'")
        .execute(&pool)
        .await
        .expect("disable");
    let replica = pki.replica("r1");
    replica.load(&pool).await;
    assert!(replica.bundles.identity_provider("tenant-a", TD).is_none());
    assert!(replica.bundles.union().authorities.is_empty());
    // Enabled again: loaded on the next read (the poll or a notification).
    sqlx::query("UPDATE idp_servers SET enabled = true WHERE id = 'idp-a'")
        .execute(&pool)
        .await
        .expect("enable");
    replica.load(&pool).await;
    assert!(replica.bundles.identity_provider("tenant-a", TD).is_some());
    assert_eq!(replica.bundles.union().authorities.len(), 1);
}

async fn snapshot_row(pool: &PgPool, source: &str) -> Option<(Option<i64>, String, UtcDateTime)> {
    sqlx::query_as("SELECT sequence, instance_id, fetched_at FROM idp_trust_bundle_snapshots WHERE source_id = $1")
        .bind(source)
        .fetch_optional(pool)
        .await
        .expect("snapshot")
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_snapshot_is_written_after_a_fetch_and_serves_a_restart_within_the_grace(pool: PgPool) {
    let pki = Pki::new();
    let root = Ca::root("root", P256, 30);
    let endpoint = pki.web_endpoint().await;
    endpoint.serve(bundle_json(&[&root], &[], Some(7)));
    seed_idp(&pool, "idp-a", "tenant-a", TD, 14_400, 1).await;
    seed_source(
        &pool,
        "tbsrc-a",
        "idp-a",
        "tenant-a",
        "https_web",
        Some(&endpoint.url()),
        None,
        None,
        None,
    )
    .await;
    let replica = pki.replica("r1");
    replica.sync(&pool).await;
    let (sequence, writer, _) = snapshot_row(&pool, "tbsrc-a").await.expect("written");
    assert_eq!((sequence, writer.as_str()), (Some(7), "r1"));

    // A restart while the endpoint is down: the snapshot serves (grace from
    // its fetch time), and the first failure starts the episode.
    endpoint.answer(Answer::Status(503));
    let restarted = pki.replica("r2");
    restarted.sync(&pool).await;
    assert_eq!(
        restarted.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Grace
    );
    assert!(
        restarted
            .bundles
            .authenticates("idp-a", crate::common::db_now())
            .is_ok()
    );
    let status = restarted
        .bundles
        .status("idp-a", crate::common::db_now())
        .expect("status");
    assert_eq!(status["sources"][0]["verified_with"], "snapshot");
    assert!(status["sources"][0]["snapshot_at"].is_string());

    // Without the snapshot (control deleted it) the same restart is 503.
    sqlx::query("DELETE FROM idp_trust_bundle_snapshots")
        .execute(&pool)
        .await
        .expect("delete");
    let bare = pki.replica("r3");
    bare.sync(&pool).await;
    assert_eq!(
        bare.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Error
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_snapshot_older_than_the_re_trust_is_not_used(pool: PgPool) {
    let pki = Pki::new();
    let root = Ca::root("root", P256, 30);
    let endpoint = pki.web_endpoint().await;
    endpoint.serve(bundle_json(&[&root], &[], None));
    seed_idp(&pool, "idp-a", "tenant-a", TD, 14_400, 1).await;
    seed_source(
        &pool,
        "tbsrc-a",
        "idp-a",
        "tenant-a",
        "https_web",
        Some(&endpoint.url()),
        None,
        None,
        None,
    )
    .await;
    pki.replica("r1").sync(&pool).await;
    assert!(snapshot_row(&pool, "tbsrc-a").await.is_some());
    // A re-trust stamped after the snapshot, the snapshot left behind (a
    // control plane that did not delete it): never used.
    sqlx::query("UPDATE idp_servers SET trust_bundle_retrusted_at = now() + interval '1 second' WHERE id = 'idp-a'")
        .execute(&pool)
        .await
        .expect("retrust");
    endpoint.answer(Answer::Status(503));
    let restarted = pki.replica("r2");
    restarted.sync(&pool).await;
    assert_eq!(
        restarted.bundles.state("idp-a", crate::common::db_now()),
        BundleState::AwaitingFetch
    );
    assert!(matches!(
        restarted
            .bundles
            .authenticates("idp-a", crate::common::db_now()),
        Err(BundleRefusal::Distrusted)
    ));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_snapshot_upsert_never_goes_back_in_time_or_sequence(pool: PgPool) {
    use brutor_gateway_core::mtls::bundle_fetch::{self, parse_document};
    let root = Ca::root("root", P256, 30);
    seed_idp(&pool, "idp-a", "tenant-a", TD, 14_400, 1).await;
    seed_source(
        &pool,
        "tbsrc-a",
        "idp-a",
        "tenant-a",
        "https_web",
        Some("https://bundle.example/"),
        None,
        None,
        None,
    )
    .await;
    let doc = |seq| {
        parse_document(
            bundle_json(&[&root], &[], Some(seq)).as_bytes(),
            crate::common::db_now(),
        )
        .expect("doc")
    };
    let t0 = crate::common::db_now();
    let later = t0 + SignedDuration::from_secs(10);
    assert!(
        bundle_fetch::write_snapshot(&pool, "tbsrc-a", "tenant-a", &doc(5), t0, "r1")
            .await
            .expect("write")
    );
    // Older: refused.
    assert!(
        !bundle_fetch::write_snapshot(
            &pool,
            "tbsrc-a",
            "tenant-a",
            &doc(6),
            t0 - SignedDuration::from_secs(1),
            "r2"
        )
        .await
        .expect("write")
    );
    // Newer but a lower sequence: refused.
    assert!(
        !bundle_fetch::write_snapshot(&pool, "tbsrc-a", "tenant-a", &doc(4), later, "r2")
            .await
            .expect("write")
    );
    // Newer, same or higher sequence: written.
    assert!(
        bundle_fetch::write_snapshot(&pool, "tbsrc-a", "tenant-a", &doc(5), later, "r2")
            .await
            .expect("write")
    );
    let (sequence, writer, _) = snapshot_row(&pool, "tbsrc-a").await.expect("row");
    assert_eq!((sequence, writer.as_str()), (Some(5), "r2"));
    // A snapshot of another tenant than its source's is refused by the
    // schema.
    super::common::seed_tenant(&pool, "tenant-b").await;
    sqlx::query("DELETE FROM idp_trust_bundle_snapshots")
        .execute(&pool)
        .await
        .expect("delete");
    assert!(
        bundle_fetch::write_snapshot(&pool, "tbsrc-a", "tenant-b", &doc(5), later, "r2")
            .await
            .is_err()
    );
    // Unused here: a whole replica is not needed to prove the statement.
    let _ = TrustBundles::new();
}

// ── JWT-SVIDs verified with the bundles' JWT authorities ───────────────────

const WORKLOAD: &str = "spiffe://example.org/ns/loans/sa/screener";

/// A signing key and its `jwt-svid` bundle entry.
fn jwt_key(kid: &str) -> (jsonwebtoken::EncodingKey, serde_json::Value) {
    use base64::Engine as _;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let raw = key.public_key_raw();
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let entry = serde_json::json!({"use": "jwt-svid", "kid": kid, "kty": "EC", "crv": "P-256",
                                   "x": b64(&raw[1..33]), "y": b64(&raw[33..65])});
    (
        jsonwebtoken::EncodingKey::from_ec_der(&key.serialize_der()),
        entry,
    )
}

fn jwt_svid(key: &jsonwebtoken::EncodingKey, kid: Option<&str>) -> String {
    jwt_svid_for(key, kid, &["brutor"])
}

fn jwt_svid_for(key: &jsonwebtoken::EncodingKey, kid: Option<&str>, audience: &[&str]) -> String {
    let now = crate::common::db_now().unix_seconds();
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = kid.map(str::to_owned);
    let claims =
        serde_json::json!({"sub": WORKLOAD, "aud": audience, "iat": now, "exp": now + 300});
    jsonwebtoken::encode(&header, &claims, key).expect("signed")
}

async fn seed_agent(pool: &PgPool) {
    sqlx::query(
        "INSERT INTO agent_identities \
         (id, tenant_id, name, source, idp_server_id, idp_subject, enabled, status, default_deny) \
         VALUES ('agent-1', 'tenant-a', 'screener', 'idp', 'idp-a', $1, true, 'active', true)",
    )
    .bind(WORKLOAD)
    .execute(pool)
    .await
    .expect("agent");
}

async fn verify(
    pool: &PgPool,
    bundles: &TrustBundles,
    token: &str,
) -> brutor_gateway_core::services::workload_identity::Outcome {
    use brutor_gateway_core::services::workload_identity::{Purpose, verify_for_use};
    verify_for_use(pool, bundles, "tenant-a", token, Purpose::Governed, None).await
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn jwt_svids_verify_against_the_bundles_jwt_authorities_only(pool: PgPool) {
    use brutor_gateway_core::services::workload_identity::Outcome;
    let pki = Pki::new();
    let root = Ca::root("root", P256, 30);
    let (key, entry) = jwt_key("k1");
    let (stranger, _) = jwt_key("k1");
    let (one, two) = two_endpoints(&pool, &pki, 1, 0).await;
    one.serve(bundle_json(&[&root], std::slice::from_ref(&entry), None));
    two.serve(bundle_json(&[&root], std::slice::from_ref(&entry), None));
    seed_agent(&pool).await;
    let replica = pki.replica("r1");
    replica.sync(&pool).await;

    let token = jwt_svid(&key, Some("k1"));
    assert!(matches!(
        verify(&pool, &replica.bundles, &token).await,
        Outcome::Agent { .. }
    ));
    // Another key under the same kid does not verify.
    assert!(matches!(
        verify(&pool, &replica.bundles, &jwt_svid(&stranger, Some("k1"))).await,
        Outcome::NotVerifiable
    ));
    // No kid: refused with the reason.
    assert!(matches!(
        verify(&pool, &replica.bundles, &jwt_svid(&key, None)).await,
        Outcome::Refused("token_kid_missing")
    ));
    // An unknown kid.
    assert!(matches!(
        verify(&pool, &replica.bundles, &jwt_svid(&key, Some("k9"))).await,
        Outcome::NotVerifiable
    ));

    // Source 2 publishes k1 with another key: a conflict verifies nothing.
    let (_, rival) = jwt_key("k1");
    two.serve(bundle_json(&[&root], &[rival], None));
    replica.bundles.make_due();
    replica.fetch(&pool).await;
    assert_eq!(
        replica
            .bundles
            .status("idp-a", crate::common::db_now())
            .expect("status")["jwt_kid_conflicts"],
        serde_json::json!(["k1"])
    );
    let fresh = jwt_svid(&key, Some("k1"));
    assert!(matches!(
        verify(&pool, &replica.bundles, &fresh).await,
        Outcome::Refused("token_kid_conflict")
    ));
    // The token verified before the conflict was flushed from the cache.
    assert!(matches!(
        verify(&pool, &replica.bundles, &token).await,
        Outcome::Refused("token_kid_conflict")
    ));
}

/// Where tenants have an address each, a JWT-SVID verified with the bundles
/// has to be made for the tenant's own as any other token has.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_jwt_svid_of_a_bundle_is_for_the_tenants_own_address(pool: PgPool) {
    use brutor_gateway_core::services::address::{Callers, Published, RequestAddress, at};
    use brutor_gateway_core::services::workload_identity::Outcome;
    const OWN: &str = "https://acme.gw.example";
    const OTHER: &str = "https://bravo.gw.example";
    let pki = Pki::new();
    let root = Ca::root("root", P256, 30);
    let (key, entry) = jwt_key("k1");
    let (one, two) = two_endpoints(&pool, &pki, 1, 0).await;
    one.serve(bundle_json(&[&root], std::slice::from_ref(&entry), None));
    two.serve(bundle_json(&[&root], std::slice::from_ref(&entry), None));
    seed_agent(&pool).await;
    sqlx::query("UPDATE idp_servers SET workload_audiences = $1")
        .bind(serde_json::json!([OWN, OTHER, "brutor"]))
        .execute(&pool)
        .await
        .expect("audiences");
    let replica = pki.replica("r1");
    replica.sync(&pool).await;
    let address = RequestAddress {
        tenant_id: Some("tenant-a".into()),
        callers: Callers::Tenants,
        published: Some(std::sync::Arc::new(Published {
            tenant_id: "tenant-a".into(),
            gateway: OWN.into(),
            mtls: "https://acme.mtls.example".into(),
            live: vec![OWN.into(), "https://acme.mtls.example".into()],
            gateway_hosts: vec!["acme.gw.example".into()],
            applications: Vec::new(),
            origins: Vec::new(),
        })),
        asked: None,
        portal: None,
        received: None,
        nobodys: |_| Default::default(),
        until: None,
    };
    for (audience, good) in [
        (&[OWN][..], true),
        (&[OTHER], false),
        (&["brutor"], false),
        (&[OWN, OTHER], false),
    ] {
        let token = jwt_svid_for(&key, Some("k1"), audience);
        // Asked twice: the second time it may be known already.
        for _ in 0..2 {
            let outcome = at(address.clone(), verify(&pool, &replica.bundles, &token)).await;
            let accepted = matches!(outcome, Outcome::Agent { .. });
            assert_eq!(accepted, good, "{audience:?}: {outcome:?}");
        }
        // An installation with one address goes by its administrator's list.
        assert!(matches!(
            verify(&pool, &replica.bundles, &token).await,
            Outcome::Agent { .. }
        ));
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_distrusted_or_stale_trust_domain_refuses_its_jwt_svids(pool: PgPool) {
    use brutor_gateway_core::services::workload_identity::Outcome;
    let pki = Pki::new();
    let root = Ca::root("root", P256, 30);
    let (key, entry) = jwt_key("k1");
    let endpoint = pki.web_endpoint().await;
    endpoint.serve(bundle_json(&[&root], std::slice::from_ref(&entry), None));
    seed_idp(&pool, "idp-a", "tenant-a", TD, 0, 1).await;
    seed_source(
        &pool,
        "tbsrc-1",
        "idp-a",
        "tenant-a",
        "https_web",
        Some(&endpoint.url()),
        None,
        None,
        None,
    )
    .await;
    seed_agent(&pool).await;
    let replica = pki.replica("r1");
    replica.sync(&pool).await;
    let token = jwt_svid(&key, Some("k1"));
    assert!(matches!(
        verify(&pool, &replica.bundles, &token).await,
        Outcome::Agent { .. }
    ));

    // Stale (grace 0, the endpoint down): 503, the cached token included.
    endpoint.answer(Answer::Status(500));
    replica.bundles.make_due();
    replica.fetch(&pool).await;
    replica.bundles.tick(crate::common::db_now());
    assert!(matches!(
        verify(&pool, &replica.bundles, &token).await,
        Outcome::TrustBundleUnavailable
    ));
    // On the wire: 503 with its code and Retry-After 30, on a governed route.
    let (status, retry_after, body) = governed_answer(&pool, &replica.bundles, &token).await;
    assert_eq!(
        status,
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "{body}"
    );
    assert_eq!(retry_after.as_deref(), Some("30"), "{body}");
    assert!(body.contains("TRUST_BUNDLE_UNAVAILABLE"), "{body}");

    // Back, then distrusted: 401 trust_domain_distrusted.
    endpoint.serve(bundle_json(&[&root], &[entry], None));
    replica.bundles.make_due();
    replica.fetch(&pool).await;
    assert!(matches!(
        verify(&pool, &replica.bundles, &token).await,
        Outcome::Agent { .. }
    ));
    rig::distrust(&pool, "idp-a").await;
    replica.load(&pool).await;
    assert!(matches!(
        verify(&pool, &replica.bundles, &token).await,
        Outcome::Refused("trust_domain_distrusted")
    ));
    // On the wire: 401, the reason first.
    let (status, _, body) = governed_answer(&pool, &replica.bundles, &token).await;
    assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED, "{body}");
    assert!(body.contains("\"trust_domain_distrusted: "), "{body}");
    // Re-trusted and not fetched since: still refused.
    rig::retrust(&pool, "idp-a").await;
    replica.load(&pool).await;
    assert!(matches!(
        verify(&pool, &replica.bundles, &token).await,
        Outcome::Refused("trust_domain_distrusted")
    ));
    replica.fetch(&pool).await;
    assert!(matches!(
        verify(&pool, &replica.bundles, &token).await,
        Outcome::Agent { .. }
    ));
}

/// What a governed route answers `token` (a bearer) with `bundles` as the
/// gateway's trust bundles: status, `Retry-After`, body. The route answers
/// an authentication refusal in the LLM routes' envelope, under the
/// application's answer layer.
async fn governed_answer(
    pool: &PgPool,
    bundles: &std::sync::Arc<TrustBundles>,
    token: &str,
) -> (axum::http::StatusCode, Option<String>, String) {
    use axum::response::IntoResponse;
    use brutor_gateway_core::routes::request::Caller;
    use brutor_gateway_core::services::SharedState;
    use tower::ServiceExt;
    let mut state = crate::common::new_state(pool.clone());
    state.pop = std::sync::Arc::new(
        brutor_gateway_core::services::dpop::PopServices::new(&state.config.public_url)
            .with_bundles(bundles.clone()),
    );
    let state: SharedState = std::sync::Arc::new(state);
    async fn governed(
        axum::extract::State(state): axum::extract::State<SharedState>,
        caller: Caller,
        headers: axum::http::HeaderMap,
    ) -> axum::response::Response {
        match brutor_gateway_core::services::auth::authenticate_request(
            &headers,
            "tenant-a",
            &state.db,
            &state.credential_verifiers,
            &caller,
            true,
        )
        .await
        {
            Ok(_) => axum::http::StatusCode::OK.into_response(),
            Err(e) => brutor_gateway_core::services::error_envelope::canonical_error_response(
                e.status_code(),
                &e.to_string(),
            ),
        }
    }
    let app = axum::Router::new()
        .route("/v1/governed", axum::routing::get(governed))
        .layer(axum::middleware::from_fn_with_state(
            state.pop.clone(),
            brutor_gateway_core::services::dpop::pop_answers,
        ))
        .with_state(state);
    let mut request = axum::http::Request::get("/v1/governed")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            55555,
        ))));
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let retry_after = response
        .headers()
        .get("retry-after")
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    (
        status,
        retry_after,
        String::from_utf8_lossy(&bytes).to_string(),
    )
}
