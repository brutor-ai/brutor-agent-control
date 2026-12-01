// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `https_spiffe` bundle endpoints (SPIFFE Trust Domain and Bundle): the
//! endpoint is authenticated by its X.509-SVID, not by the web PKI. Over
//! real TLS: the bootstrap authorities, then the latest bundle, across a CA
//! rotation that outlives the bootstrap; a wrong endpoint SPIFFE ID; an
//! SVID of another trust domain; a web PKI certificate; an endpoint in
//! another trust domain verified with that provider's bundle and refused
//! once that provider is distrusted; a restart after the rotation served
//! from the snapshot.

use brutor_gateway_core::mtls::CertificateTrust;
use brutor_gateway_core::mtls::bundles::BundleState;
use sqlx::PgPool;

use super::trust_bundles::rig::{
    self, Ca, Endpoint, P256, Pki, bundle_json, mtls_pki, seed_idp, seed_source,
};

const TD: &str = "example.org";
const SERVER: &str = "spiffe://example.org/spire/server";

/// An endpoint serving `ca`'s SVID for `id`.
async fn spiffe_endpoint(ca: &Ca, id: &str) -> Endpoint {
    let leaf = mtls_pki::svid(ca, id);
    Endpoint::start(vec![leaf.der.clone()], leaf.key_der()).await
}

fn serve_as(endpoint: &Endpoint, ca: &Ca, id: &str) {
    let leaf = mtls_pki::svid(ca, id);
    endpoint.identity(vec![leaf.der.clone()], leaf.key_der());
}

async fn spiffe_source(
    pool: &PgPool,
    endpoint: &Endpoint,
    endpoint_id: &str,
    bootstrap: Option<&str>,
) {
    seed_idp(pool, "idp-a", "tenant-a", TD, 14_400, 1).await;
    seed_source(
        pool,
        "tbsrc-s",
        "idp-a",
        "tenant-a",
        "https_spiffe",
        Some(&endpoint.url()),
        Some(endpoint_id),
        bootstrap,
        None,
    )
    .await;
}

fn source_status(replica: &rig::Replica) -> serde_json::Value {
    replica
        .bundles
        .status("idp-a", crate::common::db_now())
        .expect("status")["sources"][0]
        .clone()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn bootstrap_then_latest_carries_the_endpoint_across_a_ca_rotation(pool: PgPool) {
    let pki = Pki::new();
    let (old, new) = (Ca::root("CA 1", P256, 30), Ca::root("CA 2", P256, 30));
    let endpoint = spiffe_endpoint(&old, SERVER).await;
    // The server publishes its next CA before it signs with it.
    endpoint.serve(bundle_json(&[&old, &new], &[], Some(1)));
    spiffe_source(&pool, &endpoint, SERVER, Some(&old.pem())).await;
    let replica = pki.replica("r1");
    replica.sync(&pool).await;
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Ok
    );
    assert_eq!(source_status(&replica)["verified_with"], "bootstrap");

    // Rotated: the endpoint's SVID is now CA 2's, the bundle CA 2 alone,
    // the bootstrap still CA 1: verified with the latest bundle.
    serve_as(&endpoint, &new, SERVER);
    endpoint.serve(bundle_json(&[&new], &[], Some(2)));
    replica.bundles.make_due();
    replica.fetch(&pool).await;
    let source = source_status(&replica);
    assert_eq!(source["state"], "ok", "{source}");
    assert_eq!(source["verified_with"], "latest");
    assert_eq!(source["sequence"], 2);
    let served = replica
        .bundles
        .authenticates("idp-a", crate::common::db_now())
        .expect("served");
    assert_eq!(served.authorities.len(), 1);
    assert_eq!(served.authorities[0].der().as_ref(), new.der.as_ref());

    // A restart after the rotation: the bootstrap (CA 1) no longer
    // verifies the endpoint; the snapshot's authorities (CA 2) do.
    let restarted = pki.replica("r2");
    restarted.sync(&pool).await;
    let source = source_status(&restarted);
    assert_eq!(source["state"], "ok", "{source}");
    assert_eq!(
        source["verified_with"], "latest",
        "verified with the snapshot's authorities"
    );
    // Without the snapshot the outdated bootstrap fails, closed.
    sqlx::query("DELETE FROM idp_trust_bundle_snapshots")
        .execute(&pool)
        .await
        .expect("delete");
    let bare = pki.replica("r3");
    bare.sync(&pool).await;
    assert_eq!(
        source_status(&bare)["last_error"],
        "endpoint_svid_untrusted"
    );
    assert_eq!(
        bare.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Error
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_endpoint_must_present_that_svid_of_that_trust_domain(pool: PgPool) {
    let pki = Pki::new();
    let ca = Ca::root("CA", P256, 30);
    // Another SPIFFE ID of the right authority.
    let endpoint = spiffe_endpoint(&ca, "spiffe://example.org/not/the/server").await;
    endpoint.serve(bundle_json(&[&ca], &[], None));
    spiffe_source(&pool, &endpoint, SERVER, Some(&ca.pem())).await;
    let replica = pki.replica("r1");
    replica.sync(&pool).await;
    assert_eq!(
        source_status(&replica)["last_error"],
        "endpoint_spiffe_id_mismatch"
    );
    assert_eq!(
        endpoint.hits(),
        0,
        "nothing was asked of an unauthenticated endpoint"
    );

    // The right SPIFFE ID under another trust domain's CA.
    let stranger = Ca::root("someone else's CA", P256, 30);
    serve_as(&endpoint, &stranger, SERVER);
    replica.bundles.make_due();
    replica.fetch(&pool).await;
    assert_eq!(
        source_status(&replica)["last_error"],
        "endpoint_svid_untrusted"
    );

    // A web PKI certificate (a DNS name the client would accept for
    // https_web) of the bootstrap CA itself.
    let web = mtls_pki::server(&ca, &["localhost", "127.0.0.1"]);
    endpoint.identity(vec![web.der.clone()], web.key_der());
    replica.bundles.make_due();
    replica.fetch(&pool).await;
    assert_eq!(
        source_status(&replica)["last_error"],
        "endpoint_svid_untrusted"
    );
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Error
    );
    assert_eq!(endpoint.hits(), 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_endpoint_of_another_trust_domain_is_verified_with_that_providers_bundle(pool: PgPool) {
    let pki = Pki::new();
    // The mesh's own trust domain, published as a PEM.
    let mesh_ca = Ca::root("mesh CA", P256, 30);
    seed_idp(&pool, "idp-mesh", "tenant-a", "mesh.example", 14_400, 1).await;
    seed_source(
        &pool,
        "tbsrc-mesh",
        "idp-mesh",
        "tenant-a",
        "pem",
        None,
        None,
        None,
        Some(&mesh_ca.pem()),
    )
    .await;
    // example.org's endpoint authenticates with an SVID of mesh.example.
    let td_ca = Ca::root("example.org CA", P256, 30);
    let endpoint_id = "spiffe://mesh.example/bundle-endpoint";
    let endpoint = spiffe_endpoint(&mesh_ca, endpoint_id).await;
    endpoint.serve(bundle_json(&[&td_ca], &[], None));
    spiffe_source(&pool, &endpoint, endpoint_id, None).await;
    let replica = pki.replica("r1");
    replica.sync(&pool).await;
    let source = source_status(&replica);
    assert_eq!(source["state"], "ok", "{source}");
    assert_eq!(source["verified_with"], "other_trust_domain");

    // mesh.example distrusted: the fetch stops verifying.
    rig::distrust(&pool, "idp-mesh").await;
    replica.load(&pool).await;
    replica.bundles.make_due();
    replica.fetch(&pool).await;
    assert_eq!(
        source_status(&replica)["last_error"],
        "endpoint_trust_domain_unavailable"
    );
    assert_eq!(
        source_status(&replica)["state"],
        "grace",
        "the last good bundle within its grace"
    );
    assert!(replica.bundles.identity_provider("tenant-a", TD).is_some());
}
