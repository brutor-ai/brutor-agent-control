// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Distrusting a trust domain, against a live Postgres and the mTLS
//! listener over real TLS with the gateway's own `TrustBundles`: the next
//! request on an already-verified HTTP/2 connection answers 401
//! `certificate_trust_domain_distrusted` and the connection is closed; a new
//! handshake of that domain's certificate fails when no other tenant trusts
//! its authority; another tenant trusting the same authority is still
//! served; a forwarded certificate of the domain is refused; a dropped
//! notification is applied by the 30 s poll; a fetch that completes after
//! the distrust is discarded; a re-trust without a newer load stays refused
//! on a replica that held the old bundle. [`listener`] is the harness the
//! deny-list tests share.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use brutor_gateway_core::mtls::bundles::{BundleState, TrustBundles};
use brutor_gateway_core::mtls::{
    CertRefusal, CertificateSource, CertificateTrust, HandshakeLimits, PeerChain,
    PresentedCertificate, svid,
};
use sqlx::PgPool;

use super::mtls_listener::{get2, h2, identity};
use super::trust_bundles::rig::{
    self, Answer, Ca, P256, Pki, bundle_json, mtls_pki, seed_idp, seed_source,
};

pub(crate) const TD: &str = "example.org";
pub(crate) const ID: &str = "spiffe://example.org/ns/loans/sa/screener";

pub(crate) mod listener {
    //! The mTLS listener over a replica's `TrustBundles`, with one route
    //! that verifies the connection's certificate for the tenant of
    //! `x-test-tenant` (default `tenant-a`) as every certificate path does.

    use std::sync::Arc;

    use axum::Router;
    use axum::extract::Extension;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;
    use brutor_gateway_core::mtls::bundles::TrustBundles;
    use brutor_gateway_core::mtls::listener::TlsListener;
    use brutor_gateway_core::mtls::server_config::ListenerTls;
    use brutor_gateway_core::mtls::{CertificateTrust, HandshakeLimits, svid};
    use brutor_gateway_core::routes::request::Caller;
    use brutor_gateway_core::services::SharedState;
    use tokio_util::sync::CancellationToken;

    use super::super::mtls_listener::Running;
    use super::super::trust_bundles::rig::{Ca, P256, mtls_pki};

    async fn who(
        caller: Caller,
        Extension(trust): Extension<Arc<TrustBundles>>,
        headers: HeaderMap,
    ) -> Response {
        let tenant = headers
            .get("x-test-tenant")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("tenant-a");
        match caller.certificate() {
            None => (StatusCode::OK, "none".to_string()).into_response(),
            Some(certificate) => {
                match svid::verify_for_tenant(&*trust, tenant, certificate, crate::common::db_now())
                    .await
                {
                    Ok(identity) => (StatusCode::OK, identity.spiffe_id).into_response(),
                    Err(refusal) => (refusal.status(), refusal.code().to_string()).into_response(),
                }
            }
        }
    }

    /// The listener, serving `/v1/who` with `bundles` as its trust.
    pub(crate) async fn start(bundles: Arc<TrustBundles>) -> Running {
        let server_ca = Ca::root("gateway server CA", P256, 30);
        let leaf = mtls_pki::server(&server_ca, &["localhost", "127.0.0.1"]);
        let dir = mtls_pki::TempDir::new();
        let (cert, key) = mtls_pki::server_files(&dir, "server", &leaf, &[]);
        let tls = Arc::new(
            ListenerTls::mtls(
                cert,
                key,
                bundles.clone() as Arc<dyn CertificateTrust>,
                HandshakeLimits::DEFAULT,
            )
            .expect("the listener's TLS"),
        );
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = tcp.local_addr().expect("addr");
        let shutdown = CancellationToken::new();
        let state: SharedState =
            Arc::new(brutor_gateway_core::services::cache::invalidation_rig::bare_state());
        let app = Router::new()
            .route("/v1/who", get(who))
            .layer(Extension(bundles))
            .with_state(state);
        let served = tokio::spawn(
            TlsListener::new(tcp, tls.clone(), HandshakeLimits::DEFAULT)
                .serve(app, shutdown.clone()),
        );
        Running {
            addr,
            shutdown,
            served,
            tls,
            server_ca,
            dir,
        }
    }
}

/// `idp-a` of `tenant-a` trusting `root` as a PEM source.
async fn pem_provider(pool: &PgPool, idp: &str, tenant: &str, root: &Ca) {
    seed_idp(pool, idp, tenant, TD, 14_400, 1).await;
    seed_source(
        pool,
        &format!("tbsrc-{idp}"),
        idp,
        tenant,
        "pem",
        None,
        None,
        None,
        Some(&root.pem()),
    )
    .await;
}

/// A request on an HTTP/2 connection with `tenant` named.
async fn ask2(
    sender: &mut super::mtls_listener::H2,
    tenant: &str,
) -> Result<(StatusCode, String), String> {
    sender.ready().await.map_err(|e| e.to_string())?;
    let request = axum::http::Request::get("https://localhost/v1/who")
        .header("x-test-tenant", tenant)
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .expect("request");
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| e.to_string())?;
    let status = response.status();
    use http_body_util::BodyExt;
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?;
    Ok((
        status,
        String::from_utf8_lossy(&body.to_bytes()).to_string(),
    ))
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_distrust_refuses_the_next_request_on_an_open_http2_connection_and_closes_it(
    pool: PgPool,
) {
    let pki = Pki::new();
    let root = Ca::root("example.org root", P256, 30);
    pem_provider(&pool, "idp-a", "tenant-a", &root).await;
    let replica = pki.replica("r1");
    replica.load(&pool).await;
    let running = listener::start(replica.bundles.clone()).await;
    let leaf = mtls_pki::svid(&root, ID);
    let mut open = h2(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    assert_eq!(
        get2(&mut open, "/v1/who").await.expect("served"),
        (StatusCode::OK, ID.to_string())
    );

    rig::distrust(&pool, "idp-a").await;
    replica.bundles.notify_changed();
    replica.load(&pool).await;
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Distrusted
    );
    let (status, body) = get2(&mut open, "/v1/who").await.expect("answered");
    assert_eq!(
        (status, body.as_str()),
        (
            StatusCode::UNAUTHORIZED,
            "certificate_trust_domain_distrusted"
        )
    );
    assert!(
        get2(&mut open, "/v1/who").await.is_err(),
        "the connection stayed open"
    );
    // A new handshake: no tenant trusts the authority any more.
    let refused = match h2(&running, Some(identity(&leaf, &[]))).await {
        Err(_) => true,
        Ok(mut sender) => get2(&mut sender, "/v1/who").await.is_err(),
    };
    assert!(
        refused,
        "a distrusted domain's certificate completed a handshake"
    );
    // The forwarded path: refused the same way.
    let forwarded = PresentedCertificate::new(
        CertificateSource::Envoy,
        PeerChain::new(vec![leaf.der.clone()]).expect("leaf"),
        &HandshakeLimits::DEFAULT,
    )
    .expect("profile");
    assert_eq!(
        svid::verify_for_tenant(
            &*replica.bundles,
            "tenant-a",
            &forwarded,
            crate::common::db_now()
        )
        .await,
        Err(CertRefusal::TrustDomainDistrusted)
    );
    running.shutdown.cancel();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn another_tenant_trusting_the_same_authority_is_still_served(pool: PgPool) {
    let pki = Pki::new();
    let root = Ca::root("shared root", P256, 30);
    pem_provider(&pool, "idp-a", "tenant-a", &root).await;
    pem_provider(&pool, "idp-b", "tenant-b", &root).await;
    let replica = pki.replica("r1");
    replica.load(&pool).await;
    let running = listener::start(replica.bundles.clone()).await;
    let leaf = mtls_pki::svid(&root, ID);
    let mut open = h2(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    assert_eq!(
        ask2(&mut open, "tenant-b").await.expect("served").0,
        StatusCode::OK
    );

    rig::distrust(&pool, "idp-a").await;
    replica.load(&pool).await;
    // Tenant B's request on the same connection is still served: a refusal
    // for another tenant's distrust does not close it.
    let mut fresh = h2(&running, Some(identity(&leaf, &[])))
        .await
        .expect("the authority stays in the union");
    assert_eq!(
        ask2(&mut fresh, "tenant-b").await.expect("served"),
        (StatusCode::OK, ID.to_string())
    );
    assert_eq!(
        ask2(&mut fresh, "tenant-a").await.expect("answered"),
        (
            StatusCode::UNAUTHORIZED,
            "certificate_trust_domain_distrusted".to_string()
        )
    );
    running.shutdown.cancel();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_dropped_notification_is_applied_by_the_30_s_poll(pool: PgPool) {
    let pki = Pki::new();
    let root = Ca::root("root", P256, 30);
    pem_provider(&pool, "idp-a", "tenant-a", &root).await;
    let replica = pki.replica("r1");
    replica.bundles.drop_notifications(true);
    let shutdown = tokio_util::sync::CancellationToken::new();
    tokio::spawn(brutor_gateway_core::mtls::bundles::run(
        replica.bundles.clone(),
        pool.clone(),
        std::sync::Arc::new(brutor_gateway_core::services::tenant_gate::NoTenantGate),
        shutdown.clone(),
    ));
    let loaded = tokio::time::timeout(Duration::from_secs(5), async {
        while replica.bundles.state("idp-a", crate::common::db_now()) != BundleState::Ok {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(loaded.is_ok(), "the start's load");
    rig::distrust(&pool, "idp-a").await;
    let started = std::time::Instant::now();
    replica.bundles.notify_changed();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Ok,
        "the notification was dropped"
    );
    let applied = tokio::time::timeout(Duration::from_secs(35), async {
        while replica.bundles.state("idp-a", crate::common::db_now()) != BundleState::Distrusted {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(applied.is_ok(), "the poll did not apply the distrust");
    assert!(
        started.elapsed() <= Duration::from_secs(32),
        "{:?}",
        started.elapsed()
    );
    shutdown.cancel();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_fetch_that_completes_after_the_distrust_is_discarded(pool: PgPool) {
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
    let replica = pki.replica("r1");
    replica.sync(&pool).await;
    // A slow refresh in flight while the trust domain is distrusted.
    endpoint.answer(Answer::Slow(
        Duration::from_secs(2),
        bundle_json(&[&root], &[], None),
    ));
    replica.bundles.make_due();
    let bundles = replica.bundles.clone();
    let fetching = tokio::spawn(async move { bundles.refresh_due(None).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    rig::distrust(&pool, "idp-a").await;
    replica.load(&pool).await;
    fetching.await.expect("the fetch ran");
    assert_eq!(endpoint.hits(), 2, "the slow fetch completed");
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Distrusted
    );
    let status = replica
        .bundles
        .status("idp-a", crate::common::db_now())
        .expect("status");
    assert!(
        status["sources"][0]["last_success_at"].is_null(),
        "the late result was applied: {status}"
    );
    assert!(replica.bundles.union().authorities.is_empty());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_re_trust_without_a_newer_load_stays_refused_on_a_replica_that_held_the_old_bundle(
    pool: PgPool,
) {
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
    let replica = pki.replica("r1");
    replica.sync(&pool).await;
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Ok
    );
    // The distrust and the re-trust both happened while this replica was
    // partitioned: it sees only the re-trust.
    rig::distrust(&pool, "idp-a").await;
    rig::retrust(&pool, "idp-a").await;
    endpoint.answer(Answer::Status(503));
    replica.sync(&pool).await;
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::AwaitingFetch
    );
    let leaf = mtls_pki::svid(&root, ID);
    let presented = PresentedCertificate::new(
        CertificateSource::Envoy,
        PeerChain::new(vec![leaf.der.clone()]).expect("leaf"),
        &HandshakeLimits::DEFAULT,
    )
    .expect("profile");
    assert_eq!(
        svid::verify_for_tenant(
            &*replica.bundles,
            "tenant-a",
            &presented,
            crate::common::db_now()
        )
        .await,
        Err(CertRefusal::TrustDomainDistrusted)
    );
    // A load after the re-trust lifts it.
    endpoint.serve(bundle_json(&[&root], &[], None));
    replica.bundles.make_due();
    replica.fetch(&pool).await;
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Ok
    );
    assert!(
        svid::verify_for_tenant(
            &*replica.bundles,
            "tenant-a",
            &presented,
            crate::common::db_now()
        )
        .await
        .is_ok()
    );
    let _ = Arc::new(TrustBundles::new());
}
