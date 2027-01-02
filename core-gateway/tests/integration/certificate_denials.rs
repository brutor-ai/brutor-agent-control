// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The certificate deny list, against a live Postgres and the mTLS listener
//! over real TLS: a denial refuses the next request on an open HTTP/2
//! connection (`certificate_denied`) and the connection is closed; a new
//! handshake of a leaf every trusting tenant denies fails; a leaf one tenant
//! of two denies passes the handshake and is refused only by that tenant;
//! the forwarded path is refused too; the denial is per certificate (the
//! agent's next certificate is served); the 30 s poll applies a dropped
//! notification; the deny counter moves.

use std::time::Duration;

use axum::http::StatusCode;
use brutor_gateway_core::mtls::bundles::BundleState;
use brutor_gateway_core::mtls::denials::x5t_s256;
use brutor_gateway_core::mtls::{
    CertRefusal, CertificateSource, CertificateTrust, HandshakeLimits, PeerChain,
    PresentedCertificate, svid,
};
use sqlx::PgPool;

use super::mtls_listener::{get2, h2, identity};
use super::trust_bundle_distrust::{ID, TD, listener};
use super::trust_bundles::rig::{Ca, P256, Pki, mtls_pki, seed_idp, seed_source};

async fn provider(pool: &PgPool, idp: &str, tenant: &str, root: &Ca) {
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
    sqlx::query(
        "INSERT INTO agent_identities \
         (id, tenant_id, name, source, idp_server_id, idp_subject, enabled, status, default_deny) \
         VALUES ($1, $2, $1, 'idp', $3, $4, true, 'active', true)",
    )
    .bind(format!("agent-{tenant}"))
    .bind(tenant)
    .bind(idp)
    .bind(ID)
    .execute(pool)
    .await
    .expect("agent");
}

async fn deny(pool: &PgPool, tenant: &str, leaf: &[u8]) {
    sqlx::query(
        "INSERT INTO agent_certificate_denials (id, tenant_id, agent_id, x5t_s256, reason, created_by) \
         VALUES ($1, $2, $3, $4, 'key exposed', 'admin:1')",
    )
    .bind(format!("certdeny-{tenant}"))
    .bind(tenant)
    .bind(format!("agent-{tenant}"))
    .bind(x5t_s256(leaf))
    .execute(pool)
    .await
    .expect("denial");
}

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
async fn a_denial_refuses_the_next_request_on_an_open_connection_and_closes_it(pool: PgPool) {
    let pki = Pki::new();
    let root = Ca::root("root", P256, 30);
    provider(&pool, "idp-a", "tenant-a", &root).await;
    let replica = pki.replica("r1");
    replica.load(&pool).await;
    let running = listener::start(replica.bundles.clone()).await;
    let leaf = mtls_pki::svid(&root, ID);
    let mut open = h2(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    assert_eq!(
        get2(&mut open, "/v1/who").await.expect("served").0,
        StatusCode::OK
    );

    deny(&pool, "tenant-a", leaf.der.as_ref()).await;
    replica.load(&pool).await;
    assert_eq!(
        get2(&mut open, "/v1/who").await.expect("answered"),
        (StatusCode::UNAUTHORIZED, "certificate_denied".to_string())
    );
    assert!(
        get2(&mut open, "/v1/who").await.is_err(),
        "the connection stayed open"
    );
    // The only tenant with the trust domain denies it: no handshake.
    let refused = match h2(&running, Some(identity(&leaf, &[]))).await {
        Err(_) => true,
        Ok(mut sender) => get2(&mut sender, "/v1/who").await.is_err(),
    };
    assert!(
        refused,
        "a leaf every trusting tenant denies completed a handshake"
    );
    // The forwarded path.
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
        Err(CertRefusal::Denied)
    );
    // Per certificate: the agent's next SVID is served.
    let next = mtls_pki::svid(&root, ID);
    let mut sender = h2(&running, Some(identity(&next, &[])))
        .await
        .expect("connects");
    assert_eq!(
        get2(&mut sender, "/v1/who").await.expect("served"),
        (StatusCode::OK, ID.to_string())
    );
    assert_eq!(replica.bundles.denials().count("tenant-a"), 1);
    running.shutdown.cancel();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_leaf_one_tenant_of_two_denies_passes_the_handshake_and_is_refused_only_there(
    pool: PgPool,
) {
    let pki = Pki::new();
    let root = Ca::root("shared root", P256, 30);
    provider(&pool, "idp-a", "tenant-a", &root).await;
    provider(&pool, "idp-b", "tenant-b", &root).await;
    let leaf = mtls_pki::svid(&root, ID);
    deny(&pool, "tenant-a", leaf.der.as_ref()).await;
    let replica = pki.replica("r1");
    replica.load(&pool).await;
    assert!(!replica.bundles.denied_at_handshake(&leaf.der));
    let running = listener::start(replica.bundles.clone()).await;
    let mut open = h2(&running, Some(identity(&leaf, &[])))
        .await
        .expect("tenant b would accept it");
    assert_eq!(
        ask2(&mut open, "tenant-b").await.expect("served"),
        (StatusCode::OK, ID.to_string())
    );
    assert_eq!(
        ask2(&mut open, "tenant-a").await.expect("answered"),
        (StatusCode::UNAUTHORIZED, "certificate_denied".to_string())
    );
    // Tenant B denies it too: now no tenant would accept it.
    deny(&pool, "tenant-b", leaf.der.as_ref()).await;
    replica.load(&pool).await;
    assert!(replica.bundles.denied_at_handshake(&leaf.der));
    running.shutdown.cancel();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_dropped_denial_notification_is_applied_by_the_30_s_poll(pool: PgPool) {
    let pki = Pki::new();
    let root = Ca::root("root", P256, 30);
    provider(&pool, "idp-a", "tenant-a", &root).await;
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
    assert!(loaded.is_ok());
    let leaf = mtls_pki::svid(&root, ID);
    deny(&pool, "tenant-a", leaf.der.as_ref()).await;
    replica.bundles.notify_changed();
    let applied = tokio::time::timeout(Duration::from_secs(35), async {
        while !replica
            .bundles
            .denials()
            .is_denied("tenant-a", &x5t_s256(leaf.der.as_ref()))
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(applied.is_ok(), "the poll did not apply the denial");
    shutdown.cancel();
}
