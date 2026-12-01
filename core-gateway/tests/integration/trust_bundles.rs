// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Trust bundles against a live Postgres and real bundle endpoints over
//! TLS: loading, refresh, grace counted from the first failure, the
//! stuck-refresher bound, a fetch error never cached, the Assurance Inbox
//! items raised once per episode across two replicas (one open item, two
//! occurrences) with `recovered_at` merged, readiness staying 200 with the
//! `trust_bundles` detail while one trust domain is stale, the metrics, and
//! the status shape. [`rig`] is the harness the other trust bundle files
//! share.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use brutor_gateway_core::mtls::bundles::BundleState;
use brutor_gateway_core::mtls::{BundleRefusal, CertificateTrust};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;

use rig::{Endpoint, Pki, bundle_json, seed_idp, seed_source};

pub(crate) mod rig {
    //! The harness of the trust bundle tests: providers and sources seeded
    //! in the database, a bundle endpoint over TLS whose answer a test
    //! scripts, and a replica's `TrustBundles` driven step by step (a load,
    //! the due fetches) so a test decides when each happens.

    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use base64::Engine as _;
    use brutor_gateway_core::mtls::bundle_fetch::Fetcher;
    use brutor_gateway_core::mtls::bundles::{Signal, TrustBundles};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use serde_json::{Value, json};
    use sqlx::PgPool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub(crate) use super::super::mtls_listener::mtls_pki::{self, Ca, P256};

    /// The test's web PKI: a CA every `https_web` endpoint's certificate is
    /// issued by, trusted by the replicas' fetcher.
    pub(crate) struct Pki {
        pub web_ca: Ca,
    }

    impl Pki {
        pub(crate) fn new() -> Self {
            Self {
                web_ca: Ca::root("bundle endpoints' web CA", P256, 30),
            }
        }

        /// A replica (a gateway instance) named `name`.
        pub(crate) fn replica(&self, name: &str) -> Replica {
            let bundles = Arc::new(TrustBundles::with_instance_id(name));
            bundles.set_fetcher(Fetcher::trusting(self.web_ca.pem().as_bytes()));
            Replica { bundles }
        }

        /// An `https_web` endpoint with a web PKI certificate for
        /// `localhost`.
        pub(crate) async fn web_endpoint(&self) -> Endpoint {
            let leaf = mtls_pki::server(&self.web_ca, &["localhost", "127.0.0.1"]);
            Endpoint::start(vec![leaf.der.clone()], leaf.key_der()).await
        }
    }

    /// One replica's trust bundles.
    pub(crate) struct Replica {
        pub bundles: Arc<TrustBundles>,
    }

    impl Replica {
        /// A load (configuration, snapshots, deny list); its signals raised.
        pub(crate) async fn load(&self, pool: &PgPool) -> Vec<Signal> {
            let signals = self.bundles.reload(pool).await.expect("the load");
            brutor_gateway_core::mtls::bundle_signals::raise_all(pool, signals.clone()).await;
            signals
        }

        /// The due fetches; their signals raised, snapshots written.
        pub(crate) async fn fetch(&self, pool: &PgPool) -> Vec<Signal> {
            let signals = self.bundles.refresh_due(Some(pool)).await;
            brutor_gateway_core::mtls::bundle_signals::raise_all(pool, signals.clone()).await;
            signals
        }

        /// A load then the fetches it made due.
        pub(crate) async fn sync(&self, pool: &PgPool) -> Vec<Signal> {
            let mut signals = self.load(pool).await;
            signals.extend(self.fetch(pool).await);
            signals
        }
    }

    /// What an endpoint answers.
    #[derive(Clone)]
    pub(crate) enum Answer {
        Document(String),
        Status(u16),
        /// Wait, then answer the document (a fetch in flight).
        Slow(Duration, String),
    }

    struct EndpointState {
        answer: Answer,
        identity: (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
    }

    /// A bundle endpoint over TLS 1.3 (or 1.2) on loopback, answering every
    /// `GET` with the scripted answer, with the scripted server identity.
    pub(crate) struct Endpoint {
        pub addr: SocketAddr,
        state: Arc<Mutex<EndpointState>>,
        pub hits: Arc<AtomicUsize>,
    }

    impl Endpoint {
        pub(crate) async fn start(
            chain: Vec<CertificateDer<'static>>,
            key: PrivateKeyDer<'static>,
        ) -> Self {
            let state = Arc::new(Mutex::new(EndpointState {
                answer: Answer::Status(503),
                identity: (chain, key),
            }));
            let hits = Arc::new(AtomicUsize::new(0));
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = tcp.local_addr().expect("addr");
            let (s, h) = (state.clone(), hits.clone());
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = tcp.accept().await else {
                        continue;
                    };
                    let (state, hits) = (s.clone(), h.clone());
                    tokio::spawn(async move {
                        let (identity, answer) = {
                            let st = state.lock().expect("lock");
                            (
                                (st.identity.0.clone(), st.identity.1.clone_key()),
                                st.answer.clone(),
                            )
                        };
                        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                        let config = rustls::ServerConfig::builder_with_provider(provider)
                            .with_safe_default_protocol_versions()
                            .expect("versions")
                            .with_no_client_auth()
                            .with_single_cert(identity.0, identity.1)
                            .expect("server identity");
                        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
                        let Ok(mut tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let mut request = Vec::new();
                        let mut buf = [0u8; 4096];
                        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                            match tls.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => request.extend_from_slice(&buf[..n]),
                            }
                        }
                        hits.fetch_add(1, Ordering::SeqCst);
                        let (status, body) = match answer {
                            Answer::Document(doc) => (200, doc),
                            Answer::Status(code) => (code, String::from("{}")),
                            Answer::Slow(wait, doc) => {
                                tokio::time::sleep(wait).await;
                                (200, doc)
                            }
                        };
                        let head = format!(
                            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = tls.write_all(head.as_bytes()).await;
                        let _ = tls.write_all(body.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    });
                }
            });
            Self { addr, state, hits }
        }

        pub(crate) fn url(&self) -> String {
            format!("https://localhost:{}/bundle", self.addr.port())
        }

        pub(crate) fn answer(&self, answer: Answer) {
            self.state.lock().expect("lock").answer = answer;
        }

        pub(crate) fn serve(&self, document: String) {
            self.answer(Answer::Document(document));
        }

        pub(crate) fn identity(
            &self,
            chain: Vec<CertificateDer<'static>>,
            key: PrivateKeyDer<'static>,
        ) {
            self.state.lock().expect("lock").identity = (chain, key);
        }

        pub(crate) fn hits(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }
    }

    /// A SPIFFE bundle of `cas`' certificates (and `jwt` entries).
    pub(crate) fn bundle_json(cas: &[&Ca], jwt: &[Value], sequence: Option<u64>) -> String {
        let mut keys: Vec<Value> = cas
            .iter()
            .map(|ca| {
                json!({"use": "x509-svid", "kty": "EC",
                       "x5c": [base64::engine::general_purpose::STANDARD.encode(ca.der.as_ref())]})
            })
            .collect();
        keys.extend(jwt.iter().cloned());
        let mut doc = json!({"keys": keys, "spiffe_refresh_hint": 60});
        if let Some(sequence) = sequence {
            doc["spiffe_sequence"] = json!(sequence);
        }
        doc.to_string()
    }

    /// A `spiffe` identity provider of `tenant` for `trust_domain`.
    pub(crate) async fn seed_idp(
        pool: &PgPool,
        id: &str,
        tenant: &str,
        trust_domain: &str,
        grace_s: i32,
        quorum: i16,
    ) {
        super::super::common::seed_tenant(pool, tenant).await;
        sqlx::query(
            "INSERT INTO idp_servers \
             (id, tenant_id, name, issuer, type, supports_pkce, supports_refresh_tokens, \
              supports_client_credentials, token_endpoint_auth_methods, scopes_supported, \
              response_types_supported, grant_types_supported, discovery_cache_ttl, \
              enabled, verified, protocol, workload_kind, spiffe_trust_domain, workload_audiences, \
              trust_bundle_grace_s, trust_bundle_quorum) \
             VALUES ($1, $2, $1, 'spiffe://' || $3, 'oidc', false, false, false, \
                     '[]'::json, '[]'::json, '[]'::json, '[]'::json, 3600, \
                     true, true, 'oidc', 'spiffe', $3, '[\"brutor\"]'::json, $4, $5)",
        )
        .bind(id)
        .bind(tenant)
        .bind(trust_domain)
        .bind(grace_s)
        .bind(quorum)
        .execute(pool)
        .await
        .expect("seed a spiffe identity provider");
    }

    /// A source of `idp` (in `tenant`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn seed_source(
        pool: &PgPool,
        id: &str,
        idp: &str,
        tenant: &str,
        kind: &str,
        url: Option<&str>,
        endpoint_spiffe_id: Option<&str>,
        bootstrap_pem: Option<&str>,
        pem: Option<&str>,
    ) {
        sqlx::query(
            "INSERT INTO idp_trust_bundle_sources \
             (id, tenant_id, idp_server_id, kind, label, url, endpoint_spiffe_id, bootstrap_pem, pem) \
             VALUES ($1, $2, $3, $4, $1, $5, $6, $7, $8)",
        )
        .bind(id)
        .bind(tenant)
        .bind(idp)
        .bind(kind)
        .bind(url)
        .bind(endpoint_spiffe_id)
        .bind(bootstrap_pem)
        .bind(pem)
        .execute(pool)
        .await
        .expect("seed a trust bundle source");
    }

    /// Distrust `idp` as the control plane does (the snapshots go with it).
    pub(crate) async fn distrust(pool: &PgPool, idp: &str) {
        sqlx::query(
            "UPDATE idp_servers SET trust_bundle_distrusted_at = now(), \
             trust_bundle_distrusted_by = 'admin:1', trust_bundle_distrust_reason = 'compromised' \
             WHERE id = $1",
        )
        .bind(idp)
        .execute(pool)
        .await
        .expect("distrust");
        sqlx::query(
            "DELETE FROM idp_trust_bundle_snapshots WHERE source_id IN \
             (SELECT id FROM idp_trust_bundle_sources WHERE idp_server_id = $1)",
        )
        .bind(idp)
        .execute(pool)
        .await
        .expect("snapshots deleted");
    }

    /// Re-trust `idp` as the control plane does.
    pub(crate) async fn retrust(pool: &PgPool, idp: &str) {
        sqlx::query(
            "UPDATE idp_servers SET trust_bundle_distrusted_at = NULL, \
             trust_bundle_distrusted_by = NULL, trust_bundle_distrust_reason = NULL, \
             trust_bundle_retrusted_at = now() WHERE id = $1",
        )
        .bind(idp)
        .execute(pool)
        .await
        .expect("retrust");
        sqlx::query(
            "DELETE FROM idp_trust_bundle_snapshots WHERE source_id IN \
             (SELECT id FROM idp_trust_bundle_sources WHERE idp_server_id = $1)",
        )
        .bind(idp)
        .execute(pool)
        .await
        .expect("snapshots deleted");
    }

    /// The open Inbox items of `tenant` with `fingerprint`: occurrences and
    /// evidence.
    pub(crate) async fn inbox(
        pool: &PgPool,
        tenant: &str,
        fingerprint: &str,
    ) -> Vec<(i32, Value, String)> {
        sqlx::query_as(
            "SELECT occurrence_count, evidence::jsonb, severity FROM assurance_inbox_items \
             WHERE tenant_id = $1 AND fingerprint = $2 AND state <> 'resolved'",
        )
        .bind(tenant)
        .bind(fingerprint)
        .fetch_all(pool)
        .await
        .expect("inbox")
    }
}

const TD: &str = "example.org";

async fn one_source(pool: &PgPool, pki: &Pki, grace: i32) -> (Endpoint, rig::Ca) {
    let root = rig::Ca::root("example.org root", rig::P256, 30);
    let endpoint = pki.web_endpoint().await;
    endpoint.serve(bundle_json(&[&root], &[], Some(1)));
    seed_idp(pool, "idp-a", "tenant-a", TD, grace, 1).await;
    seed_source(
        pool,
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
    (endpoint, root)
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_endpoint_bundle_is_loaded_served_and_its_status_shaped(pool: PgPool) {
    let pki = Pki::new();
    let (endpoint, root) = one_source(&pool, &pki, 14_400).await;
    let replica = pki.replica("replica-1");
    replica.sync(&pool).await;
    let now = crate::common::db_now();
    assert_eq!(replica.bundles.state("idp-a", now), BundleState::Ok);
    let bundle = replica.bundles.authenticates("idp-a", now).expect("served");
    assert_eq!(bundle.authorities.len(), 1);
    assert_eq!(bundle.authorities[0].der().as_ref(), root.der.as_ref());
    let provider = replica
        .bundles
        .identity_provider("tenant-a", TD)
        .expect("rule 9");
    assert_eq!(provider.idp_server_id, "idp-a");
    assert!(
        replica.bundles.identity_provider("tenant-b", TD).is_none(),
        "no oracle"
    );
    let union = replica.bundles.union();
    assert_eq!((union.trust_domains, union.authorities.len()), (1, 1));
    assert_eq!(endpoint.hits(), 1);

    let status = replica.bundles.status("idp-a", now).expect("status");
    for member in [
        "state",
        "instance_id",
        "quorum",
        "grace_s",
        "authorities",
        "jwt_authorities",
        "jwt_kid_conflicts",
        "sources",
        "distrusted_at",
        "distrusted_by",
        "distrust_reason",
        "retrusted_at",
        "revocation",
        "denials",
    ] {
        assert!(
            status.get(member).is_some(),
            "status lacks {member}: {status}"
        );
    }
    assert_eq!(status["state"], "ok");
    assert_eq!(status["instance_id"], "replica-1");
    assert_eq!(status["authorities"][0]["sources"], 1);
    let source = &status["sources"][0];
    for member in [
        "id",
        "kind",
        "label",
        "state",
        "verified_with",
        "authorities",
        "jwt_authorities",
        "sequence",
        "refresh_hint_s",
        "last_success_at",
        "last_attempt_at",
        "first_failure_at",
        "stale_after",
        "last_error",
        "dropped_expired",
        "snapshot_at",
    ] {
        assert!(
            source.get(member).is_some(),
            "source lacks {member}: {source}"
        );
    }
    assert_eq!(source["verified_with"], "webpki");
    assert_eq!(source["sequence"], 1);
    assert_eq!(source["refresh_hint_s"], 60);
    assert_eq!(status["revocation"]["mode"], "if_published");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn grace_counts_from_the_first_failure_and_a_fetch_error_is_never_cached(pool: PgPool) {
    let pki = Pki::new();
    let (endpoint, root) = one_source(&pool, &pki, 2).await;
    let replica = pki.replica("replica-1");
    replica.sync(&pool).await;
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Ok
    );

    // The endpoint fails: the last good bundle serves within the grace.
    endpoint.answer(rig::Answer::Status(500));
    replica.bundles.make_due();
    let signals = replica.fetch(&pool).await;
    assert_eq!(signals.len(), 1, "one refresh-failed signal: {signals:?}");
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Grace
    );
    assert!(
        replica
            .bundles
            .authenticates("idp-a", crate::common::db_now())
            .is_ok()
    );
    // A second failure in the episode raises nothing more.
    replica.bundles.make_due();
    assert!(replica.fetch(&pool).await.is_empty());
    let status = replica
        .bundles
        .status("idp-a", crate::common::db_now())
        .expect("status");
    assert_eq!(status["sources"][0]["last_error"], "http_status");
    assert_eq!(status["sources"][0]["state"], "grace");
    // Two seconds after the FIRST failure: stale, 503.
    tokio::time::sleep(Duration::from_millis(2_100)).await;
    let signals = replica.bundles.tick(crate::common::db_now());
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
    assert!(
        replica.bundles.union().authorities.is_empty(),
        "out of the handshake too"
    );
    let refresh = rig::inbox(
        &pool,
        "tenant-a",
        "identity:trust_bundle_refresh_failed:idp-a",
    )
    .await;
    assert_eq!(refresh.len(), 1);
    assert_eq!(refresh[0].0, 1);
    assert_eq!(refresh[0].2, "critical");
    for member in [
        "idp_server_id",
        "trust_domain",
        "last_error",
        "first_failure_at",
        "stale_after",
        "grace_s",
        "source_id",
        "source_kind",
    ] {
        assert!(
            refresh[0].1.get(member).is_some(),
            "evidence lacks {member}"
        );
    }
    let stale = rig::inbox(&pool, "tenant-a", "identity:trust_bundle_stale:idp-a").await;
    assert_eq!(stale.len(), 1);
    assert!(stale[0].1.get("stale_since").is_some());

    // The endpoint answers again: served, and the items get recovered_at.
    endpoint.serve(bundle_json(&[&root], &[], Some(2)));
    replica.bundles.make_due();
    replica.fetch(&pool).await;
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Ok
    );
    for fingerprint in [
        "identity:trust_bundle_refresh_failed:idp-a",
        "identity:trust_bundle_stale:idp-a",
    ] {
        let item = rig::inbox(&pool, "tenant-a", fingerprint).await;
        assert!(
            item[0].1["recovered_at"].is_string(),
            "{fingerprint}: {:?}",
            item[0].1
        );
        assert_eq!(item[0].0, 1, "a recovery is no occurrence");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn two_replicas_raise_one_item_with_two_occurrences(pool: PgPool) {
    let pki = Pki::new();
    let (endpoint, _root) = one_source(&pool, &pki, 14_400).await;
    let (one, two) = (pki.replica("replica-1"), pki.replica("replica-2"));
    one.sync(&pool).await;
    two.sync(&pool).await;
    endpoint.answer(rig::Answer::Status(502));
    for replica in [&one, &two] {
        replica.bundles.make_due();
        replica.fetch(&pool).await;
        // Again: the same episode, nothing more.
        replica.bundles.make_due();
        replica.fetch(&pool).await;
    }
    let item = rig::inbox(
        &pool,
        "tenant-a",
        "identity:trust_bundle_refresh_failed:idp-a",
    )
    .await;
    assert_eq!(item.len(), 1, "one open item");
    assert_eq!(item[0].0, 2, "each replica raised once");
    let category: String = sqlx::query_scalar(
        "SELECT category FROM assurance_inbox_items WHERE fingerprint = 'identity:trust_bundle_refresh_failed:idp-a'",
    )
    .fetch_one(&pool)
    .await
    .expect("category");
    assert_eq!(category, "identity");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_bundle_statements_prepare_on_the_live_schema(pool: PgPool) {
    use brutor_gateway_core::mtls::{bundle_fetch, bundles, denials};
    for sql in [
        bundles::IDPS_SQL,
        bundles::SOURCES_SQL,
        denials::DENIALS_SQL,
        bundle_fetch::UPSERT_SNAPSHOT_SQL,
        bundle_fetch::READ_SNAPSHOTS_SQL,
    ] {
        let mut connection = pool.acquire().await.expect("connection");
        // The test's own SQL text.
        sqlx::query(sqlx::AssertSqlSafe(format!("PREPARE live_check AS {sql}")))
            .execute(&mut *connection)
            .await
            .unwrap_or_else(|e| panic!("PREPARE {sql}: {e}"));
        sqlx::query("DEALLOCATE live_check")
            .execute(&mut *connection)
            .await
            .expect("deallocate");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn readiness_stays_200_with_the_trust_bundles_detail_while_one_domain_is_stale(pool: PgPool) {
    let pki = Pki::new();
    let (endpoint, _root) = one_source(&pool, &pki, 0).await;
    let state = super::common::build_test_state(pool.clone());
    let replica = rig::Replica {
        bundles: state.pop.bundles().clone(),
    };
    replica
        .bundles
        .set_fetcher(brutor_gateway_core::mtls::bundle_fetch::Fetcher::trusting(
            pki.web_ca.pem().as_bytes(),
        ));
    endpoint.answer(rig::Answer::Status(503));
    replica.sync(&pool).await;
    assert_eq!(
        replica.bundles.state("idp-a", crate::common::db_now()),
        BundleState::Error
    );
    // The Redis the suite runs on keeps its keys (noeviction): ready.
    let mut redis = redis::Client::open(super::common::test_redis_url())
        .expect("redis url")
        .get_connection_manager()
        .await
        .expect("redis");
    state.redis_policy.check(&mut redis, &pool).await;
    let app = brutor_gateway_core::app::router(state.clone()).expect("router");
    let response = app
        .oneshot(Request::get("/ready").body(Body::empty()).expect("request"))
        .await
        .expect("answered");
    let status = response.status();
    let body: serde_json::Value = serde_json::from_slice(
        &response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes(),
    )
    .expect("json");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ready");
    let detail = &body["trust_bundles"];
    assert_eq!(detail["error"], 1, "{body}");
    assert_eq!(detail["degraded_detail"], true);
    assert!(matches!(
        replica
            .bundles
            .authenticates("idp-a", crate::common::db_now()),
        Err(BundleRefusal::Unavailable)
    ));
}

/// `GET /v1/internal/identity/trust-bundles/{id}` with the platform key of
/// `tenant`.
async fn status_route(
    state: &brutor_gateway_core::services::SharedState,
    tenant: &str,
    key: &str,
    idp: &str,
) -> (StatusCode, serde_json::Value) {
    let app = axum::Router::new()
        .merge(brutor_gateway_core::routes::identity_internal::router())
        .layer(brutor_gateway_core::middleware::tenant::TenantLayer::new(
            state.clone(),
        ))
        .with_state(state.clone());
    let mut request = Request::get(format!("/v1/internal/identity/trust-bundles/{idp}"))
        .header("X-Tenant-ID", tenant)
        .header("authorization", format!("Bearer {key}"))
        .body(Body::empty())
        .expect("request");
    request.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:55555"
            .parse::<std::net::SocketAddr>()
            .expect("addr"),
    ));
    let response = app.oneshot(request).await.expect("answered");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_status_route_answers_this_replicas_view_of_the_tenants_own_provider(pool: PgPool) {
    let pki = Pki::new();
    let (_endpoint, _root) = one_source(&pool, &pki, 14_400).await;
    seed_idp(&pool, "idp-b", "tenant-b", TD, 14_400, 1).await;
    // A stored provider of the tenant's that is not OpenID Connect (a SAML
    // row with a spiffe source): never loaded, and the route knows it not.
    seed_idp(&pool, "idp-saml", "tenant-a", "saml.example", 14_400, 1).await;
    let saml_root = rig::Ca::root("saml.example root", rig::P256, 30);
    seed_source(
        &pool,
        "tbsrc-saml",
        "idp-saml",
        "tenant-a",
        "pem",
        None,
        None,
        None,
        Some(&saml_root.pem()),
    )
    .await;
    sqlx::query("UPDATE idp_servers SET protocol = 'saml' WHERE id = 'idp-saml'")
        .execute(&pool)
        .await
        .expect("a SAML provider");
    let state = super::common::build_test_state(pool.clone());
    state
        .pop
        .bundles()
        .set_fetcher(brutor_gateway_core::mtls::bundle_fetch::Fetcher::trusting(
            pki.web_ca.pem().as_bytes(),
        ));
    let key = super::common::seed_key(&pool, "tenant-a", None, true, "platform").await;
    // Before this replica loaded it: not_loaded.
    let (status, body) = status_route(&state, "tenant-a", &key, "idp-a").await;
    assert_eq!(
        (status, body["state"].as_str()),
        (StatusCode::OK, Some("not_loaded")),
        "{body}"
    );
    let replica = rig::Replica {
        bundles: state.pop.bundles().clone(),
    };
    replica.sync(&pool).await;
    let (status, body) = status_route(&state, "tenant-a", &key, "idp-a").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "ok");
    // This process's instance id, minted as the instance lease mints one:
    // the host's name and a random part.
    let instance = body["instance_id"].as_str().expect("instance_id");
    let (host, random) = instance.rsplit_once('/').expect("<host>/<random>");
    assert!(!host.is_empty() && random.len() == 12, "{instance}");
    assert_eq!(instance, state.pop.bundles().instance_id());
    assert!(
        replica
            .bundles
            .identity_provider("tenant-a", "saml.example")
            .is_none()
    );
    // Another tenant's provider, one that is not OpenID Connect, and none at
    // all: 404 alike.
    for idp in ["idp-b", "idp-saml", "idp-none"] {
        assert_eq!(
            status_route(&state, "tenant-a", &key, idp).await.0,
            StatusCode::NOT_FOUND,
            "{idp}"
        );
    }
    // Without the platform key: refused.
    assert_ne!(
        status_route(&state, "tenant-a", "not-a-key", "idp-a")
            .await
            .0,
        StatusCode::OK
    );
}
