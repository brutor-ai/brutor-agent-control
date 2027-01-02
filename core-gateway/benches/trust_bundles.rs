// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What the trust bundles cost (its own harness):
//!
//! * `request_status/no_source`: rules 12a and 12d of a request whose
//!   certificate names no revocation source (a SPIRE SVID): the deny-list
//!   lookup and the source check. Budget: p99 < 0.01 ms.
//! * `request_status/ocsp_cached`: the same with an OCSP answer in the cache
//!   (the request path of a certificate whose PKI publishes OCSP). Budget:
//!   p99 < 0.01 ms.
//! * `authenticates`: rules 10a and 10, the state and the merged authorities
//!   of a provider of four sources.
//! * `bundle_query`: one safety poll's statements (the providers, their
//!   sources, the deny list) on a database of 200 providers with 2 sources
//!   each and 1,000 denials, run every 30 s by every replica. Needs
//!   `BENCH_DATABASE_URL` (a throwaway database whose schema is the
//!   gateway's); skipped without it.
//! * `tenants/*`: 1,000 tenants of an installation where each has an address
//!   of its own (`mtls::by_tenant`), one provider with two sources of two
//!   authorities each, and one tenant with 400 authorities: what the second's
//!   tick costs with and without a set of everybody's authorities, what a
//!   change of one tenant costs, and what a tenant's TLS configuration does.
//!
//! `cargo bench --bench trust_bundles` (add `-- --smoke` for a quick run).

use std::sync::Arc;
use std::time::{Duration, Instant};

use brutor_gateway_core::mtls::authority::Authority;
use brutor_gateway_core::mtls::bundles::{
    IdpConfig, RevocationMode, SourceConfig, SourceKind, TrustBundles,
};
use brutor_gateway_core::mtls::client_verifier::UnionClientVerifier;
use brutor_gateway_core::mtls::revocation::Revocation;
use brutor_gateway_core::mtls::server_config::ListenerTls;
use brutor_gateway_core::mtls::{CertificateTrust, HandshakeLimits, StatusCheck};
use brutor_gateway_core::services::tenant_gate::NoTenantGate;
use brutor_time::UtcDateTime;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose, SanType};
use rustls::pki_types::CertificateDer;

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let at = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[at.min(sorted.len() - 1)]
}

fn timed(samples: usize, mut f: impl FnMut()) -> (Duration, Duration) {
    for _ in 0..samples / 10 {
        f();
    }
    let mut all = Vec::with_capacity(samples);
    for _ in 0..samples {
        let started = Instant::now();
        f();
        all.push(started.elapsed());
    }
    all.sort_unstable();
    (percentile(&all, 0.5), percentile(&all, 0.99))
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1_000.0
}

struct Ca {
    params: CertificateParams,
    key: KeyPair,
    der: CertificateDer<'static>,
}

fn root(name: &str) -> Ca {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let key = KeyPair::generate().expect("key");
    let der = params.self_signed(&key).expect("root").der().clone();
    Ca { params, key, der }
}

fn leaf(ca: &Ca) -> CertificateDer<'static> {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params.subject_alt_names = vec![SanType::URI(
        "spiffe://example.org/w".try_into().expect("uri"),
    )];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
    params.not_after = params.not_before + time::Duration::minutes(30);
    let key = KeyPair::generate().expect("key");
    params
        .signed_by(&key, &rcgen::Issuer::from_params(&ca.params, &ca.key))
        .expect("leaf")
        .der()
        .clone()
}

fn pem(der: &CertificateDer<'_>) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
    let lines: Vec<String> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| String::from_utf8_lossy(c).to_string())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

/// A replica holding one provider of four PEM sources (each `root`) and
/// 1,000 denials of its tenant.
fn replica(ca: &Ca) -> TrustBundles {
    let bundles = TrustBundles::new();
    let sources = (0..4)
        .map(|i| SourceConfig {
            id: format!("tbsrc-{i}"),
            kind: SourceKind::Pem,
            label: format!("source {i}"),
            url: None,
            endpoint_spiffe_id: None,
            bootstrap_pem: None,
            pem: Some(pem(&ca.der)),
            updated_at: UtcDateTime::now(),
        })
        .collect();
    let mut config = IdpConfig::new("idp-a", "tenant-a", "example.org");
    config.quorum = 2;
    bundles.apply(vec![(config, sources)], UtcDateTime::now());
    bundles.denials().replace((0..1_000).map(|i| {
        (
            "tenant-a".to_string(),
            brutor_gateway_core::mtls::denials::x5t_s256(format!("denied {i}").as_bytes()),
        )
    }));
    bundles
}

fn measure_request_status(samples: usize) -> Vec<(&'static str, Duration, Duration)> {
    let ca = root("bench root");
    let bundles = replica(&ca);
    let authority = Authority::from_der(ca.der.clone()).expect("authority");
    let cert = leaf(&ca);
    let x5t = brutor_gateway_core::mtls::denials::x5t_s256(cert.as_ref());
    let path = [cert];
    let mut out = Vec::new();
    let (p50, p99) = timed(samples, || {
        let check = StatusCheck {
            tenant_id: "tenant-a",
            idp_server_id: "idp-a",
            leaf_x5t_s256: &x5t,
            path: &path,
            anchor: &authority,
            now: UtcDateTime::now(),
        };
        assert!(futures::executor::block_on(bundles.certificate_status(check)).is_ok());
    });
    out.push(("request_status/no_source", p50, p99));
    let (p50, p99) = timed(samples, || {
        assert!(bundles.authenticates("idp-a", UtcDateTime::now()).is_ok());
    });
    out.push(("authenticates", p50, p99));
    out
}

/// The cached OCSP path: one real fetch from a local responder, then the
/// cache.
fn measure_ocsp_cached(samples: usize) -> Option<(Duration, Duration)> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let ca = root("bench OCSP root");
        let (url, server) = ocsp_responder(&ca).await;
        let cert = ocsp_leaf(&ca, &url);
        let authority = Authority::from_der(ca.der.clone()).expect("authority");
        let x5t = brutor_gateway_core::mtls::denials::x5t_s256(cert.as_ref());
        let path = [cert];
        let revocation = Arc::new(Revocation::new());
        let check = |now| StatusCheck {
            tenant_id: "tenant-a",
            idp_server_id: "idp-a",
            leaf_x5t_s256: &x5t,
            path: &path,
            anchor: &authority,
            now,
        };
        if revocation
            .check(
                "idp-a",
                RevocationMode::IfPublished,
                &check(UtcDateTime::now()),
            )
            .await
            .is_err()
        {
            server.abort();
            return None;
        }
        let mut all = Vec::with_capacity(samples);
        for _ in 0..samples {
            let started = Instant::now();
            let ok = revocation
                .check(
                    "idp-a",
                    RevocationMode::IfPublished,
                    &check(UtcDateTime::now()),
                )
                .await
                .is_ok();
            all.push(started.elapsed());
            assert!(ok);
        }
        server.abort();
        all.sort_unstable();
        Some((percentile(&all, 0.5), percentile(&all, 0.99)))
    })
}

fn ocsp_leaf(ca: &Ca, url: &str) -> CertificateDer<'static> {
    use x509_cert::der::Encode;
    let aia = x509_cert::ext::pkix::AuthorityInfoAccessSyntax(vec![
        x509_cert::ext::pkix::AccessDescription {
            access_method: x509_cert::der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1"),
            access_location: x509_cert::ext::pkix::name::GeneralName::UniformResourceIdentifier(
                x509_cert::der::asn1::Ia5String::new(url).expect("ia5"),
            ),
        },
    ]);
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params.subject_alt_names = vec![SanType::URI(
        "spiffe://example.org/w".try_into().expect("uri"),
    )];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.serial_number = Some(rcgen::SerialNumber::from(0x77u64));
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            aia.to_der().expect("aia"),
        ));
    let key = KeyPair::generate().expect("key");
    params
        .signed_by(&key, &rcgen::Issuer::from_params(&ca.params, &ca.key))
        .expect("leaf")
        .der()
        .clone()
}

/// A responder answering `good` for serial 0x77 of `ca`, signed by `ca`.
async fn ocsp_responder(ca: &Ca) -> (String, tokio::task::JoinHandle<()>) {
    use rcgen::SigningKey as _;
    use sha1::Digest as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use x509_cert::der::{Decode, Encode};
    use x509_ocsp::*;
    let cert = x509_cert::Certificate::from_der(ca.der.as_ref()).expect("ca");
    let name = cert.tbs_certificate.subject.to_der().expect("name");
    let key = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes()
        .to_vec();
    let at = |offset: u64, ahead: bool| {
        let now = std::time::SystemTime::now();
        let t = if ahead {
            now + Duration::from_secs(offset)
        } else {
            now - Duration::from_secs(offset)
        };
        OcspGeneralizedTime::from(
            x509_cert::der::asn1::GeneralizedTime::from_system_time(t).expect("time"),
        )
    };
    let data = ResponseData {
        version: Version::V1,
        responder_id: ResponderId::ByName(cert.tbs_certificate.subject.clone()),
        produced_at: at(0, false),
        responses: vec![SingleResponse {
            cert_id: CertId {
                hash_algorithm: x509_cert::spki::AlgorithmIdentifierOwned {
                    oid: x509_cert::der::asn1::ObjectIdentifier::new_unwrap("1.3.14.3.2.26"),
                    parameters: Some(x509_cert::der::asn1::Null.into()),
                },
                issuer_name_hash: x509_cert::der::asn1::OctetString::new(
                    sha1::Sha1::digest(&name).to_vec(),
                )
                .expect("o"),
                issuer_key_hash: x509_cert::der::asn1::OctetString::new(
                    sha1::Sha1::digest(&key).to_vec(),
                )
                .expect("o"),
                serial_number: x509_cert::serial_number::SerialNumber::new(
                    &rcgen::SerialNumber::from(0x77u64).to_bytes(),
                )
                .expect("serial"),
            },
            cert_status: CertStatus::good(),
            this_update: at(60, false),
            next_update: Some(at(3600, true)),
            single_extensions: None,
        }],
        response_extensions: None,
    };
    let signature = ca.key.sign(&data.to_der().expect("tbs")).expect("sign");
    let basic = BasicOcspResponse {
        tbs_response_data: data,
        signature_algorithm: x509_cert::spki::AlgorithmIdentifierOwned {
            oid: x509_cert::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            parameters: None,
        },
        signature: x509_cert::der::asn1::BitString::from_bytes(&signature).expect("bits"),
        certs: None,
    };
    let body = OcspResponse {
        response_status: OcspResponseStatus::Successful,
        response_bytes: Some(ResponseBytes {
            response_type: x509_cert::der::asn1::ObjectIdentifier::new_unwrap(
                "1.3.6.1.5.5.7.48.1.1",
            ),
            response: x509_cert::der::asn1::OctetString::new(basic.to_der().expect("basic"))
                .expect("o"),
        }),
    }
    .to_der()
    .expect("response");
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!(
        "http://127.0.0.1:{}/ocsp",
        tcp.local_addr().expect("addr").port()
    );
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = tcp.accept().await else {
                continue;
            };
            let body = body.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16_384];
                let _ = stream.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            });
        }
    });
    (url, server)
}

/// The providers of 1,000 tenants. `t0` has 400 authorities in eight sources;
/// each other tenant has four in two. `changed`: this tenant's are others.
fn tenants(
    changed: Option<usize>,
    own: &[String],
    many: &[String],
) -> Vec<(IdpConfig, Vec<SourceConfig>)> {
    let at = |moved: bool| {
        let moment = if moved { 1_800_000_001 } else { 1_800_000_000 };
        UtcDateTime::from_unix(moment, 0).expect("a time")
    };
    (0..1_000)
        .map(|t| {
            let config = IdpConfig::new(&format!("idp-{t}"), &format!("t{t}"), "example.org");
            let moved = changed == Some(t);
            let pems: Vec<String> = match t {
                0 => many.chunks(50).map(|some| some.concat()).collect(),
                _ => {
                    let from = (t * 4 + usize::from(moved)) % (own.len() - 4);
                    own[from..from + 4]
                        .chunks(2)
                        .map(|some| some.concat())
                        .collect()
                }
            };
            let sources = pems
                .into_iter()
                .enumerate()
                .map(|(n, pem)| SourceConfig {
                    id: format!("tbsrc-{t}-{n}"),
                    kind: SourceKind::Pem,
                    label: format!("source {n}"),
                    url: None,
                    endpoint_spiffe_id: None,
                    bootstrap_pem: None,
                    pem: Some(pem),
                    updated_at: at(moved),
                })
                .collect();
            (config, sources)
        })
        .collect()
}

fn once(name: &str, f: impl FnOnce()) {
    let started = Instant::now();
    f();
    println!("{name:<58} {:.3} ms", ms(started.elapsed()));
}

fn measure_tenants(samples: usize) {
    let own: Vec<String> = (0..204)
        .map(|n| pem(&root(&format!("root {n}")).der))
        .collect();
    let cas: Vec<Ca> = (0..400)
        .map(|n| root(&format!("one of many {n}")))
        .collect();
    let many: Vec<String> = cas.iter().map(|ca| pem(&ca.der)).collect();
    let dir = std::env::temp_dir().join(format!("brutor-bench-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("a directory");
    let (cert_file, key_file) = (dir.join("server.pem"), dir.join("key.pem"));
    let server = root("the server");
    std::fs::write(&cert_file, pem(&server.der)).expect("written");
    std::fs::write(&key_file, server.key.serialize_pem()).expect("written");

    let limits = HandshakeLimits::DEFAULT;
    let ticks = (samples / 1_000).max(20);
    for apart in [false, true] {
        let how = if apart { "apart" } else { "union" };
        let bundles = Arc::new(TrustBundles::new());
        if apart {
            bundles.only_by_tenant();
        }
        once(&format!("tenants/{how}/start"), || {
            bundles.apply(tenants(None, &own, &many), UtcDateTime::now());
        });
        let (p50, p99) = timed(ticks, || {
            bundles.tick(UtcDateTime::now());
        });
        println!(
            "tenants/{how}/tick (every second)  p50 {:.3} ms  p99 {:.3} ms",
            ms(p50),
            ms(p99)
        );
        let trust = bundles.clone() as Arc<dyn CertificateTrust>;
        let make = if apart {
            ListenerTls::mtls_by_tenant
        } else {
            ListenerTls::mtls
        };
        let tls = make(cert_file.clone(), key_file.clone(), trust, limits).expect("a listener");
        let handshake = |tenant: &str| {
            if apart {
                tls.of_tenant(tenant).expect("a configuration");
            } else {
                tls.current();
            }
        };
        once(
            &format!("tenants/{how}/first configuration, 4 authorities"),
            || handshake("t7"),
        );
        once(
            &format!("tenants/{how}/first configuration, 400 authorities"),
            || handshake("t0"),
        );
        let (p50, p99) = timed(samples, || handshake("t0"));
        println!(
            "tenants/{how}/configuration again, 400  p50 {:.4} ms  p99 {:.4} ms",
            ms(p50),
            ms(p99)
        );
        let changed = tenants(Some(7), &own, &many);
        once(
            &format!("tenants/{how}/one tenant changes: the load"),
            || {
                bundles.apply(changed, UtcDateTime::now());
            },
        );
        once(
            &format!("tenants/{how}/one tenant changes: its handshake"),
            || handshake("t7"),
        );
        once(
            &format!("tenants/{how}/one tenant changes: another's handshake"),
            || handshake("t0"),
        );
        if apart {
            let anchors = bundles.anchors_of("t0", UtcDateTime::now());
            let trust = bundles.clone() as Arc<dyn CertificateTrust>;
            let verifier = UnionClientVerifier::of_tenant("t0", &anchors, trust, limits);
            let cert = leaf(&cas[399]);
            let (p50, p99) = timed(ticks, || {
                let now = rustls::pki_types::UnixTime::now();
                verifier.judge(&cert, &[], now).expect("the last of 400");
            });
            println!(
                "tenants/{how}/certificate against 400  p50 {:.3} ms  p99 {:.3} ms",
                ms(p50),
                ms(p99)
            );
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// One safety poll on a seeded database: the statements and their
/// mapping.
fn measure_bundle_query(
    samples: usize,
    providers: i32,
    tenants: i32,
) -> Option<(Duration, Duration)> {
    let url = std::env::var("BENCH_DATABASE_URL").ok()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let pool = sqlx::PgPool::connect(&url).await.expect("bench database");
        seed(&pool, providers, tenants).await;
        let bundles = TrustBundles::new();
        for _ in 0..samples / 10 {
            bundles.reload(&pool, &NoTenantGate).await.expect("poll");
        }
        let mut all = Vec::with_capacity(samples);
        for _ in 0..samples {
            let started = Instant::now();
            bundles.reload(&pool, &NoTenantGate).await.expect("poll");
            all.push(started.elapsed());
        }
        all.sort_unstable();
        Some((percentile(&all, 0.5), percentile(&all, 0.99)))
    })
}

async fn seed(pool: &sqlx::PgPool, providers: i32, tenants: i32) {
    let ca = root("bench seed root");
    let text = pem(&ca.der);
    sqlx::query("TRUNCATE tenants CASCADE")
        .execute(pool)
        .await
        .expect("truncate");
    sqlx::query(
        "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, \
         is_trial, suspended, features, settings) \
         SELECT 't' || g, 't' || g, 't' || g, 'b@x.test', true, false, false, false, '{}'::json, '{}'::json \
         FROM generate_series(1, $1) g",
    )
    .bind(tenants)
    .execute(pool)
    .await
    .expect("tenants");
    sqlx::query(
        "INSERT INTO idp_servers (id, tenant_id, name, issuer, type, supports_pkce, supports_refresh_tokens, \
         supports_client_credentials, token_endpoint_auth_methods, scopes_supported, response_types_supported, \
         grant_types_supported, discovery_cache_ttl, enabled, verified, protocol, workload_kind, \
         spiffe_trust_domain, workload_audiences) \
         SELECT 'idp-' || g, 't' || (g % $2 + 1), 'idp-' || g, 'spiffe://td' || g || '.example', 'oidc', \
         false, false, false, '[]'::json, '[]'::json, '[]'::json, '[]'::json, 3600, true, true, 'oidc', \
         'spiffe', 'td' || g || '.example', '[\"brutor\"]'::json FROM generate_series(1, $1) g",
    )
    .bind(providers)
    .bind(tenants)
    .execute(pool)
    .await
    .expect("providers");
    sqlx::query(
        "INSERT INTO idp_trust_bundle_sources (id, tenant_id, idp_server_id, kind, label, pem) \
         SELECT 'tbsrc-' || g || '-' || s, 't' || (g % $3 + 1), 'idp-' || g, 'pem', 's' || s, $1 \
         FROM generate_series(1, $2) g, generate_series(1, 2) s",
    )
    .bind(&text)
    .bind(providers)
    .bind(tenants)
    .execute(pool)
    .await
    .expect("sources");
    sqlx::query(
        "INSERT INTO agent_identities (id, tenant_id, name, source, enabled, status, default_deny) \
         SELECT 'agent-' || g, 't' || g, 'agent-' || g, 'manual', true, 'active', true \
         FROM generate_series(1, $1) g",
    )
    .bind(tenants)
    .execute(pool)
    .await
    .expect("agents");
    sqlx::query(
        "INSERT INTO agent_certificate_denials (id, tenant_id, agent_id, x5t_s256, reason, created_by) \
         SELECT 'certdeny-' || g, 't' || (g % 20 + 1), 'agent-' || (g % 20 + 1), \
         rpad(md5(g::text), 43, 'A'), 'bench', 'bench' FROM generate_series(1, 1000) g",
    )
    .execute(pool)
    .await
    .expect("denials");
}

fn main() {
    let smoke = std::env::args().any(|a| a == "--smoke");
    let samples = if smoke { 200 } else { 100_000 };
    for (name, p50, p99) in measure_request_status(samples) {
        println!("{name:<28} p50 {:.4} ms  p99 {:.4} ms", ms(p50), ms(p99));
    }
    match measure_ocsp_cached(samples) {
        Some((p50, p99)) => println!(
            "request_status/ocsp_cached   p50 {:.4} ms  p99 {:.4} ms  (budget p99 < 0.01 ms)",
            ms(p50),
            ms(p99)
        ),
        None => println!(
            "request_status/ocsp_cached   not measured: the local responder did not verify"
        ),
    }
    measure_tenants(samples);
    for (providers, tenants) in [(200, 20), (1_000, 1_000)] {
        match measure_bundle_query(if smoke { 20 } else { 500 }, providers, tenants) {
            Some((p50, p99)) => println!(
                "bundle_query ({providers} providers of {tenants} tenants, 2 sources each, 1000 \
                 denials)  p50 {:.3} ms  p99 {:.3} ms  (every 30 s per replica)",
                ms(p50),
                ms(p99)
            ),
            None => {
                println!(
                    "bundle_query not measured: set BENCH_DATABASE_URL to a throwaway database"
                )
            }
        }
    }
}
