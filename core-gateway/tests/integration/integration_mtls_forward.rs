// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A partner's finding over the mTLS listener, end to end on real TLS: the
//! partner's X.509-SVID is verified in the handshake and for the tenant
//! `X-Tenant-ID` names; the tenant's `mtls` integration credential for that
//! SPIFFE ID and identity provider is found; the body is forwarded unchanged
//! to the Control Plane's internal route (a stand-in that records what it
//! received) with the platform service key, the tenant and the credential the
//! gateway found; and the Control Plane's answer is relayed unchanged.
//!
//! Refused: without a client certificate and with an untrusted one (the
//! handshake), with a certificate another tenant trusts, for another or an
//! unknown tenant, without a credential, with a revoked, expired or
//! another provider's credential (one 401, no oracle); a body over 64 KiB
//! (declared or chunked), which is never forwarded: the Control Plane gets
//! the fixed-shape refusal notice instead (sizes only, nothing of the
//! partner's), so its abuse controls count the refusal, and its answer to
//! the notice is relayed as the public route would answer. Never
//! forwarded: a partner's forged credential header, its `Authorization`,
//! any other header of its own.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::http::{HeaderMap, StatusCode};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::Request;
use hyper::body::Frame;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::mtls::listener::TlsListener;
use brutor_gateway_core::mtls::server_config::ListenerTls;
use brutor_gateway_core::mtls::{CertificateTrust, HandshakeLimits};
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::dpop::PopServices;
use brutor_gateway_core::services::integration_forward::{
    BODY_CAP_BYTES, CREDENTIAL_HEADER, FINDINGS_PATH, FORWARD_PATH, ForwardSettings,
    IntegrationForward, NOTICE_PATH,
};

use super::mtls_listener::identity;
use super::mtls_listener::mtls_pki::{self, Ca, Leaf, P256, TempDir, TestTrust};
use crate::common;

const T: &str = "t-int-mtls";
const OTHER: &str = "t-int-mtls-other";
const TD: &str = "partner.example";
const TD_2: &str = "partner2.example";
const TD_OTHER: &str = "other-tenant.example";
const IDP: &str = "idp-int-mtls";
const IDP_2: &str = "idp-int-mtls-2";
const IDP_OTHER: &str = "idp-int-mtls-other";
const SOURCE: &str = "acme-edr";

/// The partner's SPIFFE ID and its credential.
const ID: &str = "spiffe://partner.example/ns/edr/sa/reporter";
const CREDENTIAL: &str = "ic-int-mtls-live";
const ID_REVOKED: &str = "spiffe://partner.example/ns/edr/sa/revoked";
const ID_EXPIRED: &str = "spiffe://partner.example/ns/edr/sa/expired";
/// A credential naming the second provider, for an ID of the first.
const ID_OTHER_IDP: &str = "spiffe://partner.example/ns/edr/sa/elsewhere";
/// No credential names it.
const ID_UNKNOWN: &str = "spiffe://partner.example/ns/edr/sa/unknown";

/// What the stand-in Control Plane answers a forwarded finding.
const ACCEPTED: &str =
    r#"{"id":"xf-1","external_id":"edr-42","inbox_item_id":"ai-1","created":true}"#;

fn service_key() -> String {
    // Made per run, never a literal: a key of the shape the Control Plane
    // generates.
    format!("brutor_sk_{}", uuid::Uuid::new_v4().simple())
}

struct World {
    addr: SocketAddr,
    tls: Arc<ListenerTls>,
    server_ca: Ca,
    root: Ca,
    root_other: Ca,
    state: SharedState,
    control: MockServer,
    key: String,
    shutdown: CancellationToken,
    _dir: TempDir,
}

async fn seed_spiffe_idp(pool: &PgPool, id: &str, tenant: &str, trust_domain: &str) {
    common::seed_idp_with_issuer(
        pool,
        id,
        tenant,
        &format!("https://{trust_domain}"),
        None,
        None,
    )
    .await;
    sqlx::query(
        "UPDATE idp_servers SET workload_kind = 'spiffe', spiffe_trust_domain = $2 WHERE id = $1",
    )
    .bind(id)
    .bind(trust_domain)
    .execute(pool)
    .await
    .unwrap();
}

/// One `mtls` credential: `expires_in_days` from now (negative: expired,
/// created before it), revoked or not.
async fn seed_credential(
    pool: &PgPool,
    id: &str,
    spiffe_id: &str,
    idp: &str,
    expires_in_days: i64,
    revoked: bool,
) {
    sqlx::query(
        "INSERT INTO integration_credentials \
         (id, tenant_id, name, source_name, auth_method, mtls_idp_server_id, mtls_spiffe_id, \
          scope, created_by, created_at, expires_at, revoked_at, revoked_by) \
         VALUES ($1, $2, $1, $3, 'mtls', $4, $5, 'findings:write', 'admin', \
                 clock_timestamp() - interval '30 days', \
                 clock_timestamp() + make_interval(days => $6::int), \
                 CASE WHEN $7 THEN clock_timestamp() END, CASE WHEN $7 THEN 'admin' END)",
    )
    .bind(id)
    .bind(T)
    .bind(SOURCE)
    .bind(idp)
    .bind(spiffe_id)
    .bind(i32::try_from(expires_in_days).unwrap())
    .bind(revoked)
    .execute(pool)
    .await
    .unwrap();
}

/// A forward to `control` with `key`, or none.
fn forward_to(control: Option<&str>, key: &str) -> Arc<IntegrationForward> {
    let settings = control.map(|url| ForwardSettings::new(url, key).expect("settings"));
    Arc::new(IntegrationForward::new(settings.as_ref()).expect("the forward"))
}

async fn world(pool: &PgPool) -> World {
    common::seed_tenant(pool, T).await;
    common::seed_tenant(pool, OTHER).await;
    seed_spiffe_idp(pool, IDP, T, TD).await;
    seed_spiffe_idp(pool, IDP_2, T, TD_2).await;
    seed_spiffe_idp(pool, IDP_OTHER, OTHER, TD_OTHER).await;
    sqlx::query(
        "INSERT INTO integration_sources (tenant_id, source_name, updated_by) VALUES ($1, $2, 'admin')",
    )
    .bind(T)
    .bind(SOURCE)
    .execute(pool)
    .await
    .unwrap();
    seed_credential(pool, CREDENTIAL, ID, IDP, 90, false).await;
    seed_credential(pool, "ic-int-mtls-revoked", ID_REVOKED, IDP, 90, true).await;
    seed_credential(pool, "ic-int-mtls-expired", ID_EXPIRED, IDP, -1, false).await;
    seed_credential(pool, "ic-int-mtls-idp2", ID_OTHER_IDP, IDP_2, 90, false).await;

    let root = Ca::root("partner.example root", P256, 30);
    let root_2 = Ca::root("partner2.example root", P256, 30);
    let root_other = Ca::root("other-tenant.example root", P256, 30);
    let trust = TestTrust::new();
    trust.trust(T, TD, IDP, vec![root.authority()]);
    trust.trust(T, TD_2, IDP_2, vec![root_2.authority()]);
    trust.trust(OTHER, TD_OTHER, IDP_OTHER, vec![root_other.authority()]);
    let trust_dyn = trust.clone() as Arc<dyn CertificateTrust>;

    let control = MockServer::start().await;
    let key = service_key();
    let mut state = common::new_state(pool.clone());
    state.pop = Arc::new(PopServices::new(&state.config.public_url).with_trust(trust_dyn.clone()));
    state.integration_forward = forward_to(Some(&control.uri()), &key);
    let state: SharedState = Arc::new(state);

    let server_ca = Ca::root("gateway server CA", P256, 30);
    let leaf = mtls_pki::server(&server_ca, &["localhost", "127.0.0.1"]);
    let dir = TempDir::new();
    let (cert, server_key) = mtls_pki::server_files(&dir, "server", &leaf, &[]);
    let limits = HandshakeLimits::DEFAULT;
    let tls = Arc::new(ListenerTls::mtls(cert, server_key, trust_dyn, limits).expect("TLS"));
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let app = brutor_gateway_core::app::mtls_router(state.clone()).expect("the mTLS application");
    tokio::spawn(TlsListener::new(tcp, tls.clone(), limits).serve(app, shutdown.clone()));
    World {
        addr,
        tls,
        server_ca,
        root,
        root_other,
        state,
        control,
        key,
        shutdown,
        _dir: dir,
    }
}

/// The stand-in Control Plane answers `status` with `body` (and
/// `Retry-After` when given) to the internal route, and nothing else.
async fn control_answers(w: &World, status: u16, body: &str, retry_after: Option<&str>) {
    w.control.reset().await;
    mount(w, FORWARD_PATH, status, body, retry_after).await;
}

/// The stand-in Control Plane also answers `status` with `body` at `at`.
async fn mount(w: &World, at: &str, status: u16, body: &str, retry_after: Option<&str>) {
    let mut template = ResponseTemplate::new(status)
        .insert_header("x-control-internal", "never-relayed")
        .set_body_raw(body.as_bytes().to_vec(), "application/json");
    if let Some(secs) = retry_after {
        template = template.insert_header("retry-after", secs);
    }
    Mock::given(method("POST"))
        .and(path(at))
        .respond_with(template)
        .mount(&w.control)
        .await;
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    raw: String,
}

fn finding() -> String {
    json!({
        "external_id": "edr-42",
        "kind": "credential_leak",
        "severity": "warning",
        "title": "A key was seen on a paste site",
        "api_key_id": "key-1",
    })
    .to_string()
}

/// Post `body` as `leaf` (none: no client certificate) for `tenant`, with
/// the extra `headers`; `None` when the TLS handshake (or the first
/// exchange after it) failed.
async fn post_as(
    w: &World,
    leaf: Option<&Leaf>,
    tenant: Option<&str>,
    headers: &[(&str, &str)],
    body: http_body_util::combinators::BoxBody<Bytes, std::io::Error>,
) -> Option<Answer> {
    post_at(w, w.addr, leaf, tenant, headers, body).await
}

/// [`post_as`] to the listener at `addr`.
async fn post_at(
    w: &World,
    addr: SocketAddr,
    leaf: Option<&Leaf>,
    tenant: Option<&str>,
    headers: &[(&str, &str)],
    body: http_body_util::combinators::BoxBody<Bytes, std::io::Error>,
) -> Option<Answer> {
    let config =
        mtls_pki::client_config(&w.server_ca, leaf.map(|l| identity(l, &[])), &[b"http/1.1"]);
    let stream = mtls_pki::connect(addr, config).await.ok()?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .ok()?;
    tokio::spawn(connection);
    let mut request = Request::post(FINDINGS_PATH)
        .header("host", "localhost")
        .header("content-type", "application/json");
    if let Some(tenant) = tenant {
        request = request.header("x-tenant-id", tenant);
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = sender
        .send_request(request.body(body).unwrap())
        .await
        .ok()?;
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.ok()?.to_bytes();
    let raw = String::from_utf8_lossy(&bytes).to_string();
    Some(Answer {
        status,
        headers,
        body: serde_json::from_str(&raw).unwrap_or(Value::Null),
        raw,
    })
}

fn full(body: String) -> http_body_util::combinators::BoxBody<Bytes, std::io::Error> {
    Full::new(Bytes::from(body))
        .map_err(|never| match never {})
        .boxed()
}

/// A body sent chunked (no `Content-Length`): `chunks` of `size` bytes.
fn chunked(
    chunks: usize,
    size: usize,
) -> http_body_util::combinators::BoxBody<Bytes, std::io::Error> {
    let frames = (0..chunks)
        .map(move |_| Ok::<_, std::io::Error>(Frame::data(Bytes::from(vec![b'x'; size]))));
    StreamBody::new(futures::stream::iter(frames)).boxed()
}

async fn post(w: &World, leaf: &Leaf, tenant: Option<&str>) -> Answer {
    post_as(w, Some(leaf), tenant, &[], full(finding()))
        .await
        .expect("an answer")
}

fn assert_invalid(answer: &Answer, case: &str) {
    assert_eq!(
        answer.status,
        StatusCode::UNAUTHORIZED,
        "{case}: {}",
        answer.raw
    );
    assert_eq!(
        answer.body["detail"]["code"], "integration_credential_invalid",
        "{case}: {}",
        answer.raw
    );
    assert!(
        answer
            .headers
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("Bearer")),
        "{case}: {:?}",
        answer.headers
    );
}

async fn forwarded(w: &World) -> Vec<wiremock::Request> {
    w.control.received_requests().await.unwrap_or_default()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_verified_partner_finding_is_forwarded_as_the_control_plane_expects(pool: PgPool) {
    let w = world(&pool).await;
    control_answers(&w, 201, ACCEPTED, None).await;
    let leaf = mtls_pki::svid(&w.root, ID);

    // A partner that forges the credential header and an Authorization,
    // and sends headers of its own: none of them is forwarded.
    let answer = post_as(
        &w,
        Some(&leaf),
        Some(T),
        &[
            (CREDENTIAL_HEADER, "ic-int-mtls-idp2"),
            ("authorization", "Bearer brutor_int_forged"),
            ("x-forwarded-client-cert", "Hash=forged"),
            ("x-partner-extra", "never-forwarded"),
        ],
        full(finding()),
    )
    .await
    .expect("an answer");

    // The Control Plane's answer, relayed unchanged (its own internal
    // headers excepted).
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.raw);
    assert_eq!(answer.raw, ACCEPTED);
    assert_eq!(answer.headers["content-type"], "application/json");
    assert!(answer.headers.get("x-control-internal").is_none());

    // What the Control Plane's internal route received.
    let received = forwarded(&w).await;
    assert_eq!(received.len(), 1);
    let request = &received[0];
    assert_eq!(request.method.as_str(), "POST");
    assert_eq!(request.url.path(), FORWARD_PATH);
    let header = |name: &str| -> Vec<String> {
        request
            .headers
            .get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(header("authorization"), vec![format!("Bearer {}", w.key)]);
    assert_eq!(header("x-tenant-id"), vec![T.to_string()]);
    assert_eq!(header(CREDENTIAL_HEADER), vec![CREDENTIAL.to_string()]);
    assert_eq!(header("content-type"), vec!["application/json".to_string()]);
    assert!(header("x-forwarded-client-cert").is_empty());
    assert!(header("x-partner-extra").is_empty());
    // The body, byte for byte.
    assert_eq!(request.body, finding().into_bytes());

    w.shutdown.cancel();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_partner_without_a_trusted_certificate_never_reaches_the_control_plane(pool: PgPool) {
    let w = world(&pool).await;
    control_answers(&w, 201, ACCEPTED, None).await;

    // No client certificate: the mTLS listener's handshake refuses it.
    assert!(
        post_as(&w, None, Some(T), &[], full(finding()))
            .await
            .is_none(),
        "served without a client certificate"
    );
    // A certificate of a root no tenant trusts: refused in the handshake.
    let stranger = Ca::root("stranger root", P256, 30);
    let untrusted = mtls_pki::svid(&stranger, ID);
    assert!(
        post_as(&w, Some(&untrusted), Some(T), &[], full(finding()))
            .await
            .is_none(),
        "served with an untrusted certificate"
    );

    // Past the handshake, every failure before the credential stands is the
    // one 401.
    let leaf = mtls_pki::svid(&w.root, ID);
    let cases: Vec<(&str, Answer)> = vec![
        // The trust domain another tenant trusts, presented to this one.
        (
            "another tenant's trust domain",
            post(
                &w,
                &mtls_pki::svid(&w.root_other, "spiffe://other-tenant.example/sa/x"),
                Some(T),
            )
            .await,
        ),
        ("no X-Tenant-ID", post(&w, &leaf, None).await),
        ("another tenant", post(&w, &leaf, Some(OTHER)).await),
        (
            "an unknown tenant",
            post(&w, &leaf, Some("t-int-mtls-nobody")).await,
        ),
        (
            "no credential",
            post(&w, &mtls_pki::svid(&w.root, ID_UNKNOWN), Some(T)).await,
        ),
        (
            "a revoked credential",
            post(&w, &mtls_pki::svid(&w.root, ID_REVOKED), Some(T)).await,
        ),
        (
            "an expired credential",
            post(&w, &mtls_pki::svid(&w.root, ID_EXPIRED), Some(T)).await,
        ),
        (
            "a credential of another identity provider",
            post(&w, &mtls_pki::svid(&w.root, ID_OTHER_IDP), Some(T)).await,
        ),
    ];
    let first = cases[0].1.raw.clone();
    for (case, answer) in &cases {
        assert_invalid(answer, case);
        // One answer, whatever failed: no oracle.
        assert_eq!(answer.raw, first, "{case}");
    }
    assert!(
        forwarded(&w).await.is_empty(),
        "a refused finding was forwarded"
    );

    w.shutdown.cancel();
}

/// What a partner puts in its body: never in a notice.
const PARTNER_TEXT: &str = "partner-text-never-noticed <script>";

/// The stand-in Control Plane's answer to a notice it counted.
const COUNTED: &str =
    r#"{"detail":{"code":"payload_too_large","message":"A finding is at most 65536 bytes."}}"#;

/// A finding padded with the partner's text to `size` bytes.
fn oversize(size: usize) -> String {
    let mut body = finding();
    body.pop();
    body.push_str(",\"evidence\":{\"pad\":\"");
    while body.len() + 3 < size {
        body.push_str(PARTNER_TEXT);
    }
    body.truncate(size - 3);
    body.push_str("\"}}");
    body
}

/// A body sent chunked: the partner's text, `chunks` of `size` bytes.
fn chunked_text(
    chunks: usize,
    size: usize,
) -> http_body_util::combinators::BoxBody<Bytes, std::io::Error> {
    let chunk = PARTNER_TEXT.repeat(size / PARTNER_TEXT.len() + 1)[..size].to_string();
    let frames =
        (0..chunks).map(move |_| Ok::<_, std::io::Error>(Frame::data(Bytes::from(chunk.clone()))));
    StreamBody::new(futures::stream::iter(frames)).boxed()
}

/// The notices the stand-in Control Plane received, and the headers of each.
async fn notices(w: &World) -> Vec<wiremock::Request> {
    forwarded(w)
        .await
        .into_iter()
        .filter(|r| r.url.path() == NOTICE_PATH)
        .collect()
}

fn assert_notice(request: &wiremock::Request, w: &World, declared: Option<u64>, case: &str) {
    let header = |name: &str| -> Vec<String> {
        request
            .headers
            .get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(request.method.as_str(), "POST", "{case}");
    assert_eq!(
        header("authorization"),
        vec![format!("Bearer {}", w.key)],
        "{case}"
    );
    assert_eq!(header("x-tenant-id"), vec![T.to_string()], "{case}");
    assert_eq!(
        header(CREDENTIAL_HEADER),
        vec![CREDENTIAL.to_string()],
        "{case}"
    );
    assert_eq!(
        header("content-type"),
        vec!["application/json".to_string()],
        "{case}"
    );
    for forged in ["x-forwarded-client-cert", "x-partner-extra"] {
        assert!(header(forged).is_empty(), "{case}: {forged}");
    }
    let text = String::from_utf8(request.body.clone()).expect("a notice is text");
    assert!(!text.contains("partner-text"), "{case}: {text}");
    assert!(!text.contains("script"), "{case}: {text}");
    let notice: Value = serde_json::from_str(&text).expect("a notice is JSON");
    let mut members: Vec<&str> = notice
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        ["cap_bytes", "declared_bytes", "observed_bytes", "refused"],
        "{case}: {text}"
    );
    assert_eq!(notice["refused"], "too_large", "{case}");
    assert_eq!(notice["cap_bytes"], BODY_CAP_BYTES, "{case}");
    match declared {
        Some(n) => {
            assert_eq!(notice["declared_bytes"], n, "{case}: {text}");
            assert!(notice["observed_bytes"].is_null(), "{case}: {text}");
        }
        None => {
            assert!(notice["declared_bytes"].is_null(), "{case}: {text}");
            let observed = notice["observed_bytes"].as_u64().expect("observed");
            assert!(observed > BODY_CAP_BYTES as u64, "{case}: {text}");
            assert!(observed <= 17 * 4096, "{case}: {text}");
        }
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_body_over_64_kib_is_refused_and_only_its_notice_reaches_the_control_plane(pool: PgPool) {
    let w = world(&pool).await;
    control_answers(&w, 201, ACCEPTED, None).await;
    mount(&w, NOTICE_PATH, 413, COUNTED, None).await;
    let leaf = mtls_pki::svid(&w.root, ID);
    let forged = [
        (CREDENTIAL_HEADER, "ic-int-mtls-idp2"),
        ("authorization", "Bearer brutor_int_forged"),
        ("x-forwarded-client-cert", "Hash=forged"),
        ("x-partner-extra", "never-forwarded"),
    ];

    // Declared over the cap: refused before it is read; the notice names
    // the declared size and the Control Plane's answer is relayed.
    let declared = post_as(
        &w,
        Some(&leaf),
        Some(T),
        &forged,
        full(oversize(BODY_CAP_BYTES + 1)),
    )
    .await
    .expect("an answer");
    assert_eq!(
        declared.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        declared.raw
    );
    assert_eq!(declared.raw, COUNTED);
    let received = notices(&w).await;
    assert_eq!(received.len(), 1);
    assert_notice(
        &received[0],
        &w,
        Some(BODY_CAP_BYTES as u64 + 1),
        "declared",
    );

    // Chunked, no length declared: the capped read refuses it; the notice
    // names what was read when it passed the cap.
    let streamed = post_as(&w, Some(&leaf), Some(T), &forged, chunked_text(17, 4096))
        .await
        .expect("an answer");
    assert_eq!(
        streamed.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        streamed.raw
    );
    let received = notices(&w).await;
    assert_eq!(received.len(), 2);
    assert_notice(&received[1], &w, None, "chunked");

    // Neither body was forwarded.
    assert!(
        forwarded(&w)
            .await
            .iter()
            .all(|r| r.url.path() == NOTICE_PATH)
    );

    // At the cap exactly: forwarded, no notice.
    let at_cap = post_as(&w, Some(&leaf), Some(T), &[], chunked(16, 4096))
        .await
        .expect("an answer");
    assert_eq!(at_cap.status, StatusCode::CREATED, "{}", at_cap.raw);
    let received = forwarded(&w).await;
    assert_eq!(received.len(), 3);
    assert_eq!(received[2].url.path(), FORWARD_PATH);
    assert_eq!(received[2].body.len(), BODY_CAP_BYTES);

    // A partner without a credential is refused before any notice.
    let unknown = mtls_pki::svid(&w.root, ID_UNKNOWN);
    let answer = post_as(
        &w,
        Some(&unknown),
        Some(T),
        &[],
        full(oversize(BODY_CAP_BYTES + 1)),
    )
    .await
    .expect("an answer");
    assert_invalid(&answer, "unknown credential, oversize");
    assert_eq!(forwarded(&w).await.len(), 3);

    w.shutdown.cancel();
}

/// The notice's answer is what the public route answers an oversize body:
/// the Control Plane's refusal of the credential (401, 403) or its rate
/// limit (429) is relayed; anything else is the gateway's own 413, and the
/// body is refused whatever the Control Plane does.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_answer_to_a_notice_is_relayed_as_the_public_route_answers(pool: PgPool) {
    let w = world(&pool).await;
    let leaf = mtls_pki::svid(&w.root, ID);
    let send = || async {
        post_as(
            &w,
            Some(&leaf),
            Some(T),
            &[],
            full(oversize(BODY_CAP_BYTES + 1)),
        )
        .await
        .expect("an answer")
    };

    let limited = r#"{"detail":{"code":"integration_rate_limited","message":"m","limit":"burst"}}"#;
    let suspended = r#"{"detail":{"code":"integration_credential_suspended","message":"m"}}"#;
    let invalid = r#"{"detail":{"code":"integration_credential_invalid","message":"m"}}"#;
    for (status, body, retry_after) in [
        (429, limited, Some("17")),
        (403, suspended, None),
        (401, invalid, None),
        (413, COUNTED, None),
    ] {
        w.control.reset().await;
        mount(&w, NOTICE_PATH, status, body, retry_after).await;
        let answer = send().await;
        assert_eq!(answer.status.as_u16(), status, "{}", answer.raw);
        assert_eq!(answer.raw, body);
        if let Some(secs) = retry_after {
            assert_eq!(answer.headers["retry-after"], secs);
        }
    }

    // Not an answer of the notice route: the gateway's own 413, never the
    // Control Plane's text.
    for (status, body) in [
        (201, ACCEPTED),
        (
            422,
            r#"{"detail":{"code":"integration_refusal_notice_invalid","message":"m"}}"#,
        ),
        (
            401,
            r#"{"detail":"The platform service key is required for this route."}"#,
        ),
        (500, r#"{"detail":"internal"}"#),
        (503, r#"{"detail":"down"}"#),
    ] {
        w.control.reset().await;
        mount(&w, NOTICE_PATH, status, body, None).await;
        let answer = send().await;
        assert_eq!(
            answer.status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "{status}: {}",
            answer.raw
        );
        assert_eq!(answer.body["detail"]["code"], "payload_too_large");
        assert_ne!(answer.raw, body, "{status}");
        assert!(!answer.raw.contains("service key"), "{}", answer.raw);
    }

    // A route that is not there.
    w.control.reset().await;
    let answer = send().await;
    assert_eq!(
        answer.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        answer.raw
    );

    // No Control Plane at all: still 413 (the body is refused), never 503.
    let gone = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gone_url = format!("http://{}", gone.local_addr().unwrap());
    drop(gone);
    let mut state = common::new_state(pool.clone());
    state.pop = w.state.pop.clone();
    state.integration_forward = forward_to(Some(&gone_url), &w.key);
    let app = brutor_gateway_core::app::mtls_router(Arc::new(state)).unwrap();
    let (addr, shutdown) = serve_again(&w, app).await;
    let answer = post_at(
        &w,
        addr,
        Some(&leaf),
        Some(T),
        &[],
        full(oversize(BODY_CAP_BYTES + 1)),
    )
    .await
    .expect("an answer");
    assert_eq!(
        answer.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        answer.raw
    );
    assert!(!answer.raw.contains(&gone_url), "{}", answer.raw);
    shutdown.cancel();

    w.shutdown.cancel();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_control_planes_answer_is_relayed_unless_it_refuses_the_gateway(pool: PgPool) {
    let w = world(&pool).await;
    let leaf = mtls_pki::svid(&w.root, ID);

    // A rate limit: status, body and Retry-After relayed.
    let limited = r#"{"detail":{"code":"integration_rate_limited","message":"m","limit":"burst"}}"#;
    control_answers(&w, 429, limited, Some("17")).await;
    let answer = post(&w, &leaf, Some(T)).await;
    assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(answer.raw, limited);
    assert_eq!(answer.headers["retry-after"], "17");

    // The Control Plane's own refusal of the credential: relayed.
    let refused = r#"{"detail":{"code":"integration_credential_suspended","message":"m"}}"#;
    control_answers(&w, 403, refused, None).await;
    let answer = post(&w, &leaf, Some(T)).await;
    assert_eq!(
        (answer.status, answer.raw.as_str()),
        (StatusCode::FORBIDDEN, refused)
    );
    let invalid = r#"{"detail":{"code":"integration_credential_invalid","message":"m"}}"#;
    control_answers(&w, 401, invalid, None).await;
    let answer = post(&w, &leaf, Some(T)).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        answer.body["detail"]["code"],
        "integration_credential_invalid"
    );

    // The Control Plane refuses the gateway's key: the partner is told the
    // finding was not delivered, nothing about the key.
    control_answers(
        &w,
        401,
        r#"{"detail":"The platform service key is required for this route."}"#,
        None,
    )
    .await;
    let answer = post(&w, &leaf, Some(T)).await;
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        answer.raw
    );
    assert_eq!(
        answer.body["detail"]["code"],
        "integration_mtls_unavailable"
    );
    assert!(!answer.raw.contains("service key"), "{}", answer.raw);
    assert_eq!(answer.headers["retry-after"], "30");

    // A URL that does not lead to the route: the same.
    w.control.reset().await;
    let answer = post(&w, &leaf, Some(T)).await;
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        answer.raw
    );

    w.shutdown.cancel();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn no_control_plane_is_an_answer_not_an_accept(pool: PgPool) {
    let w = world(&pool).await;
    let leaf = mtls_pki::svid(&w.root, ID);

    // The Control Plane is not there: 503 with Retry-After, never 2xx.
    let gone = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gone_url = format!("http://{}", gone.local_addr().unwrap());
    drop(gone);
    let mut state = common::new_state(pool.clone());
    state.pop = w.state.pop.clone();
    state.integration_forward = forward_to(Some(&gone_url), &w.key);
    let app = brutor_gateway_core::app::mtls_router(Arc::new(state)).unwrap();
    let (addr, shutdown) = serve_again(&w, app).await;
    let answer = post_to(&w, addr, &leaf).await;
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        answer.raw
    );
    assert_eq!(
        answer.body["detail"]["code"],
        "integration_mtls_unavailable"
    );
    assert_eq!(answer.headers["retry-after"], "30");
    assert!(!answer.raw.contains(&gone_url), "{}", answer.raw);
    shutdown.cancel();

    // No forward configured: 503, the variable named.
    let mut state = common::new_state(pool.clone());
    state.pop = w.state.pop.clone();
    state.integration_forward = forward_to(None, &w.key);
    let app = brutor_gateway_core::app::mtls_router(Arc::new(state)).unwrap();
    let (addr, shutdown) = serve_again(&w, app).await;
    let answer = post_to(&w, addr, &leaf).await;
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        answer.raw
    );
    assert_eq!(
        answer.body["detail"]["code"],
        "integration_mtls_unavailable"
    );
    assert!(
        answer.raw.contains("BRUTOR_CONTROL_PLANE_INTERNAL_URL"),
        "{}",
        answer.raw
    );
    shutdown.cancel();

    w.shutdown.cancel();
}

/// The mTLS application served in process, with no TLS connection at all
/// (as on a listener that is not the mTLS one): no certificate, so the one
/// 401, and nothing forwarded.
#[sqlx::test(migrations = "./tests/migrations")]
async fn without_the_mtls_connection_the_route_refuses(pool: PgPool) {
    use tower::ServiceExt;
    let w = world(&pool).await;
    control_answers(&w, 201, ACCEPTED, None).await;
    let app = brutor_gateway_core::app::mtls_router(w.state.clone()).unwrap();
    let request = axum::http::Request::post(FINDINGS_PATH)
        .header("content-type", "application/json")
        .header("x-tenant-id", T)
        .header(CREDENTIAL_HEADER, CREDENTIAL)
        .header("x-forwarded-client-cert", "Hash=forged")
        .body(axum::body::Body::from(finding()))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["detail"]["code"], "integration_credential_invalid");
    assert!(forwarded(&w).await.is_empty());
    w.shutdown.cancel();
}

/// A credential lookup is kept 30 s and dropped by the change notification:
/// revoked, it is still found until the notification (the Control Plane,
/// which re-checks the credential, refuses it meanwhile); after it, the
/// gateway refuses it itself.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_credential_change_notification_drops_the_lookup(pool: PgPool) {
    let w = world(&pool).await;
    control_answers(&w, 201, ACCEPTED, None).await;
    let leaf = mtls_pki::svid(&w.root, ID);
    assert_eq!(post(&w, &leaf, Some(T)).await.status, StatusCode::CREATED);

    sqlx::query(
        "UPDATE integration_credentials SET revoked_at = clock_timestamp(), revoked_by = 'admin' \
          WHERE id = $1",
    )
    .bind(CREDENTIAL)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(post(&w, &leaf, Some(T)).await.status, StatusCode::CREATED);
    assert_eq!(forwarded(&w).await.len(), 2);

    // The notification's handler, as the listener runs it.
    let registry =
        brutor_gateway_core::services::cache::invalidation::InvalidationRegistry::builtin();
    let handlers: Vec<_> = registry.handlers_for("integration_credential").collect();
    assert_eq!(handlers.len(), 1);
    w.state.integration_forward.forget_tenant(T);

    assert_invalid(
        &post(&w, &leaf, Some(T)).await,
        "revoked, after the notification",
    );
    assert_eq!(forwarded(&w).await.len(), 2);
    w.shutdown.cancel();
}

/// The forward is what the Control Plane's internal route reads: its path
/// and its credential header, as the Control Plane's sources name them.
#[test]
fn the_forward_is_what_the_control_plane_reads() {
    let Some(control) = common::control_plane_root() else {
        eprintln!("SKIPPED: the Control Plane's tree is not here");
        return;
    };
    let principal =
        std::fs::read_to_string(control.join("app/services/integrations/principal.py")).unwrap();
    assert!(
        principal.contains("FORWARDED_CREDENTIAL_HEADER = \"X-Brutor-Integration-Credential\""),
        "the Control Plane reads another credential header"
    );
    assert!(CREDENTIAL_HEADER.eq_ignore_ascii_case("X-Brutor-Integration-Credential"));
    let internal =
        std::fs::read_to_string(control.join("app/api/v1/endpoints/integrations/internal.py"))
            .unwrap();
    assert!(
        internal.contains("prefix=\"/internal/integrations\"")
            && internal.contains("\"/findings\""),
        "the Control Plane's internal route is elsewhere"
    );
    assert_eq!(FORWARD_PATH, "/v1/internal/integrations/findings");
    // The refusal notice: its route and its members, as the Control Plane
    // reads them.
    assert!(
        internal.contains("\"/findings/refused\""),
        "the Control Plane's notice route is elsewhere"
    );
    assert_eq!(NOTICE_PATH, "/v1/internal/integrations/findings/refused");
    let findings =
        std::fs::read_to_string(control.join("app/services/external_findings.py")).unwrap();
    assert!(
        findings.contains(&format!(
            "BODY_CAP_BYTES = {} * 1024",
            BODY_CAP_BYTES / 1024
        )),
        "the Control Plane caps a finding elsewhere"
    );
    assert!(
        findings.contains(
            "NOTICE_MEMBERS = (\"refused\", \"cap_bytes\", \"declared_bytes\", \"observed_bytes\")"
        ) && findings.contains("NOTICE_TOO_LARGE = \"too_large\""),
        "the Control Plane reads another notice"
    );
    let notice: Value = serde_json::from_slice(
        &brutor_gateway_core::services::integration_forward::TooLargeNotice::declared(
            BODY_CAP_BYTES as u64 + 1,
        )
        .body(),
    )
    .unwrap();
    let mut members: Vec<&str> = notice
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        ["cap_bytes", "declared_bytes", "observed_bytes", "refused"]
    );
    assert_eq!(notice["refused"], "too_large");
}

/// Serve `app` on another mTLS listener with the same TLS as the world's.
async fn serve_again(w: &World, app: axum::Router) -> (SocketAddr, CancellationToken) {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    tokio::spawn(
        TlsListener::new(tcp, w.tls.clone(), HandshakeLimits::DEFAULT).serve(app, shutdown.clone()),
    );
    (addr, shutdown)
}

async fn post_to(w: &World, addr: SocketAddr, leaf: &Leaf) -> Answer {
    post_at(w, addr, Some(leaf), Some(T), &[], full(finding()))
        .await
        .expect("an answer")
}
