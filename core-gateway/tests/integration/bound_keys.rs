// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

// Network-bound API keys: refused outside their networks, the level they reach.

//! An API key with `allowed_cidrs` is usable only from inside them, in every
//! lifecycle stage: from outside, or from a client whose address is unknown,
//! it is refused at authentication with 403 `API_KEY_NETWORK_NOT_ALLOWED`
//! and one refused row. From inside, with an expiry, it reaches `bound_key`;
//! without one, `key`. A stored list the core cannot read refuses the key
//! from everywhere. The key's last client address and its network are
//! written with its usage counts.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode};
use brutor_gateway_core::models::auth::{AuthContext, CredentialAssurance};
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::auth::{AuthError, authenticate_request};
use brutor_gateway_core::services::refused_agent_credential as refused;
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;

use crate::common;

const T: &str = "tenant-bound-keys";
const RG: &str = "rg-bound-keys";

fn bearer(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    headers
}

/// Seed a key of [`RG`] with `cidrs` (stored as given) and an expiry in
/// `days` (`None`: never). Returns `(raw key, key id)`.
pub(crate) async fn seed_bound_key(
    pool: &PgPool,
    tenant: &str,
    group: &str,
    cidrs: Option<serde_json::Value>,
    days: Option<i64>,
) -> (String, String) {
    let raw = common::seed_shared_group_api_key(pool, tenant, group, "bound").await;
    let id: String = sqlx::query_scalar(
        "UPDATE api_keys SET allowed_cidrs = $2, \
                expires_at = CASE WHEN $3::bigint IS NULL THEN NULL \
                                  ELSE now() + make_interval(days => $3::int) END \
          WHERE key_hash = encode(sha256(convert_to($1, 'UTF8')), 'hex') RETURNING id",
    )
    .bind(&raw)
    .bind(cidrs.map(sqlx::types::Json))
    .bind(days)
    .fetch_one(pool)
    .await
    .expect("bind the key");
    (raw, id)
}

async fn authenticate(
    state: &SharedState,
    raw: &str,
    client_ip: Option<&str>,
) -> Result<AuthContext, AuthError> {
    authenticate_request(
        &bearer(raw),
        T,
        &state.db,
        &state.credential_verifiers,
        &crate::common::caller(client_ip.map(str::to_owned)),
        true,
    )
    .await
}

async fn world(pool: &PgPool) -> SharedState {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::build_test_state(pool.clone())
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bound_key_inside_its_networks_with_an_expiry_is_bound_key(pool: PgPool) {
    let state = world(&pool).await;
    let cidrs = serde_json::json!(["10.1.2.0/24", "2001:db8::/48"]);
    let (raw, _) = seed_bound_key(&pool, T, RG, Some(cidrs.clone()), Some(30)).await;
    for ip in ["10.1.2.7", "::ffff:10.1.2.7", "2001:db8::9"] {
        let auth = authenticate(&state, &raw, Some(ip)).await.expect(ip);
        assert_eq!(
            auth.credential_assurance,
            Some(CredentialAssurance::BoundKey),
            "{ip}"
        );
        assert!(auth.credential_detail.key_binding.is_some(), "{ip}");
    }
    // No expiry: inside its networks, but only `key`.
    let (forever, _) = seed_bound_key(&pool, T, RG, Some(cidrs), None).await;
    let auth = authenticate(&state, &forever, Some("10.1.2.7"))
        .await
        .unwrap();
    assert_eq!(auth.credential_assurance, Some(CredentialAssurance::Key));
    // An unbound key is `key`, from anywhere and from nowhere.
    let (plain, _) = seed_bound_key(&pool, T, RG, None, Some(30)).await;
    for ip in [Some("203.0.113.9"), None] {
        let auth = authenticate(&state, &plain, ip).await.unwrap();
        assert_eq!(auth.credential_assurance, Some(CredentialAssurance::Key));
        assert!(auth.credential_detail.key_binding.is_none());
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bound_key_outside_its_networks_or_from_no_address_is_refused(pool: PgPool) {
    let state = world(&pool).await;
    let (raw, _) = seed_bound_key(
        &pool,
        T,
        RG,
        Some(serde_json::json!(["10.1.2.0/24"])),
        Some(30),
    )
    .await;
    for ip in [
        Some("10.1.3.7"),
        Some("2001:db8::1"),
        Some("not-an-address"),
        None,
    ] {
        match authenticate(&state, &raw, ip).await {
            Err(e @ AuthError::KeyNetworkNotAllowed(_)) => {
                assert_eq!(e.status_code(), StatusCode::FORBIDDEN);
                assert_eq!(
                    e.to_string(),
                    "API_KEY_NETWORK_NOT_ALLOWED: API key 'bound' may be used only from its \
                     allowed networks"
                );
            }
            other => panic!("{ip:?}: expected the network refusal, got {other:?}"),
        }
    }
}

/// A stored list the core cannot read (a writer bug) refuses the key from
/// every network: never read as "not bound".
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_list_the_core_cannot_read_refuses_the_key_everywhere(pool: PgPool) {
    let state = world(&pool).await;
    for stored in [
        serde_json::json!(["office"]),
        serde_json::json!(["10.1.2.0/24", 7]),
        serde_json::json!("10.1.2.0/24"),
        serde_json::json!([]),
    ] {
        // Written past the CHECK on purpose: the core must not trust it.
        sqlx::query("ALTER TABLE api_keys DROP CONSTRAINT IF EXISTS ck_api_keys_allowed_cidrs")
            .execute(&pool)
            .await
            .unwrap();
        let (raw, _) = seed_bound_key(&pool, T, RG, Some(stored.clone()), Some(30)).await;
        for ip in ["10.1.2.7", "203.0.113.9"] {
            assert!(
                matches!(
                    authenticate(&state, &raw, Some(ip)).await,
                    Err(AuthError::KeyNetworkNotAllowed(_))
                ),
                "{stored} from {ip}"
            );
        }
    }
}

fn request_from(peer: &str, raw: &str) -> Request<Body> {
    let mut req = Request::builder()
        .method("GET")
        .uri("/v1/proxy/llm/models")
        .header("X-Tenant-ID", T)
        .header("authorization", format!("Bearer {raw}"))
        .body(Body::empty())
        .unwrap();
    let peer: SocketAddr = format!("{peer}:55555").parse().unwrap();
    req.extensions_mut().insert(ConnectInfo(peer));
    req
}

type RefusedRow = (
    i32,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// Over HTTP: the 403 names the code, and the refusal is one row on the
/// route's surface (`credential_network`, the key's group, the presented
/// level `key`, outcome `refused`), however the request authenticates.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_refusal_is_a_403_and_one_refused_row(pool: PgPool) {
    let state = world(&pool).await;
    let (raw, key_id) = seed_bound_key(
        &pool,
        T,
        RG,
        Some(serde_json::json!(["10.1.2.0/24"])),
        Some(30),
    )
    .await;

    let inside = common::build_llm_app(state.clone())
        .oneshot(request_from("10.1.2.7", &raw))
        .await
        .unwrap();
    assert_eq!(inside.status(), StatusCode::OK);

    let outside = common::build_llm_app(state.clone())
        .oneshot(request_from("198.51.100.4", &raw))
        .await
        .unwrap();
    assert_eq!(outside.status(), StatusCode::FORBIDDEN);
    let body = outside.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("API_KEY_NETWORK_NOT_ALLOWED"), "{text}");

    refused::flush_due(&state, Instant::now(), Duration::ZERO).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    let rows: Vec<RefusedRow> = loop {
        let rows: Vec<RefusedRow> = sqlx::query_as(
            "SELECT http_status_code, error_type, credential_kind, credential_assurance, \
                    credential_policy_outcome, resource_group_id, api_key_id, client_ip \
               FROM proxy_logs WHERE tenant_id = $1 AND error_type = 'credential_network'",
        )
        .bind(T)
        .fetch_all(&pool)
        .await
        .unwrap();
        if !rows.is_empty() || Instant::now() > deadline {
            break rows;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(rows.len(), 1, "one refused row");
    let (status, error_type, kind, level, outcome, group, key, ip) = &rows[0];
    assert_eq!(*status, 403);
    assert_eq!(error_type.as_deref(), Some("credential_network"));
    assert_eq!(kind.as_deref(), Some("api_key"));
    assert_eq!(level.as_deref(), Some("key"));
    assert_eq!(outcome.as_deref(), Some("refused"));
    assert_eq!(group.as_deref(), Some(RG));
    assert_eq!(key.as_deref(), Some(key_id.as_str()));
    assert_eq!(ip.as_deref(), Some("198.51.100.4"));
}

/// The client address of the key's last use, and its network, are written
/// with the usage counts.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_last_client_address_and_network_are_recorded(pool: PgPool) {
    let state = world(&pool).await;
    let (raw, key_id) = seed_bound_key(&pool, T, RG, None, Some(30)).await;
    authenticate(&state, &raw, Some("203.0.113.77"))
        .await
        .unwrap();
    authenticate(&state, &raw, Some("2001:db8:1:2::7"))
        .await
        .unwrap();
    brutor_gateway_core::services::api_key_usage::flush_once(&pool)
        .await
        .unwrap();
    let (ip, network): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT last_used_ip, last_used_network FROM api_keys WHERE id = $1")
            .bind(&key_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(ip.as_deref(), Some("2001:db8:1:2::7"));
    assert_eq!(network.as_deref(), Some("2001:db8:1::/48"));

    // A use whose address is unknown keeps what was recorded.
    authenticate(&state, &raw, None).await.unwrap();
    brutor_gateway_core::services::api_key_usage::flush_once(&pool)
        .await
        .unwrap();
    let ip: Option<String> = sqlx::query_scalar("SELECT last_used_ip FROM api_keys WHERE id = $1")
        .bind(&key_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(ip.as_deref(), Some("2001:db8:1:2::7"));
}
