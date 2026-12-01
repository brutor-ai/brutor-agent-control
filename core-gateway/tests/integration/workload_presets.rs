// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

// Workload issuer presets: what the core holds a token to, per kind.

//! An identity provider authenticates workloads only when it is a workload
//! issuer (`workload_kind` set). Per kind: an `entra` token is accepted only
//! by the token exchange (on a governed route it is 401 with that said); a
//! `spiffe` token's subject is a SPIFFE ID with a path in the IdP's trust
//! domain; every token lives no longer than the kind's ceiling or the IdP's
//! own `max_token_lifetime_s`. An agent that pins claims is authenticated
//! only by a token that carries them exactly; one that does not is refused
//! as a token of no agent, and the refusal is recorded.

use std::time::{Duration, Instant};

use axum::http::{HeaderMap, StatusCode};
use brutor_gateway_core::services::auth::{AuthError, authenticate_request};
use brutor_gateway_core::services::refused_agent_credential as refused;
use brutor_gateway_core::services::workload_identity::{
    Purpose, SubjectVerdict, resolve_agent_from_token, verify_subject_token,
};
use sqlx::PgPool;

use super::workload_identity::{WL_AUDIENCE, mint_claims, mock_jwks, seed_agent_with_idp};
use crate::common;

const T: &str = "tenant-wl-presets";
const RG: &str = "rg-wl-presets";

struct Idp {
    id: &'static str,
    issuer: String,
    kid: String,
    _jwks: wiremock::MockServer,
}

/// A workload issuer of `kind` (or none), with its trust domain and
/// lifetime ceiling.
async fn idp(
    pool: &PgPool,
    id: &'static str,
    kind: Option<&str>,
    trust_domain: Option<&str>,
    max_lifetime: Option<i32>,
) -> Idp {
    let kid = format!("kid-{id}");
    let jwks = mock_jwks(&kid).await;
    let issuer = format!("https://{id}.example/");
    sqlx::query(
        "INSERT INTO idp_servers \
         (id, tenant_id, name, issuer, type, jwks_uri, supports_pkce, supports_refresh_tokens, \
          supports_client_credentials, token_endpoint_auth_methods, scopes_supported, \
          response_types_supported, grant_types_supported, discovery_cache_ttl, enabled, verified, \
          workload_audiences, created_at, updated_at, protocol, workload_kind, \
          spiffe_trust_domain, max_token_lifetime_s) \
         VALUES ($1, $2, $1, $3, 'oidc', $4, false, false, false, '[]'::json, '[]'::json, \
                 '[]'::json, '[]'::json, 3600, true, true, $5, now(), now(), 'oidc', $6, $7, $8)",
    )
    .bind(id)
    .bind(T)
    .bind(&issuer)
    .bind(format!("{}/jwks", jwks.uri()))
    .bind(sqlx::types::Json(serde_json::json!([WL_AUDIENCE])))
    .bind(kind)
    .bind(trust_domain)
    .bind(max_lifetime)
    .execute(pool)
    .await
    .expect("seed the issuer");
    Idp {
        id,
        issuer,
        kid,
        _jwks: jwks,
    }
}

async fn agent(pool: &PgPool, id: &str, idp: &Idp, sub: &str, pinned: Option<serde_json::Value>) {
    seed_agent_with_idp(pool, id, T, idp.id, sub).await;
    sqlx::query("UPDATE agent_identities SET required_claims = $2 WHERE id = $1")
        .bind(id)
        .bind(pinned.map(sqlx::types::Json))
        .execute(pool)
        .await
        .expect("pin claims");
    sqlx::query(
        "INSERT INTO resource_group_agent_members (tenant_id, agent_id, group_id, joined_at) \
         VALUES ($1, $2, $3, clock_timestamp())",
    )
    .bind(T)
    .bind(id)
    .bind(RG)
    .execute(pool)
    .await
    .expect("membership");
}

/// A token of `idp` for `sub` living `lifetime` seconds, with `extra` claims.
fn token(idp: &Idp, sub: &str, lifetime: i64, extra: serde_json::Value) -> String {
    let iat = common::db_now().unix_seconds();
    let mut claims = serde_json::json!({
        "iss": idp.issuer, "sub": sub, "aud": WL_AUDIENCE, "iat": iat, "exp": iat + lifetime,
    });
    if let serde_json::Value::Object(extra) = extra {
        claims.as_object_mut().unwrap().extend(extra);
    }
    mint_claims(&idp.kid, claims)
}

async fn world(pool: &PgPool) {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
}

async fn resolves(pool: &PgPool, token: &str) -> bool {
    resolve_agent_from_token(
        pool,
        &brutor_gateway_core::mtls::TrustBundles::new(),
        T,
        token,
    )
    .await
    .expect("no db error")
    .is_some()
}

async fn authenticate(pool: &PgPool, token: &str) -> Result<(), AuthError> {
    let state = common::build_test_state(pool.clone());
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    authenticate_request(
        &headers,
        T,
        &state.db,
        &state.credential_verifiers,
        &crate::common::caller(None),
        true,
    )
    .await
    .map(|_| ())
}

/// An identity provider without a workload kind (an MCP OAuth issuer, say)
/// authenticates no workload, whatever its audiences.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_issuer_without_a_workload_kind_authenticates_nothing(pool: PgPool) {
    world(&pool).await;
    let none = idp(&pool, "idp-none", None, None, None).await;
    agent(&pool, "agent-none", &none, "svc", None).await;
    assert!(!resolves(&pool, &token(&none, "svc", 600, serde_json::json!({}))).await);
    let unknown = idp(&pool, "idp-unknown-kind", Some("generic_oidc"), None, None).await;
    agent(&pool, "agent-unknown", &unknown, "svc", None).await;
    assert!(resolves(&pool, &token(&unknown, "svc", 600, serde_json::json!({}))).await);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_entra_token_is_for_the_token_exchange_only(pool: PgPool) {
    world(&pool).await;
    let entra = idp(&pool, "idp-entra", Some("entra"), None, Some(86_400)).await;
    agent(&pool, "agent-entra", &entra, "mi-object-id", None).await;
    let short = token(&entra, "mi-object-id", 3600, serde_json::json!({}));
    assert!(!resolves(&pool, &short).await, "never on a governed route");
    match authenticate(&pool, &short).await {
        Err(e @ AuthError::InvalidJwt(_)) => {
            assert_eq!(e.status_code(), StatusCode::UNAUTHORIZED);
            assert!(
                e.to_string()
                    .contains("accepted only by the token exchange"),
                "{e}"
            );
        }
        other => panic!("expected 401, got {other:?}"),
    }
    // At the exchange: verified, with the day-long ceiling.
    let day = token(&entra, "mi-object-id", 86_400, serde_json::json!({}));
    for t in [&short, &day] {
        assert!(matches!(
            verify_subject_token(
                &pool,
                &brutor_gateway_core::mtls::TrustBundles::new(),
                T,
                t,
                Purpose::Exchange
            )
            .await,
            SubjectVerdict::Agent { .. }
        ));
    }
    let longer = token(&entra, "mi-object-id", 86_401, serde_json::json!({}));
    assert!(matches!(
        verify_subject_token(
            &pool,
            &brutor_gateway_core::mtls::TrustBundles::new(),
            T,
            &longer,
            Purpose::Exchange
        )
        .await,
        SubjectVerdict::NotVerifiable
    ));
}

/// The IdP's own ceiling lowers the kind's, never raises it.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_issuers_lifetime_ceiling_applies(pool: PgPool) {
    world(&pool).await;
    let k8s = idp(&pool, "idp-k8s", Some("kubernetes"), None, Some(600)).await;
    agent(
        &pool,
        "agent-k8s",
        &k8s,
        "system:serviceaccount:loans:screener",
        None,
    )
    .await;
    let sub = "system:serviceaccount:loans:screener";
    assert!(resolves(&pool, &token(&k8s, sub, 600, serde_json::json!({}))).await);
    assert!(!resolves(&pool, &token(&k8s, sub, 601, serde_json::json!({}))).await);
    let generic = idp(&pool, "idp-generic", Some("generic_oidc"), None, None).await;
    agent(&pool, "agent-generic", &generic, "svc", None).await;
    assert!(resolves(&pool, &token(&generic, "svc", 3600, serde_json::json!({}))).await);
    assert!(!resolves(&pool, &token(&generic, "svc", 3601, serde_json::json!({}))).await);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_spiffe_subject_has_a_path_in_the_issuers_trust_domain(pool: PgPool) {
    world(&pool).await;
    let spire = idp(
        &pool,
        "idp-spire",
        Some("spiffe"),
        Some("acme.com"),
        Some(900),
    )
    .await;
    for (n, sub) in [
        ("ok", "spiffe://acme.com/ns/loans/sa/screener"),
        ("other-domain", "spiffe://other.com/ns/loans/sa/screener"),
        ("no-path", "spiffe://acme.com"),
        ("not-spiffe", "acme.com/ns/loans"),
        ("upper", "spiffe://Acme.com/ns/loans"),
    ] {
        agent(&pool, &format!("agent-spire-{n}"), &spire, sub, None).await;
    }
    let ok = |sub: &str| token(&spire, sub, 900, serde_json::json!({}));
    assert!(resolves(&pool, &ok("spiffe://acme.com/ns/loans/sa/screener")).await);
    for sub in [
        "spiffe://other.com/ns/loans/sa/screener",
        "spiffe://acme.com",
        "acme.com/ns/loans",
        "spiffe://Acme.com/ns/loans",
    ] {
        assert!(!resolves(&pool, &ok(sub)).await, "{sub}");
    }
    // The SPIFFE preset's own ceiling: 900 s.
    assert!(
        !resolves(
            &pool,
            &token(
                &spire,
                "spiffe://acme.com/ns/loans/sa/screener",
                901,
                serde_json::json!({})
            )
        )
        .await
    );
}

/// Pinned claims: present at the top level and equal, type included. A
/// misfit is a token of no agent (401), and the refusal is recorded once.
#[sqlx::test(migrations = "./tests/migrations")]
async fn pinned_claims_are_matched_exactly_and_a_misfit_is_recorded(pool: PgPool) {
    world(&pool).await;
    let gh = idp(&pool, "idp-gh", Some("github_actions"), None, None).await;
    let sub = "repo:acme/loans:environment:production";
    agent(
        &pool,
        "agent-gh",
        &gh,
        sub,
        Some(serde_json::json!({"repository_id": 123, "environment": "production"})),
    )
    .await;
    let fits = token(
        &gh,
        sub,
        300,
        serde_json::json!({"repository_id": 123, "environment": "production", "ref": "main"}),
    );
    assert!(resolves(&pool, &fits).await);
    for (n, extra) in [
        (
            "string-id",
            serde_json::json!({"repository_id": "123", "environment": "production"}),
        ),
        ("no-env", serde_json::json!({"repository_id": 123})),
        (
            "other-env",
            serde_json::json!({"repository_id": 123, "environment": "staging"}),
        ),
        (
            "nested",
            serde_json::json!({"claims": {"repository_id": 123, "environment": "production"}}),
        ),
    ] {
        assert!(!resolves(&pool, &token(&gh, sub, 300, extra)).await, "{n}");
    }

    // Over the authentication path: 401, and one record of the refusal.
    let state = common::build_test_state(pool.clone());
    let misfit = token(&gh, sub, 300, serde_json::json!({"repository_id": 123}));
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("Bearer {misfit}").parse().unwrap());
    let answer = authenticate_request(
        &headers,
        T,
        &state.db,
        &state.credential_verifiers,
        &crate::common::caller(None),
        true,
    )
    .await;
    assert!(
        matches!(answer, Err(AuthError::InvalidJwt(_))),
        "{answer:?}"
    );
    assert_eq!(
        refused::flush_due(&state, Instant::now(), Duration::ZERO).await,
        1
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let reason: String = loop {
        let row: Option<String> = sqlx::query_scalar(
            "SELECT error_message FROM proxy_logs \
              WHERE tenant_id = $1 AND actor_agent_id = 'agent-gh' \
                AND proxy_subtype = 'agent_authz_block'",
        )
        .bind(T)
        .fetch_optional(&pool)
        .await
        .unwrap()
        .flatten();
        if let Some(reason) = row {
            break reason;
        }
        assert!(Instant::now() < deadline, "no record of the refusal");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(reason.starts_with("required_claims_mismatch"), "{reason}");
    assert!(!reason.contains(&misfit));
}
