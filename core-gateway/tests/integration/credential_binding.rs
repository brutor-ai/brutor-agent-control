// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `credential_binding` on a governed route, for a workload token (a
//! bearer, no certificate): `any` and `token` admit it at `workload`; `mtls`
//! and `pop` refuse it with `403 CREDENTIAL_BINDING_REQUIRED`, whose sentence
//! and member name the agent, what it must present and what it presented,
//! and which writes one refused row (`error_type` `credential_binding`, the
//! presented credential's kind and level, outcome `refused`, the acting
//! group). A third-party token carrying a `cnf` member is refused for that
//! (`bound_token_from_other_issuer`) whatever the binding.

use std::sync::Arc;

use axum::http::{HeaderMap, HeaderValue, Method};
use sqlx::PgPool;

use brutor_gateway_core::models::auth::CredentialAssurance;
use brutor_gateway_core::routes::request::Caller;
use brutor_gateway_core::services::auth::{self, AuthError};
use brutor_gateway_core::services::refused_agent_credential::{self as refused, Recorder};

use super::common;
use super::token_exchange::seed_agent;
use super::workload_identity::{mint_token, mock_jwks, seed_idp};

const T: &str = "t-binding";
const ISSUER: &str = "https://idp.binding.example";
const SUBJECT: &str = "spiffe://example.org/binding-agent";
const PATH: &str = "/v1/chat/completions";

async fn world(
    pool: &PgPool,
) -> (
    brutor_gateway_core::services::SharedState,
    wiremock::MockServer,
) {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, "rg-b", T).await;
    let jwks = mock_jwks("k1").await;
    seed_idp(pool, "idp-b", T, ISSUER, &format!("{}/jwks", jwks.uri())).await;
    sqlx::query("UPDATE idp_servers SET workload_kind = 'generic_oidc' WHERE id = 'idp-b'")
        .execute(pool)
        .await
        .unwrap();
    seed_agent(pool, T, "agent-b", "idp-b", SUBJECT, &["rg-b"]).await;
    (common::build_community_test_state(pool.clone()), jwks)
}

async fn set_binding(pool: &PgPool, binding: &str) {
    sqlx::query("UPDATE agent_identities SET credential_binding = $1 WHERE id = 'agent-b'")
        .bind(binding)
        .execute(pool)
        .await
        .unwrap();
    brutor_gateway_core::services::verified_token_cache::invalidate_all();
}

async fn authenticate(
    state: &brutor_gateway_core::services::SharedState,
    token: &str,
) -> Result<brutor_gateway_core::models::auth::AuthContext, AuthError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    let caller = Caller::detached(None, Method::POST, PATH, state.pop.clone());
    let scope = refused::RequestScope::new(
        PATH,
        &state.route_surfaces,
        Arc::new(Recorder::for_instance(&state.config.public_url)),
    );
    refused::scope(
        scope,
        auth::authenticate_request(
            &headers,
            T,
            &state.db,
            &state.credential_verifiers,
            &caller,
            true,
        ),
    )
    .await
}

fn token() -> String {
    let exp = common::db_now().unix_seconds() + 600;
    mint_token(ISSUER, SUBJECT, "k1", usize::try_from(exp).unwrap())
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bearer_token_is_admitted_or_refused_by_the_binding(pool: PgPool) {
    let (state, _jwks) = world(&pool).await;
    for binding in ["any", "token"] {
        set_binding(&pool, binding).await;
        let ctx = authenticate(&state, &token())
            .await
            .unwrap_or_else(|e| panic!("{binding}: {e}"));
        assert_eq!(
            ctx.credential_assurance,
            Some(CredentialAssurance::Workload)
        );
    }
    for (binding, requirement) in [("mtls", "a certificate"), ("pop", "proof of possession")] {
        set_binding(&pool, binding).await;
        let e = authenticate(&state, &token()).await.unwrap_err();
        assert_eq!(e.status_code().as_u16(), 403, "{binding}");
        assert_eq!(
            e.to_string(),
            format!(
                "CREDENTIAL_BINDING_REQUIRED: Agent 'agent-b' must authenticate with \
                 {requirement}; this request presented a bearer token"
            )
        );
        let AuthError::CredentialBindingRequired(refused) = &e else {
            panic!("{e:?}");
        };
        let member = refused.to_json();
        assert_eq!(member["agent_id"], "agent-b");
        assert_eq!(member["required"], binding);
        assert_eq!(member["presented"], "bearer");
        assert_eq!(
            member["docs_path"],
            "/build-demo-system-agent/identity/errors/#credential_binding_required"
        );
    }
}

async fn authenticate_key(
    state: &brutor_gateway_core::services::SharedState,
    key: &str,
) -> Result<brutor_gateway_core::models::auth::AuthContext, AuthError> {
    let mut headers = HeaderMap::new();
    headers.insert("x-api-key", HeaderValue::from_str(key).unwrap());
    let caller = Caller::detached(None, Method::POST, PATH, state.pop.clone());
    let scope = refused::RequestScope::new(
        PATH,
        &state.route_surfaces,
        Arc::new(Recorder::for_instance(&state.config.public_url)),
    );
    refused::scope(
        scope,
        auth::authenticate_request(
            &headers,
            T,
            &state.db,
            &state.credential_verifiers,
            &caller,
            true,
        ),
    )
    .await
}

/// An API key bound to the agent is a bearer secret: `any` and `token`
/// admit it, `mtls` and `pop` refuse it exactly as they refuse a bearer
/// workload token, so the key is no way around the binding.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_agent_bound_api_key_obeys_the_binding(pool: PgPool) {
    let (state, _jwks) = world(&pool).await;
    let key = common::seed_api_key(&pool, T, "rg-b", None, "agent-b-key").await;
    sqlx::query("UPDATE api_keys SET agent_id = 'agent-b' WHERE name = 'agent-b-key'")
        .execute(&pool)
        .await
        .unwrap();
    for binding in ["any", "token"] {
        set_binding(&pool, binding).await;
        let ctx = authenticate_key(&state, &key)
            .await
            .unwrap_or_else(|e| panic!("{binding}: {e}"));
        assert_eq!(ctx.actor_agent_id.as_deref(), Some("agent-b"), "{binding}");
    }
    for (binding, requirement) in [("mtls", "a certificate"), ("pop", "proof of possession")] {
        set_binding(&pool, binding).await;
        let e = authenticate_key(&state, &key).await.unwrap_err();
        assert_eq!(e.status_code().as_u16(), 403, "{binding}: {e}");
        assert_eq!(
            e.to_string(),
            format!(
                "CREDENTIAL_BINDING_REQUIRED: Agent 'agent-b' must authenticate with \
                 {requirement}; this request presented a bearer token"
            )
        );
        let AuthError::CredentialBindingRequired(refused) = &e else {
            panic!("{e:?}");
        };
        assert_eq!(refused.to_json()["presented"], "bearer");
    }
    // A binding the core cannot read refuses the key (fail closed).
    sqlx::query(
        "ALTER TABLE agent_identities DROP CONSTRAINT IF EXISTS ck_agent_identities_credential_binding",
    )
    .execute(&pool)
    .await
    .unwrap();
    set_binding(&pool, "mtls-v2").await;
    let e = authenticate_key(&state, &key).await.unwrap_err();
    assert_eq!(e.status_code().as_u16(), 403, "{e}");
}

/// One refused row per refused request, with the presented credential.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_binding_refusal_writes_its_row(pool: PgPool) {
    let (state, _jwks) = world(&pool).await;
    set_binding(&pool, "mtls").await;
    let recorder = state.refused_credentials.clone();
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {}", token())).unwrap(),
    );
    let caller = Caller::detached(None, Method::POST, PATH, state.pop.clone());
    let scope = refused::RequestScope::new(PATH, &state.route_surfaces, recorder.clone());
    let e = refused::scope(scope, async {
        // Twice in one request: one row.
        let _ = auth::authenticate_request(
            &headers,
            T,
            &state.db,
            &state.credential_verifiers,
            &caller,
            true,
        )
        .await;
        auth::authenticate_request(
            &headers,
            T,
            &state.db,
            &state.credential_verifiers,
            &caller,
            true,
        )
        .await
    })
    .await
    .unwrap_err();
    assert!(matches!(e, AuthError::CredentialBindingRequired(_)));
    refused::flush_due(&state, std::time::Instant::now(), std::time::Duration::ZERO).await;
    type Row = (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<i32>,
        Option<String>,
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let rows: Vec<Row> = loop {
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT error_type, credential_kind, credential_assurance, credential_policy_outcome, \
                    http_status_code, resource_group_id \
               FROM proxy_logs WHERE tenant_id = $1 AND error_type = 'credential_binding'",
        )
        .bind(T)
        .fetch_all(&pool)
        .await
        .unwrap();
        if !rows.is_empty() || std::time::Instant::now() > deadline {
            break rows;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    assert_eq!(rows.len(), 1, "{rows:?}");
    let (error_type, kind, level, outcome, status, group) = &rows[0];
    assert_eq!(error_type.as_deref(), Some("credential_binding"));
    assert_eq!(kind.as_deref(), Some("workload_token"));
    assert_eq!(level.as_deref(), Some("workload"));
    assert_eq!(outcome.as_deref(), Some("refused"));
    assert_eq!(*status, Some(403));
    assert_eq!(group.as_deref(), Some("rg-b"));
}

/// A stored skill list the core cannot read allows no skill (fail closed),
/// never every skill (pre-review L2).
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unreadable_skill_list_of_a_key_allows_no_skill(pool: PgPool) {
    let (state, _jwks) = world(&pool).await;
    let key = common::seed_api_key(&pool, T, "rg-b", None, "skills-key").await;
    sqlx::query(
        "UPDATE api_keys SET allowed_skill_ids = '{\"not\": \"a list\"}' WHERE name = 'skills-key'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let ctx = authenticate_key(&state, &key).await.unwrap();
    assert_eq!(ctx.allowed_skill_ids, Some(vec![]));
}
