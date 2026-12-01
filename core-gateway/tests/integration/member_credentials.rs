// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The user's own credential for one MCP server, looked up per server.
//!
//! A virtual MCP server delegates each call to one member, so the lookup is
//! per member: two OAuth members of one virtual server each get the user's
//! own token for that member. A person signed in to the gateway is served by
//! their stored token without presenting an MCP JWT (the token stays in the
//! gateway); a JWT is honoured for its own server only; no token is a refusal
//! that says where to authorize, never a call without the credential.

use brutor_gateway_core::models::auth::AuthContext;
use brutor_gateway_core::models::db::McpServer;
use brutor_gateway_core::services::member_credentials::{Lookup, Refusal, lookup};
use brutor_gateway_core::services::oauth_token_manager::ExtractedTokens;
use sqlx::PgPool;

use super::oauth_routes::{IDP, SRV, T, world};

const SRV_B: &str = "srv-oauth-b";
const PERSON: &str = "42";

async fn store(
    w: &super::oauth_routes::World,
    gateway_user: Option<&str>,
    sub: &str,
    srv: &str,
    access: &str,
    expires_in: i64,
) {
    w.state
        .oauth_token_manager
        .store_token(
            &w.state.db,
            gateway_user,
            sub,
            srv,
            T,
            IDP,
            &ExtractedTokens {
                access_token: access.into(),
                refresh_token: None,
                expires_in,
                token_type: "Bearer".into(),
                scope: None,
            },
            Some("client-1"),
            None,
            Some("https://idp.test.local"),
        )
        .await
        .expect("store");
}

async fn server(pool: &PgPool, id: &str, auth_type: &str, idp: Option<&str>) -> McpServer {
    sqlx::query(
        "INSERT INTO mcp_servers (id, tenant_id, name, base_url, mcp_endpoint_path, enabled) \
         VALUES ($1, $2, $1, 'https://mcp.example', '', true) ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(T)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE mcp_servers SET auth_type = $1, idp_id = $2 WHERE id = $3")
        .bind(auth_type)
        .bind(idp)
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query_as("SELECT * FROM mcp_servers WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn person(gateway_user_id: Option<&str>) -> AuthContext {
    let mut ctx = super::background_writer_chain::test_auth(T);
    ctx.gateway_user_id = gateway_user_id.map(String::from);
    ctx
}

fn token(l: Result<Lookup, Refusal>) -> String {
    match l {
        Ok(Lookup::Token { access_token, .. }) => access_token,
        other => panic!("expected a token, got {other:?}"),
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn each_member_gets_the_persons_own_token_for_it(pool: PgPool) {
    let w = world(&pool).await;
    let a = server(&pool, SRV, "oauth", Some(IDP)).await;
    let b = server(&pool, SRV_B, "oauth", Some(IDP)).await;
    store(&w, Some(PERSON), "idp-alice", SRV, "alice-a", 3600).await;
    store(&w, Some(PERSON), "idp-alice", SRV_B, "alice-b", 3600).await;
    store(&w, Some("43"), "idp-bob", SRV, "bob-a", 3600).await;
    let me = person(Some(PERSON));
    assert_eq!(token(lookup(&w.state, &me, T, &a, None).await), "alice-a");
    assert_eq!(token(lookup(&w.state, &me, T, &b, None).await), "alice-b");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_jwt_serves_its_own_server_only(pool: PgPool) {
    let w = world(&pool).await;
    let a = server(&pool, SRV, "oauth", Some(IDP)).await;
    let b = server(&pool, SRV_B, "oauth", Some(IDP)).await;
    store(&w, None, "idp-alice", SRV, "alice-a", 3600).await;
    let jwt = super::oauth_routes::issued_of(&w.state, T, "idp-alice", SRV, IDP)
        .await
        .access_token;
    let claims = brutor_gateway_core::services::mcp_access_token::verify(
        w.state.oauth_token_manager.mcp_token_keys(),
        &w.state.config.public_url,
        T,
        &jwt,
        brutor_gateway_core::services::mcp_access_token::Use::Access,
        crate::common::db_now().unix_seconds(),
    )
    .await
    .unwrap();
    let anon = person(None);
    assert_eq!(
        token(lookup(&w.state, &anon, T, &a, Some(&claims)).await),
        "alice-a"
    );
    match lookup(&w.state, &anon, T, &b, Some(&claims)).await {
        Err(Refusal::ConsentRequired(c)) => {
            assert_eq!((c.server_id.as_str(), c.idp_id.as_str()), (SRV_B, IDP))
        }
        other => panic!("A's JWT must not serve B: {other:?}"),
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn no_usable_token_is_a_refusal_naming_where_to_authorize(pool: PgPool) {
    let w = world(&pool).await;
    let a = server(&pool, SRV, "oauth", Some(IDP)).await;
    // Another person's token, an expired token of mine, and no person at all.
    store(&w, Some("43"), "idp-bob", SRV, "bob-a", 3600).await;
    for ctx in [person(Some(PERSON)), person(None)] {
        match lookup(&w.state, &ctx, T, &a, None).await {
            Err(Refusal::ConsentRequired(c)) => assert_eq!(c.server_id, SRV),
            other => panic!("{other:?}"),
        }
    }
    store(&w, Some(PERSON), "idp-alice", SRV, "alice-old", -60).await;
    assert!(matches!(
        lookup(&w.state, &person(Some(PERSON)), T, &a, None).await,
        Err(Refusal::ConsentRequired(_))
    ));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_server_without_per_user_oauth_needs_nothing_and_one_without_an_idp_is_refused(
    pool: PgPool,
) {
    let w = world(&pool).await;
    let open = server(&pool, SRV, "bearer", None).await;
    assert_eq!(
        lookup(&w.state, &person(Some(PERSON)), T, &open, None)
            .await
            .unwrap(),
        Lookup::NotPerUser
    );
    let unpaired = server(&pool, SRV_B, "oauth", None).await;
    assert!(matches!(
        lookup(&w.state, &person(Some(PERSON)), T, &unpaired, None).await,
        Err(Refusal::NotConfigured { .. })
    ));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_revoked_token_is_not_served(pool: PgPool) {
    let w = world(&pool).await;
    let a = server(&pool, SRV, "oauth", Some(IDP)).await;
    store(&w, Some(PERSON), "idp-alice", SRV, "alice-a", 3600).await;
    sqlx::query("UPDATE oauth_tokens SET revoked = true")
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        lookup(&w.state, &person(Some(PERSON)), T, &a, None).await,
        Err(Refusal::ConsentRequired(_))
    ));
}
