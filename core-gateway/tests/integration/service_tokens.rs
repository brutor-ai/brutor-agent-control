// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The service token the gateway holds for an MCP server registered with
//! `auth_type = "oauth_client_credentials"`: obtained from a mock IdP with the
//! server's own OAuth App Client, sealed in `mcp_service_tokens`, held in the
//! process, renewed before expiry, obtained once however many calls (and
//! replicas) need it at once, refused when it cannot be had, and audited with
//! the caller whose call needed it.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::models::auth::AuthContext;
use brutor_gateway_core::models::db::McpServer;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::encryption::Row;
use brutor_gateway_core::services::member_credentials::{self, Lookup};
use brutor_gateway_core::services::service_tokens::{self, Refusal};

use crate::common;

const T: &str = "t-svc";
const SRV: &str = "srv-svc";
const IDP: &str = "idp-svc";
const OAC: &str = "oac-svc";
const AGENT: &str = "agent-svc";
const TOKEN: &str = "service-token-never-in-a-log";
const SECRET: &str = "svc-client-secret";

struct World {
    idp: MockServer,
    state: SharedState,
    pool: PgPool,
}

async fn world(pool: &PgPool) -> World {
    let idp = MockServer::start().await;
    common::seed_tenant(pool, T).await;
    common::seed_idp(pool, IDP, T, None, None).await;
    sqlx::query(
        "UPDATE idp_servers SET token_endpoint = $1, supports_client_credentials = true WHERE id = $2",
    )
    .bind(format!("{}/token", idp.uri()))
    .bind(IDP)
    .execute(pool)
    .await
    .unwrap();
    let state = common::build_test_state(pool.clone());
    let sealed = state
        .encryption
        .encrypt_row(
            Row::new("oauth_app_clients", "encrypted_client_secret", OAC, Some(T)),
            SECRET,
        )
        .unwrap();
    sqlx::query(
        "INSERT INTO oauth_app_clients (id, tenant_id, name, app_type, idp_id, client_id, \
         encrypted_client_secret, redirect_uri, scopes, client_type, supports_pkce, \
         allowed_grant_types, is_active, token_audience) \
         VALUES ($1, $2, 'svc', 'service', $3, 'svc-client', $4, 'https://app.example/cb', \
                 '[\"mcp.read\", \"mcp.write\"]'::json, 'confidential', false, \
                 '[\"client_credentials\"]'::json, true, 'https://api.example')",
    )
    .bind(OAC)
    .bind(T)
    .bind(IDP)
    .bind(sealed)
    .execute(pool)
    .await
    .unwrap();
    common::seed_mcp_server_with_base_url(pool, SRV, T, "svc", "https://mcp.example").await;
    sqlx::query(
        "UPDATE mcp_servers SET auth_type = $1, service_oauth_client_id = $2, idp_id = $3 WHERE id = $4",
    )
    .bind(service_tokens::AUTH_TYPE)
    .bind(OAC)
    .bind(IDP)
    .bind(SRV)
    .execute(pool)
    .await
    .unwrap();
    World {
        idp,
        state,
        pool: pool.clone(),
    }
}

fn caller() -> AuthContext {
    let mut c = crate::background_writer_chain::test_auth(T);
    c.actor_agent_id = Some(AGENT.into());
    c
}

async fn server(pool: &PgPool) -> McpServer {
    sqlx::query_as("SELECT * FROM mcp_servers WHERE id = $1")
        .bind(SRV)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn issues(token: &str, expires_in: i64) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "access_token": token, "token_type": "Bearer", "expires_in": expires_in, "scope": "mcp.read",
    }))
}

async fn bearer(w: &World) -> Result<service_tokens::Bearer, Refusal> {
    service_tokens::bearer(&w.state, &caller(), T, &server(&w.pool).await).await
}

async fn idp_calls(w: &World) -> usize {
    w.idp.received_requests().await.unwrap().len()
}

/// The audit rows of this module for `SRV`, once the background writer has
/// written `n` of them.
async fn audit_rows(pool: &PgPool, n: usize) -> Vec<Value> {
    for _ in 0..100 {
        let rows: Vec<Value> = sqlx::query_scalar(
            "SELECT row_to_json(p)::jsonb FROM proxy_logs p \
              WHERE tenant_id = $1 AND server_id = $2 AND oauth_flow_type = 'client_credentials' \
              ORDER BY created_at",
        )
        .bind(T)
        .bind(SRV)
        .fetch_all(pool)
        .await
        .unwrap();
        if rows.len() >= n {
            return rows;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("fewer than {n} client_credentials audit rows for {SRV}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_gateway_obtains_the_token_with_the_servers_client_and_holds_it_sealed(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=client_credentials"))
        .and(body_string_contains("client_id=svc-client"))
        .and(body_string_contains("client_secret=svc-client-secret"))
        .and(body_string_contains("scope=mcp.read+mcp.write"))
        .and(body_string_contains("resource=https%3A%2F%2Fapi.example"))
        .respond_with(issues(TOKEN, 3600))
        .expect(1)
        .mount(&w.idp)
        .await;

    let b = bearer(&w).await.unwrap();
    assert_eq!(b.token.expose(), TOKEN);
    assert_eq!((b.oauth_client_id.as_str(), b.idp_id.as_str()), (OAC, IDP));
    // Held in the process: the second call asks nobody.
    assert_eq!(bearer(&w).await.unwrap().token.expose(), TOKEN);

    let (sealed, client, fp): (String, String, String) = sqlx::query_as(
        "SELECT encrypted_access_token, oauth_client_id, client_fingerprint \
           FROM mcp_service_tokens WHERE mcp_server_id = $1 AND tenant_id = $2",
    )
    .bind(SRV)
    .bind(T)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!sealed.contains(TOKEN), "the stored token is sealed");
    assert_eq!(client, OAC);
    assert_eq!(fp.len(), 64);
    assert_eq!(
        w.state
            .encryption
            .decrypt_row(service_tokens::token_row(SRV, T), &sealed)
            .unwrap(),
        TOKEN
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_hundred_concurrent_calls_cost_one_grant(pool: PgPool) {
    let w = Arc::new(world(&pool).await);
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(issues(TOKEN, 3600).set_delay(Duration::from_millis(300)))
        .mount(&w.idp)
        .await;
    let srv = server(&pool).await;
    let mut tasks = Vec::new();
    for _ in 0..100 {
        let (w, srv) = (w.clone(), srv.clone());
        tasks.push(tokio::spawn(async move {
            service_tokens::bearer(&w.state, &caller(), T, &srv).await
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap().unwrap().token.expose(), TOKEN);
    }
    assert_eq!(idp_calls(&w).await, 1);
}

/// Two gateway processes (two states over one database) needing the token at
/// once: one asks the IdP, the other reads what it stored.
#[sqlx::test(migrations = "./tests/migrations")]
async fn two_replicas_needing_the_token_at_once_cost_one_grant(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(issues(TOKEN, 3600).set_delay(Duration::from_millis(300)))
        .mount(&w.idp)
        .await;
    let other = common::build_test_state(pool.clone());
    let srv = server(&pool).await;
    let who = caller();
    let (a, b) = tokio::join!(
        service_tokens::bearer(&w.state, &who, T, &srv),
        service_tokens::bearer(&other, &who, T, &srv),
    );
    assert_eq!(a.unwrap().token.expose(), TOKEN);
    assert_eq!(b.unwrap().token.expose(), TOKEN);
    assert_eq!(idp_calls(&w).await, 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_token_in_its_renewal_window_is_renewed(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(issues("first", 3600))
        .up_to_n_times(1)
        .mount(&w.idp)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(issues("second", 3600))
        .mount(&w.idp)
        .await;
    assert_eq!(bearer(&w).await.unwrap().token.expose(), "first");
    // An hour old and 30 s from expiry: past 80 % of its lifetime.
    sqlx::query(
        "UPDATE mcp_service_tokens SET obtained_at = now() - interval '3570 seconds', \
                expires_at = now() + interval '30 seconds' WHERE mcp_server_id = $1",
    )
    .bind(SRV)
    .execute(&pool)
    .await
    .unwrap();
    w.state.service_tokens.forget(T, SRV).await;
    assert_eq!(bearer(&w).await.unwrap().token.expose(), "second");
    assert_eq!(idp_calls(&w).await, 2);
}

/// A failed renewal of a token that is still valid serves that token, is
/// audited, and is not retried on every call; once it has expired the call
/// is refused.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_failed_renewal_serves_the_valid_token_and_an_expired_one_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(issues("first", 3600))
        .up_to_n_times(1)
        .mount(&w.idp)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(503).set_body_string("down"))
        .mount(&w.idp)
        .await;
    assert_eq!(bearer(&w).await.unwrap().token.expose(), "first");
    // In its renewal window, still valid; a new process reads it from the store.
    sqlx::query(
        "UPDATE mcp_service_tokens SET obtained_at = now() - interval '3570 seconds', \
                expires_at = now() + interval '30 seconds' WHERE mcp_server_id = $1",
    )
    .bind(SRV)
    .execute(&pool)
    .await
    .unwrap();
    w.state.service_tokens.forget(T, SRV).await;
    assert_eq!(bearer(&w).await.unwrap().token.expose(), "first");
    assert_eq!(idp_calls(&w).await, 2);
    // The next calls within the retry interval do not ask the IdP again.
    for _ in 0..5 {
        assert_eq!(bearer(&w).await.unwrap().token.expose(), "first");
    }
    assert_eq!(idp_calls(&w).await, 2);

    sqlx::query("UPDATE mcp_service_tokens SET expires_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    w.state.service_tokens.forget(T, SRV).await;
    let refused = bearer(&w).await.unwrap_err();
    assert!(matches!(refused, Refusal::Unavailable(_)), "{refused:?}");
    let rows = audit_rows(&pool, 3).await;
    assert_eq!(
        rows.iter().filter(|r| r["success"] == json!(false)).count(),
        2
    );
    // Issued or refused, each acquisition's row is typed by its grant: a
    // credential exchange, which the identity views leave out of the calls.
    for row in &rows {
        assert_eq!(row["proxy_type"], "oauth", "{row}");
        assert_eq!(
            row["proxy_subtype"],
            brutor_gateway_core::constants::proxy_subtype::CLIENT_CREDENTIALS,
            "{row}"
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn without_a_token_the_call_is_refused_with_a_coded_502(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({"error": "server_error"})))
        .mount(&w.idp)
        .await;
    let refused = bearer(&w).await.unwrap_err();
    let resp = refused.response();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let body: Value = serde_json::from_slice(
        &http_body_util::BodyExt::collect(resp.into_body())
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(
        body["error"]["code"],
        service_tokens::UNAVAILABLE_CODE,
        "{body}"
    );
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp_service_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_client_drops_the_stored_token(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(issues(TOKEN, 3600))
        .up_to_n_times(1)
        .mount(&w.idp)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({"error": "invalid_client"})))
        .mount(&w.idp)
        .await;
    bearer(&w).await.unwrap();
    sqlx::query("UPDATE mcp_service_tokens SET expires_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    w.state.service_tokens.forget(T, SRV).await;
    assert!(matches!(
        bearer(&w).await.unwrap_err(),
        Refusal::NotConfigured(_)
    ));
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp_service_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 0);
}

/// A token obtained with another client configuration is not used.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_changed_client_configuration_obtains_a_new_token(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("scope=mcp.read+mcp.write"))
        .respond_with(issues("old-scopes", 3600))
        .mount(&w.idp)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("scope=mcp.admin"))
        .respond_with(issues("new-scopes", 3600))
        .mount(&w.idp)
        .await;
    assert_eq!(bearer(&w).await.unwrap().token.expose(), "old-scopes");
    sqlx::query("UPDATE oauth_app_clients SET scopes = '[\"mcp.admin\"]'::json WHERE id = $1")
        .bind(OAC)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(bearer(&w).await.unwrap().token.expose(), "new-scopes");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_client_that_may_not_use_the_grant_never_reaches_the_idp(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .respond_with(issues(TOKEN, 3600))
        .mount(&w.idp)
        .await;
    for (sql, why) in [
        (
            "UPDATE oauth_app_clients SET allowed_grant_types = '[\"authorization_code\"]'::json",
            "App Client does not allow",
        ),
        (
            "UPDATE idp_servers SET supports_client_credentials = false",
            "identity provider does not allow",
        ),
        ("UPDATE oauth_app_clients SET is_active = false", "disabled"),
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
        match bearer(&w).await {
            Err(Refusal::NotConfigured(m)) => assert!(m.contains(why), "{m}"),
            other => panic!("{sql}: {other:?}"),
        }
        sqlx::query(
            "UPDATE oauth_app_clients SET allowed_grant_types = '[\"client_credentials\"]'::json, \
                    is_active = true",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE idp_servers SET supports_client_credentials = true")
            .execute(&pool)
            .await
            .unwrap();
    }
    assert_eq!(idp_calls(&w).await, 0);
}

/// Each acquisition is an audit row of the caller whose call needed it (the
/// agent), and no audit row holds the token.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_acquisition_is_audited_with_the_calling_agent_and_never_the_token(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(issues(TOKEN, 3600))
        .mount(&w.idp)
        .await;
    bearer(&w).await.unwrap();
    let rows = audit_rows(&pool, 1).await;
    let row = &rows[0];
    assert_eq!(row["proxy_type"], "oauth", "{row}");
    assert_eq!(
        row["proxy_subtype"],
        brutor_gateway_core::constants::proxy_subtype::CLIENT_CREDENTIALS,
        "{row}"
    );
    assert_eq!(row["actor_agent_id"], AGENT, "{row}");
    assert_eq!(row["idp_server_id"], IDP, "{row}");
    assert_eq!(row["success"], json!(true), "{row}");
    let everything: Vec<String> =
        sqlx::query_scalar("SELECT row_to_json(p)::text FROM proxy_logs p")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(
        everything
            .iter()
            .all(|r| !r.contains(TOKEN) && !r.contains(SECRET))
    );
}

/// The per-server lookup the MCP proxy uses: a service-token server is
/// answered with the gateway's token, never "no credential".
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_member_lookup_answers_a_service_token_server_with_its_token(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(issues(TOKEN, 3600))
        .mount(&w.idp)
        .await;
    let srv = server(&pool).await;
    match member_credentials::lookup(&w.state, &caller(), T, &srv, None).await {
        Ok(Lookup::Service(b)) => assert_eq!(b.token.expose(), TOKEN),
        other => panic!("{other:?}"),
    }
    w.idp.reset().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&w.idp)
        .await;
    w.state.service_tokens.forget(T, SRV).await;
    sqlx::query("DELETE FROM mcp_service_tokens")
        .execute(&pool)
        .await
        .unwrap();
    match member_credentials::lookup(&w.state, &caller(), T, &srv, None).await {
        Err(member_credentials::Refusal::ServiceToken(r)) => {
            assert_eq!(r.response().status(), StatusCode::BAD_GATEWAY)
        }
        other => panic!("{other:?}"),
    }
}

/// The facade never issues a service token to a caller, and its discovery
/// document never advertises a grant it refuses, whatever the IdP offers.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_facade_refuses_a_callers_own_client_credentials_grant(pool: PgPool) {
    use crate::oauth_routes::{IDP as FIDP, discovery, send, token_req, world_without_redis};
    let w = world_without_redis(&pool).await;
    sqlx::query("UPDATE idp_servers SET cached_config = $1, supports_client_credentials = true WHERE id = $2")
        .bind(json!({"grant_types_supported": ["authorization_code", "client_credentials", "refresh_token"]}))
        .bind(FIDP)
        .execute(&pool)
        .await
        .unwrap();
    let (s, b, _) = send(
        &w.app,
        token_req(&[
            ("grant_type", "client_credentials"),
            ("client_id", "client-1"),
            ("client_secret", "anything"),
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error"], "unsupported_grant_type", "{b}");
    assert!(
        b["error_description"]
            .as_str()
            .is_some_and(|d| d.contains(service_tokens::AUTH_TYPE)),
        "{b}"
    );
    assert!(b.get("access_token").is_none());
    assert_eq!(w.idp.received_requests().await.unwrap().len(), 0);

    let (s, doc, _) = send(&w.app, discovery("openid-configuration", &[])).await;
    assert_eq!(s, StatusCode::OK, "{doc}");
    assert_eq!(
        doc["grant_types_supported"],
        json!(["authorization_code", "refresh_token"])
    );
}

// ── Calls made with the service token ──────────────

const RG: &str = "rg-svc";

/// An MCP upstream for `SRV` that answers the discovery handshake and a
/// tool call, and an API key of a group granted `SRV`, bound to [`AGENT`].
async fn served(w: &World) -> (MockServer, String) {
    let mcp = MockServer::start().await;
    for (m, result) in [
        (
            "\"initialize\"",
            json!({"protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                   "serverInfo": {"name": "svc", "version": "1"}}),
        ),
        (
            "\"tools/list\"",
            json!({"tools": [{"name": "svc_tool", "inputSchema": {"type": "object"}}]}),
        ),
        (
            "\"tools/call\"",
            json!({"content": [{"type": "text", "text": "done"}], "isError": false}),
        ),
    ] {
        Mock::given(method("POST"))
            .and(body_string_contains(m))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"jsonrpc": "2.0", "id": 1, "result": result})),
            )
            .mount(&mcp)
            .await;
    }
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"jsonrpc": "2.0", "id": 1, "result": {}})),
        )
        .mount(&mcp)
        .await;
    sqlx::query("UPDATE mcp_servers SET base_url = $1 WHERE id = $2")
        .bind(mcp.uri())
        .bind(SRV)
        .execute(&w.pool)
        .await
        .unwrap();
    common::seed_resource_group(&w.pool, RG, T).await;
    common::seed_server_config(&w.pool, "sc-svc", T, SRV).await;
    common::bind_server_config_to_rg(&w.pool, "sc-svc", RG).await;
    sqlx::query(
        "INSERT INTO agent_identities (id, tenant_id, name, source, enabled, status, default_deny) \
         VALUES ($1, $2, $1, 'manual', true, 'active', false)",
    )
    .bind(AGENT)
    .bind(T)
    .execute(&w.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO resource_group_agent_members (tenant_id, agent_id, group_id, joined_at) \
         VALUES ($1, $2, $3, clock_timestamp())",
    )
    .bind(T)
    .bind(AGENT)
    .bind(RG)
    .execute(&w.pool)
    .await
    .unwrap();
    let key = common::seed_api_key(&w.pool, T, RG, None, "key-svc-agent").await;
    sqlx::query("UPDATE api_keys SET agent_id = $1 WHERE name = 'key-svc-agent'")
        .bind(AGENT)
        .execute(&w.pool)
        .await
        .unwrap();
    (mcp, key)
}

async fn call_tool(w: &World, key: &str) -> (StatusCode, Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let mut req = common::build_post_request(
        &format!("/v1/proxy/mcp/{SRV}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "svc_tool", "arguments": {}}}),
        Some(key),
        Some(T),
    );
    req.headers_mut()
        .insert("accept", "application/json".parse().unwrap());
    let resp = common::build_mcp_app(w.state.clone())
        .oneshot(req)
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The `tools/call` audit rows of `SRV`, once `n` are written.
async fn call_rows(pool: &PgPool, n: usize) -> Vec<Value> {
    for _ in 0..100 {
        let rows: Vec<Value> = sqlx::query_scalar(
            "SELECT row_to_json(p)::jsonb FROM proxy_logs p \
              WHERE tenant_id = $1 AND server_id = $2 AND proxy_type = 'mcp' \
                AND mcp_method = 'tools/call' ORDER BY created_at",
        )
        .bind(T)
        .bind(SRV)
        .fetch_all(pool)
        .await
        .unwrap();
        if rows.len() >= n {
            return rows;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("fewer than {n} tools/call audit rows for {SRV}");
}

/// Every call an agent makes to a service-token server reaches the upstream
/// with the gateway's service token (never the caller's key), costs one
/// grant however many calls there are, and is audited with the agent that
/// made it, the service-token flow and the IdP the token came from. The
/// gateway discovers the server's capabilities with the same token.
#[sqlx::test(migrations = "./tests/migrations")]
async fn service_token_call_audit(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(issues(TOKEN, 3600))
        .mount(&w.idp)
        .await;
    let (mcp, key) = served(&w).await;

    for _ in 0..2 {
        let (s, body) = call_tool(&w, &key).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert_eq!(body["result"]["content"][0]["text"], "done", "{body}");
    }
    assert_eq!(idp_calls(&w).await, 1, "one grant serves every call");

    let rows = call_rows(&pool, 2).await;
    for row in &rows {
        assert_eq!(row["actor_agent_id"], AGENT, "{row}");
        assert_eq!(row["oauth_flow_type"], service_tokens::FLOW_TYPE, "{row}");
        assert_eq!(row["idp_server_id"], IDP, "{row}");
        // The call made with the service token is a call, not the grant.
        assert_ne!(
            row["proxy_subtype"],
            brutor_gateway_core::constants::proxy_subtype::CLIENT_CREDENTIALS,
            "{row}"
        );
        assert_eq!(row["success"], json!(true), "{row}");
    }

    // Capability discovery runs in the background with the service token.
    let mut discovered = false;
    for _ in 0..100 {
        let caps: Option<Value> =
            sqlx::query_scalar("SELECT capabilities FROM mcp_servers WHERE id = $1")
                .bind(SRV)
                .fetch_one(&pool)
                .await
                .unwrap();
        if caps.as_ref().is_some_and(|c| {
            c["tools"]
                .as_array()
                .is_some_and(|t| t.iter().any(|t| t["name"] == "svc_tool"))
        }) {
            discovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(discovered, "the capabilities were not discovered");

    let carried: Vec<Option<String>> = mcp
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| {
            r.headers
                .get("authorization")
                .map(|v| v.to_str().unwrap().to_string())
        })
        .collect();
    assert!(carried.len() >= 3, "{carried:?}");
    assert!(
        carried
            .iter()
            .all(|v| v.as_deref() == Some(&format!("Bearer {TOKEN}"))),
        "{carried:?}"
    );
    for r in mcp.received_requests().await.unwrap() {
        assert!(r.headers.get("x-api-key").is_none());
    }
    let everything: Vec<String> =
        sqlx::query_scalar("SELECT row_to_json(p)::text FROM proxy_logs p")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(everything.iter().all(|r| !r.contains(TOKEN)));
}

/// Without a service token the call is refused and the upstream never sees
/// it: there is no fallback to the static bearer or to no credential.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_service_token_server_is_never_called_without_its_token(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&w.idp)
        .await;
    let (mcp, key) = served(&w).await;
    let sealed = w
        .state
        .encryption
        .encrypt_row(
            Row::new("mcp_servers", "auth_token", SRV, Some(T)),
            "static-never-sent",
        )
        .unwrap();
    sqlx::query("UPDATE mcp_servers SET auth_token = $1 WHERE id = $2")
        .bind(sealed)
        .bind(SRV)
        .execute(&pool)
        .await
        .unwrap();
    let (s, body) = call_tool(&w, &key).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(
        body["error"]["code"],
        service_tokens::UNAVAILABLE_CODE,
        "{body}"
    );
    assert!(mcp.received_requests().await.unwrap().is_empty());
    let row = super::mcp_credential_wiring::refusal_row(&pool, SRV).await;
    assert_eq!(row["http_status_code"], 502, "{row}");
    assert_eq!(row["actor_agent_id"], AGENT, "{row}");
    assert!(
        row["error_message"]
            .as_str()
            .is_some_and(|m| m.starts_with(service_tokens::UNAVAILABLE_CODE)),
        "{row}"
    );
}

/// Whether `mcp_service_tokens` holds a token for `SRV`.
async fn token_held(pool: &PgPool) -> bool {
    sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM mcp_service_tokens WHERE mcp_server_id = $1 AND tenant_id = $2",
    )
    .bind(SRV)
    .bind(T)
    .fetch_one(pool)
    .await
    .unwrap()
        > 0
}

/// A call governance refuses never acquires the service token: the identity
/// provider is not asked for one, no token is stored, and no acquisition is
/// audited. The refusal itself is on the record. Once governance lets the
/// tool through, the same call costs one grant (the control: the token was
/// obtainable all along).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_call_governance_refuses_acquires_no_service_token(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(issues(TOKEN, 3600))
        .mount(&w.idp)
        .await;
    let (mcp, key) = served(&w).await;

    for access in ["disabled", "approval_required"] {
        sqlx::query("DELETE FROM resource_group_mcp_capabilities WHERE tenant_id = $1")
            .bind(T)
            .execute(&pool)
            .await
            .unwrap();
        common::set_mcp_capability_filter(&pool, T, RG, "sc-svc", "tool", "svc_tool", access).await;
        let (s, body) = call_tool(&w, &key).await;
        assert_ne!(s, StatusCode::OK, "{access}: {body}");
        assert!(
            body["result"]["content"][0]["text"] != "done",
            "{access}: the tool ran: {body}"
        );
        assert_eq!(idp_calls(&w).await, 0, "{access}: a token was requested");
        assert!(!token_held(&pool).await, "{access}: a token was stored");
    }
    // The refusals are written; no acquisition row is among what was.
    let _ = super::mcp_credential_wiring::refusal_row(&pool, SRV).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let acquisitions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM proxy_logs WHERE tenant_id = $1 AND server_id = $2 \
           AND oauth_flow_type = 'client_credentials'",
    )
    .bind(T)
    .bind(SRV)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(acquisitions, 0, "a refused call wrote a token audit row");
    assert!(mcp.received_requests().await.unwrap().is_empty());

    sqlx::query("DELETE FROM resource_group_mcp_capabilities WHERE tenant_id = $1")
        .bind(T)
        .execute(&pool)
        .await
        .unwrap();
    let (s, body) = call_tool(&w, &key).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(idp_calls(&w).await, 1);
    assert!(token_held(&pool).await);
}

/// Was: a call dropped while the gateway obtained its service token (the
/// client disconnected) left the grant with no row of its own. Now the grant
/// is typed when it begins: dropped mid-grant it writes its row as
/// interrupted, subtype `client_credentials`, with the caller whose call
/// needed it. A credential exchange, which the identity views leave out of
/// an AI System's calls.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_grant_dropped_with_its_call_is_recorded_as_an_interrupted_exchange(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(issues(TOKEN, 3600).set_delay(Duration::from_secs(30)))
        .mount(&w.idp)
        .await;
    let dropped = tokio::time::timeout(Duration::from_millis(1500), bearer(&w)).await;
    assert!(dropped.is_err(), "the grant finished before it was dropped");
    assert_eq!(
        idp_calls(&w).await,
        1,
        "dropped while the IdP held the grant"
    );
    let rows = audit_rows(&pool, 1).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(row["proxy_type"], "oauth", "{row}");
    assert_eq!(
        row["proxy_subtype"],
        brutor_gateway_core::constants::proxy_subtype::CLIENT_CREDENTIALS,
        "{row}"
    );
    assert_eq!(row["error_type"], "interrupted", "{row}");
    assert_eq!(row["success"], json!(false), "{row}");
    assert_eq!(row["custom_metadata"]["interrupted"], json!(true), "{row}");
    assert_eq!(row["actor_agent_id"], AGENT, "{row}");
    assert_eq!(row["idp_server_id"], IDP, "{row}");
    assert!(!row.to_string().contains(TOKEN), "never the token");
}

/// A grant that completes writes no interrupted row.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_completed_grant_writes_no_interrupted_row(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(issues(TOKEN, 3600))
        .mount(&w.idp)
        .await;
    bearer(&w).await.expect("a token");
    // Held: no grant at all.
    bearer(&w).await.expect("the held token");
    let rows = audit_rows(&pool, 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let rows_after = audit_rows(&pool, 1).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows_after.len(), 1);
    assert_eq!(
        rows_after[0]["error_type"],
        Value::Null,
        "{}",
        rows_after[0]
    );
}
