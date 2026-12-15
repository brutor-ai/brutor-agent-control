// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! MCP servers are denied by default.
//!
//! A group reaches only the MCP servers (and Virtual MCP servers) granted to
//! it, or inherited from an ancestor along the inheritance chain. A group
//! with no server bindings reaches none. Before this, a person none of whose
//! groups had any binding reached every server of the tenant ("unconfigured
//! = open"), and so did a child group that inherited its servers and had no
//! binding of its own: the probe looked at each group's own rows only.
//!
//! One resolver decides (`usage::resolve_all_mcp_server_groups` and its
//! Virtual MCP twin), so the call route, its lists, the Virtual MCP route and
//! the Agent Skills server all refuse alike.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::constants::system_server::agent_skill;
use brutor_gateway_core::models::auth::AuthContext;
use brutor_gateway_core::services::usage;

use crate::common;

const T: &str = "tenant-mdd";
/// No server binding of its own and no parent.
const RG_EMPTY: &str = "rg-mdd-empty";
/// Holds [`SERVER`], [`VSERVER`] and the Agent Skills server.
const PARENT: &str = "rg-mdd-parent";
/// Child of [`PARENT`] that inherits from it; no binding of its own.
const CHILD: &str = "rg-mdd-child";
/// Child of [`PARENT`] that does not inherit; no binding of its own.
const LONER: &str = "rg-mdd-loner";
const SERVER: &str = "ms-mdd";
const SKILLS: &str = "ms-mdd-skills";
const VSERVER: &str = "vs-mdd";
const U_EMPTY: i32 = 7801;
const U_CHILD: i32 = 7802;
const U_LONER: i32 = 7803;
const U_PARENT: i32 = 7804;

async fn seed(pool: &PgPool) -> MockServer {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1, "result": {"tools": []}
        })))
        .mount(&upstream)
        .await;
    common::seed_tenant(pool, T).await;
    for group in [RG_EMPTY, PARENT, CHILD, LONER] {
        common::seed_resource_group(pool, group, T).await;
    }
    common::set_group_parent(pool, CHILD, PARENT, "/parent/child", 1).await;
    common::set_group_parent(pool, LONER, PARENT, "/parent/loner", 1).await;
    sqlx::query("UPDATE resource_groups SET inherit_from_parent = false WHERE id = $1")
        .bind(LONER)
        .execute(pool)
        .await
        .expect("the loner does not inherit");

    common::seed_mcp_server_with_base_url(pool, SERVER, T, SERVER, &upstream.uri()).await;
    common::seed_mcp_server_with_base_url(pool, SKILLS, T, SKILLS, agent_skill::BASE_URL).await;
    for server in [SERVER, SKILLS] {
        common::seed_server_config(pool, &format!("sc-{server}"), T, server).await;
        common::bind_server_config_to_rg(pool, &format!("sc-{server}"), PARENT).await;
    }
    sqlx::query(
        "INSERT INTO virtual_servers (id, tenant_id, name, capabilities, owner, enabled) \
         VALUES ($1, $2, $1, '{\"tools\": []}'::jsonb, 'tenant', true)",
    )
    .bind(VSERVER)
    .bind(T)
    .execute(pool)
    .await
    .expect("the virtual server");
    sqlx::query(
        "INSERT INTO server_configs (id, tenant_id, name, priority, is_default, enabled, \
         usage_count, virtual_server_id) VALUES ($1, $2, $1, 0, false, true, 0, $3)",
    )
    .bind(format!("sc-{VSERVER}"))
    .bind(T)
    .bind(VSERVER)
    .execute(pool)
    .await
    .expect("the virtual server's configuration");
    common::bind_server_config_to_rg(pool, &format!("sc-{VSERVER}"), PARENT).await;

    for (user, group) in [
        (U_EMPTY, RG_EMPTY),
        (U_CHILD, CHILD),
        (U_LONER, LONER),
        (U_PARENT, PARENT),
    ] {
        common::seed_end_user(pool, user, T).await;
        common::add_direct_membership(pool, user, group, T).await;
    }
    upstream
}

fn person(user: i32) -> AuthContext {
    use brutor_gateway_core::models::auth::{AuthType, CredentialKind};
    AuthContext {
        credential_kind: CredentialKind::HumanSession,
        credential_assurance: None,
        credential_ref: None,
        credential_detail: Default::default(),
        identity_verdict: None,
        auth_type: AuthType::GatewayJwt,
        tenant_id: T.to_string(),
        gateway_user_id: Some(user.to_string()),
        gateway_username: None,
        gateway_tenant_id: None,
        idp_user_id: None,
        idp_username: None,
        idp_email: None,
        api_key_id: None,
        api_key_name: None,
        api_key_scope: None,
        api_key_group_id: None,
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        session_key: None,
        client_ip: None,
        resolved_group_id: None,
        actor_agent_id: None,
        session_token_type: None,
        agent_impl: Default::default(),
        admission_hold: None,
        fallback_admission: None,
    }
}

/// The groups the resolver says grant `user` the MCP server and the Virtual
/// MCP server.
async fn granting(pool: &PgPool, user: i32) -> (Vec<String>, Vec<String>) {
    let auth = person(user);
    let mcp = usage::resolve_all_mcp_server_groups(pool, &auth, T, SERVER)
        .await
        .expect("mcp");
    let virt = usage::resolve_all_virtual_server_groups(pool, &auth, T, VSERVER)
        .await
        .expect("virtual");
    (
        mcp.into_iter().map(|g| g.id).collect(),
        virt.into_iter().map(|g| g.id).collect(),
    )
}

async fn send(app: &Router, path: &str, user: i32, rpc: &str) -> (StatusCode, Value) {
    let jwt = common::make_portal_jwt(user, "mdd", T);
    let mut req: Request<Body> = common::build_post_request(
        path,
        json!({"jsonrpc": "2.0", "id": 1, "method": rpc, "params": {}}),
        Some(&jwt),
        Some(T),
    );
    req.headers_mut()
        .insert("accept", "application/json".parse().expect("accept"));
    let resp = app.clone().oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())),
    )
}

/// Every route that serves an MCP server answers `user` with `expected`.
async fn routes_answer(app: &Router, user: i32, expected: StatusCode, label: &str) {
    for (path, rpc) in [
        (format!("/v1/proxy/mcp/{SERVER}"), "tools/list"),
        (format!("/v1/proxy/mcp/{SERVER}"), "resources/list"),
        (format!("/v1/proxy/mcp/{SKILLS}"), "tools/list"),
        (format!("/v1/proxy/vmcp/{VSERVER}"), "tools/list"),
    ] {
        let (status, body) = send(app, &path, user, rpc).await;
        assert_eq!(status, expected, "{label}: {path} {rpc}: {body}");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_group_with_no_server_binding_reaches_no_server(pool: PgPool) {
    let _upstream = seed(&pool).await;
    assert_eq!(
        granting(&pool, U_EMPTY).await,
        (vec![], vec![]),
        "a group with no binding is granted nothing"
    );
    let app = common::edition_app(pool.clone());
    // A Community gateway serves no person's session at all.
    if !common::edition_composes("portal") {
        routes_answer(&app, U_EMPTY, StatusCode::UNAUTHORIZED, "Community").await;
        return;
    }
    routes_answer(&app, U_EMPTY, StatusCode::FORBIDDEN, "no binding").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_group_reaches_what_it_is_granted_and_what_it_inherits(pool: PgPool) {
    let _upstream = seed(&pool).await;
    assert_eq!(
        granting(&pool, U_PARENT).await,
        (vec![PARENT.to_string()], vec![PARENT.to_string()]),
        "granted"
    );
    assert_eq!(
        granting(&pool, U_CHILD).await,
        (vec![CHILD.to_string()], vec![CHILD.to_string()]),
        "inherited from the parent"
    );
    assert_eq!(
        granting(&pool, U_LONER).await,
        (vec![], vec![]),
        "a child that does not inherit reaches nothing of its parent's"
    );
    if !common::edition_composes("portal") {
        return;
    }
    let app = common::edition_app(pool.clone());
    routes_answer(&app, U_PARENT, StatusCode::OK, "granted").await;
    routes_answer(&app, U_CHILD, StatusCode::OK, "inherited").await;
    routes_answer(&app, U_LONER, StatusCode::FORBIDDEN, "not inherited").await;
}

/// A child that inherits its servers and has no binding of its own reaches
/// what its ancestors hold, and not one server more.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_inheriting_child_reaches_no_server_its_ancestors_do_not_hold(pool: PgPool) {
    let _upstream = seed(&pool).await;
    common::seed_mcp_server_with_base_url(
        &pool,
        "ms-mdd-elsewhere",
        T,
        "elsewhere",
        "https://elsewhere.example/mcp",
    )
    .await;
    common::seed_server_config(&pool, "sc-elsewhere", T, "ms-mdd-elsewhere").await;
    common::bind_server_config_to_rg(&pool, "sc-elsewhere", RG_EMPTY).await;
    for user in [U_CHILD, U_LONER, U_PARENT] {
        let granted =
            usage::resolve_all_mcp_server_groups(&pool, &person(user), T, "ms-mdd-elsewhere")
                .await
                .expect("mcp");
        assert!(granted.is_empty(), "user {user}: {granted:?}");
    }
}
