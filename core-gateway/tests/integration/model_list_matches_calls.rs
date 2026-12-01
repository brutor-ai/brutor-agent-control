// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The model list names exactly the models the credential may call.
//!
//! `GET /v1/proxy/llm/models` answered from its own reading of the caller's
//! groups: a group key's group and a person's memberships. An agent (a
//! workload token, the Brutor token it exchanged one for, or a key bound to
//! its identity) was either told it had no model at all, or was shown the
//! group's models although its own grants allow only some of them.
//!
//! The rule held here, for every kind of credential: the list is the set of
//! chat models that answer 200 on `POST /v1/proxy/llm/chat/completions` for
//! the same credential and headers, no fewer and not one more. The oracle is
//! the call itself, so the list cannot drift from the call path.

use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::workload_identity as wl;
use crate::common;

const T: &str = "tenant-mlc";
/// Holds [`PARENT_MODEL`]; [`RG`] inherits from it.
const PARENT: &str = "rg-mlc-parent";
/// The agents' group: holds `mlc-a` and `mlc-b`, inherits `mlc-p`.
const RG: &str = "rg-mlc";
/// Holds `mlc-x` only.
const RG_X: &str = "rg-mlc-x";
/// Holds `mlc-a`; its AI System is suspended.
const RG_SUSPENDED: &str = "rg-mlc-suspended";
const UNBOUND: &str = "rg-mlc-unbound";
/// Holds no model: a person whose groups hold none reaches no model.
const RG_EMPTY: &str = "rg-mlc-empty";
/// Child of [`PARENT`] that inherits from it and holds no model of its own.
const RG_CHILD: &str = "rg-mlc-child";

const MODEL_A: (&str, &str) = ("m-mlc-a", "mlc-a");
const MODEL_B: (&str, &str) = ("m-mlc-b", "mlc-b");
const PARENT_MODEL: (&str, &str) = ("m-mlc-p", "mlc-p");
const MODEL_X: (&str, &str) = ("m-mlc-x", "mlc-x");
/// Bound to no group.
const MODEL_FREE: (&str, &str) = ("m-mlc-free", "mlc-free");
const MODELS: [(&str, &str); 5] = [MODEL_A, MODEL_B, PARENT_MODEL, MODEL_X, MODEL_FREE];

/// Default-deny, member of [`RG`], granted `mlc-a`, `mlc-p` and `mlc-x`
/// (which its group does not hold), not `mlc-b` (which it does).
const AGENT: &str = "agent-mlc";
const SUB: &str = "spiffe://mlc.example/agent";
/// Default-deny, member of [`RG`], no grant, in dry-run: its calls are
/// recorded as would-blocks and served.
const DRY_AGENT: &str = "agent-mlc-dry";
const DRY_SUB: &str = "spiffe://mlc.example/dry";
const IDP: &str = "idp-mlc";
const ISSUER: &str = "https://idp.mlc.example/";
const KID: &str = "kid-mlc";
const USER: i32 = 7731;
/// A member of [`RG_EMPTY`] only.
const EMPTY_USER: i32 = 7732;
/// A member of [`RG_CHILD`] only.
const CHILD_USER: i32 = 7733;
/// The gateway's public URL in the test configuration: a Brutor token's
/// issuer and audience.
const PUBLIC_URL: &str = "http://localhost:8100";

struct World {
    _provider: MockServer,
    _jwks: MockServer,
}

async fn provider() -> MockServer {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "chatcmpl-mlc", "object": "chat.completion", "created": 1_700_000_000,
            "model": "mlc",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}
        })))
        .mount(&mock)
        .await;
    mock
}

async fn join(pool: &PgPool, agent: &str, group: &str) {
    sqlx::query(
        "INSERT INTO resource_group_agent_members (tenant_id, agent_id, group_id, joined_at) \
         VALUES ($1, $2, $3, clock_timestamp())",
    )
    .bind(T)
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("membership");
}

async fn grant(pool: &PgPool, agent: &str, model_name: &str) {
    sqlx::query(
        "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, enabled) \
         VALUES ($1, $2, $3, 'llm_call', $4, 'allow', true)",
    )
    .bind(format!("g-{agent}-{model_name}"))
    .bind(T)
    .bind(agent)
    .bind(model_name)
    .execute(pool)
    .await
    .expect("grant");
}

async fn seed(pool: &PgPool) -> World {
    let provider = provider().await;
    common::seed_tenant(pool, T).await;
    for group in [PARENT, RG, RG_X, RG_SUSPENDED, RG_EMPTY, RG_CHILD] {
        common::seed_resource_group(pool, group, T).await;
    }
    common::seed_unbound_system_group(pool, UNBOUND, T).await;
    common::set_group_parent(pool, RG, PARENT, &format!("/{PARENT}/{RG}"), 1).await;
    common::set_group_parent(pool, RG_CHILD, PARENT, &format!("/{PARENT}/{RG_CHILD}"), 1).await;
    sqlx::query("UPDATE resource_groups SET autonomy_level = 'suspended' WHERE id = $1")
        .bind(RG_SUSPENDED)
        .execute(pool)
        .await
        .expect("suspend");
    common::seed_llm_provider(pool, "prov-mlc", T, "openai").await;
    for (id, name) in MODELS {
        common::seed_llm_model_with_api_url(pool, id, T, "prov-mlc", name, &provider.uri()).await;
    }
    for (model, group) in [
        (MODEL_A.0, RG),
        (MODEL_B.0, RG),
        (PARENT_MODEL.0, PARENT),
        (MODEL_X.0, RG_X),
        (MODEL_A.0, RG_SUSPENDED),
    ] {
        common::bind_llm_model_to_rg(pool, model, group).await;
    }

    let jwks = wl::mock_jwks(KID).await;
    wl::seed_idp(pool, IDP, T, ISSUER, &format!("{}/jwks", jwks.uri())).await;
    wl::seed_agent_with_idp(pool, AGENT, T, IDP, SUB).await;
    wl::seed_agent_with_idp(pool, DRY_AGENT, T, IDP, DRY_SUB).await;
    sqlx::query("UPDATE agent_identities SET enforcement_mode = 'dry_run' WHERE id = $1")
        .bind(DRY_AGENT)
        .execute(pool)
        .await
        .expect("dry run");
    for agent in [AGENT, DRY_AGENT] {
        join(pool, agent, RG).await;
    }
    for model in [MODEL_A.1, PARENT_MODEL.1, MODEL_X.1] {
        grant(pool, AGENT, model).await;
    }

    common::seed_end_user(pool, USER, T).await;
    common::add_direct_membership(pool, USER, RG, T).await;
    common::add_direct_membership(pool, USER, RG_X, T).await;
    common::seed_end_user(pool, EMPTY_USER, T).await;
    common::add_direct_membership(pool, EMPTY_USER, RG_EMPTY, T).await;
    common::seed_end_user(pool, CHILD_USER, T).await;
    common::add_direct_membership(pool, CHILD_USER, RG_CHILD, T).await;

    brutor_gateway_core::services::token_service::signing_keys::clear_cache();
    let state = common::new_state(pool.clone());
    super::brutor_token_use::seed_token_key(pool, &state, T, 0, "active", None).await;
    World {
        _provider: provider,
        _jwks: jwks,
    }
}

fn workload_token(sub: &str) -> String {
    let exp = (common::db_now().unix_seconds() + 3600) as usize;
    wl::mint_token(ISSUER, sub, KID, exp)
}

/// A Brutor token for [`AGENT`] acting in [`RG`], as the exchange issues it.
fn brutor_token() -> String {
    use brutor_gateway_core::services::token_service::brutor_token;
    let issued = common::db_now().unix_seconds();
    let grant = brutor_token::Grant {
        tenant_id: T,
        agent_id: AGENT,
        acting_group_id: RG,
        idp_server_id: IDP,
        parent_subject: SUB,
        parent_exp: Some(issued + 900),
        policy_max_token_lifetime_s: 900,
    };
    let (claims, _) =
        brutor_token::claims(PUBLIC_URL, &grant, issued, &brutor_token::new_jti()).expect("claims");
    let pem = super::brutor_token_use::TEST_EC_KEYS[0].0;
    let signer = jsonwebtoken::EncodingKey::from_ec_pem(pem.as_bytes()).expect("the test key");
    brutor_token::sign(super::brutor_token_use::kid(0), &signer, &claims).expect("signed")
}

/// How a request carries its credential.
#[derive(Clone)]
struct Caller {
    label: &'static str,
    bearer: String,
    group_header: Option<&'static str>,
}

impl Caller {
    fn new(label: &'static str, bearer: String) -> Self {
        Self {
            label,
            bearer,
            group_header: None,
        }
    }

    fn in_group(mut self, group: &'static str) -> Self {
        self.group_header = Some(group);
        self
    }

    fn dress(&self, mut req: Request<Body>) -> Request<Body> {
        if let Some(group) = self.group_header {
            req.headers_mut()
                .insert("x-resource-group", group.parse().expect("group header"));
        }
        req
    }

    fn list(&self) -> Request<Body> {
        self.dress(common::build_get_request(
            "/v1/proxy/llm/models",
            Some(&self.bearer),
            Some(T),
        ))
    }

    fn retrieve(&self, model: &str) -> Request<Body> {
        self.dress(common::build_get_request(
            &format!("/v1/proxy/llm/models/{model}"),
            Some(&self.bearer),
            Some(T),
        ))
    }

    fn chat(&self, model_id: &str) -> Request<Body> {
        self.dress(common::build_post_request(
            "/v1/proxy/llm/chat/completions",
            json!({"model_id": model_id, "messages": [{"role": "user", "content": "hello"}]}),
            Some(&self.bearer),
            Some(T),
        ))
    }
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())),
    )
}

/// The names the list answers with.
async fn listed(app: &Router, caller: &Caller) -> BTreeSet<String> {
    let (status, body) = send(app, caller.list()).await;
    assert_eq!(status, StatusCode::OK, "{}: the list: {body}", caller.label);
    body["data"]
        .as_array()
        .unwrap_or_else(|| panic!("{}: no data array: {body}", caller.label))
        .iter()
        .map(|m| {
            // The provider is named (its slug is stamped after the load).
            assert_eq!(m["owned_by"], "openai", "{}: {m}", caller.label);
            m["id"].as_str().expect("an id").to_string()
        })
        .collect()
}

/// The names of the models a chat call is served for (the oracle).
async fn callable(app: &Router, caller: &Caller) -> BTreeSet<String> {
    let mut served = BTreeSet::new();
    for (id, name) in MODELS {
        let (status, body) = send(app, caller.chat(id)).await;
        match status {
            StatusCode::OK => {
                served.insert(name.to_string());
            }
            StatusCode::FORBIDDEN => {}
            other => panic!("{}: chat {name}: unexpected {other}: {body}", caller.label),
        }
    }
    served
}

fn names(models: &[(&str, &str)]) -> BTreeSet<String> {
    models.iter().map(|(_, name)| name.to_string()).collect()
}

async fn holds(app: &Router, caller: Caller, expected: &[(&str, &str)]) {
    let listed = listed(app, &caller).await;
    let callable = callable(app, &caller).await;
    assert_eq!(
        listed, callable,
        "{}: the list must name exactly the models the credential may call",
        caller.label
    );
    assert_eq!(listed, names(expected), "{}: the models", caller.label);
    // One model, retrieved by its id: found exactly when it is listed.
    for (id, name) in MODELS {
        let (status, body) = send(app, caller.retrieve(id)).await;
        let expected = if listed.contains(name) {
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        };
        assert_eq!(
            status, expected,
            "{}: retrieve {name}: {body}",
            caller.label
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_agents_workload_token_lists_what_its_group_holds_and_its_grants_allow(pool: PgPool) {
    let _world = seed(&pool).await;
    let app = common::edition_app(pool.clone());
    holds(
        &app,
        Caller::new("workload token", workload_token(SUB)),
        &[MODEL_A, PARENT_MODEL],
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_agents_brutor_token_lists_what_its_group_holds_and_its_grants_allow(pool: PgPool) {
    let _world = seed(&pool).await;
    let app = common::edition_app(pool.clone());
    holds(
        &app,
        Caller::new("Brutor token", brutor_token()),
        &[MODEL_A, PARENT_MODEL],
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_key_bound_to_an_agent_lists_what_its_group_holds_and_the_agents_grants_allow(
    pool: PgPool,
) {
    let _world = seed(&pool).await;
    let key = common::seed_api_key(&pool, T, RG, None, "key-mlc-agent").await;
    sqlx::query("UPDATE api_keys SET agent_id = $1 WHERE name = 'key-mlc-agent'")
        .bind(AGENT)
        .execute(&pool)
        .await
        .expect("bind the key to the agent");
    let app = common::edition_app(pool.clone());
    holds(
        &app,
        Caller::new("key bound to an agent", key),
        &[MODEL_A, PARENT_MODEL],
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_agent_in_dry_run_lists_what_its_calls_are_served(pool: PgPool) {
    let _world = seed(&pool).await;
    let app = common::edition_app(pool.clone());
    holds(
        &app,
        Caller::new("dry-run agent", workload_token(DRY_SUB)),
        &[MODEL_A, MODEL_B, PARENT_MODEL],
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_group_key_lists_what_its_group_holds(pool: PgPool) {
    let _world = seed(&pool).await;
    let key = common::seed_api_key(&pool, T, RG, None, "key-mlc-group").await;
    let app = common::edition_app(pool.clone());
    holds(
        &app,
        Caller::new("group key", key),
        &[MODEL_A, MODEL_B, PARENT_MODEL],
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_key_of_a_suspended_ai_system_lists_nothing(pool: PgPool) {
    let _world = seed(&pool).await;
    let key = common::seed_api_key(&pool, T, RG_SUSPENDED, None, "key-mlc-suspended").await;
    let app = common::edition_app(pool.clone());
    holds(&app, Caller::new("key of a suspended system", key), &[]).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_persons_key_lists_what_its_group_holds(pool: PgPool) {
    let _world = seed(&pool).await;
    let key = common::seed_api_key(&pool, T, RG, Some(USER), "key-mlc-person").await;
    let app = common::edition_app(pool.clone());
    holds(
        &app,
        Caller::new("personal key", key),
        &[MODEL_A, MODEL_B, PARENT_MODEL],
    )
    .await;
}

/// A person's session weighs their memberships. Only a gateway that serves
/// the Portal knows the session; a Community gateway refuses it on both
/// routes alike.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_person_lists_what_their_groups_hold_and_their_active_group_narrows_it(pool: PgPool) {
    let _world = seed(&pool).await;
    let app = common::edition_app(pool.clone());
    let jwt = common::make_portal_jwt(USER, "mlc-user", T);
    if !common::edition_composes("portal") {
        let caller = Caller::new("person, Community", jwt);
        assert_eq!(send(&app, caller.list()).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(
            send(&app, caller.chat(MODEL_A.0)).await.0,
            StatusCode::UNAUTHORIZED
        );
        return;
    }
    holds(
        &app,
        Caller::new("person, every group", jwt.clone()),
        &[MODEL_A, MODEL_B, PARENT_MODEL, MODEL_X],
    )
    .await;
    holds(
        &app,
        Caller::new("person, active group", jwt).in_group(RG_X),
        &[MODEL_X],
    )
    .await;
    // Models are denied by default: no group holding a model, no model,
    // and nothing billed to "the first group".
    holds(
        &app,
        Caller::new(
            "person whose groups hold no model",
            common::make_portal_jwt(EMPTY_USER, "mlc-empty", T),
        ),
        &[],
    )
    .await;
    // A group that holds no model of its own reaches what its ancestors
    // hold, and not one model more.
    holds(
        &app,
        Caller::new(
            "person in an inheriting child holding no model of its own",
            common::make_portal_jwt(CHILD_USER, "mlc-child", T),
        ),
        &[PARENT_MODEL],
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_platform_service_key_lists_what_some_active_group_holds(pool: PgPool) {
    let _world = seed(&pool).await;
    let key = common::seed_key(&pool, T, None, true, "key-mlc-platform").await;
    let app = common::edition_app(pool.clone());
    holds(
        &app,
        Caller::new("platform service key", key),
        &[MODEL_A, MODEL_B, PARENT_MODEL, MODEL_X],
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn with_the_models_switch_off_the_list_is_refused_as_every_call_is(pool: PgPool) {
    let _world = seed(&pool).await;
    sqlx::query("UPDATE tenants SET features = '{\"models\": false}'::json WHERE id = $1")
        .bind(T)
        .execute(&pool)
        .await
        .expect("switch models off");
    let key = common::seed_api_key(&pool, T, RG, None, "key-mlc-off").await;
    let app = common::edition_app(pool.clone());
    let caller = Caller::new("group key, models off", key);
    let (call, _) = send(&app, caller.chat(MODEL_A.0)).await;
    assert_eq!(call, StatusCode::FORBIDDEN);
    let (list, body) = send(&app, caller.list()).await;
    assert_eq!(list, StatusCode::FORBIDDEN, "{body}");
    let (one, body) = send(&app, caller.retrieve(MODEL_A.0)).await;
    assert_eq!(one, StatusCode::FORBIDDEN, "{body}");
}

/// A tenant administrator's session on the proxy: a subject that is no end
/// user is a member of no group. It lists no model, and its calls are
/// refused (403): never a 503 from reading memberships of a subject that
/// cannot hold any.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_subject_that_is_no_end_user_lists_nothing_and_is_refused_not_unavailable(pool: PgPool) {
    let _world = seed(&pool).await;
    let admin = crate::credential_surface_matrix::seed_admin(&pool, "mlc-admin", Some(T)).await;
    let jti = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO tenant_admin_sessions (id, tenant_id, admin_id, token_hash, risk_score, \
         expires_at, is_active) VALUES ($1, $2, $3, 'h', 0.0, NOW() + interval '1 hour', true)",
    )
    .bind(&jti)
    .bind(T)
    .bind(&admin)
    .execute(&pool)
    .await
    .expect("tenant admin session");
    let now = common::db_now().unix_seconds();
    let token = common::session_keys::mint(
        json!({"typ": "admin", "jti": jti, "user_id": admin, "username": "admin",
                "admin_type": "tenant", "tenant_id": T, "permissions": [],
                "exp": now + 600, "iat": now}),
    );
    let app = common::edition_app(pool.clone());
    holds(
        &app,
        Caller::new("tenant administrator", token.clone()),
        &[],
    )
    .await;
    // And on an MCP server of the tenant: no group grants it.
    common::seed_mcp_server_with_base_url(&pool, "ms-mlc", T, "ms-mlc", "http://127.0.0.1:9").await;
    common::seed_server_config(&pool, "sc-ms-mlc", T, "ms-mlc").await;
    common::bind_server_config_to_rg(&pool, "sc-ms-mlc", RG).await;
    let mut req = common::build_post_request(
        "/v1/proxy/mcp/ms-mlc",
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        Some(&token),
        Some(T),
    );
    req.headers_mut()
        .insert("accept", "application/json".parse().expect("accept"));
    let (status, body) = send(&app, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}
