// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Shared seed helpers + HTTP app builder for the DB-integration tests.
//!
//! Each helper inserts a minimal row — just the NOT NULL columns — so
//! tests can compose a tenant + resource group + user + end-user-group
//! topology in a few lines. All use `ON CONFLICT DO NOTHING` so they're
//! idempotent and safe to call from helper builders.

#![allow(dead_code)]

use brutor_time::UtcDateTime;
use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use sqlx::PgPool;

use brutor_gateway_core::builder::{Extension, Gateway, GatewayBuilder};
use brutor_gateway_core::config::AppConfig;
use brutor_gateway_core::middleware;
use brutor_gateway_core::routes;
use brutor_gateway_core::services::telemetry::TelemetryState;
use brutor_gateway_core::services::{AppState, SharedState};
use tower_http::cors::CorsLayer;

// --- The suite's Redis ------------------------------------------------------

/// The Redis the tests use: `TEST_REDIS_URL`, else the conventional local
/// one. Every test takes it from here: none names a database index of its own
/// (`tests/redis_isolation_guard.rs`), so a run is wherever its environment
/// points it, and two worktrees given two databases never meet.
pub fn test_redis_url() -> String {
    std::env::var("TEST_REDIS_URL").unwrap_or_else(|_| DEFAULT_TEST_REDIS_URL.to_string())
}

/// A connection to the suite's Redis, or a panic within seconds that names
/// the URL and `TEST_REDIS_URL`. `ConnectionManager::new` alone retries a
/// refused connection for as long as it is allowed to, so a test run with no
/// Redis would hang instead of failing: every test that needs the suite's
/// Redis connects through here.
pub async fn test_redis_manager() -> redis::aio::ConnectionManager {
    let url = test_redis_url();
    let client = redis::Client::open(url.as_str())
        .unwrap_or_else(|e| panic!("TEST_REDIS_URL {url} is not a Redis URL: {e}"));
    match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        redis::aio::ConnectionManager::new(client),
    )
    .await
    {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => panic!(
            "cannot connect to the test Redis at {url} (start one or set TEST_REDIS_URL): {e}"
        ),
        Err(_) => {
            panic!("the test Redis at {url} did not answer in 5s (start one or set TEST_REDIS_URL)")
        }
    }
}

/// Where the suite looks for Redis when `TEST_REDIS_URL` is unset.
pub const DEFAULT_TEST_REDIS_URL: &str = "redis://127.0.0.1:6379/15";

/// A namespace of this run's own for keys every writer shares (the spool
/// lists): the one every writer of this test process spools under by
/// default (`usage_spool::test_namespace`).
pub fn test_redis_namespace() -> String {
    brutor_gateway_core::services::usage_spool::test_namespace().to_string()
}

// ---------------------------------------------------------------------------
// Test app construction
// ---------------------------------------------------------------------------

// --- The composition seam -------------------
//
// What a test state is composed of is decided here and nowhere else in this
// suite: [`compose`] is the one place a state built by a helper becomes a
// gateway. Every helper goes through it.
//
// This suite runs against the composition of the edition that runs it
// (`crate::composition::extensions`): none in the Community workspace, the
// Enterprise distribution's in the Enterprise workspace, which re-runs these
// same files: one enforcement implementation, run on both compositions.
// [`build_test_state`] is that composition. A test that is about the
// Community default whatever the edition asks for it by name
// ([`build_community_test_state`], [`community_app`]).

/// `state` assembled by the builder with `extensions`, in the order given:
/// the state and the application over it.
pub fn compose(state: AppState, extensions: Vec<Box<dyn Extension>>) -> Gateway {
    record_composition(&extensions);
    GatewayBuilder::assemble(state, extensions).expect("the composition assembles")
}

/// The accounting of compositions: with
/// `BRUTOR_TEST_COMPOSITION_LOG=<file>` set, every state this seam composes
/// appends `binary<TAB>test<TAB>extension names` to that file, so "which
/// composition did each test run against" is read from a run and not from
/// the source. Unset (the default), nothing is written.
pub fn record_composition(extensions: &[Box<dyn Extension>]) {
    use std::io::Write;
    let Ok(file) = std::env::var("BRUTOR_TEST_COMPOSITION_LOG") else {
        return;
    };
    let test = std::env::var("NEXTEST_TEST_NAME").unwrap_or_else(|_| {
        std::thread::current()
            .name()
            .unwrap_or("unnamed")
            .to_string()
    });
    let binary = std::env::var("NEXTEST_BINARY_ID").unwrap_or_default();
    let names: Vec<&str> = extensions.iter().map(|e| e.name()).collect();
    let line = format!("{binary}\t{test}\t[{}]\n", names.join(","));
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)
        .and_then(|mut f| f.write_all(line.as_bytes()))
        .expect("the composition log is writable");
}

#[path = "../support/roots.rs"]
mod roots;

/// The root of the Community crate: where `src/`, `tests/fixtures/` and
/// `tests/migrations/` are. A file this suite reads is named from here, not
/// from the working directory: the Enterprise workspace runs these same
/// tests from its own directory. Where it is: `tests/support/roots.rs`.
pub fn community_root() -> &'static std::path::Path {
    static ROOT: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| roots::tree("community").expect("the Community root"))
}

/// The Control Plane's tree, for the tests that hold the gateway to what
/// the Control Plane reads (`tests/support/roots.rs`: a failure when it is
/// not found, unless `BRUTOR_TEST_SIBLINGS=optional`).
pub fn control_plane_root() -> Option<std::path::PathBuf> {
    roots::tree("control-plane")
}

/// The edition records of the repository, which are in no package: the
/// contract of the Cloud's tables among them.
pub fn edition_records() -> Option<std::path::PathBuf> {
    roots::tree("edition-records")
}

/// The root of the Enterprise workspace, where this run has one
/// (`tests/support/roots.rs`): `None` in a Community tree alone.
pub fn enterprise_root() -> Option<&'static std::path::Path> {
    static ROOT: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| roots::tree("enterprise")).as_deref()
}

/// The caller of a request a test authenticates directly, from the address
/// `ip`: no connection (`Caller::detached`), so the plain listener and no
/// client certificate.
pub fn caller(ip: Option<String>) -> routes::request::Caller {
    routes::request::Caller::detached(
        ip,
        axum::http::Method::POST,
        "/",
        std::sync::Arc::new(brutor_gateway_core::services::dpop::PopServices::new(
            "http://localhost:8100",
        )),
    )
}

/// A state as `AppState::new` leaves it. No Redis, no real upstream HTTP:
/// purely in-process.
///
/// The suite's A2A agents answer with the built-in demonstration handler
/// (`multi_turn_demo`), so demonstration handlers are enabled here; the test
/// of the default (`a2a_v1_handlers`) turns them off.
pub fn new_state(pool: PgPool) -> AppState {
    let mut config = AppConfig::for_test("postgresql://placeholder/replaced".to_string());
    config.a2a_demo_handlers_enabled = true;
    let state = AppState::new(
        config,
        pool,
        None,
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        TelemetryState {
            prometheus_handle: None,
        },
    );
    // The test session issuer keys: the sessions `session_keys::mint` signs
    // verify on this state, as the issuer keys of the database do in a
    // running gateway.
    session_keys::install(state.credential_verifiers.session_keys());
    state
}

#[path = "../support/session_keys.rs"]
pub mod session_keys;

/// The master secret of the test states' bootstrap keyring
/// (`AppConfig::for_test`): what keys the gateway's own tokens there.
pub const TEST_KEYRING_MASTER: &str = "test-encryption-key-32-chars-ok!";

/// A token of the gateway's own (an MCP session token) with `claims`,
/// signed as a gateway whose keyring is the bootstrap one of `master` signs
/// it, keyed by the tenant the claims name.
pub fn keyed_token(
    master: &str,
    purpose: brutor_gateway_core::services::encryption::Purpose,
    claims: &serde_json::Value,
) -> String {
    let encryption = brutor_gateway_core::services::encryption::EncryptionService::new(master);
    let tenant = claims["tenant_id"].as_str().unwrap_or_default().to_string();
    brutor_gateway_core::services::oauth_token_manager::keyed_jws::sign(
        &encryption,
        purpose,
        tenant.as_bytes(),
        claims,
    )
    .expect("a keyed test token")
}

/// The composition of the edition running this suite over `pool`: state and
/// application.
pub fn edition_gateway(pool: PgPool) -> Gateway {
    compose(new_state(pool), crate::composition::extensions())
}

/// [`build_test_state`] with the shared store at `TEST_REDIS_URL`: what a
/// test of a replica-shared feature (the run history) runs against.
pub async fn build_test_state_with_redis(pool: PgPool) -> SharedState {
    build_test_state_with_redis_at(pool, &test_redis_url()).await
}

/// [`build_test_state_with_redis`] with the shared store at `url` (a proxy
/// in front of the test Redis, to fail it on cue).
pub async fn build_test_state_with_redis_at(pool: PgPool, url: &str) -> SharedState {
    compose(
        new_state_with_redis_at(pool, url).await,
        crate::composition::extensions(),
    )
    .state
}

/// [`new_state`] with the shared store at `TEST_REDIS_URL`, not yet
/// composed: for a test that installs a seam of its own before composing.
pub async fn new_state_with_redis(pool: PgPool) -> AppState {
    new_state_with_redis_at(pool, &test_redis_url()).await
}

/// [`new_state_with_redis`] with the shared store at `url`.
pub async fn new_state_with_redis_at(pool: PgPool, url: &str) -> AppState {
    let url = url.to_owned();
    let client = redis::Client::open(url.as_str()).expect("redis url");
    let redis = redis::aio::ConnectionManager::new(client)
        .await
        .unwrap_or_else(|e| panic!("connect to the test Redis at {url} (set TEST_REDIS_URL): {e}"));
    AppState::new(
        AppConfig::for_test("postgresql://placeholder/replaced".to_string()),
        pool,
        Some(redis),
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        TelemetryState {
            prometheus_handle: None,
        },
    )
}

/// The application of the edition running this suite: what its binary
/// serves.
pub fn edition_app(pool: PgPool) -> Router {
    edition_gateway(pool).app
}

/// Does the edition running this suite compose the feature `name` (an
/// extension's name: `portal`, `multi_tenant`, …)? For the few cases that
/// hold one route to what each edition answers: a portal session or a system
/// administrator is refused as an unknown credential (401) by a Community
/// gateway and judged on its merits by an Enterprise one.
pub fn edition_composes(name: &str) -> bool {
    crate::composition::extensions()
        .iter()
        .any(|e| e.name() == name)
}

/// A Community assembly over `pool`: nothing installed, no extensions,
/// whatever edition runs the suite.
pub fn community_gateway(pool: PgPool) -> Gateway {
    compose(new_state(pool), Vec::new())
}

/// The application of a Community assembly.
pub fn community_app(pool: PgPool) -> Router {
    community_gateway(pool).app
}

/// Build a `SharedState` from a sqlx::test-supplied pool. No Redis, no
/// real upstream HTTP — purely in-process. The pool is wrapped in an
/// `Arc` and the state is ready to back a router.
///
/// The state of the edition running this suite ([`edition_gateway`]): in the
/// Community workspace a Community assembly, so the request-path hooks are
/// the Community defaults and a portal session is not a credential of it.
/// A human caller is an Enterprise matter; the tests here
/// sign in with an API key.
pub fn build_test_state(pool: PgPool) -> SharedState {
    edition_gateway(pool).state
}

/// [`build_test_state`] with its configuration changed by `configure` first.
pub fn build_test_state_with(pool: PgPool, configure: impl FnOnce(&mut AppConfig)) -> SharedState {
    let mut state = new_state(pool);
    configure(&mut state.config);
    compose(state, crate::composition::extensions()).state
}

/// A state as a Community assembly holds it: `AppState::new` and nothing
/// installed on it, whatever edition runs the suite. No portal
/// credential verifier, so a portal session is not a credential of it.
pub fn build_community_test_state(pool: PgPool) -> SharedState {
    community_gateway(pool).state
}

/// Build the MCP proxy sub-router under test.
pub fn build_mcp_app(state: SharedState) -> Router {
    Router::new()
        .nest("/v1/proxy/mcp", routes::mcp::router())
        // Production installs the request-scoped task-locals through
        // this layer (`main.rs`). Without it `record_consumed_approval`
        // and its siblings silently no-op, so a test harness that
        // omits it cannot observe the approval → action link at all —
        // which is exactly how a surface that never records the consumed approval
        // goes unnoticed.
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

/// Build a GET `Request<Body>` with `ConnectInfo<SocketAddr>` pre-set
/// in the request extensions and (optionally) JWT + tenant headers.
///
/// `tower::ServiceExt::oneshot` doesn't wrap requests in
/// `into_make_service_with_connect_info`, so routes that extract
/// `ConnectInfo<SocketAddr>` 500 with "Missing extension" unless the
/// extension is inserted manually first.
pub fn build_get_request(path: &str, jwt: Option<&str>, tenant_id: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method("GET").uri(path);
    if let Some(t) = tenant_id {
        builder = builder.header("X-Tenant-ID", t);
    }
    if let Some(j) = jwt {
        builder = builder.header("authorization", format!("Bearer {j}"));
    }
    let mut req = builder.body(Body::empty()).expect("build request");
    let peer: SocketAddr = "127.0.0.1:55555".parse().expect("peer addr");
    req.extensions_mut().insert(ConnectInfo(peer));
    req
}

/// Mint a portal user's session (signed with the test Portal issuer key,
/// [`session_keys`]).
pub fn make_portal_jwt(user_id: i32, username: &str, tenant_id: &str) -> String {
    make_portal_jwt_issued_at(
        user_id,
        username,
        tenant_id,
        UtcDateTime::now().unix_seconds(),
    )
}

pub fn make_portal_jwt_issued_at(
    user_id: i32,
    username: &str,
    tenant_id: &str,
    issued_at: i64,
) -> String {
    // The shape every issuer mints: `typ` and a `jti`. Portal auth refuses a
    // portal token without a jti, so a fixture without one would test a
    // token production never issues.
    session_keys::mint(serde_json::json!({
        "typ": "portal",
        "jti": uuid::Uuid::new_v4().to_string(),
        "user_id": user_id.to_string(),
        "tenant_id": tenant_id,
        "username": username,
        "user_type": "end_user",
        "exp": UtcDateTime::now().unix_seconds() + 3600,
        "iat": issued_at,
    }))
}

// ---------------------------------------------------------------------------
// Core topology seeders (tenant, resource group, user, EUG)
// ---------------------------------------------------------------------------

pub async fn seed_tenant(pool: &PgPool, id: &str) {
    // Drop the process-global per-tenant caches before seeding.
    //
    // `sqlx::test` gives each test its OWN throwaway database but they all
    // share one process, and several services now memoise per tenant id
    // (compliance profiles, `store_bodies`). Tests reuse tenant ids like
    // `tenant-comp` across databases, so without this the first test to run
    // caches its answer and every later test reading the same id gets it —
    // which surfaces as compliance tags that are inexplicably empty, in a
    // test whose own database plainly has the profile.
    //
    // Belongs here rather than in each test: any test that seeds a tenant is
    // by definition starting from a fresh database for that id.
    brutor_gateway_core::services::compliance::invalidate(id);
    brutor_gateway_core::services::data_retention::invalidate(id);

    sqlx::query(
        "INSERT INTO tenants (id, name, display_name, primary_contact_email, \
         is_active, is_default, is_trial, suspended, features, settings) \
         VALUES ($1, $1, $1, 'admin@test.local', true, false, false, false, \
                 '{}'::json, '{}'::json) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("seed_tenant");
}

pub async fn seed_resource_group(pool: &PgPool, id: &str, tenant_id: &str) {
    sqlx::query(
        "INSERT INTO resource_groups (id, tenant_id, hierarchy_level, \
         inherit_from_parent, name, is_active, is_system) \
         VALUES ($1, $2, 0, false, $1, true, false) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .execute(pool)
    .await
    .expect("seed_resource_group");
}

/// The lifecycle stage an AI System is born in: the control plane creates
/// every AI System `proposed` and only its lifecycle gate moves it. The table
/// holds the rule as `ck_resource_groups_ai_system_lifecycle_stage` (an AI
/// System always has a stage). Not a production stage
/// (`identity_policy::PRODUCTION_STAGES`), so a system a test does not place
/// is judged as no stage was ever set.
pub const AI_SYSTEM_BIRTH_STAGE: &str = "proposed";

/// Make the existing group `id` an AI System of `kind` (`None`: no kind), in
/// [`AI_SYSTEM_BIRTH_STAGE`]. The one way a test makes an AI System
/// (`tests/ai_system_seed_guard.rs`): a group seeded however the test needs,
/// then this.
pub async fn make_ai_system(pool: &PgPool, id: &str, kind: Option<&str>) {
    make_ai_system_in_stage(pool, id, kind, AI_SYSTEM_BIRTH_STAGE).await;
}

/// Insert a top-level AI System `id` of `kind` (named `id`, inheriting from
/// its parent, active), in [`AI_SYSTEM_BIRTH_STAGE`]. Idempotent, as
/// [`seed_resource_group`].
pub async fn seed_ai_system(pool: &PgPool, id: &str, tenant_id: &str, kind: Option<&str>) {
    sqlx::query(
        "INSERT INTO resource_groups (id, tenant_id, hierarchy_level, \
         inherit_from_parent, name, is_active, is_system) \
         VALUES ($1, $2, 0, true, $1, true, false) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .execute(pool)
    .await
    .expect("seed_ai_system");
    make_ai_system(pool, id, kind).await;
}

/// [`make_ai_system`] in a lifecycle stage of the test's choosing.
pub async fn make_ai_system_in_stage(pool: &PgPool, id: &str, kind: Option<&str>, stage: &str) {
    let made = sqlx::query(
        "UPDATE resource_groups SET group_type = 'AI_SYSTEM', system_kind = $2, \
         lifecycle_stage = $3 WHERE id = $1",
    )
    .bind(id)
    .bind(kind)
    .bind(stage)
    .execute(pool)
    .await
    .expect("make_ai_system");
    assert_eq!(made.rows_affected(), 1, "make_ai_system: no group {id}");
}

/// Takes the keys and triggers off `table` that hold its links to one tenant
/// (`app/database/tenant_links.py` of the Control Plane): for a test of what
/// the gateway makes of a row that points across two tenants all the same.
pub async fn take_links_across_tenants(pool: &PgPool, table: &str) {
    let keys: Vec<String> = sqlx::query_scalar(
        "SELECT conname::text FROM pg_constraint \
          WHERE contype = 'f' AND conrelid = to_regclass($1) AND confrelid <> 'tenants'::regclass",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .expect("the keys of the table");
    for key in keys {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE {table} DROP CONSTRAINT {key}"
        )))
        .execute(pool)
        .await
        .expect("drop a key");
    }
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE {table} DISABLE TRIGGER USER"
    )))
    .execute(pool)
    .await
    .expect("disable the triggers");
}

/// Insert a fact extractor of the AI System `group_id`: the values read out
/// of `action`'s result in `phase`. `name` is the extractor's name, unique in
/// its system (`uq_run_fact_extractors_name`, `ck_run_fact_extractors_name`:
/// lowercase letters, digits and inner hyphens). Returns its id.
pub async fn seed_run_fact_extractor(
    pool: &PgPool,
    tenant_id: &str,
    group_id: &str,
    name: &str,
    action: &str,
    phase: &str,
    facts: &serde_json::Value,
) -> String {
    let id = format!("rfx_{}", ulid::Ulid::new().to_string().to_lowercase());
    sqlx::query(
        "INSERT INTO run_fact_extractors (id, tenant_id, group_id, name, action, phase, facts) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&id)
    .bind(tenant_id)
    .bind(group_id)
    .bind(name)
    .bind(action)
    .bind(phase)
    .bind(facts)
    .execute(pool)
    .await
    .expect("seed_run_fact_extractor");
    id
}

pub async fn seed_end_user(pool: &PgPool, id: i32, tenant_id: &str) {
    sqlx::query(
        "INSERT INTO end_users (id, tenant_id, username, password_hash, \
         is_verified, is_active, totp_enabled) \
         VALUES ($1, $2, $3, 'x', true, true, false) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(format!("user-{id}"))
    .execute(pool)
    .await
    .expect("seed_end_user");
}

/// Link `subject` of identity provider `idp` to end user `user` of `tenant_id`
/// (a federation link the person made), as the Portal's connect writes it.
/// Answers the link's id.
pub async fn seed_idp_link(
    pool: &PgPool,
    tenant_id: &str,
    user: i32,
    idp: &str,
    subject: &str,
) -> String {
    sqlx::query_scalar(
        "INSERT INTO end_user_idp_links \
         (id, tenant_id, end_user_id, idp_server_id, idp_subject, linked_by) \
         VALUES (gen_random_uuid()::text, $1, $2, $3, $4, 'person') RETURNING id",
    )
    .bind(tenant_id)
    .bind(user)
    .bind(idp)
    .bind(subject)
    .fetch_one(pool)
    .await
    .expect("seed_idp_link")
}

/// Remove every federation link of end user `user`.
pub async fn remove_idp_links(pool: &PgPool, user: i32) {
    sqlx::query("DELETE FROM end_user_idp_links WHERE end_user_id = $1")
        .bind(user)
        .execute(pool)
        .await
        .expect("remove_idp_links");
}

pub async fn seed_end_user_group(pool: &PgPool, id: &str, tenant_id: &str, name: &str) {
    sqlx::query(
        "INSERT INTO end_user_groups (id, tenant_id, name, source) \
         VALUES ($1, $2, $3, 'manual') \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(name)
    .execute(pool)
    .await
    .expect("seed_end_user_group");
}

pub async fn add_user_to_eug(pool: &PgPool, eug_id: &str, user_id: i32) {
    sqlx::query(
        "INSERT INTO end_user_group_members \
         (end_user_group_id, end_user_id, created_at, source) \
         VALUES ($1, $2, now(), 'manual') \
         ON CONFLICT DO NOTHING",
    )
    .bind(eug_id)
    .bind(user_id)
    .execute(pool)
    .await
    .expect("add_user_to_eug");
}

pub async fn bind_eug_to_rg(pool: &PgPool, eug_id: &str, rg_id: &str) {
    sqlx::query(
        "INSERT INTO resource_group_end_user_groups \
         (resource_group_id, end_user_group_id, created_at, created_by) \
         VALUES ($1, $2, now(), 'test') \
         ON CONFLICT DO NOTHING",
    )
    .bind(rg_id)
    .bind(eug_id)
    .execute(pool)
    .await
    .expect("bind_eug_to_rg");
}

pub async fn add_direct_membership(pool: &PgPool, user_id: i32, group_id: &str, tenant_id: &str) {
    sqlx::query(
        "INSERT INTO resource_group_memberships (tenant_id, user_id, group_id) \
         VALUES ($1, $2, $3) \
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(user_id)
    .bind(group_id)
    .execute(pool)
    .await
    .expect("add_direct_membership");
}

// ---------------------------------------------------------------------------
// MCP server + server_config + binding seeders
// ---------------------------------------------------------------------------

/// Insert a minimal `mcp_servers` row. Sets the required base_url +
/// endpoint path; the test doesn't actually hit the upstream.
pub async fn seed_mcp_server(pool: &PgPool, id: &str, tenant_id: &str, name: &str) {
    sqlx::query(
        "INSERT INTO mcp_servers (id, tenant_id, name, base_url, mcp_endpoint_path, enabled) \
         VALUES ($1, $2, $3, 'http://test.local', '/mcp', true) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(name)
    .execute(pool)
    .await
    .expect("seed_mcp_server");
}

/// Insert an `idp_servers` row with the issuer `https://idp.test.local`.
/// `registration_endpoint` controls whether CIMD bridging is advertised
/// (needs DCR upstream). A tenant's OIDC issuers are unique: a second IdP
/// of the same tenant is seeded with [`seed_idp_with_issuer`].
pub async fn seed_idp(
    pool: &PgPool,
    id: &str,
    tenant_id: &str,
    authorization_endpoint: Option<&str>,
    registration_endpoint: Option<&str>,
) {
    seed_idp_with_issuer(
        pool,
        id,
        tenant_id,
        "https://idp.test.local",
        authorization_endpoint,
        registration_endpoint,
    )
    .await;
}

/// [`seed_idp`] with its own issuer.
pub async fn seed_idp_with_issuer(
    pool: &PgPool,
    id: &str,
    tenant_id: &str,
    issuer: &str,
    authorization_endpoint: Option<&str>,
    registration_endpoint: Option<&str>,
) {
    sqlx::query(
        "INSERT INTO idp_servers \
         (id, tenant_id, name, issuer, type, authorization_endpoint, token_endpoint, \
          registration_endpoint, supports_pkce, supports_refresh_tokens, \
          supports_client_credentials, token_endpoint_auth_methods, scopes_supported, \
          response_types_supported, grant_types_supported, discovery_cache_ttl, \
          enabled, verified, protocol) \
         VALUES ($1, $2, $1, $5, 'oidc', $3, \
                 'https://idp.test.local/token', $4, true, true, false, \
                 '[]'::json, '[]'::json, '[]'::json, '[]'::json, 3600, true, false, 'oidc') \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(authorization_endpoint)
    .bind(registration_endpoint)
    .bind(issuer)
    .execute(pool)
    .await
    .expect("seed_idp");
}

/// Insert a `server_configs` row that points at the given mcp_server.
pub async fn seed_server_config(pool: &PgPool, id: &str, tenant_id: &str, mcp_server_id: &str) {
    sqlx::query(
        "INSERT INTO server_configs \
         (id, tenant_id, name, priority, is_default, enabled, usage_count, mcp_server_id) \
         VALUES ($1, $2, $1, 0, false, true, 0, $3) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(mcp_server_id)
    .execute(pool)
    .await
    .expect("seed_server_config");
}

/// Bind a server_config to a resource_group via the join table.
pub async fn bind_server_config_to_rg(pool: &PgPool, server_config_id: &str, rg_id: &str) {
    sqlx::query(
        "INSERT INTO resource_group_server_configs \
         (id, resource_group_id, server_config_id, created_at) \
         VALUES (concat('rgsc-', $1, '-', $2), $2, $1, now()) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(server_config_id)
    .bind(rg_id)
    .execute(pool)
    .await
    .expect("bind_server_config_to_rg");
}

// ---------------------------------------------------------------------------
// LLM provider + model + binding seeders
// ---------------------------------------------------------------------------

pub async fn seed_llm_provider(pool: &PgPool, id: &str, tenant_id: &str, key: &str) {
    sqlx::query(
        "INSERT INTO llm_providers (id, tenant_id, key, display_name, enabled, is_system) \
         VALUES ($1, $2, $3, $3, true, false) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(key)
    .execute(pool)
    .await
    .expect("seed_llm_provider");
}

/// Insert a minimal `llm_model` row. `mode` defaults to `chat`.
pub async fn seed_llm_model(
    pool: &PgPool,
    id: &str,
    tenant_id: &str,
    provider_id: &str,
    name: &str,
) {
    sqlx::query(
        "INSERT INTO llm_model \
         (id, tenant_id, name, provider_id, model_name, mode, \
          api_url_auto_discovered, thinking_enabled, enabled, health_status) \
         VALUES ($1, $2, $3, $4, $3, 'chat', false, false, true, 'healthy') \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(name)
    .bind(provider_id)
    .execute(pool)
    .await
    .expect("seed_llm_model");
}

/// Set the `mcp_global_limits` JSON column on a resource_group.
/// Caller supplies the full JSON shape (`{"per_tool": {...}, ...}`).
pub async fn set_mcp_global_limits(pool: &PgPool, rg_id: &str, limits: serde_json::Value) {
    sqlx::query("UPDATE resource_groups SET mcp_global_limits = $2::json WHERE id = $1")
        .bind(rg_id)
        .bind(limits)
        .execute(pool)
        .await
        .expect("set_mcp_global_limits");
}

pub async fn set_llm_global_limits(pool: &PgPool, rg_id: &str, limits: serde_json::Value) {
    sqlx::query("UPDATE resource_groups SET llm_global_limits = $2::json WHERE id = $1")
        .bind(rg_id)
        .bind(limits)
        .execute(pool)
        .await
        .expect("set_llm_global_limits");
}

pub async fn set_skill_global_limits(pool: &PgPool, rg_id: &str, limits: serde_json::Value) {
    sqlx::query("UPDATE resource_groups SET skill_global_limits = $2::json WHERE id = $1")
        .bind(rg_id)
        .bind(limits)
        .execute(pool)
        .await
        .expect("set_skill_global_limits");
}

/// Set a group's parent + hierarchy_path so ancestor-rollup enforcement
/// (`enforce_ancestor_budgets`, which aggregates descendant usage by
/// `ancestry_path` prefix) and `collect_effective_limits` (which walks
/// `parent_group_id`) have a real tree to traverse.
pub async fn set_group_parent(
    pool: &PgPool,
    rg_id: &str,
    parent_id: &str,
    hierarchy_path: &str,
    hierarchy_level: i32,
) {
    sqlx::query(
        "UPDATE resource_groups \
         SET parent_group_id = $2, hierarchy_path = $3, hierarchy_level = $4, \
             inherit_from_parent = true \
         WHERE id = $1",
    )
    .bind(rg_id)
    .bind(parent_id)
    .bind(hierarchy_path)
    .bind(hierarchy_level)
    .execute(pool)
    .await
    .expect("set_group_parent");
}

/// Insert one `usage_logs` row. Mirrors the columns the quota SUM/COUNT
/// helpers read: `tenant_id`, `group_id`, `resource_type`, `resource_id`,
/// `total_tokens`, `estimated_cost`, `created_at` (the window column), plus
/// `ancestry_path` for ancestor-rollup tests. `request_id` is auto-unique
/// (it's the `ON CONFLICT` key on this table).
#[allow(clippy::too_many_arguments)]
pub async fn insert_usage_log(
    pool: &PgPool,
    tenant_id: &str,
    group_id: &str,
    ancestry_path: Option<&str>,
    resource_type: &str,
    resource_id: &str,
    total_tokens: i32,
    estimated_cost: f64,
    created_at: UtcDateTime,
) {
    sqlx::query(
        "INSERT INTO usage_logs \
         (tenant_id, group_id, ancestry_path, resource_type, resource_id, \
          total_tokens, estimated_cost, currency, is_inherited, request_id, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'USD', false, $8, $9)",
    )
    .bind(tenant_id)
    .bind(group_id)
    .bind(ancestry_path)
    .bind(resource_type)
    .bind(resource_id)
    .bind(total_tokens)
    .bind(estimated_cost)
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(created_at)
    .execute(pool)
    .await
    .expect("insert_usage_log");
}

/// Load a `ResourceGroup` row by id — the integration tests for the
/// usage module need the full struct (not just the id) because
/// `enforce_mcp_rate_limits` reads its limit columns.
pub async fn load_resource_group(
    pool: &PgPool,
    id: &str,
) -> brutor_gateway_core::models::db::ResourceGroup {
    sqlx::query_as::<_, brutor_gateway_core::models::db::ResourceGroup>(
        "SELECT *, group_type::text AS group_type FROM resource_groups WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("load_resource_group")
}

/// Insert an `llm_model` row pointing at a custom `api_url`. Use this
/// instead of `seed_llm_model` when the test needs the proxy to call a
/// wiremock server. Sets `provider` slug via `provider_id` resolution.
pub async fn seed_llm_model_with_api_url(
    pool: &PgPool,
    id: &str,
    tenant_id: &str,
    provider_id: &str,
    model_name: &str,
    api_url: &str,
) {
    seed_named_llm_model_with_api_url(
        pool,
        id,
        tenant_id,
        provider_id,
        model_name,
        model_name,
        api_url,
    )
    .await;
}

/// [`seed_llm_model_with_api_url`] with a name of its own: a model's name is
/// unique in its tenant (`uq_llm_model_tenant_name`), so two models that call
/// the same upstream model (the members of a routing group) need two names.
pub async fn seed_named_llm_model_with_api_url(
    pool: &PgPool,
    id: &str,
    tenant_id: &str,
    provider_id: &str,
    name: &str,
    model_name: &str,
    api_url: &str,
) {
    sqlx::query(
        "INSERT INTO llm_model \
         (id, tenant_id, name, provider_id, model_name, mode, \
          api_url, api_url_auto_discovered, thinking_enabled, enabled, health_status) \
         VALUES ($1, $2, $3, $4, $5, 'chat', $6, false, false, true, 'healthy') \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(name)
    .bind(provider_id)
    .bind(model_name)
    .bind(api_url)
    .execute(pool)
    .await
    .expect("seed_named_llm_model_with_api_url");
}

/// Seed an `llm_model` with a custom `mode` (chat / embedding / image /
/// audio_speech / audio_transcribe) pointing `api_url` at a mock. Used by the
/// model-level fallback tests to exercise every non-chat mode.
pub async fn seed_llm_model_with_mode(
    pool: &PgPool,
    id: &str,
    tenant_id: &str,
    provider_id: &str,
    model_name: &str,
    api_url: &str,
    mode: &str,
) {
    sqlx::query(
        "INSERT INTO llm_model \
         (id, tenant_id, name, provider_id, model_name, mode, \
          api_url, api_url_auto_discovered, thinking_enabled, enabled, health_status) \
         VALUES ($1, $2, $3, $4, $3, $6, $5, false, false, true, 'healthy') \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(model_name)
    .bind(provider_id)
    .bind(api_url)
    .bind(mode)
    .execute(pool)
    .await
    .expect("seed_llm_model_with_mode");
}

/// Set a model's ordered `fallback_models` chain (list of model ids) — the
/// model-level failover chain the proxy walks when this model errors.
pub async fn set_model_fallback_models(pool: &PgPool, model_id: &str, fallback_ids: &[&str]) {
    let chain = serde_json::json!(fallback_ids);
    sqlx::query("UPDATE llm_model SET fallback_models = $1 WHERE id = $2")
        .bind(chain)
        .bind(model_id)
        .execute(pool)
        .await
        .expect("set_model_fallback_models");
}

/// Insert an `llm_routing_group` row + the matching virtual `llm_model`
/// row (id `rg-<group-id>`, mode `routing`) the gateway-control service
/// creates. Tests can then bind the virtual model to a resource_group
/// just like a real model and assert that the portal models endpoint
/// surfaces it. The caller must have already seeded a provider row that
/// the virtual model can FK to (production seeds a synthetic
/// "routing_group" provider on first creation — for tests, reuse any
/// existing provider).
pub async fn seed_routing_group(
    pool: &PgPool,
    group_id: &str,
    tenant_id: &str,
    provider_id: &str,
    mode: &str,
) {
    sqlx::query(
        "INSERT INTO llm_routing_group \
         (id, tenant_id, name, mode, enabled) \
         VALUES ($1, $2, $1, $3, true) \
         ON CONFLICT (tenant_id, id) DO NOTHING",
    )
    .bind(group_id)
    .bind(tenant_id)
    .bind(mode)
    .execute(pool)
    .await
    .expect("seed_routing_group");

    // Virtual llm_model row, so the portal can dispatch directly to the
    // routing group via the same model-id path it uses for real models. The
    // Control Plane gives it an id of its own; this one can be said in a test.
    let virtual_id = format!("rg-{group_id}");
    sqlx::query(
        "INSERT INTO llm_model \
         (id, tenant_id, name, provider_id, model_name, mode, routing_group_id, \
          api_url_auto_discovered, thinking_enabled, enabled, health_status) \
         VALUES ($1, $2, $3, $4, $3, 'routing', $5, false, false, true, 'healthy') \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(&virtual_id)
    .bind(tenant_id)
    .bind(group_id)
    .bind(provider_id)
    .bind(group_id)
    .execute(pool)
    .await
    .expect("seed_routing_group virtual llm_model");
}

/// Install a keyring whose active version has a generated key id (`kr-` and
/// 12 hex digits): what an installation runs on once its keyring was
/// initialised or rotated. A test state's bootstrap keyring has no active
/// version, so it issues no run handle.
pub async fn install_issuing_keyring(state: &SharedState) -> String {
    use brutor_gateway_core::services::encryption::keyring::{
        self, Backends, Keyring, LocalBackend, MemorySink, rotation,
    };
    let local = LocalBackend::new(state.config.encryption_key.as_bytes()).unwrap();
    let sink = MemorySink::new();
    let now = keyring::now();
    let doc = rotation::init(&local, local.key_ref(), now, &sink)
        .await
        .unwrap();
    let kid = doc.versions[0].kid.clone();
    let backends = Backends::new().with(std::sync::Arc::new(local));
    let ring = Keyring::load(&doc, &backends, "test", &sink).await.unwrap();
    state.encryption.keyring().replace_initial(ring, now);
    kid
}

/// The principal the gateway keys the runs and sessions of the holder of
/// `bearer` (an API key, a session or a token, sent as `Authorization:
/// Bearer`) by: what its authentication makes of it, through the gateway's
/// own authentication and principal.
pub async fn bearer_principal(
    state: &brutor_gateway_core::services::SharedState,
    tenant_id: &str,
    bearer: &str,
) -> String {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "authorization",
        format!("Bearer {bearer}").parse().expect("a header value"),
    );
    let caller = brutor_gateway_core::routes::request::Caller::detached(
        Some("127.0.0.1".into()),
        axum::http::Method::POST,
        "/v1/proxy/llm/chat/completions",
        state.pop.clone(),
    );
    let auth = brutor_gateway_core::services::auth::authenticate_request(
        &headers,
        tenant_id,
        &state.db,
        &state.credential_verifiers,
        &caller,
        true,
    )
    .await
    .expect("the bearer authenticates");
    brutor_gateway_core::services::run_identity::principal_ref(&auth)
        .expect("the bearer's holder has a principal")
}

/// The `root_task_id` the gateway derives for the run the holder of
/// `bearer` asserts as `run` ([`process_run`] of it, as the tests send it).
pub async fn bearer_run_root(
    state: &brutor_gateway_core::services::SharedState,
    tenant_id: &str,
    bearer: &str,
    run: &str,
) -> String {
    let principal = bearer_principal(state, tenant_id, bearer).await;
    asserted_run_root(state, tenant_id, &principal, &process_run(run))
}

/// `run` made unique to this test process. The run counters live in the
/// shared Redis for a day, and a principal's asserted run is the same run in
/// every process that asserts it: an agent identity a test seeds under a
/// fixed id would otherwise find the runs an earlier execution left.
pub fn process_run(run: &str) -> String {
    static PROCESS: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| ulid::Ulid::new().to_string());
    format!("{run}-{}", *PROCESS)
}

/// The `root_task_id` the gateway derives for the run `principal` asserts
/// as `run` (`X-Brutor-Run-Id`) in `tenant_id`.
pub fn asserted_run_root(
    state: &brutor_gateway_core::services::SharedState,
    tenant_id: &str,
    principal: &str,
    run: &str,
) -> String {
    brutor_gateway_core::services::a2a_delegation::derive_asserted_root(
        brutor_gateway_core::services::run_identity::asserted_id_key(state, tenant_id)
            .expect("the keyring gives the asserted-id key")
            .key
            .expose(),
        principal,
        run,
    )
    .to_string()
}

/// Insert a group-scoped API key. Returns the raw key the caller sends in
/// the `Authorization: Bearer …` header. The DB stores the SHA-256 hash
/// of the raw key, matching the production hashing scheme in
/// `services/auth.rs::authenticate_request`.
pub async fn seed_api_key(
    pool: &PgPool,
    tenant_id: &str,
    group_id: &str,
    user_id: Option<i32>,
    name: &str,
) -> String {
    use sha2::{Digest, Sha256};
    // Random-ish suffix derived from the test name so parallel sqlx::test
    // runs don't collide on the api_keys primary key.
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let raw = format!("sk_brutor_api_test_{suffix}");
    let hash = format!("{:x}", Sha256::digest(raw.as_bytes()));
    sqlx::query(
        "INSERT INTO api_keys \
         (id, tenant_id, key_hash, key_prefix, name, scope, user_id, group_id, \
          enabled, revoked, usage_count) \
         VALUES ($1, $2, $3, $4, $5, 'group', $6, $7, true, false, 0)",
    )
    .bind(format!("key-{suffix}"))
    .bind(tenant_id)
    .bind(&hash)
    .bind(&raw[..raw.len().min(20)])
    .bind(name)
    .bind(user_id)
    .bind(group_id)
    .execute(pool)
    .await
    .expect("seed_api_key");
    raw
}

/// The principal the gateway names the API key `raw` by
/// (`run_identity::principal_ref`): `agent:<id>` for a key bound to an
/// agent, else `api_key:<id>`. What a delegation chain is issued for when
/// the gateway hands it to this key's caller.
pub async fn principal_of_key(pool: &PgPool, raw: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = format!("{:x}", Sha256::digest(raw.as_bytes()));
    let (id, agent): (String, Option<String>) =
        sqlx::query_as("SELECT id, agent_id FROM api_keys WHERE key_hash = $1")
            .bind(&hash)
            .fetch_one(pool)
            .await
            .expect("the key is seeded");
    match agent.filter(|a| !a.is_empty()) {
        Some(agent) => format!("agent:{agent}"),
        None => format!("api_key:{id}"),
    }
}

/// The principal of a key [`seed_api_key`] made and no agent was bound to
/// (`api_key:<id>`; the id is the key's own suffix). [`principal_of_key`]
/// reads any key's.
pub fn seeded_key_principal(raw: &str) -> String {
    let suffix = raw
        .strip_prefix("sk_brutor_api_test_")
        .expect("a key seed_api_key made");
    format!("api_key:key-{suffix}")
}

/// A delegation chain's headers, signed with `tenant_key` as the gateway
/// issues it now for `principal` (the caller that presents it).
pub fn chain_headers_for(
    chain: &brutor_gateway_core::services::call_chain::CallChain,
    tenant_key: &brutor_gateway_core::services::encryption::keyring::DerivedKey,
    principal: &str,
) -> Vec<(&'static str, String)> {
    chain.to_header_pairs(
        tenant_key,
        &brutor_gateway_core::services::call_chain::Issue::now(Some(principal)),
    )
}

/// Seed a **shared** API key as the control plane actually emits it:
/// `scope='global'` with a `group_id` and NO `user_id` — i.e.
/// "accessible by all users of the bound group" (admin UI access_mode
/// `shared`). This is distinct from [`seed_api_key`], which uses the
/// `scope='group'` value the control plane never produces. Group-scoped
/// attribution (cost, governance, compliance tags) must work for this
/// shape exactly as it does for a portal JWT user.
pub async fn seed_shared_group_api_key(
    pool: &PgPool,
    tenant_id: &str,
    group_id: &str,
    name: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let raw = format!("sk_brutor_api_test_{suffix}");
    let hash = format!("{:x}", Sha256::digest(raw.as_bytes()));
    sqlx::query(
        "INSERT INTO api_keys \
         (id, tenant_id, key_hash, key_prefix, name, scope, user_id, group_id, \
          enabled, revoked, usage_count) \
         VALUES ($1, $2, $3, $4, $5, 'global', NULL, $6, true, false, 0)",
    )
    .bind(format!("key-{suffix}"))
    .bind(tenant_id)
    .bind(&hash)
    .bind(&raw[..raw.len().min(20)])
    .bind(name)
    .bind(group_id)
    .execute(pool)
    .await
    .expect("seed_shared_group_api_key");
    raw
}

/// Seed an API key with full control over the group binding and the
/// platform flag. `group_id: None` with `platform: false` is a key no group
/// governs (the core refuses it); with `platform: true` it is the platform
/// service key the control plane seeds (`system-health-check`).
pub async fn seed_key(
    pool: &PgPool,
    tenant_id: &str,
    group_id: Option<&str>,
    platform: bool,
    name: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let raw = format!("sk_brutor_api_test_{suffix}");
    let hash = format!("{:x}", Sha256::digest(raw.as_bytes()));
    sqlx::query(
        "INSERT INTO api_keys \
         (id, tenant_id, key_hash, key_prefix, name, scope, user_id, group_id, \
          enabled, revoked, usage_count, is_platform_service) \
         VALUES ($1, $2, $3, $4, $5, 'global', NULL, $6, true, false, 0, $7)",
    )
    .bind(format!("key-{suffix}"))
    .bind(tenant_id)
    .bind(&hash)
    .bind(&raw[..raw.len().min(20)])
    .bind(name)
    .bind(group_id)
    .bind(platform)
    .execute(pool)
    .await
    .expect("seed_key");
    raw
}

/// `GET {path}` (`/health` or `/healthz`) of `app` as the platform: the
/// detail (`criticals`, `components`, `trust_bundles`, `stats`), which a
/// probe without a credential is not answered. Seeds a tenant and its
/// platform service key in `state`'s database.
pub async fn health_detail(
    state: &SharedState,
    app: &Router,
    path: &str,
) -> (axum::http::StatusCode, serde_json::Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let tenant = format!("tenant-health-{}", uuid::Uuid::new_v4().simple());
    seed_tenant(&state.db, &tenant).await;
    let key = seed_key(&state.db, &tenant, None, true, "health-detail").await;
    let mut request = Request::get(path)
        .header("authorization", format!("Bearer {key}"))
        .body(Body::empty())
        .expect("request");
    let peer: SocketAddr = "127.0.0.1:55555".parse().expect("peer");
    request.extensions_mut().insert(ConnectInfo(peer));
    let response = app.clone().oneshot(request).await.expect("router");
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

/// The tenant's Unbound system group, as the control plane seeds it.
pub async fn seed_unbound_system_group(pool: &PgPool, id: &str, tenant_id: &str) {
    sqlx::query(
        "INSERT INTO resource_groups (id, tenant_id, hierarchy_level, \
         inherit_from_parent, name, is_active, is_system) \
         VALUES ($1, $2, 0, false, 'Unbound', true, true)",
    )
    .bind(id)
    .bind(tenant_id)
    .execute(pool)
    .await
    .expect("seed_unbound_system_group");
}

/// Build a POST `Request<Body>` with `ConnectInfo<SocketAddr>` extension
/// pre-set + JSON body + optional auth/tenant headers.
pub fn build_post_request(
    path: &str,
    body: serde_json::Value,
    api_key: Option<&str>,
    tenant_id: Option<&str>,
) -> axum::http::Request<axum::body::Body> {
    let mut builder = axum::http::Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json");
    if let Some(t) = tenant_id {
        builder = builder.header("X-Tenant-ID", t);
    }
    if let Some(k) = api_key {
        builder = builder.header("authorization", format!("Bearer {k}"));
    }
    let body_bytes = serde_json::to_vec(&body).expect("serialize body");
    let mut req = builder
        .body(axum::body::Body::from(body_bytes))
        .expect("build request");
    let peer: std::net::SocketAddr = "127.0.0.1:55555".parse().expect("peer addr");
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(peer));
    req
}

/// Seed an MCP server with a custom `base_url` (so the proxy talks to a
/// wiremock instead of a real MCP). Sets `mcp_endpoint_path=""` so the
/// proxy forwards to `{base_url}` verbatim without doubling the path.
pub async fn seed_mcp_server_with_base_url(
    pool: &PgPool,
    id: &str,
    tenant_id: &str,
    name: &str,
    base_url: &str,
) {
    sqlx::query(
        "INSERT INTO mcp_servers \
         (id, tenant_id, name, base_url, mcp_endpoint_path, enabled) \
         VALUES ($1, $2, $3, $4, '', true) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(name)
    .bind(base_url)
    .execute(pool)
    .await
    .expect("seed_mcp_server_with_base_url");
}

/// Stamp a region on an existing mcp_server row. Used by the
/// residency tests to flip a server between allowed and blocked
/// without resetting the rest of the topology.
pub async fn set_mcp_server_region(pool: &PgPool, id: &str, region: &str) {
    sqlx::query("UPDATE mcp_servers SET region = $1 WHERE id = $2")
        .bind(region)
        .bind(id)
        .execute(pool)
        .await
        .expect("set_mcp_server_region");
}

/// Stamp a region on an existing llm_provider row. Used by the
/// LLM residency tests for the same reason as
/// `set_mcp_server_region` — flip allowed vs blocked without
/// re-seeding the rest of the topology.
pub async fn set_llm_provider_region(pool: &PgPool, id: &str, region: &str) {
    sqlx::query("UPDATE llm_providers SET region = $1 WHERE id = $2")
        .bind(region)
        .bind(id)
        .execute(pool)
        .await
        .expect("set_llm_provider_region");
}

/// Stamp a data_residency profile on an existing tenant row.
/// `profile` is a JSON value matching the
/// `services::residency::ResidencyProfile` shape (allowed_regions
/// + block_global). Pass `serde_json::Value::Null` to clear.
pub async fn set_tenant_residency(pool: &PgPool, tenant_id: &str, profile: serde_json::Value) {
    sqlx::query("UPDATE tenants SET data_residency = $1 WHERE id = $2")
        .bind(&profile)
        .bind(tenant_id)
        .execute(pool)
        .await
        .expect("set_tenant_residency");
}

/// Stamp the tenant's compliance_profile JSONB. Used by the
/// Feature 5 integration tests to flip which regimes are
/// declared without re-seeding the rest of the topology.
/// Declare a tenant's compliance frameworks.
///
/// Invalidates the process-wide profile cache: tests share one process, and a
/// 60s-TTL'd "no profile" answer cached by an earlier case would otherwise
/// outlive this write and make the tagging assertions flaky-by-ordering.
pub async fn set_tenant_compliance_profile(
    pool: &PgPool,
    tenant_id: &str,
    profile: serde_json::Value,
) {
    sqlx::query("UPDATE tenants SET compliance_profile = $1 WHERE id = $2")
        .bind(&profile)
        .bind(tenant_id)
        .execute(pool)
        .await
        .expect("set_tenant_compliance_profile");
    brutor_gateway_core::services::compliance::invalidate(tenant_id);
}

/// Stamp eu_ai_act_risk_tier on a resource group. Mirror of the
/// residency / region helpers above.
pub async fn set_rg_eu_ai_act_tier(pool: &PgPool, rg_id: &str, tier: &str) {
    sqlx::query("UPDATE resource_groups SET eu_ai_act_risk_tier = $1 WHERE id = $2")
        .bind(tier)
        .bind(rg_id)
        .execute(pool)
        .await
        .expect("set_rg_eu_ai_act_tier");
}

/// Set the group-wide `llm_global_governance` JSONB column (the admin "LLM
/// Global Governance" form — parameter caps that apply to every model in the
/// group).
/// Price a model. Both values are USD per ONE MILLION tokens, matching the
/// catalog column semantics — a test that treats them as per-token is off by
/// six orders of magnitude and will pass or fail for the wrong reason.
pub async fn set_llm_model_costs(pool: &PgPool, model_id: &str, input: f64, output: f64) {
    sqlx::query(
        "UPDATE llm_model SET cost_per_input_token = $2, cost_per_output_token = $3 WHERE id = $1",
    )
    .bind(model_id)
    .bind(input)
    .bind(output)
    .execute(pool)
    .await
    .expect("set model costs");
}

/// The operating envelope `llm_hot_path_latency` declares on its group, for
/// `runs` measured and warm-up requests.
///
/// Every measured model call is a run of its own, and the principal ceilings
/// are always on (`max_open_runs_per_principal`, 50 by default;
/// `max_new_runs_per_window`, 200 an hour), so the measurement declares
/// both at `runs`: no request is refused, and the path measured is the one a
/// group with an envelope takes. `BRUTOR_BENCH_ENVELOPE` (a JSON object)
/// adds terms or overrides these. A measurement of more runs than a group
/// may hold open (`MAX_OPEN_RUNS_PER_PRINCIPAL`) refuses to start rather
/// than be refused part-way.
pub fn bench_envelope(runs: usize) -> serde_json::Value {
    use brutor_gateway_core::services::run_budget::{
        MAX_OPEN_RUNS_PER_PRINCIPAL, TERM_MAX_NEW_RUNS_PER_WINDOW, TERM_MAX_OPEN_RUNS_PER_PRINCIPAL,
    };
    assert!(
        runs as i64 <= MAX_OPEN_RUNS_PER_PRINCIPAL,
        "{runs} runs: a group holds at most {MAX_OPEN_RUNS_PER_PRINCIPAL} open; \
         lower BRUTOR_BENCH_WARMUP / BRUTOR_BENCH_REQUESTS"
    );
    let mut envelope = serde_json::json!({
        TERM_MAX_OPEN_RUNS_PER_PRINCIPAL: runs,
        TERM_MAX_NEW_RUNS_PER_WINDOW: runs,
    });
    if let Ok(declared) = std::env::var("BRUTOR_BENCH_ENVELOPE") {
        let declared: serde_json::Value =
            serde_json::from_str(&declared).expect("BRUTOR_BENCH_ENVELOPE is JSON");
        let serde_json::Value::Object(terms) = declared else {
            panic!("BRUTOR_BENCH_ENVELOPE is a JSON object");
        };
        for (term, value) in terms {
            envelope[term] = value;
        }
    }
    envelope
}

/// The protocol of `benches/README.md` ("Hot-path latency measurement") runs
/// as written: 200 warm-up and 2,000 measured model calls, each a run of its
/// own, with no variable set. The
/// principal ceilings are always on (50 open runs, 200 new runs an hour by
/// default), so the measurement declares ceilings that admit every one of
/// its runs, and refuses to start when it would need more than a group may
/// declare.
#[test]
fn hot_path_benches_admit_every_measured_run() {
    use brutor_gateway_core::services::run_budget::{MAX_OPEN_RUNS_PER_PRINCIPAL, RunCaps};
    for runs in [2_200, 20_000] {
        let caps = RunCaps::from_envelope(Some(&bench_envelope(runs)));
        assert!(
            caps.principal.max_open_runs >= runs as i64,
            "{runs} runs held open, ceiling {}",
            caps.principal.max_open_runs
        );
        assert!(
            caps.principal.new_runs.max >= runs as i64,
            "{runs} runs started in the window, ceiling {}",
            caps.principal.new_runs.max
        );
    }
    let too_many = MAX_OPEN_RUNS_PER_PRINCIPAL as usize + 1;
    assert!(
        std::panic::catch_unwind(|| bench_envelope(too_many)).is_err(),
        "a measurement of more runs than a group may hold open refuses to start"
    );
}

/// Declare an AI System's operating envelope — the per-RUN ceilings
/// (`max_calls_per_run`, `max_cost_per_run`, ...) `run_budget` reads.
pub async fn set_rg_operating_envelope(pool: &PgPool, rg_id: &str, envelope: serde_json::Value) {
    sqlx::query("UPDATE resource_groups SET operating_envelope = $2::jsonb WHERE id = $1")
        .bind(rg_id)
        .bind(envelope.to_string())
        .execute(pool)
        .await
        .expect("set operating_envelope");
    // The caps cache is process-wide and 60s-TTL'd, so a test that seeds an
    // envelope after some other test has already read this group id would
    // otherwise see the stale answer.
    brutor_gateway_core::services::run_budget::invalidate(rg_id);
}

pub async fn set_rg_llm_governance(pool: &PgPool, rg_id: &str, governance: serde_json::Value) {
    sqlx::query("UPDATE resource_groups SET llm_global_governance = $1::jsonb WHERE id = $2")
        .bind(governance.to_string())
        .bind(rg_id)
        .execute(pool)
        .await
        .expect("set_rg_llm_governance");
}

/// Set the group-wide `skill_global_governance` JSONB column
/// (execution_mode / max_concurrent_executions / max_tool_calls_per_execution).
pub async fn set_rg_skill_governance(pool: &PgPool, rg_id: &str, governance: serde_json::Value) {
    sqlx::query("UPDATE resource_groups SET skill_global_governance = $1::jsonb WHERE id = $2")
        .bind(governance.to_string())
        .bind(rg_id)
        .execute(pool)
        .await
        .expect("set_rg_skill_governance");
}

/// The group's default approval window (`None` clears it).
pub async fn set_rg_approval_window(pool: &PgPool, rg_id: &str, seconds: Option<i32>) {
    sqlx::query("UPDATE resource_groups SET approval_window_seconds = $1 WHERE id = $2")
        .bind(seconds)
        .bind(rg_id)
        .execute(pool)
        .await
        .expect("set_rg_approval_window");
}

/// The tenant's default approval window (`None` clears it).
pub async fn set_tenant_approval_window(pool: &PgPool, tenant_id: &str, seconds: Option<i32>) {
    sqlx::query("UPDATE tenants SET default_approval_window_seconds = $1 WHERE id = $2")
        .bind(seconds)
        .bind(tenant_id)
        .execute(pool)
        .await
        .expect("set_tenant_approval_window");
}

/// Make `child` a child of `parent` (both already seeded).
pub async fn set_rg_parent(pool: &PgPool, child: &str, parent: &str) {
    sqlx::query("UPDATE resource_groups SET parent_group_id = $1 WHERE id = $2")
        .bind(parent)
        .bind(child)
        .execute(pool)
        .await
        .expect("set_rg_parent");
}

/// Set the group-wide `mcp_global_governance` JSONB column
/// (default_tool_access / default_resource_access / ...).
pub async fn set_rg_mcp_governance(pool: &PgPool, rg_id: &str, governance: serde_json::Value) {
    sqlx::query("UPDATE resource_groups SET mcp_global_governance = $1::jsonb WHERE id = $2")
        .bind(governance.to_string())
        .bind(rg_id)
        .execute(pool)
        .await
        .expect("set_rg_mcp_governance");
}

/// Set an MCP server's tenant-wide `tenant_governance` (the console's
/// Policies tab: `default_*_access`, `approval_timeout_seconds`); `None`
/// clears it to NULL.
pub async fn set_mcp_server_tenant_governance(
    pool: &PgPool,
    server_id: &str,
    governance: Option<serde_json::Value>,
) {
    sqlx::query("UPDATE mcp_servers SET tenant_governance = $1::json WHERE id = $2")
        .bind(governance.map(|g| g.to_string()))
        .bind(server_id)
        .execute(pool)
        .await
        .expect("set_mcp_server_tenant_governance");
}

/// Add a per-capability access filter row for a (group, server config).
pub async fn set_mcp_capability_filter(
    pool: &PgPool,
    tenant_id: &str,
    rg_id: &str,
    server_config_id: &str,
    capability_type: &str,
    capability_name: &str,
    access: &str,
) {
    set_mcp_capability_filter_with_timeout(
        pool,
        tenant_id,
        rg_id,
        server_config_id,
        capability_type,
        capability_name,
        access,
        None,
    )
    .await;
}

/// [`set_mcp_capability_filter`] with an explicit `approval_timeout_seconds`.
/// The control plane accepts the timeout on any access level, so an
/// `enabled` row can carry one too.
#[allow(clippy::too_many_arguments)]
pub async fn set_mcp_capability_filter_with_timeout(
    pool: &PgPool,
    tenant_id: &str,
    rg_id: &str,
    server_config_id: &str,
    capability_type: &str,
    capability_name: &str,
    access: &str,
    approval_timeout_seconds: Option<i32>,
) {
    sqlx::query(
        "INSERT INTO resource_group_mcp_capabilities \
         (id, tenant_id, resource_group_id, server_config_id, capability_type, \
          capability_name, access, approval_timeout_seconds, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now(), now()) \
         ON CONFLICT DO NOTHING",
    )
    .bind(format!("cap-{rg_id}-{capability_name}"))
    .bind(tenant_id)
    .bind(rg_id)
    .bind(server_config_id)
    .bind(capability_type)
    .bind(capability_name)
    .bind(access)
    .bind(approval_timeout_seconds)
    .execute(pool)
    .await
    .expect("set_mcp_capability_filter_with_timeout");
}

/// Set the group-wide per-mode `media_global_governance` JSONB column.
pub async fn set_rg_media_governance(pool: &PgPool, rg_id: &str, governance: serde_json::Value) {
    sqlx::query("UPDATE resource_groups SET media_global_governance = $1::jsonb WHERE id = $2")
        .bind(governance.to_string())
        .bind(rg_id)
        .execute(pool)
        .await
        .expect("set_rg_media_governance");
}

/// Set the group-wide per-mode `media_global_limits` JSONB column.
pub async fn set_rg_media_limits(pool: &PgPool, rg_id: &str, limits: serde_json::Value) {
    sqlx::query("UPDATE resource_groups SET media_global_limits = $1::jsonb WHERE id = $2")
        .bind(limits.to_string())
        .bind(rg_id)
        .execute(pool)
        .await
        .expect("set_rg_media_limits");
}

/// Set the per-(group, model) LLM `limits` override on the
/// `resource_group_llm_models` binding row.
pub async fn set_rg_model_limits(
    pool: &PgPool,
    model_id: &str,
    rg_id: &str,
    limits: serde_json::Value,
) {
    sqlx::query(
        "UPDATE resource_group_llm_models SET limits = $1::json \
         WHERE llm_model_id = $2 AND resource_group_id = $3",
    )
    .bind(limits.to_string())
    .bind(model_id)
    .bind(rg_id)
    .execute(pool)
    .await
    .expect("set_rg_model_limits");
}

/// Set the per-(group, server) MCP `limits` override on the
/// `resource_group_server_configs` binding row.
pub async fn set_rg_server_limits(
    pool: &PgPool,
    server_config_id: &str,
    rg_id: &str,
    limits: serde_json::Value,
) {
    sqlx::query(
        "UPDATE resource_group_server_configs SET limits = $1::json \
         WHERE server_config_id = $2 AND resource_group_id = $3",
    )
    .bind(limits.to_string())
    .bind(server_config_id)
    .bind(rg_id)
    .execute(pool)
    .await
    .expect("set_rg_server_limits");
}

/// Set the per-(group, skill) `limits` override on the
/// `resource_group_agent_skills` binding row.
pub async fn set_rg_skill_limits(
    pool: &PgPool,
    skill_id: &str,
    rg_id: &str,
    limits: serde_json::Value,
) {
    sqlx::query(
        "UPDATE resource_group_agent_skills SET limits = $1::json \
         WHERE agent_skill_id = $2 AND resource_group_id = $3",
    )
    .bind(limits.to_string())
    .bind(skill_id)
    .bind(rg_id)
    .execute(pool)
    .await
    .expect("set_rg_skill_limits");
}

// ---------------------------------------------------------------------------
// TENANT-WIDE per-resource control setters (the `tenant_limits` /
// `tenant_governance` columns — one aggregate across ALL resource groups for
// a given resource, read by the `enforce_*_tenant_*` paths).
// ---------------------------------------------------------------------------

/// Set `llm_model.tenant_limits` (LLM tenant-wide quota / rate / throughput /
/// concurrency — aggregated across every RG that uses the model).
pub async fn set_llm_tenant_limits(pool: &PgPool, model_id: &str, limits: serde_json::Value) {
    sqlx::query("UPDATE llm_model SET tenant_limits = $1::json WHERE id = $2")
        .bind(limits.to_string())
        .bind(model_id)
        .execute(pool)
        .await
        .expect("set_llm_tenant_limits");
}

/// Set `llm_model.tenant_governance` (per-model tenant-wide governance folded
/// into `collect_effective_llm_governance`).
pub async fn set_llm_tenant_governance(
    pool: &PgPool,
    model_id: &str,
    governance: serde_json::Value,
) {
    sqlx::query("UPDATE llm_model SET tenant_governance = $1::json WHERE id = $2")
        .bind(governance.to_string())
        .bind(model_id)
        .execute(pool)
        .await
        .expect("set_llm_tenant_governance");
}

/// Set `mcp_servers.tenant_limits` (MCP tenant + tenant-tool rate — aggregated
/// across every RG that reaches the server).
pub async fn set_mcp_tenant_limits(pool: &PgPool, server_id: &str, limits: serde_json::Value) {
    sqlx::query("UPDATE mcp_servers SET tenant_limits = $1::json WHERE id = $2")
        .bind(limits.to_string())
        .bind(server_id)
        .execute(pool)
        .await
        .expect("set_mcp_tenant_limits");
}

/// Set `agent_skills.tenant_limits` (skill tenant-wide execution quota).
pub async fn set_skill_tenant_limits(pool: &PgPool, skill_id: &str, limits: serde_json::Value) {
    sqlx::query("UPDATE agent_skills SET tenant_limits = $1::json WHERE id = $2")
        .bind(limits.to_string())
        .bind(skill_id)
        .execute(pool)
        .await
        .expect("set_skill_tenant_limits");
}

/// Insert a per-(group, model) `resource_group_llm_governance` override row
/// (Models → <model> → Limits). `collect_effective_llm_governance` merges this
/// most-restrictive with the group-wide column and the model tenant default.
pub async fn set_rg_model_governance(
    pool: &PgPool,
    tenant_id: &str,
    rg_id: &str,
    model_id: &str,
    governance: serde_json::Value,
) {
    sqlx::query(
        "INSERT INTO resource_group_llm_governance \
         (id, tenant_id, resource_group_id, llm_model_id, governance, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, NOW(), NOW()) \
         ON CONFLICT (id) DO UPDATE SET governance = EXCLUDED.governance",
    )
    .bind(format!("rglg-{rg_id}-{model_id}"))
    .bind(tenant_id)
    .bind(rg_id)
    .bind(model_id)
    .bind(governance)
    .execute(pool)
    .await
    .expect("set_rg_model_governance");
}

/// Seed an `audio_speech` media usage row in `proxy_logs` (the source
/// `enforce_media_quota` aggregates), dated now, for the given group.
pub async fn seed_media_proxy_log(
    pool: &PgPool,
    tenant_id: &str,
    rg_id: &str,
    audio_chars: i64,
    cost_usd: f64,
) {
    let id = format!("pl-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO proxy_logs \
         (id, tenant_id, timestamp, proxy_type, end_user_session_id, http_method, endpoint, \
          success, resource_group_id, media_audio_chars, llm_estimated_cost_usd, created_at) \
         VALUES ($1, $2, now(), 'llm', 'sess', 'POST', '/v1/proxy/llm/audio/speech', \
                 true, $3, $4, $5, now())",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(rg_id)
    .bind(audio_chars)
    .bind(cost_usd)
    .execute(pool)
    .await
    .expect("seed_media_proxy_log");
}

/// Stamp phi_resource=true on a resource group.
pub async fn set_rg_phi_resource(pool: &PgPool, rg_id: &str, phi: bool) {
    sqlx::query("UPDATE resource_groups SET phi_resource = $1 WHERE id = $2")
        .bind(phi)
        .bind(rg_id)
        .execute(pool)
        .await
        .expect("set_rg_phi_resource");
}

/// Build the MCP proxy sub-router under test.
pub fn build_mcp_proxy_app(state: SharedState) -> Router {
    Router::new()
        .nest("/v1/proxy/mcp", routes::mcp::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        // Production installs the request-scoped task-locals through
        // this layer (`main.rs`). Without it `record_consumed_approval`
        // and its siblings silently no-op, so a test harness that
        // omits it cannot observe the approval → action link at all —
        // which is exactly how a surface that never records the consumed approval
        // goes unnoticed.
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(state)
}

/// Build the inbound OAuth sub-router under test (mounted at
/// `/v1/proxy/oauth` in prod). Covers the CIMD authorize bridge routes.
pub fn build_oauth_app(state: SharedState) -> Router {
    Router::new()
        .nest("/v1/proxy/oauth", routes::oauth::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(state)
}

/// Build the A2A v1.0 inbound sub-router under test (mounted at `/a2a` in prod,
/// e.g. `/a2a/{tenant}/{card}/message:send`).
pub fn build_a2a_v1_app(state: SharedState) -> Router {
    Router::new()
        .nest("/a2a", routes::a2a_v1::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        // Production installs the request-scoped task-locals through
        // this layer (`main.rs`). Without it `record_consumed_approval`
        // and its siblings silently no-op, so a test harness that
        // omits it cannot observe the approval → action link at all —
        // which is exactly how a surface that never records the consumed approval
        // goes unnoticed.
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(state)
}

/// Seed a minimal enabled agent card (no signature; trust_tier `unsigned`).
pub async fn seed_agent_card(pool: &PgPool, id: &str, tenant_id: &str, name: &str) {
    sqlx::query(
        "INSERT INTO agent_cards \
         (id, tenant_id, name, version, card_json, protocol_version, trust_tier, \
          enabled, created_at, updated_at) \
         VALUES ($1, $2, $3, '1.0.0', '{}'::json, '1.0', 'unsigned', true, now(), now()) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(name)
    .execute(pool)
    .await
    .expect("seed_agent_card");
}

/// Bind an agent card to a resource group (so the caller's RG may invoke it).
pub async fn bind_agent_card_to_rg(pool: &PgPool, card_id: &str, rg_id: &str) {
    sqlx::query(
        "INSERT INTO resource_group_agent_cards \
         (id, resource_group_id, agent_card_id, created_at) \
         VALUES (concat('rgac-', $1, '-', $2), $2, $1, now()) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(card_id)
    .bind(rg_id)
    .execute(pool)
    .await
    .expect("bind_agent_card_to_rg");
}

/// Build the LLM proxy sub-router under test.
pub fn build_llm_app(state: SharedState) -> Router {
    Router::new()
        .nest("/v1/proxy/llm", routes::llm::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        // Production installs the request-scoped task-locals through
        // this layer (`main.rs`). Without it `record_consumed_approval`
        // and its siblings silently no-op, so a test harness that
        // omits it cannot observe the approval → action link at all —
        // which is exactly how a surface that never records the consumed approval
        // goes unnoticed.
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(state)
}

/// Mount the Anthropic-native surface (`/v1/messages`) for testing the
/// `/v1/messages` handler's guardrail wiring directly (it does NOT share
/// `routes::llm`'s OpenAI handler).
pub fn build_anthropic_app(state: SharedState) -> Router {
    Router::new()
        .nest("/v1", routes::anthropic::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        // The request-scoped task-locals, as production installs them
        // (`app.rs`): the model step and the response's headers.
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(state)
}

/// Mount the Gemini-native surface (`/v1beta/models/{model}:{action}`).
pub fn build_gemini_app(state: SharedState) -> Router {
    Router::new()
        .merge(routes::gemini::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(state)
}

/// Mount the multimodal + skill surfaces (image-gen, audio TTS/STT, skills)
/// at their production paths, for testing per-mode guardrail wiring.
pub fn build_multimodal_app(state: SharedState) -> Router {
    Router::new()
        .nest("/v1/proxy/llm/images/generations", routes::images::router())
        .nest("/v1/proxy/llm/audio/speech", routes::audio_speech::router())
        .nest(
            "/v1/proxy/llm/audio/transcriptions",
            routes::audio_transcribe::router(),
        )
        .nest("/v1/proxy/llm/video/generations", routes::video::router())
        .nest("/v1/proxy/llm/video/jobs", routes::video::jobs_router())
        .nest("/v1/proxy/files", routes::files::router())
        .nest("/v1/proxy/skills", routes::skills::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        // Production installs the request-scoped task-locals through
        // this layer (`main.rs`). Without it `record_consumed_approval`
        // and its siblings silently no-op, so a test harness that
        // omits it cannot observe the approval → action link at all —
        // which is exactly how a surface that never records the consumed approval
        // goes unnoticed.
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(state)
}

/// Set a model's `mode` (the multimodal handlers require an exact match:
/// `audio_transcription` / `audio_speech` / `image_generation`). The chat
/// seed helpers hardcode `mode='chat'`.
pub async fn set_model_mode(pool: &PgPool, model_id: &str, mode: &str) {
    sqlx::query("UPDATE llm_model SET mode = $1 WHERE id = $2")
        .bind(mode)
        .bind(model_id)
        .execute(pool)
        .await
        .expect("set_model_mode");
}

/// Seed a published agent_skill without files. `md_content` + `description`
/// become the skill's "output" scanned by the skill_output guardrail on the
/// REST `/v1/proxy/skills/execute` path (no sandbox runs on that path).
///
/// A published version's content is fixed by the database (it refuses a file
/// written to it), so a skill with scripts, resources or assets is seeded with
/// [`seed_agent_skill_draft`], given its files, then [`publish_seeded_skill`].
pub async fn seed_agent_skill(
    pool: &PgPool,
    id: &str,
    tenant_id: &str,
    name: &str,
    md_content: &str,
    description: &str,
) {
    seed_agent_skill_draft(pool, id, tenant_id, name, md_content, description).await;
    publish_seeded_skill(pool, id).await;
}

/// Seed a draft agent_skill: the caller adds its files and then publishes it
/// with [`publish_seeded_skill`].
pub async fn seed_agent_skill_draft(
    pool: &PgPool,
    id: &str,
    tenant_id: &str,
    name: &str,
    md_content: &str,
    description: &str,
) {
    seed_agent_skill_export_draft(pool, id, tenant_id, name, md_content, description, false).await;
}

/// Publish a seeded draft: the database records its content manifest and
/// content hash and fixes its content and files from then on.
pub async fn publish_seeded_skill(pool: &PgPool, id: &str) {
    sqlx::query("UPDATE agent_skills SET status = 'PUBLISHED'::skillstatus WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("publish_seeded_skill");
}

/// Like `seed_agent_skill` (published, no files) but lets the caller flip
/// `distribution_enabled` (standard distribution).
pub async fn seed_agent_skill_export(
    pool: &PgPool,
    id: &str,
    tenant_id: &str,
    name: &str,
    md_content: &str,
    description: &str,
    distribution_enabled: bool,
) {
    seed_agent_skill_export_draft(
        pool,
        id,
        tenant_id,
        name,
        md_content,
        description,
        distribution_enabled,
    )
    .await;
    publish_seeded_skill(pool, id).await;
}

/// The `brutor.skill.yaml` the control plane renders for a version's settings
/// (`agent_skill_format/sidecar.py`, `render_sidecar`), for the settings a
/// seeded version has: its version, its disclosure mode (`progressive`,
/// `execute` or `both`), no risk classes, no egress, and at most the gateway's
/// `approval_required`. The database refuses a servable version without it
/// (`ck_agent_skills_sidecar_when_servable`), and it is in the content identity.
pub fn seeded_skill_sidecar(version: &str, disclosure: &str, approval_required: bool) -> String {
    let mut sidecar =
        format!("format: brutor.skill/1\nversion: \"{version}\"\ndisclosure_mode: {disclosure}\n");
    if approval_required {
        sidecar.push_str("gateway:\n  approval_required: true\n");
    }
    sidecar
}

/// Ask for approval before a seeded draft runs: the gateway's setting
/// `approval_required` (`gateway_config`, and the version's `brutor.skill.yaml`
/// with it). The author's `metadata` is the specification's string map and
/// never carries a gateway setting (`ck_agent_skills_metadata`).
pub async fn require_approval_of_seeded_skill(pool: &PgPool, id: &str) {
    sqlx::query(
        "UPDATE agent_skills SET gateway_config = $2, skill_sidecar = $3 \
         WHERE id = $1 AND status = 'DRAFT'::skillstatus",
    )
    .bind(id)
    .bind(serde_json::json!({"approval_required": true}))
    .bind(seeded_skill_sidecar("1.0.0", "both", true))
    .execute(pool)
    .await
    .map(|done| assert_eq!(done.rows_affected(), 1, "{id} is not a seeded draft"))
    .expect("require_approval_of_seeded_skill");
}

/// Like `seed_agent_skill_draft` but lets the caller flip
/// `distribution_enabled` (standard distribution) — used by the
/// distribution tests (the Portal's local install, the MCP Skills
/// extension), which add the files, call [`publish_seeded_skill`] and then
/// [`clear_skill_for_distribution`].
pub async fn seed_agent_skill_export_draft(
    pool: &PgPool,
    id: &str,
    tenant_id: &str,
    name: &str,
    md_content: &str,
    description: &str,
    distribution_enabled: bool,
) {
    // The canonical SKILL.md the control plane renders on every write
    // (`agent_skill_format/skill_md.py`); a seeded name and description
    // here need no escape.
    let skill_md =
        format!("---\nname: \"{name}\"\ndescription: \"{description}\"\n---\n{md_content}");
    sqlx::query(
        "INSERT INTO agent_skills \
         (id, tenant_id, name, description, skill_md_content, skill_md, skill_sidecar, \
          skill_md_hash, version, status, disclosure_mode, enabled, distribution_enabled, \
          execution_count, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $7, $8, 'deadbeef', '1.0.0', \
                 'DRAFT'::skillstatus, 'BOTH'::skilldisclosuremode, \
                 true, $6, 0, now(), now())",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(name)
    .bind(description)
    .bind(md_content)
    .bind(distribution_enabled)
    .bind(skill_md)
    .bind(seeded_skill_sidecar("1.0.0", "both", false))
    .execute(pool)
    .await
    .expect("seed_agent_skill_export_draft");
}

/// Bind an agent_skill to a resource group (so `check_skill_group_access` passes).
pub async fn bind_skill_to_rg(pool: &PgPool, skill_id: &str, rg_id: &str) {
    sqlx::query(
        "INSERT INTO resource_group_agent_skills \
         (id, resource_group_id, agent_skill_id, created_at) \
         VALUES (concat('rgas-', $1, '-', $2), $2, $1, now()) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(skill_id)
    .bind(rg_id)
    .execute(pool)
    .await
    .expect("bind_skill_to_rg");
}

/// Seed a banned-words guardrail enabling an ARBITRARY set of surfaces (by
/// surface token, e.g. `["skill_output", "audio_stt_output"]`). Generalises
/// `seed_llm_banned_words_guardrail` (chat-only) to every surface column.
pub async fn seed_banned_words_guardrail_surfaces(
    pool: &PgPool,
    id: &str,
    tenant_id: &str,
    banned: &[&str],
    surfaces: &[&str],
) {
    let on = |s: &str| surfaces.contains(&s);
    let banned_json =
        serde_json::to_string(&banned.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
    sqlx::query(
        r#"INSERT INTO guardrail_configs (
              id, tenant_id, name, enabled, is_default, priority,
              chat_input_enabled, chat_output_enabled,
              embeddings_input_enabled,
              image_gen_input_enabled, image_gen_output_enabled,
              audio_tts_input_enabled, audio_tts_output_enabled,
              audio_stt_input_enabled, audio_stt_output_enabled,
              video_gen_input_enabled, video_gen_output_enabled,
              batch_input_enabled, batch_output_enabled,
              moderation_input_enabled,
              mcp_input_enabled, mcp_output_enabled, skill_input_enabled, skill_output_enabled,
              a2a_inbound_enabled, a2a_outbound_enabled,
              pii_detection_enabled, prompt_injection_enabled,
              jailbreak_detection_enabled, toxic_content_enabled,
              banned_words, banned_words_match_mode, banned_words_surfaces,
              fail_open, log_all_checks,
              streaming_output_mode, secrets_detection_enabled, secrets_action
           ) VALUES (
              $1, $2, $3, true, false, 100,
              $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
              $18, $19, $20, $21, $22, $23,
              false, false, false, false,
              $24::json, 'substring', $25::jsonb,
              false, true,
              'auto', false, 'redact'
           )"#,
    )
    .bind(id)
    .bind(tenant_id)
    .bind(format!("e2e-{id}"))
    .bind(on("chat_input"))
    .bind(on("chat_output"))
    .bind(on("embeddings_input"))
    .bind(on("image_gen_input"))
    .bind(on("image_gen_output"))
    .bind(on("audio_tts_input"))
    .bind(on("audio_tts_output"))
    .bind(on("audio_stt_input"))
    .bind(on("audio_stt_output"))
    .bind(on("video_gen_input"))
    .bind(on("video_gen_output"))
    .bind(on("batch_input"))
    .bind(on("batch_output"))
    .bind(on("moderation_input"))
    .bind(on("mcp_input"))
    .bind(on("mcp_output"))
    .bind(on("skill_input"))
    .bind(on("skill_output"))
    .bind(on("a2a_inbound"))
    .bind(on("a2a_outbound"))
    .bind(&banned_json)
    // Per-check surface list: set it to exactly the enabled surfaces so the
    // two-layer gate (config `*_enabled` ∩ per-check `*_surfaces`) lets the
    // banned-words check run on them — the NULL default
    // (DEFAULT_SURFACES_LLM_MCP) excludes skill_* / a2a_*.
    .bind(serde_json::to_string(surfaces).unwrap())
    .execute(pool)
    .await
    .expect("seed_banned_words_guardrail_surfaces");
}

/// Seed a banned-words guardrail on the LLM chat input/output surfaces and
/// return its id. Shared by the native-surface suites (anthropic/gemini).
pub async fn seed_llm_banned_words_guardrail(
    pool: &PgPool,
    id: &str,
    tenant_id: &str,
    banned: &[&str],
    chat_input: bool,
    chat_output: bool,
) {
    let banned_json =
        serde_json::to_string(&banned.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
    sqlx::query(
        r#"INSERT INTO guardrail_configs (
              id, tenant_id, name, enabled, is_default, priority,
              chat_input_enabled, chat_output_enabled,
              embeddings_input_enabled,
              image_gen_input_enabled, image_gen_output_enabled,
              audio_tts_input_enabled, audio_tts_output_enabled,
              audio_stt_input_enabled, audio_stt_output_enabled,
              video_gen_input_enabled, video_gen_output_enabled,
              batch_input_enabled, batch_output_enabled,
              moderation_input_enabled,
              mcp_input_enabled, mcp_output_enabled,
              skill_input_enabled, skill_output_enabled,
              a2a_inbound_enabled, a2a_outbound_enabled,
              pii_detection_enabled, prompt_injection_enabled,
              jailbreak_detection_enabled, toxic_content_enabled,
              banned_words, banned_words_match_mode,
              fail_open, log_all_checks,
              streaming_output_mode, secrets_detection_enabled, secrets_action
           ) VALUES (
              $1, $2, $3, true, false, 100,
              $4, $5,
              false,
              false, false,
              false, false,
              false, false,
              false, false,
              false, false,
              false,
              false, false,
              false, false,
              false, false,
              false, false,
              false, false,
              $6::json, 'substring',
              false, true,
              'auto', false, 'redact'
           )"#,
    )
    .bind(id)
    .bind(tenant_id)
    .bind(format!("e2e-{id}"))
    .bind(chat_input)
    .bind(chat_output)
    .bind(&banned_json)
    .execute(pool)
    .await
    .expect("seed_llm_banned_words_guardrail");
}

/// Seed a built-in PII-detection guardrail on the chat input/output surfaces.
/// `action` is `block` / `redact` / `warn`.
pub async fn seed_llm_pii_guardrail(
    pool: &PgPool,
    id: &str,
    tenant_id: &str,
    action: &str,
    chat_input: bool,
    chat_output: bool,
) {
    sqlx::query(
        r#"INSERT INTO guardrail_configs (
              id, tenant_id, name, enabled, is_default, priority,
              chat_input_enabled, chat_output_enabled,
              embeddings_input_enabled,
              image_gen_input_enabled, image_gen_output_enabled,
              audio_tts_input_enabled, audio_tts_output_enabled,
              audio_stt_input_enabled, audio_stt_output_enabled,
              video_gen_input_enabled, video_gen_output_enabled,
              batch_input_enabled, batch_output_enabled,
              moderation_input_enabled,
              mcp_input_enabled, mcp_output_enabled,
              skill_input_enabled, skill_output_enabled,
              a2a_inbound_enabled, a2a_outbound_enabled,
              pii_detection_enabled, pii_action, pii_provider,
              prompt_injection_enabled, jailbreak_detection_enabled, toxic_content_enabled,
              fail_open, log_all_checks,
              streaming_output_mode, secrets_detection_enabled, secrets_action
           ) VALUES (
              $1, $2, $3, true, false, 100,
              $4, $5,
              false,
              false, false,
              false, false,
              false, false,
              false, false,
              false, false,
              false,
              false, false,
              false, false,
              false, false,
              true, $6, 'built_in',
              false, false, false,
              false, true,
              'auto', false, 'redact'
           )"#,
    )
    .bind(id)
    .bind(tenant_id)
    .bind(format!("e2e-{id}"))
    .bind(chat_input)
    .bind(chat_output)
    .bind(action)
    .execute(pool)
    .await
    .expect("seed_llm_pii_guardrail");
}

/// Bind a guardrail config to a resource group.
pub async fn bind_guardrail_to_rg(pool: &PgPool, guardrail_id: &str, rg_id: &str) {
    sqlx::query(
        "INSERT INTO resource_group_guardrails \
         (resource_group_id, guardrail_config_id) \
         VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(rg_id)
    .bind(guardrail_id)
    .execute(pool)
    .await
    .expect("bind_guardrail_to_rg");
}

/// Count `proxy_logs` rows for a tenant. Used to pin that a blocked request
/// produces exactly ONE audit row (no duplicate deferred row).
pub async fn count_proxy_logs(pool: &PgPool, tenant_id: &str) -> i64 {
    sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM proxy_logs WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_one(pool)
        .await
        .map(|(n,)| n)
        .unwrap_or(-1)
}

/// Wait for a blocked request's audit row, then settle and assert there's
/// exactly ONE `proxy_logs` row for the tenant — i.e. the block helper's
/// self-logged row, with no duplicate deferred row.
pub async fn assert_single_audit_row(pool: &PgPool, tenant_id: &str) {
    use std::time::Duration;
    for _ in 0..40 {
        if count_proxy_logs(pool, tenant_id).await >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Let any duplicate row flush through the batched background writer.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let count = count_proxy_logs(pool, tenant_id).await;
    assert_eq!(
        count, 1,
        "blocked request must produce exactly ONE audit row (no duplicate), got {count}"
    );
}

/// The row a model's `api_key` is sealed for.
pub fn model_key_row<'a>(
    model_id: &'a str,
    tenant: &'a str,
) -> brutor_gateway_core::services::encryption::Row<'a> {
    brutor_gateway_core::services::encryption::Row::new(
        "llm_model",
        "api_key",
        model_id,
        Some(tenant),
    )
}

/// Encrypt + store an `api_key` on a model. Providers that REQUIRE a key
/// (e.g. Gemini's `resolve_gemini_endpoint`) 500 without one. Encrypts with
/// the same master key `AppConfig::for_test` uses, so `decrypt_model_api_key`
/// round-trips it back to `plaintext` at request time.
pub async fn set_model_api_key(pool: &PgPool, model_id: &str, plaintext: &str) {
    use brutor_gateway_core::services::encryption::EncryptionService;
    let enc = EncryptionService::new("test-encryption-key-32-chars-ok!");
    let tenant: String = sqlx::query_scalar("SELECT tenant_id FROM llm_model WHERE id = $1")
        .bind(model_id)
        .fetch_one(pool)
        .await
        .expect("the model's tenant");
    let ciphertext = enc
        .encrypt_row(model_key_row(model_id, &tenant), plaintext)
        .expect("encrypt api_key");
    sqlx::query("UPDATE llm_model SET api_key = $1 WHERE id = $2")
        .bind(ciphertext)
        .bind(model_id)
        .execute(pool)
        .await
        .expect("set_model_api_key");
}

/// Bind an llm_model to a resource_group via the join table.
pub async fn bind_llm_model_to_rg(pool: &PgPool, model_id: &str, rg_id: &str) {
    sqlx::query(
        "INSERT INTO resource_group_llm_models \
         (id, resource_group_id, llm_model_id, created_at) \
         VALUES (concat('rglm-', $1, '-', $2), $2, $1, now()) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(model_id)
    .bind(rg_id)
    .execute(pool)
    .await
    .expect("bind_llm_model_to_rg");
}

/// Bind a model to a resource group with `portal_visible = false` — the
/// routing-member case: bound so the routing group can resolve to it, but
/// hidden from the end-user portal model picker.
pub async fn bind_llm_model_to_rg_hidden(pool: &PgPool, model_id: &str, rg_id: &str) {
    sqlx::query(
        "INSERT INTO resource_group_llm_models \
         (id, resource_group_id, llm_model_id, created_at, portal_visible) \
         VALUES (concat('rglm-', $1, '-', $2), $2, $1, now(), false) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(model_id)
    .bind(rg_id)
    .execute(pool)
    .await
    .expect("bind_llm_model_to_rg_hidden");
}

/// A configuration the builder can connect with: the test's own database
/// and the suite's Redis.
pub fn connectable_config(pool: &PgPool) -> AppConfig {
    use sqlx::ConnectOptions;
    let mut config = AppConfig::for_test(pool.connect_options().to_url_lossy().to_string());
    config.redis_url = Some(test_redis_url());
    // A spill directory of its own: under fail_closed (the default) the
    // gateway does not start without one.
    config.audit_wal_dir =
        Some(std::env::temp_dir().join(format!("brutor-test-spill-{}", ulid::Ulid::new())));
    config
}

/// The writer of a hot-path measurement: with a spill and intent log under
/// `BRUTOR_BENCH_AUDIT_WAL` when that is set (a directory of this run's own
/// is made inside it), unchanged otherwise.
pub fn bench_audit_wal(
    writer: brutor_gateway_core::services::background_writer::BackgroundWriter,
) -> brutor_gateway_core::services::background_writer::BackgroundWriter {
    let Ok(root) = std::env::var("BRUTOR_BENCH_AUDIT_WAL") else {
        return writer;
    };
    let wal = brutor_gateway_core::services::audit_wal::AuditWal::open(
        std::path::Path::new(&root),
        u64::MAX,
    )
    .expect("the bench spill directory");
    writer.with_wal(Some(std::sync::Arc::new(wal)))
}

/// An instance lease of a test's own: a key no other test
/// has, on the Redis the suite shares, with the Community gateway's
/// timings. A test that builds a gateway through `GatewayBuilder::build`
/// passes it (`.instance_lease(common::test_lease())`): with the gateway's
/// own key, two such tests running at once would be two instances.
pub fn test_lease() -> brutor_gateway_core::services::instance_lease::LeaseSettings {
    brutor_gateway_core::services::instance_lease::LeaseSettings {
        key: format!("brutor:test:instance:{}", uuid::Uuid::new_v4().simple()),
        ..brutor_gateway_core::services::instance_lease::LeaseSettings::community()
    }
}

/// `UtcDateTime::now()` at Postgres precision (microseconds). Every integration test
/// takes the current time from here, never from `UtcDateTime::now()` directly.
///
/// Linux clocks carry nanoseconds; Postgres keeps microseconds. A time a test
/// writes and then compares with what it reads back differs in the last three
/// digits on a Linux CI runner and matches on macOS (whose clock is already
/// microsecond), so suites pass locally and fail in CI.
/// `integration_tests_take_time_from_db_now` guards it.
pub fn db_now() -> UtcDateTime {
    let now = UtcDateTime::now();
    now - brutor_time::SignedDuration::from_nanos(i64::from(now.subsec_nanos() % 1_000))
}

#[test]
fn integration_tests_take_time_from_db_now() {
    let dir = community_root().join("tests/integration");
    let mut offenders = Vec::new();
    for entry in std::fs::read_dir(dir).expect("tests/integration") {
        let path = entry.expect("entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !name.ends_with(".rs") || name == "common.rs" {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("read");
        if source.contains("UtcDateTime::now()") {
            offenders.push(name.to_string());
        }
    }
    assert!(
        offenders.is_empty(),
        "use crate::common::db_now() (Postgres precision), not UtcDateTime::now(): {offenders:?}"
    );
}

/// A step through the run controls as the action gate takes it: the
/// read-only check, then (at dispatch) the one admission.
pub async fn check_and_admit(
    state: &SharedState,
    step: brutor_gateway_core::services::run_controls::Step<'_>,
) -> Result<
    brutor_gateway_core::services::run_controls::StepAdmitted,
    Box<brutor_gateway_core::services::run_controls::RunRefusal>,
> {
    use brutor_gateway_core::services::run_controls;
    let checked = run_controls::check(state, step).await.map_err(Box::new)?;
    match run_controls::admit_step(state, &checked, &step, None)
        .await
        .map_err(Box::new)?
    {
        run_controls::StepAdmission::Admitted(step) => Ok(step.admitted),
        // No judgement was asked for: no history dimension to refuse.
        run_controls::StepAdmission::Rejudge | run_controls::StepAdmission::PolicyRefused(_) => {
            unreachable!("an admission without a judgement has no history to refuse")
        }
    }
}

/// The process's skill runner: it runs every skill successfully. One for
/// the whole test process, started once, and named in the environment once
/// (`BRUTOR_SKILL_RUNNER_URL`), so tests sharing a process (`cargo test`)
/// all see the same value and cannot collide.
pub async fn ok_skill_runner() -> &'static wiremock::MockServer {
    static RUNNER: tokio::sync::OnceCell<wiremock::MockServer> = tokio::sync::OnceCell::const_new();
    RUNNER
        .get_or_init(|| async {
            use wiremock::matchers::{method, path};
            let runner = wiremock::MockServer::start().await;
            wiremock::Mock::given(method("POST"))
                .and(path("/v1/runner/execute"))
                // The runner's answer echoes the content hash it verified,
                // as the real runner does (`runner_answer`).
                .respond_with(runner_answer(serde_json::json!({
                    "success": true,
                    "output": "the skill ran",
                    "error": null,
                    "script_results": {},
                    "loaded_assets": {},
                    "loaded_resources": {},
                    "unresolved_refs": [],
                    "duration_ms": 1.0
                })))
                .mount(&runner)
                .await;
            // Set once per process, before any state of a test reads it.
            unsafe {
                std::env::set_var("BRUTOR_SKILL_RUNNER_URL", runner.uri());
                std::env::set_var("BRUTOR_SKILL_RUNNER_JWT_SECRET", "ok-skill-runner-secret");
            }
            brutor_gateway_core::env_vars::reload_for_tests();
            runner
        })
        .await
}

/// Bind the capability `capability_id` of a card to a published skill of
/// `tenant_id` bound to `rg_id`: what the legacy inbound route runs (it runs
/// a skill, and refuses a capability no handler runs).
pub async fn bind_capability_to_skill(
    pool: &PgPool,
    tenant_id: &str,
    rg_id: &str,
    capability_id: &str,
) {
    let skill_id = format!("skill-{capability_id}");
    let name = format!("answer-{capability_id}");
    seed_agent_skill(
        pool,
        &skill_id,
        tenant_id,
        &name,
        "# Answer\nAnswer.",
        "Answers",
    )
    .await;
    bind_skill_to_rg(pool, &skill_id, rg_id).await;
    sqlx::query(
        "UPDATE agent_card_capabilities SET handler_type = 'skill', handler_ref = $2 WHERE id = $1",
    )
    .bind(capability_id)
    .bind(&name)
    .execute(pool)
    .await
    .expect("bind_capability_to_skill");
}

/// The legacy inbound route answers a skill it ran with `202` and the
/// skill's result; a held call is `202` too, with the approval envelope.
/// Whether `(status, body)` is a call the route served.
pub fn legacy_inbound_served(status: axum::http::StatusCode, body: &serde_json::Value) -> bool {
    status == axum::http::StatusCode::ACCEPTED
        && body.get("approval_request_id").is_none()
        && body["handler"] == "skill"
        && body["execution_status"] == "COMPLETED"
}

/// A stand-in skill runner's answer: `body` with the content hash the runner
/// verified, which the real runner returns and the gateway checks against the
/// hash it signed into the call's token (`sha`). It echoes that claim, as a
/// runner that verified the content does, and adds an empty egress report
/// when `body` has none.
pub fn runner_answer(body: serde_json::Value) -> RunnerAnswer {
    RunnerAnswer(body)
}

pub struct RunnerAnswer(serde_json::Value);

impl wiremock::Respond for RunnerAnswer {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
        use base64::Engine as _;
        let sha = request
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .and_then(|token| token.split('.').nth(1))
            .and_then(|claims| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(claims)
                    .ok()
            })
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|claims| claims["sha"].as_str().map(str::to_string))
            .expect("the runner call carries a token with the content hash (sha)");
        let mut body = self.0.clone();
        body["content_hash"] = serde_json::Value::String(sha);
        if body.get("egress").is_none() {
            body["egress"] = serde_json::json!({"allowed": [], "denied": []});
        }
        wiremock::ResponseTemplate::new(200).set_body_json(body)
    }
}

/// A TCP proxy in front of the test Redis that can be cut: every connection
/// through it is dropped, and new ones are refused, while it is cut.
pub struct RedisProxy {
    pub url: String,
    pub cut: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub cutting: std::sync::Arc<tokio::sync::Notify>,
}

impl RedisProxy {
    pub async fn start() -> Self {
        // `redis://host:port[/db]`: the proxy keeps the database.
        let target = test_redis_url();
        let rest = target.strip_prefix("redis://").expect("a redis:// URL");
        let (upstream, path) = match rest.find('/') {
            Some(i) => (rest[..i].to_owned(), rest[i..].to_owned()),
            None => (rest.to_owned(), String::new()),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let cut = Arc::new(AtomicBool::new(false));
        let cutting = Arc::new(tokio::sync::Notify::new());
        let (c, n) = (cut.clone(), cutting.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else {
                    return;
                };
                if c.load(Ordering::SeqCst) {
                    drop(inbound);
                    continue;
                }
                let (c, n, upstream) = (c.clone(), n.clone(), upstream.clone());
                tokio::spawn(async move {
                    let Ok(mut out) = tokio::net::TcpStream::connect(&upstream).await else {
                        return;
                    };
                    let cut_now = n.notified();
                    tokio::pin!(cut_now);
                    if c.load(Ordering::SeqCst) {
                        return;
                    }
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut inbound, &mut out) => {}
                        _ = &mut cut_now => {}
                    }
                });
            }
        });
        Self {
            url: format!("redis://{addr}{path}"),
            cut,
            cutting,
        }
    }

    pub fn set_cut(&self, on: bool) {
        self.cut.store(on, std::sync::atomic::Ordering::SeqCst);
        if on {
            self.cutting.notify_waiters();
        }
    }
}

/// Admission's distribution clearance for the published version `skill_id`,
/// as the control plane stores it (`app/services/agent_skill_distribution.py`):
/// admitted, for its content hash, under the default policy (version 0),
/// with no time bound.
pub async fn clear_skill_for_distribution(pool: &PgPool, skill_id: &str) {
    let done = sqlx::query(
        "INSERT INTO agent_skill_distribution_clearances \
         (skill_id, tenant_id, content_hash, admitted, policy_version, scanner_versions) \
         SELECT id, tenant_id, content_hash, true, 0, '{}' FROM agent_skills \
         WHERE id = $1 AND content_hash IS NOT NULL",
    )
    .bind(skill_id)
    .execute(pool)
    .await
    .expect("clear_skill_for_distribution");
    assert_eq!(done.rows_affected(), 1, "{skill_id} has a content hash");
}

/// The next `works` reads of a key's own group work and each one after them
/// fails in the database: the statement of
/// `usage::resolve_target_group_checked`, which the identity policy's read has
/// too. Every other read of `resource_groups` works. A test goes through
/// `works` from 0, so that each read is once the first to fail. Call it before
/// each request, and send the request to a state of its own (the policy's
/// read is cached).
pub async fn break_the_reads_of_a_keys_group(pool: &PgPool, works: i64) {
    let planted: bool =
        sqlx::query_scalar("SELECT to_regclass('resource_groups_behind') IS NOT NULL")
            .fetch_one(pool)
            .await
            .expect("whether it is planted");
    if !planted {
        for sql in [
            "ALTER TABLE resource_groups RENAME TO resource_groups_behind",
            "CREATE SEQUENCE group_reads_left INCREMENT -1 MINVALUE -1000000 MAXVALUE 1000000 START 1",
            "CREATE FUNCTION fail_the_group_read() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $f$ \
             BEGIN \
               IF current_query() LIKE '%AS group_type FROM resource_groups WHERE id = $1 \
AND tenant_id = $2 AND is_active = true' AND nextval('group_reads_left') < 1 THEN \
                 RAISE EXCEPTION 'planted: the group cannot be read'; \
               END IF; \
               RETURN true; \
             END $f$",
            "CREATE VIEW resource_groups AS SELECT * FROM resource_groups_behind \
             WHERE fail_the_group_read()",
        ] {
            sqlx::query(sql).execute(pool).await.expect(sql);
        }
    }
    // The next value handed out is `works` itself.
    sqlx::query("SELECT setval('group_reads_left', $1, false)")
        .bind(works)
        .execute(pool)
        .await
        .expect("count from the start");
}

/// Switch the tenant's MCP Skills extension (Beta) on or off.
pub async fn set_skills_mcp_extension(pool: &PgPool, tenant_id: &str, on: bool) {
    sqlx::query("UPDATE tenants SET skills_mcp_extension = $2 WHERE id = $1")
        .bind(tenant_id)
        .bind(on)
        .execute(pool)
        .await
        .expect("set_skills_mcp_extension");
}

/// Seed the MCP servers, skills and agent cards a run policy's exact
/// actions name (`mcp:<server name>/...`, `skill:<name>`, `a2a:<name>`) that
/// the tenant does not have yet: an enforced policy naming what the tenant
/// does not have refuses the steps it may apply to (fail closed), and a
/// fixture's policy is about the objects it names, which a real tenant has.
pub async fn seed_names_a_policy_names(pool: &PgPool, tenant_id: &str, rule: &serde_json::Value) {
    let mut actions: Vec<String> = ["applies_to", "event", "invalidated_by", "per"]
        .iter()
        .filter_map(|k| rule[*k]["action"].as_str().map(str::to_owned))
        .collect();
    if let Some(sides) = rule["sides"].as_array() {
        actions.extend(
            sides
                .iter()
                .filter_map(|s| s["action"].as_str().map(str::to_owned)),
        );
    }
    for action in actions {
        let (table, name) = if let Some(rest) = action.strip_prefix("mcp:") {
            (
                "mcp_servers",
                rest.split_once('/').map_or(rest, |(s, _)| s).to_owned(),
            )
        } else if let Some(rest) = action.strip_prefix("skill:") {
            ("agent_skills", rest.to_owned())
        } else if let Some(rest) = action.strip_prefix("a2a:") {
            ("agent_cards", rest.to_owned())
        } else {
            continue;
        };
        if name.is_empty() || name.contains(['*', '?']) {
            continue;
        }
        let sql = match table {
            "mcp_servers" => {
                "SELECT EXISTS (SELECT 1 FROM mcp_servers WHERE tenant_id = $1 AND name = $2)"
            }
            "agent_skills" => {
                "SELECT EXISTS (SELECT 1 FROM agent_skills WHERE tenant_id = $1 AND name = $2)"
            }
            _ => "SELECT EXISTS (SELECT 1 FROM agent_cards WHERE tenant_id = $1 AND name = $2)",
        };
        let exists: bool = sqlx::query_scalar(sql)
            .bind(tenant_id)
            .bind(&name)
            .fetch_one(pool)
            .await
            .expect("read the names");
        if exists {
            continue;
        }
        let id = format!("named-{table}-{tenant_id}-{name}");
        match table {
            "mcp_servers" => {
                seed_mcp_server_with_base_url(pool, &id, tenant_id, &name, "http://named.invalid")
                    .await
            }
            "agent_skills" => seed_agent_skill(pool, &id, tenant_id, &name, "# s", "d").await,
            _ => seed_agent_card(pool, &id, tenant_id, &name).await,
        }
    }
}
