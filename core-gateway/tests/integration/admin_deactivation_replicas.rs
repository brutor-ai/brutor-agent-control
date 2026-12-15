// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A tenant administrator the control plane deactivates, deletes or signs
//! out is refused on the next request, on every replica.
//!
//! The defect: deactivating a tenant administrator neither ended its
//! sessions nor was read by the gateway, whose session check asked only
//! whether the session row was live. The administrator's token kept working
//! at the gateway for the rest of the session (up to 8 hours). And even a
//! session the control plane did end was still admitted from the gateway's
//! cached answer for up to 30 seconds, on every replica that had cached it.
//!
//! Now the gateway's check reads the administrator too (active, and the one
//! the token names), the control plane ends the sessions and publishes
//! `administrator` on the invalidation channel, and every replica drops its
//! cached answers for that administrator when the message arrives. A message
//! that is lost is closed by the cache's 30 s lifetime, and by the flush every
//! listener makes when it (re)subscribes.
//!
//! Two gateway states share one Postgres and one REAL Redis, each with its own
//! listener and its own cache, as two replicas do. The control plane's writes
//! are made as it makes them, and its message is published as it publishes it
//! (`app/services/cache_invalidation.py`).

use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use tower_http::cors::CorsLayer;

use brutor_gateway_core::middleware;
use brutor_gateway_core::routes;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::cache::{CacheInvalidator, INVALIDATION_CHANNEL};

use crate::common;

/// The type the control plane publishes when an administrator's standing
/// changes (`INVALIDATION_ADMINISTRATOR` in `app/services/cache_invalidation.py`).
const ADMINISTRATOR: &str = "administrator";

/// Tenant, administrator, session and probe group of one test: notifications
/// reach every process listening on the shared Redis, so every id is the
/// test's own.
struct World {
    tenant: String,
    admin: String,
    session: String,
    probe_group: String,
}

impl World {
    fn new() -> Self {
        let tenant = format!("adr-{}", ulid::Ulid::new()).to_lowercase();
        Self {
            admin: format!("{tenant}-adm"),
            session: format!("{tenant}-ses"),
            probe_group: format!("{tenant}-prb"),
            tenant,
        }
    }

    /// The administrator's session token, as the control plane mints it.
    fn token(&self) -> String {
        self.token_naming(&self.admin)
    }

    /// The same session with `user_id` set to `admin`.
    fn token_naming(&self, admin: &str) -> String {
        let now = common::db_now().unix_seconds();
        common::session_keys::mint(serde_json::json!({
            "typ": "admin", "admin_type": "tenant", "jti": self.session,
            "user_id": admin, "username": "admin", "tenant_id": self.tenant,
            "exp": now + 3600, "iat": now - 60,
        }))
    }
}

async fn seed(pool: &PgPool, w: &World) {
    common::seed_tenant(pool, &w.tenant).await;
    common::seed_resource_group(pool, &w.probe_group, &w.tenant).await;
    let role = format!("{}-role", w.tenant);
    sqlx::query(
        "INSERT INTO tenant_roles (id, tenant_id, name, is_system) VALUES ($1, $2, $1, false)",
    )
    .bind(&role)
    .bind(&w.tenant)
    .execute(pool)
    .await
    .expect("role");
    sqlx::query(
        "INSERT INTO tenant_admins (id, tenant_id, role_id, username, email, password_hash, \
         is_active, failed_login_attempts, totp_enabled) \
         VALUES ($1, $2, $3, $1, $1 || '@test.local', 'x', true, 0, false)",
    )
    .bind(&w.admin)
    .bind(&w.tenant)
    .bind(&role)
    .execute(pool)
    .await
    .expect("tenant admin");
    sqlx::query(
        "INSERT INTO tenant_admin_sessions (id, tenant_id, admin_id, token_hash, risk_score, \
         expires_at, is_active) VALUES ($1, $2, $3, 'h', 0.0, NOW() + interval '8 hours', true)",
    )
    .bind(&w.session)
    .bind(&w.tenant)
    .bind(&w.admin)
    .execute(pool)
    .await
    .expect("tenant admin session");
}

fn app(state: SharedState) -> Router {
    Router::new()
        .nest("/v1/assurance", routes::assurance_checks::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

/// One request of the administrator's console to a replica.
async fn call(app: &Router, token: &str) -> StatusCode {
    let mut req = Request::builder()
        .method("POST")
        .uri("/v1/assurance/checks/compile")
        .header("x-gateway-authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "expression": "run.turn_count > 0", "output": "boolean" })
                .to_string(),
        ))
        .unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            0,
        ))));
    app.clone().oneshot(req).await.unwrap().status()
}

/// One replica: its own state (and so its own caches), its own listener.
struct Replica {
    state: SharedState,
    app: Router,
}

fn replica(pool: &PgPool, shutdown: &CancellationToken) -> Replica {
    let state = common::build_test_state(pool.clone());
    CacheInvalidator {
        model_cache: state.model_cache.clone(),
        group_cache: state.group_cache.clone(),
        mcp_cache: state.mcp_cache.clone(),
        skill_cache: state.skill_cache.clone(),
        provider_cache: state.provider_cache.clone(),
        guardrails_cache: state.guardrails_cache.clone(),
        argument_policy_cache: state.argument_policy_cache.clone(),
        agent_card_cache: state.agent_card_cache.clone(),
        state: Some(state.clone()),
        redis: None,
        handlers: state.invalidation.clone(),
    }
    .spawn(common::test_redis_url(), None, shutdown.clone());
    Replica {
        app: app(state.clone()),
        state,
    }
}

/// Publish what the control plane publishes.
async fn publish(resource_type: &str, tenant: &str, id: &str) {
    let client = redis::Client::open(common::test_redis_url().as_str()).unwrap();
    let mut c = client.get_multiplexed_async_connection().await.unwrap();
    let payload = serde_json::json!({
        "type": resource_type, "action": "update", "tenant_id": tenant, "id": id,
    })
    .to_string();
    let _: i64 = redis::cmd("PUBLISH")
        .arg(INVALIDATION_CHANNEL)
        .arg(payload)
        .query_async(&mut c)
        .await
        .unwrap();
}

async fn group_name(state: &SharedState, tenant: &str, group: &str) -> String {
    state
        .group_cache
        .try_get_effective_group(tenant, group)
        .await
        .expect("load")
        .expect("group exists")
        .group
        .name
        .clone()
}

/// A fence on the channel: rename the probe group, publish its change, and
/// wait until every replica reads the new name. A listener answers its
/// messages one at a time, in the order Redis delivers them, so once the
/// fence is through, every message published before it has been answered on
/// that replica. The first fence also proves each listener is subscribed (and
/// that its first-subscribe flush is behind it).
async fn fence(pool: &PgPool, w: &World, replicas: &[&Replica]) {
    let name = format!("fence-{}", ulid::Ulid::new());
    sqlx::query("UPDATE resource_groups SET name = $2 WHERE id = $1")
        .bind(&w.probe_group)
        .bind(&name)
        .execute(pool)
        .await
        .expect("rename the probe group");
    for r in replicas {
        // Cached under the old name first, so the new one can only come from
        // the message.
        let _ = group_name(&r.state, &w.tenant, &w.probe_group).await;
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut published = false;
    loop {
        let mut through = true;
        for r in replicas {
            through &= group_name(&r.state, &w.tenant, &w.probe_group).await == name;
        }
        if through {
            return;
        }
        if !published {
            publish("resource_group", &w.tenant, &w.probe_group).await;
            published = true;
        } else {
            // The listener may not have been subscribed yet: publish again.
            publish("resource_group", &w.tenant, &w.probe_group).await;
        }
        assert!(
            Instant::now() < deadline,
            "a replica's listener never answered the invalidation channel"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Two replicas, subscribed, each admitting the administrator (and so each
/// holding its cached answer).
async fn two_admitting_replicas(
    pool: &PgPool,
    w: &World,
    shutdown: &CancellationToken,
) -> (Replica, Replica) {
    seed(pool, w).await;
    let (a, b) = (replica(pool, shutdown), replica(pool, shutdown));
    fence(pool, w, &[&a, &b]).await;
    for (name, r) in [("a", &a), ("b", &b)] {
        assert_eq!(
            call(&r.app, &w.token()).await,
            StatusCode::OK,
            "replica {name} admits the live administrator"
        );
    }
    (a, b)
}

/// What the control plane writes when it deactivates a tenant
/// administrator (`PATCH /v1/admin/users/tenant/{id}` with `is_active:
/// false`): the account, and every session of it ended.
async fn deactivate(pool: &PgPool, w: &World) {
    sqlx::query("UPDATE tenant_admins SET is_active = false WHERE id = $1")
        .bind(&w.admin)
        .execute(pool)
        .await
        .expect("deactivate");
    sqlx::query("UPDATE tenant_admin_sessions SET is_active = false WHERE admin_id = $1")
        .bind(&w.admin)
        .execute(pool)
        .await
        .expect("end the sessions");
}

/// The control plane deactivates the administrator and publishes; the next
/// request on either replica is refused.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_deactivated_administrator_is_refused_on_every_replica(pool: PgPool) {
    let w = World::new();
    let shutdown = CancellationToken::new();
    let (a, b) = two_admitting_replicas(&pool, &w, &shutdown).await;

    deactivate(&pool, &w).await;
    publish(ADMINISTRATOR, &w.tenant, &w.admin).await;
    fence(&pool, &w, &[&a, &b]).await;

    for (name, r) in [("a", &a), ("b", &b)] {
        assert_eq!(
            call(&r.app, &w.token()).await,
            StatusCode::UNAUTHORIZED,
            "replica {name} admitted a deactivated administrator after the control plane's message"
        );
    }
    shutdown.cancel();
}

/// Deleted (the row goes, and its sessions with it): the same.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_deleted_administrator_is_refused_on_every_replica(pool: PgPool) {
    let w = World::new();
    let shutdown = CancellationToken::new();
    let (a, b) = two_admitting_replicas(&pool, &w, &shutdown).await;

    sqlx::query("DELETE FROM tenant_admins WHERE id = $1")
        .bind(&w.admin)
        .execute(&pool)
        .await
        .expect("delete");
    publish(ADMINISTRATOR, &w.tenant, &w.admin).await;
    fence(&pool, &w, &[&a, &b]).await;

    for (name, r) in [("a", &a), ("b", &b)] {
        assert_eq!(
            call(&r.app, &w.token()).await,
            StatusCode::UNAUTHORIZED,
            "replica {name} admitted a deleted administrator"
        );
    }
    shutdown.cancel();
}

/// A replica whose cache is cold reads the administrator: one that is
/// deactivated is refused even where its session row was left live (a
/// writer that did not end it), and a token whose `user_id` is not the
/// session's administrator stands for no one.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_session_check_reads_the_administrator(pool: PgPool) {
    let w = World::new();
    seed(&pool, &w).await;
    let state = common::build_test_state(pool.clone());
    let replica = app(state);
    assert_eq!(call(&replica, &w.token()).await, StatusCode::OK);

    let cold = app(common::build_test_state(pool.clone()));
    assert_eq!(
        call(&cold, &w.token_naming("someone-else")).await,
        StatusCode::UNAUTHORIZED,
        "a token naming another administrator than its session's"
    );

    sqlx::query("UPDATE tenant_admins SET is_active = false WHERE id = $1")
        .bind(&w.admin)
        .execute(&pool)
        .await
        .expect("deactivate the account only");
    let cold = app(common::build_test_state(pool.clone()));
    assert_eq!(
        call(&cold, &w.token()).await,
        StatusCode::UNAUTHORIZED,
        "a deactivated administrator whose session row is live"
    );
}
