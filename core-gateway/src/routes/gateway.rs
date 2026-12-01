// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//
// Gateway status/health routes.
//
// What answers without a credential answers only what a probe or a client's
// start needs: `/health` and `/healthz` the status, `/ready` the readiness,
// `/v1/auth/info` the edition. The version, the runtime, the service name
// and the component detail answer a credential (`/v1/version` any valid
// one, the detail of `/health` the platform service key or a system
// administrator): an unauthenticated version helps whoever looks for a
// deployment of a vulnerable release.
// `tests/integration/unauthenticated_answers.rs` pins the keys.

use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;
use serde_json::{Value, json};

use crate::middleware::tenant::TenantContext;
use crate::services::SharedState;

/// Health check response: the status. The platform service key or a system
/// administrator's session is answered the detail as well (`criticals`,
/// `components`, `trust_bundles`, `stats`).
#[derive(serde::Serialize, utoipa::ToSchema)]
struct HealthResponse {
    /// `healthy` or `degraded`.
    status: String,
}

/// How to reach the gateway before a credential: its edition.
#[derive(serde::Serialize, utoipa::ToSchema)]
struct AuthInfoResponse {
    /// `community` or `enterprise`: what the process is composed of.
    edition: String,
}

/// Version/info response.
#[derive(serde::Serialize, utoipa::ToSchema)]
struct VersionResponse {
    service: String,
    version: String,
    runtime: String,
    /// Which edition answers: `community` or `enterprise`. What the process
    /// is composed of (`services::edition::Composition`), not a build flag.
    edition: String,
    features: Value,
}

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/v1/version", get(version))
        .route("/v1/auth/info", get(auth_info))
        .route("/health", get(health))
        .route("/healthz", get(health))
        .route("/ready", get(ready))
}

/// Readiness response.
#[derive(serde::Serialize, utoipa::ToSchema)]
struct ReadyResponse {
    /// `ready`, `degraded` (serving, its limits admitted per replica while
    /// Redis cannot be reached) or `not_ready`.
    status: String,
    /// Why the gateway is not ready, or degraded.
    reason: Option<String>,
    /// The limits store: whether Redis answers, and what the gateway does
    /// while it does not.
    limits: crate::services::cache::usage_state::store::LimitsStatus,
}

#[utoipa::path(
    get,
    path = "/ready",
    tag = "Gateway",
    summary = "Readiness: whether the gateway can hold its limits and its extensions can serve",
    description = "200 when the gateway is ready to serve: the Redis its usage limits live \
                   on answers and runs with maxmemory-policy noeviction (read from the \
                   server, or stated by BRUTOR_REDIS_MAXMEMORY_POLICY where the server \
                   refuses CONFIG). 503, with the reason, otherwise: an evicting Redis \
                   silently resets limits, and while Redis cannot be reached the calls whose \
                   limits must be admitted are refused. Under \
                   BRUTOR_LIMITS_WITHOUT_REDIS=divide_by_replicas a gateway that cannot reach \
                   Redis serves on, each limit divided by the live replicas: 200 with status \
                   degraded. An extension that cannot serve (its check fails: workers that \
                   cannot start or have died) makes the gateway not ready, its name and reason \
                   in `reason`, until it recovers. `limits` reports the store either way. A \
                   forwarded-certificate self-test proven to fail (the reverse proxy passes a \
                   client's forged header) is 503 too, degraded or not. /health reports the \
                   same with the policy and where it came from, and each extension's check \
                   under `components.extensions`.",
    responses(
        (status = 200, description = "Ready, or degraded", body = ReadyResponse),
        (status = 503, description = "Not ready, with the reason", body = ReadyResponse)
    )
)]
pub(crate) async fn ready(State(state): State<SharedState>) -> axum::response::Response {
    use axum::response::IntoResponse;
    let policy = state.redis_policy.status();
    let limits = state.usage_state.limits_status();
    let reachable = limits.store == "reachable";
    // The forwarded-certificate self-test: a proxy proven to pass a client's
    // forged forwarded header takes this replica out of readiness, degraded
    // limits or not; any other state that is not a pass only refuses
    // forwarded certificates.
    let forwarded = state.pop.forwarded_self_test().status();
    let forwarded_unsafe =
        forwarded.state == crate::services::forwarded_self_test::SelfTestState::Failed;
    // The trust bundles: never failing, one tenant's trust domain must not
    // take the replica out of every tenant's service.
    let trust_bundles = state
        .pop
        .bundles()
        .health(brutor_time::UtcDateTime::now())
        .detail();
    // An extension that cannot serve can only refuse what it judges: not
    // ready. The limits store's reasons come first.
    let extensions = state.readiness.not_ready();
    let (code, status, reason) = if !reachable && !limits.degraded {
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "not_ready",
            limits.reason.clone(),
        )
    } else if forwarded_unsafe {
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "not_ready",
            Some(crate::services::forwarded_self_test::NOT_READY_REASON.to_string()),
        )
    } else if reachable && !policy.ready {
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "not_ready",
            policy.reason.clone(),
        )
    } else if extensions.is_some() {
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "not_ready",
            extensions,
        )
    } else if !reachable {
        (
            axum::http::StatusCode::OK,
            "degraded",
            limits.reason.clone(),
        )
    } else {
        (axum::http::StatusCode::OK, "ready", None)
    };
    let mut body = json!({
        "status": status,
        "reason": reason,
        "limits": limits,
        "trust_bundles": trust_bundles,
    });
    if let Some(detail) = forwarded_detail(&state) {
        body["forwarded_certificate_self_test"] = detail;
    }
    (code, Json(body)).into_response()
}

/// The readiness and health detail of the forwarded-certificate self-test;
/// absent while the forwarded mode is off.
fn forwarded_detail(state: &SharedState) -> Option<Value> {
    let test = state.pop.forwarded_self_test();
    (test.mode() != crate::config::tls::ForwardedClientCert::Off)
        .then(|| test.status().detail(brutor_time::UtcDateTime::now()))
}

#[utoipa::path(
    get,
    path = "/v1/version",
    tag = "Gateway",
    summary = "Service version, edition and feature flags",
    description = "Answers any valid credential: a tenant's API key or session, a workload's \
                   token, the platform service key or a system administrator's session. \
                   Without one: 401. Before a credential, `GET /v1/auth/info` names the edition.",
    responses(
        (status = 200, description = "Version info", body = VersionResponse),
        (status = 401, description = "No credential, or one that does not verify"),
        (status = 403, description = "The credential is not admitted here")
    ),
    security(("api_key" = []), ("bearer" = []))
)]
pub async fn version(
    State(state): State<SharedState>,
    caller: crate::routes::request::Caller,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
) -> Response {
    // A tenant's credential resolved its tenant (the tenant layer); a
    // credential of no tenant is the platform's or a system administrator's.
    // A tenant's credential is judged as on every surface: one its AI
    // System's identity policy refuses is refused here too.
    let admitted = match tenant {
        Some(axum::Extension(tenant)) => {
            match crate::services::auth::authenticate_request(
                &headers,
                &tenant.tenant_id,
                &state.db,
                &state.credential_verifiers,
                &caller,
                true,
            )
            .await
            {
                Ok(mut ctx) => {
                    match crate::services::identity_policy::judge_call(&state, &mut ctx).await {
                        Ok(_) => Ok(()),
                        Err(e) => Err(crate::services::identity_policy::refusal_response(
                            &e,
                            crate::services::service_auth::deny(e.status_code(), &e.to_string()),
                        )
                        .await),
                    }
                }
                Err(e) => Err(crate::services::service_auth::deny(
                    e.status_code(),
                    &e.to_string(),
                )),
            }
        }
        None => crate::routes::evidence::require_system_caller(&state, &headers, &caller)
            .await
            .map_err(Response::from),
    };
    match admitted {
        Ok(()) => Json(version_of(&state.composition)).into_response(),
        Err(refusal) => refusal,
    }
}

#[utoipa::path(
    get,
    path = "/v1/auth/info",
    tag = "Gateway",
    summary = "The edition, before a credential",
    description = "Public: what a client or a deployment probe needs before it holds a \
                   credential, the edition and nothing else. The version is on \
                   `GET /v1/version`, for a credential.",
    responses(
        (status = 200, description = "The edition", body = AuthInfoResponse)
    )
)]
pub(crate) async fn auth_info(State(state): State<SharedState>) -> Json<Value> {
    Json(json!({"edition": state.composition.edition().as_str()}))
}

/// The API's `MAJOR.MINOR`: what the API document served without a
/// credential names as its version (never the build's patch release).
pub fn compatibility() -> String {
    let mut parts = env!("CARGO_PKG_VERSION").split('.');
    format!(
        "{}.{}",
        parts.next().unwrap_or("0"),
        parts.next().unwrap_or("0")
    )
}

/// What `GET /v1/version` answers for a composition: [`version_info`] of its
/// edition, and, for a composition whose extensions grant entitlements,
/// which it holds (`entitlements`, by name) and which extensions were left
/// out for want of one (`withheld`). A Community composition has neither
/// member.
pub fn version_of(composition: &crate::services::edition::Composition) -> Value {
    let mut info = version_info(composition.edition());
    if let Some(entitlements) = composition.entitlements() {
        info["entitlements"] = json!(entitlements);
        info["withheld"] = composition
            .withheld()
            .iter()
            .map(|(entitlement, extension)| {
                json!({"entitlement": entitlement, "extension": extension})
            })
            .collect();
    }
    info
}

/// What `GET /v1/version` answers for a process of `edition`, to a valid
/// credential. A client or a probe without one reads the edition on
/// `GET /v1/auth/info`.
pub fn version_info(edition: crate::services::edition::Edition) -> Value {
    json!({
        "service": "brutor-gateway-core",
        "version": env!("CARGO_PKG_VERSION"),
        "runtime": "rust/tokio",
        "edition": edition.as_str(),
        "features": {
            "llm_streaming": true,
            "mcp_proxy": true,
            "virtual_mcp": true,
            "oauth_proxy": true,
            "skill_execution": true,
            "guardrails": true,
            "usage_tracking": true,
        }
    })
}

#[utoipa::path(
    get,
    path = "/health",
    tag = "Gateway",
    summary = "Health check: the status; the detail for the platform",
    description = "Public: `{\"status\": \"healthy\"}` or `degraded`, for probes. Sent with the \
                   platform service key or a system administrator's session it also answers \
                   the detail: `criticals`, `components` (database, Redis, limits store, \
                   extensions, audit and evidence signing, keyring), `trust_bundles`, `stats` \
                   and, when forwarded certificates are on, the self-test. Any other credential \
                   is refused (403), one that does not verify is 401.",
    responses(
        (status = 200, description = "Health status", body = HealthResponse),
        (status = 401, description = "A credential that does not verify"),
        (status = 403, description = "A credential that is not the platform's or a system administrator's")
    )
)]
pub(crate) async fn health(
    State(state): State<SharedState>,
    caller: crate::routes::request::Caller,
    headers: HeaderMap,
) -> Response {
    let detail = health_detail(&state).await;
    // A probe carries no credential: the status. A credential asks for the
    // detail, which is the platform's.
    if !crate::middleware::bearer_challenge::carries_credential(&headers, None) {
        return Json(json!({"status": detail["status"]})).into_response();
    }
    match crate::routes::evidence::require_system_caller(&state, &headers, &caller).await {
        Ok(()) => Json(detail).into_response(),
        Err(refusal) => refusal.into(),
    }
}

/// The health detail: what `/health` answers the platform.
async fn health_detail(state: &SharedState) -> Value {
    let db_ok = sqlx::query("SELECT 1").execute(&state.db).await.is_ok();

    let redis_ok = if let Some(ref _redis) = state.redis {
        true // Connection manager auto-reconnects
    } else {
        false
    };

    let bg_stats = state.background_writer.stats();
    // Whether the Redis keeps the limits (`/ready` answers on it).
    let policy = state.redis_policy.status();
    // Whether the Redis the limits live on answers (`/ready` answers on it).
    let limits = state.usage_state.limits_status();
    let custody = state.background_writer.custody();
    // Each extension's readiness (`/ready` answers on it).
    let extensions: serde_json::Map<String, Value> = state
        .readiness
        .statuses()
        .into_iter()
        .map(|(name, s)| (name.to_owned(), json!(s)))
        .collect();
    let extensions_ready = extensions.values().all(|s| s["ready"] == true);
    // The audit chain's signing: unsigned is a critical, listed here on
    // every read (and raised once as an Inbox item by the writer).
    let signing = crate::services::audit_chain::signing_status();
    let mut criticals: Vec<Value> = if signing.state == "unsigned" {
        vec![
            json!({"code": "audit_chain_unsigned", "severity": "critical", "detail": signing.detail}),
        ]
    } else {
        Vec::new()
    };
    // The evidence key (records and tree heads): unsigned is a critical too.
    let evidence_signing = crate::services::evidence::key::signing_status(&state.db);
    if evidence_signing.state == "unsigned" {
        criticals.push(json!({"code": "evidence_unsigned", "severity": "critical", "detail": evidence_signing.detail}));
    }
    // A tenant's own key that does not sign: that tenant's governed calls
    // are refused (`evidence_key_unavailable`) until the background retry
    // has it sign again or it is rotated; other tenants are served.
    if evidence_signing.tenant_keys.unusable > 0 {
        criticals.push(json!({
            "code": "evidence_tenant_key_unusable",
            "severity": "critical",
            "detail": format!(
                "{} tenant(s) have an own evidence key that does not sign: their governed calls \
                 are refused (evidence_key_unavailable) until the key signs again, which the \
                 gateway retries in the background, or is rotated \
                 (POST /v1/evidence/keys/{{tenant}}/rotate); other tenants are served",
                evidence_signing.tenant_keys.unusable
            ),
        }));
    }

    let mut body = json!({
        "status": if db_ok && policy.ready && limits.store == "reachable" && extensions_ready { "healthy" } else { "degraded" },
        "criticals": criticals,
        "components": {
            "audit_signing": signing,
            "evidence_signing": evidence_signing,
            "database": if db_ok { "up" } else { "down" },
            "redis": if !redis_ok { "not_configured" } else if limits.store == "reachable" { "up" } else { "down" },
            "redis_eviction_policy": policy,
            "limits_store": limits,
            "extensions": extensions,
            // The keyring's key backends: the active one, and each provider
            // backend's last check (a backend that is down stops a key
            // rotation, never a request, so it does not degrade the status).
            "keyring": {
                "active_backend": crate::services::encryption::maintenance::active_backend(),
                "backends": crate::services::encryption::maintenance::backend_health(),
            },
        },
        // Never failing (as on /ready): counts of the trust domains per
        // bundle state.
        "trust_bundles": state.pop.bundles().health(brutor_time::UtcDateTime::now()).detail(),
        // `active_mcp_sessions` was removed here. Nothing ever
        // inserted into the session map, so it reported 0 on every deployment
        // forever: a number that reads as "no sessions right now" when it
        // actually meant "not measured". A health field that cannot be
        // non-zero is worse than an absent one.
        "stats": {
            "background_writes": {
                "scheduled": bg_stats.total_scheduled.load(std::sync::atomic::Ordering::Relaxed),
                "completed": bg_stats.total_completed.load(std::sync::atomic::Ordering::Relaxed),
                "failed": bg_stats.total_failed.load(std::sync::atomic::Ordering::Relaxed),
                // Rows shed under telemetry backpressure (proxy_metrics; a
                // usage_logs row only when its overflow is full too).
                // Non-zero ⇒ DB can't keep up.
                "dropped": bg_stats.total_dropped.load(std::sync::atomic::Ordering::Relaxed),
                // proxy_logs (audit): moved to the Redis spool, appended to
                // the local spill, refused by the database (dead list), and
                // lost (each logged at ERROR, counted and raised; under
                // fail_closed only at a stop no store took them in).
                "audit_spooled": bg_stats.audit_spooled.load(std::sync::atomic::Ordering::Relaxed),
                "audit_spilled": bg_stats.audit_spilled.load(std::sync::atomic::Ordering::Relaxed),
                "audit_dead_lettered": bg_stats.audit_dead_lettered.load(std::sync::atomic::Ordering::Relaxed),
                "audit_lost": bg_stats.audit_lost.load(std::sync::atomic::Ordering::Relaxed),
                // usage_logs rows moved to the durable spool, and rows
                // the database refused (kept on the dead list).
                "usage_spooled": bg_stats.total_spooled.load(std::sync::atomic::Ordering::Relaxed),
                "usage_dead_lettered": bg_stats.total_dead_lettered.load(std::sync::atomic::Ordering::Relaxed),
            },
            // Audit admission (`services::audit_admission`): the policy, the
            // records held in memory and not yet persisted (plus the slots
            // of calls in flight) against the capacity, whether any store
            // takes records right now, the calls refused, and the spill.
            "audit": {
                "policy": custody.policy().as_str(),
                "outstanding": custody.outstanding(),
                "capacity": custody.capacity(),
                "persisting": !custody.is_failing(),
                "refused_busy": custody.refused(crate::services::audit_admission::Refusal::Busy),
                "refused_unavailable": custody.refused(crate::services::audit_admission::Refusal::Unavailable),
                "spill_bytes": state.background_writer.wal().map(|w| w.used_bytes()),
                "spill_max_bytes": state.background_writer.wal().map(|w| w.max_bytes()),
            }
        }
    });
    if let Some(detail) = forwarded_detail(state) {
        body["forwarded_certificate_self_test"] = detail;
    }
    body
}
