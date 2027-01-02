// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//
// Tenant resolution middleware. The request's tenant is its authenticated
// principal's: a verified session token's tenant, else the X-Tenant-ID
// header (an API key, a workload or Brutor token is then held to it by
// authentication), else the API key's owner. A credential of another tenant
// than the header names is refused; a suspended tenant is refused wherever a
// tenant is resolved. Where addresses belong to tenants
// (`services::address`), the tenant is the address's, and nothing else is
// asked.

use crate::services::err_response::ErrResponse;
use crate::services::{SharedState, address};
use std::task::{Context, Poll};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use futures::future::BoxFuture;
use tower::{Layer, Service};

use crate::services::open_work::HeldBody;
use crate::services::system_alerts::{SystemAlertInput, spawn_raise};
use crate::services::tenant_gate::{self, Asked, Question, TenantBlock, TenantGateUnavailable};

/// Extension that carries the resolved tenant ID and its suspension through
/// the request.
#[derive(Clone, Debug)]
pub struct TenantContext {
    pub tenant_id: String,
    pub suspended: bool,
}

impl TenantContext {
    /// Returns `true` when the tenant is suspended: the one standing the
    /// Community Edition knows. (Another reason to refuse a tenant, such as
    /// the Enterprise Edition's expired trial, is the installation's
    /// `services::tenant_gate::TenantGate`.)
    pub fn is_blocked(&self) -> bool {
        self.suspended
    }
}

// What a path requires of this layer — whether a tenant is resolved at all,
// whether a request without one is refused, whether a suspended tenant is
// blocked — is not decided here. It is the path's rule in the registry
// `services::tenant_paths` (`AppState.tenant_paths`), which the Community
// Edition fills with its own paths and which other pieces add to when they
// are installed. A path nobody registered gets the most restrictive rule.
// This file names no path of its own:
// `tests/tenant_paths_guard.rs`.

/// The layer's refusal of a request whose credential belongs to another
/// tenant than the one it names.
/// The shape of authentication's own refusal of it (`code`:
/// `tenant_mismatch`, the sentence in `error`).
pub const TENANT_MISMATCH_BODY: &str = r#"{"error":"The credential belongs to another tenant than the one the request names.","code":"tenant_mismatch"}"#;

/// The claims of the session token the request carries, verified as
/// authentication verifies them (signature, registered type, expiry), from
/// `X-Gateway-Authorization` first and `Authorization` after, as
/// authentication reads them. `None` when it carries none that verifies:
/// whether the session stands is authentication's question.
fn verified_session(
    headers: &axum::http::HeaderMap,
    state: &SharedState,
) -> Option<crate::models::auth::GatewayJwtClaims> {
    let decode = |token: &str| {
        crate::services::auth::decode_gateway_jwt(token, &state.credential_verifiers).ok()
    };
    let from_gateway = headers
        .get(crate::constants::headers::X_GATEWAY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(decode);
    from_gateway.or_else(|| {
        headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("Bearer: "))
            })
            .map(str::trim)
            .filter(|v| !v.starts_with(crate::constants::headers::BEARER_API_KEY_PREFIX))
            .and_then(decode)
    })
}

/// The answer to a request that names no tenant where one is required: 401,
/// a request without valid credentials for a protected resource, with the
/// Bearer challenge. Also what a governed
/// MCP route answers a call that carries a credential but names no tenant
/// (`routes::mcp`).
pub fn no_tenant_response() -> Response {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header("content-type", "application/json")
        .header(
            axum::http::header::WWW_AUTHENTICATE,
            crate::services::error_envelope::WWW_AUTHENTICATE_BEARER,
        )
        .body(Body::from(
            r#"{"error":{"message":"Missing or invalid credentials. Provide X-Tenant-ID header or a valid bearer token / API key."}}"#,
        ))
        .unwrap()
}

/// The tenant of the OAuth facade's MCP access token the request carries in
/// `Authorization`, once it verifies under one of that tenant's own token
/// keys: a standard MCP client sends no `X-Tenant-ID`, and its token names
/// its tenant as a session token does. Where the token may be used is
/// authentication's question (`auth::authenticate_mcp_request`). `Err`: the
/// keys could not be read, answered 503 (never a request without a tenant).
async fn verified_mcp_token_tenant(
    headers: &axum::http::HeaderMap,
    state: &SharedState,
) -> Result<Option<String>, ErrResponse> {
    let Some(token) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
    else {
        return Ok(None);
    };
    crate::services::mcp_access_token::verified_tenant(
        state.oauth_token_manager.mcp_token_keys(),
        &state.config.public_url,
        token,
        brutor_time::UtcDateTime::now().unix_seconds(),
    )
    .await
    .map_err(|_| {
        Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header("content-type", "application/json")
            .header("Retry-After", "5")
            .body(Body::from(
                r#"{"error":"the token signing keys could not be read; retry"}"#,
            ))
            .unwrap()
    })
    .map_err(Into::into)
}

/// The API key the request carries (`Authorization: Bearer sk_brutor_api_…`
/// or `X-API-Key`). Some clients (e.g. Goose) send "Bearer: <key>" with a
/// colon.
fn api_key_of(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("Bearer: "))
        })
        .map(|v| v.trim())
        .filter(|v| v.starts_with(crate::constants::headers::BEARER_API_KEY_PREFIX))
        .map(String::from)
        .or_else(|| {
            headers
                .get(crate::constants::headers::X_API_KEY)
                .and_then(|v| v.to_str().ok())
                .map(|v| {
                    v.strip_prefix("Bearer ")
                        .or_else(|| v.strip_prefix("Bearer: "))
                        .unwrap_or(v)
                        .trim()
                        .to_string()
                })
        })
}

/// Whose key this is: from the TTL cache (30 s; a revoked key still hits
/// 401 within that window), else the database. `Ok(None)`: no such key
/// that stands (cached too: the credential-stuffing mitigation, see
/// `tenant_cache.rs`). A lookup that fails is the layer's 500, never cached.
async fn key_owner(
    state: &SharedState,
    key: &str,
) -> Result<Option<crate::services::tenant_cache::ApiKeyOwner>, ErrResponse> {
    use sha2::{Digest, Sha256};
    let hash = format!("{:x}", Sha256::digest(key.as_bytes()));
    if let Some(cached) = state.tenant_cache.get_api_key(&hash) {
        tracing::debug!(found = cached.is_some(), cache = "hit", "API key owner");
        return Ok(cached);
    }
    let result = sqlx::query_as::<_, (String, bool)>(
        "SELECT tenant_id, scope = 'global' FROM api_keys \
         WHERE key_hash = $1 AND enabled = true AND revoked = false",
    )
    .bind(&hash)
    .fetch_optional(&state.db)
    .await;
    let owner = match result {
        Ok(row) => row.map(
            |(tenant_id, shared)| crate::services::tenant_cache::ApiKeyOwner { tenant_id, shared },
        ),
        Err(e) => {
            tracing::error!(error = %e, "API key DB lookup failed");
            return Err(Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"error":"Auth lookup failed"}"#))
                .unwrap()
                .into());
        }
    };
    if owner.is_none() {
        tracing::warn!(
            key_prefix = &key[..key.len().min(20)],
            "API key not found in database"
        );
    }
    state.tenant_cache.insert_api_key(hash, owner.clone());
    Ok(owner)
}

/// Tower layer for tenant resolution.
#[derive(Clone)]
pub struct TenantLayer {
    state: SharedState,
}

impl TenantLayer {
    pub fn new(state: SharedState) -> Self {
        Self { state }
    }
}

impl<S> Layer<S> for TenantLayer {
    type Service = TenantMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TenantMiddleware {
            inner,
            state: self.state.clone(),
        }
    }
}

#[derive(Clone)]
pub struct TenantMiddleware<S> {
    inner: S,
    state: SharedState,
}

impl<S> Service<Request<Body>> for TenantMiddleware<S>
where
    S: Service<Request<Body>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<Body>) -> Self::Future {
        let mut inner = self.inner.clone();
        let state = self.state.clone();

        // What authentication, deeper in, does not know about this request:
        // its route, and this instance's table of refused agent credentials.
        // Every route is behind this middleware.
        let refusal_scope = crate::services::refused_agent_credential::RequestScope::new(
            req.uri().path(),
            &self.state.route_surfaces,
            self.state.refused_credentials.clone(),
        )
        .with_method(req.method().as_str());

        Box::pin(crate::services::refused_agent_credential::scope(
            refusal_scope,
            async move {
                let path = req.uri().path();
                let method = req.method().clone();

                tracing::debug!(%path, %method, "Tenant middleware processing request");

                // The path's rule: registered, or the most restrictive one.
                let rule = state.tenant_paths.rule_for(path);
                // Paths that carry their own tenant, or need none (health
                // probes, public documents, the OAuth proxy): listed, each
                // with its reason, in `services::tenant_paths`.
                let open = rule.skips_resolution();

                // What the request carries that names a tenant: the
                // `X-Tenant-ID` header, a verified session token (in
                // `X-Gateway-Authorization` or `Authorization`), an API key.
                // At a tenant's own address the header is the address's
                // tenant, and a credential does not name another: whether it
                // belongs there is authentication's question.
                let at_address = address::tenant().is_some();
                let named = req
                    .headers()
                    .get(crate::constants::headers::X_TENANT_ID)
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);
                let session = match at_address {
                    true => None,
                    false => verified_session(req.headers(), &state),
                };
                let api_key = match at_address {
                    true => None,
                    false => api_key_of(req.headers()),
                };

                // The key's owner: needed to resolve a tenant, and to hold
                // the key to the tenant the request names. A path that
                // resolves no tenant asks for it only when a tenant is named.
                let key_owner = match api_key.as_deref() {
                    Some(key) if named.is_some() || !open => match key_owner(&state, key).await {
                        Ok(owner) => owner,
                        Err(resp) => return Ok(resp.into()),
                    },
                    _ => None,
                };

                // The authenticated principal's tenant is the request's.
                // A session token names its tenant (a system
                // administrator's names none: it acts on the tenant the
                // request names, which authentication allows only where
                // the installation has system administrators, and records);
                // a key that is not shared belongs to its tenant. When any
                // two of these and the header disagree, the request is
                // refused here, on every path, before any route runs. It used
                // to go on as the token's tenant, the header ignored, or to
                // be refused, or not, by each route on its own.
                let session_tenant = match session.as_ref().and_then(|c| c.tenant_id.clone()) {
                    Some(tenant) => Some(tenant),
                    None if at_address => None,
                    None => match verified_mcp_token_tenant(req.headers(), &state).await {
                        Ok(tenant) => tenant,
                        Err(resp) => return Ok(resp.into()),
                    },
                };
                let bound_key_tenant = key_owner
                    .as_ref()
                    .filter(|owner| !owner.shared)
                    .map(|owner| owner.tenant_id.clone());
                let disagree = {
                    let mut stated = [
                        named.as_deref(),
                        session_tenant.as_deref(),
                        bound_key_tenant.as_deref(),
                    ]
                    .into_iter()
                    .flatten();
                    stated
                        .next()
                        .is_some_and(|first| stated.any(|other| other != first))
                };
                if disagree {
                    tracing::warn!(
                        %path,
                        named = ?named,
                        session_tenant = ?session_tenant,
                        key_tenant = ?bound_key_tenant,
                        "Refusing request — its credential belongs to another tenant than the one it names"
                    );
                    return Ok(Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .header("content-type", "application/json")
                        .body(Body::from(TENANT_MISMATCH_BODY))
                        .unwrap());
                }

                if open {
                    // The path carries its own tenant, or none. A gate that
                    // speaks for every request is asked about that one here.
                    if state.tenant_gate.everywhere() {
                        return serve_held(inner, state, named, req).await;
                    }
                    return inner.call(req).await;
                }

                // The tenant: the session's, else the header's, else the
                // key's. (They agree wherever more than one is stated.)
                let tenant_id = session_tenant
                    .or(named)
                    .or(key_owner.map(|owner| owner.tenant_id));
                tracing::debug!(?tenant_id, "Tenant from session, header or key");

                let tenant_id = match tenant_id {
                    Some(id) => {
                        tracing::debug!(tenant_id = %id, "Tenant resolved");
                        id
                    }
                    None => {
                        // The rule requires a tenant (the proxy surfaces, and
                        // every path nobody registered).
                        if rule.requires_tenant() {
                            // System MCP paths may get an initial unauthenticated probe
                            // before the client retries with proper auth — log at debug level.
                            if path.starts_with("/v1/proxy/mcp/system-") {
                                tracing::debug!(%path, "No tenant context for system MCP path — rejecting (portal will retry with auth)");
                            } else {
                                tracing::warn!(%path, "No tenant context found — rejecting request");
                            }
                            // RFC 7235 §3.1: 401 is the correct status when a
                            // request lacks valid auth credentials for a
                            // protected resource. Previously this returned 400,
                            // which signals "malformed request" — wrong semantic
                            // and prevents SDKs from invoking their refresh-
                            // and-retry logic. RFC 6750 §3 also requires
                            // WWW-Authenticate on a Bearer-protected 401.
                            return Ok(no_tenant_response());
                        }
                        // Registered as "tenant optional": the route resolves
                        // its caller itself.
                        if state.tenant_gate.everywhere() {
                            return serve_held(inner, state, None, req).await;
                        }
                        return inner.call(req).await;
                    }
                };

                // -----------------------------------------------------------------
                // Load tenant status from DB (the suspension check).
                // TTL cache (5 s); pub/sub-driven invalidation on
                // suspend/unsuspend brings staleness down to ms.
                // -----------------------------------------------------------------
                let (suspended, suspension_reason) = match state.tenant_cache.get_tenant(&tenant_id)
                {
                    Some(s) => {
                        tracing::debug!(
                            tenant_id = %tenant_id,
                            cache = "hit",
                            "tenant status from cache"
                        );
                        (s.suspended, s.suspension_reason)
                    }
                    None => {
                        let tenant_row =
                            crate::services::tenant_features::load_status(&state.db, &tenant_id)
                                .await;
                        match tenant_row {
                            Ok(Some(status)) => {
                                // Cache the success — most tenants will see
                                // hundreds of requests within the 5 s TTL.
                                let row = (status.suspended, status.suspension_reason.clone());
                                state.tenant_cache.insert_tenant(tenant_id.clone(), status);
                                row
                            }
                            Ok(None) => {
                                tracing::warn!(tenant_id = %tenant_id, "Tenant not found in database");
                                let resp = Response::builder()
                                    .status(StatusCode::FORBIDDEN)
                                    .header("content-type", "application/json")
                                    .body(Body::from(r#"{"error":"Tenant not found."}"#))
                                    .unwrap();
                                return Ok(resp);
                            }
                            Err(e) => {
                                // Local DB lookup failed. Previously this path
                                // silently continued with default tenant state
                                // (suspended=false), which is a latent auth-bypass
                                // hazard — a suspended tenant would still be
                                // served during a DB flake.
                                //
                                // Correct behavior: surface the failure (system
                                // alert + ERROR log) and return 503. The alert
                                // dedup key covers the whole storm of concurrent
                                // failures; only one alert row is written even
                                // under heavy traffic.
                                tracing::error!(
                                    tenant_id = %tenant_id,
                                    error = %e,
                                    "Tenant status query failed — returning 503"
                                );
                                spawn_raise(
                                    state.db.clone(),
                                    SystemAlertInput::internal_error(
                                        Some(tenant_id.clone()),
                                        "middleware.tenant.status_query",
                                        Some(e.to_string()),
                                        format!(
                                            "Failed to load tenant row for the suspension check: {e}"
                                        ),
                                    ),
                                );
                                let resp = Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .header("content-type", "application/json")
                                .header("Retry-After", "5")
                                .body(Body::from(
                                    r#"{"error":"Tenant status temporarily unavailable. Retry shortly."}"#,
                                ))
                                .unwrap();
                                return Ok(resp);
                            }
                        }
                    }
                };

                let ctx = TenantContext {
                    tenant_id,
                    suspended,
                };

                // Block runtime paths for a suspended tenant: the paths whose
                // rule says so, and every path nobody registered. The wire error
                // is the tenant's standing, `tenant_suspended`, never
                // `trial_expired`, which is for a trial that ran out.
                if rule.blocks_suspended() {
                    let block = if suspended && !state.tenant_gate.everywhere() {
                        Some(TenantBlock {
                            code: "tenant_suspended",
                            message: suspension_reason
                                .as_deref()
                                .unwrap_or("Account suspended")
                                .to_string(),
                            to_strangers: false,
                            retry_after_secs: None,
                        })
                    } else {
                        // Any further reason is the installation's:
                        // none in the Community Edition, the trial gate in
                        // the Enterprise Edition. A gate that cannot decide
                        // refuses, as an unreadable tenant status does.
                        match state.tenant_gate.gates() {
                            false => None,
                            // Asked in `serve_held`, below.
                            true if state.tenant_gate.everywhere() => None,
                            true => {
                                let asked = Asked {
                                    method: method.as_str(),
                                    path,
                                };
                                match state
                                    .tenant_gate
                                    .check(&state.db, &ctx.tenant_id, asked, None)
                                    .await
                                {
                                    Ok(block) => block,
                                    Err(TenantGateUnavailable) => {
                                        tracing::error!(
                                            tenant_id = %ctx.tenant_id,
                                            "Tenant gate could not decide — returning 503"
                                        );
                                        return Ok(tenant_gate::unavailable());
                                    }
                                }
                            }
                        }
                    };
                    if let Some(block) = block {
                        tracing::info!(
                            tenant_id = %ctx.tenant_id,
                            %suspended,
                            code = block.code,
                            %path,
                            "Blocking request — the tenant is refused"
                        );
                        let body = serde_json::json!({
                            "error": block.code,
                            "message": block.message,
                        });
                        let resp = Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .header("content-type", "application/json")
                            .body(Body::from(body.to_string()))
                            .unwrap();
                        return Ok(resp);
                    }
                }

                let tenant_id = ctx.tenant_id.clone();
                req.extensions_mut().insert(ctx);

                if state.tenant_gate.everywhere() {
                    return serve_held(inner, state, Some(tenant_id), req).await;
                }
                inner.call(req).await
            },
        ))
    }
}

/// Serve a request where the installation's gate speaks for every request
/// (`TenantGate::everywhere`): judged now by its path, judged again by
/// authentication for its caller, and what it leaves open held, so that it
/// ends when the tenant is stopped (`services::open_work`). Without a tenant
/// yet, only authentication, which finds it, can ask. Before all of it, the
/// request is counted against the tenant's rate (`services::governed_calls`),
/// which needs no more than the address.
async fn serve_held<S>(
    mut inner: S,
    state: SharedState,
    tenant_id: Option<String>,
    req: Request<Body>,
) -> Result<Response, S::Error>
where
    S: Service<Request<Body>, Response = Response> + Send,
    S::Future: Send,
{
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let asked = Asked {
        method: method.as_str(),
        path: &path,
    };
    let meter = state.call_meter.clone();
    let metered = tenant_id.clone().filter(|_| meter.on());
    let count_refusal = |code| {
        if let Some(tenant_id) = metered.as_deref() {
            meter.refused(tenant_id, asked, code);
        }
    };
    if let Some(tenant_id) = metered
        .as_deref()
        .filter(|_| address::is_a_callers() && !address::is_the_portals())
    {
        match meter.request(&state, tenant_id).await {
            Ok(None) => {}
            Ok(Some(block)) => {
                count_refusal(block.code);
                // Its body is not read for an id: this is what is refused
                // because there is too much of it.
                return Ok(block.answer(&path, serde_json::Value::Null));
            }
            Err(TenantGateUnavailable) => return Ok(tenant_gate::unavailable()),
        }
    }
    let mut hold = None;
    // The tenant's standing refuses this request whoever sends it, and
    // whoever sends it at the tenant's own address may be a stranger: only
    // who proves to belong to the tenant is told (below).
    let mut untold = None;
    if let Some(tenant_id) = tenant_id {
        match state
            .tenant_gate
            .check(&state.db, &tenant_id, asked, None)
            .await
        {
            Ok(None) => {}
            Ok(Some(block)) if address::is_public() && !block.to_strangers => {
                tracing::info!(%tenant_id, code = block.code, %path, "The tenant is refused — its callers are told, strangers are not");
                if state.tenant_paths.serves_strangers(&path) {
                    return Ok(address::nobodys(req.headers()));
                }
                untold = Some(req.headers().clone());
            }
            Ok(Some(block)) => {
                tracing::info!(%tenant_id, code = block.code, %path, "Blocking request — the tenant is refused");
                count_refusal(block.code);
                let rpc_id = match tenant_gate::speaks_mcp(&path) {
                    true => tenant_gate::rpc_id_of(req.into_body()).await,
                    false => serde_json::Value::Null,
                };
                return Ok(block.answer(&path, rpc_id));
            }
            Err(TenantGateUnavailable) => {
                tracing::error!(%tenant_id, "Tenant gate could not decide — returning 503");
                return Ok(tenant_gate::unavailable());
            }
        }
        if untold.is_none() {
            let open = state.open_work.hold(true, &tenant_id);
            // A connection on the mutual TLS listener closes when a tenant it
            // served is stopped.
            if let Some(connection) = req
                .extensions()
                .get::<std::sync::Arc<crate::mtls::ConnectionState>>()
            {
                connection.serves(&tenant_id, &open);
            }
            hold = Some(open);
        }
    }
    let question = Question::new(state.tenant_gate.clone(), method.as_str(), &path);
    let response = tenant_gate::scope(question.clone(), inner.call(req)).await?;
    if let Some(block) = question.take_refusal() {
        count_refusal(block.code);
        // The JSON-RPC id of the refused call, where the route named it.
        let rpc_id = match tenant_gate::speaks_mcp(&path) {
            true => tenant_gate::rpc_id_of(response.into_body()).await,
            false => serde_json::Value::Null,
        };
        return Ok(block.answer(&path, rpc_id));
    }
    if let Some(code) = question.noted() {
        count_refusal(code);
    }
    // A route that asked nobody who they are and served all the same.
    if let Some(asked) = untold
        && !question.was_judged()
        && !(response.status().is_client_error() || response.status().is_server_error())
    {
        return Ok(address::nobodys(&asked));
    }
    let Some(hold) = hold else {
        return Ok(response);
    };
    let events_of =
        crate::services::proxy_headers::is_event_stream(response.headers()).then(|| path.clone());
    let (parts, body) = response.into_parts();
    // An answer that is whole is sent; only what is still being made is held.
    if events_of.is_none() && http_body::Body::size_hint(&body).exact().is_some() {
        return Ok(Response::from_parts(parts, body));
    }
    Ok(Response::from_parts(
        parts,
        Body::from_stream(HeldBody::new(body, hold, events_of)),
    ))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ctx(suspended: bool) -> TenantContext {
        TenantContext {
            tenant_id: "test-tenant".to_string(),
            suspended,
        }
    }

    // -- TenantContext -------------------------------------------------------

    #[test]
    fn tenant_context_stores_tenant_id() {
        let ctx = make_ctx(false);
        assert_eq!(ctx.tenant_id, "test-tenant");
    }

    #[test]
    fn tenant_context_clone() {
        let ctx = make_ctx(false);
        let cloned = ctx.clone();
        assert_eq!(cloned.tenant_id, "test-tenant");
    }

    #[test]
    fn tenant_context_debug_format() {
        let ctx = make_ctx(false);
        let debug = format!("{:?}", ctx);
        assert!(debug.contains("test-tenant"));
    }

    // -- is_blocked -----------------------------------------------------------

    #[test]
    fn not_blocked_normal_tenant() {
        let ctx = make_ctx(false);
        assert!(!ctx.is_blocked());
    }

    #[test]
    fn blocked_when_suspended() {
        let ctx = make_ctx(true);
        assert!(ctx.is_blocked());
    }

    // A trial is not the Community Edition's concern:
    // the context has no trial fields, and the three tests that held
    // "blocked when the trial is over / not while it runs / not without an
    // end date" are the Enterprise trial gate's (`enterprise/src/trial.rs`).

    // The path tests (`runtime_path_*`, `skip_*`, `requires_tenant_*`) moved
    // with the lists they tested: `services::tenant_paths::tests` for the
    // Community paths, `services::portal_session::tests` for the portal's.
}
