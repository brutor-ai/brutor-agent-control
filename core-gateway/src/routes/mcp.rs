// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # MCP Proxy Routes (Model Context Protocol)
//!
//! Acts as an intelligent gateway between LLMs and external tools/data sources.
//!
//! ## Key Features
//! - **Dual-Mode Proxying**: Detects and handles both JSON-RPC (stateful) and REST (stateless) calls.
//! - **Credential Injection**: Automatically attaches OAuth Bearer tokens to upstream tool calls.
//! - **Header Sanitization**: Strips step-by-step HTTP headers to prevent request smuggling.
//! - **Security Capping**: Enforces strict payload limits (10MB) to protect against OOM attacks.
//!
//! ## Route Layout
//!
//! Two client-facing paths share the same dispatch pipeline. The choice between
//! them is part of the public contract — clients should pick deliberately.
//!
//! ### `/v1/proxy/mcp/{server_id}` — canonical client URL
//!
//! The standard entrypoint for talking to an MCP server through the gateway:
//! JSON-RPC method calls (`initialize`, `tools/list`, `tools/call`, …) and
//! Streamable HTTP (SSE) responses. The proxy automatically appends the
//! server's configured `mcp_endpoint_path` (set at registration time) before
//! forwarding upstream — clients **must not** include it in the URL themselves,
//! or they will hit a doubled path on the upstream and typically receive 404/405.
//!
//! ### `/v1/proxy/mcp/{server_id}/{*path}` — sub-path
//!
//! Used for two specific cases, distinguished by the first character of the path:
//!
//! 1. **OAuth discovery** — a path with a segment that starts with `.` (e.g.
//!    `.well-known/oauth-protected-resource`, `.env`, `..`) is answered by the
//!    gateway and never forwarded upstream. `.well-known/oauth-protected-resource`
//!    of a server with per-user OAuth is its [RFC 9728] metadata: the governed
//!    route is the resource and the gateway's OAuth facade for the server is
//!    the authorization server, so a client never leaves the gateway's token
//!    custody. Every other name, and any other server, is `404`.
//!
//! 2. **REST-style MCP servers** — any other sub-path is appended to `base_url`
//!    verbatim. Escape hatch for MCP implementations that expose plain HTTP
//!    endpoints rather than (or alongside) the standard JSON-RPC entrypoint.
//!    Rarely needed; canonical JSON-RPC clients should use `/{server_id}`.
//!
//! Exact dispatch rules live in [`proxy_with_path`] and [`build_target_url`].
//!
//! [RFC 9728]: https://www.rfc-editor.org/rfc/rfc9728

use crate::services::address;
use crate::services::err_response::ErrResponse;
use crate::services::mcp_limits::McpInFlight;
use crate::services::retry::AttemptError;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{any, get};
use serde_json::{Value, json};

use crate::constants;
use crate::middleware::tenant::TenantContext;
use crate::models::auth::AuthType;
use crate::models::db::McpServer;
use crate::services::a2a_delegation::{
    ABSOLUTE_MAX_DEPTH, CallChain, DelegationError, TraceContinuity,
};
use crate::services::proxy_logger::{self, body_preview, extract_user_agent};
use crate::services::url_params::Path;
use crate::services::{
    SharedState, agent_approval, auth, guardrails, proxy_metrics, system_server, usage,
};

/// Tag this row's chain root with what initiated it. MCP tools/call
/// from an LLM tool-call decision should INHERIT the LLM's chain (not
/// mint a new root) — so this returns `None` for non-root spans by
/// design; only the very first step carries the tag.
fn root_kind_for_auth(auth_type: &AuthType, is_root: bool) -> Option<&'static str> {
    if !is_root {
        return None;
    }
    match auth_type {
        AuthType::GatewayJwt => Some("llm_user"),
        AuthType::ApiKey => Some("agent_invocation"),
        _ => Some("external_api"),
    }
}

/// MCP proxy router.
///
/// Two client-facing paths share one dispatch pipeline:
///
/// * `/{server_id}` — canonical JSON-RPC + Streamable HTTP entrypoint.
///   The proxy appends the server's configured `mcp_endpoint_path`
///   before forwarding upstream.
/// * `/{server_id}/{*path}` — OAuth discovery (`.well-known/*`, answered
///   by the gateway) and REST-style sub-paths ([`build_target_url`]).
///
/// Both use `any()` so the same handler accepts the full MCP method
/// matrix (POST for JSON-RPC, GET for the optional SSE listener
/// channel, DELETE for session teardown).
///
/// Full contract is documented in the module-level docs at the top of
/// this file and on the [`proxy_root`] / [`proxy_with_path`]
/// `utoipa::path` blocks (rendered by Swagger UI).
pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/", get(crate::routes::mcp_catalog::list_servers))
        .route("/health", get(health))
        .route("/{server_id}", any(proxy_root))
        .route("/{server_id}/", any(proxy_root))
        .route("/{server_id}/{*path}", any(proxy_with_path))
}

#[utoipa::path(
    method(post, get, put, delete),
    path = "/v1/proxy/mcp/{server_id}/{path}",
    tag = "MCP",
    summary = "MCP server proxy (sub-path: OAuth discovery and REST passthrough)",
    description = r#"
Proxies requests to a **sub-path** on a registered MCP server.

> ⚠ For normal JSON-RPC + Streamable HTTP calls, use the canonical endpoint
> `POST /v1/proxy/mcp/{server_id}` — the gateway appends the server's configured
> `mcp_endpoint_path` itself, so clients **must not** include it in the URL.

This endpoint exists for **two specific use cases**, picked apart by the first
character of `{path}`:

### 1. OAuth discovery (answered by the gateway)

A path with a segment that starts with `.` is answered by the gateway and
never forwarded to the MCP server. `GET /v1/proxy/mcp/{server_id}/.well-known/oauth-protected-resource`
of a server with per-user OAuth returns its
[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) protected-resource metadata:
`resource` is this governed route and `authorization_servers` names the
gateway's OAuth facade for the server and its identity provider. Every other
name (`.env`, `..`, any other discovery document), and any server without
per-user OAuth, is `404`.

### 2. REST-style MCP servers (escape hatch)

Any other sub-path is appended to `base_url` verbatim. Used by non-standard
MCP implementations that expose plain HTTP endpoints rather than (or in
addition to) the JSON-RPC entrypoint. Rarely needed — modern Streamable HTTP
clients should target `/v1/proxy/mcp/{server_id}` instead.

**Example:** `GET /v1/proxy/mcp/{server_id}/tools/list-rest`

### Required headers

| Header | Value | Notes |
|---|---|---|
| `Authorization` | `Bearer sk_brutor_api_…` | Group-scoped API key |
| `X-Tenant-ID` | `<tenant-slug>` | Required for tenant routing |
| `Accept` | `application/json, text/event-stream` | Streamable HTTP requires **both** |
| `Content-Type` | `application/json` | For JSON-RPC bodies |
"#,
    params(
        ("server_id" = String, Path, description = "MCP server ID (e.g. `mcp-01KR…`)"),
        ("path" = String, Path, description = "Sub-path. A dot-segment (a segment starting with `.`, also percent-encoded, once or more) → answered by the gateway (OAuth discovery; never forwarded). Otherwise → appended to `base_url` verbatim."),
    ),
    responses(
        (status = 200, description = "MCP server response (JSON or SSE stream)"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Access denied — user's group does not have access to this MCP server"),
        (status = 404, description = "MCP server not found or disabled"),
        (status = 413, description = "Request body over the MCP payload limit (`data.max_payload_size_mb`, never above 10 MiB)"),
        (status = 429, description = "MCP usage limit exceeded — a quota, a frequency limit or a concurrency allowance (JSON-RPC error, `error.data.limit_type`), or the limits cannot be read (`limits_unavailable`)"),
        (status = 502, description = "The MCP server's answer is over the payload limit (JSON-RPC `payload_too_large`) or broke off"),
        (status = 504, description = "The MCP server did not answer within the call's timeout"),
    ),
    security(("api_key" = []), ("bearer" = []))
)]
pub(crate) async fn proxy_with_path(
    State(state): State<SharedState>,
    client_addr: crate::routes::request::Caller,
    method: Method,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
    Path((server_id, path)): Path<(String, String)>,
    body: Body,
) -> Response {
    // Nothing with a dot-segment (`.well-known/*` above all, `..`, `.env`,
    // and each of them percent-encoded once or more, or split by an encoded
    // `/` or `\`) is forwarded upstream: the gateway answers the discovery
    // of its governed routes itself, so a client never leaves its token
    // custody, and no climb out of the server's path reaches its upstream
    // (`services::dot_segments`). Any other dot-path is not found, and so is
    // a path with a control character (a parser drops tab and newline, so
    // `%09..` would climb as `..`).
    if !crate::services::dot_segments::is_forwardable_sub_path(&path) {
        return well_known(&state, tenant, &server_id, &method, &path).await;
    }
    proxy_request(
        state,
        method,
        headers,
        tenant,
        &server_id,
        Some(&path),
        body,
        client_addr,
    )
    .await
}

#[utoipa::path(
    method(post, get, put, delete),
    path = "/v1/proxy/mcp/{server_id}",
    tag = "MCP",
    summary = "MCP server proxy (canonical client URL)",
    description = r#"
**Canonical entrypoint** for talking to a registered MCP server through the
gateway. This is the URL that MCP clients should use for normal operation.

### What it does

- Proxies JSON-RPC methods (`initialize`, `tools/list`, `tools/call`,
  `prompts/list`, `resources/read`, …).
- Supports Streamable HTTP transport — the gateway negotiates between a one-shot
  JSON response and an SSE stream based on the `Accept` header.
- Injects credentials. If the MCP server is registered with `auth_type=oauth`
  and a refresh token, the gateway attaches a fresh Bearer token to the upstream
  call. Clients do **not** need to manage MCP-server credentials themselves.
- Enforces group access and usage quotas (call count, daily budget).
- Logs every call to `proxy_logs` with tenant, group, method, capability,
  upstream latency, and result.

### Endpoint-path handling

The gateway **automatically appends** the server's configured `mcp_endpoint_path`
(set at registration time) when forwarding to the upstream. Clients **must not**
include it in the URL — doing so produces a doubled path on the upstream and
typically returns 404/405.

Example: a server registered with `base_url=https://upstream.example.com`
and `mcp_endpoint_path=/mcp` is reached at:

| Client sends             | Gateway forwards to             |
|--------------------------|---------------------------------|
| `/v1/proxy/mcp/{id}`     | `https://upstream.example.com/mcp` |

### Required headers

| Header | Value | Notes |
|---|---|---|
| `Authorization` | `Bearer sk_brutor_api_…` | Group-scoped API key |
| `X-Tenant-ID` | `<tenant-slug>` | Required for tenant routing |
| `Accept` | `application/json, text/event-stream` | Streamable HTTP requires **both** — sending only `application/json` may produce 405/406 |
| `Content-Type` | `application/json` | For JSON-RPC bodies |

### Related endpoints

- For OAuth discovery (`.well-known/*`) or REST-style sub-paths, see
  `POST /v1/proxy/mcp/{server_id}/{path}`.

### Example: initialize handshake

```bash
curl -X POST "https://gateway.example.com/v1/proxy/mcp/{server_id}" \
  -H "Authorization: Bearer sk_brutor_api_…" \
  -H "X-Tenant-ID: my-tenant" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
      "protocolVersion": "2025-06-18",
      "clientInfo": {"name": "my-client", "version": "1.0"},
      "capabilities": {}
    }
  }'
```
"#,
    params(
        ("server_id" = String, Path, description = "MCP server ID (e.g. `mcp-01KR…`)"),
    ),
    responses(
        (status = 200, description = "MCP server response (JSON or SSE stream)"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Access denied — user's group does not have access to this MCP server"),
        (status = 404, description = "MCP server not found or disabled"),
        (status = 413, description = "Request body over the MCP payload limit (`data.max_payload_size_mb`, never above 10 MiB)"),
        (status = 429, description = "MCP usage limit exceeded — a quota, a frequency limit or a concurrency allowance (JSON-RPC error, `error.data.limit_type`), or the limits cannot be read (`limits_unavailable`)"),
        (status = 502, description = "The MCP server's answer is over the payload limit (JSON-RPC `payload_too_large`) or broke off"),
        (status = 504, description = "The MCP server did not answer within the call's timeout"),
    ),
    security(("api_key" = []), ("bearer" = []))
)]
pub(crate) async fn proxy_root(
    State(state): State<SharedState>,
    client_addr: crate::routes::request::Caller,
    method: Method,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
    Path(server_id): Path<String>,
    body: Body,
) -> Response {
    proxy_request(
        state,
        method,
        headers,
        tenant,
        &server_id,
        None,
        body,
        client_addr,
    )
    .await
}

async fn proxy_request(
    state: SharedState,
    method: Method,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
    server_id: &str,
    path: Option<&str>,
    body: Body,
    client_addr: crate::routes::request::Caller,
) -> Response {
    let start = Instant::now();
    let correlation_id = headers
        .get(crate::constants::headers::X_CORRELATION_ID)
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    tracing::debug!(
        server_id,
        method = %method,
        path,
        correlation_id = %correlation_id,
        "MCP proxy_request entered"
    );

    let tenant_id = match tenant {
        Some(t) => t.tenant_id.clone(),
        None => {
            return untenanted_call(
                &state,
                &headers,
                &client_addr,
                crate::services::mcp_access_token::RouteKind::Mcp,
                server_id,
            )
            .await;
        }
    };

    // Auth. A call needs a gateway credential: no group grants an anonymous
    // caller a server, so a call without one is refused for want of it (401,
    // RFC 6750 §3.1), never by the access rule (403). Where the route has an
    // authorization server, the 401 says where its metadata is, so an MCP
    // client can obtain a credential there.
    //
    // An access token of the gateway's OAuth facade is a credential here when
    // it was issued for this route (or for a virtual server whose proved
    // delegation this call is): `auth::authenticate_mcp_request`.
    let delegated_by = mcp_delegation(&state, &headers, &tenant_id, server_id);
    let mcp_route = auth::McpRoute {
        binding: crate::services::mcp_access_token::RouteBinding {
            kind: crate::services::mcp_access_token::RouteKind::Mcp,
            id: server_id,
            delegated_by: delegated_by.as_deref(),
        },
        keys: state.oauth_token_manager.mcp_token_keys(),
        public_url: &state.config.public_url,
    };
    let mut auth_ctx = match Box::pin(auth::authenticate_mcp_request(
        &headers,
        &tenant_id,
        &state.db,
        &state.credential_verifiers,
        &client_addr,
        &mcp_route,
    ))
    .await
    {
        Ok(ctx) => ctx,
        Err(e) => {
            let response = error_response(e.status_code(), &e.to_string());
            if response.status() != StatusCode::UNAUTHORIZED {
                return response;
            }
            return match Box::pin(governed_metadata(&state, &tenant_id, server_id)).await {
                Ok(_) => with_resource_metadata(
                    response,
                    &resource_metadata_url(&state, "mcp", server_id),
                ),
                Err(_) => response,
            };
        }
    };
    if let Err(e) = Box::pin(crate::services::identity_policy::judge_call(
        &state,
        &mut auth_ctx,
    ))
    .await
    {
        return Box::pin(crate::services::identity_policy::refusal_response(
            &e,
            error_response(e.status_code(), &e.to_string()),
        ))
        .await;
    }

    // The run this call belongs to, resolved now that the caller is
    // authenticated and judged: a verified delegation chain (an LLM
    // tool-call that drove this MCP call), a run handle, an asserted run
    // id, or a new root. A handle issued to another caller is refused here.
    let mut run = match Box::pin(crate::services::run_identity::resolve(
        &state, &auth_ctx, &headers, &tenant_id,
    ))
    .await
    {
        Ok(run) => run,
        Err(refused) => return refused.canonical(),
    };
    let chain_key = crate::services::run_identity::chain_signing_key(&state, &tenant_id);
    let call_chain = run.chain.clone();
    let current_task_id = run.current_task_id;
    let trace_continuity = run.trace_continuity;
    let current_task_id_str = current_task_id.to_string();

    // Extend the chain by one step before forwarding,
    // mirroring the A2A route (`a2a.rs`). Only a VERIFIED inbound chain is
    // forked; a minted / client-dropped / spoofed chain stays a fresh root at
    // depth 0. `call_chain` itself remains THIS step's chain for proxy-log
    // attribution; `outgoing_chain` is what we emit downstream. Forking also
    // enforces the absolute depth cap here — a chain already at the cap is
    // rejected before any upstream send, so the MCP surface can't be used to
    // bypass the delegation-depth limit that A2A enforces.
    let outgoing_chain = if trace_continuity == TraceContinuity::Verified {
        match call_chain.fork_child(current_task_id) {
            Ok(child) => child,
            Err(DelegationError::DepthOverflow { depth }) => {
                tracing::warn!(
                    depth,
                    cap = ABSOLUTE_MAX_DEPTH,
                    server_id,
                    "MCP delegation chain exceeds absolute depth cap — rejected"
                );
                return error_response(
                    StatusCode::FORBIDDEN,
                    &format!(
                        "Delegation chain exceeds absolute depth cap ({} > {})",
                        depth, ABSOLUTE_MAX_DEPTH
                    ),
                );
            }
            Err(e) => {
                tracing::error!(error = %e, server_id, "MCP: fork_child unexpectedly failed");
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Delegation chain construction failed",
                );
            }
        }
    } else {
        call_chain.clone()
    };

    // Every governed response of this call carries its run: the group the
    // call is attributed to is known once access is resolved below.
    let mut acting_group_id: Option<String> = None;
    // An enforced `warn` run policy that judged the dispatched call: named on
    // the answer (`Brutor-Run-Policy-Warning`), whatever its status.
    let mut run_policy_warning: Option<String> = None;
    let mut response = async {
    let trace_root_kind = root_kind_for_auth(&auth_ctx.auth_type, run.is_root_step());

    // MCP server access check — resolves every group that grants the caller
    // access to this server, once. The first is the billing group; all of
    // them are weighed by the capability filters. Denied by default: a
    // caller none of whose groups is granted the server is refused
    // (tests/integration/mcp_group_resolution.rs, mcp_default_deny.rs).
    let granting_groups =
        match Box::pin(usage::resolve_all_mcp_server_groups(&state.db, &auth_ctx, &tenant_id, server_id))
            .await
        {
            Ok(g) => g,
            // Not "you do not have access" (the 403 below).
            Err(e) => return crate::services::db_errors::unavailable("MCP server access", &e),
        };
    let target_group = granting_groups.first().cloned();
    acting_group_id = target_group.as_ref().map(|g| g.id.clone());
    tracing::debug!(
        server_id,
        has_access = target_group.is_some(),
        group = ?target_group.as_ref().map(|g| &g.name),
        "MCP server access check"
    );
    if target_group.is_none() {
        return error_response(
            StatusCode::FORBIDDEN,
            "Access denied: you do not have access to this MCP server",
        );
    }

    // The configuration the call's group is granted the server through: its
    // binding (`resource_group_server_configs`) carries the group's
    // per-server limits. A tenant may configure one server several times;
    // a configuration of the tenant's taken at random (`LIMIT 1`) read the
    // limits of a binding the group does not have, and enforced none (fail
    // open). A group granted the server only through an ancestor has no
    // binding of its own, so no per-server limits of its own.
    // A failed read is a 503: read as "no server config", the
    // per-server limits below were silently not enforced.
    let server_config_id: Option<String> = {
        let row: Result<Option<(String,)>, sqlx::Error> = sqlx::query_as(
            "SELECT sc.id FROM server_configs sc \
               JOIN resource_group_server_configs b ON b.server_config_id = sc.id \
              WHERE sc.mcp_server_id = $1 AND sc.tenant_id = $2 AND sc.enabled = true \
                AND b.resource_group_id = $3 \
              ORDER BY sc.id LIMIT 1",
        )
        .bind(server_id)
        .bind(&tenant_id)
        .bind(target_group.as_ref().map(|g| g.id.as_str()))
        .fetch_optional(&state.db)
        .await;
        match row {
            Ok(r) => r.map(|(id,)| id),
            Err(e) => {
                return crate::services::db_errors::unavailable(
                    "the MCP server's configuration",
                    &e,
                );
            }
        }
    };

    // Usage quota enforcement — hierarchical ancestor budgets. Per-call
    // rate/quota limits (minute/hour/day/burst/cooldown, group/server/tool
    // scope) are enforced separately once the tool name is known.
    //
    // Admitted under a hold, as are the per-call rate limits below: both are
    // committed when the call is dispatched upstream, and given back (the
    // guards' Drop) if anything in between refuses it — a call that never
    // ran counts toward no limit.
    let mut mcp_holds: Vec<crate::services::cache::usage_state::HoldGuard> = Vec::new();
    // The capability call's declared price: admitted with its run step,
    // settled on its answer (`run_controls::StepCharge`).
    let mut call_charge = crate::services::run_controls::StepCharge::none();
    // The dispatched step's event and record (the action gate's), for its
    // outcome rows; the event is completed with the call's outcome.
    let mut dispatched = crate::services::action_gate::Dispatched::default();
    let mut quota_hold = crate::services::limits::PendingHold::of(
        crate::services::limits::HoldId::new(&tenant_id, "mcp-quota"),
    );
    let enforcement = Box::pin(usage::enforce_mcp_quota_counted(
        &state.db,
        &tenant_id,
        target_group.as_ref(),
        Some(state.usage_state.as_ref()),
        Some(&mut quota_hold),
    ))
    .await;
    // A guard for what was admitted, and only for that.
    mcp_holds.extend(quota_hold.held().map(|h| state.usage_state.adopt_hold(h)));

    // Boxed: this stage's temporaries live in its own frame.
    if let std::ops::ControlFlow::Break(early) = Box::pin(async {
    if enforcement.blocked {
        let duration = start.elapsed().as_secs_f64() * 1000.0;
        tracing::warn!(
            group_id = ?enforcement.group_id,
            group_name = ?enforcement.group_name,
            limit_type = ?enforcement.limit_type,
            message = ?enforcement.message,
            "Usage limit exceeded — 429 returned"
        );
        proxy_metrics::record_request("mcp", method.as_str(), 429, "n/a");

        let mut log = proxy_logger::build_proxy_log(
            "mcp",
            &auth_ctx,
            method.as_str(),
            "mcp-proxy",
            None,
            None,
            429,
            duration,
            false,
            enforcement.message.as_deref(),
            &correlation_id,
        );
        log.user_agent = extract_user_agent(&headers);
        log.resource_group_id = target_group.as_ref().map(|g| g.id.clone());
        proxy_logger::apply_call_chain(
            &mut log,
            &call_chain,
            &current_task_id_str,
            trace_continuity,
            trace_root_kind,
        );
        // Note: this audit row fires BEFORE server resolution
        // (rate-limit gate at request entry), so the residency
        // check hasn't run yet. residency_class stays NULL on
        // this row — distinct from "not_evaluated" which means
        // "checked but no profile was set".
        state
            .background_writer
            .write_proxy_log(state.db.clone(), log);

        return std::ops::ControlFlow::Break(usage_limit_response(&enforcement));
    }
    std::ops::ControlFlow::Continue(())
    })
    .await
    {
        return early;
    }

    // Lookup MCP server
    let server: Option<McpServer> = match sqlx::query_as(
        "SELECT * FROM mcp_servers WHERE id = $1 AND tenant_id = $2 AND enabled = true",
    )
    .bind(server_id)
    .bind(&tenant_id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(s) => s,
        Err(e) => return crate::services::db_errors::unavailable("the MCP server", &e),
    };

    let server = match server {
        Some(s) => {
            tracing::debug!(
                server_id,
                server_name = %s.name,
                base_url = %s.base_url,
                "MCP server found"
            );
            // Tenant-configured destination: the URL the request goes to
            // (the base joined with the endpoint path or sub-path,
            // `services::mcp_upstream_url`) is judged here; hostnames are
            // judged again by the policy resolver on the shared client.
            if upstream_url(&s, path).is_err() {
                return error_response(
                    StatusCode::FORBIDDEN,
                    "MCP server destination is refused by the outbound policy",
                );
            }
            s
        }
        None => {
            tracing::debug!(server_id, tenant_id = %tenant_id, "MCP server not found or disabled");
            return error_response(StatusCode::NOT_FOUND, "MCP server not found or disabled");
        }
    };

    // The tenant's "MCP servers" switch (`tenant_features`) governs the
    // servers it registered; the gateway's own system servers answer to the
    // switches of what they serve (agent skills: `execute_skill`).
    if !constants::system_server::is_system_server(&server.base_url)
        && let Err(sentence) = Box::pin(crate::services::tenant_features::require(
            &state,
            &tenant_id,
            crate::services::tenant_features::Feature::McpServers,
        ))
        .await
    {
        return match sentence {
            Some(msg) => error_response(StatusCode::FORBIDDEN, msg),
            None => error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "The tenant's features could not be read right now",
            ),
        };
    }

    // =========================================================================
    // Data residency check
    // =========================================================================
    //
    // Load the tenant's residency profile and intersect with this
    // server's region. Three outcomes:
    //
    //   * No profile               → `residency_decision = None`;
    //                                downstream audit rows stamp
    //                                `residency_class = not_evaluated`
    //                                and the request proceeds.
    //
    //   * Allowed                  → `residency_decision = Some(Allowed)`;
    //                                downstream audit rows stamp
    //                                `region_routed_to + class=allowed`.
    //
    //   * Blocked                  → write a single audit row with
    //                                `proxy_subtype=residency_violation`
    //                                + `residency_class=blocked`, then
    //                                return 403 region_not_allowed.
    //                                The request never touches the
    //                                upstream MCP server.
    //
    // Loading the profile is one indexed PK lookup per request. No
    // caching layer yet — promote to TenantCache if the audit
    // dashboard's RPS grows.
    let residency_profile =
        Box::pin(crate::services::residency::load_tenant_profile(&state.db, &tenant_id)).await;
    let residency_decision =
        crate::services::residency::check(residency_profile.as_ref(), server.region.as_deref());
    let server_region_for_audit = server.region.clone();

    // Boxed: this stage's temporaries live in its own frame.
    if let std::ops::ControlFlow::Break(early) = Box::pin(async {
    if let Some(ref d) = residency_decision
        && let crate::services::residency::ResidencyDecision::Blocked { reason } = d {
            tracing::warn!(
                tenant_id = %tenant_id,
                server_id = %server.id,
                server_region = ?server.region,
                %reason,
                "MCP residency block — refusing 403",
            );
            let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
            let mut log = proxy_logger::build_proxy_log(
                "mcp",
                &auth_ctx,
                method.as_str(),
                path.unwrap_or("/"),
                Some(&server.base_url),
                Some(server_id),
                403,
                duration_ms,
                false,
                Some(reason),
                &correlation_id,
            );
            log.proxy_subtype =
                Some(crate::constants::proxy_subtype::RESIDENCY_VIOLATION.to_string());
            log.user_agent = extract_user_agent(&headers);
            log.resource_group_id = target_group.as_ref().map(|g| g.id.clone());
            proxy_logger::apply_call_chain(
                &mut log,
                &call_chain,
                &current_task_id_str,
                trace_continuity,
                trace_root_kind,
            );
            proxy_logger::apply_residency_audit(&mut log, d);
            state
                .background_writer
                .write_proxy_log(state.db.clone(), log);
            return std::ops::ControlFlow::Break(error_response(
                StatusCode::FORBIDDEN,
                &format!("region_not_allowed: {reason}"),
            ));
        }
    std::ops::ControlFlow::Continue(())
    })
    .await
    {
        return early;
    }

    // =========================================================================
    // Early gate: short-circuit non-MCP GETs and known-non-SSE servers
    // =========================================================================
    //
    // A POST with a JSON-RPC body is the only inbound shape that
    // counts as a real MCP request. The Streamable-HTTP transport
    // also defines an OPTIONAL listener stream (`GET` returning
    // `text/event-stream`) that the SDK opens to receive
    // server-initiated events. In practice we see two kinds of
    // junk arrive on this path:
    //
    //   1. A browser tab pasted with the proxy URL. Chrome
    //      revalidates aggressively (304/200 alternating) every
    //      few seconds. Each revalidation is a `GET` with
    //      `Accept: text/html,…` — never `text/event-stream`.
    //      It cannot be a legitimate MCP listener and must not
    //      be forwarded upstream (let alone counted as MCP
    //      usage).
    //
    //   2. An MCP SDK reopening the listener stream against a
    //      server that never speaks it (`Accept: text/event-stream`
    //      but the upstream returns HTML / 405 / etc.). The SDK
    //      retries forever; we cache the determination after the
    //      first probe and short-circuit subsequent attempts so
    //      the loop collapses.
    //
    // Both branches return 405 Method Not Allowed — the
    // documented signal for an SDK to stop reopening the listener
    // — and skip ALL proxy writes (no proxy_log, no proxy_metric,
    // no usage_log). The point is that under steady-state these
    // requests should produce zero gateway side-effects beyond
    // the 405 response itself.
    // Boxed: this stage's temporaries live in its own frame.
    if let std::ops::ControlFlow::Break(early) = Box::pin(async {
    if method == axum::http::Method::GET {
        // (1) Pure browser noise — no event-stream Accept.
        if !accept_includes_event_stream(&headers) {
            tracing::debug!(
                server_id = %server.id,
                "MCP gate: GET without text/event-stream Accept — short-circuit 405"
            );
            return std::ops::ControlFlow::Break(error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "MCP proxy: GET requires Accept: text/event-stream. Use POST for JSON-RPC requests.",
            ));
        }

        // (2) Persistent flag from the DB — the
        //     `wants_listener` column on `mcp_servers` was set
        //     by the last capability discovery based on what
        //     the server's `initialize` response declared.
        //     Survives restarts; doesn't need a probe to warm.
        //     This is the canonical answer to "does this
        //     server speak the listener channel?".
        if !server.wants_listener_stream() {
            tracing::debug!(
                server_id = %server.id,
                server_name = %server.name,
                "MCP gate: server.wants_listener=false — short-circuit 405"
            );
            return std::ops::ControlFlow::Break(error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "Upstream MCP server does not support the SSE listener channel (per its initialize-response capabilities). Use POST for JSON-RPC requests.",
            ));
        }

        // (3) In-process negative cache — covers servers we
        //     haven't yet re-probed (still flagged
        //     `wants_listener=true` in the DB but observed
        //     non-event-stream on the wire). Honour the TTL so
        //     a server that *gains* listener support
        //     self-heals on the next probe.
        if let Some(entry) = state.non_sse_mcp_servers.get(&server.id) {
            if entry.elapsed() < NON_SSE_CACHE_TTL {
                tracing::debug!(
                    server_id = %server.id,
                    server_name = %server.name,
                    cached_for_secs = entry.elapsed().as_secs(),
                    "MCP gate: server cached as non-SSE — short-circuit 405"
                );
                return std::ops::ControlFlow::Break(error_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "Upstream MCP server does not support the SSE listener channel. Use POST for JSON-RPC requests.",
                ));
            } else {
                // TTL expired — drop the entry so the next path
                // probes again. We don't drop inline above because
                // dashmap doesn't allow remove-while-holding-ref.
                drop(entry);
                state.non_sse_mcp_servers.remove(&server.id);
            }
        }
    }
    std::ops::ControlFlow::Continue(())
    })
    .await
    {
        return early;
    }

    // =========================================================================
    // The call's MCP limits, read once
    // =========================================================================
    // The frequency limits (tools/call) and the execution limits (timeout,
    // payload, concurrency) all come from this one read. A limit that cannot
    // be read refuses the call (fail closed).
    let limits_row = || McpRowCtx {
        record: None,
        price: Default::default(),
        state: &state,
        auth_ctx: &auth_ctx,
        headers: &headers,
        method: method.as_str(),
        target_url: &server.base_url,
        server_id,
        group_id: target_group.as_ref().map(|g| g.id.clone()),
        correlation_id: &correlation_id,
        start,
        call_chain: &call_chain,
        current_task_id_str: &current_task_id_str,
        trace_continuity,
        trace_root_kind,
    };
    let mcp_limit_sources = match target_group.as_ref() {
        Some(group) => match Box::pin(usage::load_mcp_limit_sources(
            &state.db,
            group,
            server_id,
            server_config_id.as_deref(),
        ))
        .await
        {
            Ok(sources) => sources,
            Err(e) => {
                return refuse_mcp_limit(
                    limits_row(),
                    &crate::services::limits::config_unavailable_block(&e),
                    None,
                    None,
                    None,
                );
            }
        },
        None => crate::services::mcp_limits::McpLimitSources::default(),
    };
    let exec_limits = match crate::services::mcp_limits::exec_limits(&mcp_limit_sources) {
        Ok(l) => l,
        Err(e) => {
            return refuse_mcp_limit(
                limits_row(),
                &crate::services::mcp_limits::unreadable_block(&e),
                None,
                None,
                None,
            );
        }
    };

    // =========================================================================
    // System server interception
    // =========================================================================
    // System servers (http://system/*) are virtual — handle internally instead
    // of forwarding to a real HTTP server.
    if constants::system_server::is_system_server(&server.base_url) {
        // Boxed: the system server's future is large, and held inline it
        // would sit in every poll frame of this handler.
        return Box::pin(handle_system_server(
            &state,
            &method,
            &headers,
            &auth_ctx,
            &server,
            &tenant_id,
            target_group.as_ref(),
            body,
            server_id,
            path,
            &correlation_id,
            &enforcement,
            start,
            &mut run,
            trace_root_kind,
            &residency_decision,
            &server_region_for_audit,
            mcp_holds,
            &mcp_limit_sources,
            &exec_limits,
        ))
        .await;
    }

    // Build target URL (judged when the server was loaded, and again here).
    let target_url = match upstream_url(&server, path) {
        Ok(url) => url,
        Err(_) => {
            return error_response(
                StatusCode::FORBIDDEN,
                "MCP server destination is refused by the outbound policy",
            );
        }
    };
    tracing::debug!(target_url = %target_url, "MCP target URL built");

    // The upstream request's headers. The caller's are added once the body
    // says which surface this is (`proxy_headers::caller_headers_for_upstream`,
    // an allow-list); the gateway's own (the delegation chain, the protocol
    // headers, the upstream credential) are set by this route.
    let mut upstream_headers = reqwest::header::HeaderMap::new();

    // Stitch the inbound MCP call into
    // the cross-surface chain by emitting the four HMAC-signed
    // delegation headers on the upstream send. No task-local needed
    // here — the reqwest builder is constructed in this function so
    // we can write the headers inline. The MCP server is no principal: its
    // copy is issued for nobody (correlation only), so no gateway trusts
    // it from anyone who replays it.
    for (k, v) in chain_key
        .as_ref()
        .map(|key| outgoing_chain.to_header_pairs(key, &crate::services::a2a_delegation::Issue::unbound()))
        .unwrap_or_default()
    {
        if let Ok(value) = reqwest::header::HeaderValue::from_str(&v) {
            upstream_headers.insert(reqwest::header::HeaderName::from_static(k), value);
        }
    }

    // Whose credential the call is served with, decided per server by
    // `member_credentials::subject` before the call is governed: the
    // caller's own token for a per-user OAuth server (its MCP JWT for this
    // server, else the stored token of the person signed in), the gateway's
    // service token for a client-credentials server, or the static token of
    // any other. Nothing is acquired here: the token itself is had once every
    // check below has passed (`member_credentials::credential`), so a call
    // that is refused never obtains or renews one. A server that requires a
    // credential is never called without it.
    //
    // An MCP access token speaks for the stored credential it was issued
    // for, on the route it was issued for, as the call's only credential
    // (`auth::authenticate_mcp_request`: beside any other credential it is
    // refused, `mcp_token_not_alone`, so it never names the upstream
    // credential of a call made as another credential).
    let claims = auth_ctx.credential_detail.mcp_access.clone();
    use crate::services::member_credentials::{self, Lookup, Subject};
    // Boxed: this stage's temporaries live in its own frame.
    let subject =
        match Box::pin(async {
    std::ops::ControlFlow::Continue(match Box::pin(member_credentials::subject(&state, &auth_ctx, &tenant_id, &server, claims.as_ref()))
            .await
        {
            Ok(subject) => subject,
            // Refused, and on the record: the call is never sent without the
            // credential the server requires.
            Err(refusal) => {
                let response = refusal.response(&address::asked_url(&state.config.public_url));
                refusal_row(
                    &McpRowCtx {
                        record: None,
                        price: Default::default(),
                        state: &state,
                        auth_ctx: &auth_ctx,
                        headers: &headers,
                        method: method.as_str(),
                        target_url: &target_url,
                        server_id,
                        group_id: target_group.as_ref().map(|g| g.id.clone()),
                        correlation_id: &correlation_id,
                        start,
                        call_chain: &call_chain,
                        current_task_id_str: &current_task_id_str,
                        trace_continuity,
                        trace_root_kind,
                    },
                    response.status().as_u16(),
                    &refusal.to_string(),
                    None,
                );
                return std::ops::ControlFlow::Break(response);
            }
        })
    })
    .await
    {
        std::ops::ControlFlow::Break(early) => return early,
        std::ops::ControlFlow::Continue(v) => v,
    };
    // The person the call is made for, as the identity provider knows them:
    // per-user limits and approvals below are keyed on it.
    if let Subject::User { idp_user_id, .. } = &subject {
        if let Some(c) = claims.as_ref() {
            auth_ctx.idp_username = c.username.clone();
            auth_ctx.idp_email = c.email.clone();
        }
        auth_ctx.idp_user_id = Some(idp_user_id.clone());
    }

    // Read request body. Mutable because the input-guardrail
    // Redacted path may replace it with a rewritten body before
    // forwarding upstream (PII / banned-pattern redaction on
    // MCP tool-call arguments).
    let body_limit = exec_limits.request_body_limit();
    let mut body_bytes = match axum::body::to_bytes(body, body_limit).await {
        Ok(b) => b,
        Err(_) => {
            return refuse_request_payload(
                McpRowCtx {
                    record: None,
                    price: Default::default(),
                    state: &state,
                    auth_ctx: &auth_ctx,
                    headers: &headers,
                    method: method.as_str(),
                    target_url: &target_url,
                    server_id,
                    group_id: target_group.as_ref().map(|g| g.id.clone()),
                    correlation_id: &correlation_id,
                    start,
                    call_chain: &call_chain,
                    current_task_id_str: &current_task_id_str,
                    trace_continuity,
                    trace_root_kind,
                },
                body_limit,
            );
        }
    };

    // The ONE reading of the body: what it
    // is, the parsed message every control below reads, and the bytes that
    // are forwarded all come from `jsonrpc_body::read`. A body an upstream
    // might execute as JSON-RPC that cannot be read as one message is
    // refused here, never forwarded.
    let mut parsed_body: Option<Value>;
    let is_mcp;
    match crate::services::jsonrpc_body::read(&body_bytes) {
        crate::services::jsonrpc_body::RpcBody::Message { value, bytes } => {
            // What was judged is what is sent: without a BOM.
            if bytes.len() != body_bytes.len() {
                body_bytes = body_bytes.slice_ref(bytes);
            }
            parsed_body = Some(value);
            is_mcp = true;
        }
        crate::services::jsonrpc_body::RpcBody::Batch => {
            tracing::warn!(
                tenant_id = %tenant_id,
                server_id = %server_id,
                "refused a JSON-RPC batch on the MCP proxy"
            );
            return batch_refused();
        }
        crate::services::jsonrpc_body::RpcBody::Unreadable(reason) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                server_id = %server_id,
                reason,
                "refused a body that cannot be read as one JSON-RPC message"
            );
            return unreadable_refused(reason);
        }
        crate::services::jsonrpc_body::RpcBody::Invalid(reason) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                server_id = %server_id,
                reason,
                "refused a JSON-RPC message the gate cannot judge"
            );
            return invalid_refused(reason);
        }
        crate::services::jsonrpc_body::RpcBody::Other(value) => {
            parsed_body = value;
            is_mcp = false;
        }
    }

    // The MCP Skills extension is not passed through
    // (`services::mcp_skills_ext`): its methods and every request on a
    // `skill://` URI are answered here, on the record, and never reach the
    // upstream.
    if let Some(refusal) = parsed_body
        .as_ref()
        .filter(|_| is_mcp)
        .and_then(crate::services::mcp_skills_ext::refusal)
    {
        tracing::warn!(
            tenant_id = %tenant_id,
            server_id = %server_id,
            refusal = %refusal.message(),
            "refused an MCP Skills extension request on the MCP proxy"
        );
        refusal_row(
            &McpRowCtx {
                record: None,
                price: Default::default(),
                state: &state,
                auth_ctx: &auth_ctx,
                headers: &headers,
                method: method.as_str(),
                target_url: &target_url,
                server_id,
                group_id: target_group.as_ref().map(|g| g.id.clone()),
                correlation_id: &correlation_id,
                start,
                call_chain: &call_chain,
                current_task_id_str: &current_task_id_str,
                trace_continuity,
                trace_root_kind,
            },
            StatusCode::OK.as_u16(),
            &refusal.message(),
            Some(crate::constants::proxy_subtype::ACCESS_DENIED),
        );
        let id = parsed_body.as_ref().and_then(|p| p.get("id"));
        return (StatusCode::OK, Json(refusal.response(id))).into_response();
    }

    // The caller's headers that cross to the upstream: the surface's
    // allow-list, never a copy of the request. The caller's cookie, its
    // credential, the CSRF header, forwarding headers and Brutor's own stay
    // here; `Authorization` is set below from the server's configured
    // credential, or not at all.
    {
        use crate::services::proxy_headers::{self, Surface};
        let surface = if is_mcp {
            Surface::Mcp
        } else {
            Surface::HttpApi
        };
        upstream_headers.extend(proxy_headers::caller_headers_for_upstream(
            surface, &headers,
        ));
        enforce_mcp_outbound_accept(&mut upstream_headers);
        if let Ok(v) = reqwest::header::HeaderValue::from_str(&correlation_id) {
            upstream_headers.insert(crate::constants::headers::X_CORRELATION_ID, v);
        }
    }

    // Debug: log request body and MCP detection
    if tracing::enabled!(tracing::Level::DEBUG) {
        let body_str = String::from_utf8_lossy(&body_bytes);
        let preview = if body_str.len() > 500 {
            &body_str[..body_str.floor_char_boundary(500)]
        } else {
            &body_str
        };
        tracing::debug!(
            is_mcp,
            body_len = body_bytes.len(),
            body_preview = %preview,
            method = %method,
            "MCP request body"
        );
    }

    // Guardrails — check MCP input
    // Boxed: this stage's temporaries live in its own frame.
    let guardrail_configs = match Box::pin(async {
    std::ops::ControlFlow::Continue(match state
        .guardrails_cache
        .get_configs(
            &tenant_id,
            auth_ctx.guardrail_user_id().as_deref(),
            auth_ctx.guardrail_group_id(),
            &state.db,
        )
        .await
    {
        Ok(c) => c,
        Err(e) => {
            // Fail closed.
            //
            // The cache serves the last known good set on a load failure, so
            // reaching this arm means nothing was cached at all. We cannot
            // tell whether this tenant has guardrails configured, and "we do
            // not know" must not be served as "there are none" — that is how
            // a call gets a clean audit row saying it was checked when
            // nothing ran.
            tracing::error!(error = %e, "guardrail configs unavailable; refusing the call");
            return std::ops::ControlFlow::Break(refuse_unchecked_mcp(
                McpRowCtx {
                    record: None,
                    price: Default::default(),
                    state: &state,
                    auth_ctx: &auth_ctx,
                    headers: &headers,
                    method: method.as_str(),
                    target_url: &target_url,
                    server_id,
                    group_id: target_group.as_ref().map(|g| g.id.clone()),
                    correlation_id: &correlation_id,
                    start,
                    call_chain: &call_chain,
                    current_task_id_str: &current_task_id_str,
                    trace_continuity,
                    trace_root_kind,
                },
                "guardrails_unavailable: refusing to proxy a call we cannot check",
            ));
        }
    })
    })
    .await
    {
        std::ops::ControlFlow::Break(early) => return early,
        std::ops::ControlFlow::Continue(v) => v,
    };

    // Narrow the config set by per-call scope. Extract
    // the current tool name from `tools/call` requests so configs
    // pinned to `(server_id, tool_name)` only fire on the right tool.
    // For non-call methods (`tools/list`, `initialize`, etc.) the
    // tool_name is None and only server-level scope filters apply.
    //
    // Parse the JSON-RPC envelope once and pull BOTH the inner
    // method (`tools/call`, `tools/list`, …) and the params.name
    // (the tool name on a tools/call). The earlier version gated
    // on `method == "tools/call"` where `method` is the *HTTP*
    // method — that comparison is always false for a real request,
    // so `current_tool_name` was permanently None and per-tool
    // scope filters never fired. We also use `mcp_inner_method`
    // for the blocked-path audit row so the Capability column
    // reads "tools/call" instead of "POST".
    // (`parsed_body` is the one reading made above.)

    // SEP-2243 — reject requests whose Mcp-Method / Mcp-Name
    // headers contradict the body: 400 + JSON-RPC -32020. Absent headers
    // (legacy clients) pass untouched; a caller must never be able to
    // show header-routing infrastructure a different action than the
    // body actually performs.
    if let Some(pb) = parsed_body.as_ref()
        && let Some(reason) = crate::services::mcp_wire::header_body_mismatch(&headers, pb) {
            let id = pb.get("id").cloned();
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(crate::services::mcp_wire::header_mismatch_error(
                    id.as_ref(),
                    &reason,
                )),
            )
                .into_response();
        }

    // Era bridge: legacy client → stateless-only upstream.
    // Discovery stamped this upstream `dialect = 'stateless'`; it has no
    // `initialize` and rejects any request missing the 2026-07-28 `_meta`
    // fields / MCP-Protocol-Version header. The gateway answers the
    // handshake chatter itself and upgrades every forwarded request to
    // the modern dialect (modern clients pass through untouched).
    // Boxed: this stage's temporaries live in its own frame.
    if let std::ops::ControlFlow::Break(early) = Box::pin(async {
    if server.is_stateless_upstream() && is_mcp {
        if let Some(pb) = parsed_body.as_mut() {
            let inner = pb
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let rpc_id = pb.get("id").cloned();
            match inner.as_str() {
                "initialize" => {
                    let client_pv = pb
                        .pointer("/params/protocolVersion")
                        .and_then(|v| v.as_str());
                    let result = crate::services::mcp_wire::legacy_initialize_result(
                        client_pv,
                        &server.name,
                        server.capabilities.as_ref(),
                    );
                    tracing::debug!(
                        server_id,
                        "era bridge: synthesized legacy initialize for stateless upstream"
                    );
                    return std::ops::ControlFlow::Break((
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": result
                        })),
                    )
                        .into_response());
                }
                // Streamable-HTTP notifications get 202 Accepted; there is
                // no upstream session to notify.
                "notifications/initialized" => {
                    return std::ops::ControlFlow::Break(StatusCode::ACCEPTED.into_response());
                }
                // `ping` was removed in the modern era — answer locally.
                "ping" => {
                    return std::ops::ControlFlow::Break((
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {}
                        })),
                    )
                        .into_response());
                }
                _ => {
                    if crate::services::mcp_wire::ensure_modern_meta(pb)
                        && let Ok(bytes) = serde_json::to_vec(pb) {
                            body_bytes = bytes::Bytes::from(bytes);
                        }
                }
            }
        }
        // Required on every POST in the stateless dialect. Overwrites a
        // legacy client's absent/older value; a modern client's header is
        // the same constant.
        upstream_headers.insert(
            reqwest::header::HeaderName::from_static(
                crate::constants::mcp_protocol::headers::PROTOCOL_VERSION,
            ),
            reqwest::header::HeaderValue::from_static(crate::constants::mcp_protocol::V2026_07_28),
        );
    }
    std::ops::ControlFlow::Continue(())
    })
    .await
    {
        return early;
    }

    // Mirror the verified body onto the SEP-2243 routing
    // headers for the upstream send (no-op when the client already sent
    // them; ignored by legacy upstreams).
    if let Some(pb) = parsed_body.as_ref() {
        crate::services::mcp_wire::inject_routing_headers(&mut upstream_headers, pb);

        // SEP-414: MCP 2026-07-28 carries W3C trace
        // context in `_meta` (unprefixed keys, an explicit spec
        // exception). Mirror onto the upstream HTTP headers so OTel
        // spans stitch across the gateway even for HTTP-level tracing.
        if let Some(meta) = pb.pointer("/params/_meta") {
            for key in ["traceparent", "tracestate"] {
                if let Some(v) = meta.get(key).and_then(|v| v.as_str())
                    && !upstream_headers.contains_key(key)
                        && let (Ok(name), Ok(val)) = (
                            reqwest::header::HeaderName::from_bytes(key.as_bytes()),
                            reqwest::header::HeaderValue::from_str(v),
                        ) {
                            upstream_headers.insert(name, val);
                        }
            }
        }
    }

    let mcp_inner_method: Option<String> = parsed_body
        .as_ref()
        .and_then(|p| p.get("method"))
        .and_then(|m| m.as_str())
        .map(String::from);
    let current_tool_name: Option<String> = if mcp_inner_method.as_deref() == Some("tools/call") {
        parsed_body
            .as_ref()
            .and_then(|p| p.get("params"))
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .map(String::from)
    } else {
        None
    };

    // Which definition of the tool is in force, and which server
    // version announced it. Recorded once here; every audit row this
    // request produces (blocked, parked or forwarded) picks it up.
    if let Some(tool) = current_tool_name.as_deref() {
        let prov = Box::pin(crate::services::tool_provenance::lookup(
            &state.db,
            &auth_ctx.tenant_id,
            &server.id,
            tool,
        ))
        .await;
        crate::middleware::run_end::set_tool_provenance(prov);
    }

    // ── Per-call MCP rate limiting ──────────────────────────────────────
    // Token bucket + fixed-window quota + cooldown at group / server /
    // tool scope, on the Redis-backed UsageState. Runs only for
    // tools/call — protocol chatter (initialize, tools/list, …) does not
    // consume rate budget. Checked before guardrails so a rate-limited
    // client never reaches the (more expensive) scanning machinery.
    // The `mcp-rate` hold when it carries concurrency slots: it outlives
    // dispatch (in `McpInFlight`) and ends when the call is over.
    let mut slot_hold: Option<crate::services::cache::usage_state::HoldGuard> = None;
    // The server's own concurrency allowance (`max_concurrent_requests`):
    // an in-flight slot across every gateway instance, admitted here with
    // the call's frequency limits and its group's slots (or alone, for a
    // call they do not apply to), before the action gate records anything
    // about the call.
    let mut server_slot = crate::services::mcp_limits::server_slot_dim(
        &tenant_id,
        server_id,
        server
            .max_concurrent_requests
            .unwrap_or(crate::services::mcp_limits::DEFAULT_MAX_CONCURRENT_REQUESTS),
    );
    // Boxed: this stage's temporaries live in its own frame.
    if let std::ops::ControlFlow::Break(early) = Box::pin(async {
    if mcp_inner_method.as_deref() == Some("tools/call")
        && let (Some(tool), Some(group)) = (current_tool_name.as_deref(), target_group.as_ref()) {
            let mut rate_hold = crate::services::limits::PendingHold::of(
                crate::services::limits::HoldId::new(&tenant_id, "mcp-rate"),
            );
            // The concurrency allowances ride the same admission as the
            // frequency limits: one atomic step, no round trip when unset.
            let mut slots = exec_limits.slot_dims(
                &group.tenant_id,
                &group.id,
                server_id,
                &crate::services::mcp_limits::principal_key(&auth_ctx),
            );
            slots.extend(server_slot.take());
            let carries_slots = !slots.is_empty();
            let block = Box::pin(usage::admit_mcp_rate_limits(
                &state.usage_state,
                group,
                server_id,
                tool,
                &mcp_limit_sources,
                slots,
                Some(&mut rate_hold),
            ))
            .await;
            let held = rate_hold.held().map(|h| state.usage_state.adopt_hold(h));
            if carries_slots {
                slot_hold = held;
            } else {
                mcp_holds.extend(held);
            }
            if let Some(block) = block {
                let duration = start.elapsed().as_secs_f64() * 1000.0;
                tracing::warn!(
                    server_id,
                    tool,
                    scope = block.scope,
                    limit_type = block.limit_type,
                    retry_after_secs = block.retry_after_secs,
                    "MCP rate limit refused the call"
                );
                proxy_metrics::record_request(
                    "mcp",
                    method.as_str(),
                    crate::services::limits::refusal_status(Some(block.limit_type)).as_u16(),
                    "n/a",
                );

                let mut log = proxy_logger::build_proxy_log(
                    "mcp",
                    &auth_ctx,
                    method.as_str(),
                    "mcp-proxy",
                    Some(server.base_url.as_str()),
                    Some(server.id.as_str()),
                    crate::services::limits::refusal_status(Some(block.limit_type)).as_u16(),
                    duration,
                    false,
                    Some(&block.message),
                    &correlation_id,
                );
                log.user_agent = extract_user_agent(&headers);
                log.resource_group_id = Some(group.id.clone());
                log.proxy_subtype = Some(format!("rate_limit_{}", block.scope));
                log.mcp_method = Some("tools/call".to_string());
                log.mcp_capability_name = Some(tool.to_string());
                proxy_logger::apply_call_chain(
                    &mut log,
                    &call_chain,
                    &current_task_id_str,
                    trace_continuity,
                    trace_root_kind,
                );
                match &residency_decision {
                    Some(d) => proxy_logger::apply_residency_audit(&mut log, d),
                    None => proxy_logger::apply_residency_not_evaluated(
                        &mut log,
                        server_region_for_audit.as_deref(),
                    ),
                }
                state
                    .background_writer
                    .write_proxy_log(state.db.clone(), log);

                let rpc_id = parsed_body.as_ref().and_then(|v| v.get("id").cloned());
                return std::ops::ControlFlow::Break(mcp_rate_limit_response(&block, rpc_id.as_ref()));
            }
        }
    if let Some(slot) = server_slot.take() {
        let mut hold = crate::services::limits::PendingHold::of(
            crate::services::limits::HoldId::new(&tenant_id, "mcp-slot"),
        );
        let block = Box::pin(usage::admit_mcp_slots(
            &state.usage_state,
            vec![slot],
            Some(&mut hold),
        ))
        .await;
        let held = hold.held().map(|h| state.usage_state.adopt_hold(h));
        slot_hold = held;
        if let Some(block) = block {
            tracing::warn!(
                server_id,
                scope = block.scope,
                "MCP concurrency limit refused the call"
            );
            return std::ops::ControlFlow::Break(refuse_mcp_limit(
                McpRowCtx {
                    record: None,
                    price: Default::default(),
                    state: &state,
                    auth_ctx: &auth_ctx,
                    headers: &headers,
                    method: method.as_str(),
                    target_url: &target_url,
                    server_id,
                    group_id: target_group.as_ref().map(|g| g.id.clone()),
                    correlation_id: &correlation_id,
                    start,
                    call_chain: &call_chain,
                    current_task_id_str: &current_task_id_str,
                    trace_continuity,
                    trace_root_kind,
                },
                &block,
                parsed_body.as_ref().and_then(|v| v.get("id")),
                mcp_inner_method.as_deref(),
                current_tool_name.as_deref(),
            ));
        }
    }
    std::ops::ControlFlow::Continue(())
    })
    .await
    {
        return early;
    }

    let guardrail_configs = guardrails::GuardrailsCache::filter_by_call_scope(
        guardrail_configs.into_vec(),
        Some(server_id),
        current_tool_name.as_deref(),
    );

    // Set when an input guardrail
    // detected a PII category on a PASSED request (Warn or Redact
    // action, not Block). Stamped on the success audit row below so
    // the compliance tagger derives HIPAA PHI / GDPR PII even when
    // the call wasn't blocked — mirrors llm.rs `input_pii_redacted`.
    let mut input_pii_detected = false;

    // Boxed: this stage's temporaries live in its own frame.
    if let std::ops::ControlFlow::Break(early) = Box::pin(async {
    if !guardrail_configs.is_empty() && !body_bytes.is_empty() {
        // Extract text content from MCP request for guardrail
        // checking. For MCP JSON-RPC we walk every string leaf
        // under `params` (recursive) so the detector sees only
        // operator-supplied content, not JSON syntax characters,
        // AND so a Redacted outcome can splice each leaf's
        // replacement back into its original path. For non-MCP
        // (raw HTTP) the body is one opaque text blob — no
        // leaves to track.
        let (input_text, input_leaves): (String, Vec<guardrails::body_redact::StringLeaf>) =
            if is_mcp {
                match guardrails::body_redact::extract_subtree_for_check(&body_bytes, "params") {
                    Some((text, leaves)) => (text, leaves),
                    None => (String::new(), Vec::new()),
                }
            } else {
                let text = String::from_utf8_lossy(&body_bytes).to_string();
                // One leaf, the whole body: a redaction of it becomes
                // the body (see the Redacted arm below).
                let leaves = if text.is_empty() {
                    Vec::new()
                } else {
                    vec![guardrails::body_redact::StringLeaf {
                        path: Vec::new(),
                        value: text.clone(),
                    }]
                };
                (text, leaves)
            };

        if !input_text.is_empty() {
            let outcome = Box::pin(guardrails::check_input(
                &input_text,
                &guardrail_configs,
                "mcp",
                &state.http_client(crate::services::tenant_networks::Purpose::Guardrails),
            ))
            .await;
            // A redaction is written into the body before anything else
            // reads it; one that cannot be written back is refused as a block
            // (the original is never forwarded in its place). A JSON-RPC body
            // takes it leaf by leaf under `params`; a raw body is the one text
            // that was scanned, so it becomes the redacted text (a body that
            // was not UTF-8 cannot carry it and is refused).
            let outcome = match outcome {
                guardrails::CheckOutcome::Redacted { content, warnings } => {
                    let written = if is_mcp {
                        guardrails::body_redact::apply_redactions_to_subtree(
                            &body_bytes,
                            "params",
                            &input_leaves,
                            &content,
                        )
                    } else {
                        std::str::from_utf8(&body_bytes)
                            .ok()
                            .map(|_| content.clone().into_bytes())
                    };
                    match written {
                        Some(new_body) => {
                            body_bytes = bytes::Bytes::from(new_body);
                            guardrails::CheckOutcome::Redacted { content, warnings }
                        }
                        None => guardrails::CheckOutcome::Block(
                            guardrails::write_back::unwritable(&warnings, "mcp"),
                        ),
                    }
                }
                other => other,
            };
            match outcome {
                guardrails::CheckOutcome::Block(violation) => {
                    let duration = start.elapsed().as_secs_f64() * 1000.0;
                    tracing::warn!(
                        check = %violation.check,
                        config = %violation.config_name,
                        message = %violation.message,
                        "Guardrail violation — 403 returned"
                    );
                    proxy_metrics::record_guardrail_block("mcp", &violation.check);
                    proxy_metrics::record_request("mcp", method.as_str(), 403, "n/a");

                    // Build the JSON-RPC error envelope first so we
                    // can store its serialised form on the audit row
                    // as response_body_preview — otherwise the
                    // blocked path leaves a row with empty body
                    // previews and operators see "No preview
                    // available" in Mission Control / the proxy-log
                    // viewer even though we know exactly what we
                    // returned.
                    let rpc_id = extract_rpc_id(&body_bytes);
                    let rpc_body = guardrail_violation_body(&violation, rpc_id.as_ref(), "input");
                    let rejection_body_str = serde_json::to_string(&rpc_body).unwrap_or_default();

                    let mut log = proxy_logger::build_proxy_log(
                        "mcp",
                        &auth_ctx,
                        method.as_str(),
                        "mcp-proxy",
                        // target_url + server_id are in scope at
                        // this point (built / passed at the top of
                        // proxy_request). Without them the audit
                        // row reads "POST → N/A" and the operator
                        // can't tell which upstream the call would
                        // have hit. Forensic value matters more for
                        // a blocked request than a passed one — the
                        // happy path already captures these.
                        Some(&target_url),
                        Some(server_id),
                        403,
                        duration,
                        false,
                        Some(&format!(
                            "Guardrail violation ({}): {}",
                            violation.check, violation.message
                        )),
                        &correlation_id,
                    );
                    log.user_agent = extract_user_agent(&headers);
                    log.resource_group_id = target_group.as_ref().map(|g| g.id.clone());
                    // Populate the same forensic fields the happy
                    // path captures (mcp.rs:1539-1568) — a blocked
                    // request needs MORE audit detail than a passed
                    // one, not less.
                    let req_preview = String::from_utf8_lossy(&body_bytes);
                    log.request_body_preview = Some(proxy_logger::body_preview(&req_preview));
                    log.response_body_preview =
                        Some(proxy_logger::body_preview(&rejection_body_str));
                    log.request_size_bytes = Some(body_bytes.len() as i32);
                    log.response_size_bytes = Some(rejection_body_str.len() as i32);
                    // mcp_method is the JSON-RPC method (tools/call,
                    // tools/list, …) — NOT the HTTP method. Previous
                    // version set this to `method.to_string()` which
                    // gave "POST" and the admin's Capability column
                    // fell back to displaying that.
                    log.mcp_method = mcp_inner_method.clone();
                    log.mcp_capability_name = current_tool_name.clone();
                    if let Some(id) = rpc_id.as_ref() {
                        log.mcp_request_id = Some(if id.is_string() {
                            id.as_str().unwrap_or("").to_string()
                        } else {
                            id.to_string()
                        });
                    }
                    proxy_logger::apply_call_chain(
                        &mut log,
                        &call_chain,
                        &current_task_id_str,
                        trace_continuity,
                        trace_root_kind,
                    );
                    match &residency_decision {
                        Some(d) => proxy_logger::apply_residency_audit(&mut log, d),
                        None => proxy_logger::apply_residency_not_evaluated(
                            &mut log,
                            server_region_for_audit.as_deref(),
                        ),
                    }
                    // MCP guardrail
                    // block. SOC 2 CC7.2 + (when PII) HIPAA/GDPR.
                    proxy_logger::apply_guardrail_violation(&mut log, &violation);
                    if violation.check == "pii" {
                        proxy_logger::apply_pii_detected(&mut log);
                    }
                    state
                        .background_writer
                        .write_proxy_log(state.db.clone(), log);

                    return std::ops::ControlFlow::Break((StatusCode::FORBIDDEN, Json(rpc_body)).into_response());
                }
                guardrails::CheckOutcome::Redacted {
                    content: _,
                    warnings,
                } => {
                    // Written into `body_bytes` above.
                    tracing::debug!(
                        target: "guardrails",
                        "MCP input body redacted in place ({} leaves)",
                        input_leaves.len(),
                    );
                    if warnings.iter().any(|w| w.check == "pii") {
                        input_pii_detected = true;
                    }
                    for w in &warnings {
                        tracing::warn!(target: "guardrails", check=%w.check, surface=%w.surface, "{}", w.message);
                    }
                }
                guardrails::CheckOutcome::Warn { warnings } => {
                    if warnings.iter().any(|w| w.check == "pii") {
                        input_pii_detected = true;
                    }
                    for w in &warnings {
                        tracing::warn!(target: "guardrails", check=%w.check, surface=%w.surface, "{}", w.message);
                    }
                }
                guardrails::CheckOutcome::Pass => {}
            }
        }
    }
    std::ops::ControlFlow::Continue(())
    })
    .await
    {
        return early;
    }

    // Semantic Governance Policy on the mcp_input surface (independent of the
    // guardrail config gate). Scans the tool-call params against bound NL
    // policies; shadow logs a would-block, enforce returns a JSON-RPC error.
    // Boxed: this stage's temporaries live in its own frame.
    if let std::ops::ControlFlow::Break(early) = Box::pin(async {
    {
        use crate::services::semantic_policy::{self, PolicyContext, PolicyDecision};
        let sgp_content = if is_mcp {
            guardrails::body_redact::extract_subtree_for_check(&body_bytes, "params")
                .map(|(t, _)| t)
                .unwrap_or_default()
        } else {
            String::from_utf8_lossy(&body_bytes).to_string()
        };
        if !sgp_content.is_empty() {
            let group_id = target_group
                .as_ref()
                .map(|g| g.id.clone())
                .or_else(|| auth_ctx.api_key_group_id.clone())
                .or_else(|| auth_ctx.resolved_group_id.clone());
            let ctx = PolicyContext {
                surface: "mcp_input".to_string(),
                actor_agent_id: auth_ctx.actor_agent_id.clone(),
                action_type: Some("mcp_tool".to_string()),
                target: current_tool_name.clone(),
                subject: auth_ctx.gateway_user_id.clone(),
            };
            // The judge's call is a step of this call's run.
            let auth_headers = crate::routes::llm_helpers::judge_self_call_headers(&state, &headers, &run);
            let outcome = Box::pin(semantic_policy::load_and_evaluate(
                &state.semantic_policy_cache,
                state.semantic_policy_judge.as_ref(),
                &state.db,
                &tenant_id,
                group_id.as_deref(),
                &sgp_content,
                &ctx,
                &auth_headers,
                state.config.judge_model.as_deref(),
            ))
            .await;
            let rg = target_group.as_ref().map(|g| g.id.clone());
            for (pid, reason) in &outcome.shadow_hits {
                let log = proxy_logger::build_semantic_policy_log(
                    &auth_ctx,
                    "mcp",
                    "mcp-proxy",
                    current_tool_name.as_deref(),
                    rg.clone(),
                    &correlation_id,
                    start.elapsed().as_secs_f64() * 1000.0,
                    pid,
                    false,
                    reason,
                );
                state
                    .background_writer
                    .write_proxy_log(state.db.clone(), log);
            }
            if outcome.decision == PolicyDecision::Block {
                let pid = outcome.matched_policy_id.clone().unwrap_or_default();
                let reason = outcome.reason.clone().unwrap_or_default();
                let log = proxy_logger::build_semantic_policy_log(
                    &auth_ctx,
                    "mcp",
                    "mcp-proxy",
                    current_tool_name.as_deref(),
                    rg,
                    &correlation_id,
                    start.elapsed().as_secs_f64() * 1000.0,
                    &pid,
                    true,
                    &reason,
                );
                state
                    .background_writer
                    .write_proxy_log(state.db.clone(), log);
                let rpc_id = extract_rpc_id(&body_bytes);
                let rpc_body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {
                        "code": JSONRPC_GUARDRAIL_BLOCKED,
                        "message": format!("semantic_policy_blocked: {reason}"),
                    },
                });
                return std::ops::ControlFlow::Break((StatusCode::FORBIDDEN, Json(rpc_body)).into_response());
            }
        }
    }
    std::ops::ControlFlow::Continue(())
    })
    .await
    {
        return early;
    }

    // =========================================================================
    // The action gate: run → autonomy and grants (with the capability filter)
    // → argument policy → data scope → approval, in one order
    // (`services::action_gate`)
    // =========================================================================
    // A request may declare the records its run is for; the declaration is
    // captured on every request, and a tool call is judged against it by the
    // gate's data-scope step.
    let scope_conflicts = Box::pin(crate::services::data_scope::capture(
        &state.db,
        &tg_tenant_or(&target_group, &auth_ctx),
        &call_chain.root_task_id.to_string(),
        headers
            .get(crate::services::data_scope::SCOPE_HEADER)
            .and_then(|v| v.to_str().ok()),
    ))
    .await;

    // Resolve the groups whose capability filters apply. We resolve
    // every group that grants the caller access, then — when the
    // request carries an active workspace (`x-resource-group` →
    // resolved_group_id, or a group-scoped API key) — narrow to just
    // that workspace. Without the narrowing the filter is allow-wins
    // merged across every group the user belongs to, so a less-
    // restricted sibling workspace re-enables tools the active
    // workspace disabled. Separate from target_group (used for
    // billing/quota). `granting_groups` is the value the top of the
    // request resolved.
    let capability_groups =
        crate::services::mcp_listing::capability_groups(&auth_ctx, granting_groups);

    // The tool call the policy attachments judge the result of (`None` on a
    // gateway whose seam asks nothing).
    let mut attachment_scope: Option<crate::services::policy_attachments::StepScope> = None;
    // Boxed: this stage's temporaries live in its own frame.
    if let std::ops::ControlFlow::Break(early) = Box::pin(async {
    if is_mcp {
        // The reading every control uses; never a second parse of the bytes.
        // The call as a policy attachment transformed it, when one did.
        let mut forwarded_call: Option<Value> = None;
        if let Some(parsed) = parsed_body.as_ref() {
            let rpc_method = parsed.get("method").and_then(|v| v.as_str()).unwrap_or("");

            // Which capability is being accessed.
            let cap_check: Option<(&str, String)> = match rpc_method {
                "tools/call" => parsed
                    .get("params")
                    .and_then(|p| p.get("name"))
                    .and_then(|v| v.as_str())
                    .map(|n| ("tool", n.to_string())),
                "resources/read" => parsed
                    .get("params")
                    .and_then(|p| p.get("uri"))
                    .and_then(|v| v.as_str())
                    .map(|n| ("resource", n.to_string())),
                "prompts/get" => parsed
                    .get("params")
                    .and_then(|p| p.get("name"))
                    .and_then(|v| v.as_str())
                    .map(|n| ("prompt", n.to_string())),
                _ => None,
            };
            // A call the gate cannot name is refused, never passed
            // unjudged. `jsonrpc_body::read` already refuses one
            // (`RpcBody::Invalid`); this keeps the gate closed on its own.
            if cap_check.is_none()
                && matches!(rpc_method, "tools/call" | "resources/read" | "prompts/get")
            {
                return std::ops::ControlFlow::Break(invalid_refused(
                    "the call names no capability",
                ));
            }

            if let Some((cap_type, cap_name)) = cap_check {
                use crate::services::action_gate::{
                    self, Access, ApprovalRefusal, ArgumentAsk, GateInput, GateOutcome,
                    GateRefusal, GateSurface, GrantAsk, GrantRefusal, HoldSpec, Judged, Pass,
                    ScopeAsk,
                };
                // The request's approvals: one object for every plane that
                // can ask a person about this call.
                let approvals = agent_approval::RequestApprovals::from_headers(&headers);
                // The tool's risk classes from a definition of it (its MCP
                // annotation hints), so a grant's `deny_tool_risk` can gate
                // by risk class and autonomy can tell a read from a write.
                // Unknown when no definition of the tool is known: never an
                // empty set (`services::tool_risk`).
                let tool_risk = Box::pin(crate::services::mcp_listing::capability_risk(
                    &state.db,
                    &tenant_id,
                    &server.id,
                    server.capabilities.as_ref(),
                    cap_type,
                    &cap_name,
                ))
                .await;
                // The capability call is one action of the run. Its unit is
                // held with the request's other holds: kept when the call is
                // dispatched upstream, given back if a later step refuses it.
                let scope = run.run_scope(None);
                let action = crate::services::run_budget::canonical_action(
                    crate::services::run_budget::BookingSurface::Mcp,
                    &server.id,
                    Some(&cap_name),
                );
                let action_name = crate::services::run_budget::display_action(
                    crate::services::run_budget::BookingSurface::Mcp,
                    &server.name,
                    Some(&cap_name),
                );
                // The call's declared price, resolved once from the server's
                // table: admitted on the run with the action, and the price
                // every row of the call records.
                let server_pricing = server.pricing();
                let call_arguments = parsed.get("params").and_then(|p| p.get("arguments"));
                let arguments = call_arguments.unwrap_or(&Value::Null);
                let scope_arguments = [arguments];
                // Argument policy and data scope judge a tool call of a
                // governed group.
                let tool_group = target_group.as_ref().filter(|_| cap_type == "tool");
                // The data scope knows a tool by its server and its name: a
                // rule on another server's tool of the same name is not
                // this call's.
                let data_scope_name = (cap_type == "tool")
                    .then(|| crate::services::data_scope::mcp_name(&server.id, &cap_name));
                // The skill activation the call presents: `_meta` or the
                // header (an upstream tool's own arguments are its own).
                let presented = crate::services::skill_activation::presented(
                    None,
                    parsed.get("params").and_then(|p| p.get("_meta")),
                    Some(&headers),
                );
                let outcome = match Judged::of(&auth_ctx) {
                    Err(e) => GateOutcome::not_judged(e),
                    Ok(auth) => {
                        Box::pin(action_gate::decide(GateInput {
                            state: &state,
                            auth,
                            activation: &presented,
                            run: Some(&scope),
                            step: Some(crate::services::run_controls::StepKind::Action),
                            tenant_id: &tenant_id,
                            group_id: target_group.as_ref().map(|g| g.id.as_str()),
                            surface: GateSurface::Mcp,
                            price: crate::services::tool_pricing::capability_step_price(
                                &server_pricing,
                                cap_type,
                                &cap_name,
                                &server.id,
                                &server.name,
                            ),
                            action: &action,
                            action_name: &action_name,
                            data_scope_name: data_scope_name.as_deref(),
                            policy_args: call_arguments,
                            delegates: false,
                            call_kind: crate::services::autonomy::classify(
                                crate::services::mcp_listing::MCP_ACTION,
                                tool_risk.classes(),
                            ),
                            grant: Some(GrantAsk {
                                action_type: crate::services::mcp_listing::MCP_ACTION,
                                target: &cap_name,
                                server_id: Some(&server.id),
                                tool_risk: &tool_risk,
                                autonomy_group: crate::services::mcp_listing::autonomy_group(
                                    &auth_ctx,
                                    target_group.as_ref(),
                                ),
                            }),
                            access: Access::McpCapability {
                                server_id: &server.id,
                                capability_type: cap_type,
                                capability_name: &cap_name,
                                groups: &capability_groups,
                            },
                            attachment: Some(
                                crate::services::policy_attachments::AttachmentAsk {
                                    point: crate::services::policy_attachments::AttachmentPoint::PreToolCall,
                                    arguments: Some(arguments),
                                    messages: None,
                                    model: None,
                                    can_transform: cap_type == "tool",
                                },
                            ),
                            argument: tool_group.map(|tg| ArgumentAsk {
                                surface:
                                    crate::services::argument_policy::policy::Surface::McpInput,
                                group_id: &tg.id,
                                target: &cap_name,
                                server_id: Some(&server.id),
                                arguments: crate::services::argument_policy::Arguments::Whole(
                                    arguments,
                                ),
                            }),
                            scope: tool_group.map(|tg| ScopeAsk {
                                group_id: &tg.id,
                                arguments: &scope_arguments,
                                conflicts: &scope_conflicts,
                            }),
                            approvals: &approvals,
                            hold: HoldSpec {
                                scope_ref: &server.name,
                                capability_type: cap_type,
                                capability_name: &cap_name,
                                groups: &capability_groups,
                                // Bind the retried call to the arguments the
                                // approver saw.
                                call_arguments,
                                binding: None,
                                subject: None,
                                run: run.run_scope(trace_root_kind),
                                // An external server's tool: no later gate.
                                downstream: None,
                            },
                            extension_hold: None,
                            extension_refusal: None,
                            pass: Pass::Execute,
                            correlation_id: &correlation_id,
                            provenance: crate::services::run_history::Provenance::GatewayObserved,
                            effect: action_gate::GateEffect::Enforce,
                        }))
                        .await
                    }
                };

                // The call's rows: what was attempted, on which run.
                let row = |url: &str, status: u16, success: bool, error: Option<&str>| {
                    let duration = start.elapsed().as_secs_f64() * 1000.0;
                    let mut log = proxy_logger::build_proxy_log(
                        "mcp",
                        &auth_ctx,
                        method.as_str(),
                        "mcp-proxy",
                        Some(url),
                        Some(server.id.as_str()),
                        status,
                        duration,
                        success,
                        error,
                        &correlation_id,
                    );
                    log.user_agent = extract_user_agent(&headers);
                    log.resource_group_id = target_group.as_ref().map(|g| g.id.clone());
                    log.mcp_method = Some(rpc_method.to_string());
                    log.mcp_capability_name = Some(cap_name.clone());
                    proxy_logger::apply_call_chain(
                        &mut log,
                        &call_chain,
                        &current_task_id_str,
                        trace_continuity,
                        trace_root_kind,
                    );
                    log
                };
                let residency = |log: &mut crate::models::db::ProxyLogInsert| match &residency_decision
                {
                    Some(d) => proxy_logger::apply_residency_audit(log, d),
                    None => proxy_logger::apply_residency_not_evaluated(
                        log,
                        server_region_for_audit.as_deref(),
                    ),
                };
                let write = |log| state.background_writer.write_proxy_log(state.db.clone(), log);
                let request_preview = || {
                    proxy_logger::body_preview(&String::from_utf8_lossy(&body_bytes))
                };

                // dry_run: the would-block of an observed agent is recorded,
                // whatever became of the call.
                if let Some(o) = outcome.shadow() {
                    let mut log = row(server.base_url.as_str(), 200, true, Some(&o.reason));
                    proxy_logger::apply_agent_authz_decision(&mut log, o, false);
                    log.proxy_subtype =
                        Some(crate::constants::proxy_subtype::AGENT_AUTHZ_SHADOW.to_string());
                    write(log);
                }

                match outcome {
                    GateOutcome::Proceed(proceed) => {
                        if proceed.approved {
                            tracing::debug!(
                                cap_type,
                                cap_name,
                                server_id,
                                "MCP capability approved via approval token"
                            );
                        }
                        if let Some(args) = proceed.transformed_arguments {
                            let mut call = parsed.clone();
                            call["params"]["arguments"] = args;
                            forwarded_call = Some(call);
                            crate::services::policy_attachments::name_transform(
                                &proceed.transformed_by,
                            );
                        }
                        if cap_type == "tool" {
                            let forwarded_arguments = forwarded_call
                                .as_ref()
                                .and_then(|c| c.pointer("/params/arguments"))
                                .unwrap_or(arguments);
                            attachment_scope = Box::pin(crate::services::policy_attachments::StepScope::of(
                                &state,
                                crate::services::policy_attachments::StepAsk {
                                    tenant_id: &tenant_id,
                                    group_id: target_group.as_ref().map(|g| g.id.as_str()),
                                    auth: &auth_ctx,
                                    run: Some(&scope),
                                    surface: GateSurface::Mcp,
                                    point: crate::services::policy_attachments::AttachmentPoint::PreToolCall,
                                    action: &action,
                                    arguments: Some(forwarded_arguments),
                                    messages: None,
                                    model: None,
                                    effect: action_gate::GateEffect::Enforce,
                                },
                            ))
                            .await;
                        }
                        let (hold, charge) = proceed.admitted.split();
                        mcp_holds.extend(hold);
                        call_charge = charge;
                        dispatched = crate::services::action_gate::Dispatched {
                            event: proceed.event,
                            record: proceed.record,
                            delegate: proceed.delegate,
                        };
                        run_policy_warning = dispatched.record.warning_header();
                    }
                    GateOutcome::Refused {
                        refusal, record, ..
                    } => {
                        // The refused step's row takes the id its event
                        // names.
                        let row = |url: &str, status: u16, success: bool, error: Option<&str>| {
                            let mut log = row(url, status, success, error);
                            record.apply_to_row(&mut log);
                            log
                        };
                        return std::ops::ControlFlow::Break(match refusal {
                            GateRefusal::RunPolicy(r) => {
                                let mut log = row(
                                    server.base_url.as_str(),
                                    r.refusal.status,
                                    false,
                                    Some(&r.refusal.message()),
                                );
                                log.request_body_preview = Some(request_preview());
                                log.request_size_bytes = Some(body_bytes.len() as i32);
                                log.mcp_request_id = parsed.get("id").map(rpc_request_id);
                                residency(&mut log);
                                r.apply_to_row(&mut log);
                                write(log);
                                proxy_metrics::record_request(
                                    "mcp",
                                    method.as_str(),
                                    r.refusal.status,
                                    "n/a",
                                );
                                r.mcp_response(parsed.get("id"))
                            }
                            GateRefusal::Identity(e) => {
                                error_response(StatusCode::FORBIDDEN, e.message())
                            }
                            GateRefusal::PolicyAttachment(r) => {
                                let mut log = row(
                                    server.base_url.as_str(),
                                    r.status().as_u16(),
                                    false,
                                    Some(&r.message()),
                                );
                                r.apply_to_row(&mut log);
                                log.request_size_bytes = Some(body_bytes.len() as i32);
                                residency(&mut log);
                                write(log);
                                r.respond(error_response(r.status(), &r.message())).await
                            }
                            GateRefusal::Run(refusal) => {
                                let mut log = row(
                                    server.base_url.as_str(),
                                    refusal.status().as_u16(),
                                    false,
                                    Some(&refusal.message()),
                                );
                                // A run refusal is `denied`, not a failed call.
                                refusal.apply_to_row(&mut log);
                                write(log);
                                // One run too many for the credential is a rate
                                // refusal, answered as this route answers every
                                // rate limit; a coded refusal (a run context, a
                                // price requirement) answers in the canonical
                                // envelope.
                                match refusal.rate_block() {
                                    Some(block) => {
                                        mcp_rate_limit_response(block, parsed.get("id"))
                                    }
                                    None => refusal
                                        .of_the_plan(parsed.get("id"))
                                        .or_else(|| refusal.canonical())
                                        .unwrap_or_else(|| {
                                            error_response(refusal.status(), &refusal.message())
                                        }),
                                }
                            }
                            GateRefusal::Grants(GrantRefusal::Denied(o)) => {
                                let mut log =
                                    row(server.base_url.as_str(), 403, false, Some(&o.reason));
                                // What was attempted, as on an argument-policy block.
                                log.request_body_preview = Some(request_preview());
                                log.response_body_preview = Some(proxy_logger::body_preview(&o.reason));
                                log.request_size_bytes = Some(body_bytes.len() as i32);
                                proxy_logger::apply_agent_authz_decision(&mut log, &o, true);
                                write(log);
                                error_response(
                                    StatusCode::FORBIDDEN,
                                    &format!("agent_not_authorized: {}", o.reason),
                                )
                            }
                            GateRefusal::Grants(GrantRefusal::Unavailable) => {
                                error_response(StatusCode::FORBIDDEN, "agent_authz_unavailable")
                            }
                            GateRefusal::Grants(GrantRefusal::Autonomy { reason, resolution }) => {
                                let mut log =
                                    row(server.base_url.as_str(), 403, false, Some(&reason));
                                proxy_logger::apply_autonomy(&mut log, &resolution, true);
                                log.request_body_preview = Some(request_preview());
                                log.response_body_preview = Some(proxy_logger::body_preview(&reason));
                                log.request_size_bytes = Some(body_bytes.len() as i32);
                                write(log);
                                error_response(
                                    StatusCode::FORBIDDEN,
                                    &format!("autonomy_denied: {reason}"),
                                )
                            }
                            GateRefusal::Grants(
                                GrantRefusal::CapabilityDisabled { message }
                                | GrantRefusal::A2aPolicy(message),
                            ) => {
                                tracing::debug!(
                                    cap_type, cap_name, server_id,
                                    groups = ?capability_groups.iter().map(|g| &g.name).collect::<Vec<_>>(),
                                    "MCP capability blocked by filter (disabled)"
                                );
                                // A per-group tool-filter refusal is a logical
                                // access-control denial (soc2.cc6.6).
                                let mut log =
                                    row(server.base_url.as_str(), 403, false, Some(&message));
                                log.request_body_preview = Some(request_preview());
                                log.response_body_preview = Some(proxy_logger::body_preview(&message));
                                log.request_size_bytes = Some(body_bytes.len() as i32);
                                proxy_logger::apply_policy_deny(&mut log);
                                write(log);
                                error_response(StatusCode::FORBIDDEN, &message)
                            }
                            GateRefusal::ArgumentPolicy(v) => {
                                proxy_metrics::record_request("mcp", method.as_str(), 403, "n/a");
                                // The body first, so the row previews what the
                                // caller saw.
                                let rpc_id = extract_rpc_id(&body_bytes);
                                let body = json!({
                                    "jsonrpc": "2.0",
                                    "id": rpc_id.clone().unwrap_or(json!(null)),
                                    "error": {
                                        "code": JSONRPC_GUARDRAIL_BLOCKED,
                                        "message": v.message,
                                        "data": {
                                            "argument_policy": {
                                                "policy": v.policy_name,
                                                "tool": v.tool,
                                                "argument": v.argument_key,
                                                "analyzer": v.analyzer,
                                                "rule": v.rule,
                                                "facts": v.facts,
                                            }
                                        }
                                    }
                                });
                                let rejection = serde_json::to_string(&body).unwrap_or_default();
                                let mut log = row(
                                    &target_url,
                                    403,
                                    false,
                                    Some(&format!(
                                        "Argument policy ({}/{}): {}",
                                        v.policy_name, v.rule, v.message
                                    )),
                                );
                                log.request_body_preview = Some(request_preview());
                                log.response_body_preview = Some(proxy_logger::body_preview(&rejection));
                                log.request_size_bytes = Some(body_bytes.len() as i32);
                                log.response_size_bytes = Some(rejection.len() as i32);
                                log.mcp_request_id = rpc_id.as_ref().map(rpc_request_id);
                                residency(&mut log);
                                proxy_logger::apply_policy_deny(&mut log);
                                write(log);
                                (StatusCode::FORBIDDEN, Json(body)).into_response()
                            }
                            GateRefusal::DataScope(crate::services::data_scope::Refusal {
                                message,
                                detail,
                            }) => {
                                proxy_metrics::record_request("mcp", method.as_str(), 403, "n/a");
                                let rpc_id = extract_rpc_id(&body_bytes);
                                let body = json!({
                                    "jsonrpc": "2.0",
                                    "id": rpc_id.clone().unwrap_or(json!(null)),
                                    "error": {
                                        "code": JSONRPC_GUARDRAIL_BLOCKED,
                                        "message": message,
                                        "data": { "data_scope": detail }
                                    }
                                });
                                let rejection = serde_json::to_string(&body).unwrap_or_default();
                                let mut log = row(&target_url, 403, false, Some(&message));
                                log.request_body_preview = Some(request_preview());
                                log.response_body_preview = Some(proxy_logger::body_preview(&rejection));
                                log.request_size_bytes = Some(body_bytes.len() as i32);
                                log.response_size_bytes = Some(rejection.len() as i32);
                                log.mcp_request_id = rpc_id.as_ref().map(rpc_request_id);
                                residency(&mut log);
                                proxy_logger::apply_policy_deny(&mut log);
                                write(log);
                                (StatusCode::FORBIDDEN, Json(body)).into_response()
                            }
                            GateRefusal::Approval(ApprovalRefusal::TokenRefused(msg)) => {
                                error_response(
                                    StatusCode::FORBIDDEN,
                                    &format!("Approval token invalid: {msg}"),
                                )
                            }
                            GateRefusal::Approval(ApprovalRefusal::HoldFailed { reason, grant }) => {
                                let mut log =
                                    row(server.base_url.as_str(), 500, false, Some(&reason));
                                log.request_body_preview = Some(request_preview());
                                log.request_size_bytes = Some(body_bytes.len() as i32);
                                if let Some(o) = grant.as_ref() {
                                    proxy_logger::apply_agent_authz_decision(&mut log, o, false);
                                }
                                log.proxy_subtype = Some(
                                    crate::constants::proxy_subtype::APPROVAL_REQUIRED.to_string(),
                                );
                                residency(&mut log);
                                write(log);
                                error_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "Failed to create approval request",
                                )
                            }
                            // No gate is behind an external server's tool.
                            GateRefusal::Approval(ApprovalRefusal::RefusedLater(r)) => {
                                error_response(r.status, &r.message)
                            }
                        });
                    }
                    GateOutcome::Held { hold, record, .. } => {
                        // The row of a held call previews the envelope the
                        // caller received; a hold its grant asked for names
                        // the decision and the grant (not a hard block).
                        let envelope = serde_json::to_string(&hold.envelope).unwrap_or_default();
                        let error = hold
                            .grant
                            .as_ref()
                            .map_or("approval_required", |o| o.reason.as_str());
                        let mut log = row(
                            server.base_url.as_str(),
                            hold.status.as_u16(),
                            false,
                            Some(error),
                        );
                        log.request_body_preview = Some(request_preview());
                        log.response_body_preview = Some(proxy_logger::body_preview(&envelope));
                        log.response_size_bytes = Some(envelope.len() as i32);
                        log.request_size_bytes = Some(body_bytes.len() as i32);
                        if let Some(o) = hold.grant.as_ref() {
                            proxy_logger::apply_agent_authz_decision(&mut log, o, false);
                        }
                        log.proxy_subtype =
                            Some(crate::constants::proxy_subtype::APPROVAL_REQUIRED.to_string());
                        residency(&mut log);
                        record.apply_to_row(&mut log);
                        write(log);
                        return std::ops::ControlFlow::Break((hold.status, Json(hold.envelope)).into_response());
                    }
                    // Only a preview pass returns a would-be hold, and only
                    // an evaluation an evaluated outcome.
                    GateOutcome::WouldHold(_) | GateOutcome::Evaluated(_) => {
                        return std::ops::ControlFlow::Break(error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "the action gate returned a preview for a call",
                        ));
                    }
                }
            }
        }
        // The call forwards what the policy attachments passed on: the
        // transformed arguments replace the call's, in the body sent upstream
        // and in every later reading of it.
        if let Some(forwarded) = forwarded_call {
            match serde_json::to_vec(&forwarded) {
                Ok(bytes) => {
                    body_bytes = bytes::Bytes::from(bytes);
                    parsed_body = Some(forwarded);
                }
                Err(e) => {
                    tracing::error!(error = %e, "the transformed call cannot be written; refusing (fail closed)");
                    return std::ops::ControlFlow::Break(error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "POLICY_ATTACHMENTS_UNAVAILABLE: the transformed call cannot be forwarded",
                    ));
                }
            }
        }
    }
    std::ops::ControlFlow::Continue(())
    })
    .await
    {
        return early;
    }

    // The server's concurrency allowance was admitted with the call's rate
    // limits, before the action gate (its slot is in `slot_hold`).
    let concurrency_key = format!("{tenant_id}:{server_id}");

    // Forward request — with retry + circuit breaker (Feature 10)
    let timeout_secs = server
        .timeout
        .map(|t| t as u64)
        .unwrap_or(state.config.default_mcp_timeout_secs);
    let timeout = std::time::Duration::from_secs(timeout_secs);

    let upstream_method = match method {
        Method::GET => reqwest::Method::GET,
        Method::POST => reqwest::Method::POST,
        Method::PUT => reqwest::Method::PUT,
        Method::DELETE => reqwest::Method::DELETE,
        Method::PATCH => reqwest::Method::PATCH,
        Method::HEAD => reqwest::Method::HEAD,
        Method::OPTIONS => reqwest::Method::OPTIONS,
        _ => reqwest::Method::GET,
    };

    let circuit_key = format!("{tenant_id}:{server_id}");

    // A `tools/call` may invoke a side-effecting tool (send an email, create
    // a ticket). Such calls are non-idempotent: an ambiguous failure
    // (timeout, 502/504) must NOT be auto-retried or the tool could run more
    // than once. Protocol/read methods (initialize, tools/list, resources/read,
    // session DELETE, the GET listener) are idempotent and retry normally.
    let is_tools_call = mcp_inner_method.as_deref() == Some("tools/call");

    // Use per-server resilience config if available, otherwise defaults
    let retry_config = crate::services::retry::RetryConfig {
        max_retries: server.retry_attempts.unwrap_or(2) as u32,
        base_delay: std::time::Duration::from_millis(server.retry_after_ms.unwrap_or(100) as u64),
        idempotent: !is_tools_call,
        ..Default::default()
    };

    // Configure circuit breaker thresholds from per-server config
    state.circuit_breakers.configure(
        &circuit_key,
        server.failure_threshold.unwrap_or(5) as u32,
        std::time::Duration::from_secs(server.recovery_timeout_secs.unwrap_or(30) as u64),
    );

    // This instance's calls in flight to the server (`McpInFlight`), fed to
    // the retry budget so the permitted retry cap scales with traffic. A
    // server not yet called reads 0, which still gets the budget's
    // `min_concurrent_retries` floor: a cold start gets a few retries
    // without amplifying load on an already-shaky upstream.
    let active_requests_estimate: i64 = state.mcp_in_flight.current(&concurrency_key);

    // =========================================================================
    // The upstream credential
    // =========================================================================
    // Every check of the call has passed: only now is the credential had
    // (`member_credentials::credential`), so no refused call obtains, renews
    // or opens a token, nor leaves a record of one.
    let mut injected_token = false;
    // What the call's audit rows record of a service token it carried.
    let mut upstream_credential: Option<UpstreamCredential> = None;
    // Boxed: this stage's temporaries live in its own frame.
    if let std::ops::ControlFlow::Break(early) = Box::pin(async {
    match Box::pin(member_credentials::credential(&state, &auth_ctx, &tenant_id, &server, &subject)).await {
        Ok(Lookup::Token {
            access_token,
            idp_user_id,
        }) => {
            // A value read from the database must not be able to panic the
            // handler, and dropping it would forward the call without the
            // credential the server requires: refused instead.
            let Ok(value) = format!("Bearer {access_token}").parse() else {
                tracing::error!(
                    server_id = %server_id,
                    "stored OAuth token is not a valid HTTP header value — refusing to forward"
                );
                return std::ops::ControlFlow::Break(error_response(
                    StatusCode::BAD_GATEWAY,
                    "Stored OAuth credential for this server is malformed; re-authorize it",
                ));
            };
            upstream_headers.insert(reqwest::header::AUTHORIZATION, value);
            injected_token = true;
            // Broker-side on-behalf-of evidence: an agent that drove this
            // brokered call is stamped on the token row.
            if let (Some(agent_id), Subject::User { idp_id, .. }) =
                (auth_ctx.actor_agent_id.as_deref(), &subject)
            {
                state
                    .oauth_token_manager
                    .record_agent_use(
                        &state.db,
                        &tenant_id,
                        &idp_user_id,
                        &server.id,
                        idp_id,
                        agent_id,
                    )
                    .await;
            }
        }
        Ok(Lookup::Service(bearer)) => {
            // The upstream sees the server's service account; the call's
            // audit rows keep who called (agent, key, user) and record the
            // flow and the identity provider the token came from.
            let Ok(value) = format!("Bearer {}", bearer.token.expose()).parse() else {
                tracing::error!(
                    server_id = %server_id,
                    "service token is not a valid HTTP header value — refusing to forward"
                );
                return std::ops::ControlFlow::Break(error_response(
                    StatusCode::BAD_GATEWAY,
                    "The service token for this server is malformed",
                ));
            };
            upstream_headers.insert(reqwest::header::AUTHORIZATION, value);
            injected_token = true;
            upstream_credential = Some(UpstreamCredential {
                flow_type: crate::services::service_tokens::FLOW_TYPE,
                idp_server_id: bearer.idp_id,
            });
        }
        Ok(Lookup::NotPerUser) => {}
        // Refused, and on the record: the call is never sent without the
        // credential the server requires.
        Err(refusal) => {
            // Nothing was sent: the call's price goes back, and its event is
            // an `error` (no event is ever removed).
            call_charge.unsent().await;
            Box::pin(complete_mcp_step(
                &state,
                &mut dispatched,
                &server,
                called_tool(parsed_body.as_ref()),
                crate::services::run_history::Surface::Mcp,
                McpAnswer::Failed,
            ))
            .await;
            let response = refusal.response(&address::asked_url(&state.config.public_url));
            refusal_row(
                &McpRowCtx {
                    record: Some(&dispatched.record),
                    price: Default::default(),
                    state: &state,
                    auth_ctx: &auth_ctx,
                    headers: &headers,
                    method: method.as_str(),
                    target_url: &target_url,
                    server_id,
                    group_id: target_group.as_ref().map(|g| g.id.clone()),
                    correlation_id: &correlation_id,
                    start,
                    call_chain: &call_chain,
                    current_task_id_str: &current_task_id_str,
                    trace_continuity,
                    trace_root_kind,
                },
                response.status().as_u16(),
                &refusal.to_string(),
                None,
            );
            return std::ops::ControlFlow::Break(response);
        }
    }
    std::ops::ControlFlow::Continue(())
    })
    .await
    {
        return early;
    }

    // The server's static token, for a server whose `auth_type` is
    // `bearer` (`McpServer::static_token` yields none for any other: a
    // `none`, `oauth` or `oauth_client_credentials` server is never sent a
    // stored static token).
    // Boxed: this stage's temporaries live in its own frame.
    if let std::ops::ControlFlow::Break(early) = Box::pin(async {
    if !injected_token {
        match server.static_token(&state.encryption) {
            Ok(None) => {}
            Ok(Some(token)) => {
                // Same reasoning as the user's token above.
                let Ok(value) = format!("Bearer {token}").parse() else {
                    tracing::error!(
                        server_id = %server_id,
                        "configured auth token is not a valid HTTP header value — refusing to forward"
                    );
                    return std::ops::ControlFlow::Break(error_response(
                        StatusCode::BAD_GATEWAY,
                        "Configured auth token for this server is malformed; re-enter it",
                    ));
                };
                upstream_headers.insert(reqwest::header::AUTHORIZATION, value);
            }
            // A stored value that is not a ciphertext the gateway can open
            // (one that does not decrypt, or clear text) is not a token.
            // Forwarding without it would call a server that expects a
            // credential with none; forwarding it would send a ciphertext
            // as the bearer. The call is refused and nothing is sent. The
            // log line names the row, never the value.
            Err(e) => {
                tracing::error!(
                    tenant_id = %tenant_id,
                    server_id = %server_id,
                    "stored MCP server token is not a ciphertext this gateway can open ({e}); \
                     the server is refused until its token is saved again under this \
                     ENCRYPTION_KEY"
                );
                return std::ops::ControlFlow::Break(error_response(
                    StatusCode::BAD_GATEWAY,
                    "Configured auth token for this server cannot be read; re-enter it",
                ));
            }
        }
    }
    std::ops::ControlFlow::Continue(())
    })
    .await
    {
        return early;
    }

    // Background capability discovery for OAuth servers that haven't been discovered yet.
    // This catches cases where the token was stored in a previous session (before discovery
    // code existed) or via refresh_token, so the token exchange didn't trigger discovery.
    // Boxed: this stage's temporaries live in its own frame.
    if let std::ops::ControlFlow::Break(early) = Box::pin(async {
    if injected_token
        && (!super::oauth::has_capabilities(&server) || super::oauth::capabilities_expired(&server))
    {
        let db = state.db.clone();
        let _http_client = state.http_client(crate::services::tenant_networks::Purpose::Mcp);
        let server_clone = server.clone();
        // Extract the OAuth token we just injected
        let oauth_token = upstream_headers
            .get(reqwest::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(String::from);

        if let Some(token) = oauth_token {
            let state_clone = state.clone();
            crate::services::audit_admission::spawn_in_call(async move {
                tracing::debug!(
                    mcp_server_id = %server_clone.id,
                    mcp_server_name = %server_clone.name,
                    "Background: discovering capabilities for OAuth MCP server"
                );
                match Box::pin(super::oauth::discover_capabilities(&state_clone, &server_clone, &token)).await {
                    Ok(discovery) => {
                        if let Err(e) = sqlx::query(
                            "UPDATE mcp_servers SET capabilities = $1, wants_listener = $2, \
                             protocol_version = $3, dialect = $4, discovered_at = NOW() WHERE id = $5",
                        )
                        .bind(&discovery.capabilities)
                        .bind(discovery.wants_listener)
                        .bind(&discovery.protocol_version)
                        .bind(&discovery.dialect)
                        .bind(&server_clone.id)
                        .execute(&db)
                        .await
                        {
                            tracing::warn!(
                                mcp_server_id = %server_clone.id,
                                error = %e,
                                "Background: failed to store discovered capabilities"
                            );
                        } else {
                            tracing::debug!(
                                mcp_server_id = %server_clone.id,
                                tools = discovery.capabilities.get("tools").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
                                resources = discovery.capabilities.get("resources").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
                                prompts = discovery.capabilities.get("prompts").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
                                resource_templates = discovery.capabilities.get("resource_templates").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
                                wants_listener = discovery.wants_listener,
                                "Background: capabilities discovered and stored"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            mcp_server_id = %server_clone.id,
                            error = %e,
                            "Background: capability discovery failed"
                        );
                    }
                }
            });
        }
    }
    std::ops::ControlFlow::Continue(())
    })
    .await
    {
        return early;
    }

    // Every gate has passed and the tool call leaves for the
    // upstream now. For a two-phase system the `planned` record is sealed
    // before the outcome row (off the request path; see `evidence::planned`).
    if mcp_inner_method.as_deref() == Some("tools/call") {
        crate::services::evidence::planned::dispatching(
            &state.db,
            &tenant_id,
            target_group.as_ref().map(|g| g.id.as_str()),
            crate::constants::proxy::MCP,
            current_tool_name.clone().unwrap_or_default(),
            Some(call_chain.root_task_id.to_string()),
        );
    }

    // The call is dispatched: what it was admitted against stays spent. Its
    // declared price is settled on its answer (given back if it never
    // leaves, or if its price is charged on success and the answer is an
    // error).
    for hold in mcp_holds.drain(..) {
        hold.commit().await;
    }
    call_charge.dispatched();
    if let Some(event) = dispatched.event.as_mut() {
        event.mark_sent();
    }
    // What the call holds while in flight; it goes with the answer (the
    // relay task of a stream), and every way the call ends gives it back.
    let gauge = &state.mcp_in_flight;
    let in_flight = McpInFlight::new(gauge, &concurrency_key, slot_hold);

    // The call's own timeout (`execution.timeout_seconds`) bounds the
    // headers of every attempt together with the server's; for anything but
    // a GET listener it is also the call's total, one deadline from here
    // that the retries, the body and a stream all share.
    let first_byte = exec_limits.timeout.map_or(timeout, |t| t.min(timeout));
    let deadline = exec_limits
        .timeout
        .filter(|_| method != Method::GET)
        .map(|t| tokio::time::Instant::now() + t);
    // The shared client's own whole-request timeout must not cut a call
    // allowed longer.
    let request_timeout = exec_limits
        .timeout
        .filter(|t| *t > std::time::Duration::from_secs(120))
        .map(|t| t + std::time::Duration::from_secs(5));
    // Whether the last attempt ran out of time (a 504, not a 502).
    let timed_out = std::sync::atomic::AtomicBool::new(false);
    // No retry waits past the deadline.
    let retry_config = crate::services::retry::RetryConfig {
        deadline,
        ..retry_config
    };

    // Use retry with circuit breaker + budget. The budget caps the
    // global number of in-flight retries per server so a partial
    // outage can't amplify itself by fanning out N×(max_retries+1)
    // new requests on every call.
    // Boxed: this stage's temporaries live in its own frame.
    let retry_result = match Box::pin(async {
    std::ops::ControlFlow::Continue({
        let http_client = &state.http_client(crate::services::tenant_networks::Purpose::Mcp);
        let target = &target_url;
        let method_clone = upstream_method.clone();
        let headers_clone = upstream_headers.clone();
        let body_clone = body_bytes.clone();

        crate::services::retry::execute_with_retry_and_budget(
            &retry_config,
            &state.circuit_breakers,
            &circuit_key,
            Some(&state.retry_budget),
            active_requests_estimate,
            || {
                let mut request = http_client
                    .request(method_clone.clone(), target.as_str())
                    .headers(headers_clone.clone())
                    .body(body_clone.clone());
                if let Some(t) = request_timeout {
                    request = request.timeout(t);
                }
                let fut = request.send();
                let attempt_timeout = match deadline {
                    Some(d) => {
                        first_byte.min(d.saturating_duration_since(tokio::time::Instant::now()))
                    }
                    None => first_byte,
                };
                let timed_out = &timed_out;
                async move {
                    let outcome = tokio::time::timeout(attempt_timeout, fut).await;
                    timed_out.store(outcome.is_err(), std::sync::atomic::Ordering::Relaxed);
                    match outcome {
                        Ok(result) => result.map_err(AttemptError::from),
                        // Our deadline cut the attempt: the request may have
                        // reached the upstream, so a `tools/call` is not
                        // sent again (`AttemptError::NoAnswer`).
                        Err(_) => Err(AttemptError::NoAnswer(attempt_timeout)),
                    }
                }
            },
        )
        .await
    })
    })
    .await
    {
        std::ops::ControlFlow::Break(early) => return early,
        std::ops::ControlFlow::Continue(v) => v,
    };

    // Convert retry result to the same Result<Response, Error> shape as before
    // Boxed: this stage's temporaries live in its own frame.
    let resp: Result<reqwest::Response, reqwest::Error> = match Box::pin(async {
    std::ops::ControlFlow::Continue(match retry_result {
        Ok(response) => {
            // Record health success
            state
                .mcp_health
                .record_success(state.db.clone(), &tenant_id, server_id);
            Ok(response)
        }
        Err(crate::services::retry::RetryError::CircuitOpen(msg)) => {
            let duration = start.elapsed().as_millis() as f64;
            tracing::warn!(server_id, "MCP circuit breaker open — 503 returned");
            // Nothing was sent: the call's price goes back, and its event is
            // an `error` (no event is ever removed).
            call_charge.unsent().await;
            Box::pin(complete_mcp_step(
                &state,
                &mut dispatched,
                &server,
                called_tool(parsed_body.as_ref()),
                crate::services::run_history::Surface::Mcp,
                McpAnswer::Failed,
            ))
            .await;
            // Mark the server's health as unhealthy and (through the same
            // helper) raise a system alert so the on-call engineer sees
            // the circuit trip — even a zero-traffic server can't ride
            // past an open breaker silently.
            state
                .mcp_health
                .record_circuit_open(state.db.clone(), &tenant_id, server_id);
            proxy_metrics::record_request("mcp", method.as_str(), 503, "mcp");
            proxy_metrics::record_latency("mcp", method.as_str(), "mcp", duration / 1000.0);
            let mut log = proxy_logger::build_proxy_log(
                "mcp",
                &auth_ctx,
                method.as_str(),
                path.unwrap_or("/"),
                Some(&target_url),
                Some(server_id),
                503,
                duration,
                false,
                Some(&msg),
                &correlation_id,
            );
            log.user_agent = extract_user_agent(&headers);
            log.resource_group_id = target_group.as_ref().map(|g| g.id.clone());
            dispatched.record.apply_to_row(&mut log);
            proxy_logger::apply_call_chain(
                &mut log,
                &call_chain,
                &current_task_id_str,
                trace_continuity,
                trace_root_kind,
            );
            match &residency_decision {
                Some(d) => proxy_logger::apply_residency_audit(&mut log, d),
                None => proxy_logger::apply_residency_not_evaluated(
                    &mut log,
                    server_region_for_audit.as_deref(),
                ),
            }
            UpstreamCredential::stamp(upstream_credential.as_ref(), &mut log);
            state
                .background_writer
                .write_proxy_log(state.db.clone(), log);
            return std::ops::ControlFlow::Break((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": "MCP server temporarily unavailable (circuit breaker open)"})),
            )
                .into_response());
        }
        Err(crate::services::retry::RetryError::AllRetriesExhausted {
            last_error,
            attempts,
        }) => {
            let duration = start.elapsed().as_millis() as f64;
            tracing::debug!(server_id, attempts, error = %last_error, "MCP all retries exhausted");
            state
                .mcp_health
                .record_failure(state.db.clone(), &tenant_id, server_id, &last_error);
            // No answer in time is a timeout (504), any other failure 502.
            let timed_out = timed_out.load(std::sync::atomic::Ordering::Relaxed);
            let err_status: u16 = if timed_out { 504 } else { 502 };
            let price_columns = call_charge
                .answered(crate::services::tool_pricing::Answer::Error)
                .await;
            Box::pin(complete_mcp_step(
                &state,
                &mut dispatched,
                &server,
                called_tool(parsed_body.as_ref()),
                crate::services::run_history::Surface::Mcp,
                McpAnswer::Failed,
            ))
            .await;
            proxy_metrics::record_request("mcp", method.as_str(), err_status, "mcp");
            proxy_metrics::record_latency("mcp", method.as_str(), "mcp", duration / 1000.0);
            let mut log = proxy_logger::build_proxy_log(
                "mcp",
                &auth_ctx,
                method.as_str(),
                path.unwrap_or("/"),
                Some(&target_url),
                Some(server_id),
                err_status,
                duration,
                false,
                Some(&last_error),
                &correlation_id,
            );
            log.user_agent = extract_user_agent(&headers);
            log.resource_group_id = target_group.as_ref().map(|g| g.id.clone());
            log.request_size_bytes = Some(body_bytes.len() as i32);
            crate::services::tool_pricing::apply_to_row(&mut log, price_columns);
            dispatched.record.apply_to_row(&mut log);
            proxy_logger::apply_call_chain(
                &mut log,
                &call_chain,
                &current_task_id_str,
                trace_continuity,
                trace_root_kind,
            );
            match &residency_decision {
                Some(d) => proxy_logger::apply_residency_audit(&mut log, d),
                None => proxy_logger::apply_residency_not_evaluated(
                    &mut log,
                    server_region_for_audit.as_deref(),
                ),
            }
            UpstreamCredential::stamp(upstream_credential.as_ref(), &mut log);
            state
                .background_writer
                .write_proxy_log(state.db.clone(), log);
            if timed_out {
                return std::ops::ControlFlow::Break(error_response(StatusCode::GATEWAY_TIMEOUT, "MCP server timeout"));
            }
            return std::ops::ControlFlow::Break(error_response(StatusCode::BAD_GATEWAY, &last_error));
        }
        Err(crate::services::retry::RetryError::BudgetExhausted {
            last_error,
            active_retries,
        }) => {
            // Retry-budget refusal — the first attempt failed but the
            // global cap on concurrent retries prevented another. Surface
            // as 503 so callers can fail over.
            //
            // This used to add "won't hit the MCP server today (we
            // pass None budget from this call site)". The call site passes
            // `Some(&state.retry_budget)` and has for some time, so the arm is
            // live and this is a real refusal an operator can see in the logs —
            // not, as the comment claimed, dead code kept for exhaustiveness.
            let duration = start.elapsed().as_millis() as f64;
            tracing::warn!(
                server_id,
                active_retries,
                error = %last_error,
                "MCP retry budget exhausted — 503 returned"
            );
            // The first attempt was sent and failed.
            let price_columns = call_charge
                .answered(crate::services::tool_pricing::Answer::Error)
                .await;
            Box::pin(complete_mcp_step(
                &state,
                &mut dispatched,
                &server,
                called_tool(parsed_body.as_ref()),
                crate::services::run_history::Surface::Mcp,
                McpAnswer::Failed,
            ))
            .await;
            proxy_metrics::record_request("mcp", method.as_str(), 503, "mcp");
            proxy_metrics::record_latency("mcp", method.as_str(), "mcp", duration / 1000.0);
            let mut log = proxy_logger::build_proxy_log(
                "mcp",
                &auth_ctx,
                method.as_str(),
                path.unwrap_or("/"),
                Some(&target_url),
                Some(server_id),
                503,
                duration,
                false,
                Some(&format!("retry_budget_exhausted: {last_error}")),
                &correlation_id,
            );
            log.user_agent = extract_user_agent(&headers);
            log.resource_group_id = target_group.as_ref().map(|g| g.id.clone());
            crate::services::tool_pricing::apply_to_row(&mut log, price_columns);
            dispatched.record.apply_to_row(&mut log);
            proxy_logger::apply_call_chain(
                &mut log,
                &call_chain,
                &current_task_id_str,
                trace_continuity,
                trace_root_kind,
            );
            match &residency_decision {
                Some(d) => proxy_logger::apply_residency_audit(&mut log, d),
                None => proxy_logger::apply_residency_not_evaluated(
                    &mut log,
                    server_region_for_audit.as_deref(),
                ),
            }
            UpstreamCredential::stamp(upstream_credential.as_ref(), &mut log);
            state
                .background_writer
                .write_proxy_log(state.db.clone(), log);
            return std::ops::ControlFlow::Break(error_response(StatusCode::SERVICE_UNAVAILABLE, "Retry budget exhausted"));
        }
        Err(crate::services::retry::RetryError::NonRetryable(response)) => {
            // Non-retryable response (4xx etc) — pass through
            state
                .mcp_health
                .record_success(state.db.clone(), &tenant_id, server_id);
            Ok(*response)
        }
    })
    })
    .await
    {
        std::ops::ControlFlow::Break(early) => return early,
        std::ops::ControlFlow::Continue(v) => v,
    };

    let duration = start.elapsed().as_millis() as f64;

    // Boxed: the answer's handling is most of this handler; in its own
    // frame, its temporaries are not in every poll frame above it.
    // What the answer reads of the handler's own (it moves only what is
    // its own).
    let (state, run) = (&state, &run);
    Box::pin(async move {
    match resp {
        Ok(upstream_resp) => {
            let status = upstream_resp.status().as_u16();
            let resp_headers = upstream_resp.headers().clone();

            // Check if this is an SSE stream response
            // Its media type, not a substring of the value.
            let is_sse = crate::services::proxy_headers::is_event_stream(&resp_headers);

            if is_sse {
                return Box::pin(handle_sse_stream(
                    upstream_resp,
                    status,
                    &resp_headers,
                    &correlation_id,
                    &auth_ctx,
                    is_mcp,
                    &method,
                    path,
                    &target_url,
                    server_id,
                    &server,
                    &body_bytes,
                    &headers,
                    guardrail_configs.clone(),
                    state,
                    &tenant_id,
                    target_group.as_ref(),
                    start,
                    &capability_groups,
                    call_chain.clone(),
                    run.depth(),
                    current_task_id_str.clone(),
                    trace_continuity,
                    trace_root_kind,
                    residency_decision.clone(),
                    server_region_for_audit.clone(),
                    upstream_credential,
                    in_flight,
                    exec_limits.max_payload_bytes,
                    deadline,
                    attachment_scope.take(),
                    call_charge,
                    std::mem::take(&mut dispatched),
                ))
                .await;
            }

            let mut resp_body = match Box::pin(crate::services::mcp_limits::read_capped(
                upstream_resp,
                exec_limits.max_payload_bytes,
                deadline,
            ))
            .await
            {
                Ok(b) => b,
                Err(e) => {
                    let price = call_charge
                        .answered(crate::services::tool_pricing::Answer::Error)
                        .await;
                    Box::pin(complete_mcp_step(
                        state,
                        &mut dispatched,
                        &server,
                        called_tool(parsed_body.as_ref()),
                        crate::services::run_history::Surface::Mcp,
                        McpAnswer::Failed,
                    ))
                    .await;
                    return refuse_upstream_answer(
                        McpRowCtx {
                            record: Some(&dispatched.record),
                            price,
                            state,
                            auth_ctx: &auth_ctx,
                            headers: &headers,
                            method: method.as_str(),
                            target_url: &target_url,
                            server_id,
                            group_id: target_group.as_ref().map(|g| g.id.clone()),
                            correlation_id: &correlation_id,
                            start,
                            call_chain: &call_chain,
                            current_task_id_str: &current_task_id_str,
                            trace_continuity,
                            trace_root_kind,
                        },
                        e,
                        parsed_body.as_ref().and_then(|v| v.get("id")),
                    );
                }
            };

            tracing::debug!(
                status,
                resp_body_len = resp_body.len(),
                target_url = %target_url,
                duration_ms = duration,
                "MCP upstream response received"
            );

            // The upstream answered: the call's declared price is settled on
            // how (an error result is not charged where its price is charged
            // on success), and every row it writes records it.
            let price_columns = call_charge
                .answered(crate::services::tool_pricing::jsonrpc_answer(
                    status, &resp_body,
                ))
                .await;

            // =========================================================================
            // Capability-level filtering on list responses (multi-group allow-wins)
            // =========================================================================
            if is_mcp && (200..300).contains(&status)
                && let Ok(req_parsed) = serde_json::from_slice::<Value>(&body_bytes) {
                    let rpc_method = req_parsed
                        .get("method")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");

                    // Remember what the upstream announced, before any
                    // group filter, so later tools/call rows can say which
                    // definition was in force.
                    if (rpc_method == "initialize" || rpc_method == "tools/list")
                        && let Ok(v) = serde_json::from_slice::<Value>(&resp_body) {
                            if rpc_method == "initialize" {
                                crate::services::tool_provenance::record_initialize(&server.id, &v);
                            } else {
                                crate::services::tool_provenance::record_tools_list(&server.id, &v);
                            }
                        }

                    // A list shows what its call would serve this caller
                    // (`mcp_listing`).
                    if let Some((cap_type, json_key, name_field)) =
                        crate::services::mcp_listing::list_spec(rpc_method)
                        && let Ok(mut resp_json) = serde_json::from_slice::<Value>(&resp_body) {
                            Box::pin(crate::services::mcp_listing::CapabilityListing::load(
                                state,
                                &auth_ctx,
                                &tenant_id,
                                &server.id,
                                server.capabilities.as_ref(),
                                cap_type,
                                &capability_groups,
                                crate::services::mcp_listing::autonomy_group(
                                    &auth_ctx,
                                    target_group.as_ref(),
                                ),
                                run.depth(),
                            ))
                            .await
                            .filter(&mut resp_json, json_key, name_field)
                            .await;
                            // Each listed item carries the price its call is
                            // charged (`tool_pricing::stamp_list`).
                            crate::services::tool_pricing::stamp_list_result(
                                cap_type,
                                &mut resp_json,
                                &server.pricing(),
                            );
                            resp_body = bytes::Bytes::from(
                                serde_json::to_vec(&resp_json).unwrap_or_default(),
                            );
                        }

                    // The MCP Skills extension is not passed through: not
                    // announced in the upstream's capabilities, no
                    // `skill://` resource listed (`mcp_skills_ext`).
                    if crate::services::mcp_skills_ext::rewrites_answer(rpc_method)
                        && let Some(stripped) =
                            crate::services::mcp_skills_ext::strip_json_body(&resp_body)
                    {
                        resp_body = bytes::Bytes::from(stripped);
                    }
                }

            // The policy attachments judge a tool result first: the output
            // guardrails, the facts and the reply judge and carry what they
            // let through. A refusal is the output refusal with their code.
            if is_mcp
                && (200..300).contains(&status)
                && attachment_scope.is_some()
                && !response_content_type_is_event_stream(&resp_headers)
            {
                let message = serde_json::from_slice::<Value>(&resp_body).ok();
                let judged = match &message {
                    Some(m) => Box::pin(judge_tool_result(state, attachment_scope.as_ref(), m)).await,
                    // An answer that is not a JSON-RPC message cannot be
                    // judged: refused (fail closed).
                    None => ToolResultJudgement::Refused(
                        crate::services::policy_attachments::AttachmentRefusal::unavailable(),
                    ),
                };
                match judged {
                    ToolResultJudgement::Unchanged => {}
                    ToolResultJudgement::Transformed(m) => {
                        resp_body = bytes::Bytes::from(serde_json::to_vec(&m).unwrap_or_default());
                    }
                    ToolResultJudgement::Refused(r) => {
                        let duration = start.elapsed().as_secs_f64() * 1000.0;
                        let rpc_id = parsed_body.as_ref().and_then(|p| p.get("id")).cloned();
                        let rpc_body = attachment_refusal_body(&r, rpc_id.as_ref());
                        let rejection = serde_json::to_string(&rpc_body).unwrap_or_default();
                        let mut log = proxy_logger::build_proxy_log(
                            "mcp",
                            &auth_ctx,
                            method.as_str(),
                            path.unwrap_or("/"),
                            Some(&target_url),
                            Some(server_id),
                            r.status().as_u16(),
                            duration,
                            false,
                            Some(&r.message()),
                            &correlation_id,
                        );
                        log.user_agent = extract_user_agent(&headers);
                        log.resource_group_id = target_group.as_ref().map(|g| g.id.clone());
                        log.request_size_bytes = Some(body_bytes.len() as i32);
                        log.response_size_bytes = Some(rejection.len() as i32);
                        log.request_body_preview = Some(proxy_logger::body_preview(
                            &String::from_utf8_lossy(&body_bytes),
                        ));
                        log.response_body_preview = Some(proxy_logger::body_preview(&rejection));
                        log.mcp_method = mcp_inner_method.clone();
                        log.mcp_capability_name = current_tool_name.clone();
                        proxy_logger::apply_call_chain(
                            &mut log,
                            &call_chain,
                            &current_task_id_str,
                            trace_continuity,
                            trace_root_kind,
                        );
                        match &residency_decision {
                            Some(d) => proxy_logger::apply_residency_audit(&mut log, d),
                            None => proxy_logger::apply_residency_not_evaluated(
                                &mut log,
                                server_region_for_audit.as_deref(),
                            ),
                        }
                        r.apply_to_row(&mut log);
                        state
                            .background_writer
                            .write_proxy_log(state.db.clone(), log);
                        proxy_metrics::record_request(
                            "mcp",
                            method.as_str(),
                            r.status().as_u16(),
                            "n/a",
                        );
                        let mut response = (r.status(), Json(rpc_body)).into_response();
                        crate::services::refusal_envelope::attach_header(
                            &mut response,
                            &r.to_refusal(),
                        );
                        return response;
                    }
                }
            }

            // =========================================================================
            // Output-side guardrails (POLICY-13 — response redaction / blocking)
            //
            // The output guardrails judge every string of the answer's
            // `result` and `error` (content, structuredContent,
            // resources/read contents, prompts/get messages, embedded
            // resources; binary payloads aside), as a client reads it: a
            // BOM stripped, keys a reader could take two ways refused. An
            // answer they cannot read is refused when an output guardrail
            // applies, like the policy attachments above. On Block a
            // JSON-RPC error with `data.direction = "output"`; on Redacted
            // the redacted answer is what is relayed and logged.
            if is_mcp
                && (200..300).contains(&status)
                && !resp_body.is_empty()
                && !response_content_type_is_event_stream(&resp_headers)
            {
                // The answer as a client reads it, every string of it
                // (`mcp_answer`); one the guardrails cannot read is
                // refused, never relayed unjudged.
                if let Some((guarded, redacted_body)) = Box::pin(
                    crate::services::mcp_answer::guard_buffered(
                        &resp_body,
                        &guardrail_configs,
                        "mcp",
                        &state.http_client(crate::services::tenant_networks::Purpose::Guardrails),
                    ),
                )
                .await
                {
                    let outcome = match guarded {
                        crate::services::mcp_answer::Guarded::Block(v) => {
                            guardrails::CheckOutcome::Block(v)
                        }
                        crate::services::mcp_answer::Guarded::Relay { changed, warnings } => {
                            match redacted_body {
                                Some(body) if changed => {
                                    resp_body = bytes::Bytes::from(body);
                                    guardrails::CheckOutcome::Redacted {
                                        content: String::new(),
                                        warnings,
                                    }
                                }
                                _ if warnings.is_empty() => guardrails::CheckOutcome::Pass,
                                _ => guardrails::CheckOutcome::Warn { warnings },
                            }
                        }
                    };
                    match outcome {
                            guardrails::CheckOutcome::Block(violation) => {
                                let duration = start.elapsed().as_secs_f64() * 1000.0;
                                tracing::warn!(
                                    check = %violation.check,
                                    config = %violation.config_name,
                                    message = %violation.message,
                                    "Guardrail violation on MCP output — 403 returned"
                                );
                                proxy_metrics::record_guardrail_block("mcp", &violation.check);
                                proxy_metrics::record_request("mcp", method.as_str(), 403, "n/a");

                                let rpc_id = extract_rpc_id(&body_bytes);
                                let rpc_body =
                                    guardrail_violation_body(&violation, rpc_id.as_ref(), "output");
                                let rejection_body_str =
                                    serde_json::to_string(&rpc_body).unwrap_or_default();

                                let mut log = proxy_logger::build_proxy_log(
                                    "mcp",
                                    &auth_ctx,
                                    method.as_str(),
                                    path.unwrap_or("/"),
                                    Some(&target_url),
                                    Some(server_id),
                                    403,
                                    duration,
                                    false,
                                    Some(&format!(
                                        "Guardrail violation on output ({}): {}",
                                        violation.check, violation.message
                                    )),
                                    &correlation_id,
                                );
                                log.user_agent = extract_user_agent(&headers);
                                log.resource_group_id = target_group.as_ref().map(|g| g.id.clone());
                                log.request_size_bytes = Some(body_bytes.len() as i32);
                                log.response_size_bytes = Some(rejection_body_str.len() as i32);
                                let req_preview = String::from_utf8_lossy(&body_bytes);
                                log.request_body_preview =
                                    Some(proxy_logger::body_preview(&req_preview));
                                log.response_body_preview =
                                    Some(proxy_logger::body_preview(&rejection_body_str));
                                log.mcp_method = mcp_inner_method.clone();
                                log.mcp_capability_name = current_tool_name.clone();
                                if let Some(id) = rpc_id.as_ref() {
                                    log.mcp_request_id = Some(if id.is_string() {
                                        id.as_str().unwrap_or("").to_string()
                                    } else {
                                        id.to_string()
                                    });
                                }
                                proxy_logger::apply_call_chain(
                                    &mut log,
                                    &call_chain,
                                    &current_task_id_str,
                                    trace_continuity,
                                    trace_root_kind,
                                );
                                match &residency_decision {
                                    Some(d) => proxy_logger::apply_residency_audit(&mut log, d),
                                    None => proxy_logger::apply_residency_not_evaluated(
                                        &mut log,
                                        server_region_for_audit.as_deref(),
                                    ),
                                }
                                // MCP
                                // output-guardrail block. Same
                                // rationale as the twin input sites.
                                proxy_logger::apply_guardrail_violation(&mut log, &violation);
                                if violation.check == "pii" {
                                    proxy_logger::apply_pii_detected(&mut log);
                                }
                                Box::pin(complete_mcp_step(
                                    state,
                                    &mut dispatched,
                                    &server,
                                    called_tool(parsed_body.as_ref()),
                                    crate::services::run_history::Surface::Mcp,
                                    McpAnswer::Failed,
                                ))
                                .await;
                                crate::services::tool_pricing::apply_to_row(
                                    &mut log,
                                    price_columns,
                                );
                                dispatched.record.apply_to_row(&mut log);
                                UpstreamCredential::stamp(upstream_credential.as_ref(), &mut log);
                                state
                                    .background_writer
                                    .write_proxy_log(state.db.clone(), log);

                                return (StatusCode::FORBIDDEN, Json(rpc_body)).into_response();
                            }
                            guardrails::CheckOutcome::Redacted {
                                content: _,
                                warnings,
                            } => {
                                if warnings.iter().any(|w| w.check == "pii") {
                                    input_pii_detected = true;
                                }
                                for w in &warnings {
                                    tracing::warn!(target: "guardrails", check=%w.check, surface=%w.surface, direction="output", "{}", w.message);
                                }
                                // The redaction is already in `resp_body` (`mcp_answer::guard`).
                            }
                            guardrails::CheckOutcome::Warn { warnings } => {
                                if warnings.iter().any(|w| w.check == "pii") {
                                    input_pii_detected = true;
                                }
                                for w in &warnings {
                                    tracing::warn!(target: "guardrails", check=%w.check, surface=%w.surface, direction="output", "{}", w.message);
                                }
                            }
                            guardrails::CheckOutcome::Pass => {}
                        }
                }
            }

            // =================================================================
            // MRTR governance (SEP-2322).
            //
            // An `input_required` result is the upstream asking the USER
            // for something mid-call — the first time elicitation is a
            // plain response a gateway can govern. Two controls:
            //   (a) requestState size cap — opaque, replayable blobs
            //       through a governance proxy get a stated ceiling
            //       (BRUTOR_MCP_REQUEST_STATE_MAX_BYTES, default 64 KiB);
            //   (b) the mcp-output guardrails run over each elicitation
            //       message before it reaches a user: Block → JSON-RPC
            //       error; Redacted → messages rewritten in place.
            // Run as a separate pass from the content guardrail above —
            // MRTR responses are rare, and a distinct pass keeps the
            // redaction path-mapping trivial (message keys, not mixed
            // content slots).
            let mut mrtr_input_required = false;
            let mut task_handle_returned = false;
            if is_mcp
                && (200..300).contains(&status)
                && !resp_body.is_empty()
                && !response_content_type_is_event_stream(&resp_headers)
                && let Ok(mut resp_json) = serde_json::from_slice::<Value>(&resp_body) {
                    // Tasks extension: audit marker
                    // when a tools/call returns a task handle instead of
                    // a synchronous result; tasks/get / tasks/cancel
                    // themselves pass through and are logged normally.
                    task_handle_returned = resp_json.pointer("/result/task/taskId").is_some();
                    if resp_json
                        .pointer("/result/resultType")
                        .and_then(|v| v.as_str())
                        == Some(crate::constants::mcp_protocol::result_type::INPUT_REQUIRED)
                    {
                        mrtr_input_required = true;

                        // (a) requestState ceiling.
                        let state_len = resp_json
                            .pointer("/result/requestState")
                            .and_then(|v| v.as_str())
                            .map(|s| s.len())
                            .unwrap_or(0);
                        if state_len > state.config.mcp_request_state_max_bytes {
                            tracing::warn!(
                                mcp_server_id = %server_id,
                                request_state_bytes = state_len,
                                cap = state.config.mcp_request_state_max_bytes,
                                "MRTR requestState exceeds gateway ceiling — response rejected"
                            );
                            proxy_metrics::record_request("mcp", method.as_str(), 502, "mcp");
                            Box::pin(complete_mcp_step(
                                state,
                                &mut dispatched,
                                &server,
                                called_tool(parsed_body.as_ref()),
                                crate::services::run_history::Surface::Mcp,
                                McpAnswer::Failed,
                            ))
                            .await;
                            let rpc_id = extract_rpc_id(&body_bytes);
                            return (
                                StatusCode::BAD_GATEWAY,
                                Json(json!({
                                    "jsonrpc": "2.0",
                                    "id": rpc_id.unwrap_or(Value::Null),
                                    "error": {
                                        "code": -32000,
                                        "message": format!(
                                            "Upstream requestState ({state_len} bytes) exceeds the \
                                             gateway ceiling ({} bytes)",
                                            state.config.mcp_request_state_max_bytes
                                        )
                                    }
                                })),
                            )
                                .into_response();
                        }

                        // (b) guardrail the elicitation messages.
                        if !guardrail_configs.is_empty() {
                            let mut keys: Vec<String> = Vec::new();
                            let mut combined = String::new();
                            if let Some(reqs) = resp_json
                                .pointer("/result/inputRequests")
                                .and_then(|r| r.as_object())
                            {
                                for (key, req) in reqs {
                                    if let Some(msg) =
                                        req.pointer("/params/message").and_then(|m| m.as_str())
                                    {
                                        if !combined.is_empty() {
                                            combined.push('\n');
                                        }
                                        combined.push_str(msg);
                                        keys.push(key.clone());
                                    }
                                }
                            }
                            if !combined.is_empty() {
                                match Box::pin(guardrails::check_output(
                                    &combined,
                                    &guardrail_configs,
                                    "mcp",
                                    &state.http_client(crate::services::tenant_networks::Purpose::Guardrails),
                                ))
                                .await
                                {
                                    guardrails::CheckOutcome::Block(violation) => {
                                        tracing::warn!(
                                            check = %violation.check,
                                            config = %violation.config_name,
                                            "Guardrail violation on MRTR elicitation message — 403"
                                        );
                                        proxy_metrics::record_guardrail_block(
                                            "mcp",
                                            &violation.check,
                                        );
                                        Box::pin(complete_mcp_step(
                                            state,
                                            &mut dispatched,
                                            &server,
                                            called_tool(parsed_body.as_ref()),
                                            crate::services::run_history::Surface::Mcp,
                                            McpAnswer::Failed,
                                        ))
                                        .await;
                                        let rpc_id = extract_rpc_id(&body_bytes);
                                        let rpc_body = guardrail_violation_body(
                                            &violation,
                                            rpc_id.as_ref(),
                                            "output",
                                        );
                                        return (StatusCode::FORBIDDEN, Json(rpc_body))
                                            .into_response();
                                    }
                                    guardrails::CheckOutcome::Redacted {
                                        content: redacted,
                                        warnings,
                                    } => {
                                        if warnings.iter().any(|w| w.check == "pii") {
                                            input_pii_detected = true;
                                        }
                                        let parts: Vec<&str> = redacted.split('\n').collect();
                                        if parts.len() == keys.len() {
                                            if let Some(reqs) = resp_json
                                                .pointer_mut("/result/inputRequests")
                                                .and_then(|r| r.as_object_mut())
                                            {
                                                for (key, part) in keys.iter().zip(parts.iter()) {
                                                    if let Some(msg) =
                                                        reqs.get_mut(key).and_then(|r| {
                                                            r.pointer_mut("/params/message")
                                                        })
                                                    {
                                                        *msg = Value::String((*part).to_string());
                                                    }
                                                }
                                            }
                                            resp_body = bytes::Bytes::from(
                                                serde_json::to_vec(&resp_json).unwrap_or_default(),
                                            );
                                        }
                                    }
                                    guardrails::CheckOutcome::Warn { warnings } => {
                                        for w in &warnings {
                                            tracing::warn!(target: "guardrails", check=%w.check, direction="output", "MRTR elicitation: {}", w.message);
                                        }
                                    }
                                    guardrails::CheckOutcome::Pass => {}
                                }
                            }
                        }
                    }
                }

            // The step's outcome, before its reply (after the output
            // guardrails: a redacted result yields facts from the redacted
            // text).
            Box::pin(complete_mcp_step(
                state,
                &mut dispatched,
                &server,
                called_tool(parsed_body.as_ref()),
                crate::services::run_history::Surface::Mcp,
                McpAnswer::Body {
                    relayed: &resp_body,
                    result_frame: true,
                },
            ))
            .await;

            // Background logging
            let mut log = proxy_logger::build_proxy_log(
                "mcp",
                &auth_ctx,
                method.as_str(),
                path.unwrap_or("/"),
                Some(&target_url),
                Some(server_id),
                status,
                duration,
                (200..300).contains(&status),
                None,
                &correlation_id,
            );

            let ua = extract_user_agent(&headers);
            log.proxy_subtype = Some(resolve_proxy_subtype(&headers, is_mcp));
            crate::services::tool_pricing::apply_to_row(&mut log, price_columns);
            dispatched.record.apply_to_row(&mut log);
            log.user_agent = ua.clone();
            log.resource_group_id = target_group.as_ref().map(|g| g.id.clone());
            log.request_size_bytes = Some(body_bytes.len() as i32);
            log.response_size_bytes = Some(resp_body.len() as i32);
            log.request_headers = Some(proxy_logger::sanitize_headers(&headers));
            // Redacted as the request's are: an upstream's `Set-Cookie` is
            // its session.
            log.response_headers = Some(proxy_logger::sanitize_headers(&resp_headers));

            // Request/response body previews
            let req_preview = String::from_utf8_lossy(&body_bytes);
            log.request_body_preview = Some(body_preview(&req_preview));
            let resp_preview = String::from_utf8_lossy(&resp_body);
            log.response_body_preview = Some(body_preview(&resp_preview));

            // Extract MCP method, request ID, and capability name if JSON-RPC
            let mut log_mcp_method: Option<String> = None;
            let mut log_mcp_capability: Option<String> = None;
            if is_mcp
                && let Ok(parsed) = serde_json::from_slice::<Value>(&body_bytes) {
                    log_mcp_method = parsed
                        .get("method")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    log.mcp_method = log_mcp_method.clone();
                    log.mcp_request_id = parsed.get("id").map(|v| {
                        if v.is_string() {
                            v.as_str().unwrap().to_string()
                        } else {
                            v.to_string()
                        }
                    });
                    log_mcp_capability = parsed
                        .get("params")
                        .and_then(|p| p.get("name"))
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    log.mcp_capability_name = log_mcp_capability.clone();
                }

            // Detect a GET that came back without an
            // `text/event-stream` content type — i.e. the upstream
            // doesn't speak the optional MCP SSE listener channel
            // (AWS Knowledge MCP returns the GitHub README HTML on
            // GET, for example). Mark the server in the negative
            // cache so subsequent SSE-listen GETs short-circuit at
            // the gate, and rewrite this response to 405 so the
            // calling SDK stops reconnecting (405 is the
            // documented "stop reopening the listener" signal).
            //
            // Only fires for GETs that *did* advertise
            // `Accept: text/event-stream` — pure browser tabs are
            // already rejected at the early gate before we ever
            // forward upstream, so they don't reach this branch.
            let upstream_was_not_event_stream = method == axum::http::Method::GET
                && accept_includes_event_stream(&headers)
                && !response_content_type_is_event_stream(&resp_headers);
            if upstream_was_not_event_stream {
                state
                    .non_sse_mcp_servers
                    .insert(server.id.clone(), std::time::Instant::now());

                // Persist the determination so other replicas
                // (and restarts of this one) short-circuit at
                // the gate without paying the probe round-trip
                // again. Best-effort — the in-memory cache
                // above is enough to break the loop within this
                // replica even if the UPDATE fails.
                let db = state.db.clone();
                let server_id_for_update = server.id.clone();
                crate::services::audit_admission::spawn_in_call(async move {
                    if let Err(e) =
                        sqlx::query("UPDATE mcp_servers SET wants_listener = false WHERE id = $1")
                            .bind(&server_id_for_update)
                            .execute(&db)
                            .await
                    {
                        tracing::warn!(
                            mcp_server_id = %server_id_for_update,
                            error = %e,
                            "Failed to persist wants_listener=false (in-memory cache still active)"
                        );
                    }
                });

                tracing::info!(
                    server_id = %server.id,
                    server_name = %server.name,
                    upstream_status = status,
                    "MCP server does not speak SSE listener; cached as non-SSE for {}s and persisted to DB",
                    NON_SSE_CACHE_TTL.as_secs()
                );

                // Write one proxy_log row tagged so admins can see
                // the probe in the audit UI; skip proxy_metric and
                // usage_log so the headline counts stay clean.
                log.proxy_subtype =
                    Some(crate::constants::proxy_subtype::NON_SSE_PROBE.to_string());
                proxy_logger::apply_call_chain(
                    &mut log,
                    &call_chain,
                    &current_task_id_str,
                    trace_continuity,
                    trace_root_kind,
                );
                match &residency_decision {
                    Some(d) => proxy_logger::apply_residency_audit(&mut log, d),
                    None => proxy_logger::apply_residency_not_evaluated(
                        &mut log,
                        server_region_for_audit.as_deref(),
                    ),
                }
                UpstreamCredential::stamp(upstream_credential.as_ref(), &mut log);
                state
                    .background_writer
                    .write_proxy_log(state.db.clone(), log);

                proxy_metrics::record_request("mcp", method.as_str(), 405, "mcp_non_sse_probe");
                proxy_metrics::record_latency(
                    "mcp",
                    method.as_str(),
                    "mcp_non_sse_probe",
                    duration / 1000.0,
                );

                return error_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "Upstream MCP server does not support the SSE listener channel. Use POST for JSON-RPC requests.",
                );
            }

            proxy_logger::apply_call_chain(
                &mut log,
                &call_chain,
                &current_task_id_str,
                trace_continuity,
                trace_root_kind,
            );
            match &residency_decision {
                Some(d) => proxy_logger::apply_residency_audit(&mut log, d),
                None => proxy_logger::apply_residency_not_evaluated(
                    &mut log,
                    server_region_for_audit.as_deref(),
                ),
            }
            // Input/output guardrail
            // redacted/warned on a PII category but didn't block;
            // stamp the success row so HIPAA PHI / GDPR PII fire.
            if input_pii_detected {
                proxy_logger::apply_pii_detected(&mut log);
            }
            UpstreamCredential::stamp(upstream_credential.as_ref(), &mut log);
            state
                .background_writer
                .write_proxy_log(state.db.clone(), log);

            let mcp_metric_data = serde_json::json!({
                "method": log_mcp_method,
                "server_name": server.name,
                "tool_name": log_mcp_capability,
                // MRTR audit marker: this response
                // asked the user for input mid-call (SEP-2322).
                "mrtr_input_required": mrtr_input_required,
                // Tasks extension: the call returned
                // a task handle (long-running work, driven by tasks/get).
                "task_handle_returned": task_handle_returned,
            });
            let req_hdr_count = headers.len() as i32;
            let resp_hdr_count = resp_headers.len() as i32;
            let metric = proxy_logger::build_proxy_metric(
                "mcp",
                &auth_ctx,
                method.as_str(),
                path.unwrap_or("/"),
                "mcp_proxy",
                Some(server_id),
                status,
                duration,
                (200..300).contains(&status),
                &correlation_id,
                Some(body_bytes.len() as i32),
                Some(resp_body.len() as i32),
                Some(req_hdr_count),
                Some(resp_hdr_count),
                ua.as_deref(),
                None,
                Some(mcp_metric_data),
            );
            state
                .background_writer
                .write_proxy_metric(state.db.clone(), metric);

            // Prometheus metrics
            proxy_metrics::record_request("mcp", method.as_str(), status, "mcp");
            proxy_metrics::record_latency("mcp", method.as_str(), "mcp", duration / 1000.0);

            // Background: usage log
            if (200..300).contains(&status) {
                // Use the actual capability name (e.g. "search_crm_objects") for tool calls,
                // falling back to the JSON-RPC method (e.g. "tools/call") for non-tool requests.
                let mcp_tool = log_mcp_capability.as_deref().or(log_mcp_method.as_deref());
                usage::write_mcp_usage_log(
                    &state.background_writer,
                    state.db.clone(),
                    &tenant_id,
                    &auth_ctx,
                    target_group.as_ref(),
                    &server.id,
                    &server.name,
                    mcp_tool,
                    &target_url,
                    method.as_str(),
                    &correlation_id,
                    status,
                    duration,
                    Some(body_bytes.len() as i32),
                    Some(resp_body.len() as i32),
                    price_columns.tool_cost_usd,
                );
                if let Some(ref g) = target_group {
                    usage::spawn_alert_evaluation(
                        state.db.clone(),
                        tenant_id.clone(),
                        g.clone(),
                        "mcp".into(),
                        Some(correlation_id.clone()),
                    );
                }
            }

            // Build response
            let axum_status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut response = axum::response::Response::builder().status(axum_status);

            // The upstream's answer headers by allow-list: never a cookie or
            // other state of the gateway's origin, a content type the route
            // serves, `nosniff` and a sandboxing CSP.
            let relayed = crate::services::proxy_headers::relay_response_headers(
                if is_mcp {
                    crate::services::proxy_headers::Surface::Mcp
                } else {
                    crate::services::proxy_headers::Surface::HttpApi
                },
                &resp_headers,
            );
            if let Some(h) = response.headers_mut() {
                h.extend(relayed);
            }

            response =
                response.header(crate::constants::headers::X_CORRELATION_ID, &correlation_id);
            response = response.header(
                crate::constants::headers::X_AUTH_TYPE,
                auth_ctx.auth_type.to_string(),
            );
            response = response.header(
                crate::constants::headers::X_REQUEST_TYPE,
                if is_mcp { "mcp" } else { "http" },
            );

            response.body(Body::from(resp_body)).unwrap()
        }
        Err(e) => {
            // This path is only reached if retry returned Ok() but somehow we got
            // an Err here — should not happen with the retry integration above,
            // but kept for safety.
            tracing::debug!(
                error = %e,
                target_url = %target_url,
                is_timeout = e.is_timeout(),
                is_connect = e.is_connect(),
                "MCP upstream request failed (post-retry)"
            );
            state.mcp_health.record_failure(
                state.db.clone(),
                &tenant_id,
                server_id,
                &e.to_string(),
            );
            let price_columns = call_charge
                .answered(crate::services::tool_pricing::Answer::Error)
                .await;
            Box::pin(complete_mcp_step(
                state,
                &mut dispatched,
                &server,
                called_tool(parsed_body.as_ref()),
                crate::services::run_history::Surface::Mcp,
                McpAnswer::Failed,
            ))
            .await;

            let mut log = proxy_logger::build_proxy_log(
                "mcp",
                &auth_ctx,
                method.as_str(),
                path.unwrap_or("/"),
                Some(&target_url),
                Some(server_id),
                502,
                duration,
                false,
                Some(&e.to_string()),
                &correlation_id,
            );
            log.user_agent = extract_user_agent(&headers);
            log.resource_group_id = target_group.as_ref().map(|g| g.id.clone());
            log.request_size_bytes = Some(body_bytes.len() as i32);
            let req_preview = String::from_utf8_lossy(&body_bytes);
            log.request_body_preview = Some(body_preview(&req_preview));
            crate::services::tool_pricing::apply_to_row(&mut log, price_columns);
            dispatched.record.apply_to_row(&mut log);
            proxy_logger::apply_call_chain(
                &mut log,
                &call_chain,
                &current_task_id_str,
                trace_continuity,
                trace_root_kind,
            );
            match &residency_decision {
                Some(d) => proxy_logger::apply_residency_audit(&mut log, d),
                None => proxy_logger::apply_residency_not_evaluated(
                    &mut log,
                    server_region_for_audit.as_deref(),
                ),
            }
            UpstreamCredential::stamp(upstream_credential.as_ref(), &mut log);
            state
                .background_writer
                .write_proxy_log(state.db.clone(), log);

            let err_status = if e.is_timeout() { 504u16 } else { 502 };
            proxy_metrics::record_request("mcp", method.as_str(), err_status, "mcp");
            proxy_metrics::record_latency("mcp", method.as_str(), "mcp", duration / 1000.0);

            if e.is_timeout() {
                error_response(StatusCode::GATEWAY_TIMEOUT, "MCP server timeout")
            } else if e.is_connect() {
                error_response(StatusCode::BAD_GATEWAY, "Cannot connect to MCP server")
            } else {
                error_response(StatusCode::BAD_GATEWAY, &e.to_string())
            }
        }
    }
    })
    .await
    }
    .await;
    crate::services::run_policy::stamp_warning(
        response.headers_mut(),
        run_policy_warning.as_deref(),
    );
    Box::pin(crate::services::run_identity::stamp(
        &state,
        response.headers_mut(),
        &run,
        acting_group_id.as_deref(),
    ))
    .await;
    response
}

/// Handle a request to a system-managed virtual MCP server.
///
/// Reads the request body, delegates to `system_server::handle_request()`,
/// then writes proxy logs/metrics/usage and returns the response.
#[allow(clippy::too_many_arguments)]
async fn handle_system_server(
    state: &SharedState,
    method: &Method,
    headers: &HeaderMap,
    auth_ctx: &crate::models::auth::AuthContext,
    server: &McpServer,
    tenant_id: &str,
    target_group: Option<&crate::models::db::ResourceGroup>,
    body: Body,
    server_id: &str,
    path: Option<&str>,
    correlation_id: &str,
    enforcement: &crate::models::proxy::UsageEnforcementResult,
    start: Instant,
    // The run the route resolved: every row of the system tool lands on it.
    // A `skills__run_script` retry that carries its approval tokens in the
    // tool's argument joins the held call's run here, as a retry carrying
    // them in headers does at resolution.
    run_resolved: &mut crate::services::run_identity::RunResolution,
    trace_root_kind: Option<&'static str>,
    residency_decision: &Option<crate::services::residency::ResidencyDecision>,
    server_region_for_audit: &Option<String>,
    // The request's admission holds: committed when the system tool runs,
    // given back (Drop) if anything before it refuses.
    mut mcp_holds: Vec<crate::services::cache::usage_state::HoldGuard>,
    // The call's limit documents and execution limits (read once by the
    // route).
    mcp_limit_sources: &crate::services::mcp_limits::McpLimitSources,
    exec_limits: &crate::services::mcp_limits::McpExecLimits,
) -> Response {
    // The tool call's declared price (Brutor's own tools are free),
    // admitted with its run step and recorded on its row.
    let mut sys_charge = crate::services::run_controls::StepCharge::none();
    // The dispatched tool's event and record (the action gate's): the
    // record goes on its row, the event is completed with its outcome.
    let mut sys_dispatched = crate::services::action_gate::Dispatched::default();
    // The request body, under the same ceiling as external proxying.
    let body_limit = exec_limits.request_body_limit();
    let body_bytes = match axum::body::to_bytes(body, body_limit).await {
        Ok(b) => b,
        Err(_) => {
            return refuse_request_payload(
                McpRowCtx {
                    record: None,
                    price: Default::default(),
                    state,
                    auth_ctx,
                    headers,
                    method: method.as_str(),
                    target_url: &build_target_url(server, path),
                    server_id,
                    group_id: target_group.map(|g| g.id.clone()),
                    correlation_id,
                    start,
                    call_chain: &run_resolved.chain,
                    current_task_id_str: &run_resolved.current_task_id.to_string(),
                    trace_continuity: run_resolved.trace_continuity,
                    trace_root_kind,
                },
                body_limit,
            );
        }
    };

    // The same one reading as the proxy path: a batch, a repeated
    // key or text that is not one JSON value is refused, so that one rule
    // holds on every MCP surface. `parsed_rpc` is that reading, and the only
    // one: the guardrail input, the run controls, the rate limits, the
    // argument policy, the approval hold and the system server itself all
    // read it, never the bytes again (`tests/mcp_one_reading_guard.rs`).
    // The bytes are kept for sizes and audit previews.
    let (body_bytes, parsed_rpc): (axum::body::Bytes, Option<Value>) =
        match crate::services::jsonrpc_body::read(&body_bytes) {
            crate::services::jsonrpc_body::RpcBody::Message { value, bytes } => {
                (body_bytes.slice_ref(bytes), Some(value))
            }
            crate::services::jsonrpc_body::RpcBody::Batch => return batch_refused(),
            crate::services::jsonrpc_body::RpcBody::Unreadable(reason) => {
                return unreadable_refused(reason);
            }
            crate::services::jsonrpc_body::RpcBody::Invalid(reason) => {
                return invalid_refused(reason);
            }
            crate::services::jsonrpc_body::RpcBody::Other(value) => (body_bytes, value),
        };

    // The request's approvals: its `X-Approval-Token` headers and, for
    // `skills__run_script`, the tool's `approval_token` argument. One object,
    // read once, for the run a retry joins, the tool's gate here and the
    // skill's gates behind it (`agent_approval::RequestApprovals`).
    let run_script_arguments = parsed_rpc
        .as_ref()
        .filter(|p| p.get("method").and_then(|m| m.as_str()) == Some("tools/call"))
        .and_then(|p| p.get("params"))
        .filter(|p| {
            p.get("name")
                .and_then(|n| n.as_str())
                .is_some_and(system_server::is_run_script)
        })
        .and_then(|p| p.get("arguments"));
    let argument_tokens = run_script_arguments.and_then(system_server::run_script_tokens);
    let approvals = std::sync::Arc::new(
        agent_approval::RequestApprovals::from_headers(headers).with(argument_tokens),
    );
    // A retry of a held `skills__run_script` that carries its tokens in the
    // tool's argument and names no run joins the held call's run (one that
    // carries them in headers joined it at resolution).
    if argument_tokens.is_some() {
        Box::pin(crate::services::run_identity::resume_held_run_with(
            state,
            auth_ctx,
            tenant_id,
            approvals.tokens(),
            run_resolved,
        ))
        .await;
    }
    let run: &crate::services::run_identity::RunResolution = run_resolved;
    let call_chain = &run.chain;
    let current_task_id_str = &run.current_task_id.to_string();
    let trace_continuity = run.trace_continuity;
    let rpc_id: Option<Value> = parsed_rpc.as_ref().and_then(|v| v.get("id").cloned());

    // Guardrails — check MCP input (same as external path)
    // Boxed: this stage's temporaries live in its own frame.
    let guardrail_configs = match Box::pin(async {
    std::ops::ControlFlow::Continue(match state
        .guardrails_cache
        .get_configs(
            tenant_id,
            auth_ctx.guardrail_user_id().as_deref(),
            auth_ctx.guardrail_group_id(),
            &state.db,
        )
        .await
    {
        Ok(c) => c,
        // Fail closed — see `configs_unavailable`.
        Err(e) => {
            tracing::error!(error = %e, "guardrail configs unavailable; refusing the system-server call");
            return std::ops::ControlFlow::Break(refuse_unchecked_mcp(
                McpRowCtx {
                    record: None,
                    price: Default::default(),
                    state,
                    auth_ctx,
                    headers,
                    method: method.as_str(),
                    target_url: &build_target_url(server, path),
                    server_id,
                    group_id: target_group.map(|g| g.id.clone()),
                    correlation_id,
                    start,
                    call_chain,
                    current_task_id_str,
                    trace_continuity,
                    trace_root_kind,
                },
                "guardrails_unavailable: refusing to proxy a call we cannot check",
            ));
        }
    })
    })
    .await
    {
        std::ops::ControlFlow::Break(early) => return early,
        std::ops::ControlFlow::Continue(v) => v,
    };

    // PII detected on a PASSED
    // (warn/redact) system-server request; stamped on the success
    // row below. Mirrors the external-MCP path.
    let mut input_pii_detected = false;
    // The `mcp-rate` hold when it carries concurrency slots: held until the
    // tool has run.
    let mut slot_hold: Option<crate::services::cache::usage_state::HoldGuard> = None;

    // Boxed: this stage's temporaries live in its own frame. Its value: the
    // call with the input guardrails' redaction written into its `params`,
    // when one redacted it.
    let redacted_rpc: Option<Value> = match Box::pin(async {
    let mut redacted: Option<Value> = None;
    if !guardrail_configs.is_empty() && !body_bytes.is_empty() {
        let input_text = parsed_rpc
            .as_ref()
            .and_then(|parsed| {
                parsed.get("params").map(|p| {
                    if let Some(s) = p.as_str() {
                        s.to_string()
                    } else {
                        p.to_string()
                    }
                })
            })
            .unwrap_or_default();

        if !input_text.is_empty() {
            let outcome = Box::pin(guardrails::check_input(
                &input_text,
                &guardrail_configs,
                "mcp",
                &state.http_client(crate::services::tenant_networks::Purpose::Guardrails),
            ))
            .await;
            // The scanned text is `params` (a string, or its JSON text), so a
            // redaction is written back as the redacted string, or as the
            // redacted JSON text read back as one JSON value. One that does
            // not read back (a redacted number is no longer JSON) is refused
            // as a block: the original is never dispatched in its place.
            let outcome = match outcome {
                guardrails::CheckOutcome::Redacted { content, warnings } => {
                    let params = parsed_rpc.as_ref().and_then(|p| p.get("params"));
                    let written = match params {
                        Some(Value::String(_)) => Some(Value::String(content.clone())),
                        Some(_) => serde_json::from_str::<Value>(&content).ok(),
                        None => None,
                    };
                    match (written, parsed_rpc.as_ref()) {
                        (Some(written), Some(rpc)) => {
                            let mut rpc = rpc.clone();
                            rpc["params"] = written;
                            redacted = Some(rpc);
                            guardrails::CheckOutcome::Redacted { content, warnings }
                        }
                        _ => guardrails::CheckOutcome::Block(guardrails::write_back::unwritable(
                            &warnings, "mcp",
                        )),
                    }
                }
                other => other,
            };
            match outcome {
                guardrails::CheckOutcome::Block(violation) => {
                    let duration = start.elapsed().as_secs_f64() * 1000.0;
                    tracing::warn!(
                        check = %violation.check,
                        config = %violation.config_name,
                        message = %violation.message,
                        "Guardrail violation — 403 returned"
                    );
                    proxy_metrics::record_guardrail_block("mcp", &violation.check);
                    proxy_metrics::record_request("mcp", "POST", 403, "n/a");

                    // Same JSON-RPC envelope + full audit-row
                    // population as the external MCP path above. The
                    // system-server route is also JSON-RPC so the
                    // spec rules are identical; the body capture
                    // matters even more for these calls since the
                    // system server hosts internal tools the
                    // operator has chosen to expose.
                    let inner_method = parsed_rpc
                        .as_ref()
                        .and_then(|p| p.get("method"))
                        .and_then(|m| m.as_str())
                        .map(String::from);
                    let inner_tool = parsed_rpc
                        .as_ref()
                        .and_then(|p| p.get("params"))
                        .and_then(|p| p.get("name"))
                        .and_then(|n| n.as_str())
                        .map(String::from);
                    let rpc_body = guardrail_violation_body(&violation, rpc_id.as_ref(), "input");
                    let rejection_body_str = serde_json::to_string(&rpc_body).unwrap_or_default();

                    // Same target_url / server_id / sizes population
                    // as the external MCP block above — the system-
                    // server path also has all of these in scope, no
                    // reason to leave the audit row half-empty.
                    let sys_target_url = build_target_url(server, path);
                    let mut log = proxy_logger::build_proxy_log(
                        "mcp",
                        auth_ctx,
                        "POST",
                        "mcp-system-server",
                        Some(&sys_target_url),
                        Some(server_id),
                        403,
                        duration,
                        false,
                        Some(&format!(
                            "Guardrail violation ({}): {}",
                            violation.check, violation.message
                        )),
                        correlation_id,
                    );
                    log.user_agent = extract_user_agent(headers);
                    log.resource_group_id = target_group.map(|g| g.id.clone());
                    let req_preview = String::from_utf8_lossy(&body_bytes);
                    log.request_body_preview = Some(proxy_logger::body_preview(&req_preview));
                    log.response_body_preview =
                        Some(proxy_logger::body_preview(&rejection_body_str));
                    log.request_size_bytes = Some(body_bytes.len() as i32);
                    log.response_size_bytes = Some(rejection_body_str.len() as i32);
                    log.mcp_method = inner_method;
                    log.mcp_capability_name = inner_tool;
                    if let Some(id) = rpc_id.as_ref() {
                        log.mcp_request_id = Some(if id.is_string() {
                            id.as_str().unwrap_or("").to_string()
                        } else {
                            id.to_string()
                        });
                    }
                    proxy_logger::apply_call_chain(
                        &mut log,
                        call_chain,
                        current_task_id_str,
                        trace_continuity,
                        trace_root_kind,
                    );
                    match &residency_decision {
                        Some(d) => proxy_logger::apply_residency_audit(&mut log, d),
                        None => proxy_logger::apply_residency_not_evaluated(
                            &mut log,
                            server_region_for_audit.as_deref(),
                        ),
                    }
                    // MCP guardrail
                    // block. SOC 2 CC7.2 + (when PII) HIPAA/GDPR.
                    proxy_logger::apply_guardrail_violation(&mut log, &violation);
                    if violation.check == "pii" {
                        proxy_logger::apply_pii_detected(&mut log);
                    }
                    state
                        .background_writer
                        .write_proxy_log(state.db.clone(), log);

                    return std::ops::ControlFlow::Break((StatusCode::FORBIDDEN, Json(rpc_body)).into_response());
                }
                guardrails::CheckOutcome::Redacted {
                    content: _,
                    warnings,
                }
                | guardrails::CheckOutcome::Warn { warnings } => {
                    if warnings.iter().any(|w| w.check == "pii") {
                        input_pii_detected = true;
                    }
                    for w in &warnings {
                        tracing::warn!(target: "guardrails", check=%w.check, surface=%w.surface, "{}", w.message);
                    }
                }
                guardrails::CheckOutcome::Pass => {}
            }
        }
    }
    std::ops::ControlFlow::Continue(redacted)
    })
    .await
    {
        std::ops::ControlFlow::Break(early) => return early,
        std::ops::ControlFlow::Continue(redacted) => redacted,
    };
    // Every later stage (rate limits, argument policy, approval hold, the
    // system server itself) reads the call as the input guardrails left it.
    let parsed_rpc = redacted_rpc.or(parsed_rpc);
    let run_script_arguments = parsed_rpc
        .as_ref()
        .filter(|p| p.get("method").and_then(|m| m.as_str()) == Some("tools/call"))
        .and_then(|p| p.get("params"))
        .filter(|p| {
            p.get("name")
                .and_then(|n| n.as_str())
                .is_some_and(system_server::is_run_script)
        })
        .and_then(|p| p.get("arguments"));

    // Operator governance of the system server's TOOLS (the four
    // `skills__*` verbs, the `search__*` tools, …). The normal MCP per-tool
    // governance — per-tool rate limits + the `McpInput` argument policy — lives
    // on the external path AFTER the `is_system_server` early return, so it
    // never reached system-server tools. Wire the same two checks here, keyed on
    // the inner tool name (`params.name`), so an operator can rate-limit or
    // attach an argument policy to e.g. `skills__run_script` as a real MCP tool.
    // Skill-level governance (per-skill guardrails/quota/approval) still runs
    // inside the L3 handlers; this is the additional verb-level layer.
    //
    // The call as a policy attachment transformed it, when one did.
    let mut forwarded_rpc: Option<Value> = None;
    // The tool call the policy attachments judge the result of.
    let mut attachment_scope: Option<crate::services::policy_attachments::StepScope> = None;
    // Boxed: this stage's temporaries live in its own frame.
    if let std::ops::ControlFlow::Break(early) = Box::pin(async {
    {
        let inner_method = parsed_rpc
            .as_ref()
            .and_then(|p| p.get("method"))
            .and_then(|m| m.as_str());
        if inner_method == Some("tools/call") {
            let inner_tool = parsed_rpc
                .as_ref()
                .and_then(|p| p.get("params"))
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
                .map(String::from);

            let inner_args = parsed_rpc
                .as_ref()
                .and_then(|p| p.get("params"))
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or(Value::Null);

            // The per-tool rate limits (token bucket / fixed-window quota /
            // cooldown) and the concurrency allowances, same as the external
            // path, under a hold: before the gate, as on the proxy path.
            if let (Some(tool), Some(group)) = (inner_tool.as_deref(), target_group) {
                let mut rate_hold = crate::services::limits::PendingHold::of(
                    crate::services::limits::HoldId::new(tenant_id, "mcp-rate"),
                );
                let slots = exec_limits.slot_dims(
                    &group.tenant_id,
                    &group.id,
                    server_id,
                    &crate::services::mcp_limits::principal_key(auth_ctx),
                );
                let carries_slots = !slots.is_empty();
                let block = Box::pin(usage::admit_mcp_rate_limits(
                    &state.usage_state,
                    group,
                    server_id,
                    tool,
                    mcp_limit_sources,
                    slots,
                    Some(&mut rate_hold),
                ))
                .await;
                let held = rate_hold.held().map(|h| state.usage_state.adopt_hold(h));
                if carries_slots {
                    slot_hold = held;
                } else {
                    mcp_holds.extend(held);
                }
                if let Some(block) = block {
                    let duration = start.elapsed().as_secs_f64() * 1000.0;
                    tracing::warn!(
                        server_id,
                        tool,
                        scope = block.scope,
                        "System-server tool rate limit exceeded — 429 returned"
                    );
                    let status = crate::services::limits::refusal_status(Some(block.limit_type));
                    proxy_metrics::record_request("mcp", "POST", status.as_u16(), "n/a");
                    let rpc_body = system_tool_rate_limit_body(&block, rpc_id.as_ref());
                    let body_str = serde_json::to_string(&rpc_body).unwrap_or_default();
                    let sys_target_url = build_target_url(server, path);
                    let mut log = proxy_logger::build_proxy_log(
                        "mcp",
                        auth_ctx,
                        "POST",
                        "mcp-system-server",
                        Some(&sys_target_url),
                        Some(server_id),
                        status.as_u16(),
                        duration,
                        false,
                        Some(&block.message),
                        correlation_id,
                    );
                    log.user_agent = extract_user_agent(headers);
                    log.resource_group_id = Some(group.id.clone());
                    log.proxy_subtype = Some(format!("rate_limit_{}", block.scope));
                    log.mcp_method = Some("tools/call".to_string());
                    log.mcp_capability_name = Some(tool.to_string());
                    log.response_body_preview = Some(proxy_logger::body_preview(&body_str));
                    proxy_logger::apply_call_chain(
                        &mut log,
                        call_chain,
                        current_task_id_str,
                        trace_continuity,
                        trace_root_kind,
                    );
                    state
                        .background_writer
                        .write_proxy_log(state.db.clone(), log);
                    return std::ops::ControlFlow::Break((status, Json(rpc_body)).into_response());
                }
            }

            // The action gate (`services::action_gate`): the run step, the
            // argument policy and the data scope, in the order every surface
            // takes, for EVERY tool of EVERY system server, keyed on the
            // inner tool name (`params.name`) as on the proxy path. Skill-level
            // governance (per-skill guardrails, quota, approval) still runs in
            // the skill's own gates behind `skills__run_script`; this is the
            // verb-level layer.
            //
            // The tool call is one action of the run, whatever the tool does
            // (a script it runs is part of it). Its unit is held with the
            // request's other holds: kept when the tool is run, given back if a
            // later step refuses or holds the call.
            {
                use crate::services::action_gate::{
                    self, Access, ApprovalRefusal, ArgumentAsk, GateInput, GateOutcome,
                    GateRefusal, GateSurface, GrantAsk, GrantRefusal, HoldSpec, Judged, Pass,
                    ScopeAsk,
                };
                let scope = run.run_scope(None);
                let tool_name = inner_tool.as_deref().unwrap_or_default();
                let action = crate::services::run_budget::canonical_action(
                    crate::services::run_budget::BookingSurface::System,
                    tool_name,
                    None,
                );
                // The run's data scope declaration, captured on every call.
                let scope_tenant = target_group.map_or(tenant_id, |g| g.tenant_id.as_str());
                let conflicts = Box::pin(crate::services::data_scope::capture(
                    &state.db,
                    scope_tenant,
                    &call_chain.root_task_id.to_string(),
                    headers
                        .get(crate::services::data_scope::SCOPE_HEADER)
                        .and_then(|v| v.to_str().ok()),
                ))
                .await;
                let scope_arguments = [&inner_args];
                // What the call asks to do: its arguments (a script run's
                // without its token argument). A script run passes the skill's
                // own gates after this one; they are named here so a hold of
                // both is raised in one answer.
                let content = parsed_rpc
                    .as_ref()
                    .and_then(|p| p.get("params"))
                    .and_then(|p| p.get("arguments"))
                    .map(|a| match run_script_arguments {
                        Some(_) => system_server::run_script_content(a),
                        None => std::borrow::Cow::Borrowed(a),
                    });
                let skill_caller = system_server::with_tenant(auth_ctx, server);
                let skill_run = run.run_scope(trace_root_kind);
                let skill_request = run_script_arguments
                    .map(|a| system_server::run_script_request(a, correlation_id, &approvals));
                let skill_gates = skill_request.as_ref().map(|request| {
                    crate::services::skill_orchestrator::SkillGates {
                        state,
                        auth: &skill_caller,
                        request,
                        correlation_id,
                        run: &skill_run,
                    }
                });
                let governed = inner_tool.as_deref().zip(target_group);
                // The data scope knows a system tool as any MCP tool, by its
                // server and its name.
                let data_scope_name = inner_tool
                    .as_deref()
                    .map(|tool| crate::services::data_scope::mcp_name(&server.id, tool));
                // A system tool is an MCP tool: its risk is the one its seeded
                // definition declares (the server's stored capabilities, as on
                // the proxy path), and an agent calls it only under an
                // `mcp_tool` grant whose target matches its name. A call that
                // names no tool is asked for the empty name, which no grant
                // serves.
                let tool_risk = crate::services::mcp_listing::capability_risk(
                    &state.db,
                    tenant_id,
                    &server.id,
                    server.capabilities.as_ref(),
                    "tool",
                    tool_name,
                )
                .await;
                // The skill activation the call presents: a skill verb's
                // `activation` argument, `_meta`, or the header.
                let presented = crate::services::skill_activation::presented(
                    Some(&inner_args),
                    parsed_rpc
                        .as_ref()
                        .and_then(|p| p.get("params"))
                        .and_then(|p| p.get("_meta")),
                    Some(headers),
                );
                let outcome = match Judged::of(auth_ctx) {
                    Err(e) => GateOutcome::not_judged(e),
                    Ok(auth) => {
                        Box::pin(action_gate::decide(GateInput {
                            state,
                            auth,
                            activation: &presented,
                            run: Some(&scope),
                            step: Some(crate::services::run_controls::StepKind::Action),
                            tenant_id,
                            group_id: target_group.map(|g| g.id.as_str()),
                            surface: GateSurface::System,
                            // Brutor's own tools are declared free by the platform.
                            price: crate::services::tool_pricing::StepPrice::Priced {
                                kind: crate::services::tool_pricing::PriceKind::Tool,
                                price: crate::services::tool_pricing::Price::FREE,
                                item: inner_tool.as_deref().unwrap_or_default(),
                            },
                            action: &action,
                            action_name: &action,
                            // Judged by the data scope under the tool's
                            // server-qualified MCP name, as on the proxy path.
                            data_scope_name: data_scope_name.as_deref(),
                            policy_args: Some(&inner_args),
                            delegates: false,
                            call_kind: crate::services::autonomy::classify(
                                crate::services::mcp_listing::MCP_ACTION,
                                tool_risk.classes(),
                            ),
                            // The agent's `mcp_tool` grants (default deny), or
                            // the autonomy of the AI System a caller that is no
                            // agent calls in. A system server has no capability
                            // filter of its own; what runs behind a tool (a
                            // skill) also passes its own gates.
                            grant: Some(GrantAsk {
                                action_type: crate::services::mcp_listing::MCP_ACTION,
                                target: tool_name,
                                server_id: Some(&server.id),
                                tool_risk: &tool_risk,
                                autonomy_group: crate::services::mcp_listing::autonomy_group(
                                    auth_ctx,
                                    target_group,
                                ),
                            }),
                            access: Access::None,
                            attachment: Some(crate::services::policy_attachments::AttachmentAsk {
                                point: crate::services::policy_attachments::AttachmentPoint::PreToolCall,
                                arguments: Some(&inner_args),
                                messages: None,
                                model: None,
                                can_transform: true,
                            }),
                            argument: governed.map(|(tool, group)| ArgumentAsk {
                                surface:
                                    crate::services::argument_policy::policy::Surface::McpInput,
                                group_id: &group.id,
                                target: tool,
                                server_id: Some(&server.id),
                                arguments: crate::services::argument_policy::Arguments::Whole(
                                    &inner_args,
                                ),
                            }),
                            scope: governed.map(|(_, group)| ScopeAsk {
                                group_id: &group.id,
                                arguments: &scope_arguments,
                                conflicts: &conflicts,
                            }),
                            approvals: &approvals,
                            hold: HoldSpec {
                                scope_ref: &server.name,
                                capability_type: "tool",
                                capability_name: tool_name,
                                groups: target_group.map(std::slice::from_ref).unwrap_or_default(),
                                call_arguments: content.as_deref(),
                                binding: None,
                                subject: None,
                                run: run.run_scope(trace_root_kind),
                                downstream: skill_gates
                                    .as_ref()
                                    .map(|g| g as &dyn agent_approval::Downstream),
                            },
                            extension_hold: None,
                            extension_refusal: None,
                            pass: Pass::Execute,
                            correlation_id,
                            provenance: crate::services::run_history::Provenance::GatewayObserved,
                            effect: action_gate::GateEffect::Enforce,
                        }))
                        .await
                    }
                };
                let sys_target_url = build_target_url(server, path);
                let row = |status: u16, error: &str| {
                    let mut log = proxy_logger::build_proxy_log(
                        "mcp",
                        auth_ctx,
                        "POST",
                        "mcp-system-server",
                        Some(&sys_target_url),
                        Some(server_id),
                        status,
                        start.elapsed().as_secs_f64() * 1000.0,
                        false,
                        Some(error),
                        correlation_id,
                    );
                    log.user_agent = extract_user_agent(headers);
                    log.resource_group_id = target_group.map(|g| g.id.clone());
                    log.mcp_method = Some("tools/call".to_string());
                    log.mcp_capability_name = inner_tool.clone();
                    proxy_logger::apply_call_chain(
                        &mut log,
                        call_chain,
                        current_task_id_str,
                        trace_continuity,
                        trace_root_kind,
                    );
                    log
                };
                // What stops the call, if anything does: the response, the
                // bytes of it the audit row previews, the row's error text and
                // subtype, and whether it is a policy denial.
                let rpc_error = |message: &str, data: Value| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id.clone().unwrap_or(json!(null)),
                        "error": {
                            "code": JSONRPC_GUARDRAIL_BLOCKED,
                            "message": message,
                            "data": data,
                        }
                    })
                };
                let stopped_record = outcome.record().cloned().unwrap_or_default();
                // dry_run: the would-block of an observed agent is recorded,
                // whatever became of the call (as on the proxy path).
                if let Some(o) = outcome.shadow() {
                    let mut log = row(200, &o.reason);
                    log.success = true;
                    proxy_logger::apply_agent_authz_decision(&mut log, o, false);
                    log.proxy_subtype =
                        Some(crate::constants::proxy_subtype::AGENT_AUTHZ_SHADOW.to_string());
                    state
                        .background_writer
                        .write_proxy_log(state.db.clone(), log);
                }
                // The grants or the autonomy refuse the tool: answered and
                // recorded as on the proxy path, before the tool does anything.
                if let GateOutcome::Refused {
                    refusal: GateRefusal::Grants(refusal),
                    ..
                } = &outcome
                {
                    let (error, response) = match refusal {
                        GrantRefusal::Denied(o) => {
                            let mut log = row(403, &o.reason);
                            stopped_record.apply_to_row(&mut log);
                            proxy_logger::apply_agent_authz_decision(&mut log, o, true);
                            log.request_body_preview = Some(proxy_logger::body_preview(
                                &String::from_utf8_lossy(&body_bytes),
                            ));
                            log.response_body_preview = Some(proxy_logger::body_preview(&o.reason));
                            state
                                .background_writer
                                .write_proxy_log(state.db.clone(), log);
                            return std::ops::ControlFlow::Break(error_response(
                                StatusCode::FORBIDDEN,
                                &format!("agent_not_authorized: {}", o.reason),
                            ));
                        }
                        GrantRefusal::Autonomy { reason, resolution } => {
                            let mut log = row(403, reason);
                            stopped_record.apply_to_row(&mut log);
                            proxy_logger::apply_autonomy(&mut log, resolution, true);
                            log.request_body_preview = Some(proxy_logger::body_preview(
                                &String::from_utf8_lossy(&body_bytes),
                            ));
                            log.response_body_preview = Some(proxy_logger::body_preview(reason));
                            state
                                .background_writer
                                .write_proxy_log(state.db.clone(), log);
                            return std::ops::ControlFlow::Break(error_response(
                                StatusCode::FORBIDDEN,
                                &format!("autonomy_denied: {reason}"),
                            ));
                        }
                        GrantRefusal::Unavailable => (
                            "agent_authz_unavailable".to_string(),
                            error_response(StatusCode::FORBIDDEN, "agent_authz_unavailable"),
                        ),
                        // No capability filter or A2A policy is asked for a
                        // system tool (`Access::None`).
                        GrantRefusal::CapabilityDisabled { message }
                        | GrantRefusal::A2aPolicy(message) => (
                            message.clone(),
                            error_response(StatusCode::FORBIDDEN, message),
                        ),
                    };
                    let mut log = row(403, &error);
                    stopped_record.apply_to_row(&mut log);
                    log.proxy_subtype =
                        Some(crate::constants::proxy_subtype::ACCESS_DENIED.to_string());
                    state
                        .background_writer
                        .write_proxy_log(state.db.clone(), log);
                    return std::ops::ControlFlow::Break(response);
                }
                // The code a refusal the gate foresaw names (the skill's
                // policy attachments'), for the row's `error_type`.
                let mut stopped_code: Option<&'static str> = None;
                let stopped: Option<(Response, String, String, Option<&'static str>, bool)> =
                    match outcome {
                        GateOutcome::Proceed(proceed) => {
                            if let Some(args) = proceed.transformed_arguments {
                                let mut call = parsed_rpc.clone().unwrap_or(Value::Null);
                                call["params"]["arguments"] = args;
                                forwarded_rpc = Some(call);
                                crate::services::policy_attachments::name_transform(
                                    &proceed.transformed_by,
                                );
                            }
                            let forwarded_arguments = forwarded_rpc
                                .as_ref()
                                .and_then(|c| c.pointer("/params/arguments"))
                                .unwrap_or(&inner_args);
                            attachment_scope = Box::pin(crate::services::policy_attachments::StepScope::of(
                                state,
                                crate::services::policy_attachments::StepAsk {
                                    tenant_id,
                                    group_id: target_group.map(|g| g.id.as_str()),
                                    auth: auth_ctx,
                                    run: Some(&scope),
                                    surface: GateSurface::System,
                                    point: crate::services::policy_attachments::AttachmentPoint::PreToolCall,
                                    action: &action,
                                    arguments: Some(forwarded_arguments),
                                    messages: None,
                                    model: None,
                                    effect: action_gate::GateEffect::Enforce,
                                },
                            ))
                            .await;
                            let (hold, charge) = proceed.admitted.split();
                            mcp_holds.extend(hold);
                            sys_charge = charge;
                            sys_dispatched = crate::services::action_gate::Dispatched {
                                event: proceed.event,
                                record: proceed.record,
                                delegate: proceed.delegate,
                            };
                            None
                        }
                        GateOutcome::Refused {
                            refusal: GateRefusal::RunPolicy(r),
                            ..
                        } => {
                            let mut log = row(r.refusal.status, &r.refusal.message());
                            log.request_body_preview = Some(proxy_logger::body_preview(
                                &String::from_utf8_lossy(&body_bytes),
                            ));
                            r.apply_to_row(&mut log);
                            state
                                .background_writer
                                .write_proxy_log(state.db.clone(), log);
                            proxy_metrics::record_request("mcp", "POST", r.refusal.status, "n/a");
                            return std::ops::ControlFlow::Break(r.mcp_response(rpc_id.as_ref()));
                        }
                        GateOutcome::Refused {
                            refusal: GateRefusal::PolicyAttachment(r),
                            ..
                        } => {
                            // The row names the refusal's code; it takes
                            // the id the refused step's event names.
                            let mut log = row(r.status().as_u16(), &r.message());
                            stopped_record.apply_to_row(&mut log);
                            r.apply_to_row(&mut log);
                            log.request_body_preview = Some(proxy_logger::body_preview(
                                &String::from_utf8_lossy(&body_bytes),
                            ));
                            state
                                .background_writer
                                .write_proxy_log(state.db.clone(), log);
                            return std::ops::ControlFlow::Break(
                                r.respond(error_response(r.status(), &r.message())).await,
                            );
                        }
                        GateOutcome::Refused {
                            refusal: GateRefusal::Run(refusal),
                            ..
                        } => {
                            let mut log = row(refusal.status().as_u16(), &refusal.message());
                            // A run refusal is `denied`, not a failed call.
                            refusal.apply_to_row(&mut log);
                            state
                                .background_writer
                                .write_proxy_log(state.db.clone(), log);
                            // One run too many for the credential is a rate
                            // refusal, answered as this branch answers a
                            // tool's rate limit.
                            return std::ops::ControlFlow::Break(match refusal.rate_block() {
                                Some(block) => (
                                    crate::services::limits::refusal_status(Some(block.limit_type)),
                                    Json(system_tool_rate_limit_body(block, rpc_id.as_ref())),
                                )
                                    .into_response(),
                                None => refusal
                                    .of_the_plan(rpc_id.as_ref())
                                    .or_else(|| refusal.canonical())
                                    .unwrap_or_else(|| {
                                        error_response(refusal.status(), &refusal.message())
                                    }),
                            });
                        }
                        GateOutcome::Refused {
                            refusal: GateRefusal::ArgumentPolicy(v),
                            ..
                        } => {
                            proxy_metrics::record_request("mcp", "POST", 403, "n/a");
                            let rpc_body = rpc_error(
                                &v.message,
                                json!({"argument_policy": {
                                    "policy": v.policy_name,
                                    "tool": v.tool,
                                    "argument": v.argument_key,
                                    "analyzer": v.analyzer,
                                    "rule": v.rule,
                                    "facts": v.facts,
                                }}),
                            );
                            let preview = serde_json::to_string(&rpc_body).unwrap_or_default();
                            Some((
                                (StatusCode::FORBIDDEN, Json(rpc_body)).into_response(),
                                preview,
                                format!(
                                    "Argument policy ({}/{}): {}",
                                    v.policy_name, v.rule, v.message
                                ),
                                None,
                                true,
                            ))
                        }
                        GateOutcome::Refused {
                            refusal: GateRefusal::DataScope(r),
                            ..
                        } => {
                            proxy_metrics::record_request("mcp", "POST", 403, "n/a");
                            let rpc_body = rpc_error(&r.message, json!({ "data_scope": r.detail }));
                            let preview = serde_json::to_string(&rpc_body).unwrap_or_default();
                            Some((
                                (StatusCode::FORBIDDEN, Json(rpc_body)).into_response(),
                                preview,
                                r.message,
                                None,
                                true,
                            ))
                        }
                        GateOutcome::Held { hold, .. } => {
                            let preview = serde_json::to_string(&hold.envelope).unwrap_or_default();
                            Some((
                                (hold.status, Json(hold.envelope)).into_response(),
                                preview,
                                "approval_required".to_string(),
                                Some(constants::proxy_subtype::APPROVAL_REQUIRED),
                                false,
                            ))
                        }
                        GateOutcome::Refused {
                            refusal: GateRefusal::Approval(ApprovalRefusal::TokenRefused(msg)),
                            ..
                        } => {
                            let msg = format!("Approval token invalid: {msg}");
                            Some((
                                error_response(StatusCode::FORBIDDEN, &msg),
                                msg.clone(),
                                msg,
                                Some(constants::proxy_subtype::APPROVAL_TOKEN_INVALID),
                                false,
                            ))
                        }
                        GateOutcome::Refused {
                            refusal:
                                GateRefusal::Approval(ApprovalRefusal::HoldFailed { reason, .. }),
                            ..
                        } => Some((
                            error_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "Failed to create approval request",
                            ),
                            String::new(),
                            reason,
                            Some(constants::proxy_subtype::ENGINE_FAILURE),
                            false,
                        )),
                        // The skill the script run reaches would refuse it:
                        // refused here, with nothing held and no token redeemed.
                        GateOutcome::Refused {
                            refusal: GateRefusal::Approval(ApprovalRefusal::RefusedLater(r)),
                            ..
                        } => {
                            stopped_code = r.error_type;
                            Some((
                                match &r.body {
                                    Some(body) => (r.status, Json(body.clone())).into_response(),
                                    None => error_response(r.status, &r.message),
                                },
                                r.message.clone(),
                                r.message,
                                r.subtype,
                                r.argument_policy_denied,
                            ))
                        }
                        GateOutcome::Refused {
                            refusal: GateRefusal::Identity(e),
                            ..
                        } => Some((
                            error_response(StatusCode::FORBIDDEN, e.message()),
                            String::new(),
                            e.message().to_string(),
                            Some(constants::proxy_subtype::ACCESS_DENIED),
                            false,
                        )),
                        // Answered above.
                        GateOutcome::Refused {
                            refusal: GateRefusal::Grants(_),
                            ..
                        }
                        | GateOutcome::WouldHold(_)
                        | GateOutcome::Evaluated(_) => Some((
                            error_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "the action gate answered a question it was not asked",
                            ),
                            String::new(),
                            "action_gate_unexpected_outcome".to_string(),
                            Some(constants::proxy_subtype::ENGINE_FAILURE),
                            false,
                        )),
                    };
                if let Some((response, preview, error, subtype, policy_deny)) = stopped {
                    let mut log = row(response.status().as_u16(), &error);
                    stopped_record.apply_to_row(&mut log);
                    log.proxy_subtype = subtype.map(str::to_owned);
                    log.request_body_preview = Some(proxy_logger::body_preview(
                        &String::from_utf8_lossy(&body_bytes),
                    ));
                    if !preview.is_empty() {
                        log.response_body_preview = Some(proxy_logger::body_preview(&preview));
                    }
                    if policy_deny {
                        proxy_logger::apply_policy_deny(&mut log);
                    }
                    if let Some(code) = stopped_code {
                        log.error_type = Some(code.to_owned());
                    }
                    state
                        .background_writer
                        .write_proxy_log(state.db.clone(), log);
                    return std::ops::ControlFlow::Break(response);
                }
            }
        }
    }
    std::ops::ControlFlow::Continue(())
    })
    .await
    {
        return early;
    }
    // What the policy attachments passed on is what the tool runs with.
    let parsed_rpc = forwarded_rpc.or(parsed_rpc);

    // Delegate to system server handler. Pass the whole SharedState
    // so the L3 skill tools can run guardrails / arg policy / quota / audit.
    // A skill call over MCP is ONE operation and must produce ONE
    // audit row (this mcp row, which already carries the full JSON-RPC body).
    // `run_with_verdict` folds the per-skill L2/L3 governance outcome up so we
    // stamp it here instead of writing a second `skill` row.
    // The system tool runs: what the call was admitted against stays spent.
    for hold in mcp_holds.drain(..) {
        hold.commit().await;
    }
    sys_charge.dispatched();
    if let Some(event) = sys_dispatched.event.as_mut() {
        event.mark_sent();
    }
    // The call's slots are held while the tool runs.
    let gauge_key = format!("{tenant_id}:{server_id}");
    let in_flight = McpInFlight::new(&state.mcp_in_flight, &gauge_key, slot_hold);
    // The semantic-policy judge calls the governed LLM
    // surface as this caller, so it needs the caller's credentials. And the
    // run: a signed child of this step's chain, as
    // on every other surface that asks the judge, so the judge's call for a
    // script run over MCP is a step of the caller's run and not a run of
    // its own. A step id that does not parse cannot be forked from; the
    // call then carries the credential alone.
    let judge_headers = crate::routes::llm_helpers::judge_self_call_headers(state, headers, run);
    let (mut sys_resp, skill_verdict) =
        // Boxed: the request's future is large (skills, scripts, approvals).
        Box::pin(system_server::run_with_verdict(Box::pin(system_server::handle_request(
            state,
            server,
            auth_ctx,
            method.as_str(),
            parsed_rpc.as_ref(),
            correlation_id,
            &judge_headers,
            &run.run_scope(trace_root_kind),
            &approvals,
        ))))
        .await;
    in_flight.finish().await;

    // The policy attachments judge the tool's result before it is returned
    // (and recorded): a transform is what the caller receives; a refusal is
    // the output refusal with their code.
    let mut attachment_refused: Option<crate::services::policy_attachments::AttachmentRefusal> =
        None;
    if attachment_scope.is_some() {
        let judged = match serde_json::from_slice::<Value>(&sys_resp.body) {
            Ok(m) => Box::pin(judge_tool_result(state, attachment_scope.as_ref(), &m)).await,
            Err(_) => ToolResultJudgement::Refused(
                crate::services::policy_attachments::AttachmentRefusal::unavailable(),
            ),
        };
        match judged {
            ToolResultJudgement::Unchanged => {}
            ToolResultJudgement::Transformed(m) => {
                sys_resp.body = serde_json::to_vec(&m).unwrap_or_default();
            }
            ToolResultJudgement::Refused(r) => {
                let rpc_id = parsed_rpc.as_ref().and_then(|p| p.get("id")).cloned();
                sys_resp.body = serde_json::to_vec(&attachment_refusal_body(&r, rpc_id.as_ref()))
                    .unwrap_or_default();
                sys_resp.status_code = r.status().as_u16();
                if !r.policy_ref.is_empty() {
                    sys_resp.headers.push((
                        crate::services::policy_attachments::POLICY_HEADER.to_owned(),
                        crate::services::policy_attachments::header_ref(&r.policy_ref),
                    ));
                }
                attachment_refused = Some(r);
            }
        }
    }

    // A list shows what its call would serve this caller (`mcp_listing`): a
    // system tool an agent holds no grant for, or one the caller's autonomy
    // stops, is not listed. A system server has no capability filter of its
    // own, so no group's filter rows are read.
    if let Some((cap_type, json_key, name_field)) = parsed_rpc
        .as_ref()
        .and_then(|p| p.get("method"))
        .and_then(|m| m.as_str())
        .and_then(crate::services::mcp_listing::list_spec)
        .filter(|(cap_type, _, _)| *cap_type == "tool")
        && let Ok(mut listed) = serde_json::from_slice::<Value>(&sys_resp.body)
    {
        crate::services::mcp_listing::CapabilityListing::load(
            state,
            auth_ctx,
            tenant_id,
            &server.id,
            server.capabilities.as_ref(),
            cap_type,
            &[],
            crate::services::mcp_listing::autonomy_group(auth_ctx, target_group),
            run.depth(),
        )
        .await
        .filter(&mut listed, json_key, name_field)
        .await;
        sys_resp.body = serde_json::to_vec(&listed).unwrap_or_default();
    }

    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    // The MCP transport is always 200; a skill governance verdict (403 block /
    // 202 approval) lives in the folded SkillVerdict — use it for the AUDIT row
    // so the denial is a filterable 403. The CLIENT still gets the 200 JSON-RPC
    // envelope (built from `sys_resp.status_code` further below).
    let log_status = skill_verdict
        .as_ref()
        .map(|v| v.status)
        .unwrap_or(sys_resp.status_code);
    let is_success = (200..300).contains(&log_status);
    // The CLIENT response + Prometheus/usage metrics keep the transport status
    // (MCP tools/call is always a 200 JSON-RPC envelope); only the audit row
    // above uses the governance verdict (`log_status`).
    let status = sys_resp.status_code;
    // A system tool is declared free: its row records the price 0.
    let price_columns = sys_charge
        .answered(crate::services::tool_pricing::jsonrpc_answer(
            log_status,
            &sys_resp.body,
        ))
        .await;
    // Brutor's own tools are listed with the price they are charged: free.
    if sys_resp.mcp_method.as_deref() == Some("tools/list")
        && let Ok(mut listed) = serde_json::from_slice::<Value>(&sys_resp.body)
    {
        crate::services::tool_pricing::stamp_list_result(
            "tool",
            &mut listed,
            &crate::services::tool_pricing::system_server_pricing(),
        );
        if let Ok(body) = serde_json::to_vec(&listed) {
            sys_resp.body = body;
        }
    }
    let resp_body_len = sys_resp.body.len();

    // The system tool's outcome, before its response. Brutor's own tools are
    // no fact source.
    if let Some(step) = sys_dispatched.event.take() {
        let parsed = serde_json::from_slice::<Value>(&sys_resp.body).ok();
        let replies = match &parsed {
            Some(v) => [crate::services::run_history::Reply::Body {
                body: v,
                result_frame: true,
            }],
            None => [crate::services::run_history::Reply::Failed],
        };
        sys_dispatched.record.run_events.push(
            Box::pin(crate::services::run_history::complete(
                state,
                step,
                crate::services::run_history::Answer {
                    surface: crate::services::run_history::Surface::System,
                    replies: &replies,
                    source: None,
                    result: crate::services::run_facts::Relayed::NotJson,
                    task_id: None,
                },
            ))
            .await,
        );
    }

    // Background: proxy log
    let mut log = proxy_logger::build_proxy_log(
        "mcp",
        auth_ctx,
        method.as_str(),
        path.unwrap_or("/"),
        Some(&server.base_url),
        Some(server_id),
        log_status,
        duration_ms,
        is_success,
        None,
        correlation_id,
    );
    log.proxy_subtype = Some(crate::constants::proxy_subtype::SYSTEM_SERVER.to_string());
    log.user_agent = extract_user_agent(headers);
    log.resource_group_id = target_group.map(|g| g.id.clone());
    log.request_size_bytes = Some(body_bytes.len() as i32);
    log.response_size_bytes = Some(resp_body_len as i32);
    log.request_headers = Some(proxy_logger::sanitize_headers(headers));
    let req_preview = String::from_utf8_lossy(&body_bytes);
    log.request_body_preview = Some(body_preview(&req_preview));
    let resp_preview = String::from_utf8_lossy(&sys_resp.body);
    log.response_body_preview = Some(body_preview(&resp_preview));
    log.mcp_method = sys_resp.mcp_method.clone();
    log.mcp_request_id = sys_resp.mcp_request_id.clone();
    log.mcp_capability_name = sys_resp.mcp_capability_name.clone();
    proxy_logger::apply_call_chain(
        &mut log,
        call_chain,
        current_task_id_str,
        trace_continuity,
        trace_root_kind,
    );
    match &residency_decision {
        Some(d) => proxy_logger::apply_residency_audit(&mut log, d),
        None => proxy_logger::apply_residency_not_evaluated(
            &mut log,
            server_region_for_audit.as_deref(),
        ),
    }
    if input_pii_detected {
        proxy_logger::apply_pii_detected(&mut log);
    }
    crate::services::tool_pricing::apply_to_row(&mut log, price_columns);
    sys_dispatched.record.apply_to_row(&mut log);
    // Fold the skill-layer verdict onto this single row: the skill id, the real
    // subtype (skill_load / skill_run / …), the denial reason, and the
    // guardrail/PII/policy flags that stamp the compliance tags — so no second
    // `skill` row is needed and none of that governance evidence is lost.
    if let Some(r) = &attachment_refused {
        log.success = false;
        log.http_status_code = Some(i32::from(r.status().as_u16()));
        log.error_message = Some(r.message());
    }
    if let Some(v) = &skill_verdict {
        if let Some(r) = &v.run_record {
            r.fold_into_row(&mut log);
        }
        // The row names the skill refusal's code (a policy attachment's).
        if let Some(code) = v.error_type {
            log.error_type = Some(code.to_owned());
        }
        log.skill_id = v.skill_id.clone();
        if let Some(sub) = &v.subtype {
            log.proxy_subtype = Some(sub.clone());
        }
        if let Some(e) = &v.error {
            log.error_message = Some(e.clone());
        }
        if log.resource_group_id.is_none() {
            log.resource_group_id = v.group_id.clone();
        }
        if v.guardrail_blocked {
            // This path receives only a boolean across a boundary
            // (skill verdict / stream flag / helper arg), so the config id and
            // action are not available here. Recorded as a known gap rather than
            // stamped with a guess.
            proxy_logger::apply_guardrail_block(&mut log);
        }
        if v.pii_detected {
            proxy_logger::apply_pii_detected(&mut log);
        }
        if v.policy_deny {
            proxy_logger::apply_policy_deny(&mut log);
        }
    }
    if let Some(r) = &attachment_refused {
        r.apply_to_row(&mut log);
    }
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);

    // Background: proxy metric
    let ua = extract_user_agent(headers);
    let mcp_metric_data = json!({
        "method": sys_resp.mcp_method,
        "server_name": server.name,
        "tool_name": sys_resp.mcp_capability_name,
        "system_server": true,
    });
    let metric = proxy_logger::build_proxy_metric(
        "mcp",
        auth_ctx,
        method.as_str(),
        path.unwrap_or("/"),
        "mcp_proxy",
        Some(server_id),
        log_status,
        duration_ms,
        is_success,
        correlation_id,
        Some(body_bytes.len() as i32),
        Some(resp_body_len as i32),
        Some(headers.len() as i32),
        None,
        ua.as_deref(),
        None,
        Some(mcp_metric_data),
    );
    state
        .background_writer
        .write_proxy_metric(state.db.clone(), metric);

    // Prometheus metrics
    proxy_metrics::record_request("mcp", method.as_str(), log_status, "mcp");
    proxy_metrics::record_latency("mcp", method.as_str(), "mcp", duration_ms / 1000.0);

    // Background: usage log
    if is_success {
        let mcp_tool = sys_resp
            .mcp_capability_name
            .as_deref()
            .or(sys_resp.mcp_method.as_deref());
        usage::write_mcp_usage_log(
            &state.background_writer,
            state.db.clone(),
            tenant_id,
            auth_ctx,
            target_group,
            &server.id,
            &server.name,
            mcp_tool,
            &server.base_url,
            method.as_str(),
            correlation_id,
            status,
            duration_ms,
            Some(body_bytes.len() as i32),
            Some(resp_body_len as i32),
            price_columns.tool_cost_usd,
        );
        if let Some(g) = target_group {
            usage::spawn_alert_evaluation(
                state.db.clone(),
                tenant_id.to_string(),
                g.clone(),
                "mcp".into(),
                Some(correlation_id.to_string()),
            );
        }
    }

    // Build HTTP response
    let axum_status = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    let mut response = axum::response::Response::builder().status(axum_status);

    // Apply system server response headers, but its Content-Length: the
    // body may have been rewritten since (the caller's listing, the stamped
    // prices), and the length is the one of the body sent, which the
    // response computes itself. A stale length cut the list off.
    for (name, value) in &sys_resp.headers {
        if name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        response = response.header(name.as_str(), value.as_str());
    }

    // Standard proxy headers
    response = response.header(constants::headers::X_CORRELATION_ID, correlation_id);
    response = response.header(
        constants::headers::X_AUTH_TYPE,
        auth_ctx.auth_type.to_string(),
    );
    response = response.header(constants::headers::X_REQUEST_TYPE, "mcp-system");
    if let Some(w) = sys_dispatched.record.warning_header() {
        response = response.header(crate::services::run_policy::HEADER_WARNING, w);
    }

    // Attach usage warning headers if quota is approaching limits
    for (name, value) in &enforcement.warning_headers {
        if let (Ok(n), Ok(v)) = (
            axum::http::HeaderName::from_bytes(name.as_bytes()),
            axum::http::HeaderValue::from_str(value),
        ) {
            response = response.header(n, v);
        }
    }

    response.body(Body::from(sys_resp.body)).unwrap()
}

/// Handle SSE stream responses by streaming chunks directly to the client
/// instead of buffering the entire response body.
#[allow(clippy::too_many_arguments)]
async fn handle_sse_stream(
    upstream_resp: reqwest::Response,
    status: u16,
    resp_headers: &reqwest::header::HeaderMap,
    correlation_id: &str,
    auth_ctx: &crate::models::auth::AuthContext,
    is_mcp: bool,
    method: &Method,
    path: Option<&str>,
    target_url: &str,
    server_id: &str,
    server: &McpServer,
    body_bytes: &[u8],
    req_headers: &HeaderMap,
    // Resolved output-side guardrail configs — applied to an SSE-delivered
    // tools/call result (buffer-and-guard), closing the gap where SSE tool
    // results bypassed output redaction/blocking.
    guardrail_configs: Vec<crate::models::db::GuardrailConfig>,
    state: &SharedState,
    tenant_id: &str,
    target_group: Option<&crate::models::db::ResourceGroup>,
    start: Instant,
    capability_groups: &[crate::models::db::ResourceGroup],
    call_chain: CallChain,
    // The step's effective delegation depth (`RunResolution::depth`).
    depth: u32,
    current_task_id_str: String,
    trace_continuity: TraceContinuity,
    trace_root_kind: Option<&'static str>,
    residency_decision: Option<crate::services::residency::ResidencyDecision>,
    server_region_for_audit: Option<String>,
    // The service token the call carried, for its audit row.
    upstream_credential: Option<UpstreamCredential>,
    // What the call holds while in flight: the relay task owns it and ends
    // it when the stream is over. A GET listener gives its server permit
    // back at headers.
    mut in_flight: crate::services::mcp_limits::McpInFlight,
    // The payload limit of the answer; a GET listener is exempt.
    payload_limit: Option<usize>,
    // The call's deadline (none for a GET listener).
    deadline: Option<tokio::time::Instant>,
    // The tool call the policy attachments judge the result of.
    attachments: Option<crate::services::policy_attachments::StepScope>,
    // The call's declared price, settled in the relay task on the response
    // the stream carries.
    mut call_charge: crate::services::run_controls::StepCharge,
    // The dispatched step's event and record: the event is completed before
    // the result frame is forwarded, the record goes on the stream's row.
    mut dispatched: crate::services::action_gate::Dispatched,
) -> Response {
    tracing::debug!(
        status,
        target_url,
        "MCP SSE stream started — streaming response to client"
    );
    let payload_limit = if *method == Method::GET {
        in_flight.release_listener();
        None
    } else {
        payload_limit
    };

    // Extract MCP method and capability from request body (same as non-SSE path)
    let mut log_mcp_method: Option<String> = None;
    let mut log_mcp_request_id: Option<String> = None;
    let mut log_mcp_capability: Option<String> = None;
    let mut rpc_id: Option<Value> = None;
    if is_mcp && let Ok(parsed) = serde_json::from_slice::<Value>(body_bytes) {
        rpc_id = parsed.get("id").cloned();
        log_mcp_method = parsed
            .get("method")
            .and_then(|v| v.as_str())
            .map(String::from);
        log_mcp_request_id = parsed.get("id").map(|v| {
            if v.is_string() {
                v.as_str().unwrap().to_string()
            } else {
                v.to_string()
            }
        });
        log_mcp_capability = parsed
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(|v| v.as_str())
            .map(String::from);
    }

    // The rules a list response is filtered by (`mcp_listing`), read BEFORE
    // the stream starts so nothing is read inside the stream task.
    let sse_cap_filter: Option<(
        &'static str,
        &'static str,
        &'static str,
        crate::services::mcp_listing::CapabilityListing,
    )> = match crate::services::mcp_listing::list_spec(log_mcp_method.as_deref().unwrap_or("")) {
        Some((cap_type, json_key, name_field)) => Some((
            cap_type,
            json_key,
            name_field,
            crate::services::mcp_listing::CapabilityListing::load(
                state,
                auth_ctx,
                tenant_id,
                &server.id,
                server.capabilities.as_ref(),
                cap_type,
                capability_groups,
                crate::services::mcp_listing::autonomy_group(auth_ctx, target_group),
                depth,
            )
            .await,
        )),
        None => None,
    };

    // The server's prices, for the items of a list the stream carries.
    let sse_pricing = server.pricing();
    // A price charged on success is settled on the response the stream
    // carries for this request.
    let mut answer_watch = call_charge
        .charge()
        .settles_on_answer()
        .then(|| crate::services::tool_pricing::SseAnswerWatch::new(rpc_id.clone()));

    // Capture values needed for background logging after stream ends
    let ua = extract_user_agent(req_headers);
    let req_body_preview = {
        let s = String::from_utf8_lossy(body_bytes);
        body_preview(&s)
    };
    let sanitized_headers = proxy_logger::sanitize_headers(req_headers);
    let req_size = body_bytes.len() as i32;
    let req_hdr_count = req_headers.len() as i32;
    let resp_hdr_count = resp_headers.len() as i32;
    let is_success = (200..300).contains(&status);

    // Output-side controls on the SSE answer to a request: the output
    // guardrails judge the answer of every method, the policy attachments a
    // tool result. The answer to a POSTed request is buffered and judged;
    // a long-lived listener GET carries no request and keeps streaming
    // unbuffered.
    let guards_output = crate::services::guardrails::output_judge(
        &guardrail_configs,
        "mcp",
        &state.http_client(crate::services::tenant_networks::Purpose::Guardrails),
    )
    .is_some();
    let needs_output_guard = is_mcp
        && is_success
        && log_mcp_method.is_some()
        && (guards_output || attachments.is_some());
    let bg_guardrail_configs = guardrail_configs;

    // Clone values for the background task
    let ua_for_metric = ua.clone();
    let bg_state = state.clone();
    let bg_db = state.db.clone();
    let bg_auth = auth_ctx.clone();
    let bg_method = method.to_string();
    let bg_path = path.unwrap_or("/").to_string();
    let bg_target_url = target_url.to_string();
    let bg_server_id = server_id.to_string();
    let bg_server_name = server.name.clone();
    let bg_server = server.clone();
    let bg_server_real_id = server.id.clone();
    let bg_tenant_id = tenant_id.to_string();
    let bg_correlation_id = correlation_id.to_string();
    let bg_mcp_method = log_mcp_method.clone();
    let bg_mcp_request_id = log_mcp_request_id;
    let bg_mcp_capability = log_mcp_capability;
    let bg_target_group = target_group.cloned();
    let bg_call_chain = call_chain;
    let bg_current_task_id_str = current_task_id_str;
    let bg_trace_continuity = trace_continuity;
    let bg_trace_root_kind = trace_root_kind;
    // Clone the residency decision and the
    // server's region into the background task so the SSE stream
    // closure's audit-row writes stamp the same outcome that the
    // gateway evaluated at request entry.
    let bg_residency_decision = residency_decision.clone();
    let bg_server_region_for_audit = server_region_for_audit.clone();

    // Prometheus metrics for the SSE connection
    proxy_metrics::record_request("mcp", method.as_str(), status, "mcp");
    proxy_metrics::stream_opened();

    // Build streaming response
    let axum_status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut response = axum::response::Response::builder().status(axum_status);

    // The upstream's answer headers by allow-list (the event stream keeps
    // its content type): never a cookie or other state of the gateway's
    // origin, `nosniff` and a sandboxing CSP.
    let relayed = crate::services::proxy_headers::relay_response_headers(
        if is_mcp {
            crate::services::proxy_headers::Surface::Mcp
        } else {
            crate::services::proxy_headers::Surface::HttpApi
        },
        resp_headers,
    );
    if let Some(h) = response.headers_mut() {
        h.extend(relayed);
    }

    response = response.header(crate::constants::headers::X_CORRELATION_ID, correlation_id);
    response = response.header(
        crate::constants::headers::X_AUTH_TYPE,
        auth_ctx.auth_type.to_string(),
    );
    response = response.header(crate::constants::headers::X_REQUEST_TYPE, "mcp-sse");

    // Stream the upstream response body directly to the client.
    // Use a channel-based approach to track stream end.
    let byte_stream = upstream_resp.bytes_stream();
    let mapped_stream =
        futures::StreamExt::map(byte_stream, |chunk| chunk.map_err(std::io::Error::other));

    // Spawn a task that forwards chunks, accumulates the response body,
    // and writes proxy log + metric after the stream ends.
    let shutdown_token = state.shutdown_token.clone();
    let open = state
        .open_work
        .hold(state.tenant_gate.everywhere(), &bg_tenant_id);
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(32);
    crate::services::audit_admission::spawn_in_call(async move {
        use futures::StreamExt;
        let mut stream = mapped_stream;
        let mut accumulated_body = Vec::new();
        let mut total_bytes: usize = 0;

        // For capability-filtered list responses, we buffer all SSE data,
        // filter the JSON-RPC result, then send the modified SSE events.
        // List responses are short-lived (single event + close), so buffering is fine.
        let needs_filtering = sse_cap_filter.is_some();
        // Buffer for either capability filtering (list responses) or output
        // guardrails (tools/call results) — both rewrite the JSON-RPC body
        // post-stream before forwarding.
        // A tools/call whose step is recorded in its run's history is
        // buffered too: its event is completed before its result frame is
        // forwarded (a caller that has the result sees it in the history).
        let records_event = dispatched.event.is_some();
        // The answer to a handshake or a resource list loses the MCP Skills
        // extension (`mcp_skills_ext`) before it is relayed.
        let strips_skills = is_mcp
            && bg_mcp_method
                .as_deref()
                .is_some_and(crate::services::mcp_skills_ext::rewrites_answer);
        let needs_buffering =
            needs_filtering || needs_output_guard || records_event || strips_skills;
        let mut filter_buffer: Vec<u8> = Vec::new();
        // Why the relay stopped before the upstream's end, if it did.
        let mut cut: Option<SseCut> = None;
        let mut output_blocked = false;
        // The policy attachments refused the result frame.
        let mut attachment_refused: Option<crate::services::policy_attachments::AttachmentRefusal> =
            None;
        // Set when the SSE output
        // guardrail matched a PII category (block or redact). Stamped
        // on the audit row below.
        let mut output_pii_detected = false;
        // The relay stopped for its own end (shutdown, the client gone), not
        // the upstream's: the call may still be answered upstream.
        let mut abandoned = false;

        loop {
            tokio::select! {
                _ = shutdown_token.cancelled() => {
                    tracing::debug!("MCP SSE stream terminated by shutdown");
                    abandoned = true;
                    break;
                }
                // The tenant was suspended or is being closed.
                why = open.stopped() => {
                    cut = Some(SseCut::TenantStopped(why));
                    break;
                }
                // The client hung up. Seen here, not only when a chunk is
                // forwarded: while the relay buffers it forwards nothing.
                _ = tx.closed() => {
                    tracing::debug!("MCP SSE client hung up");
                    abandoned = true;
                    break;
                }
                // The call's time is up.
                _ = async {
                    match deadline {
                        Some(d) => tokio::time::sleep_until(d).await,
                        None => std::future::pending().await,
                    }
                } => {
                    cut = Some(SseCut::Timeout);
                    break;
                }
                item = stream.next() => {
                    match item {
                        Some(chunk) => {
                            match chunk {
                                Ok(ref data) => {
                                    // Over the payload limit: this chunk is not
                                    // forwarded and the upstream is dropped.
                                    if let Some(limit) = payload_limit
                                        && total_bytes + data.len() > limit {
                                            cut = Some(SseCut::Payload(limit));
                                            break;
                                        }
                                    if let Some(watch) = answer_watch.as_mut() {
                                        watch.feed(data);
                                    }
                                    // Cap accumulation at 10KB to avoid memory issues on long streams
                                    if accumulated_body.len() < 10 * 1024 {
                                        accumulated_body.extend_from_slice(data);
                                    }
                                    total_bytes += data.len();

                                    if needs_buffering {
                                        // Buffer data for post-stream filtering / guarding
                                        filter_buffer.extend_from_slice(data);
                                        continue; // Don't forward yet
                                    }
                                }
                                // A stream that breaks off while buffered is
                                // not answered with what was buffered so far.
                                Err(ref e) if needs_buffering => {
                                    cut = Some(SseCut::Upstream(e.to_string()));
                                    break;
                                }
                                Err(_) => {}
                            }
                            if !needs_buffering
                                && tx.send(chunk).await.is_err() {
                                    // Client disconnected
                                    abandoned = true;
                                    break;
                                }
                        }
                        None => break, // Stream ended naturally
                    }
                }
            }
        }

        if strips_skills && cut.is_none() {
            filter_buffer = crate::services::mcp_skills_ext::strip_sse_body(&filter_buffer);
        }
        // A cut stream ends with one error event answering the call (after
        // a blank line, which ends an event the cut left half-sent).
        let send: Option<Vec<u8>> = if let Some(c) = &cut {
            let event = format!(
                "\n\nevent: message\ndata: {}\n\n",
                serde_json::to_string(&c.error(rpc_id.as_ref())).unwrap_or_default()
            );
            Some(event.into_bytes())
        // If we buffered SSE data for filtering, process and send it now
        } else if needs_filtering && !filter_buffer.is_empty() {
            if let Some((cap_type, json_key, name_field, listing)) = sse_cap_filter {
                let shown = listing
                    .shown(&sse_item_names(&filter_buffer, json_key, name_field))
                    .await;
                let filtered_data = filter_sse_data(
                    &filter_buffer,
                    cap_type,
                    json_key,
                    name_field,
                    &shown,
                    &sse_pricing,
                );
                // The output guardrails judge the list as it is shown.
                let rpc_id = bg_mcp_request_id.as_ref().map(|s| Value::String(s.clone()));
                let (bytes, blocked, pii) = guard_sse_relay(
                    &filtered_data,
                    &bg_guardrail_configs,
                    &bg_state.http_client(crate::services::tenant_networks::Purpose::Guardrails),
                    rpc_id.as_ref(),
                )
                .await;
                output_blocked |= blocked;
                output_pii_detected |= pii;
                Some(bytes)
            } else {
                None
            }
        } else if needs_output_guard && !filter_buffer.is_empty() {
            // The policy attachments judge the result frame first (progress
            // notifications pass); the output guardrails judge what they let
            // through.
            let rpc_id = bg_mcp_request_id.as_ref().map(|s| Value::String(s.clone()));
            let judged = match sse_tool_result_message(&filter_buffer) {
                Some(message) => judge_tool_result(&bg_state, attachments.as_ref(), &message).await,
                None if attachments.is_some() => {
                    // A tool call answered with no result frame cannot be
                    // judged: refused (fail closed).
                    ToolResultJudgement::Refused(
                        crate::services::policy_attachments::AttachmentRefusal::unavailable(),
                    )
                }
                None => ToolResultJudgement::Unchanged,
            };
            match judged {
                ToolResultJudgement::Unchanged => {}
                ToolResultJudgement::Transformed(message) => {
                    filter_buffer = replace_sse_tool_result(&filter_buffer, &message);
                }
                ToolResultJudgement::Refused(r) => {
                    output_blocked = true;
                    attachment_refused = Some(r);
                }
            }
            let send_bytes: Vec<u8> = if let Some(r) = &attachment_refused {
                let body = attachment_refusal_body(r, rpc_id.as_ref());
                format!(
                    "event: message\ndata: {}\n\n",
                    serde_json::to_string(&body).unwrap_or_default()
                )
                .into_bytes()
            } else {
                let (bytes, blocked, pii) = guard_sse_relay(
                    &filter_buffer,
                    &bg_guardrail_configs,
                    &bg_state.http_client(crate::services::tenant_networks::Purpose::Guardrails),
                    rpc_id.as_ref(),
                )
                .await;
                output_blocked |= blocked;
                output_pii_detected |= pii;
                bytes
            };
            Some(send_bytes)
        } else if needs_buffering && !filter_buffer.is_empty() {
            Some(filter_buffer.clone())
        } else {
            None
        };
        // The step's outcome, before its result frame is forwarded. A relay
        // the client left has delivered no result: the event stays pending
        // (a lost outcome never loosens a rule).
        if !abandoned {
            let failed = cut.is_some() || output_blocked;
            let frame = send
                .as_deref()
                .filter(|_| !failed)
                .and_then(sse_result_frame);
            let answer = match &frame {
                _ if failed => McpAnswer::Failed,
                Some(frame) => McpAnswer::Body {
                    relayed: frame,
                    result_frame: true,
                },
                None => McpAnswer::Body {
                    relayed: b"null",
                    result_frame: false,
                },
            };
            complete_mcp_step(
                &bg_state,
                &mut dispatched,
                &bg_server,
                bg_mcp_capability.as_deref(),
                crate::services::run_history::Surface::McpSse,
                answer,
            )
            .await;
        } else if let Some(step) = dispatched.event.take() {
            tracing::warn!(
                seq = step.event().seq,
                "an MCP stream's client left before its result: the step's event stays pending"
            );
            drop(step);
        }
        if let Some(bytes) = send {
            let _ = tx.send(Ok(bytes::Bytes::from(bytes))).await;
        }
        // Drop tx to signal stream end
        drop(tx);
        // The upstream is dropped and the call's hold on the server ends.
        drop(stream);
        in_flight.finish().await;

        // How the call went, for its price: the response the stream carried
        // for it; with none, an error when the stream was cut or ended, and
        // a success (the price kept) when the relay itself stopped first.
        let answer = match answer_watch {
            Some(watch) => match watch.finish() {
                crate::services::tool_pricing::Answer::Error if abandoned && cut.is_none() => {
                    crate::services::tool_pricing::Answer::Success
                }
                answer => answer,
            },
            None if is_success && cut.is_none() => crate::services::tool_pricing::Answer::Success,
            None => crate::services::tool_pricing::Answer::Error,
        };
        let price_columns = call_charge.answered(answer).await;

        let duration = start.elapsed().as_millis() as f64;
        proxy_metrics::stream_closed();
        proxy_metrics::record_latency("mcp", &bg_method, "mcp", duration / 1000.0);
        tracing::debug!(total_bytes, duration_ms = duration, "MCP SSE stream ended");

        // Write proxy log with full response body preview. Reflect an output
        // guardrail block (403) rather than the upstream 200 so the audit row
        // records the real outcome.
        let resp_preview = String::from_utf8_lossy(&accumulated_body);
        let cut_message = cut.as_ref().map(SseCut::message);
        let (log_status, log_success, log_error): (u16, bool, Option<&str>) = if let Some(c) = &cut
        {
            (c.status(), false, cut_message.as_deref())
        } else if let Some(r) = &attachment_refused {
            (
                r.status().as_u16(),
                false,
                Some("Tool result refused by a policy attachment"),
            )
        } else if output_blocked {
            (403, false, Some("Guardrail violation on MCP SSE output"))
        } else {
            (status, is_success, None)
        };
        let mut log = proxy_logger::build_proxy_log(
            "mcp",
            &bg_auth,
            &bg_method,
            &bg_path,
            Some(&bg_target_url),
            Some(&bg_server_id),
            log_status,
            duration,
            log_success,
            log_error,
            &bg_correlation_id,
        );
        log.proxy_subtype = Some(match &cut {
            Some(SseCut::Payload(_)) => "payload_limit".to_string(),
            _ => crate::constants::proxy_subtype::SSE_STREAM.to_string(),
        });
        if let Some(SseCut::TenantStopped(why)) = &cut {
            log.error_type = Some(why.code.to_string());
        }
        if let Some(r) = &attachment_refused {
            r.apply_to_row(&mut log);
        }
        log.user_agent = ua;
        log.resource_group_id = bg_target_group.as_ref().map(|g| g.id.clone());
        log.request_size_bytes = Some(req_size);
        log.response_size_bytes = Some(total_bytes as i32);
        log.request_headers = Some(sanitized_headers);
        log.request_body_preview = Some(req_body_preview);
        log.response_body_preview = Some(body_preview(&resp_preview));
        log.mcp_method = bg_mcp_method.clone();
        log.mcp_request_id = bg_mcp_request_id;
        let bg_mcp_capability_for_metric = bg_mcp_capability.clone();
        log.mcp_capability_name = bg_mcp_capability;
        proxy_logger::apply_call_chain(
            &mut log,
            &bg_call_chain,
            &bg_current_task_id_str,
            bg_trace_continuity,
            bg_trace_root_kind,
        );
        match &bg_residency_decision {
            Some(d) => proxy_logger::apply_residency_audit(&mut log, d),
            None => proxy_logger::apply_residency_not_evaluated(
                &mut log,
                bg_server_region_for_audit.as_deref(),
            ),
        }
        // SSE output guardrail outcome.
        if output_blocked {
            // This path receives only a boolean across a boundary
            // (skill verdict / stream flag / helper arg), so the config id and
            // action are not available here. Recorded as a known gap rather than
            // stamped with a guess.
            proxy_logger::apply_guardrail_block(&mut log);
        }
        if output_pii_detected {
            proxy_logger::apply_pii_detected(&mut log);
        }
        crate::services::tool_pricing::apply_to_row(&mut log, price_columns);
        dispatched.record.apply_to_row(&mut log);
        UpstreamCredential::stamp(upstream_credential.as_ref(), &mut log);
        bg_state
            .background_writer
            .write_proxy_log(bg_db.clone(), log);

        // Proxy metric
        let mcp_metric_data = serde_json::json!({
            "method": bg_mcp_method,
            "server_name": bg_server_name,
            "tool_name": bg_mcp_capability_for_metric,
        });
        let metric = proxy_logger::build_proxy_metric(
            "mcp",
            &bg_auth,
            &bg_method,
            &bg_path,
            "mcp_proxy",
            Some(&bg_server_id),
            status,
            duration,
            is_success,
            &bg_correlation_id,
            Some(req_size),
            Some(total_bytes as i32),
            Some(req_hdr_count),
            Some(resp_hdr_count),
            ua_for_metric.as_deref(),
            None,
            Some(mcp_metric_data),
        );
        bg_state
            .background_writer
            .write_proxy_metric(bg_db.clone(), metric);

        // Usage log
        if is_success {
            let mcp_tool = bg_mcp_capability_for_metric
                .as_deref()
                .or(bg_mcp_method.as_deref());
            usage::write_mcp_usage_log(
                &bg_state.background_writer,
                bg_db.clone(),
                &bg_tenant_id,
                &bg_auth,
                bg_target_group.as_ref(),
                &bg_server_real_id,
                &bg_server_name,
                mcp_tool,
                &bg_target_url,
                &bg_method,
                &bg_correlation_id,
                status,
                duration,
                Some(req_size),
                Some(total_bytes as i32),
                price_columns.tool_cost_usd,
            );
            if let Some(ref g) = bg_target_group {
                usage::spawn_alert_evaluation(
                    bg_db,
                    bg_tenant_id.clone(),
                    g.clone(),
                    "mcp".into(),
                    Some(bg_correlation_id.clone()),
                );
            }
        }
    });

    let body = Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx));
    response.body(body).unwrap()
}

/// Resolve the upstream URL for an MCP proxy call from the (optional)
/// sub-path captured from the route.
///
/// This function is the single source of truth for how the gateway's
/// two MCP routes ([`proxy_root`] and [`proxy_with_path`]) map onto
/// upstream URLs. Two cases, distinguished by `path`:
///
/// | Inbound path                          | Upstream URL                                            | Used for                                  |
/// |---------------------------------------|---------------------------------------------------------|-------------------------------------------|
/// | `None` / `Some("")`                   | `base_url + mcp_endpoint_path`                          | Canonical JSON-RPC + Streamable HTTP      |
/// | `Some(p)` (any other)                 | `base_url + "/" + p`                                    | REST-style passthrough                    |
///
/// A path with a segment that starts with a dot (OAuth discovery among
/// them) never gets here: [`proxy_with_path`] answers it ([`well_known`]).
///
/// The join is a URL parser's, never a string concatenation, and the
/// joined URL is what the outbound policy judges
/// ([`crate::services::mcp_upstream_url::target`]): an endpoint path that is
/// not a plain path (`@169.254.169.254/…`, `\`, `//`, `?`, `#`) is refused,
/// and no path changes the base's origin.
///
/// ## Why the canonical client URL omits `mcp_endpoint_path`
///
/// Clients pass only `/v1/proxy/mcp/{server_id}`; the proxy appends
/// `mcp_endpoint_path` itself. This keeps the client URL stable across
/// upstream reorganizations — operators can change the MCP endpoint path
/// in the admin UI without any client-side update.
///
/// Note that a client-supplied path on `/v1/proxy/mcp/{server_id}/<path>`
/// does **not** combine with `mcp_endpoint_path` — it **replaces** it.
/// The upstream URL becomes `base_url + "/" + path` verbatim. Whether
/// that works depends on what the upstream accepts:
///
/// - For a server with `mcp_endpoint_path=""` (e.g. AWS Knowledge MCP),
///   any client-supplied path hits a path-relative URL on the upstream.
///   Servers that route any path to their JSON-RPC handler will accept it.
/// - For a server with `mcp_endpoint_path=/mcp` (e.g. DeepWiki), a
///   client-supplied path like `/foo` would forward to `<base>/foo` and
///   miss the `/mcp` endpoint entirely.
///
/// Sticking to the canonical URL avoids having to reason about either
/// case.
///
fn upstream_url(
    server: &McpServer,
    path: Option<&str>,
) -> Result<String, crate::services::outbound_policy::Denied> {
    crate::services::mcp_upstream_url::target(
        &server.base_url,
        server.mcp_endpoint_path.as_deref(),
        path,
    )
    .map(String::from)
}

/// [`upstream_url`] for an audit row of a request answered before it was
/// sent: the URL it would have gone to, or the server's base URL when that
/// is refused (shown, never fetched: the send path refuses it).
fn build_target_url(server: &McpServer, path: Option<&str>) -> String {
    upstream_url(server, path).unwrap_or_else(|_| server.base_url.clone())
}

/// JSON-RPC 2.0 `Invalid Request` for a batch. Batching was removed from MCP
/// in 2025-06-18; governing each element separately would need a per-element
/// decision, hold and audit row, so the gateway refuses the envelope instead.
fn batch_refused() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {
                "code": -32600,
                "message": "JSON-RPC batches are not accepted by the gateway: send one message per request",
            },
        })),
    )
        .into_response()
}

/// JSON-RPC 2.0 `Parse error` for a body that might be executed as JSON-RPC
/// and cannot be read as one message (`jsonrpc_body::RpcBody::Unreadable`).
fn unreadable_refused(reason: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(crate::services::jsonrpc_body::unreadable_error(reason)),
    )
        .into_response()
}

/// JSON-RPC 2.0 `Invalid Request` for a message the gate cannot judge
/// (`jsonrpc_body::RpcBody::Invalid`).
fn invalid_refused(reason: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(crate::services::jsonrpc_body::invalid_error(reason)),
    )
        .into_response()
}

/// MCP Streamable HTTP spec compliance for the proxy's *outbound* leg.
///
/// The MCP Streamable HTTP transport spec (2025-03-26, "Sending Messages to the Server", and the
/// successor 2025-06-18) makes the following client requirement
/// normative:
///
/// > "The client MUST send an Accept header that lists both
/// > `application/json` and `text/event-stream` as supported content
/// > types."
///
/// The proxy *is* the client from the upstream MCP server's
/// perspective, so this requirement applies to every outbound request
/// the proxy makes. The reference Python MCP SDK
/// (`mcp.server.streamable_http_manager`) and the reference TypeScript
/// MCP SDK both enforce it strictly — a request advertising only
/// `application/json` is rejected with `406 Not Acceptable`. Lax
/// upstreams (AWS Knowledge MCP, our trial smoke target) ignore extra
/// Accept types, so widening the header is safe.
///
/// We overwrite the inbound `Accept` value rather than merge into it.
/// Inbound clients may legitimately send `Accept: */*`, `Accept:
/// application/json`, or a v0.x list that omits `text/event-stream`;
/// none of those are useful to forward to a strict upstream, and the
/// proxy already negotiates the response-side stream/JSON distinction
/// based on the upstream's `Content-Type`, not the client's Accept.
///
/// This helper is extracted from the build-upstream-headers section
/// so it can be unit-tested in isolation — see the
/// `outbound_accept_enforcement_tests` module below.
fn enforce_mcp_outbound_accept(headers: &mut reqwest::header::HeaderMap) {
    headers.insert(
        reqwest::header::ACCEPT,
        reqwest::header::HeaderValue::from_static("application/json, text/event-stream"),
    );
}

/// How long to remember that an MCP server doesn't speak the
/// optional Streamable-HTTP SSE listener channel. After expiry we
/// re-probe so an upstream that *gains* listener support
/// self-heals without an operator action.
///
/// 30 minutes balances:
///   * fast self-heal once an upstream is fixed,
///   * vs. the cost of re-probing too aggressively on a known-bad
///     server (one bad request per replica per TTL window).
const NON_SSE_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Does the inbound request advertise `text/event-stream` in its
/// `Accept` header? Real MCP clients using the Streamable HTTP
/// transport always send `Accept: application/json,
/// text/event-stream` (or include `text/event-stream` in the list)
/// when opening the SSE GET that listens for server-initiated
/// events. Browser tabs pasting the proxy URL send
/// `Accept: text/html,…` and never carry `text/event-stream`.
///
/// Used as the disambiguator between a legitimate stream-open and
/// a browser passthrough so we don't silently swallow real SSE
/// traffic from the metric counts.
fn accept_includes_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            // Comma-separated; tolerate parameters (e.g. `;q=0.9`)
            // and surrounding whitespace.
            v.split(',')
                .any(|part| part.split(';').next().unwrap_or("").trim() == "text/event-stream")
        })
        .unwrap_or(false)
}

/// Did the upstream actually return an SSE stream? We compare the
/// Content-Type prefix because some servers append parameters
/// (e.g. `text/event-stream; charset=utf-8`).
///
/// Returning `false` when the inbound was a GET that advertised
/// `text/event-stream` in `Accept` is the trigger for the
/// non-SSE cache: we know the server's listener channel is fake.
fn response_content_type_is_event_stream(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("text/event-stream")
        })
        .unwrap_or(false)
}

/// Resolve the `proxy_subtype` for a proxy_logs row.
///
/// Audit hook: when the portal calls into MCP via the
/// McpAppFrame iframe loopback (`ui/tools/call`), it stamps
/// `X-Brutor-Capability: mcp_app_callback` so admins can distinguish
/// iframe-initiated calls from chat-initiated ones in the audit UI
/// without changing access-control semantics. Anything else falls
/// back to `json_rpc` (when the body is JSON-RPC) or `http`.
///
/// Pure function so it can be unit-tested without spinning up axum.
pub(crate) fn resolve_proxy_subtype(headers: &HeaderMap, is_mcp: bool) -> String {
    let capability = headers
        .get("x-brutor-capability")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match capability {
        Some("mcp_app_callback") => "mcp_app_callback".into(),
        _ if is_mcp => "json_rpc".into(),
        _ => "http".into(),
    }
}

/// The trust of an MCP server's tool as a source of run facts: the server's
/// flag, overridden per tool (`mcp_server_tool_fact_trust`). Read only when
/// the step's AI System extracts facts from its action; an override that
/// cannot be read is no trust (no facts, fail closed).
async fn mcp_fact_source(
    state: &SharedState,
    server: &McpServer,
    tool: Option<&str>,
    step: &crate::services::run_history::StepEvent,
) -> Option<crate::services::run_facts::TrustedSource> {
    if !step.reads_facts() {
        return None;
    }
    let tool_trust = match tool {
        Some(tool) => match sqlx::query_scalar::<_, bool>(
            "SELECT trusted FROM mcp_server_tool_fact_trust \
             WHERE tenant_id = $1 AND mcp_server_id = $2 AND tool_name = $3",
        )
        .bind(&server.tenant_id)
        .bind(&server.id)
        .bind(tool)
        .fetch_optional(&state.db)
        .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(server_id = %server.id, error = %e, "a tool's fact-source trust cannot be read; its result yields no facts");
                return None;
            }
        },
        None => None,
    };
    crate::services::run_facts::TrustedSource::from_mcp(server.trusted_fact_source, tool_trust)
}

/// What the upstream of an MCP step answered, for its event.
enum McpAnswer<'a> {
    /// No answer (transport failure, timeout, a guardrail blocked the
    /// result, an answer the gateway refused to relay).
    Failed,
    /// The upstream's JSON-RPC answer as relayed (after the output
    /// guardrails); for a stream, whether a result frame was seen.
    Body {
        relayed: &'a [u8],
        result_frame: bool,
    },
}

/// Complete a dispatched MCP step's event with its upstream's answer before
/// the reply (every response path of a `tools/call`, buffered and SSE, the
/// vMCP's too), with the facts its server's trust allows; the event's
/// durable record is put on the step's record for its row.
async fn complete_mcp_step(
    state: &SharedState,
    dispatched: &mut crate::services::action_gate::Dispatched,
    server: &McpServer,
    tool: Option<&str>,
    surface: crate::services::run_history::Surface,
    answer: McpAnswer<'_>,
) {
    use crate::services::run_facts::Relayed;
    use crate::services::run_history::{self, Answer, Reply};
    let Some(step) = dispatched.event.take() else {
        return;
    };
    let parsed = match &answer {
        // The upstream's answer as relayed to the caller (`McpAnswer::Body`),
        // not the caller's request body: the request was read once, before
        // dispatch, and is not parsed again here.
        McpAnswer::Body { relayed, .. } => serde_json::from_slice::<Value>(relayed).ok(),
        McpAnswer::Failed => None,
    };
    let replies = match (&answer, &parsed) {
        (McpAnswer::Body { result_frame, .. }, Some(v)) => [Reply::Body {
            body: v,
            result_frame: *result_frame,
        }],
        _ => [Reply::Failed],
    };
    let source = match &parsed {
        Some(_) => mcp_fact_source(state, server, tool, &step).await,
        None => None,
    };
    let record = run_history::complete(
        state,
        step,
        Answer {
            surface,
            replies: &replies,
            source: source.as_ref(),
            result: parsed.as_ref().map_or(Relayed::NotJson, Relayed::Json),
            task_id: None,
        },
    )
    .await;
    dispatched.record.run_events.push(record);
}

/// The `tools/call` tool a request names.
fn called_tool(parsed_body: Option<&Value>) -> Option<&str> {
    parsed_body
        .and_then(|v| v.pointer("/params/name"))
        .and_then(Value::as_str)
}

#[cfg(test)]
mod proxy_subtype_tests {
    use super::resolve_proxy_subtype;
    use axum::http::{HeaderMap, HeaderValue};

    fn hdrs(capability: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(v) = capability {
            h.insert("x-brutor-capability", HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn capability_header_overrides_json_rpc() {
        let h = hdrs(Some("mcp_app_callback"));
        assert_eq!(resolve_proxy_subtype(&h, true), "mcp_app_callback");
    }

    #[test]
    fn capability_header_overrides_http() {
        let h = hdrs(Some("mcp_app_callback"));
        assert_eq!(resolve_proxy_subtype(&h, false), "mcp_app_callback");
    }

    #[test]
    fn unknown_capability_value_falls_through_to_default() {
        // Defence-in-depth: only the literal "mcp_app_callback"
        // promotes the subtype. A future taxonomy change must come
        // with a new case in resolve_proxy_subtype, not silent
        // pass-through of arbitrary header values.
        let h = hdrs(Some("not_a_real_capability"));
        assert_eq!(resolve_proxy_subtype(&h, true), "json_rpc");
    }

    #[test]
    fn empty_capability_header_uses_default() {
        let h = hdrs(Some(""));
        assert_eq!(resolve_proxy_subtype(&h, true), "json_rpc");
    }

    #[test]
    fn whitespace_around_capability_value_is_trimmed() {
        let h = hdrs(Some("  mcp_app_callback  "));
        assert_eq!(resolve_proxy_subtype(&h, true), "mcp_app_callback");
    }

    #[test]
    fn no_capability_header_json_rpc_body() {
        let h = hdrs(None);
        assert_eq!(resolve_proxy_subtype(&h, true), "json_rpc");
    }

    #[test]
    fn no_capability_header_http_body() {
        let h = hdrs(None);
        assert_eq!(resolve_proxy_subtype(&h, false), "http");
    }
}

#[cfg(test)]
mod accept_event_stream_tests {
    use super::accept_includes_event_stream;
    use axum::http::{HeaderMap, HeaderValue};

    fn hdrs(accept: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(v) = accept {
            h.insert(
                axum::http::header::ACCEPT,
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn missing_accept_is_false() {
        // Browser GETs without an explicit Accept fall through here
        // and must NOT be treated as SSE — that's the whole point
        // of the disambiguation.
        assert!(!accept_includes_event_stream(&hdrs(None)));
    }

    #[test]
    fn browser_html_accept_is_false() {
        // The realistic Chrome Accept header for a tab pasted
        // with the proxy URL. Must NOT count as SSE.
        assert!(!accept_includes_event_stream(&hdrs(Some(
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        ))));
    }

    #[test]
    fn mcp_sdk_dual_accept_is_true() {
        // Exact value the @modelcontextprotocol StreamableHTTP
        // transport sends. Must count as SSE so we don't drop
        // legitimate stream-opens from the portal's MCPClient.
        assert!(accept_includes_event_stream(&hdrs(Some(
            "application/json, text/event-stream"
        ))));
    }

    #[test]
    fn pure_event_stream_accept_is_true() {
        // Some clients send only text/event-stream — also valid.
        assert!(accept_includes_event_stream(&hdrs(Some(
            "text/event-stream"
        ))));
    }

    #[test]
    fn accept_with_qvalue_parameter_is_recognised() {
        // Quality-value parameter on the SSE entry must not break
        // detection. Real-world: Firefox sometimes appends q=… to
        // every entry.
        assert!(accept_includes_event_stream(&hdrs(Some(
            "application/json;q=0.9, text/event-stream;q=1.0"
        ))));
    }

    #[test]
    fn json_only_accept_is_false() {
        // POST JSON-RPC clients without SSE — those still go
        // through the json_rpc path, but if such a client somehow
        // issued a GET we'd want to flag it as passthrough.
        assert!(!accept_includes_event_stream(&hdrs(Some(
            "application/json"
        ))));
    }

    #[test]
    fn substring_match_does_not_false_positive() {
        // Hypothetical malformed header. The contract is *exact*
        // entry match (after trimming params), not substring,
        // because a substring search would also match
        // "text/event-stream-fake" or similar oddities.
        assert!(!accept_includes_event_stream(&hdrs(Some(
            "text/event-stream-not-really"
        ))));
    }
}

#[cfg(test)]
mod response_content_type_tests {
    use super::response_content_type_is_event_stream;
    use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue};

    fn hdrs(content_type: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(v) = content_type {
            h.insert(CONTENT_TYPE, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn missing_content_type_is_false() {
        // Defensive: an upstream that omitted Content-Type
        // can't claim it's SSE.
        assert!(!response_content_type_is_event_stream(&hdrs(None)));
    }

    #[test]
    fn html_response_is_false() {
        // The AWS Knowledge MCP behavior — HTML on GET. The
        // whole reason this helper exists.
        assert!(!response_content_type_is_event_stream(&hdrs(Some(
            "text/html; charset=utf-8"
        ))));
    }

    #[test]
    fn json_response_is_false() {
        // Some servers respond to GET with JSON-RPC error
        // payloads; not a stream.
        assert!(!response_content_type_is_event_stream(&hdrs(Some(
            "application/json"
        ))));
    }

    #[test]
    fn pure_event_stream_is_true() {
        assert!(response_content_type_is_event_stream(&hdrs(Some(
            "text/event-stream"
        ))));
    }

    #[test]
    fn event_stream_with_charset_param_is_true() {
        // Real upstreams append parameters; the check must
        // tolerate them.
        assert!(response_content_type_is_event_stream(&hdrs(Some(
            "text/event-stream; charset=utf-8"
        ))));
    }

    #[test]
    fn event_stream_uppercase_is_true() {
        // Header values aren't case-sensitive for the
        // media-type token; some upstreams capitalize. The
        // check must be case-insensitive.
        assert!(response_content_type_is_event_stream(&hdrs(Some(
            "Text/Event-Stream"
        ))));
    }

    #[test]
    fn event_stream_substring_does_not_false_positive() {
        // Same defence-in-depth rule as the Accept-side helper.
        assert!(!response_content_type_is_event_stream(&hdrs(Some(
            "text/event-stream-something-else"
        ))));
    }
}

#[cfg(test)]
mod build_target_url_tests {
    //! Unit tests for [`build_target_url`].
    //!
    //! The function is the single source of truth for the inbound→upstream
    //! URL mapping and is heavily relied on by the rest of mcp.rs. These
    //! tests pin down the two dispatch branches (root, sub-path) plus the normalisation behaviour that fixed the v0.7.95
    //! bench finding about `host//mcp` from trailing slashes.
    //!
    //! Test fixtures construct an `McpServer` with the minimum required
    //! fields; the rest are defaulted via the `mk_server` helper. The
    //! macro means the field set can grow without churning every test.
    use super::{build_target_url, upstream_url};
    use crate::models::db::McpServer;

    fn mk_server(base_url: &str, mcp_endpoint_path: Option<&str>) -> McpServer {
        McpServer {
            id: "mcp-test".to_string(),
            tenant_id: "default".to_string(),
            name: "test-server".to_string(),
            base_url: base_url.to_string(),
            mcp_endpoint_path: mcp_endpoint_path.map(String::from),
            auth_type: None,
            auth_token: None,
            timeout: None,
            enabled: true,
            mcp_apps_enabled: None,
            capabilities: None,
            health_status: None,
            idp_id: None,
            max_concurrent_requests: None,
            retry_attempts: None,
            retry_after_ms: None,
            failure_threshold: None,
            recovery_timeout_secs: None,
            wants_listener: None,
            region: None,
            protocol_version: None,
            dialect: None,
            tool_pricing: None,
            trusted_fact_source: false,
            service_oauth_client_id: None,
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Canonical root path (None / Some(""))
    // ──────────────────────────────────────────────────────────────

    #[test]
    fn root_no_endpoint_path_returns_base_url() {
        let s = mk_server("https://knowledge-mcp.global.api.aws", None);
        assert_eq!(
            build_target_url(&s, None),
            "https://knowledge-mcp.global.api.aws/"
        );
    }

    #[test]
    fn root_empty_endpoint_path_returns_base_url() {
        let s = mk_server("https://knowledge-mcp.global.api.aws", Some(""));
        assert_eq!(
            build_target_url(&s, None),
            "https://knowledge-mcp.global.api.aws/"
        );
    }

    #[test]
    fn root_with_leading_slash_endpoint_path() {
        let s = mk_server("https://mcp.deepwiki.com", Some("/mcp"));
        assert_eq!(build_target_url(&s, None), "https://mcp.deepwiki.com/mcp");
    }

    #[test]
    fn root_trims_trailing_slash_on_base_url() {
        // The exact v0.7.95 bench finding: base_url="http://x:8080/"
        // + mcp_endpoint_path="/mcp" used to produce "http://x:8080//mcp".
        let s = mk_server("http://x:8080/", Some("/mcp"));
        assert_eq!(build_target_url(&s, None), "http://x:8080/mcp");
    }

    #[test]
    fn root_inserts_slash_when_endpoint_path_lacks_one() {
        // Operator typed `mcp` (no leading slash). Insert one rather
        // than collapse to `host8080mcp`.
        let s = mk_server("http://x:8080", Some("mcp"));
        assert_eq!(build_target_url(&s, None), "http://x:8080/mcp");
    }

    #[test]
    fn root_trims_trailing_slash_with_no_endpoint_path() {
        let s = mk_server("https://example.com/", None);
        assert_eq!(build_target_url(&s, None), "https://example.com/");
    }

    /// An endpoint path that would move the request to another host when
    /// concatenated (`base@169.254.169.254/…`) is refused (R2-rv1-1); the
    /// audit URL of a refused one is the base, never the joined string.
    #[test]
    fn an_endpoint_path_that_is_not_a_plain_path_is_refused() {
        for path in [
            "@127.0.0.1/",
            "@169.254.169.254/latest",
            "%40127.0.0.1/",
            "\\@127.0.0.1/",
            "/..;@127.0.0.1/",
        ] {
            let s = mk_server("http://a.example", Some(path));
            assert!(upstream_url(&s, None).is_err(), "{path:?}");
            assert_eq!(build_target_url(&s, None), "http://a.example", "{path:?}");
        }
    }

    // ──────────────────────────────────────────────────────────────
    // REST-style passthrough (any other sub-path)
    // ──────────────────────────────────────────────────────────────

    #[test]
    fn rest_passthrough_appends_path_verbatim() {
        let s = mk_server("https://upstream.example.com", Some("/mcp"));
        assert_eq!(
            build_target_url(&s, Some("tools/list")),
            "https://upstream.example.com/tools/list"
        );
    }

    #[test]
    fn rest_passthrough_replaces_endpoint_path_with_client_path() {
        // This is the property the api-programmatic-access guide
        // and the rustdoc both document: client-supplied path
        // REPLACES mcp_endpoint_path rather than stacking on top.
        // So `/v1/proxy/mcp/{id}/foo` against a server with
        // mcp_endpoint_path=/mcp forwards to `<base>/foo`, NOT
        // `<base>/mcp/foo`.
        let s = mk_server("https://mcp.deepwiki.com", Some("/mcp"));
        assert_eq!(
            build_target_url(&s, Some("foo")),
            "https://mcp.deepwiki.com/foo"
        );
    }

    #[test]
    fn rest_passthrough_trims_base_trailing_slash() {
        // Same normalisation must apply to the passthrough branch.
        let s = mk_server("http://x:8080/", Some("/mcp"));
        assert_eq!(
            build_target_url(&s, Some("custom/path")),
            "http://x:8080/custom/path"
        );
    }
}

#[cfg(test)]
mod outbound_accept_enforcement_tests {
    //! Unit tests for [`enforce_mcp_outbound_accept`].
    //!
    //! These tests pin down the proxy's spec-compliance posture on the
    //! outbound MCP leg. The contract under test: regardless of what the
    //! inbound client sent in `Accept`, the outbound `HeaderMap` ends up
    //! with `Accept: application/json, text/event-stream` — which is
    //! exactly what the MCP Streamable HTTP spec (both 2025-03-26
    //! and 2025-06-18) requires the client to advertise.
    //!
    //! Regression context: a v0.7.95 bench against db-mcp (reference
    //! Python MCP SDK upstream) returned `406 Not Acceptable` because
    //! the proxy forwarded the client's `Accept: application/json` only.
    //! These tests prevent that regression class from recurring.

    use super::enforce_mcp_outbound_accept;
    use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};

    const EXPECTED: &str = "application/json, text/event-stream";

    fn accept_value(headers: &HeaderMap) -> &str {
        headers
            .get(ACCEPT)
            .expect("Accept must be present after enforcement")
            .to_str()
            .expect("Accept must be UTF-8 after enforcement")
    }

    #[test]
    fn adds_accept_when_missing() {
        let mut h = HeaderMap::new();
        enforce_mcp_outbound_accept(&mut h);
        assert_eq!(accept_value(&h), EXPECTED);
    }

    #[test]
    fn overrides_json_only_accept() {
        // The exact bug from the bench report: client sent
        // `Accept: application/json` only and the proxy forwarded it
        // verbatim, triggering 406 from spec-compliant upstreams.
        let mut h = HeaderMap::new();
        h.insert(ACCEPT, HeaderValue::from_static("application/json"));
        enforce_mcp_outbound_accept(&mut h);
        assert_eq!(accept_value(&h), EXPECTED);
    }

    #[test]
    fn overrides_wildcard_accept() {
        // Many HTTP clients default to `Accept: */*`. Forwarding that
        // works against lax upstreams but is non-compliant per the
        // strict reading of the specification — overwrite it.
        let mut h = HeaderMap::new();
        h.insert(ACCEPT, HeaderValue::from_static("*/*"));
        enforce_mcp_outbound_accept(&mut h);
        assert_eq!(accept_value(&h), EXPECTED);
    }

    #[test]
    fn overrides_event_stream_only_accept() {
        // Some clients on the SSE listener path advertise only
        // text/event-stream; the spec still requires both.
        let mut h = HeaderMap::new();
        h.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));
        enforce_mcp_outbound_accept(&mut h);
        assert_eq!(accept_value(&h), EXPECTED);
    }

    #[test]
    fn overrides_html_accept_browser_passthrough() {
        // A browser tab pasted the proxy URL — Accept starts with
        // `text/html`. The earlier short-circuit gate rejects browser
        // GETs before this helper runs, but for any POST that slips
        // past with the same header, we still must enforce.
        let mut h = HeaderMap::new();
        h.insert(
            ACCEPT,
            HeaderValue::from_static(
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,*/*;q=0.8",
            ),
        );
        enforce_mcp_outbound_accept(&mut h);
        assert_eq!(accept_value(&h), EXPECTED);
    }

    #[test]
    fn idempotent_when_already_correct() {
        // The reference SDKs send exactly the right value; calling
        // enforce on it should be a no-op (same string in, same string
        // out). Important for log volume: we shouldn't be mutating
        // headers that were already correct.
        let mut h = HeaderMap::new();
        h.insert(ACCEPT, HeaderValue::from_static(EXPECTED));
        enforce_mcp_outbound_accept(&mut h);
        assert_eq!(accept_value(&h), EXPECTED);
    }

    #[test]
    fn does_not_remove_unrelated_headers() {
        // Defensive: enforce must not accidentally clear other
        // headers (Authorization, X-Correlation-ID, etc.). This
        // catches a future regression where someone replaces
        // `.insert(ACCEPT, …)` with something that drains the map.
        let mut h = HeaderMap::new();
        h.insert(
            reqwest::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer sk_brutor_api_test"),
        );
        h.insert(
            reqwest::header::HeaderName::from_static("x-correlation-id"),
            HeaderValue::from_static("abc-123"),
        );
        enforce_mcp_outbound_accept(&mut h);
        assert_eq!(accept_value(&h), EXPECTED);
        assert_eq!(
            h.get(reqwest::header::AUTHORIZATION).unwrap(),
            "Bearer sk_brutor_api_test"
        );
        assert_eq!(h.get("x-correlation-id").unwrap(), "abc-123");
    }
}

/// The `data:` lines of an SSE buffer that carry JSON.
fn sse_json_events(raw: &[u8]) -> Vec<Value> {
    String::from_utf8_lossy(raw)
        .split('\n')
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|json| serde_json::from_str::<Value>(json).ok())
        .collect()
}

/// The names the list items of an SSE-delivered list result carry.
fn sse_item_names(raw: &[u8], json_key: &str, name_field: &str) -> Vec<String> {
    sse_json_events(raw)
        .iter()
        .flat_map(|event| crate::services::mcp_listing::item_names(event, json_key, name_field))
        .collect()
}

/// Keep, in every JSON `data:` line of an SSE buffer, the list items whose
/// name is in `shown` (`mcp_listing::retain_shown`); every other line passes
/// through unchanged.
fn filter_sse_data(
    raw: &[u8],
    cap_type: &str,
    json_key: &str,
    name_field: &str,
    shown: &std::collections::HashSet<String>,
    pricing: &crate::services::tool_pricing::CompiledPricing,
) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw);
    let mut output = String::with_capacity(text.len());
    for line in text.split('\n') {
        match line
            .strip_prefix("data: ")
            .and_then(|json| serde_json::from_str::<Value>(json).ok())
        {
            Some(mut json_val) => {
                crate::services::mcp_listing::retain_shown(
                    &mut json_val,
                    json_key,
                    name_field,
                    shown,
                );
                // Each listed item carries the price its call is charged.
                crate::services::tool_pricing::stamp_list_result(cap_type, &mut json_val, pricing);
                output.push_str("data: ");
                output.push_str(&serde_json::to_string(&json_val).unwrap_or_default());
            }
            None => output.push_str(line),
        }
        output.push('\n');
    }
    output.into_bytes()
}

/// The JSON-RPC response frame (the one with `result` or `error`) of an SSE
/// buffer: the last such `data:` line, as JSON bytes.
fn sse_result_frame(raw: &[u8]) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(raw);
    text.split('\n')
        .filter_map(|line| {
            let json = line.strip_prefix("data:")?;
            let json = json.strip_prefix(' ').unwrap_or(json);
            let v: Value = serde_json::from_str(json).ok()?;
            (v.get("result").is_some() || v.get("error").is_some())
                .then(|| json.as_bytes().to_vec())
        })
        .next_back()
}

/// The `.well-known/*` of a governed route. `oauth-protected-resource` is
/// its RFC 9728 metadata ([`governed_metadata`]); every other name is `404`.
async fn well_known(
    state: &SharedState,
    tenant: Option<axum::Extension<TenantContext>>,
    server_id: &str,
    method: &Method,
    path: &str,
) -> Response {
    if method != Method::GET || path != PROTECTED_RESOURCE_PATH {
        return error_response(StatusCode::NOT_FOUND, "Not found");
    }
    // Public metadata: without a tenant named, the server id's
    // (`services::public_route_tenant`); an id with none is not found, as an
    // unknown server of a named tenant is.
    let tenant_id = match tenant {
        Some(t) => t.tenant_id.clone(),
        None => match crate::services::public_route_tenant::tenant_of(
            state,
            crate::services::mcp_access_token::RouteKind::Mcp,
            server_id,
        )
        .await
        {
            Ok(Some(t)) => t,
            Ok(None) => return error_response(StatusCode::NOT_FOUND, "Not found"),
            Err(e) => return crate::services::db_errors::unavailable("the MCP server", &e),
        },
    };
    match governed_metadata(state, &tenant_id, server_id).await {
        Ok(doc) => Json(doc).into_response(),
        Err(resp) => resp.into(),
    }
}

/// The RFC 9728 protected-resource metadata of the governed route of MCP
/// server `server_id`: for a per-user OAuth server with an identity
/// provider, the governed route is the resource and the gateway's facade
/// for the server and its identity provider the authorization server. Any
/// other server, and an unknown or disabled one, has none (`Err`: `404`).
pub(crate) async fn governed_metadata(
    state: &SharedState,
    tenant_id: &str,
    server_id: &str,
) -> Result<Value, ErrResponse> {
    let server: Option<McpServer> = sqlx::query_as(
        "SELECT * FROM mcp_servers WHERE id = $1 AND tenant_id = $2 AND enabled = true",
    )
    .bind(crate::services::public_route_tenant::bindable(server_id))
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| crate::services::db_errors::unavailable("the MCP server", &e))?;
    let Some((server, idp_id)) = server.and_then(|s| {
        let idp = per_user_idp(&s)?.to_string();
        Some((s, idp))
    }) else {
        return Err(error_response(StatusCode::NOT_FOUND, "Not found").into());
    };
    let mut doc =
        super::oauth::protected_resource_metadata(state, tenant_id, &server.id, &idp_id).await?;
    doc["resource"] = json!(governed_url(state, "mcp", &server.id));
    Ok(doc)
}

/// The answer to a call to governed route `kind` of `id` that names no
/// tenant. A call that carries a credential is refused as the tenant layer
/// refuses a request without a tenant: the server id never stands in for
/// the tenant of a credential. A call that carries none is answered the 401
/// a call without a credential gets, told where the route's protected-
/// resource metadata is when the server id's tenant has it
/// (`services::public_route_tenant`); an unknown or malformed id gets the
/// same 401 without it. Nothing else is ever done with that tenant.
pub(crate) async fn untenanted_call(
    state: &SharedState,
    headers: &HeaderMap,
    caller: &crate::routes::request::Caller,
    kind: crate::services::mcp_access_token::RouteKind,
    id: &str,
) -> Response {
    use crate::services::mcp_access_token::RouteKind;
    use crate::services::public_route_tenant as prt;
    if prt::carries_credential(headers, caller) {
        return crate::middleware::tenant::no_tenant_response();
    }
    let refusal = error_response(
        StatusCode::UNAUTHORIZED,
        &auth::AuthError::Unauthenticated.to_string(),
    );
    let tenant_id = match prt::tenant_of(state, kind, id).await {
        Ok(Some(t)) => t,
        Ok(None) => return refusal,
        Err(e) => return crate::services::db_errors::unavailable("the server", &e),
    };
    let has_metadata = match kind {
        RouteKind::Mcp => governed_metadata(state, &tenant_id, id).await.is_ok(),
        RouteKind::Vmcp => super::vmcp::metadata(state, &tenant_id, id).await.is_ok(),
    };
    if has_metadata {
        with_resource_metadata(refusal, &resource_metadata_url(state, kind.as_str(), id))
    } else {
        refusal
    }
}

/// The root-level form (RFC 9728 §3.1: the well-known name between the host
/// and the resource's path) of the governed routes' protected-resource
/// metadata, nested at `/.well-known/oauth-protected-resource`. Each answers
/// exactly what the route's own `/.well-known/oauth-protected-resource`
/// answers.
pub fn protected_resource_router() -> Router<SharedState> {
    Router::new()
        .route("/v1/proxy/mcp/{server_id}", get(root_protected_resource))
        .route(
            "/v1/proxy/vmcp/{virtual_server_id}",
            get(root_vmcp_protected_resource),
        )
}

#[utoipa::path(
    get,
    path = "/.well-known/oauth-protected-resource/v1/proxy/mcp/{server_id}",
    tag = "MCP",
    summary = "Protected-resource metadata of an MCP server's governed route",
    description = "RFC 9728 metadata of `/v1/proxy/mcp/{server_id}`, at the well-known location \
RFC 9728 defines for it. For a server with per-user OAuth, the governed route is the `resource` and \
the gateway's OAuth facade for the server and its identity provider the authorization server. The \
same document as `/v1/proxy/mcp/{server_id}/.well-known/oauth-protected-resource`. Public: \
without `X-Tenant-ID`, the server's tenant is found from its id; an unknown, disabled or \
malformed id is `404` alike.",
    params(("server_id" = String, Path, description = "MCP server ID")),
    responses(
        (status = 200, description = "The route's protected-resource metadata"),
        (status = 404, description = "Unknown or disabled server, or a server without per-user OAuth"),
    )
)]
pub(crate) async fn root_protected_resource(
    State(state): State<SharedState>,
    tenant: Option<axum::Extension<TenantContext>>,
    Path(server_id): Path<String>,
) -> Response {
    well_known(
        &state,
        tenant,
        &server_id,
        &Method::GET,
        PROTECTED_RESOURCE_PATH,
    )
    .await
}

#[utoipa::path(
    get,
    path = "/.well-known/oauth-protected-resource/v1/proxy/vmcp/{virtual_server_id}",
    tag = "Virtual MCP",
    summary = "Protected-resource metadata of a virtual MCP server",
    description = "RFC 9728 metadata of `/v1/proxy/vmcp/{virtual_server_id}`, at the well-known \
location RFC 9728 defines for it. The same document as \
`/v1/proxy/vmcp/{virtual_server_id}/.well-known/oauth-protected-resource`. Public: without \
`X-Tenant-ID`, the virtual server's tenant is found from its id.",
    params(("virtual_server_id" = String, Path, description = "Virtual MCP server ID")),
    responses(
        (status = 200, description = "The virtual server's protected-resource metadata"),
        (status = 404, description = "Unknown or disabled virtual server, or one without a per-user OAuth member"),
    )
)]
pub(crate) async fn root_vmcp_protected_resource(
    state: State<SharedState>,
    tenant: Option<axum::Extension<TenantContext>>,
    virtual_server_id: Path<String>,
) -> Response {
    super::vmcp::protected_resource(state, tenant, virtual_server_id).await
}

/// Where the protected-resource metadata of governed route `kind` (`mcp`,
/// `vmcp`) of `id` is: its root-level form.
pub(crate) fn resource_metadata_url(state: &SharedState, kind: &str, id: &str) -> String {
    format!(
        "{}/{PROTECTED_RESOURCE_PATH}/v1/proxy/{kind}/{id}",
        address::asked_url(&state.config.public_url).trim_end_matches('/')
    )
}

/// A 401 of a governed route that has an authorization server, told where
/// the route's protected-resource metadata is (RFC 9728 §5.1), so an MCP
/// client can find the authorization server and obtain a credential. The
/// application's challenge layer states the refusal in the same header (or
/// no error, to a call that carried no credential) and keeps this.
pub(crate) fn with_resource_metadata(mut response: Response, url: &str) -> Response {
    let challenge = format!(
        "Bearer realm=\"{}\", resource_metadata=\"{url}\"",
        crate::services::error_envelope::BEARER_REALM
    );
    if let Ok(value) = axum::http::HeaderValue::from_str(&challenge) {
        response
            .headers_mut()
            .insert(axum::http::header::WWW_AUTHENTICATE, value);
    }
    response
}

/// The well-known name of RFC 9728 protected-resource metadata.
pub(crate) const PROTECTED_RESOURCE_PATH: &str = ".well-known/oauth-protected-resource";

/// The identity provider of a per-user OAuth server, if it names one.
pub(crate) fn per_user_idp(server: &McpServer) -> Option<&str> {
    crate::services::member_credentials::is_per_user(server)
        .then_some(server.idp_id.as_deref())
        .flatten()
        .filter(|i| !i.is_empty())
}

/// The public URL of governed route `kind` (`mcp`, `vmcp`) of `id`.
pub(crate) fn governed_url(state: &SharedState, kind: &str, id: &str) -> String {
    format!(
        "{}/v1/proxy/{kind}/{id}",
        address::asked_url(&state.config.public_url).trim_end_matches('/')
    )
}

/// The virtual server whose delegation of the call's MCP access token to
/// member `server_id` the request proves (`x-brutor-vmcp-delegation`, sent by
/// the gateway's own virtual MCP route), if any.
fn mcp_delegation(
    state: &SharedState,
    headers: &HeaderMap,
    tenant_id: &str,
    server_id: &str,
) -> Option<String> {
    let proof = headers
        .get(crate::services::mcp_access_token::DELEGATION_HEADER)?
        .to_str()
        .ok()?;
    let token = headers
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?
        .trim();
    crate::services::mcp_access_token::delegated_by_keyring(
        &state.encryption,
        tenant_id,
        server_id,
        token,
        proof,
        brutor_time::UtcDateTime::now().unix_seconds(),
    )
}

/// The gateway's OAuth facade for `server_id` and its identity provider.
pub(crate) fn facade_url(state: &SharedState, server_id: &str, idp_id: &str) -> String {
    format!(
        "{}/v1/proxy/oauth/{server_id}/{idp_id}",
        address::asked_url(&state.config.public_url).trim_end_matches('/')
    )
}

fn error_response(status: StatusCode, message: &str) -> Response {
    crate::services::error_envelope::canonical_error_response(status, message)
}

/// What a tool result's response path does after the policy attachments.
enum ToolResultJudgement {
    Unchanged,
    /// The JSON-RPC response message with the transformed result (or error).
    Transformed(Value),
    Refused(crate::services::policy_attachments::AttachmentRefusal),
}

/// Judge a `tools/call` JSON-RPC response message: its `result` (or its
/// `error`, judged as an error). A transform is written back in its place.
async fn judge_tool_result(
    state: &SharedState,
    scope: Option<&crate::services::policy_attachments::StepScope>,
    message: &Value,
) -> ToolResultJudgement {
    use crate::services::policy_attachments::{ResponseJudgement, ResponsePoint};
    if scope.is_none() {
        return ToolResultJudgement::Unchanged;
    }
    let (key, is_error) = match (message.get("result"), message.get("error")) {
        (Some(r), _) => (
            "result",
            r.get("isError").and_then(Value::as_bool).unwrap_or(false),
        ),
        (None, Some(_)) => ("error", true),
        (None, None) => ("result", false),
    };
    let value = message.get(key).cloned().unwrap_or(Value::Null);
    match crate::services::policy_attachments::judge_response(
        state,
        scope,
        ResponsePoint::PostToolCall,
        &value,
        is_error,
    )
    .await
    {
        ResponseJudgement::Unchanged => ToolResultJudgement::Unchanged,
        ResponseJudgement::Refused(r) => ToolResultJudgement::Refused(r),
        ResponseJudgement::Transformed(v) => {
            let mut message = message.clone();
            message[key] = v;
            ToolResultJudgement::Transformed(message)
        }
    }
}

/// The JSON-RPC refusal of a tool result the policy attachments refused:
/// the output-guardrail block's shape, with the extension's code.
fn attachment_refusal_body(
    refusal: &crate::services::policy_attachments::AttachmentRefusal,
    request_id: Option<&Value>,
) -> Value {
    let mut body = json!({
        "jsonrpc": "2.0",
        "id": request_id.cloned().unwrap_or(Value::Null),
        "error": {
            "code": JSONRPC_GUARDRAIL_BLOCKED,
            "message": refusal.message(),
            "data": {
                "code": refusal.code,
                "direction": "output",
            }
        }
    });
    if !refusal.policy_ref.is_empty() {
        body["error"]["data"]["policy_ref"] = Value::from(refusal.policy_ref.as_str());
    }
    crate::services::refusal_envelope::attach(&mut body, &refusal.to_refusal());
    body
}

/// A buffered SSE answer as the output guardrails let it through
/// (`mcp_answer::guard_sse`): the bytes to relay, whether it was refused,
/// whether personal data was seen. No output guardrail on the surface: the
/// answer as it came.
async fn guard_sse_relay(
    raw: &[u8],
    configs: &[crate::models::db::GuardrailConfig],
    http_client: &reqwest::Client,
    rpc_id: Option<&Value>,
) -> (Vec<u8>, bool, bool) {
    use crate::services::mcp_answer::{Guarded, guard_sse};
    match guard_sse(raw, configs, "mcp", http_client).await {
        None => (raw.to_vec(), false, false),
        Some((Guarded::Relay { warnings, .. }, relayed)) => {
            for w in &warnings {
                tracing::warn!(target: "guardrails", check=%w.check, surface=%w.surface, direction="output", "{}", w.message);
            }
            (relayed, false, warnings.iter().any(|w| w.check == "pii"))
        }
        Some((Guarded::Block(violation), _)) => {
            tracing::warn!(
                check = %violation.check,
                config = %violation.config_name,
                message = %violation.message,
                "Guardrail violation on MCP SSE output — blocked"
            );
            proxy_metrics::record_guardrail_block("mcp", &violation.check);
            let body = guardrail_violation_body(&violation, rpc_id, "output");
            (
                format!(
                    "event: message\ndata: {}\n\n",
                    serde_json::to_string(&body).unwrap_or_default()
                )
                .into_bytes(),
                true,
                violation.check == "pii",
            )
        }
    }
}

/// The JSON-RPC response message of a buffered SSE `tools/call` answer: the
/// `data:` frame carrying `result` or `error` (progress notifications are
/// not it).
fn sse_tool_result_message(raw: &[u8]) -> Option<Value> {
    use crate::services::mcp_answer::{is_response, parse_sse, read_message};
    parse_sse(raw)
        .ok()?
        .iter()
        .filter_map(|e| e.data.as_deref())
        .filter_map(|data| read_message(data.as_bytes()).ok())
        .find(is_response)
}

/// Replace the JSON-RPC response message of a buffered SSE `tools/call`
/// answer with `message`; every other event is kept as it came (written
/// back as the events the reading found: `mcp_answer::write_sse`).
fn replace_sse_tool_result(raw: &[u8], message: &Value) -> Vec<u8> {
    use crate::services::mcp_answer::{is_response, parse_sse, read_message, write_sse};
    let Ok(mut events) = parse_sse(raw) else {
        return raw.to_vec();
    };
    if let Some(event) = events.iter_mut().find(|e| {
        e.data
            .as_deref()
            .and_then(|d| read_message(d.as_bytes()).ok())
            .is_some_and(|m| is_response(&m))
    }) {
        event.data = Some(message.to_string());
    }
    write_sse(&events)
}

/// JSON-RPC 2.0 server-error code reserved for "server-defined"
/// errors (range -32000 to -32099). Policy denials by the gateway
/// fit cleanly here — they're neither "internal error" (-32603,
/// which implies a bug) nor parse / param errors. We pick -32000
/// as a fixed point so client SDKs can switch on it directly.
const JSONRPC_GUARDRAIL_BLOCKED: i32 = -32000;

/// Build a JSON-RPC 2.0 error response for a guardrail violation
/// on an inbound MCP request. The previous shape (`{"error": {…}}`)
/// was not spec-compliant: a JSON-RPC 2.0 response MUST carry
/// `jsonrpc: "2.0"` AND the request `id` (echoed back so the
/// client can correlate the failure to the call it made). The
/// detailed guardrail attribution (`check`, `guardrail`,
/// `direction`) moves into the spec-defined `data` slot inside
/// `error` — clients that don't care about the detail still see
/// a well-formed JSON-RPC error.
/// Build the JSON-RPC 2.0 body for a guardrail rejection. Pulled
/// out of any one call site so the caller can stash the
/// serialised form on the proxy_log row's `response_body_preview`
/// without re-serialising the same Value. `direction` is "input"
/// (block fired on the request body before forwarding upstream)
/// or "output" (block fired on the upstream's response before
/// returning to the client) — the value surfaces in
/// `error.data.direction` so SIEM-side dashboards can split block
/// volume by side.
fn guardrail_violation_body(
    violation: &guardrails::GuardrailViolation,
    request_id: Option<&Value>,
    direction: &str,
) -> Value {
    json!({
        "jsonrpc": "2.0",
        // `null` is the spec-mandated id for the case where we
        // couldn't parse one out of the request — better than
        // dropping the field entirely.
        "id": request_id.cloned().unwrap_or(Value::Null),
        "error": {
            "code": JSONRPC_GUARDRAIL_BLOCKED,
            "message": violation.message,
            "data": {
                "code": "guardrail_blocked",
                "check": violation.check,
                "guardrail": violation.config_name,
                "direction": direction,
            }
        }
    })
}

/// Extract a JSON-RPC `id` from a request body if it is parseable
/// JSON-RPC. Returns `None` for non-JSON-RPC bodies or bodies that
/// omit `id` (notifications). The id type is opaque per spec
/// (string | number | null) so we pass the raw Value through.
/// A JSON-RPC id as an audit row records it: a string as it is, any other
/// id as its JSON text.
fn rpc_request_id(id: &Value) -> String {
    match id.as_str() {
        Some(s) => s.to_string(),
        None => id.to_string(),
    }
}

fn extract_rpc_id(body: &[u8]) -> Option<Value> {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("id").cloned())
}

fn usage_limit_response(enforcement: &crate::models::proxy::UsageEnforcementResult) -> Response {
    let body = json!({
        "error": enforcement.message.as_deref().unwrap_or("Usage limit exceeded"),
        "usage_limit": {
            "group_id": enforcement.group_id,
            "group_name": enforcement.group_name,
            "limit_type": enforcement.limit_type,
            "current_usage": enforcement.current_usage,
            "max_limit": enforcement.max_limit,
        }
    });
    let retry_after = crate::services::usage::retry_after_seconds_for_limit_type(
        enforcement.limit_type.as_deref(),
    );
    (
        crate::services::limits::refusal_status(enforcement.limit_type.as_deref()),
        [("Retry-After", retry_after.to_string())],
        Json(body),
    )
        .into_response()
}

/// JSON-RPC 2.0 server-defined error code for an MCP rate-limit rejection.
/// Same -32000..-32099 band as a guardrail block; `error.data.code`
/// distinguishes `rate_limit_exceeded` from `guardrail_blocked`.
const JSONRPC_RATE_LIMITED: i32 = -32000;

/// Build the HTTP 429 response for an MCP rate-limit block.
///
/// Carries both layers: HTTP 429 + RFC 6585 `Retry-After` (for proxies and
/// load balancers) and a spec-compliant JSON-RPC 2.0 error envelope in the
/// body (for MCP clients that parse it). The request `id` is echoed so the
/// client can correlate the rejection to the call it made.
/// The JSON-RPC error a system server's tool call is refused with by a rate
/// limit (the answer is a 429).
fn system_tool_rate_limit_body(
    block: &crate::services::usage::McpRateLimitBlock,
    request_id: Option<&Value>,
) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": request_id.cloned().unwrap_or(Value::Null),
        "error": {
            "code": -32000,
            "message": block.message,
            "data": {"rate_limit": {
                "scope": block.scope,
                "limit_type": block.limit_type,
                "retry_after_secs": block.retry_after_secs,
            }}
        }
    })
}

fn mcp_rate_limit_response(
    block: &crate::services::usage::McpRateLimitBlock,
    request_id: Option<&Value>,
) -> Response {
    let body = json!({
        "jsonrpc": "2.0",
        "id": request_id.cloned().unwrap_or(Value::Null),
        "error": {
            "code": JSONRPC_RATE_LIMITED,
            "message": block.message,
            "data": {
                "code": if crate::services::limits::is_unavailable(block.limit_type) {
                    crate::services::limits::LIMITS_UNAVAILABLE
                } else {
                    "rate_limit_exceeded"
                },
                "scope": block.scope,
                "limit_type": block.limit_type,
                "retry_after_secs": block.retry_after_secs,
            }
        }
    });
    (
        crate::services::limits::refusal_status(Some(block.limit_type)),
        [("Retry-After", block.retry_after_secs.max(1).to_string())],
        Json(body),
    )
        .into_response()
}

#[cfg(test)]
mod rate_limit_response_tests {
    use super::{JSONRPC_RATE_LIMITED, mcp_rate_limit_response};
    use crate::services::usage::McpRateLimitBlock;
    use axum::body::to_bytes;
    use axum::http::StatusCode;
    use serde_json::{Value, json};

    fn sample_block() -> McpRateLimitBlock {
        McpRateLimitBlock {
            scope: "group-tool",
            limit_type: "rate",
            retry_after_secs: 12,
            message: "Rate limit exceeded for tool generate_report".to_string(),
        }
    }

    #[tokio::test]
    async fn response_status_is_429_with_retry_after_header() {
        let resp = mcp_rate_limit_response(&sample_block(), Some(&json!(7)));
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry = resp
            .headers()
            .get("Retry-After")
            .and_then(|v| v.to_str().ok())
            .expect("Retry-After header");
        assert_eq!(retry, "12", "Retry-After must echo block.retry_after_secs");
    }

    #[tokio::test]
    async fn retry_after_floors_at_one_second_even_if_block_says_zero() {
        let mut block = sample_block();
        block.retry_after_secs = 0;
        let resp = mcp_rate_limit_response(&block, None);
        let retry = resp.headers().get("Retry-After").unwrap().to_str().unwrap();
        assert_eq!(
            retry, "1",
            "Retry-After must be >= 1 even when block.retry_after_secs is 0"
        );
    }

    #[tokio::test]
    async fn body_is_jsonrpc_envelope_with_echoed_id() {
        let resp = mcp_rate_limit_response(&sample_block(), Some(&json!(42)));
        let body = to_bytes(resp.into_body(), 4096).await.expect("body bytes");
        let v: Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(
            v["id"], 42,
            "the request id must be echoed for client correlation"
        );
        assert_eq!(
            v["error"]["code"], JSONRPC_RATE_LIMITED,
            "error code must be the rate-limit slot in the JSON-RPC server-defined range",
        );
        assert_eq!(v["error"]["data"]["code"], "rate_limit_exceeded");
        assert_eq!(v["error"]["data"]["scope"], "group-tool");
        assert_eq!(v["error"]["data"]["limit_type"], "rate");
        assert_eq!(v["error"]["data"]["retry_after_secs"], 12);
    }

    #[tokio::test]
    async fn missing_request_id_is_null_in_envelope() {
        let resp = mcp_rate_limit_response(&sample_block(), None);
        let body = to_bytes(resp.into_body(), 4096).await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert!(
            v["id"].is_null(),
            "id must be JSON null when no request id supplied"
        );
    }
}

async fn health(State(state): State<SharedState>) -> Json<Value> {
    let db_ok = sqlx::query("SELECT 1").execute(&state.db).await.is_ok();
    Json(json!({
        "status": if db_ok { "healthy" } else { "degraded" },
        "service": "brutor-gateway-core-mcp",
    }))
}

/// The tenant a scope declaration belongs to: the target group's when the
/// call has one, otherwise the caller's.
fn tg_tenant_or(
    target_group: &Option<crate::models::db::ResourceGroup>,
    auth_ctx: &crate::models::auth::AuthContext,
) -> String {
    target_group
        .as_ref()
        .map(|g| g.tenant_id.clone())
        .unwrap_or_else(|| auth_ctx.tenant_id.clone())
}

/// The service token a call carried upstream, as its audit rows record it.
struct UpstreamCredential {
    flow_type: &'static str,
    idp_server_id: String,
}

impl UpstreamCredential {
    fn stamp(this: Option<&Self>, log: &mut crate::models::db::ProxyLogInsert) {
        if let Some(c) = this {
            log.oauth_flow_type = Some(c.flow_type.to_string());
            log.idp_server_id = Some(c.idp_server_id.clone());
        }
    }
}

/// What a refusal row of one MCP request carries.
struct McpRowCtx<'a> {
    /// The call's declared price columns: set on a row written after the
    /// call was dispatched, empty on a refusal before.
    price: crate::services::tool_pricing::PriceColumns,
    /// A dispatched step's record (its id, decisions, event), for its row.
    record: Option<&'a crate::services::action_gate::StepRecord>,
    state: &'a crate::services::SharedState,
    auth_ctx: &'a crate::models::auth::AuthContext,
    headers: &'a HeaderMap,
    method: &'a str,
    target_url: &'a str,
    server_id: &'a str,
    group_id: Option<String>,
    correlation_id: &'a str,
    start: Instant,
    call_chain: &'a CallChain,
    current_task_id_str: &'a str,
    trace_continuity: TraceContinuity,
    trace_root_kind: Option<&'a str>,
}

/// Why an SSE relay stopped before the upstream's end.
enum SseCut {
    /// The answer reached the payload limit (bytes).
    Payload(usize),
    /// The upstream broke off while the relay buffered.
    Upstream(String),
    /// The call's deadline passed.
    Timeout,
    /// The call's tenant was stopped (`services::open_work`).
    TenantStopped(crate::services::tenant_gate::TenantBlock),
}

impl SseCut {
    fn status(&self) -> u16 {
        match self {
            SseCut::TenantStopped(_) => 403,
            SseCut::Timeout => 504,
            _ => 502,
        }
    }

    fn message(&self) -> String {
        match self {
            SseCut::Payload(limit) => {
                format!("The MCP server's answer exceeds the payload limit of {limit} bytes")
            }
            SseCut::Upstream(e) => format!("The MCP server's answer broke off: {e}"),
            SseCut::Timeout => "MCP server timeout".to_string(),
            SseCut::TenantStopped(why) => why.message.clone(),
        }
    }

    /// The JSON-RPC error the stream ends with.
    fn error(&self, id: Option<&Value>) -> Value {
        match self {
            SseCut::Payload(limit) => {
                crate::services::mcp_limits::payload_too_large_error(id, *limit)
            }
            SseCut::TenantStopped(why) => why.rpc_error(id.cloned().unwrap_or(Value::Null)),
            SseCut::Upstream(_) | SseCut::Timeout => json!({
                "jsonrpc": "2.0",
                "id": id.cloned().unwrap_or(Value::Null),
                "error": {"code": -32000, "message": self.message(),
                          "data": {"code": match self {
                              SseCut::Timeout => "timeout",
                              _ => "upstream_error",
                          }}}
            }),
        }
    }
}

/// A request body over the call's payload ceiling: 413, naming the limit,
/// on the record as `payload_limit`.
fn refuse_request_payload(ctx: McpRowCtx<'_>, limit: usize) -> Response {
    let message = format!("The request body exceeds the MCP payload limit of {limit} bytes");
    refusal_row(&ctx, 413, &message, Some("payload_limit"));
    error_response(StatusCode::PAYLOAD_TOO_LARGE, &message)
}

/// A buffered upstream answer that could not be taken: over the payload
/// limit (502, JSON-RPC `payload_too_large`), broken off (502) or past the
/// call's deadline (504). On the record, never an empty answer.
fn refuse_upstream_answer(
    ctx: McpRowCtx<'_>,
    e: crate::services::mcp_limits::BodyReadError,
    rpc_id: Option<&Value>,
) -> Response {
    use crate::services::mcp_limits::BodyReadError;
    ctx.state.mcp_health.record_failure(
        ctx.state.db.clone(),
        &ctx.auth_ctx.tenant_id,
        ctx.server_id,
        &format!("{e:?}"),
    );
    match e {
        BodyReadError::TooLarge(limit) => {
            let body = crate::services::mcp_limits::payload_too_large_error(rpc_id, limit);
            let message = body["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            refusal_row(&ctx, 502, &message, Some("payload_limit"));
            (StatusCode::BAD_GATEWAY, Json(body)).into_response()
        }
        BodyReadError::Upstream(err) => {
            let message = format!("The MCP server's answer broke off: {err}");
            refusal_row(&ctx, 502, &message, None);
            error_response(StatusCode::BAD_GATEWAY, &message)
        }
        BodyReadError::Deadline => {
            refusal_row(&ctx, 504, "MCP server timeout", None);
            error_response(StatusCode::GATEWAY_TIMEOUT, "MCP server timeout")
        }
    }
}

/// The audit row of a call ended by the gateway with `status`.
fn refusal_row(ctx: &McpRowCtx<'_>, status: u16, message: &str, subtype: Option<&str>) {
    proxy_metrics::record_request("mcp", ctx.method, status, "mcp");
    let mut log = proxy_logger::build_proxy_log(
        "mcp",
        ctx.auth_ctx,
        ctx.method,
        "mcp-proxy",
        Some(ctx.target_url),
        Some(ctx.server_id),
        status,
        ctx.start.elapsed().as_secs_f64() * 1000.0,
        false,
        Some(message),
        ctx.correlation_id,
    );
    log.user_agent = extract_user_agent(ctx.headers);
    log.resource_group_id = ctx.group_id.clone();
    log.proxy_subtype = subtype.map(String::from);
    proxy_logger::apply_call_chain(
        &mut log,
        ctx.call_chain,
        ctx.current_task_id_str,
        ctx.trace_continuity,
        ctx.trace_root_kind,
    );
    crate::services::tool_pricing::apply_to_row(&mut log, ctx.price);
    if let Some(record) = ctx.record {
        record.apply_to_row(&mut log);
    }
    ctx.state
        .background_writer
        .write_proxy_log(ctx.state.db.clone(), log);
}

/// A call refused by an MCP limit (`block`): the JSON-RPC 429 of
/// [`mcp_rate_limit_response`], on the record as `rate_limit_{scope}`.
fn refuse_mcp_limit(
    ctx: McpRowCtx<'_>,
    block: &crate::services::usage::McpRateLimitBlock,
    rpc_id: Option<&Value>,
    mcp_method: Option<&str>,
    tool: Option<&str>,
) -> Response {
    let status = crate::services::limits::refusal_status(Some(block.limit_type)).as_u16();
    proxy_metrics::record_request("mcp", ctx.method, status, "n/a");
    let mut log = proxy_logger::build_proxy_log(
        "mcp",
        ctx.auth_ctx,
        ctx.method,
        "mcp-proxy",
        Some(ctx.target_url),
        Some(ctx.server_id),
        status,
        ctx.start.elapsed().as_secs_f64() * 1000.0,
        false,
        Some(&block.message),
        ctx.correlation_id,
    );
    log.user_agent = extract_user_agent(ctx.headers);
    log.resource_group_id = ctx.group_id;
    log.proxy_subtype = Some(format!("rate_limit_{}", block.scope));
    log.mcp_method = mcp_method.map(String::from);
    log.mcp_capability_name = tool.map(String::from);
    proxy_logger::apply_call_chain(
        &mut log,
        ctx.call_chain,
        ctx.current_task_id_str,
        ctx.trace_continuity,
        ctx.trace_root_kind,
    );
    ctx.state
        .background_writer
        .write_proxy_log(ctx.state.db.clone(), log);
    mcp_rate_limit_response(block, rpc_id)
}

/// The guardrail configs could not be read, so the call is refused (fail
/// closed). On the record like every other refusal, sealed
/// `engine_failure`: no policy decided it. A row is written for these 503s too.
fn refuse_unchecked_mcp(ctx: McpRowCtx<'_>, message: &str) -> Response {
    let response = error_response(StatusCode::SERVICE_UNAVAILABLE, message);
    let status = response.status().as_u16();
    proxy_metrics::record_request("mcp", ctx.method, status, "n/a");
    let mut log = proxy_logger::build_proxy_log(
        "mcp",
        ctx.auth_ctx,
        ctx.method,
        "mcp-proxy",
        Some(ctx.target_url),
        Some(ctx.server_id),
        status,
        ctx.start.elapsed().as_secs_f64() * 1000.0,
        false,
        Some(message),
        ctx.correlation_id,
    );
    log.user_agent = extract_user_agent(ctx.headers);
    log.resource_group_id = ctx.group_id;
    log.proxy_subtype = Some(crate::constants::proxy_subtype::ENGINE_FAILURE.to_string());
    proxy_logger::apply_call_chain(
        &mut log,
        ctx.call_chain,
        ctx.current_task_id_str,
        ctx.trace_continuity,
        ctx.trace_root_kind,
    );
    ctx.state
        .background_writer
        .write_proxy_log(ctx.state.db.clone(), log);
    response
}
