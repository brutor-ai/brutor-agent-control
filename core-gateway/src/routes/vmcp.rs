// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//
// Virtual MCP Proxy — aggregates tools/resources from multiple MCP servers
// behind a single endpoint.
//
// Architecture:
//
//   tools/list, resources/list, prompts/list:
//     Per upstream server, the caller is shown what that server's own
//     route would show it (`mcp_listing::server_listing`). The surviving
//     entries are served from the snapshots stored on the virtual server,
//     under their exposed names and with their description overrides
//     (`services::vmcp_catalog`). The operator-written text (an exposed
//     name, a description override) of a tool is scanned with the built-in
//     injection baseline each time it is served (`services::tool_metadata_scan`);
//     a tool whose text it flags is not listed.
//
//   tools/call, resources/read, prompts/get:
//     The client names an item by its EXPOSED name (a resource by its exposed
//     URI). The kind's routing map (`mappings.<kind>`) gives the upstream
//     server and the upstream's own name; the call is renamed and forwarded
//     over the internal loopback to `/v1/proxy/mcp/{upstream_server_id}`,
//     which runs the full `proxy_request()` pipeline (access, guardrails,
//     approvals, OAuth injection, logging). A read answer names the resource
//     by the exposed URI again.
//
// The capabilities JSON shape is the output of
// `app/services/mcp/server/vmcp_normalizer.py` — see that module for
// the canonical contract.

use crate::services::err_response::ErrResponse;
use std::collections::{HashMap, HashSet};
use std::time::Instant;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use serde_json::{Map, Value, json};

use crate::middleware::tenant::TenantContext;
use crate::models::db::VirtualServer;
use crate::services::url_params::Path;
use crate::services::vmcp_catalog::{self, Kind};
use crate::services::{SharedState, auth};

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/health", get(health))
        .route("/{virtual_server_id}", post(proxy))
        .route(
            "/{virtual_server_id}/.well-known/oauth-protected-resource",
            get(protected_resource),
        )
}

/// RFC 9728 protected-resource metadata of a virtual server: the virtual
/// server is the resource, and each of its per-user OAuth members' facades is
/// an authorization server. A call to a member the user has not authorized
/// is refused with that one member's metadata in `WWW-Authenticate`, so a
/// client authorizes the members one by one. A virtual server without a
/// per-user OAuth member has no authorization server: `404`. Served at the
/// route's own `/.well-known/oauth-protected-resource` and at its root-level
/// form (`routes::mcp::protected_resource_router`).
#[utoipa::path(
    get,
    path = "/v1/proxy/vmcp/{virtual_server_id}/.well-known/oauth-protected-resource",
    tag = "Virtual MCP",
    summary = "Protected-resource metadata of a virtual MCP server",
    description = "RFC 9728 metadata of the virtual server: it is the `resource`, and the gateway's \
OAuth facade of each of its per-user OAuth members is an authorization server. Public: without \
`X-Tenant-ID`, the virtual server's tenant is found from its id; an unknown, disabled or malformed \
id is `404` alike.",
    params(("virtual_server_id" = String, Path, description = "Virtual MCP server ID")),
    responses(
        (status = 200, description = "The virtual server's protected-resource metadata"),
        (status = 404, description = "Unknown or disabled virtual server, or one without a per-user OAuth member"),
    )
)]
pub(crate) async fn protected_resource(
    State(state): State<SharedState>,
    tenant: Option<axum::Extension<TenantContext>>,
    Path(virtual_server_id): Path<String>,
) -> Response {
    // Public metadata: without a tenant named, the server id's
    // (`services::public_route_tenant`); an id with none is not found, as an
    // unknown virtual server of a named tenant is.
    let tenant_id = match tenant {
        Some(t) => t.tenant_id.clone(),
        None => match crate::services::public_route_tenant::tenant_of(
            &state,
            crate::services::mcp_access_token::RouteKind::Vmcp,
            &virtual_server_id,
        )
        .await
        {
            Ok(Some(t)) => t,
            Ok(None) => return not_found(),
            Err(e) => return crate::services::db_errors::unavailable("the virtual server", &e),
        },
    };
    match metadata(&state, &tenant_id, &virtual_server_id).await {
        Ok(doc) => Json(doc).into_response(),
        Err(resp) => resp.into(),
    }
}

fn not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "Virtual server not found")
}

/// The protected-resource metadata of virtual server `virtual_server_id`
/// ([`protected_resource`]); `Err` is the answer when it has none.
pub(crate) async fn metadata(
    state: &SharedState,
    tenant_id: &str,
    virtual_server_id: &str,
) -> Result<Value, ErrResponse> {
    let vserver: Option<VirtualServer> = sqlx::query_as(
        "SELECT * FROM virtual_servers WHERE id = $1 AND tenant_id = $2 AND enabled = true",
    )
    .bind(crate::services::public_route_tenant::bindable(
        virtual_server_id,
    ))
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| crate::services::db_errors::unavailable("the virtual server", &e))?;
    let Some(vserver) = vserver else {
        return Err(not_found().into());
    };
    let capabilities = vserver.capabilities.unwrap_or(Value::Null);
    let mut member_ids: Vec<String> = Kind::ALL
        .iter()
        .flat_map(|k| vmcp_catalog::names_by_server(&capabilities, *k).into_keys())
        .collect();
    member_ids.sort();
    member_ids.dedup();
    let members: Vec<crate::models::db::McpServer> = sqlx::query_as(
        "SELECT * FROM mcp_servers WHERE id = ANY($1) AND tenant_id = $2 AND enabled = true \
         ORDER BY id",
    )
    .bind(&member_ids)
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| crate::services::db_errors::unavailable("the virtual server's members", &e))?;
    let authorization_servers: Vec<String> = members
        .iter()
        .filter_map(|m| {
            super::mcp::per_user_idp(m).map(|idp| super::mcp::facade_url(state, &m.id, idp))
        })
        .collect();
    if authorization_servers.is_empty() {
        return Err(error_response(StatusCode::NOT_FOUND, "Not found").into());
    }
    Ok(json!({
        "resource": super::mcp::governed_url(state, "vmcp", &vserver.id),
        "authorization_servers": authorization_servers,
        "bearer_methods_supported": ["header"],
    }))
}

#[utoipa::path(
    post,
    path = "/v1/proxy/vmcp/{virtual_server_id}",
    tag = "Virtual MCP",
    summary = "Virtual MCP server proxy",
    description = "Routes MCP JSON-RPC requests to the appropriate source server based on tool/resource/prompt name.",
    params(
        ("virtual_server_id" = String, Path, description = "Virtual server ID"),
    ),
    responses(
        (status = 200, description = "Aggregated MCP response"),
        (status = 401, description = "Authentication required"),
        (status = 404, description = "Virtual server not found"),
    ),
    security(("api_key" = []), ("bearer" = []))
)]
pub(crate) async fn proxy(
    State(state): State<SharedState>,
    client_addr: crate::routes::request::Caller,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
    Path(virtual_server_id): Path<String>,
    crate::services::strict_json::StrictJson(body): crate::services::strict_json::StrictJson<Value>,
) -> Response {
    let _start = Instant::now();
    let correlation_id = headers
        .get(crate::constants::headers::X_CORRELATION_ID)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let correlation_id = if correlation_id.is_empty() {
        uuid::Uuid::new_v4().to_string()
    } else {
        correlation_id
    };

    let tenant_id = match tenant {
        Some(t) => t.tenant_id.clone(),
        None => {
            return super::mcp::untenanted_call(
                &state,
                &headers,
                &client_addr,
                crate::services::mcp_access_token::RouteKind::Vmcp,
                &virtual_server_id,
            )
            .await;
        }
    };

    // We now USE the auth context (was `_auth_ctx`) for
    // resource-group resolution per upstream. Without this the
    // resource-group capability filter doesn't cascade into VMCP
    // tools/list responses.
    // An access token of the gateway's OAuth facade issued for this virtual
    // server is a credential here (`auth::authenticate_mcp_request`).
    let mcp_route = auth::McpRoute {
        binding: crate::services::mcp_access_token::RouteBinding {
            kind: crate::services::mcp_access_token::RouteKind::Vmcp,
            id: &virtual_server_id,
            delegated_by: None,
        },
        keys: state.oauth_token_manager.mcp_token_keys(),
        public_url: &state.config.public_url,
    };
    let mut auth_ctx = match auth::authenticate_mcp_request(
        &headers,
        &tenant_id,
        &state.db,
        &state.credential_verifiers,
        &client_addr,
        &mcp_route,
    )
    .await
    {
        Ok(ctx) => ctx,
        // Where the virtual server has an authorization server, the 401 says
        // where its metadata is, so an MCP client can obtain a credential.
        Err(e) => {
            let response = error_response(e.status_code(), &e.to_string());
            if response.status() != StatusCode::UNAUTHORIZED {
                return response;
            }
            return match metadata(&state, &tenant_id, &virtual_server_id).await {
                Ok(_) => super::mcp::with_resource_metadata(
                    response,
                    &super::mcp::resource_metadata_url(&state, "vmcp", &virtual_server_id),
                ),
                Err(_) => response,
            };
        }
    };
    if let Err(e) = crate::services::identity_policy::judge_call(&state, &mut auth_ctx).await {
        return crate::services::identity_policy::refusal_response(
            &e,
            error_response(e.status_code(), &e.to_string()),
        )
        .await;
    }

    // The run this call belongs to, resolved now that the caller is
    // authenticated and judged. VMCP is a real governance step (capability
    // filter, OAuth fanout, poison-scan on tool description customization)
    // — the trace UI shows it as a node. The chain is forwarded to the
    // inner MCP proxy via OUTBOUND_CHAIN_HEADERS so the inner route
    // inherits continuity instead of seeing depth-0 / sig_failed.
    let run = match crate::services::run_identity::resolve(&state, &auth_ctx, &headers, &tenant_id)
        .await
    {
        Ok(run) => run,
        Err(refused) => return refused.canonical(),
    };
    let chain_key = crate::services::run_identity::chain_signing_key(&state, &tenant_id);
    // The chain the loopback presents is issued for the caller: the member's
    // route authenticates the caller's own credential, so it verifies there
    // and for no one else, and only until it expires. A caller with no
    // principal holds no chain (nor a handle): the member's route resolves
    // its call as that caller's own, a new root.
    //
    // The chain proves the gateway forwarded the call, not how the caller
    // joined its run: the member's route resolves the step as this one was
    // resolved (a handle as a handle with its AI System, an asserted run or
    // none as such), so a virtual server never turns a run without a handle
    // into a verified chain (`services::carried_continuity`, bound to the
    // chain's signature). Without a key for the chain or for the carried
    // value, no chain is sent: the member then reads the call as the caller presented it, never
    // as a verified chain (fail closed).
    let outbound_chain_owned: Vec<(&'static str, String)> =
        match (run.principal_ref.as_deref(), chain_key.as_ref()) {
            (Some(principal), Some(key)) => {
                let pairs = run.chain.to_header_pairs(
                    key,
                    &crate::services::a2a_delegation::Issue::now(Some(principal)),
                );
                let chain_sig = pairs
                    .iter()
                    .find(|(name, _)| *name == crate::services::a2a_delegation::HEADER_SIG)
                    .map(|(_, sig)| sig.clone())
                    .unwrap_or_default();
                match run.carried_header(&state, &chain_sig, &run.carried()) {
                    Some(carried) => {
                        let mut pairs = pairs;
                        pairs.push(carried);
                        pairs
                    }
                    None => Vec::new(),
                }
            }
            // No principal, or no call-chain key: no chain.
            _ => Vec::new(),
        };

    // Every governed response of this call carries its run, opened in the
    // group that grants the virtual server.
    let mut acting_group_id: Option<String> = None;
    let mut response = async {
        // The tenant's "Virtual MCP servers" switch (`tenant_features`).
        if let Err(sentence) = crate::services::tenant_features::require(
            &state,
            &tenant_id,
            crate::services::tenant_features::Feature::VirtualMcpServers,
        )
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

        // Load virtual server
        let vserver: Option<VirtualServer> = match sqlx::query_as(
            "SELECT * FROM virtual_servers WHERE id = $1 AND tenant_id = $2 AND enabled = true",
        )
        .bind(&virtual_server_id)
        .bind(&tenant_id)
        .fetch_optional(&state.db)
        .await
        {
            Ok(v) => v,
            Err(e) => return crate::services::db_errors::unavailable("the virtual server", &e),
        };

        let vserver = match vserver {
            Some(v) => v,
            None => return error_response(StatusCode::NOT_FOUND, "Virtual server not found"),
        };

        // The virtual server is granted to resource groups as an MCP server is
        // (`server_configs.virtual_server_id`), and the caller must be in one
        // that grants it. Without this any caller of the tenant could use every
        // virtual server, and learn what another group's is made of.
        match crate::services::usage::resolve_all_virtual_server_groups(
            &state.db,
            &auth_ctx,
            &tenant_id,
            &virtual_server_id,
        )
        .await
        {
            Ok(groups) if groups.is_empty() => {
                return error_response(
                    StatusCode::FORBIDDEN,
                    "Access denied: you do not have access to this virtual MCP server",
                );
            }
            Ok(groups) => acting_group_id = groups.first().map(|g| g.id.clone()),
            Err(e) => return crate::services::db_errors::unavailable("virtual server access", &e),
        }

        let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let jsonrpc_id = body.get("id").cloned();
        let capabilities = vserver.capabilities.clone().unwrap_or(json!({}));

        // JSON-RPC 2.0, "Notification": notifications (no `id` field) MUST NOT
        // receive a response. The portal SDK sends `notifications/initialized`
        // right after the initialize handshake; if we 200 it back with a
        // JSON-RPC error envelope (the old `_` arm), the SDK logs it as
        // an error. Detect notifications up-front and short-circuit with
        // 204 — no body, no JSON-RPC envelope.
        let is_notification = jsonrpc_id.is_none() && method.starts_with("notifications/");
        if is_notification {
            return StatusCode::NO_CONTENT.into_response();
        }

        // SEP-2243 — reject requests whose Mcp-Method / Mcp-Name headers
        // contradict the body (400 + -32020). Absent headers (legacy
        // clients) pass; lying headers never do, from any dialect.
        if let Some(reason) = crate::services::mcp_wire::header_body_mismatch(&headers, &body) {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(crate::services::mcp_wire::header_mismatch_error(
                    jsonrpc_id.as_ref(),
                    &reason,
                )),
            )
                .into_response();
        }

        // The MCP Skills extension is not passed through to the members
        // (`services::mcp_skills_ext`): its methods and every request on a
        // `skill://` URI are answered here, before any member is asked.
        if let Some(refusal) = crate::services::mcp_skills_ext::refusal(&body) {
            tracing::warn!(
                virtual_server_id = %virtual_server_id,
                refusal = %refusal.message(),
                "refused an MCP Skills extension request on a virtual MCP server"
            );
            return Json(refusal.response(jsonrpc_id.as_ref())).into_response();
        }

        match method {
            // Dual-era: the VMCP answers `server/discover`
            // (2026-07-28) alongside the legacy `initialize` handshake below.
            "server/discover" => {
                let server_name = format!("Brutor VMCP — {}", vserver.name);
                let result = crate::services::mcp_wire::discover_result(
                    &[
                        crate::constants::mcp_protocol::V2026_07_28,
                        crate::constants::mcp_protocol::V2025_06_18,
                        crate::constants::mcp_protocol::V2025_03_26,
                        crate::constants::mcp_protocol::V2024_11_05,
                    ],
                    json!({
                        "tools": {"listChanged": false},
                        "resources": {"listChanged": false, "subscribe": false},
                        "prompts": {"listChanged": false},
                    }),
                    None,
                    &server_name,
                    env!("CARGO_PKG_VERSION"),
                    // Group-filtered surface → never shared across
                    // authorization contexts.
                    60_000,
                    crate::constants::mcp_protocol::cache_scope::PRIVATE,
                );
                // ttl/scope note: the exposed tool surface is operator-
                // driven; 60s keeps admin edits visible without hammering.
                json_response(jsonrpc_id, result, &correlation_id)
            }
            // VMCPs are aggregators — there is no single upstream to
            // forward `initialize` to. Synthesize a response declaring
            // the three capability families the VMCP fans out to. The
            // actual lists are delivered later via tools/list etc.
            //
            // protocolVersion: echo the client's requested version when
            // it's one we know; fall back to 2024-11-05 (the most-
            // implemented today). The MCP spec lets servers negotiate
            // down, but in practice every modern client accepts any of
            // these three.
            "initialize" => {
                let requested_version =
                    crate::services::mcp_wire::requested_protocol_version(&headers, &body);
                let protocol_version = select_protocol_version(requested_version.as_deref());
                let server_name = format!("Brutor VMCP — {}", vserver.name);
                let result = json!({
                    "protocolVersion": protocol_version,
                    "capabilities": {
                        // listChanged=false: the VMCP's exposed surface
                        // is operator-driven (admin UI), not push from
                        // the upstreams. Re-list on portal reload.
                        "tools": {"listChanged": false},
                        "resources": {"listChanged": false, "subscribe": false},
                        "prompts": {"listChanged": false},
                    },
                    "serverInfo": {
                        "name": server_name,
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                });
                json_response(jsonrpc_id, result, &correlation_id)
            }

            // Liveness check. Spec: empty-object result.
            "ping" => json_response(jsonrpc_id, json!({}), &correlation_id),

            // VMCPs don't model resource templates today — the
            // capability normaliser stores `resource_templates: []`
            // unconditionally. Return an empty list rather than
            // -32601, which some SDKs treat as a hard error mid-handshake.
            "resources/templates/list" => {
                let mut result = json!({"resourceTemplates": []});
                stamp_if_modern(&headers, &body, &mut result);
                json_response(jsonrpc_id, result, &correlation_id)
            }

            "tools/list" | "resources/list" | "prompts/list" => {
                let kind = match method {
                    "tools/list" => Kind::Tools,
                    "resources/list" => Kind::Resources,
                    _ => Kind::Prompts,
                };
                let items = match served(
                    &state,
                    &auth_ctx,
                    &tenant_id,
                    run.depth(),
                    &capabilities,
                    kind,
                )
                .await
                {
                    Ok(items) => items,
                    Err(e) => {
                        return crate::services::db_errors::unavailable("capability filters", &e);
                    }
                };
                let mut result = json!({ kind.key(): items });
                stamp_if_modern(&headers, &body, &mut result);
                json_response(jsonrpc_id, result, &correlation_id)
            }

            "tools/call" | "resources/read" | "prompts/get" => {
                // The chain is propagated onto the internal forward to
                // /v1/proxy/mcp/{id}: the inner route inherits trace continuity
                // instead of minting a fresh root for every delegated call.
                let kind = Kind::of_call(method).unwrap_or(Kind::Tools);
                // A call authenticated with an MCP access token issued for this
                // virtual server is delegated to the member with a proof of it,
                // so the member's route accepts that token for this call alone.
                let delegation = auth_ctx
                    .credential_detail
                    .mcp_access
                    .as_ref()
                    .map(|claims| crate::services::mcp_access_token::Delegation {
                        tenant_id: tenant_id.clone(),
                        virtual_server_id: virtual_server_id.clone(),
                        jti: claims.jti.clone(),
                    });
                // A DPoP-bound call, or one with a client certificate: the
                // client's proof or certificate was verified here, and is
                // never forwarded (the loopback carries neither). Each member
                // is sent this route's record of it instead
                // (`services::carried_possession`).
                let possession = CarriedPossession::of(&headers, &auth_ctx, &virtual_server_id);
                crate::services::call_chain::OUTBOUND_CHAIN_HEADERS
                    .scope(
                        outbound_chain_owned,
                        handle_call(
                            &state,
                            &headers,
                            &correlation_id,
                            &body,
                            &capabilities,
                            kind,
                            jsonrpc_id,
                            Delegated {
                                token: delegation.as_ref(),
                                possession: possession.as_ref(),
                            },
                        ),
                    )
                    .await
            }

            _ => {
                let error = json!({
                    "jsonrpc": "2.0",
                    "id": jsonrpc_id,
                    "error": {
                        "code": -32601,
                        "message": format!("Method not supported: {method}")
                    }
                });
                Json(error).into_response()
            }
        }
    }
    .await;
    crate::services::run_identity::stamp(
        &state,
        response.headers_mut(),
        &run,
        acting_group_id.as_deref(),
    )
    .await;
    response
}

// ---------------------------------------------------------------------------
// tools/list, resources/list, prompts/list: per-upstream capability filtering,
// exposed names and descriptions, the backing call's price
// ---------------------------------------------------------------------------

/// For each upstream server the virtual server's entries of `kind` name,
/// what the caller is shown: the upstream names that server's own route
/// (`/v1/proxy/mcp/{server_id}`, where the call is delegated) would show it
/// (`mcp_listing`), and the server's prices. A server that route refuses the
/// caller shows nothing. Resolved once per upstream server: a 50-tool virtual
/// server with 5 upstreams reads 5 servers' rules, not 50.
async fn shown_by_server(
    state: &SharedState,
    auth_ctx: &crate::models::auth::AuthContext,
    tenant_id: &str,
    // The delegation depth the delegated call is judged at: the request's
    // chain, which the loopback forwards.
    depth: u32,
    capabilities: &Value,
    kind: Kind,
) -> Result<ShownByServer, sqlx::Error> {
    let mut shown = HashMap::new();
    for (server_id, names) in vmcp_catalog::names_by_server(capabilities, kind) {
        let access = crate::services::mcp_listing::ServerAccess::load(
            state, auth_ctx, tenant_id, &server_id,
        )
        .await?;
        let entry = match access {
            Some(access) => Shown {
                names: access
                    .listing(state, auth_ctx, tenant_id, kind.capability_type(), depth)
                    .await
                    .shown(&names)
                    .await,
                pricing: Some(access.server().pricing()),
            },
            None => Shown::default(),
        };
        shown.insert(server_id, entry);
    }
    Ok(ShownByServer(shown))
}

/// What a caller is shown of one backing server's capabilities, and the
/// prices its calls are charged: a virtual server's member is priced by the
/// call it is forwarded as (its backing server's table, its original name).
#[derive(Default)]
struct Shown {
    names: HashSet<String>,
    pricing: Option<std::sync::Arc<crate::services::tool_pricing::CompiledPricing>>,
}

/// [`Shown`] per backing server.
struct ShownByServer(HashMap<String, Shown>);

impl vmcp_catalog::Shows for ShownByServer {
    fn shows(&self, server_id: &str, capability_name: &str) -> bool {
        self.0
            .get(server_id)
            .is_some_and(|shown| shown.names.contains(capability_name))
    }

    /// Stamps the listed item with the price its backing call of
    /// `capability_name` is charged (`tool_pricing::stamp_item`).
    fn complete(&self, kind: Kind, server_id: &str, capability_name: &str, item: &mut Value) {
        let list_kind = match kind {
            Kind::Tools => crate::services::tool_pricing::ListKind::Tools,
            Kind::Resources => crate::services::tool_pricing::ListKind::Resources,
            Kind::Prompts => crate::services::tool_pricing::ListKind::Prompts,
        };
        let price = self
            .0
            .get(server_id)
            .and_then(|shown| shown.pricing.as_deref())
            .and_then(|pricing| list_kind.price(pricing, capability_name));
        crate::services::tool_pricing::stamp_item(item, price, list_kind.per());
    }
}

/// The list of `kind` the caller is served: the items each upstream
/// server's own route would show the caller, under their exposed names and
/// descriptions, priced as their backing calls (`vmcp_catalog::served_list`).
async fn served(
    state: &SharedState,
    auth_ctx: &crate::models::auth::AuthContext,
    tenant_id: &str,
    depth: u32,
    capabilities: &Value,
    kind: Kind,
) -> Result<Vec<Value>, sqlx::Error> {
    let mut shown = shown_by_server(state, auth_ctx, tenant_id, depth, capabilities, kind).await?;
    if kind == Kind::Tools {
        // A tool whose operator-written text is flagged is not shown.
        for (server_id, capability_name) in flagged_tools(tenant_id, capabilities).await {
            if let Some(names) = shown.0.get_mut(&server_id) {
                names.names.remove(&capability_name);
            }
        }
    }
    Ok(vmcp_catalog::served_list(capabilities, kind, &shown))
}

/// The tools of a virtual server whose operator-written text (an exposed
/// name other than the backing tool's, a description override) the built-in
/// injection baseline flags, as `(server_id, capability_name)`. That text
/// reaches the model of every client that lists the tool, so it is scanned
/// each time it is served, guardrails configured or not; a flagged tool is
/// not listed (`tool_metadata_scan`).
async fn flagged_tools(tenant_id: &str, capabilities: &Value) -> HashSet<(String, String)> {
    use crate::services::tool_metadata_scan::{MetadataVerdict, scan, scan_name};
    let mut flagged = HashSet::new();
    for entry in vmcp_catalog::entries(capabilities, Kind::Tools) {
        let (Some(server_id), Some(capability_name)) = (
            entry.get("server_id").and_then(Value::as_str),
            entry.get("capability_name").and_then(Value::as_str),
        ) else {
            continue;
        };
        let renamed = entry
            .get("exposed_name")
            .and_then(Value::as_str)
            .filter(|name| *name != capability_name);
        let description_override = entry.get("description_override").and_then(Value::as_str);
        let mut verdicts = Vec::new();
        if let Some(name) = renamed {
            verdicts.push(("exposed_name", scan_name(name).await));
        }
        if let Some(text) = description_override {
            verdicts.push(("description_override", scan(text).await));
        }
        for (field, verdict) in verdicts {
            if let MetadataVerdict::Flagged {
                detector,
                undecided,
            } = verdict
            {
                tracing::warn!(
                    tenant_id,
                    server_id,
                    capability_name,
                    field,
                    detector,
                    undecided,
                    "a Virtual MCP tool's operator-written text was flagged by the built-in \
                     injection baseline; the tool is not listed"
                );
                flagged.insert((server_id.to_string(), capability_name.to_string()));
                break;
            }
        }
    }
    flagged
}

/// The lists a caller of the virtual server whose capabilities are
/// `capabilities` is answered (`tools/list`, `resources/list`,
/// `prompts/list`, `resources/templates/list`), in one object keyed as the
/// MCP results are. For a surface that describes the virtual server (the
/// Portal's server list) without a round trip; the caller has been granted
/// the virtual server.
pub async fn caller_lists(
    state: &SharedState,
    auth_ctx: &crate::models::auth::AuthContext,
    tenant_id: &str,
    depth: u32,
    capabilities: &Value,
) -> Result<Value, sqlx::Error> {
    let mut out = Map::new();
    for kind in Kind::ALL {
        let items = served(state, auth_ctx, tenant_id, depth, capabilities, kind).await?;
        out.insert(kind.key().to_string(), Value::Array(items));
    }
    out.insert("resourceTemplates".to_string(), json!([]));
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------------------
// tools/call, resources/read, prompts/get: route by the kind's map, rename,
// delegate over the loopback
// ---------------------------------------------------------------------------

async fn handle_call(
    state: &SharedState,
    headers: &HeaderMap,
    correlation_id: &str,
    body: &Value,
    capabilities: &Value,
    kind: Kind,
    jsonrpc_id: Option<Value>,
    delegated: Delegated<'_>,
) -> Response {
    let Some(exposed) = vmcp_catalog::called_name(body, kind).filter(|n| !n.is_empty()) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            &format!("Missing params.{} in the call", kind.name_field()),
        );
    };
    let Some(route) = vmcp_catalog::route(capabilities, kind, exposed) else {
        return tool_not_found_response(jsonrpc_id, exposed);
    };
    // The upstream server knows the item by its own name only.
    let upstream_body = vmcp_catalog::upstream_call(body, kind, &route);
    let response = forward_to_upstream(
        state,
        headers,
        correlation_id,
        &upstream_body,
        &route.server_id,
        delegated,
    )
    .await;
    if kind != Kind::Resources || route.capability_name == exposed {
        return response;
    }
    // A read answer names the resource by the URI the caller asked for.
    let (parts, answer) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(answer, usize::MAX).await else {
        return error_response(
            StatusCode::BAD_GATEWAY,
            "the upstream answer could not be read",
        );
    };
    let Ok(mut value) = serde_json::from_slice::<Value>(&bytes) else {
        return Response::from_parts(parts, axum::body::Body::from(bytes));
    };
    vmcp_catalog::served_read_result(&mut value, &route, exposed);
    let mut response = Response::from_parts(
        parts,
        axum::body::Body::from(serde_json::to_vec(&value).unwrap_or_default()),
    );
    response
        .headers_mut()
        .remove(axum::http::header::CONTENT_LENGTH);
    response
}

// ---------------------------------------------------------------------------
// Shared loopback delegation — the architectural invariant.
// ---------------------------------------------------------------------------

/// What this route proves to each member it delegates a call to.
#[derive(Clone, Copy)]
struct Delegated<'a> {
    /// The delegation of an MCP access token issued for this virtual server.
    token: Option<&'a crate::services::mcp_access_token::Delegation>,
    /// The DPoP proof or the client certificate this route verified.
    possession: Option<&'a CarriedPossession>,
}

/// The possession this route verified, of a call it delegates: what each
/// member's record ([`crate::services::carried_possession`]) is made of.
enum CarriedPossession {
    /// A DPoP-bound Brutor token and its verified proof.
    Dpop {
        tenant_id: String,
        virtual_server_id: String,
        token: String,
        jkt: String,
        agent_id: String,
    },
    /// A verified client certificate (method `mtls`): with the bearer
    /// presented on it, whose agent is the certificate's, or alone.
    Mtls {
        tenant_id: String,
        virtual_server_id: String,
        token: Option<String>,
        agent_id: String,
        identity: std::sync::Arc<crate::mtls::svid::SvidIdentity>,
    },
}

impl CarriedPossession {
    /// The possession of a call authenticated with a DPoP-bound Brutor token
    /// and its verified proof, or with a verified client certificate (and a
    /// bearer of its agent, or none); `None` for every other call. A call
    /// that proved both is carried as DPoP: its scheme at the member needs a
    /// proof or a DPoP record.
    fn of(
        headers: &HeaderMap,
        auth: &crate::models::auth::AuthContext,
        virtual_server_id: &str,
    ) -> Option<Self> {
        use crate::models::auth::AuthType;
        let possession = &auth.credential_detail.possession;
        if let Some(jkt) = possession.dpop_jkt.as_ref() {
            if auth.auth_type != AuthType::BrutorToken {
                return None;
            }
            return Some(Self::Dpop {
                tenant_id: auth.tenant_id.clone(),
                virtual_server_id: virtual_server_id.to_string(),
                token: crate::services::dpop::dpop_scheme_token(headers)?.to_string(),
                jkt: jkt.clone(),
                agent_id: auth.actor_agent_id.clone()?,
            });
        }
        let identity = possession.certificate_identity.clone()?;
        // The bearer presented with the certificate, as the member reads it
        // (`auth::credential_of`); none for the certificate alone.
        let token = match auth.auth_type {
            AuthType::X509Svid => None,
            AuthType::BrutorToken | AuthType::IdpOauth => Some(
                headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(crate::services::auth::credential_of)
                    .filter(|t| !t.is_empty())?
                    .to_string(),
            ),
            _ => return None,
        };
        Some(Self::Mtls {
            tenant_id: auth.tenant_id.clone(),
            virtual_server_id: virtual_server_id.to_string(),
            token,
            agent_id: auth.actor_agent_id.clone()?,
            identity,
        })
    }

    /// The record of this possession for the call of `member` with method
    /// `htm`, made now; `None` without a key or a random id (and the member
    /// then refuses the call: fail closed).
    fn record(&self, state: &SharedState, member: &str, htm: &str) -> Option<String> {
        use crate::services::carried_possession as carried;
        match self {
            Self::Dpop {
                tenant_id,
                virtual_server_id,
                token,
                jkt,
                agent_id,
            } => carried::header(
                &state.encryption,
                tenant_id,
                &carried::Delegation {
                    virtual_server_id,
                    member_server_id: member,
                    htm,
                    access_token: token,
                    jkt,
                    agent_id,
                },
            ),
            Self::Mtls {
                tenant_id,
                virtual_server_id,
                token,
                agent_id,
                identity,
            } => carried::certificate_header(
                &state.encryption,
                tenant_id,
                &carried::CertificateDelegation {
                    virtual_server_id,
                    member_server_id: member,
                    htm,
                    access_token: token.as_deref(),
                    agent_id,
                    identity,
                },
            ),
        }
    }
}

/// The method of every delegated member call: the one a carried
/// possession is made for.
const LOOPBACK_METHOD: reqwest::Method = reqwest::Method::POST;

async fn forward_to_upstream(
    state: &SharedState,
    headers: &HeaderMap,
    correlation_id: &str,
    body: &Value,
    upstream_server_id: &str,
    delegated: Delegated<'_>,
) -> Response {
    let source_url = format!(
        "http://localhost:{}/v1/proxy/mcp/{}",
        state
            .config
            .listen_addr
            .split(':')
            .next_back()
            .unwrap_or("8100"),
        upstream_server_id
    );

    let mut req = state
        .http_client(crate::services::tenant_networks::Purpose::Mcp)
        .request(LOOPBACK_METHOD, &source_url)
        .headers(forward_headers(headers));
    if let Some((name, mark)) = crate::services::address::own_call() {
        req = req.header(name, mark);
    }
    // Emit the verified chain headers
    // when the parent VMCP route set them via task-local.
    if let Some(pairs) = crate::services::call_chain::current_outbound_headers() {
        for (k, v) in pairs {
            req = req.header(k, v);
        }
    }
    // Without a key from the keyring no proof is sent, and the member
    // refuses the token (fail closed).
    if let Some(d) = delegated.token
        && let Some(key) = crate::services::mcp_access_token::delegation_signing_key(
            &state.encryption,
            &d.tenant_id,
        )
    {
        req = req.header(
            crate::services::mcp_access_token::DELEGATION_HEADER,
            crate::services::mcp_access_token::delegation_proof(
                &key.key.expose()[..],
                &d.tenant_id,
                &d.virtual_server_id,
                upstream_server_id,
                &d.jti,
                brutor_time::UtcDateTime::now().unix_seconds(),
            ),
        );
    }
    // A record of the verified DPoP proof or client certificate, for this
    // member alone and once. Without one (no key, no random id) the member
    // refuses the call (fail closed).
    if let Some(p) = delegated.possession
        && let Some(record) = p.record(state, upstream_server_id, LOOPBACK_METHOD.as_str())
    {
        req = req.header(crate::services::carried_possession::HEADER, record);
    }
    let resp = req.json(body).send().await;

    match resp {
        Ok(r) => {
            let status = r.status().as_u16();
            // The backing server's answer names its run policies (a warning,
            // a refusal's requirement, when to retry): the client of the
            // virtual server sees them as a client of the backing one would.
            let passed: Vec<(reqwest::header::HeaderName, reqwest::header::HeaderValue)> = [
                crate::services::run_policy::HEADER_WARNING,
                crate::services::run_policy::HEADER_REQUIREMENT,
                "retry-after",
            ]
            .iter()
            .filter_map(|name| {
                let name = reqwest::header::HeaderName::from_static(name);
                r.headers().get(&name).map(|v| (name, v.clone()))
            })
            .collect();
            let body_bytes = r.bytes().await.unwrap_or_default();
            let axum_status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut builder = axum::response::Response::builder()
                .status(axum_status)
                .header("content-type", "application/json")
                .header(crate::constants::headers::X_CORRELATION_ID, correlation_id);
            for (name, value) in passed {
                builder = builder.header(name.as_str(), value.as_bytes());
            }
            builder
                .body(axum::body::Body::from(body_bytes))
                .unwrap_or_else(|_| {
                    error_response(StatusCode::INTERNAL_SERVER_ERROR, "response build failed")
                })
        }
        Err(e) => error_response(StatusCode::BAD_GATEWAY, &e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn json_response(jsonrpc_id: Option<Value>, result: Value, correlation_id: &str) -> Response {
    let response = json!({
        "jsonrpc": "2.0",
        "id": jsonrpc_id,
        "result": result,
    });
    let mut resp = Json(response).into_response();
    if let Ok(value) = correlation_id.parse() {
        resp.headers_mut()
            .insert(crate::constants::headers::X_CORRELATION_ID, value);
    }
    resp
}

fn tool_not_found_response(jsonrpc_id: Option<Value>, name: &str) -> Response {
    let error = json!({
        "jsonrpc": "2.0",
        "id": jsonrpc_id,
        "error": {
            "code": -32601,
            "message": format!("Capability '{name}' not found on this virtual server")
        }
    });
    Json(error).into_response()
}

fn forward_headers(headers: &HeaderMap) -> reqwest::header::HeaderMap {
    let mut out = reqwest::header::HeaderMap::new();
    for (key, value) in headers.iter() {
        let key_str = key.as_str().to_lowercase();
        if matches!(
            key_str.as_str(),
            "authorization"
                | "x-gateway-authorization"
                | "x-api-key"
                | "x-tenant-id"
                | "x-correlation-id"
                | "content-type"
                // Gateway-internal, and this hop is still
                // inside the gateway.
                //
                // Dropping `x-approval-token` meant an approval-required tool
                // could never be executed through a virtual server: the
                // retry's one-time token never reached `/v1/proxy/mcp`, so the
                // call re-enqueued forever and the human's approval bought
                // nothing. Dropping `x-resource-group` silently widened
                // capability filtering from the caller's active workspace to
                // the allow-wins union of every group they belong to — the
                // quieter of the two, and the worse.
                | "x-resource-group"
                | "x-approval-token"
                // The scope the caller declares for its run: the member's
                // data scope judges the call by it. Dropped, every scoped
                // call through a virtual server was refused as unbound.
                | crate::services::data_scope::SCOPE_HEADER
                // The conversation the caller asserts: the member derives the
                // same session from it (bound to the same principal, so a
                // caller cannot name another's). Dropped, the member's row
                // named no conversation and the conversation's cost ceiling
                // never bound a priced call through a virtual server.
                | crate::services::a2a_delegation::HEADER_SESSION_ID
                // The skill activation the call presents: the member verifies
                // it against its server state (tenant MAC, run, principal,
                // row, lifetime) as on a direct call, and the MCP route strips
                // it before anything leaves the gateway. Dropped, a system
                // that requires handles refused every call through a virtual
                // server, and no call through one was attributed to its skill.
                | crate::services::skill_activation::HEADER
                // A Portal session is a cookie, guarded by its CSRF header and
                // checked against its origin: the inner call is made as the
                // same person, so each member is served with that person's own
                // credential for it. The MCP route strips all three before
                // anything leaves the gateway.
                | "cookie"
                | "x-csrf-token"
                | "origin"
                // The caller's implementation carriers. This hop
                // is still inside the gateway, so the inner MCP route must
                // see what the caller declared to record the same release;
                // it strips `baggage` before anything leaves the gateway.
                | "user-agent"
                | crate::constants::agent_impl::headers::BAGGAGE
                | crate::constants::agent_impl::headers::X_BRUTOR_AGENT_NAME
                | crate::constants::agent_impl::headers::X_BRUTOR_AGENT_VERSION
                | crate::constants::agent_impl::headers::X_BRUTOR_AGENT_BUILD
                | crate::constants::agent_impl::headers::X_BRUTOR_CLIENT
        ) && let Ok(name) = reqwest::header::HeaderName::from_bytes(key.as_ref())
        {
            // Every value, in order: the member judges a repeated header as
            // a direct call's route does (two skill activation handles are
            // forged), never one value the loopback picked for it.
            out.append(name, value.clone());
        }
    }
    out
}

fn error_response(status: StatusCode, message: &str) -> Response {
    crate::services::error_envelope::canonical_error_response(status, message)
}

async fn health(State(_state): State<SharedState>) -> Json<Value> {
    Json(json!({
        "status": "healthy",
        "service": "brutor-gateway-core-vmcp",
    }))
}

/// Pick the protocol version the VMCP advertises on `initialize`.
///
/// Real MCP clients send their preferred version in
/// `params.protocolVersion`. If it's a value we know we can speak,
/// echo it (every modern client accepts the echo). Otherwise fall
/// back to `2024-11-05` — the most widely-implemented version
/// across real-world clients today.
///
/// Extracted as a pure helper so the dispatch arm stays tidy AND
/// the version-pinning policy has a dedicated unit-test surface.
/// Stamp `resultType` + cache metadata on a synthesized
/// list result when (and only when) the request speaks the modern
/// dialect. VMCP surfaces are group-
/// filtered → always `private`, short TTL so admin edits stay visible.
fn stamp_if_modern(headers: &HeaderMap, body: &Value, result: &mut Value) {
    if crate::services::mcp_wire::is_stateless_request(headers, body) {
        crate::services::mcp_wire::stamp_modern_result(
            result,
            Some((60_000, crate::constants::mcp_protocol::cache_scope::PRIVATE)),
        );
    }
}

fn select_protocol_version(requested: Option<&str>) -> &'static str {
    use crate::constants::mcp_protocol as v;
    match requested {
        Some(v::V2024_11_05) => v::V2024_11_05,
        Some(v::V2025_03_26) => v::V2025_03_26,
        Some(v::V2025_06_18) => v::V2025_06_18,
        // A client may send `initialize` while requesting the newest
        // version it knows; the VMCP is dual-era, so echo 2026-07-28.
        Some(v::V2026_07_28) => v::V2026_07_28,
        _ => v::V2024_11_05,
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_protocol_version_echoes_known_versions() {
        assert_eq!(select_protocol_version(Some("2024-11-05")), "2024-11-05");
        assert_eq!(select_protocol_version(Some("2025-03-26")), "2025-03-26");
        assert_eq!(select_protocol_version(Some("2025-06-18")), "2025-06-18");
    }

    #[test]
    fn select_protocol_version_falls_back_for_unknown() {
        assert_eq!(select_protocol_version(Some("1999-01-01")), "2024-11-05");
        assert_eq!(select_protocol_version(Some("")), "2024-11-05");
    }

    #[test]
    fn select_protocol_version_falls_back_when_missing() {
        assert_eq!(select_protocol_version(None), "2024-11-05");
    }

    /// Dual-era: 2026-07-28 is echoed when requested (the flag
    /// that gated this is gone), and nothing else is widened.
    #[test]
    fn select_protocol_version_echoes_2026_07_28() {
        assert_eq!(select_protocol_version(Some("2026-07-28")), "2026-07-28");
        assert_eq!(select_protocol_version(Some("1999-01-01")), "2024-11-05");
    }

    /// The loopback carries a browser session (its cookie, CSRF header and
    /// origin) to the inner MCP route, so the inner call is the same person's.
    #[test]
    fn the_loopback_carries_the_browser_session() {
        let mut h = HeaderMap::new();
        h.insert("cookie", "brutor_session=s".parse().unwrap());
        h.insert("x-csrf-token", "c".parse().unwrap());
        h.insert("origin", "https://portal.example".parse().unwrap());
        h.insert("x-unrelated", "u".parse().unwrap());
        let out = forward_headers(&h);
        assert_eq!(out.get("cookie").unwrap(), "brutor_session=s");
        assert_eq!(out.get("x-csrf-token").unwrap(), "c");
        assert_eq!(out.get("origin").unwrap(), "https://portal.example");
        assert!(out.get("x-unrelated").is_none());
    }

    /// The loopback carries the scope the caller declares for its run, so
    /// the member's data scope judges the call by it.
    #[test]
    fn the_loopback_carries_the_runs_declared_scope() {
        let mut h = HeaderMap::new();
        h.insert(
            crate::services::data_scope::SCOPE_HEADER,
            "customer=C0001".parse().unwrap(),
        );
        let out = forward_headers(&h);
        assert_eq!(
            out.get(crate::services::data_scope::SCOPE_HEADER).unwrap(),
            "customer=C0001"
        );
    }

    /// The loopback carries the conversation the caller asserts, so the
    /// member's row names it and its cost ceiling binds the call.
    #[test]
    fn the_loopback_carries_the_conversation() {
        let mut h = HeaderMap::new();
        h.insert(
            crate::services::a2a_delegation::HEADER_SESSION_ID,
            "chat-1".parse().unwrap(),
        );
        let out = forward_headers(&h);
        assert_eq!(
            out.get(crate::services::a2a_delegation::HEADER_SESSION_ID)
                .unwrap(),
            "chat-1"
        );
    }

    /// The loopback carries the skill activation the call presents, so the
    /// member verifies it and attributes the call to it.
    #[test]
    fn the_loopback_carries_the_skill_activation() {
        let mut h = HeaderMap::new();
        h.insert(
            crate::services::skill_activation::HEADER,
            "bsa_v1.k.i.m".parse().unwrap(),
        );
        let out = forward_headers(&h);
        assert_eq!(
            out.get(crate::services::skill_activation::HEADER).unwrap(),
            "bsa_v1.k.i.m"
        );
    }

    /// Every value of a passed header reaches the member, in order: a header
    /// the member refuses when repeated is refused through the loopback too,
    /// never collapsed to one value the member would accept.
    #[test]
    fn the_loopback_keeps_every_value_of_a_header() {
        let mut h = HeaderMap::new();
        h.append(
            crate::services::skill_activation::HEADER,
            "a".parse().unwrap(),
        );
        h.append(
            crate::services::skill_activation::HEADER,
            "b".parse().unwrap(),
        );
        h.append("x-approval-token", "t1".parse().unwrap());
        h.append("x-approval-token", "t2".parse().unwrap());
        let out = forward_headers(&h);
        for (name, want) in [
            (crate::services::skill_activation::HEADER, ["a", "b"]),
            ("x-approval-token", ["t1", "t2"]),
        ] {
            let got: Vec<_> = out.get_all(name).iter().collect();
            assert_eq!(got, want, "{name}");
        }
    }

    /// The client's DPoP proof is never passed to a member: it is bound to
    /// the virtual route. Nor is a carried possession the caller sent: the
    /// loopback carries only the one the virtual route makes for it.
    #[test]
    fn the_loopback_never_forwards_a_proof_or_a_callers_carried_possession() {
        let mut h = HeaderMap::new();
        h.insert("authorization", "DPoP t".parse().unwrap());
        h.insert(crate::services::dpop::DPOP_HEADER, "p".parse().unwrap());
        h.insert(
            crate::services::carried_possession::HEADER,
            "v1.dpop.forged".parse().unwrap(),
        );
        let out = forward_headers(&h);
        assert_eq!(out.get("authorization").unwrap(), "DPoP t");
        assert!(out.get(crate::services::dpop::DPOP_HEADER).is_none());
        assert!(
            out.get(crate::services::carried_possession::HEADER)
                .is_none()
        );
    }
}
