// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `GET /v1/proxy/mcp`: the MCP servers and Virtual MCP servers the
//! caller's credential may use, each with its governed URL, how a client
//! authenticates there, and the capability counts the filters allow
//! (`services::mcp_catalog` decides; this module types and pages the
//! answer). The Community analogue of the Portal's `/v1/portal/servers`,
//! for developer tools and the CLI (`brutor mcp available`).

use crate::services::url_params::Query;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::middleware::tenant::TenantContext;
use crate::routes::offset_page::{self, OffsetPageQuery};
use crate::routes::route_helpers;
use crate::services::SharedState;
use crate::services::auth;
use crate::services::mcp_catalog::{self, AvailableServer, ServerKind};

/// The kind of a listed server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpServerKind {
    /// An MCP server, reached at `/v1/proxy/mcp/{id}`.
    Mcp,
    /// A Virtual MCP server, reached at `/v1/proxy/vmcp/{id}`.
    Virtual,
}

/// The MCP transport a client speaks to the governed URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpTransport {
    /// Streamable HTTP (JSON-RPC over POST; a JSON answer or an SSE stream).
    StreamableHttp,
}

/// How a client authenticates to the governed URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpAuthHint {
    /// The header the gateway credential (a runtime API key) is sent in:
    /// `Authorization`, as `Bearer <key>`.
    pub header: String,
    /// The scheme of that header's value (`Bearer`).
    pub scheme: String,
    /// The upstream needs the person's own OAuth token, which the gateway
    /// holds once they have connected it (an MCP server with per-user OAuth,
    /// or a Virtual MCP server with such a member). Calls before that are
    /// refused with the server's authorization challenge.
    pub user_oauth: bool,
    /// The route's RFC 9728 protected-resource metadata, where an MCP
    /// client finds the gateway's authorization server for the server
    /// (MCP servers with per-user OAuth only).
    pub resource_metadata: Option<String>,
}

/// How many of each capability a call of the caller's is served on the
/// server (at once, or after the approval it asks for), as the route's own
/// lists answer the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpCapabilityCounts {
    #[schema(minimum = 0)]
    pub tools: u64,
    #[schema(minimum = 0)]
    pub resources: u64,
    #[schema(minimum = 0)]
    pub prompts: u64,
    #[schema(minimum = 0)]
    pub resource_templates: u64,
}

/// One server the caller may use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpServerEntry {
    /// The server's id (the last segment of its URL).
    pub id: String,
    /// Its name.
    pub name: String,
    /// What it is for, when the administrator wrote it.
    pub description: Option<String>,
    pub kind: McpServerKind,
    /// One of the gateway's own servers (Agent Skills, search, ...).
    pub system: bool,
    /// The governed URL an MCP client is configured with.
    pub url: String,
    pub transport: McpTransport,
    pub auth: McpAuthHint,
    pub capabilities: McpCapabilityCounts,
    /// The server answers the MCP Skills extension (`skills/list`,
    /// `skills/get`, `resources/read` of `skill://` URIs, protocol
    /// revision 2026-07-28): the Agent Skills server of a tenant that
    /// switched the extension on.
    pub skills_extension: bool,
}

/// A page of the servers the caller may use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpServerList {
    /// The page's servers, in the order of their name then id.
    pub servers: Vec<McpServerEntry>,
    /// Every server the caller may use, over all pages.
    #[schema(minimum = 0)]
    pub total: i64,
    /// The most servers this page holds.
    #[schema(minimum = 1)]
    pub limit: i64,
    /// How many servers come before this page.
    #[schema(minimum = 0)]
    pub offset: i64,
}

/// The entry of `server` behind the gateway at `public_url`.
pub fn entry(server: AvailableServer, public_url: &str) -> McpServerEntry {
    let base = public_url.trim_end_matches('/');
    let route = server.kind.route();
    let resource_metadata = (server.user_oauth && server.kind == ServerKind::Mcp).then(|| {
        format!(
            "{base}/{}/v1/proxy/{route}/{}",
            crate::routes::mcp::PROTECTED_RESOURCE_PATH,
            server.id
        )
    });
    McpServerEntry {
        url: format!("{base}/v1/proxy/{route}/{}", server.id),
        kind: match server.kind {
            ServerKind::Mcp => McpServerKind::Mcp,
            ServerKind::Virtual => McpServerKind::Virtual,
        },
        transport: McpTransport::StreamableHttp,
        auth: McpAuthHint {
            header: "Authorization".to_owned(),
            scheme: "Bearer".to_owned(),
            user_oauth: server.user_oauth,
            resource_metadata,
        },
        capabilities: McpCapabilityCounts {
            tools: server.counts.tools,
            resources: server.counts.resources,
            prompts: server.counts.prompts,
            resource_templates: server.counts.resource_templates,
        },
        id: server.id,
        name: server.name,
        description: server.description,
        system: server.system,
        skills_extension: server.skills_extension,
    }
}

fn error_response(status: StatusCode, message: &str) -> Response {
    crate::services::error_envelope::canonical_error_response(status, message)
}

#[utoipa::path(
    get,
    path = "/v1/proxy/mcp",
    tag = "MCP",
    summary = "List the MCP servers this credential may use",
    description = "The MCP servers and Virtual MCP servers whose governed route serves the caller, \
                   decided by the route's own gates (an enabled server, the tenant's switches, the \
                   outbound policy and data residency, and a group of the caller's that grants it), \
                   each with the URL an MCP client is configured with, how it authenticates there, and \
                   how many tools, resources, prompts and resource templates a call of the caller's is \
                   served (read in every group that grants the server: what one of them allows is \
                   served). In the order of name then id; `limit` (1 to 1000, default 1000) and \
                   `offset` choose a page, and `total` counts every server.",
    params(OffsetPageQuery),
    responses(
        (status = 200, description = "The servers", body = McpServerList),
        (status = 400, description = "`limit` outside 1 to 1000 or `offset` below 0"),
        (status = 401, description = "Authentication required"),
        (status = 503, description = "The server list could not be read"),
    ),
    extensions(("x-brutor-pagination" = json!({"style": "offset", "limit_max": 1000, "items": "servers"}))),
    security(("api_key" = []), ("bearer" = []))
)]
pub(crate) async fn list_servers(
    State(state): State<SharedState>,
    client_addr: crate::routes::request::Caller,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
    Query(page): Query<OffsetPageQuery>,
) -> Response {
    let Some(bounds) = page.bounds() else {
        return error_response(StatusCode::BAD_REQUEST, offset_page::BAD_PAGE);
    };
    let tenant_id = match route_helpers::extract_tenant_id(tenant) {
        Ok(t) => t,
        Err(r) => return r.into(),
    };
    let mut auth_ctx = match auth::authenticate_request(
        &headers,
        &tenant_id,
        &state.db,
        &state.credential_verifiers,
        &client_addr,
        true,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(e) => return error_response(e.status_code(), &e.to_string()),
    };
    if let Err(e) = crate::services::identity_policy::judge_call(&state, &mut auth_ctx).await {
        return crate::services::identity_policy::refusal_response(
            &e,
            error_response(e.status_code(), &e.to_string()),
        )
        .await;
    }
    // A listing admits no call: an agent's grants are previewed at the
    // depth its context presents, never shallower than its delegated floor.
    let depth =
        crate::services::run_identity::listing_depth(&state, &auth_ctx, &headers, &tenant_id).await;
    let servers = match mcp_catalog::available(&state, &auth_ctx, &tenant_id, depth).await {
        Ok(s) => s,
        // An unreadable list is an outage, not a caller with no servers.
        Err(e) => return crate::services::db_errors::unavailable("the MCP server list", &e),
    };
    let total = servers.len() as i64;
    let public_url = crate::services::address::gateway_url(&state.config.public_url);
    let entries: Vec<McpServerEntry> = bounds
        .slice(servers)
        .into_iter()
        .map(|s| entry(s, &public_url))
        .collect();
    let body = McpServerList {
        servers: entries,
        total,
        limit: bounds.limit,
        offset: bounds.offset,
    };
    (StatusCode::OK, Json(body)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::mcp_catalog::Counts;

    fn server(kind: ServerKind, user_oauth: bool) -> AvailableServer {
        AvailableServer {
            id: "srv-1".into(),
            name: "Tools".into(),
            description: Some("d".into()),
            kind,
            system: false,
            user_oauth,
            skills_extension: false,
            counts: Counts {
                tools: 3,
                resources: 1,
                prompts: 0,
                resource_templates: 2,
            },
        }
    }

    #[test]
    fn an_mcp_server_is_reached_on_its_governed_route() {
        let e = entry(server(ServerKind::Mcp, false), "https://gw.example/");
        assert_eq!(e.url, "https://gw.example/v1/proxy/mcp/srv-1");
        assert_eq!(e.kind, McpServerKind::Mcp);
        assert_eq!(e.auth.header, "Authorization");
        assert_eq!(e.auth.scheme, "Bearer");
        assert!(!e.auth.user_oauth);
        assert_eq!(e.auth.resource_metadata, None);
        assert_eq!(e.capabilities.tools, 3);
        assert_eq!(e.capabilities.resource_templates, 2);
    }

    #[test]
    fn a_per_user_oauth_server_names_its_protected_resource_metadata() {
        let e = entry(server(ServerKind::Mcp, true), "https://gw.example");
        assert!(e.auth.user_oauth);
        assert_eq!(
            e.auth.resource_metadata.as_deref(),
            Some("https://gw.example/.well-known/oauth-protected-resource/v1/proxy/mcp/srv-1")
        );
    }

    #[test]
    fn a_virtual_server_is_reached_on_the_vmcp_route() {
        let e = entry(server(ServerKind::Virtual, true), "https://gw.example");
        assert_eq!(e.url, "https://gw.example/v1/proxy/vmcp/srv-1");
        assert_eq!(e.kind, McpServerKind::Virtual);
        // A virtual server's members each have their own metadata.
        assert_eq!(e.auth.resource_metadata, None);
        assert!(e.auth.user_oauth);
    }

    #[test]
    fn the_answer_serialises_its_closed_vocabulary() {
        let v =
            serde_json::to_value(entry(server(ServerKind::Virtual, false), "http://g")).unwrap();
        assert_eq!(v["kind"], "virtual");
        assert_eq!(v["transport"], "streamable_http");
    }
}
