// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The MCP servers a runtime credential may use (`GET /v1/proxy/mcp`).
//!
//! What a developer tool is configured with (`brutor mcp available`,
//! `brutor mcp connect`, `brutor setup`): each MCP server and Virtual MCP
//! server whose governed route serves this caller, its URL, how a client
//! authenticates there, and how many tools, resources, prompts and resource
//! templates a call of the caller's is served on it.
//!
//! Nothing here decides access of its own. A server is listed exactly when
//! its route would serve the caller (`mcp_listing::ServerAccess::load`, the
//! MCP route's gates in its order; the Virtual MCP route's switch, enabled
//! row and granting group), and each count is the size of the list that
//! route answers the caller (`ServerAccess::listing`, read in every group
//! that grants the server: a capability one of them allows is served, the
//! allow-wins merge of the call path itself; `vmcp::caller_lists`). A read
//! that fails is the request's error, never a shorter list (fail closed: an
//! outage must not look like "you have no servers").

use std::collections::HashSet;

use serde_json::Value;

use crate::constants;
use crate::models::auth::AuthContext;
use crate::services::SharedState;
use crate::services::mcp_listing::ServerAccess;
use crate::services::tenant_features::{self, Feature};

/// The kind of a listed server, and the route it is reached on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerKind {
    /// An MCP server (`/v1/proxy/mcp/{id}`).
    Mcp,
    /// A Virtual MCP server (`/v1/proxy/vmcp/{id}`).
    Virtual,
}

impl ServerKind {
    /// The route segment (`mcp`, `vmcp`).
    pub fn route(self) -> &'static str {
        match self {
            ServerKind::Mcp => "mcp",
            ServerKind::Virtual => "vmcp",
        }
    }
}

/// How many of each capability the caller is served on a server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub tools: u64,
    pub resources: u64,
    pub prompts: u64,
    pub resource_templates: u64,
}

/// One server the caller may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvailableServer {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub kind: ServerKind,
    /// One of the gateway's own servers (Agent Skills, search, ...).
    pub system: bool,
    /// The upstream needs the person's own OAuth token, which the gateway
    /// holds once they have connected it (the Portal, or the gateway's OAuth
    /// facade): an MCP server with per-user OAuth, or a Virtual MCP server
    /// with such a member.
    pub user_oauth: bool,
    /// The server answers the MCP Skills extension (`skills/list`,
    /// `skills/get`, `resources/read` of `skill://` URIs): the Agent Skills
    /// server of a tenant that switched the extension on.
    pub skills_extension: bool,
    pub counts: Counts,
}

/// `(capability type, key in the stored capabilities, name field)` of what
/// an MCP server offers, as the route decides a call by it.
const OFFERED: [(&str, &str, &str); 4] = [
    ("tool", "tools", "name"),
    ("resource", "resources", "uri"),
    ("prompt", "prompts", "name"),
    ("resource_template", "resource_templates", "uriTemplate"),
];

/// The names of the items under `key` of `capabilities`, by `name_field`.
fn names(capabilities: &Value, key: &str, name_field: &str) -> Vec<String> {
    capabilities
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|i| i.get(name_field).and_then(Value::as_str))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// How many distinct names of `names` are in `shown`.
fn served_count(names: &[String], shown: &HashSet<String>) -> u64 {
    let distinct: HashSet<&String> = names.iter().filter(|n| shown.contains(*n)).collect();
    distinct.len() as u64
}

/// The length of the array under `key` of `lists`.
fn list_len(lists: &Value, key: &str) -> u64 {
    lists
        .get(key)
        .and_then(Value::as_array)
        .map_or(0, |a| a.len() as u64)
}

/// The order of the answer: name, then id (a total order, so pages neither
/// overlap nor skip).
pub fn sort(servers: &mut [AvailableServer]) {
    servers.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
}

/// Every server the caller may use in `tenant_id`, in [`sort`] order, the
/// capability lists read at `depth` (the listing depth of the caller's
/// context: a listing admits no call).
pub async fn available(
    state: &SharedState,
    auth_ctx: &AuthContext,
    tenant_id: &str,
    depth: u32,
) -> Result<Vec<AvailableServer>, sqlx::Error> {
    let mut out = mcp_servers(state, auth_ctx, tenant_id, depth).await?;
    out.extend(virtual_servers(state, auth_ctx, tenant_id, depth).await?);
    sort(&mut out);
    Ok(out)
}

/// The MCP servers whose route serves the caller.
async fn mcp_servers(
    state: &SharedState,
    auth_ctx: &AuthContext,
    tenant_id: &str,
    depth: u32,
) -> Result<Vec<AvailableServer>, sqlx::Error> {
    // The candidates: enabled servers an enabled configuration of the
    // tenant names (a group is granted a server through one, so no other
    // server can be granted). The route's gates decide each below.
    let candidates: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT ms.id FROM mcp_servers ms \
           JOIN server_configs sc ON sc.mcp_server_id = ms.id \
          WHERE ms.tenant_id = $1 AND ms.enabled = true \
            AND sc.tenant_id = $1 AND sc.enabled = true",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await?;
    let mut extension_on: Option<bool> = None;
    let mut out = Vec::new();
    for (id,) in candidates {
        let Some(access) = ServerAccess::load(state, auth_ctx, tenant_id, &id).await? else {
            continue;
        };
        let server = access.server();
        let agent_skills = id.starts_with(constants::system_server::agent_skill::SERVER_ID);
        let capabilities = if agent_skills {
            // The Agent Skills server stores no capabilities: they are the
            // skills its load serves this caller (as the Portal lists it).
            let tools =
                crate::services::system_server::skill_tools_for_caller(&state.db, auth_ctx).await?;
            serde_json::json!({ "tools": tools })
        } else {
            server.capabilities.clone().unwrap_or(Value::Null)
        };
        let mut counts = Counts::default();
        for (capability_type, key, name_field) in OFFERED {
            let names = names(&capabilities, key, name_field);
            if names.is_empty() {
                continue;
            }
            let listing = access
                .listing(state, auth_ctx, tenant_id, capability_type, depth)
                .await;
            let n = served_count(&names, &listing.shown(&names).await);
            match capability_type {
                "tool" => counts.tools = n,
                "resource" => counts.resources = n,
                "prompt" => counts.prompts = n,
                _ => counts.resource_templates = n,
            }
        }
        let skills_extension = if agent_skills {
            match extension_on {
                Some(on) => on,
                None => {
                    let on = tenant_features::status(state, tenant_id)
                        .await?
                        .is_some_and(|s| s.skills_mcp_extension);
                    extension_on = Some(on);
                    on
                }
            }
        } else {
            false
        };
        out.push(AvailableServer {
            id: server.id.clone(),
            name: server.name.clone(),
            description: None,
            kind: ServerKind::Mcp,
            system: constants::system_server::is_system_server(&server.base_url),
            user_oauth: crate::services::member_credentials::is_per_user(server),
            skills_extension,
            counts,
        });
    }
    Ok(out)
}

/// The Virtual MCP servers whose route serves the caller: the tenant's
/// switch on, the row enabled, a group of the caller's that grants it.
async fn virtual_servers(
    state: &SharedState,
    auth_ctx: &AuthContext,
    tenant_id: &str,
    depth: u32,
) -> Result<Vec<AvailableServer>, sqlx::Error> {
    if !tenant_features::of(state, tenant_id)
        .await?
        .allows(Feature::VirtualMcpServers)
    {
        return Ok(Vec::new());
    }
    let rows: Vec<(String, String, Option<String>, Option<Value>)> = sqlx::query_as(
        "SELECT id, name, description, capabilities FROM virtual_servers \
          WHERE tenant_id = $1 AND enabled = true",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await?;
    let mut out = Vec::new();
    for (id, name, description, capabilities) in rows {
        let granting = crate::services::usage::resolve_all_virtual_server_groups(
            &state.db, auth_ctx, tenant_id, &id,
        )
        .await?;
        if granting.is_empty() {
            continue;
        }
        let capabilities = capabilities.unwrap_or(Value::Null);
        let lists =
            crate::routes::vmcp::caller_lists(state, auth_ctx, tenant_id, depth, &capabilities)
                .await?;
        let user_oauth = per_user_member(state, tenant_id, &capabilities).await?;
        out.push(AvailableServer {
            id,
            name,
            description: description.filter(|d| !d.trim().is_empty()),
            kind: ServerKind::Virtual,
            system: false,
            user_oauth,
            skills_extension: false,
            counts: Counts {
                tools: list_len(&lists, "tools"),
                resources: list_len(&lists, "resources"),
                prompts: list_len(&lists, "prompts"),
                resource_templates: list_len(&lists, "resourceTemplates"),
            },
        });
    }
    Ok(out)
}

/// Whether an entry of the virtual server routes to a per-user OAuth server.
async fn per_user_member(
    state: &SharedState,
    tenant_id: &str,
    capabilities: &Value,
) -> Result<bool, sqlx::Error> {
    use crate::services::vmcp_catalog::{Kind, entries};
    let mut ids: Vec<String> = Kind::ALL
        .iter()
        .flat_map(|kind| entries(capabilities, *kind))
        .filter_map(|e| e.get("server_id").and_then(Value::as_str).map(String::from))
        .collect();
    ids.sort();
    ids.dedup();
    if ids.is_empty() {
        return Ok(false);
    }
    let hit: Option<(i32,)> = sqlx::query_as(
        "SELECT 1 FROM mcp_servers WHERE tenant_id = $1 AND id = ANY($2) \
            AND auth_type = $3 LIMIT 1",
    )
    .bind(tenant_id)
    .bind(&ids)
    .bind(crate::services::member_credentials::PER_USER_OAUTH)
    .fetch_optional(&state.db)
    .await?;
    Ok(hit.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn server(id: &str, name: &str) -> AvailableServer {
        AvailableServer {
            id: id.into(),
            name: name.into(),
            description: None,
            kind: ServerKind::Mcp,
            system: false,
            user_oauth: false,
            skills_extension: false,
            counts: Counts::default(),
        }
    }

    #[test]
    fn the_order_is_name_then_id() {
        let mut s = vec![server("b", "x"), server("a", "x"), server("c", "a")];
        sort(&mut s);
        let ids: Vec<&str> = s.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["c", "a", "b"]);
    }

    #[test]
    fn a_count_is_of_the_served_names_each_once() {
        let caps = json!({"tools": [{"name": "a"}, {"name": "b"}, {"name": "a"}, {"other": 1}]});
        let n = names(&caps, "tools", "name");
        assert_eq!(n, ["a", "b", "a"]);
        let shown: HashSet<String> = ["a".to_string()].into();
        assert_eq!(served_count(&n, &shown), 1);
        assert_eq!(served_count(&n, &HashSet::new()), 0);
        // A resource is named by its URI, a template by its URI template.
        let caps = json!({"resources": [{"uri": "file:///a"}], "resource_templates": [{"uriTemplate": "x/{y}"}]});
        assert_eq!(names(&caps, "resources", "uri"), ["file:///a"]);
        assert_eq!(names(&caps, "resource_templates", "uriTemplate"), ["x/{y}"]);
        assert!(names(&Value::Null, "tools", "name").is_empty());
    }

    #[test]
    fn a_kind_names_its_route() {
        assert_eq!(ServerKind::Mcp.route(), "mcp");
        assert_eq!(ServerKind::Virtual.route(), "vmcp");
    }

    #[test]
    fn a_missing_list_counts_zero() {
        assert_eq!(list_len(&json!({"tools": [1, 2]}), "tools"), 2);
        assert_eq!(list_len(&json!({}), "tools"), 0);
    }
}
