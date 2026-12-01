// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What a caller is shown of an MCP server's capabilities.
//!
//! A list response (`tools/list`, `resources/list`, `prompts/list`,
//! `resources/templates/list`) is filtered to the capabilities whose call
//! (`tools/call`, `resources/read`, `prompts/get`) would be served to the same
//! caller, at once or after the approval it asks for, by the same rules the
//! call is decided by:
//!
//! - the capability filters of the caller's groups, the groups' defaults and
//!   the server's ceiling ([`CapabilityRules`], the reading the call's
//!   `usage::check_mcp_capability_access_with_hold_window` makes);
//! - an agent's own grants and autonomy ([`AgentGate`], the reading the
//!   call's `agent_authz::decide_for_agent` makes); a dry-run agent's
//!   would-block is served, so shown;
//! - any other caller's AI System autonomy (`autonomy::group_verdict`, the
//!   reading the call's `autonomy::enforce_for_group` makes).
//!
//! The list once read the filters alone, with "no filter row means allow
//! all": a group default or the server ceiling that refuses a tool, and an
//! agent's grants that do not allow it, still listed it.
//!
//! What changes from one call to the next (a run's budget, a grant's rate) is
//! not weighed: the list shows what the caller may call, not what is left of
//! its limits.

use std::collections::HashSet;

use serde_json::Value;

use crate::models::auth::AuthContext;
use crate::models::db::ResourceGroup;
use crate::services::SharedState;
use crate::services::agent_authz::{AgentGate, GrantRequirement, ToolRisk};
use crate::services::usage::CapabilityRules;

/// The agent-grant action type of every MCP capability call.
pub const MCP_ACTION: &str = "mcp_tool";

/// `(capability type, list key, name field)` of a list method, `None` for any
/// other method.
pub fn list_spec(rpc_method: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match rpc_method {
        "tools/list" => Some(("tool", "tools", "name")),
        "resources/list" => Some(("resource", "resources", "uri")),
        "prompts/list" => Some(("prompt", "prompts", "name")),
        "resources/templates/list" => {
            Some(("resource_template", "resourceTemplates", "uriTemplate"))
        }
        _ => None,
    }
}

/// The risk of the capability `name` of the server `server_id`, as its call
/// resolves it: a tool's classes from a definition of it
/// (`tool_risk::resolve`: the discovered capabilities, then the definitions
/// read again, the gateway's last relayed listing and the latest snapshot),
/// unknown when nothing defines it (a grant denying tool risk refuses it,
/// autonomy treats it as side-effecting); any other capability is not a
/// tool. The call path and the list both read it here, so a list shows a
/// tool exactly when its call would be served.
pub async fn capability_risk(
    db: &sqlx::PgPool,
    tenant_id: &str,
    server_id: &str,
    capabilities: Option<&Value>,
    capability_type: &str,
    name: &str,
) -> ToolRisk {
    if capability_type != "tool" {
        return ToolRisk::NotATool;
    }
    crate::services::tool_risk::resolve(db, tenant_id, server_id, capabilities, name).await
}

/// The list items of a JSON-RPC list result: `result.<key>`, else a
/// top-level `<key>`.
pub fn list_items_mut<'a>(json: &'a mut Value, json_key: &str) -> Option<&'a mut Vec<Value>> {
    if json
        .get("result")
        .and_then(|r| r.get(json_key))
        .is_some_and(Value::is_array)
    {
        return json
            .get_mut("result")
            .and_then(|r| r.get_mut(json_key))
            .and_then(Value::as_array_mut);
    }
    json.get_mut(json_key).and_then(Value::as_array_mut)
}

/// The names the items of a list result carry.
pub fn item_names(json: &Value, json_key: &str, name_field: &str) -> Vec<String> {
    let items = json
        .get("result")
        .and_then(|r| r.get(json_key))
        .and_then(Value::as_array)
        .or_else(|| json.get(json_key).and_then(Value::as_array));
    items
        .into_iter()
        .flatten()
        .filter_map(|item| item.get(name_field).and_then(Value::as_str))
        .map(str::to_owned)
        .collect()
}

/// Keep the items whose name is in `shown`. An item with no name is kept
/// (it names nothing a call could reach).
pub fn retain_shown(json: &mut Value, json_key: &str, name_field: &str, shown: &HashSet<String>) {
    if let Some(items) = list_items_mut(json, json_key) {
        items.retain(|item| {
            item.get(name_field)
                .and_then(Value::as_str)
                .is_none_or(|n| shown.contains(n))
        });
    }
}

/// Whose plane decides beside the capability rules.
#[derive(Debug, Clone)]
enum Actor {
    /// An agent: its grants and autonomy, at the request's delegation depth.
    Agent { gate: AgentGate, depth: u32 },
    /// Any other caller: the autonomy of the AI System its call runs in
    /// (`None`: an unattributed call, which no autonomy applies to).
    Caller {
        autonomy: Option<crate::services::autonomy::Resolution>,
    },
    /// The agent's grants could not be read: its calls are refused
    /// (`agent_authz_unavailable`), so nothing is shown (fail closed).
    Unreadable,
}

/// The rules a list of one capability type of one server is filtered by,
/// read once (before a stream starts). A tool's risk is resolved per name as
/// its call resolves it (`capability_risk`), from the cached definitions
/// first.
#[derive(Debug, Clone)]
pub struct CapabilityListing {
    db: sqlx::PgPool,
    tenant_id: String,
    server_id: String,
    capability_type: String,
    capabilities: Option<Value>,
    rules: CapabilityRules,
    actor: Actor,
}

impl CapabilityListing {
    /// Read the rules for `auth_ctx` listing `capability_type` on the server
    /// `server_id` whose discovered capabilities are `capabilities`.
    /// `capability_groups` and `autonomy_group` are the groups the call's
    /// capability check and autonomy gate use; `depth` is the request's
    /// delegation depth.
    pub async fn load(
        state: &SharedState,
        auth_ctx: &AuthContext,
        tenant_id: &str,
        server_id: &str,
        capabilities: Option<&Value>,
        capability_type: &str,
        capability_groups: &[ResourceGroup],
        autonomy_group: Option<&str>,
        depth: u32,
    ) -> Self {
        let rules =
            CapabilityRules::load(&state.db, server_id, capability_type, capability_groups).await;
        let actor = match auth_ctx.actor_agent_id.as_deref() {
            Some(agent_id) => match AgentGate::load(
                &state.db,
                tenant_id,
                agent_id,
                MCP_ACTION,
                GrantRequirement::Required,
            )
            .await
            {
                Ok(gate) => Actor::Agent { gate, depth },
                Err(e) => {
                    tracing::error!(error = %e, agent = %agent_id, "agent authz lookup failed; the list shows nothing (fail closed)");
                    Actor::Unreadable
                }
            },
            None => Actor::Caller {
                autonomy: match autonomy_group {
                    Some(group) => Some(
                        crate::services::autonomy::resolve_for_group(&state.db, tenant_id, group)
                            .await,
                    ),
                    None => None,
                },
            },
        };
        Self {
            db: state.db.clone(),
            tenant_id: tenant_id.to_string(),
            server_id: server_id.to_string(),
            capability_type: capability_type.to_string(),
            capabilities: capabilities.cloned(),
            rules,
            actor,
        }
    }

    /// The names of `names` whose call would be served.
    pub async fn shown(&self, names: &[String]) -> HashSet<String> {
        let mut shown = HashSet::new();
        for name in names {
            if self.is_shown(name).await {
                shown.insert(name.clone());
            }
        }
        shown
    }

    async fn is_shown(&self, name: &str) -> bool {
        if !self.rules.listed(name) {
            return false;
        }
        let risk = capability_risk(
            &self.db,
            &self.tenant_id,
            &self.server_id,
            self.capabilities.as_ref(),
            &self.capability_type,
            name,
        )
        .await;
        match &self.actor {
            // The grants name the server and the capability.
            Actor::Agent { gate, depth } => {
                gate.would_serve(
                    &crate::services::agent_authz::mcp_target(&self.server_id, name),
                    *depth,
                    &risk,
                )
                .await
            }
            Actor::Unreadable => false,
            Actor::Caller { autonomy } => !matches!(
                autonomy
                    .as_ref()
                    .map(|r| crate::services::autonomy::group_verdict(
                        r,
                        MCP_ACTION,
                        risk.classes()
                    )),
                Some(crate::services::autonomy::Verdict::Deny(_))
            ),
        }
    }

    /// How a call of a shown `capability_name` is served by the capability
    /// rules: at once, or after an approval (with the window the rules
    /// state, if any). The other planes (an agent's grants, autonomy) only
    /// hide; they are weighed by [`Self::shown`].
    pub fn access(
        &self,
        capability_name: &str,
    ) -> crate::services::usage::CapabilityAccessResolution {
        self.rules.decide(capability_name)
    }

    /// Filter a JSON list response in place.
    pub async fn filter(&self, json: &mut Value, json_key: &str, name_field: &str) {
        let names = item_names(json, json_key, name_field);
        let shown = self.shown(&names).await;
        retain_shown(json, json_key, name_field, &shown);
    }
}

/// The group whose AI System's autonomy judges a capability call of a caller
/// that is not an agent: the group the call runs in, else a group-scoped
/// key's group, else the caller's active group.
pub fn autonomy_group<'a>(
    auth_ctx: &'a AuthContext,
    target_group: Option<&'a ResourceGroup>,
) -> Option<&'a str> {
    target_group
        .map(|g| g.id.as_str())
        .or(auth_ctx.api_key_group_id.as_deref())
        .or(auth_ctx.resolved_group_id.as_deref())
}

/// The groups a capability call's filters are read in: the groups that
/// grant the server, narrowed to the caller's active workspace when it is
/// one of them (the active group of a portal user, a group-scoped key's
/// group, an agent's acting group). Without the narrowing the filter is
/// allow-wins merged across every group the user belongs to, so a
/// less-restricted sibling workspace re-enables tools the active workspace
/// disabled. A bogus or absent active group falls back to the full set.
pub fn capability_groups(
    auth_ctx: &AuthContext,
    granting_groups: Vec<ResourceGroup>,
) -> Vec<ResourceGroup> {
    match auth_ctx.active_resource_group() {
        Some(active) => {
            let scoped: Vec<_> = granting_groups
                .iter()
                .filter(|g| g.id == active)
                .cloned()
                .collect();
            if scoped.is_empty() {
                granting_groups
            } else {
                scoped
            }
        }
        None => granting_groups,
    }
}

/// What the route of an MCP server (`/v1/proxy/mcp/{server_id}`) decides
/// about a caller before it looks at any capability: whether it serves the
/// caller the server at all, and in which groups its capability calls are
/// then judged. Read once, then asked for each capability type
/// ([`Self::listing`]).
#[derive(Debug, Clone)]
pub struct ServerAccess {
    server: crate::models::db::McpServer,
    /// The groups the capability filters are read in ([`capability_groups`]).
    groups: Vec<ResourceGroup>,
    /// The group whose AI System's autonomy judges a non-agent caller.
    autonomy_group: Option<String>,
    /// The group an approval hold of this caller is routed to
    /// (`approval_window::hold_group_id`).
    hold_group: Option<String>,
}

impl ServerAccess {
    /// `None` when the route refuses the caller the server: an unknown or
    /// disabled server, a tenant whose "MCP servers" switch is off (the
    /// gateway's own system servers answer to theirs), a destination the
    /// outbound policy or the tenant's data residency refuses, or no group
    /// of the caller that grants it. The gates are the route's own
    /// functions, asked in its order.
    pub async fn load(
        state: &SharedState,
        auth_ctx: &AuthContext,
        tenant_id: &str,
        server_id: &str,
    ) -> Result<Option<Self>, sqlx::Error> {
        let server: Option<crate::models::db::McpServer> = sqlx::query_as(
            "SELECT * FROM mcp_servers WHERE id = $1 AND tenant_id = $2 AND enabled = true",
        )
        .bind(server_id)
        .bind(tenant_id)
        .fetch_optional(&state.db)
        .await?;
        let Some(server) = server else {
            return Ok(None);
        };
        let granting = crate::services::usage::resolve_all_mcp_server_groups(
            &state.db, auth_ctx, tenant_id, server_id,
        )
        .await?;
        let Some(target_group) = granting.first().cloned() else {
            return Ok(None);
        };
        if crate::services::outbound_policy::check_mcp_server_url(&server.base_url).is_err() {
            return Ok(None);
        }
        if !crate::constants::system_server::is_system_server(&server.base_url)
            && !crate::services::tenant_features::of(state, tenant_id)
                .await?
                .allows(crate::services::tenant_features::Feature::McpServers)
        {
            return Ok(None);
        }
        let residency = crate::services::residency::load_tenant_profile(&state.db, tenant_id).await;
        if matches!(
            crate::services::residency::check(residency.as_ref(), server.region.as_deref()),
            Some(crate::services::residency::ResidencyDecision::Blocked { .. })
        ) {
            return Ok(None);
        }
        let groups = capability_groups(auth_ctx, granting);
        Ok(Some(Self {
            autonomy_group: autonomy_group(auth_ctx, Some(&target_group)).map(str::to_owned),
            hold_group: crate::services::approval_window::hold_group_id(auth_ctx, &groups),
            server,
            groups,
        }))
    }

    /// The server as the route serves it.
    pub fn server(&self) -> &crate::models::db::McpServer {
        &self.server
    }

    /// The group an approval hold raised for this caller is routed to: its
    /// window is the one the hold gets.
    pub fn hold_group(&self) -> Option<&str> {
        self.hold_group.as_deref()
    }

    /// The listing of `capability_type`, as the route filters that list for
    /// the caller (a tool's risk is read from the server's discovered
    /// capabilities, as the call reads it).
    pub async fn listing(
        &self,
        state: &SharedState,
        auth_ctx: &AuthContext,
        tenant_id: &str,
        capability_type: &str,
        depth: u32,
    ) -> CapabilityListing {
        CapabilityListing::load(
            state,
            auth_ctx,
            tenant_id,
            &self.server.id,
            self.server.capabilities.as_ref(),
            capability_type,
            &self.groups,
            self.autonomy_group.as_deref(),
            depth,
        )
        .await
    }
}

/// The listing of the server `server_id` for a caller, exactly as the
/// server's own route (`/v1/proxy/mcp/{server_id}`) filters its lists for
/// that caller: `None` when that route refuses the caller the server
/// ([`ServerAccess::load`]), so a surface that aggregates servers (vMCP)
/// shows nothing of it.
pub async fn server_listing(
    state: &SharedState,
    auth_ctx: &AuthContext,
    tenant_id: &str,
    server_id: &str,
    capability_type: &str,
    depth: u32,
) -> Result<Option<CapabilityListing>, sqlx::Error> {
    Ok(
        match ServerAccess::load(state, auth_ctx, tenant_id, server_id).await? {
            Some(access) => Some(
                access
                    .listing(state, auth_ctx, tenant_id, capability_type, depth)
                    .await,
            ),
            None => None,
        },
    )
}
