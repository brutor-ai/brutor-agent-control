// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The administrator's side of `brutor models` and `brutor mcp`: the models
//! and MCP servers configured on the control plane (`list`, `show`), a
//! model's health probe (`models probe`) and an MCP server's capability
//! discovery (`mcp refresh`). The developer's side (`available`, `connect`,
//! over the runtime key) is `runtime`; changing them is configuration as
//! code (`brutor apply`).
//!
//! A list page keeps the server's order (newest first): the answer maps ids
//! to items in that order, which the typed model, a sorted map, would lose,
//! so the page is read as the server wrote it and then checked against the
//! typed model.

use brutor_api::Operation;
use brutor_api::control_plane::{operations as ops, types};
use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use super::files::{members, to_value};
use super::paging::{self, Page};
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::output::kinds::{KindEntry, List, ListItem};
use crate::output::table::cell;
use crate::registry::{CommandError, Context};
use crate::server_document;

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<List<ModelItem>>(
            "A page of the models configured on the control plane, newest first (`brutor models list`)",
        ),
        KindEntry::cli::<Model>(
            "One configured model, as the server sent it (`brutor models show`)",
        ),
        KindEntry::cli::<ModelProbe>(
            "A model's health probe: its status, response time and error (`brutor models probe`)",
        ),
        KindEntry::cli::<List<McpServerItem>>(
            "A page of the MCP servers configured on the control plane, newest first (`brutor mcp list`)",
        ),
        KindEntry::cli::<McpServer>(
            "One configured MCP server, as the server sent it (`brutor mcp show`)",
        ),
        KindEntry::cli::<McpRefresh>(
            "An MCP server's capability discovery: counts, drift, poisoned-tool findings (`brutor mcp refresh`)",
        ),
    ]
}

/// `models list|show|probe`.
pub fn model_commands(c: clap::Command) -> clap::Command {
    let id = || {
        Arg::new("model")
            .value_name("MODEL")
            .required(true)
            .help("The model's id or its exact name (`brutor models list`)")
    };
    c.subcommand(paging::args(
        clap::Command::new("list")
            .about("The models configured on the control plane, newest first: name, provider, mode, enabled")
            .arg(Arg::new("provider").long("provider").value_name("PROVIDER").help("Only this provider's (`openai`, `anthropic`, ...)"))
            .arg(Arg::new("mode").long("mode").value_name("MODE").help("Only this mode's (`chat`, `embedding`, ...)"))
            .arg(Arg::new("enabled").long("enabled").action(ArgAction::SetTrue).conflicts_with("disabled").help("Only enabled models"))
            .arg(Arg::new("disabled").long("disabled").action(ArgAction::SetTrue).help("Only disabled models")),
    ))
    .subcommand(
        clap::Command::new("show")
            .about("One configured model (credentials are never shown)")
            .arg(id())
            .arg(Arg::new("groups").long("groups").action(ArgAction::SetTrue).help("Include the resource groups it is assigned to")),
    )
    .subcommand(
        clap::Command::new("probe")
            .about("Probe a model's health now (one call to its provider) and record the result: exit 0 when it is healthy, 9 when it is not")
            .arg(id()),
    )
}

/// `mcp list|show|refresh`.
pub fn mcp_commands(c: clap::Command) -> clap::Command {
    let id = || {
        Arg::new("server")
            .value_name("SERVER")
            .required(true)
            .help("The server's id or its exact name (`brutor mcp list`)")
    };
    c.subcommand(paging::args(
        clap::Command::new("list")
            .about("The MCP servers configured on the control plane, newest first: name, URL, enabled, health"),
    ))
    .subcommand(clap::Command::new("show").about("One configured MCP server (its token is never shown)").arg(id()))
    .subcommand(
        clap::Command::new("refresh")
            .about("Discover a server's tools, resources and prompts again, with the prompt-injection scan and drift check")
            .arg(id())
            .arg(Arg::new("accept-metadata").long("accept-metadata").value_name("SHA256").requires("reason").help("Accept the findings of exactly this metadata (the hash a `tool_metadata_injection` refusal names)"))
            .arg(Arg::new("reason").long("reason").value_name("TEXT").requires("accept-metadata").help("Why the findings are accepted (recorded and audited)")),
    )
}

/// Run an administrator's `models` command, `None` when `name` is not one.
pub fn run_model(
    name: &str,
    m: &ArgMatches,
    ctx: &mut Context<'_>,
) -> Option<Result<(), CommandError>> {
    Some(match name {
        "list" => models_list(m, ctx),
        "show" => model_show(m, ctx),
        "probe" => model_probe(m, ctx),
        _ => return None,
    })
}

/// Run an administrator's `mcp` command, `None` when `name` is not one.
pub fn run_mcp(
    name: &str,
    m: &ArgMatches,
    ctx: &mut Context<'_>,
) -> Option<Result<(), CommandError>> {
    Some(match name {
        "list" => mcp_list(m, ctx),
        "show" => mcp_show(m, ctx),
        "refresh" => mcp_refresh(m, ctx),
        _ => return None,
    })
}

fn arg<'a>(m: &'a ArgMatches, name: &str) -> Option<&'a str> {
    m.get_one::<String>(name).map(String::as_str)
}

/// One page of an id-keyed list, in the server's order, checked against
/// the typed model `T`.
fn ordered_page<Q: Serialize, T: DeserializeOwned>(
    ctx: &Context<'_>,
    op: &'static Operation,
    path: &str,
    query: &Q,
    items: &str,
) -> Result<Page<Map<String, Value>>, CliError> {
    let doc = paging::document::<Q, ()>(ctx, op, path.to_owned(), query, None)?;
    serde_json::from_value::<T>(doc.clone()).map_err(|e| {
        CliError::new(
            CliCode::InvalidResponse,
            format!("the answer of {op} does not match its document: {e}"),
        )
    })?;
    let number = |name: &str| doc.get(name).and_then(Value::as_i64).unwrap_or(0);
    let list = doc
        .get(items)
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    Ok(Page {
        items: list
            .into_iter()
            .map(|(_, v)| members(v, "item"))
            .collect::<Result<_, _>>()?,
        offset: number("offset"),
        total: number("total"),
    })
}

/// The id of the item `given` names among every page: an id, else an exact name.
fn resolve(
    given: &str,
    all: &[Map<String, Value>],
    what: &str,
    hint: &str,
) -> Result<String, CliError> {
    let field =
        |m: &Map<String, Value>, f: &str| m.get(f).and_then(Value::as_str).map(str::to_owned);
    if all.iter().any(|m| field(m, "id").as_deref() == Some(given)) {
        return Ok(given.to_owned());
    }
    let named: Vec<String> = all
        .iter()
        .filter(|m| field(m, "name").as_deref() == Some(given))
        .filter_map(|m| field(m, "id"))
        .collect();
    match named.as_slice() {
        [one] => Ok(one.clone()),
        // Not listed: let the server answer for the id (404 when it is none).
        [] => Ok(given.to_owned()),
        many => Err(CliError::usage(format!(
            "{} {what}s are named {given:?}: pass the id",
            many.len()
        ))
        .with_detail("ids", Value::from(many.to_vec()))
        .with_hint(hint.to_owned())),
    }
}

// ------------------------------------------------------------------ models

/// A configured model in a list, as the server sent it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ModelItem {
    /// The model's members, as the server sent them (`LLModelResponse`).
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl ListItem for ModelItem {
    const LIST_KIND: &'static str = "ModelList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("MODEL", "id"),
        ("NAME", "name"),
        ("PROVIDER", "provider"),
        ("MODE", "mode"),
        ("ENABLED", "enabled"),
    ];
}

server_document!(
    /// A configured model, as the server sent it (`LLModelDetailResponse.model`).
    Model,
    "Model",
    |doc, t| {
        t.field("model", cell(&doc["id"]));
        t.field("name", cell(&doc["name"]));
        t.field("provider", cell(&doc["provider"]));
        t.field("provider model", cell(&doc["model_name"]));
        t.field("mode", cell(&doc["mode"]));
        t.field("enabled", cell(&doc["enabled"]));
        t.field("health", cell(&doc["health_status"]["status"]));
        t.field("credential configured", cell(&doc["credential_configured"]));
    }
);

server_document!(
    /// A model's health probe, as the server sent it (`HealthCheckResponse`).
    ModelProbe,
    "ModelProbe",
    |doc, t| {
        t.field("model", cell(&doc["model_id"]));
        t.field("name", cell(&doc["model_name"]));
        t.field("status", cell(&doc["status"]));
        t.field("response time ms", cell(&doc["response_time_ms"]));
        t.field("probe", cell(&doc["probe_type"]));
        if !doc["error_message"].is_null() {
            t.field("error", cell(&doc["error_message"]));
        }
    }
);

#[derive(Serialize, Default, Clone)]
struct ModelsQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    /// The tenant a system administrator acts on (`--tenant`).
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant_id: Option<String>,
    limit: i64,
    offset: i64,
}

fn model_page(ctx: &Context<'_>, q: &ModelsQuery) -> Result<Page<Map<String, Value>>, CliError> {
    ordered_page::<_, types::LlModelListResponse>(
        ctx,
        &ops::GET_LLMS,
        "/v1/admin/llms",
        q,
        "models",
    )
}

fn models_list(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let base = ModelsQuery {
        provider: arg(m, "provider").map(str::to_owned),
        mode: arg(m, "mode").map(str::to_owned),
        enabled: if m.get_flag("enabled") {
            Some(true)
        } else if m.get_flag("disabled") {
            Some(false)
        } else {
            None
        },
        tenant_id: super::assurance::tenant(ctx)?,
        ..Default::default()
    };
    let session = &*ctx;
    let list: List<ModelItem> = paging::collect(
        m,
        |offset, limit| {
            let page = model_page(
                session,
                &ModelsQuery {
                    limit,
                    offset,
                    ..base.clone()
                },
            )?;
            Ok(Page {
                items: page
                    .items
                    .into_iter()
                    .map(|members| ModelItem { members })
                    .collect(),
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_LLMS,
    )?;
    ctx.emit(&list)
}

fn model_id(ctx: &Context<'_>, given: &str) -> Result<String, CliError> {
    let all: List<ModelItem> = paging::collect_all(
        |offset, limit| {
            let page = model_page(
                ctx,
                &ModelsQuery {
                    limit,
                    offset,
                    tenant_id: super::assurance::tenant(ctx)?,
                    ..Default::default()
                },
            )?;
            Ok(Page {
                items: page
                    .items
                    .into_iter()
                    .map(|members| ModelItem { members })
                    .collect(),
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_LLMS,
    )?;
    let all: Vec<Map<String, Value>> = all.items.into_iter().map(|i| i.members).collect();
    resolve(given, &all, "model", "`brutor models list`")
}

fn model_show(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = model_id(ctx, arg(m, "model").unwrap_or_default())?;
    let client = ctx.session.admin()?;
    let answer = ctx.session.run(client.get_llms_model_id(
        &id,
        &types::GetLlmsModelIdQuery {
            include_groups: m.get_flag("groups").then_some(true),
        },
    ))?;
    ctx.emit(&Model {
        members: members(to_value(&answer.model)?, "model")?,
    })
}

fn model_probe(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = model_id(ctx, arg(m, "model").unwrap_or_default())?;
    let client = ctx.session.admin()?;
    let answer = ctx
        .session
        .run(client.post_llms_model_id_health_check(&id))?;
    let healthy = answer.status == HEALTHY;
    ctx.emit(&ModelProbe {
        members: members(to_value(&answer)?, "probe")?,
    })?;
    // The probe is a check, as `doctor` is: the document is written, and a
    // model that is not healthy (`unhealthy`, `timeout`, or a status this
    // CLI does not know) ends with exit 9, so a script branches on the code.
    if healthy {
        Ok(())
    } else {
        Err(CommandError::verdict(Exit::GateFailed))
    }
}

/// The one status of a probe that passes.
pub const HEALTHY: &str = "healthy";

/// `models probe`: the server's codes, and 9 when the model is not healthy.
pub const PROBE: &[Exit] = &[
    Exit::NotAuthenticated,
    Exit::PermissionDenied,
    Exit::NotFound,
    Exit::Conflict,
    Exit::Refused,
    Exit::GateFailed,
    Exit::Unavailable,
    Exit::NotAvailable,
];

// ------------------------------------------------------------------ mcp

/// A configured MCP server in a list, as the server sent it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct McpServerItem {
    /// The server's members, as the server sent them (`ServerResponse`).
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl ListItem for McpServerItem {
    const LIST_KIND: &'static str = "McpServerList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("SERVER", "id"),
        ("NAME", "name"),
        ("URL", "url"),
        ("ENABLED", "enabled"),
        ("HEALTH", "health_status"),
    ];
}

server_document!(
    /// A configured MCP server, as the server sent it (`ServerDetailResponse.server`).
    McpServer,
    "McpServer",
    |doc, t| {
        t.field("server", cell(&doc["id"]));
        t.field("name", cell(&doc["name"]));
        t.field("url", cell(&doc["url"]));
        t.field("auth", cell(&doc["auth_type"]));
        t.field("enabled", cell(&doc["enabled"]));
        t.field("health", cell(&doc["health_status"]));
        t.field("discovered", cell(&doc["discovered_at"]));
    }
);

server_document!(
    /// An MCP server's capability discovery, as the server sent it (`RefreshCapabilitiesResponse`).
    McpRefresh,
    "McpRefresh",
    |doc, t| {
        t.field("server", cell(&doc["server_id"]));
        t.field("discovered", cell(&doc["discovered"]));
        t.field("tools", cell(&doc["tools_count"]));
        t.field("resources", cell(&doc["resources_count"]));
        t.field("prompts", cell(&doc["prompts_count"]));
        t.field("drift", cell(&doc["drift_detected"]));
        let poisoned = doc["poisoned_tools"].as_array().map_or(0, Vec::len);
        t.field("poisoned tools", poisoned.to_string());
        if !doc["message"].is_null() {
            t.field("message", cell(&doc["message"]));
        }
    }
);

#[derive(Serialize)]
struct PageQuery {
    limit: i64,
    offset: i64,
    /// The tenant a system administrator acts on (`--tenant`).
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant_id: Option<String>,
}

fn mcp_page(
    ctx: &Context<'_>,
    offset: i64,
    limit: i64,
) -> Result<Page<Map<String, Value>>, CliError> {
    ordered_page::<_, types::ServerListResponse>(
        ctx,
        &ops::GET_MCP_SERVERS,
        "/v1/admin/mcp-servers",
        &PageQuery {
            limit,
            offset,
            tenant_id: super::assurance::tenant(ctx)?,
        },
        "servers",
    )
}

fn mcp_list(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let session = &*ctx;
    let list: List<McpServerItem> = paging::collect(
        m,
        |offset, limit| {
            let page = mcp_page(session, offset, limit)?;
            Ok(Page {
                items: page
                    .items
                    .into_iter()
                    .map(|members| McpServerItem { members })
                    .collect(),
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_MCP_SERVERS,
    )?;
    ctx.emit(&list)
}

fn server_id(ctx: &Context<'_>, given: &str) -> Result<String, CliError> {
    let all: List<McpServerItem> = paging::collect_all(
        |offset, limit| {
            let page = mcp_page(ctx, offset, limit)?;
            Ok(Page {
                items: page
                    .items
                    .into_iter()
                    .map(|members| McpServerItem { members })
                    .collect(),
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_MCP_SERVERS,
    )?;
    let all: Vec<Map<String, Value>> = all.items.into_iter().map(|i| i.members).collect();
    resolve(given, &all, "MCP server", "`brutor mcp list`")
}

fn mcp_show(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = server_id(ctx, arg(m, "server").unwrap_or_default())?;
    let client = ctx.session.admin()?;
    let answer = ctx.session.run(client.get_mcp_servers_server_id(&id))?;
    ctx.emit(&McpServer {
        members: members(to_value(&answer.server)?, "MCP server")?,
    })
}

fn mcp_refresh(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = server_id(ctx, arg(m, "server").unwrap_or_default())?;
    let review = match (arg(m, "accept-metadata"), arg(m, "reason")) {
        (Some(hash), Some(reason)) => Some(types::MetadataReviewOverride {
            metadata_hash: hash.to_owned(),
            reason: reason.to_owned(),
        }),
        _ => None,
    };
    let client = ctx.session.admin()?;
    let answer = ctx
        .session
        .run(client.post_mcp_servers_server_id_discover_capabilities(
            &id,
            review.as_ref().map(|r| Some(r.clone())).as_ref(),
        ))?;
    ctx.emit(&McpRefresh {
        members: members(to_value(&answer)?, "discovery")?,
    })
}
