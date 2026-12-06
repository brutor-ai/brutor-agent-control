// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The developer's side of the gateway, over the profile's runtime key:
//! `brutor models available` (the models the key may call),
//! `brutor mcp available` (the MCP servers it may use) and
//! `brutor mcp connect NAME` (one of them written into a tool's
//! configuration, as `brutor setup` writes them all).

use brutor_api::runtime::{operations as ops, types};
use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::{Map, Value};

use super::files::{members, to_value};
use super::paging::{self, Page};
use super::setup as setup_cmd;
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::http::HttpTransport;
use crate::output::kinds::{KindEntry, List, ListItem};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context};
use crate::session::Session;

/// The exit codes of a command that calls the gateway with the runtime key.
pub const RUNTIME: &[Exit] = &[
    Exit::NotAuthenticated,
    Exit::PermissionDenied,
    Exit::NotFound,
    Exit::Unavailable,
    Exit::NotAvailable,
];

/// `mcp connect`: a conflict in the tool's file is a verdict (exit 6).
const CONNECT: &[Exit] = &[
    Exit::NotAuthenticated,
    Exit::PermissionDenied,
    Exit::NotFound,
    Exit::Conflict,
    Exit::Unavailable,
    Exit::NotAvailable,
];

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<List<ModelItem>>(
            "A page of the models the runtime key may call (`brutor models available`)",
        ),
        KindEntry::cli::<List<McpServerItem>>(
            "A page of the MCP servers the runtime key may use, with their URLs and capability counts (`brutor mcp available`)",
        ),
    ]
}

/// The groups of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "models",
            "Models: the ones configured (list, show, probe) and the ones your runtime key may call",
            models_command,
            run_models,
        )
        .with_outputs(&[
            CommandOutput {
                path: "list",
                kind: "ModelList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "show",
                kind: "Model",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "probe",
                kind: "ModelProbe",
                exit_codes: super::catalog::PROBE,
            },
            CommandOutput {
                path: "available",
                kind: "AvailableModelList",
                exit_codes: RUNTIME,
            },
        ]),
        CommandGroup::community(
            "mcp",
            "MCP servers: the ones configured (list, show, refresh), the ones your runtime key may use, and connecting a local tool to one",
            mcp_command,
            run_mcp,
        )
        .with_outputs(&[
            CommandOutput {
                path: "list",
                kind: "McpServerList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "show",
                kind: "McpServer",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "refresh",
                kind: "McpRefresh",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "available",
                kind: "AvailableMcpServerList",
                exit_codes: RUNTIME,
            },
            CommandOutput {
                path: "connect",
                kind: "SetupResult",
                exit_codes: CONNECT,
            },
        ]),
    ]
}

fn models_command() -> clap::Command {
    super::catalog::model_commands(clap::Command::new("models").subcommand_required(true)).subcommand(paging::args(
        clap::Command::new("available")
            .about("The models the profile's runtime key may call through the gateway (GET /v1/proxy/llm/models)"),
    ))
}

fn mcp_command() -> clap::Command {
    super::catalog::mcp_commands(clap::Command::new("mcp").subcommand_required(true))
        .subcommand(paging::args(
            clap::Command::new("available")
                .about("The MCP servers the profile's runtime key may use: URL, kind, capability counts (GET /v1/proxy/mcp)"),
        ))
        .subcommand(setup_cmd::apply_args(
            clap::Command::new("connect")
                .about("Write one MCP server into local AI tools' configuration (the key stays out of the files)")
                .arg(Arg::new("name").value_name("NAME").required(true).help("The server's name, id, or entry name (`brutor-<name>`), as `brutor mcp available` lists it"))
                .arg(
                    Arg::new("tool")
                        .long("tool")
                        .value_name("TOOL")
                        .action(ArgAction::Append)
                        .value_parser(["claude-code", "codex", "cursor", "vscode", "gemini", "all"])
                        .help("The tool to configure (repeatable; default: the tools found on this machine)"),
                ),
        ))
}

fn run_models(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    match m.subcommand() {
        Some(("available", m)) => models_available(m, ctx),
        Some((name, m)) => super::catalog::run_model(name, m, ctx).unwrap_or_else(|| {
            Err(CliError::usage("brutor models: name a command (`--help`)").into())
        }),
        None => Err(CliError::usage("brutor models: name a command (`--help`)").into()),
    }
}

fn run_mcp(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    match m.subcommand() {
        Some(("available", m)) => mcp_available(m, ctx),
        Some(("connect", m)) => setup_cmd::connect(m, ctx),
        Some((name, m)) => super::catalog::run_mcp(name, m, ctx).unwrap_or_else(|| {
            Err(CliError::usage("brutor mcp: name a command (`--help`)").into())
        }),
        None => Err(CliError::usage("brutor mcp: name a command (`--help`)").into()),
    }
}

/// The runtime key's transport to the gateway, or why there is none.
pub fn runtime_transport(session: &Session<'_>) -> Result<HttpTransport, CliError> {
    if let Some(t) = session.runtime_transport()? {
        return Ok(t);
    }
    let sel = session.selection()?;
    if sel.gateway.is_none() {
        return Err(
            CliError::usage(format!("the profile {:?} names no gateway", sel.name))
                .with_hint("`brutor profile set gateway URL`, or BRUTOR_GATEWAY_URL"),
        );
    }
    Err(CliError::new(
        CliCode::NoCredential,
        format!("the profile {:?} has no runtime key", sel.name),
    )
    .with_detail("profile", sel.name.clone())
    .with_hint(
        "`brutor login --runtime-key-stdin` (the key of a resource group, `sk_brutor_api_...`)",
    ))
}

/// The generated runtime client over the runtime key.
pub fn runtime_client(
    session: &Session<'_>,
) -> Result<brutor_api::runtime::Client<HttpTransport>, CliError> {
    Ok(brutor_api::runtime::Client::new(runtime_transport(
        session,
    )?))
}

// ------------------------------------------------------------------ models

/// A model the runtime key may call, as the gateway sent it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ModelItem {
    /// The model's members, as the gateway sent them (OpenAI's model object).
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl ListItem for ModelItem {
    const LIST_KIND: &'static str = "AvailableModelList";
    const COLUMNS: &'static [(&'static str, &'static str)] =
        &[("MODEL", "id"), ("PROVIDER", "owned_by")];
}

fn models_available(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let client = runtime_client(ctx.session)?;
    let list: List<ModelItem> = paging::collect(
        m,
        |offset, limit| {
            let page =
                ctx.session
                    .run(client.get_proxy_llm_models(&types::GetProxyLlmModelsQuery {
                        limit: Some(limit),
                        offset: Some(offset),
                    }))?;
            Ok(Page {
                items: page
                    .data
                    .iter()
                    .map(|d| {
                        Ok(ModelItem {
                            members: members(to_value(d)?, "model")?,
                        })
                    })
                    .collect::<Result<_, CliError>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_PROXY_LLM_MODELS,
    )?;
    ctx.emit(&list)
}

// ------------------------------------------------------------------ mcp

/// An MCP server the runtime key may use, as the gateway sent it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct McpServerItem {
    /// The server's members, as the gateway sent them (`McpServerEntry`).
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl ListItem for McpServerItem {
    const LIST_KIND: &'static str = "AvailableMcpServerList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("NAME", "name"),
        ("KIND", "kind"),
        ("URL", "url"),
        ("ID", "id"),
    ];
}

/// One page of the servers.
fn mcp_page(
    session: &Session<'_>,
    client: &brutor_api::runtime::Client<HttpTransport>,
    offset: i64,
    limit: i64,
) -> Result<types::McpServerList, CliError> {
    session.run(client.get_proxy_mcp(&types::GetProxyMcpQuery {
        limit: Some(limit),
        offset: Some(offset),
    }))
}

/// Every server the runtime key may use.
pub fn all_servers(session: &Session<'_>) -> Result<Vec<types::McpServerEntry>, CliError> {
    let client = runtime_client(session)?;
    let list: List<McpServerItem> = paging::collect_all(
        |offset, limit| {
            let page = mcp_page(session, &client, offset, limit)?;
            Ok(Page {
                items: page
                    .servers
                    .iter()
                    .map(|s| {
                        Ok(McpServerItem {
                            members: members(to_value(s)?, "server")?,
                        })
                    })
                    .collect::<Result<_, CliError>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_PROXY_MCP,
    )?;
    list.items
        .into_iter()
        .map(|i| {
            serde_json::from_value(Value::Object(i.members)).map_err(|e| {
                CliError::new(
                    CliCode::InvalidResponse,
                    format!("the gateway's server entry does not decode: {e}"),
                )
            })
        })
        .collect()
}

fn mcp_available(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let client = runtime_client(ctx.session)?;
    let session = ctx.session;
    let list: List<McpServerItem> = paging::collect(
        m,
        |offset, limit| {
            let page = mcp_page(session, &client, offset, limit)?;
            Ok(Page {
                items: page
                    .servers
                    .iter()
                    .map(|s| {
                        Ok(McpServerItem {
                            members: members(to_value(s)?, "server")?,
                        })
                    })
                    .collect::<Result<_, CliError>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_PROXY_MCP,
    )?;
    ctx.emit(&list)
}
