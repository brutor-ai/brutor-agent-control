// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor audit`: the administrators' audit trail. `list` pages through it
//! newest first, `export` writes it to a file (CSV or JSON Lines, with the
//! server's metadata header), and `facets` counts the most frequent values
//! of each column. All three take the same filters, with the server's
//! meaning: OR within one repeated filter, AND across filters.
//!
//! Each row says through which `channel` the change was made (verified: the
//! server decides it from the credential) and which `client` made it
//! (self-reported: the caller's `X-Brutor-Client` label, which names a coding
//! agent when one drove the CLI).

use brutor_api::control_plane::{operations as ops, types};
use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::{Map, Value};

use super::files::{self, members, period_hours, to_value};
use super::paging::{self, Page};
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::output::kinds::{Kind, KindEntry, List, ListItem};
use crate::output::table::{Table, cell};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context};

/// What `audit export` writes.
pub const AUDIT_EXPORT_CONTENT: &str = "ai.brutor/admin-audit-log";

/// The channels, as the server names them: the five it decides for a row, and
/// `unrecorded`, a row an earlier release wrote before the channel was
/// recorded (an upgraded installation's).
pub const CHANNELS: [&str; 6] = [
    "console",
    "cli",
    "api_token",
    "service_account",
    "system",
    "unrecorded",
];

/// The columns `facets` counts.
pub const FACET_FIELDS: [&str; 8] = [
    "admin_id",
    "action",
    "resource_type",
    "success",
    "ip_address",
    "request_method",
    "channel",
    "client",
];

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<List<AuditItem>>(
            "A page of the administrators' audit trail, newest first, with each row's channel (verified) and client (self-reported) (`brutor audit list`)",
        ),
        KindEntry::cli::<AuditFacets>(
            "The most frequent values of each audit column among the filtered rows (`brutor audit facets`)",
        ),
    ]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "audit",
            "The administrators' audit trail: list, export to a file, count by column; filter by channel and client",
            command,
            run,
        )
        .with_outputs(&[
            CommandOutput {
                path: "list",
                kind: "AuditLogList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "export",
                kind: "ExportedFile",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "facets",
                kind: "AuditFacets",
                exit_codes: Exit::SERVER,
            },
        ]),
    ]
}

fn filter_args(c: clap::Command) -> clap::Command {
    let many = |id: &'static str, value: &'static str, help: &'static str| {
        Arg::new(id)
            .long(id)
            .value_name(value)
            .action(ArgAction::Append)
            .help(help)
    };
    c.arg(many("channel", "CHANNEL", "Only rows of this channel (repeatable; verified by the server)").value_parser(CHANNELS))
        .arg(many("client", "LABEL", "Only rows of this client label, exactly (repeatable; self-reported: `brutor-cli/0.12.0; agent=claude-code`)"))
        .arg(many("admin", "ADMIN", "Only rows of this administrator's id (repeatable)"))
        .arg(many("action", "ACTION", "Only rows of this action, exactly (repeatable)"))
        .arg(many("resource-type", "TYPE", "Only rows about this resource type (repeatable)"))
        .arg(many("ip", "ADDRESS", "Only rows from this IP address (repeatable)"))
        .arg(many("method", "METHOD", "Only rows of this HTTP method (repeatable)"))
        .arg(Arg::new("succeeded").long("succeeded").action(ArgAction::SetTrue).conflicts_with("failed").help("Only actions that succeeded"))
        .arg(Arg::new("failed").long("failed").action(ArgAction::SetTrue).help("Only actions that failed"))
        .arg(Arg::new("since").long("since").value_name("PERIOD").value_parser(period_hours).conflicts_with_all(["from", "to"]).help("Only the last PERIOD (`24h`, `7d`)"))
        .arg(Arg::new("from").long("from").value_name("TIME").help("Only rows at or after TIME (ISO 8601)"))
        .arg(Arg::new("to").long("to").value_name("TIME").help("Only rows at or before TIME (ISO 8601)"))
        .arg(Arg::new("query").long("query").value_name("TEXT").help("Free text over action, resource, IP address, path and client"))
}

fn command() -> clap::Command {
    clap::Command::new("audit")
        .subcommand_required(true)
        .subcommand(filter_args(paging::args(
            clap::Command::new("list").about("The audit trail, newest first: time, channel, client, action, resource, outcome"),
        )))
        .subcommand(filter_args(
            clap::Command::new("export")
                .about("Write the filtered trail to a file: CSV or JSON Lines, with the server's metadata header (at most 50,000 rows)")
                .arg(Arg::new("format").long("format").value_name("FORMAT").value_parser(["csv", "jsonl"]).default_value("jsonl").help("The file's format"))
                .arg(Arg::new("output-file").short('o').long("output-file").value_name("FILE").required(true).help("Write the file to FILE (`-`: stdout, the file alone)")),
        ))
        .subcommand(filter_args(
            clap::Command::new("facets")
                .about("The most frequent values of each column among the filtered rows, with their counts")
                .arg(Arg::new("field").long("field").value_name("COLUMN").action(ArgAction::Append).value_parser(FACET_FIELDS).help("Only this column (repeatable; default: every one)"))
                .arg(Arg::new("top").long("top").value_name("N").value_parser(clap::value_parser!(i64).range(1..=200)).help("At most N values per column (default: the server's, 50)")),
        ))
}

fn run(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    match m.subcommand() {
        Some(("list", m)) => list(m, ctx),
        Some(("export", m)) => export(m, ctx),
        Some(("facets", m)) => facets(m, ctx),
        _ => Err(CliError::usage("brutor audit: name a command (`--help`)").into()),
    }
}

/// The filters the flags give, in the server's terms.
#[derive(Debug, Clone, Default)]
pub struct Filters {
    channels: Option<Vec<types::Channel>>,
    clients: Option<Vec<String>>,
    admin_ids: Option<Vec<String>>,
    actions: Option<Vec<String>>,
    resource_types: Option<Vec<String>>,
    ip_addresses: Option<Vec<String>>,
    request_methods: Option<Vec<String>>,
    success: Option<bool>,
    hours_ago: Option<f64>,
    start_time: Option<String>,
    end_time: Option<String>,
    q: Option<String>,
}

impl Filters {
    /// The filters of `m`.
    pub fn from(m: &ArgMatches) -> Result<Self, CliError> {
        let many = |id: &str| {
            m.get_many::<String>(id)
                .map(|v| v.cloned().collect::<Vec<_>>())
        };
        let channels = match many("channel") {
            None => None,
            Some(v) => Some(
                v.iter()
                    .map(|c| {
                        c.parse::<types::Channel>().map_err(|_| {
                            CliError::usage(format!(
                                "--channel {c:?}: one of {}",
                                CHANNELS.join(", ")
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        };
        Ok(Self {
            channels,
            clients: many("client"),
            admin_ids: many("admin"),
            actions: many("action"),
            resource_types: many("resource-type"),
            ip_addresses: many("ip"),
            request_methods: many("method")
                .map(|v| v.into_iter().map(|s| s.to_ascii_uppercase()).collect()),
            success: if m.get_flag("succeeded") {
                Some(true)
            } else if m.get_flag("failed") {
                Some(false)
            } else {
                None
            },
            hours_ago: m.get_one::<u32>("since").map(|h| f64::from(*h)),
            start_time: m.get_one::<String>("from").cloned(),
            end_time: m.get_one::<String>("to").cloned(),
            q: m.get_one::<String>("query").cloned(),
        })
    }

    fn list_query(&self, offset: i64, limit: i64) -> types::GetUsersAuditLogsQuery {
        let f = self.clone();
        types::GetUsersAuditLogsQuery {
            channels: f.channels,
            clients: f.clients,
            admin_ids: f.admin_ids,
            actions: f.actions,
            resource_types: f.resource_types,
            ip_addresses: f.ip_addresses,
            request_methods: f.request_methods,
            success: f.success,
            hours_ago: f.hours_ago,
            start_time: f.start_time,
            end_time: f.end_time,
            q: f.q,
            limit: Some(limit),
            offset: Some(offset),
            ..Default::default()
        }
    }

    fn export_query(
        &self,
        format: types::GetUsersAuditLogsExportQueryFormat,
        tenant_id: Option<String>,
    ) -> types::GetUsersAuditLogsExportQuery {
        let f = self.clone();
        types::GetUsersAuditLogsExportQuery {
            channels: f.channels,
            clients: f.clients,
            admin_ids: f.admin_ids,
            actions: f.actions,
            resource_types: f.resource_types,
            ip_addresses: f.ip_addresses,
            request_methods: f.request_methods,
            success: f.success,
            hours_ago: f.hours_ago,
            start_time: f.start_time,
            end_time: f.end_time,
            q: f.q,
            format: Some(format),
            tenant_id,
        }
    }

    fn facets_body(
        &self,
        fields: Option<Vec<String>>,
        top: Option<i64>,
        tenant_id: Option<String>,
    ) -> types::AuditLogFacetsRequest {
        let f = self.clone();
        types::AuditLogFacetsRequest {
            channels: f.channels,
            clients: f.clients,
            admin_ids: f.admin_ids,
            actions: f.actions,
            resource_types: f.resource_types,
            ip_addresses: f.ip_addresses,
            request_methods: f.request_methods,
            success: f.success,
            hours_ago: f.hours_ago,
            start_time: f.start_time,
            end_time: f.end_time,
            q: f.q,
            fields,
            per_field_limit: top,
            tenant_id,
        }
    }
}

// ------------------------------------------------------------------ list

/// An audit row, as the server sent it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct AuditItem {
    /// The row's members, as the server sent them (`AdminAuditLogEntry`):
    /// `channel` verified by the server, `client` self-reported.
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl ListItem for AuditItem {
    const LIST_KIND: &'static str = "AuditLogList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("TIME", "timestamp"),
        ("CHANNEL", "channel"),
        ("CLIENT", "client"),
        ("ACTION", "action"),
        ("RESOURCE", "resource_type"),
        ("ID", "resource_id"),
        ("OK", "success"),
    ];
}

fn list(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let filters = Filters::from(m)?;
    let client = ctx.session.admin()?;
    let session = ctx.session;
    let list: List<AuditItem> = paging::collect(
        m,
        |offset, limit| {
            let page =
                session.run(client.get_users_audit_logs(&filters.list_query(offset, limit)))?;
            Ok(Page {
                items: page
                    .logs
                    .iter()
                    .map(|r| {
                        Ok(AuditItem {
                            members: members(to_value(r)?, "audit row")?,
                        })
                    })
                    .collect::<Result<_, CliError>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_USERS_AUDIT_LOGS,
    )?;
    ctx.emit(&list)
}

// ------------------------------------------------------------------ export

fn export(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let filters = Filters::from(m)?;
    let (format, name) = match m.get_one::<String>("format").map(String::as_str) {
        Some("csv") => (types::GetUsersAuditLogsExportQueryFormat::Csv, "csv"),
        _ => (types::GetUsersAuditLogsExportQueryFormat::Jsonl, "jsonl"),
    };
    let target = m
        .get_one::<String>("output-file")
        .ok_or_else(|| CliError::usage("missing -o FILE"))?
        .clone();
    let client = ctx.session.admin()?;
    let file = ctx.session.run(client.get_users_audit_logs_export(
        &filters.export_query(format, super::assurance::tenant(ctx)?),
    ))?;
    let mut facts = Map::new();
    facts.insert("format".into(), name.into());
    if let Some(rows) = row_count(&file.data, name) {
        facts.insert("rows".into(), rows.into());
    }
    files::export_bytes(ctx, &target, AUDIT_EXPORT_CONTENT, &file.data, facts)
}

/// The rows the file's metadata header states (`row_count`), when it does.
fn row_count(data: &[u8], format: &str) -> Option<u64> {
    let text = std::str::from_utf8(data).ok()?;
    if format == "jsonl" {
        let first: Value = serde_json::from_str(text.lines().next()?).ok()?;
        return first["_meta"]["row_count"].as_u64();
    }
    text.lines()
        .take_while(|l| l.starts_with('#'))
        .find_map(|l| {
            let rest = l.trim_start_matches('#').trim();
            let v = rest
                .strip_prefix("row_count")?
                .trim_start_matches([':', '=', ' ']);
            v.trim().parse().ok()
        })
}

// ------------------------------------------------------------------ facets

/// The most frequent values of each column, as the server counted them.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct AuditFacets {
    /// The server's answer (`AuditLogFacets`): by column, `{value, count}`
    /// most frequent first.
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl Kind for AuditFacets {
    const KIND: &'static str = "AuditFacets";
    fn table(doc: &Value, t: &mut Table) {
        t.columns(["COLUMN", "VALUE", "COUNT"]);
        if let Some(facets) = doc["facets"].as_object() {
            for (column, values) in facets {
                for v in values.as_array().into_iter().flatten() {
                    t.row([column.clone(), cell(&v["value"]), cell(&v["count"])]);
                }
            }
        }
    }
}

fn facets(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let filters = Filters::from(m)?;
    let fields = m.get_many::<String>("field").map(|v| v.cloned().collect());
    let top = m.get_one::<i64>("top").copied();
    let client = ctx.session.admin()?;
    let answer = ctx
        .session
        .run(client.post_users_audit_logs_facets(&filters.facets_body(
            fields,
            top,
            super::assurance::tenant(ctx)?,
        )))?;
    let members = members(to_value(&answer)?, "facets")
        .map_err(|e| CliError::new(CliCode::InvalidResponse, e.message.clone()))?;
    ctx.emit(&AuditFacets { members })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_row_count_of_each_format() {
        let jsonl = b"{\"_meta\": {\"row_count\": 3}}\n{\"id\": 1}\n";
        assert_eq!(row_count(jsonl, "jsonl"), Some(3));
        assert_eq!(row_count(b"not json\n", "jsonl"), None);
        assert_eq!(
            row_count(
                b"# brutor-export schema_version=1\n# row_count: 7\nid\n",
                "csv"
            ),
            Some(7)
        );
    }
}
