// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor drift`: the drift findings the core detects, and their triage.
//!
//! The resolution semantics are the product's: closing a finding takes a
//! kind and a note, and each kind has one effect the detector honours.
//! `resolve --kind accepted_change` (the shift is the new normal: a baseline
//! epoch at the change point), `resolve --kind cause_fixed` (something was
//! wrong and is fixed: an incident window excluded from judgement), and
//! `false-positive` (the detector was wrong: the only outcome that feeds
//! back into its thresholds, so it is a command of its own). `ack` says
//! "looking at it" and never closes. A closed finding cannot be closed again
//! (409, exit 6).

use brutor_api::control_plane::{operations as ops, types};
use clap::{Arg, ArgAction, ArgMatches};
use serde_json::{Value, json};

use super::assurance::{arg, tenant};
use super::files::{members, period_hours, to_value};
use super::paging::{self, Page};
use crate::error::CliError;
use crate::exit::Exit;
use crate::output::kinds::{KindEntry, List};
use crate::output::table::{Table, cell};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context};
use crate::{server_document, server_item};

/// The statuses of a finding.
pub const STATUSES: [&str; 4] = ["active", "acknowledged", "resolved", "false_positive"];

/// The flags that shape a `cause_fixed` incident window.
const WINDOW_FLAGS: [&str; 4] = [
    "window-start",
    "window-end",
    "cause-category",
    "tenant-wide",
];

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<List<DriftItem>>(
            "A page of drift findings, newest first (`brutor drift list`)",
        ),
        KindEntry::cli::<DriftFinding>(
            "One drift finding: the metric, baseline and observed values, the attributed cause and its status (`brutor drift show`, `ack`)",
        ),
        KindEntry::cli::<DriftResolution>(
            "A closed drift finding with the effect its kind wrote: a baseline epoch or an incident window, sealed (`brutor drift resolve`, `false-positive`)",
        ),
    ]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "drift",
            "Drift findings: list and show them, acknowledge, resolve with a kind, or mark a false positive",
            command,
            run,
        )
        .with_outputs(&[
            CommandOutput {
                path: "list",
                kind: "DriftFindingList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "show",
                kind: "DriftFinding",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "ack",
                kind: "DriftFinding",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "resolve",
                kind: "DriftResolution",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "false-positive",
                kind: "DriftResolution",
                exit_codes: Exit::SERVER,
            },
        ]),
    ]
}

fn finding_arg() -> Arg {
    Arg::new("finding")
        .value_name("FINDING")
        .required(true)
        .help("The finding's id (`brutor drift list`)")
}

fn note_arg(required: bool) -> Arg {
    Arg::new("note")
        .long("note")
        .value_name("TEXT")
        .required(required)
        .help(if required {
            "Why: recorded with the resolution and sealed (1 to 2000 characters)"
        } else {
            "A note recorded on the finding"
        })
}

fn command() -> clap::Command {
    clap::Command::new("drift")
        .subcommand_required(true)
        .subcommand(paging::args(
            clap::Command::new("list")
                .about("Drift findings, newest first: tenant-wide (open ones by default), or one AI System's (every status by default)")
                .arg(
                    Arg::new("system")
                        .long("system")
                        .value_name("SYSTEM")
                        .help("Only this AI System's findings"),
                )
                .arg(
                    Arg::new("status")
                        .long("status")
                        .value_name("STATUS")
                        .value_parser(STATUSES)
                        .help("Only findings with this status"),
                )
                .arg(
                    Arg::new("class")
                        .long("class")
                        .value_name("CLASS")
                        .help("Only findings of this drift class (behavioural, cost, dependency, model, input, conformance, contract, agent, ...)"),
                )
                .arg(
                    Arg::new("period")
                        .long("period")
                        .value_name("DURATION")
                        .default_value("30d")
                        .value_parser(period_hours)
                        .help("Findings detected in this period: hours or days, as 168h or 7d (1h to 365d)"),
                ),
        ))
        .subcommand(
            clap::Command::new("show")
                .about("One finding, whatever its status or age")
                .arg(finding_arg()),
        )
        .subcommand(
            clap::Command::new("ack")
                .about("Acknowledge a finding: someone is looking at it (it stays open; needs resourcegroup:update)")
                .arg(finding_arg())
                .arg(note_arg(false)),
        )
        .subcommand(
            clap::Command::new("resolve")
                .about("Close a finding with a kind: accepted_change (the new normal) or cause_fixed (an incident, excluded from judgement); needs resourcegroup:update")
                .arg(finding_arg())
                .arg(
                    Arg::new("kind")
                        .long("kind")
                        .value_name("KIND")
                        .required(true)
                        .value_parser(["accepted_change", "cause_fixed"])
                        .help("accepted_change: a baseline epoch starts at the change point; cause_fixed: an incident window [change point, now] is excluded (a false positive: `brutor drift false-positive`)"),
                )
                .arg(note_arg(true))
                .arg(
                    Arg::new("window-start")
                        .long("window-start")
                        .value_name("TIME")
                        .help("cause_fixed: the incident window's start, RFC 3339 (default: the change point)"),
                )
                .arg(
                    Arg::new("window-end")
                        .long("window-end")
                        .value_name("TIME")
                        .help("cause_fixed: the incident window's end, exclusive, RFC 3339 (default: now)"),
                )
                .arg(
                    Arg::new("cause-category")
                        .long("cause-category")
                        .value_name("CATEGORY")
                        .value_parser(["provider_outage", "platform_incident", "maintenance", "other"])
                        .help("cause_fixed: what the incident was (default: other)"),
                )
                .arg(
                    Arg::new("tenant-wide")
                        .long("tenant-wide")
                        .action(ArgAction::SetTrue)
                        .help("cause_fixed: the window covers every AI System of the tenant (a provider outage)"),
                )
                .arg(
                    Arg::new("incident-window")
                        .long("incident-window")
                        .value_name("WINDOW")
                        .conflicts_with_all(WINDOW_FLAGS)
                        .help("cause_fixed: attach the finding to this existing incident window instead of declaring one"),
                ),
        )
        .subcommand(
            clap::Command::new("false-positive")
                .about("Close a finding as a false positive: the detector was wrong, and only this outcome tunes it (needs resourcegroup:update)")
                .arg(finding_arg())
                .arg(note_arg(true)),
        )
}

fn run(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    match m.subcommand() {
        Some(("list", m)) => list(m, ctx),
        Some(("show", m)) => show(m, ctx),
        Some(("ack", m)) => ack(m, ctx),
        Some(("resolve", m)) => resolve(m, ctx),
        Some(("false-positive", m)) => false_positive(m, ctx),
        _ => Err(CliError::usage("brutor drift: name a command (`--help`)").into()),
    }
}

server_item!(
    /// A finding in a list, as the server sent it.
    DriftItem,
    "DriftFindingList",
    [
        ("FINDING", "id"),
        ("SYSTEM", "ai_system_id"),
        ("CLASS", "drift_class"),
        ("METRIC", "metric_key"),
        ("SEVERITY", "severity"),
        ("CAUSE", "attributed_cause"),
        ("STATUS", "status"),
        ("DETECTED", "detected_at"),
    ]
);

fn finding_table(doc: &Value, t: &mut Table) {
    t.field("finding", cell(&doc["id"]));
    t.field("system", cell(&doc["ai_system_id"]));
    t.field(
        "metric",
        format!(
            "{} ({})",
            cell(&doc["metric_key"]),
            cell(&doc["drift_class"])
        ),
    );
    t.field(
        "change",
        format!(
            "{} -> {} ({}, effect {})",
            cell(&doc["baseline_value"]),
            cell(&doc["observed_value"]),
            cell(&doc["direction"]),
            cell(&doc["effect_size"])
        ),
    );
    t.field("severity", cell(&doc["severity"]));
    t.field(
        "cause",
        format!(
            "{} (confidence {})",
            cell(&doc["attributed_cause"]),
            cell(&doc["cause_confidence"])
        ),
    );
    t.field("status", cell(&doc["status"]));
    t.field("detected", cell(&doc["detected_at"]));
    if !doc["resolution_kind"].is_null() {
        t.field(
            "resolved",
            format!(
                "{} by {} at {}",
                cell(&doc["resolution_kind"]),
                cell(&doc["resolved_by"]),
                cell(&doc["resolved_at"])
            ),
        );
    }
    if !doc["resolution_note"].is_null() {
        t.field("note", cell(&doc["resolution_note"]));
    }
}

server_document!(
    /// One finding, as the server sent it.
    DriftFinding,
    "DriftFinding",
    |doc, t| {
        finding_table(doc, t);
    }
);

server_document!(
    /// A closed finding and the effect its kind wrote, as the server sent it.
    DriftResolution,
    "DriftResolution",
    |doc, t| {
        finding_table(doc, t);
        if !doc["baseline_epoch"].is_null() {
            t.field(
                "baseline epoch",
                format!(
                    "{} from {}",
                    cell(&doc["baseline_epoch"]["id"]),
                    cell(&doc["baseline_epoch"]["starts_at"])
                ),
            );
        }
        if !doc["incident_window"].is_null() {
            let w = &doc["incident_window"];
            t.field(
                "incident window",
                format!(
                    "{} [{}, {}) {} run(s) excluded",
                    cell(&w["id"]),
                    cell(&w["starts_at"]),
                    cell(&w["ends_at"]),
                    cell(&w["runs_excluded"])
                ),
            );
        }
        t.field("sealed", cell(&doc["seal"]["status"]));
    }
);

fn opt(m: &ArgMatches, name: &str) -> Option<String> {
    m.get_one::<String>(name).cloned()
}

fn list(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let tenant_id = tenant(ctx)?;
    let status = opt(m, "status");
    let class = opt(m, "class");
    let period = m.get_one::<u32>("period").map(|h| i64::from(*h));
    let system = opt(m, "system");
    let client = ctx.session.admin()?;
    let page_of = |page: types::DriftListResponse| -> Result<Page<DriftItem>, CliError> {
        Ok(Page {
            items: page
                .events
                .iter()
                .map(|e| DriftItem::of(e, "drift finding"))
                .collect::<Result<_, _>>()?,
            offset: page.offset,
            total: page.total,
        })
    };
    let list: List<DriftItem> = match &system {
        Some(sys) => paging::collect(
            m,
            |offset, limit| {
                let query = types::GetAiSystemsAiSystemIdDriftQuery {
                    drift_class: class.clone(),
                    limit: Some(limit),
                    offset: Some(offset),
                    period_hours: period,
                    status: status.clone(),
                    tenant_id: tenant_id.clone(),
                };
                page_of(
                    ctx.session
                        .run(client.get_ai_systems_ai_system_id_drift(sys, &query))?,
                )
            },
            &ops::GET_AI_SYSTEMS_AI_SYSTEM_ID_DRIFT,
        )?,
        None => paging::collect(
            m,
            |offset, limit| {
                let query = types::GetDriftQuery {
                    drift_class: class.clone(),
                    limit: Some(limit),
                    offset: Some(offset),
                    period_hours: period,
                    status: status.clone(),
                    tenant_id: tenant_id.clone(),
                };
                page_of(ctx.session.run(client.get_drift(&query))?)
            },
            &ops::GET_DRIFT,
        )?,
    };
    ctx.emit(&list)
}

fn show(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = arg(m, "finding")?;
    let query = types::GetDriftEventIdQuery {
        tenant_id: tenant(ctx)?,
    };
    let client = ctx.session.admin()?;
    let e = ctx.session.run(client.get_drift_event_id(id, &query))?;
    ctx.emit(&DriftFinding {
        members: members(to_value(&e)?, "drift finding")?,
    })
}

fn ack(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = arg(m, "finding")?;
    let query = types::PostDriftEventIdAckQuery {
        tenant_id: tenant(ctx)?,
    };
    let body = types::AckRequest {
        note: opt(m, "note"),
    };
    let client = ctx.session.admin()?;
    let e = ctx
        .session
        .run(client.post_drift_event_id_ack(id, &query, Some(&body)))?;
    ctx.emit(&DriftFinding {
        members: members(to_value(&e)?, "drift finding")?,
    })
}

fn kind<T: serde::de::DeserializeOwned>(flag: &str, value: &str) -> Result<T, CliError> {
    serde_json::from_value(json!(value))
        .map_err(|_| CliError::usage(format!("--{flag} {value}: not a value this server accepts")))
}

fn resolve(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = arg(m, "finding")?;
    let kind_name = arg(m, "kind")?;
    let cause_fixed = kind_name == "cause_fixed";
    if !cause_fixed {
        let given: Vec<String> = WINDOW_FLAGS
            .iter()
            .chain(std::iter::once(&"incident-window"))
            .filter(|f| m.value_source(f) == Some(clap::parser::ValueSource::CommandLine))
            .map(|f| format!("--{f}"))
            .collect();
        if !given.is_empty() {
            return Err(CliError::usage(format!(
                "{} shape an incident window: only with --kind cause_fixed",
                given.join(", ")
            ))
            .into());
        }
    }
    let body = types::CloseDriftRequest {
        kind: kind("kind", kind_name)?,
        note: arg(m, "note")?.to_owned(),
        window_starts_at: opt(m, "window-start"),
        window_ends_at: opt(m, "window-end"),
        cause_category: opt(m, "cause-category")
            .map(|c| kind("cause-category", &c))
            .transpose()?,
        tenant_wide: cause_fixed.then(|| m.get_flag("tenant-wide")),
        incident_window_id: opt(m, "incident-window"),
    };
    let query = types::PostDriftEventIdResolveQuery {
        tenant_id: tenant(ctx)?,
    };
    let client = ctx.session.admin()?;
    let r = ctx
        .session
        .run(client.post_drift_event_id_resolve(id, &query, &body))?;
    ctx.emit(&DriftResolution {
        members: members(to_value(&r)?, "drift resolution")?,
    })
}

fn false_positive(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = arg(m, "finding")?;
    let body = types::CloseDriftRequest {
        kind: types::CloseDriftRequestKind::FalsePositive,
        note: arg(m, "note")?.to_owned(),
        window_starts_at: None,
        window_ends_at: None,
        cause_category: None,
        tenant_wide: None,
        incident_window_id: None,
    };
    let query = types::PostDriftEventIdFalsePositiveQuery {
        tenant_id: tenant(ctx)?,
    };
    let client = ctx.session.admin()?;
    let r = ctx
        .session
        .run(client.post_drift_event_id_false_positive(id, &query, &body))?;
    ctx.emit(&DriftResolution {
        members: members(to_value(&r)?, "drift resolution")?,
    })
}
