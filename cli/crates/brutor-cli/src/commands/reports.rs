// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor reports`: the compliance Evidence Reports (one per framework,
//! AI System and period) and their evidence bundles.

use brutor_api::control_plane::types;
use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::{Map, Value};

use super::assurance::tenant;
use super::evidence::BUNDLE_CONTENT;
use super::files::{self, members, to_value};
use super::paging::{self, Page};
use crate::error::CliError;
use crate::exit::Exit;
use crate::output::kinds::{KindEntry, List, ListItem};
use crate::output::table::cell;
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context};
use crate::server_document;

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<EvidenceReport>(
            "A compliance Evidence Report with its rows, as the server sent it (`brutor reports show`)",
        ),
        KindEntry::cli::<EvidenceReportGeneration>(
            "A generated Evidence Report: the report, whether it was new or regenerated, and its seal (`brutor reports generate`)",
        ),
        KindEntry::cli::<List<ReportItem>>(
            "A page of Evidence Reports, without their rows (`brutor reports list`)",
        ),
    ]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "reports",
            "Compliance Evidence Reports and their evidence bundles",
            command,
            run,
        )
        .with_outputs(&[
            CommandOutput {
                path: "list",
                kind: "EvidenceReportList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "generate",
                kind: "EvidenceReportGeneration",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "show",
                kind: "EvidenceReport",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "bundle",
                kind: "ExportedFile",
                exit_codes: Exit::SERVER,
            },
        ]),
    ]
}

fn id_arg() -> Arg {
    Arg::new("report_id")
        .value_name("REPORT")
        .required(true)
        .help("The report's id (`brutor reports list`)")
}

fn command() -> clap::Command {
    clap::Command::new("reports")
        .subcommand_required(true)
        .subcommand(paging::args(
            clap::Command::new("list")
                .about("The Evidence Reports, newest first")
                .arg(Arg::new("framework").long("framework").value_name("FRAMEWORK").help("Only this framework's"))
                .arg(Arg::new("system").long("system").value_name("SYSTEM").help("Only this AI System's"))
                .arg(Arg::new("cadence").long("cadence").value_name("CADENCE").help("Only this cadence's (monthly, quarterly, ...)")),
        ))
        .subcommand(
            clap::Command::new("generate")
                .about("Generate an Evidence Report now (the same period again returns the report it already has)")
                .arg(Arg::new("framework").long("framework").value_name("FRAMEWORK").required(true).help("The framework"))
                .arg(Arg::new("system").long("system").value_name("SYSTEM").help("One AI System (default: the tenant)"))
                .arg(Arg::new("cadence").long("cadence").value_name("CADENCE").help("The cadence (default: the server's)"))
                .arg(Arg::new("period-start").long("period-start").value_name("DATE").help("The period's first day (default: the current period)"))
                .arg(Arg::new("force").long("force").action(ArgAction::SetTrue).help("Regenerate a report the period already has")),
        )
        .subcommand(clap::Command::new("show").about("One Evidence Report with its rows").arg(id_arg()))
        .subcommand(
            clap::Command::new("bundle")
                .about("Write a report's evidence bundle to a file (verify it with `brutor evidence verify`)")
                .arg(id_arg())
                .arg(
                    Arg::new("output-file")
                        .short('o')
                        .long("output-file")
                        .value_name("FILE")
                        .required(true)
                        .help("Write the bundle to FILE (`-`: stdout, the bundle alone)"),
                ),
        )
}

fn run(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    match m.subcommand() {
        Some(("list", m)) => list(m, ctx),
        Some(("generate", m)) => generate(m, ctx),
        Some(("show", m)) => show(m, ctx),
        Some(("bundle", m)) => bundle(m, ctx),
        _ => Err(CliError::usage("brutor reports: name a command (`--help`)").into()),
    }
}

fn opt(m: &ArgMatches, name: &str) -> Option<String> {
    m.get_one::<String>(name).cloned()
}

fn report_id(m: &ArgMatches) -> Result<&str, CliError> {
    m.get_one::<String>("report_id")
        .map(String::as_str)
        .ok_or_else(|| CliError::usage("missing <REPORT>"))
}

/// An Evidence Report in a list, as the server sent it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ReportItem {
    /// The report's members, as the server sent them.
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl ListItem for ReportItem {
    const LIST_KIND: &'static str = "EvidenceReportList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("REPORT", "id"),
        ("FRAMEWORK", "framework_id"),
        ("SYSTEM", "ai_system_id"),
        ("CADENCE", "cadence"),
        ("PERIOD", "period_start"),
        ("STATUS", "status"),
    ];
}

server_document!(
    /// A compliance Evidence Report, as the server sent it.
    EvidenceReport,
    "EvidenceReport",
    |doc, t| {
        t.field("report", cell(&doc["id"]));
        t.field("framework", cell(&doc["framework_id"]));
        t.field("system", cell(&doc["ai_system_id"]));
        t.field(
            "period",
            format!(
                "{} to {}",
                cell(&doc["period_start"]),
                cell(&doc["period_end"])
            ),
        );
        t.field("status", cell(&doc["status"]));
        t.field("bundle", cell(&doc["bundle_id"]));
    }
);

server_document!(
    /// A generated Evidence Report, as the server sent it.
    EvidenceReportGeneration,
    "EvidenceReportGeneration",
    |doc, t| {
        t.field("report", cell(&doc["report"]["id"]));
        t.field("created", cell(&doc["created"]));
        t.field("regenerated", cell(&doc["regenerated"]));
        t.field("status", cell(&doc["report"]["status"]));
        if !doc["bundle_error"].is_null() {
            t.field("bundle error", cell(&doc["bundle_error"]));
        }
    }
);

fn list(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let tenant_id = tenant(ctx)?;
    let client = ctx.session.admin()?;
    let (framework, system, cadence) = (opt(m, "framework"), opt(m, "system"), opt(m, "cadence"));
    let list: List<ReportItem> = paging::collect(
        m,
        |offset, limit| {
            let query = types::GetComplianceReportsQuery {
                ai_system_id: system.clone(),
                cadence: cadence.clone(),
                framework: framework.clone(),
                limit: Some(limit),
                offset: Some(offset),
                tenant_id: tenant_id.clone(),
            };
            let page = ctx.session.run(client.get_compliance_reports(&query))?;
            Ok(Page {
                items: page
                    .items
                    .iter()
                    .map(|r| {
                        Ok(ReportItem {
                            members: members(to_value(r)?, "report")?,
                        })
                    })
                    .collect::<Result<_, CliError>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &brutor_api::control_plane::operations::GET_COMPLIANCE_REPORTS,
    )?;
    ctx.emit(&list)
}

fn generate(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let framework = opt(m, "framework").ok_or_else(|| CliError::usage("missing --framework"))?;
    let body = types::ReportGenerateRequest {
        framework_id: framework,
        ai_system_id: opt(m, "system"),
        cadence: opt(m, "cadence"),
        period_start: opt(m, "period-start"),
        force: m.get_flag("force").then_some(true),
    };
    let query = types::PostComplianceReportsQuery {
        tenant_id: tenant(ctx)?,
    };
    let client = ctx.session.admin()?;
    let r = ctx
        .session
        .run(client.post_compliance_reports(&query, &body))?;
    ctx.emit(&EvidenceReportGeneration {
        members: members(to_value(&r)?, "report")?,
    })
}

fn show(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let query = types::GetComplianceReportsReportIdQuery {
        tenant_id: tenant(ctx)?,
    };
    let client = ctx.session.admin()?;
    let r = ctx
        .session
        .run(client.get_compliance_reports_report_id(report_id(m)?, &query))?;
    ctx.emit(&EvidenceReport {
        members: members(to_value(&r)?, "report")?,
    })
}

fn bundle(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = report_id(m)?;
    let query = types::GetComplianceReportsReportIdBundleQuery {
        tenant_id: tenant(ctx)?,
    };
    // A hashed, signed document: written as the server keeps it.
    let op = &brutor_api::control_plane::operations::GET_COMPLIANCE_REPORTS_REPORT_ID_BUNDLE;
    let path = format!(
        "/v1/admin/compliance/reports/{}/bundle",
        paging::segment(op, "report_id", id)?
    );
    let doc = paging::document(ctx, op, path, &query, None::<&()>)?;
    if doc.get("manifest").is_none() {
        return Err(CliError::new(
            crate::error::CliCode::InvalidResponse,
            "the server's answer is not an evidence bundle",
        )
        .into());
    }
    let mut facts = Map::new();
    facts.insert("report_id".into(), Value::String(id.to_owned()));
    let target = m
        .get_one::<String>("output-file")
        .map_or("-", String::as_str);
    files::export(ctx, target, BUNDLE_CONTENT, &doc, facts)
}
