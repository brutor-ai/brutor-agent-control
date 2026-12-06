// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor assurance`: the release gate, the live Assurance Report, its
//! immutable snapshots and the portable Assurance Certificate.
//!
//! The gate is the server's (`POST .../assurance/gate`): the CLI sends what
//! the release requires and maps the answer to the exit code, 0 when it
//! passed and 9 when it did not, with every condition and its evidence in
//! the `GateResult`. The order of the statuses and what counts as drift are
//! the product's, never decided here.

use brutor_api::control_plane::types;
use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::files::{self, members, period_hours, to_value};
use super::paging::{self, Page};
use crate::error::CliError;
use crate::exit::Exit;
use crate::output::kinds::{Kind, KindEntry, List, ListItem};
use crate::output::table::{Table, cell};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context, OutputVariant};
use crate::server_document;

/// The exit codes of the gate: a server call's, and a failed gate.
const GATE_EXITS: &[Exit] = &[
    Exit::NotAuthenticated,
    Exit::PermissionDenied,
    Exit::NotFound,
    Exit::Conflict,
    Exit::Refused,
    Exit::GateFailed,
    Exit::Unavailable,
    Exit::NotAvailable,
];

/// The content name of an exported certificate.
pub const CERTIFICATE_CONTENT: &str = "ai.brutor/ai-system-assurance-report";

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<GateResult>(
            "The release gate's decision: passed, the status, and every condition with its evidence (`brutor assurance gate`)",
        ),
        KindEntry::cli::<AssuranceReport>(
            "The live Assurance Report of an AI System, as the server built it (`brutor assurance report`)",
        ),
        KindEntry::cli::<AssuranceSnapshot>(
            "An immutable assurance snapshot: its id, period, contract and verdict (`brutor assurance snapshot`)",
        ),
        KindEntry::cli::<List<SnapshotItem>>(
            "A page of an AI System's assurance snapshots, newest first (`brutor assurance history`)",
        ),
        KindEntry::cli::<AssuranceCertificate>(
            "A snapshot as the portable Assurance Certificate: the frozen report, its digest and attestation",
        ),
    ]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "assurance",
            "The release gate, the Assurance Report, snapshots and certificates of an AI System",
            command,
            run,
        )
        .with_output_variants(&[OutputVariant {
            path: "certificate",
            kind: "ExportedFile",
            when: "With --output-file FILE",
        }])
        .with_outputs(&[
            CommandOutput {
                path: "gate",
                kind: "GateResult",
                exit_codes: GATE_EXITS,
            },
            CommandOutput {
                path: "report",
                kind: "AssuranceReport",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "snapshot",
                kind: "AssuranceSnapshot",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "history",
                kind: "AssuranceSnapshotList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "certificate",
                kind: "AssuranceCertificate",
                exit_codes: Exit::SERVER,
            },
        ]),
    ]
}

fn system_arg() -> Arg {
    Arg::new("system")
        .value_name("SYSTEM")
        .required(true)
        .help("The AI System's id")
}

fn period_arg(default: &'static str) -> Arg {
    Arg::new("period")
        .long("period")
        .value_name("DURATION")
        .default_value(default)
        .value_parser(period_hours)
        .help("The report's period: hours or days, as 168h or 7d (1h to 365d)")
}

fn command() -> clap::Command {
    clap::Command::new("assurance")
        .subcommand_required(true)
        .subcommand(
            clap::Command::new("gate")
                .about("The release gate: exit 0 when the AI System meets what the release requires, 9 when it does not")
                .arg(system_arg())
                .arg(
                    Arg::new("require")
                        .long("require")
                        .value_name("STATUS")
                        .required(true)
                        .value_parser(["assured", "assured_with_exceptions", "conditionally_assured"])
                        .help("The weakest assurance status the release accepts (strongest first: assured, assured_with_exceptions, conditionally_assured)"),
                )
                .arg(period_arg("720h"))
                .arg(
                    Arg::new("max-open-drift")
                        .long("max-open-drift")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u32))
                        .help("At most N unexplained drift findings open in the period"),
                )
                .arg(
                    Arg::new("require-current-contract")
                        .long("require-current-contract")
                        .action(ArgAction::SetTrue)
                        .help("An approved contract must be in force and match the configuration that runs"),
                )
                .arg(
                    Arg::new("snapshot")
                        .long("snapshot")
                        .action(ArgAction::SetTrue)
                        .help("Capture an immutable snapshot for the release record and decide over it (needs resourcegroup:update)"),
                )
                .arg(
                    Arg::new("certificate")
                        .long("certificate")
                        .value_name("FILE")
                        .requires("snapshot")
                        .help("Write the snapshot's Assurance Certificate to FILE, passed or not (needs --snapshot)"),
                ),
        )
        .subcommand(
            clap::Command::new("report")
                .about("The live Assurance Report, as the server builds it")
                .arg(system_arg())
                .arg(period_arg("720h")),
        )
        .subcommand(
            clap::Command::new("snapshot")
                .about("Capture an immutable snapshot of the Assurance Report (needs resourcegroup:update)")
                .arg(system_arg())
                .arg(period_arg("720h")),
        )
        .subcommand(
            paging::args(
                clap::Command::new("history")
                    .about("The AI System's assurance snapshots, newest first")
                    .arg(system_arg()),
            ),
        )
        .subcommand(
            clap::Command::new("certificate")
                .about("A snapshot as the portable Assurance Certificate (verifiable with sha256sum and any Ed25519 library)")
                .arg(system_arg())
                .arg(
                    Arg::new("snapshot_id")
                        .value_name("SNAPSHOT")
                        .required(true)
                        .help("The snapshot's id (`brutor assurance history`)"),
                )
                .arg(
                    Arg::new("output-file")
                        .short('o')
                        .long("output-file")
                        .value_name("FILE")
                        .help("Write the certificate to FILE (`-`: stdout, the certificate alone)"),
                ),
        )
}

fn run(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    match m.subcommand() {
        Some(("gate", m)) => gate(m, ctx),
        Some(("report", m)) => report(m, ctx),
        Some(("snapshot", m)) => snapshot(m, ctx),
        Some(("history", m)) => history(m, ctx),
        Some(("certificate", m)) => certificate(m, ctx),
        _ => Err(CliError::usage("brutor assurance: name a command (`--help`)").into()),
    }
}

/// The required argument `name`.
pub fn arg<'a>(m: &'a ArgMatches, name: &str) -> Result<&'a str, CliError> {
    m.get_one::<String>(name)
        .map(String::as_str)
        .ok_or_else(|| CliError::usage(format!("missing <{name}>")))
}

fn period(m: &ArgMatches) -> Result<u32, CliError> {
    m.get_one::<u32>("period")
        .copied()
        .ok_or_else(|| CliError::usage("missing --period"))
}

/// The tenant a system administrator acts in (`--tenant`); `None` otherwise.
pub fn tenant(ctx: &Context<'_>) -> Result<Option<String>, CliError> {
    Ok(ctx.session.selection()?.tenant.clone())
}

// ------------------------------------------------------------------ gate

/// One condition of the gate, with its evidence.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct GateCondition {
    /// `assurance_status`, `open_unexplained_drift`, `current_contract` or `lifecycle`.
    pub condition: String,
    /// Whether it held.
    pub passed: bool,
    /// What the report says.
    pub observed: Value,
    /// What the gate requires.
    pub required: Value,
    /// One sentence, for a person.
    pub detail: String,
    /// A JSON Pointer into the Assurance Report the gate decided over (the
    /// snapshot's, when one was captured).
    pub evidence_ref: String,
    /// `lifecycle`: the requirements the move to active does not meet.
    pub unmet_requirements: Vec<String>,
}

/// The release gate's decision.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct GateResult {
    /// The AI System.
    pub ai_system_id: String,
    /// Every condition held: `brutor` exits 0, else 9.
    pub passed: bool,
    /// The report's assurance status.
    pub status: String,
    /// What the release required.
    pub require: String,
    /// The report's period, in hours.
    pub period_hours: i64,
    /// When the report the gate decided over was built.
    pub generated_at: String,
    /// The conditions that failed, in order.
    pub failures: Vec<GateCondition>,
    /// Every condition evaluated, in order.
    pub conditions: Vec<GateCondition>,
    /// The snapshot captured for the release record (`--snapshot`).
    pub snapshot_id: Option<String>,
    /// Derived: where `--certificate` wrote the snapshot's Assurance Certificate.
    pub certificate_file: Option<String>,
}

impl Kind for GateResult {
    const KIND: &'static str = "GateResult";
    fn table(doc: &Value, t: &mut Table) {
        let passed = doc["passed"] == Value::Bool(true);
        t.field(
            "gate",
            if passed {
                "PASSED".to_owned()
            } else {
                format!(
                    "FAILED ({} of {} conditions)",
                    doc["failures"].as_array().map_or(0, Vec::len),
                    doc["conditions"].as_array().map_or(0, Vec::len)
                )
            },
        );
        t.field("system", cell(&doc["ai_system_id"]));
        t.field(
            "status",
            format!(
                "{} (required: {})",
                cell(&doc["status"]),
                cell(&doc["require"])
            ),
        );
        for c in doc["conditions"].as_array().into_iter().flatten() {
            t.line(format!(
                "  [{}] {}: {} ({})",
                if c["passed"] == Value::Bool(true) {
                    "ok"
                } else {
                    "FAIL"
                },
                cell(&c["condition"]),
                cell(&c["detail"]),
                cell(&c["evidence_ref"])
            ));
        }
        if !doc["snapshot_id"].is_null() {
            t.field("snapshot", cell(&doc["snapshot_id"]));
        }
        if !doc["certificate_file"].is_null() {
            t.field("certificate", cell(&doc["certificate_file"]));
        }
    }
}

fn condition(c: &types::AssuranceGateCondition) -> Result<GateCondition, CliError> {
    let v = to_value(c)?;
    Ok(GateCondition {
        condition: v["condition"].as_str().unwrap_or_default().to_owned(),
        passed: c.passed,
        observed: v["observed"].clone(),
        required: v["required"].clone(),
        detail: c.detail.clone(),
        evidence_ref: c.evidence_ref.clone(),
        unmet_requirements: c.unmet_requirements.clone(),
    })
}

fn require(name: &str) -> Result<types::AssuranceGateRequestRequire, CliError> {
    serde_json::from_value(Value::String(name.to_owned())).map_err(|_| {
        CliError::usage(format!(
            "--require {name}: not a status a release can require"
        ))
    })
}

fn gate(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let snapshot = m.get_flag("snapshot");
    let body = types::AssuranceGateRequest {
        require: require(arg(m, "require")?)?,
        period_hours: Some(i64::from(period(m)?)),
        max_open_drift: m.get_one::<u32>("max-open-drift").map(|n| i64::from(*n)),
        require_current_contract: Some(m.get_flag("require-current-contract")),
        snapshot: Some(snapshot),
    };
    let query = types::PostAiSystemsAiSystemIdAssuranceGateQuery {
        tenant_id: tenant(ctx)?,
    };
    let client = ctx.session.admin()?;
    let answer = ctx
        .session
        .run(client.post_ai_systems_ai_system_id_assurance_gate(system, &query, &body))?;
    let mut result = GateResult {
        ai_system_id: answer.ai_system_id.clone(),
        passed: answer.passed,
        status: to_value(&answer.status)?
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        require: to_value(&answer.require)?
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        period_hours: answer.period_hours,
        generated_at: answer.generated_at.clone(),
        failures: answer
            .failures
            .iter()
            .map(condition)
            .collect::<Result<_, _>>()?,
        conditions: answer
            .conditions
            .iter()
            .map(condition)
            .collect::<Result<_, _>>()?,
        snapshot_id: answer.snapshot_id.clone(),
        certificate_file: None,
    };
    if result.failures.iter().any(|f| f.passed) || (result.passed != result.failures.is_empty()) {
        return Err(CliError::new(
            crate::error::CliCode::InvalidResponse,
            "the server's gate answer contradicts itself: `passed` and `failures` disagree",
        )
        .into());
    }
    if let Some(file) = m.get_one::<String>("certificate") {
        let Some(id) = result.snapshot_id.clone() else {
            return Err(CliError::new(
                crate::error::CliCode::InvalidResponse,
                "the server captured no snapshot for --snapshot: no certificate to write",
            )
            .into());
        };
        let cert = certificate_value(ctx, system, &id)?;
        files::write_atomically(std::path::Path::new(file), &files::file_text(&cert)?)?;
        result.certificate_file = Some(file.clone());
    }
    ctx.emit(&result)?;
    if result.passed {
        Ok(())
    } else {
        ctx.note(&format!(
            "the gate failed: {}",
            result
                .failures
                .iter()
                .map(|f| f.condition.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        Err(CommandError::verdict(Exit::GateFailed))
    }
}

// ------------------------------------------------------------------ documents

server_document!(
    /// The live Assurance Report, unaltered.
    AssuranceReport,
    "AssuranceReport",
    |doc, t| {
        t.field("system", cell(&doc["identity"]["name"]));
        t.field("status", cell(&doc["assurance_summary"]["status"]["label"]));
        t.field("level", cell(&doc["assurance_summary"]["level"]["label"]));
        t.field("period", format!("{}h", cell(&doc["period_hours"])));
        t.field("generated", cell(&doc["generated_at"]));
        t.field("conclusion", cell(&doc["verdict"]["conclusion"]));
    }
);

server_document!(
    /// An immutable assurance snapshot's summary, as the server sent it.
    AssuranceSnapshot,
    "AssuranceSnapshot",
    |doc, t| {
        t.field("snapshot", cell(&doc["id"]));
        t.field("system", cell(&doc["ai_system_id"]));
        t.field("verdict", cell(&doc["verdict_status"]));
        t.field("signed", cell(&doc["signed"]));
        t.field("captured", cell(&doc["created_at"]));
    }
);

server_document!(
    /// The Assurance Certificate, unaltered: the frozen report, its digest and attestation.
    AssuranceCertificate,
    "AssuranceCertificate",
    |doc, t| {
        t.field("snapshot", cell(&doc["certificate"]["snapshot_id"]));
        t.field("captured", cell(&doc["certificate"]["captured_at"]));
        t.field("signed", cell(&doc["attestation"]["signed"]));
        t.field(
            "report sha256",
            cell(&doc["attestation"]["manifest"]["report_sha256"]),
        );
    }
);

/// A snapshot in a history page, as the server sent it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SnapshotItem {
    /// The snapshot's members, as the server sent them.
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl ListItem for SnapshotItem {
    const LIST_KIND: &'static str = "AssuranceSnapshotList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("SNAPSHOT", "id"),
        ("CAPTURED", "created_at"),
        ("TRIGGER", "trigger"),
        ("VERDICT", "verdict_status"),
        ("SIGNED", "signed"),
        ("CONTRACT", "contract_version"),
    ];
}

fn report(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let query = types::GetAiSystemsAiSystemIdAssuranceQuery {
        period_hours: Some(i64::from(period(m)?)),
        tenant_id: tenant(ctx)?,
    };
    let op = &brutor_api::control_plane::operations::GET_AI_SYSTEMS_AI_SYSTEM_ID_ASSURANCE;
    let path = format!(
        "/v1/admin/ai-systems/{}/assurance",
        paging::segment(op, "ai_system_id", system)?
    );
    // The report is the document a snapshot freezes: passed through as the
    // server built it, never through a typed model that could drop a member.
    let value = paging::document(ctx, op, path, &query, None::<&()>)?;
    ctx.emit(&AssuranceReport {
        members: members(value, "Assurance Report")?,
    })
}

fn snapshot(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let query = types::PostAiSystemsAiSystemIdAssuranceQuery {
        tenant_id: tenant(ctx)?,
    };
    let body = types::CaptureRequest {
        period_hours: Some(i64::from(period(m)?)),
    };
    let client = ctx.session.admin()?;
    let s = ctx
        .session
        .run(client.post_ai_systems_ai_system_id_assurance(system, &query, Some(&body)))?;
    ctx.emit(&AssuranceSnapshot {
        members: members(to_value(&s)?, "snapshot")?,
    })
}

fn history(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?.to_owned();
    let tenant_id = tenant(ctx)?;
    let client = ctx.session.admin()?;
    let list: List<SnapshotItem> = paging::collect(
        m,
        |offset, limit| {
            let query = types::GetAiSystemsAiSystemIdAssuranceHistoryQuery {
                limit: Some(limit),
                offset: Some(offset),
                tenant_id: tenant_id.clone(),
            };
            let page = ctx
                .session
                .run(client.get_ai_systems_ai_system_id_assurance_history(&system, &query))?;
            Ok(Page {
                items: page
                    .reports
                    .iter()
                    .map(|r| {
                        Ok(SnapshotItem {
                            members: members(to_value(r)?, "snapshot")?,
                        })
                    })
                    .collect::<Result<_, CliError>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &brutor_api::control_plane::operations::GET_AI_SYSTEMS_AI_SYSTEM_ID_ASSURANCE_HISTORY,
    )?;
    ctx.emit(&list)
}

/// The certificate of snapshot `id`, unaltered (it is a signed, hashed document).
fn certificate_value(ctx: &mut Context<'_>, system: &str, id: &str) -> Result<Value, CliError> {
    let query = types::GetAiSystemsAiSystemIdAssuranceHistoryReportIdExportQuery {
        tenant_id: tenant(ctx)?,
    };
    let op = &brutor_api::control_plane::operations::GET_AI_SYSTEMS_AI_SYSTEM_ID_ASSURANCE_HISTORY_REPORT_ID_EXPORT;
    let path = format!(
        "/v1/admin/ai-systems/{}/assurance/history/{}/export",
        paging::segment(op, "ai_system_id", system)?,
        paging::segment(op, "report_id", id)?
    );
    paging::document(ctx, op, path, &query, None::<&()>)
}

fn certificate(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let id = arg(m, "snapshot_id")?;
    let cert = certificate_value(ctx, system, id)?;
    if let Some(target) = m.get_one::<String>("output-file") {
        let mut facts = Map::new();
        facts.insert("snapshot_id".into(), json!(id));
        facts.insert("signed".into(), cert["attestation"]["signed"].clone());
        return files::export(ctx, target, CERTIFICATE_CONTENT, &cert, facts);
    }
    ctx.emit(&AssuranceCertificate {
        members: members(cert, "Assurance Certificate")?,
    })
}
