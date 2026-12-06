// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor systems`: AI Systems, their health, their lifecycle and its gate,
//! the gate's exceptions, and their compliance documentation.
//!
//! The lifecycle gate is the server's. `lifecycle SYS --to STAGE --check`
//! asks it about the move without making it (`?dry_run=true`: the same
//! inputs, the same checks, the stage untouched) and exits 9 when the move
//! would be refused, with every unmet requirement in the `LifecycleCheck`.
//! The move itself (`--to` without `--check`) is refused by the server with
//! `409 lifecycle_gate_refused` (exit 6), its decision in the error's
//! `details`.

use brutor_api::control_plane::{operations as ops, types};
use clap::{Arg, ArgAction, ArgMatches};
use serde_json::{Map, Value, json};

use super::assurance::{arg, tenant};
use super::files::{self, members, to_value};
use super::paging::{self, Page};
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::output::kinds::{KindEntry, List};
use crate::output::table::{Table, cell};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context, OutputVariant};
use crate::{server_document, server_item};

/// The lifecycle stages, in order.
pub const STAGES: [&str; 5] = ["proposed", "approved", "active", "deprecated", "retired"];

/// The content name of an exported documentation skeleton.
pub const DOCUMENTATION_CONTENT: &str = "ai.brutor/ai-system-documentation";

/// `lifecycle`: a move the gate refuses is a conflict (6), a check that
/// finds unmet requirements a failed gate (9).
const LIFECYCLE_EXITS: &[Exit] = &[
    Exit::NotAuthenticated,
    Exit::PermissionDenied,
    Exit::NotFound,
    Exit::Conflict,
    Exit::Refused,
    Exit::GateFailed,
    Exit::Unavailable,
    Exit::NotAvailable,
];

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<List<SystemItem>>(
            "A page of the AI Systems, with their stage, risk tier, owner and health (`brutor systems list`)",
        ),
        KindEntry::cli::<AiSystem>(
            "One AI System, as the server describes it (`brutor systems show`)",
        ),
        KindEntry::cli::<AiSystemHealth>(
            "An AI System's health score, its components and the reasons behind it (`brutor systems health`)",
        ),
        KindEntry::cli::<Lifecycle>(
            "An AI System's lifecycle: its stage, each transition with what it requires and what is missing, and its history (`brutor systems lifecycle`)",
        ),
        KindEntry::cli::<LifecycleCheck>(
            "The lifecycle gate's answer about a move it did not make (`brutor systems lifecycle --to STAGE --check`)",
        ),
        KindEntry::cli::<LifecycleTransition>(
            "A lifecycle transition that was made: from, to, the approver and the gate's decision (`brutor systems lifecycle --to STAGE`)",
        ),
        KindEntry::cli::<List<GateExceptionItem>>(
            "A page of an AI System's lifecycle gate exceptions (`brutor systems gate-exceptions list`)",
        ),
        KindEntry::cli::<GateException>(
            "A lifecycle gate exception: the requirement it lowers, to what, why, until when (`brutor systems gate-exceptions grant`)",
        ),
        KindEntry::cli::<GateExceptionRevoked>(
            "A revoked lifecycle gate exception (`brutor systems gate-exceptions revoke`)",
        ),
        KindEntry::cli::<Documentation>(
            "An AI System's sealed compliance documentation skeleton for one framework (`brutor systems documentation`)",
        ),
    ]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "systems",
            "AI Systems: list and show them, their health, the lifecycle and its gate, gate exceptions and documentation",
            command,
            run,
        )
        .with_output_variants(&[
            OutputVariant {
                path: "lifecycle",
                kind: "LifecycleTransition",
                when: "With --to",
            },
            OutputVariant {
                path: "lifecycle",
                kind: "LifecycleCheck",
                when: "With --to and --check",
            },
            OutputVariant {
                path: "documentation",
                kind: "ExportedFile",
                when: "With --output-file FILE",
            },
        ])
        .with_outputs(&[
            CommandOutput {
                path: "list",
                kind: "AiSystemList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "show",
                kind: "AiSystem",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "health",
                kind: "AiSystemHealth",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "lifecycle",
                kind: "Lifecycle",
                exit_codes: LIFECYCLE_EXITS,
            },
            CommandOutput {
                path: "gate-exceptions list",
                kind: "GateExceptionList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "gate-exceptions grant",
                kind: "GateException",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "gate-exceptions revoke",
                kind: "GateExceptionRevoked",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "documentation",
                kind: "Documentation",
                exit_codes: Exit::SERVER,
            },
        ]),
    ]
}

/// The positional AI System id.
pub fn system_arg() -> Arg {
    Arg::new("system")
        .value_name("SYSTEM")
        .required(true)
        .help("The AI System's id (`brutor systems list`)")
}

fn command() -> clap::Command {
    clap::Command::new("systems")
        .subcommand_required(true)
        .subcommand(paging::args(
            clap::Command::new("list")
                .about("The AI Systems, with their stage, risk tier, owner and health")
                .arg(
                    Arg::new("stage")
                        .long("stage")
                        .value_name("STAGE")
                        .value_parser(STAGES)
                        .help("Only AI Systems at this lifecycle stage"),
                )
                .arg(
                    Arg::new("risk-tier")
                        .long("risk-tier")
                        .value_name("TIER")
                        .help("Only AI Systems of this EU AI Act risk tier (minimal, limited, high, prohibited)"),
                )
                .arg(Arg::new("owner").long("owner").value_name("OWNER").help("Only AI Systems with this owner"))
                .arg(
                    Arg::new("kind")
                        .long("kind")
                        .value_name("KIND")
                        .help("Only AI Systems of this kind (agent, assistant, workflow, ...)"),
                )
                .arg(
                    Arg::new("undocumented")
                        .long("undocumented")
                        .action(ArgAction::SetTrue)
                        .help("Only AI Systems with governance gaps in their documentation"),
                )
                .arg(
                    Arg::new("include-inactive")
                        .long("include-inactive")
                        .action(ArgAction::SetTrue)
                        .help("Include deactivated AI Systems"),
                ),
        ))
        .subcommand(
            clap::Command::new("show")
                .about("One AI System, as the server describes it")
                .arg(system_arg()),
        )
        .subcommand(
            clap::Command::new("health")
                .about("The AI System's health score, its components and the reasons behind it")
                .arg(system_arg())
                .arg(
                    Arg::new("refresh")
                        .long("refresh")
                        .action(ArgAction::SetTrue)
                        .help("Compute it now instead of reading the last computed score"),
                ),
        )
        .subcommand(
            clap::Command::new("lifecycle")
                .about("The lifecycle: what each move requires and what is missing; with --to, move (or with --check, ask the gate)")
                .arg(system_arg())
                .arg(
                    Arg::new("to")
                        .long("to")
                        .value_name("STAGE")
                        .value_parser(STAGES)
                        .help("Move the AI System to STAGE through the lifecycle gate (needs resourcegroup:update)"),
                )
                .arg(
                    Arg::new("check")
                        .long("check")
                        .action(ArgAction::SetTrue)
                        .requires("to")
                        .help("Ask the gate about the move without making it: exit 0 when it would be made, 9 when not"),
                )
                .arg(
                    Arg::new("approved-by")
                        .long("approved-by")
                        .value_name("NAME")
                        .requires("to")
                        .help("The accountable approver, when it is not you (recorded beside you as the recorder)"),
                )
                .arg(
                    Arg::new("successor")
                        .long("successor")
                        .value_name("SYSTEM")
                        .requires("to")
                        .conflicts_with("no-successor")
                        .help("The AI System that takes over (a move to deprecated or retired)"),
                )
                .arg(
                    Arg::new("no-successor")
                        .long("no-successor")
                        .action(ArgAction::SetTrue)
                        .requires("to")
                        .help("State that no AI System takes over"),
                ),
        )
        .subcommand(
            clap::Command::new("gate-exceptions")
                .about("Exceptions to the lifecycle gate's identity floor: list, grant, revoke")
                .subcommand_required(true)
                .subcommand(paging::args(
                    clap::Command::new("list")
                        .about("The AI System's gate exceptions, active and past")
                        .arg(system_arg()),
                ))
                .subcommand(
                    clap::Command::new("grant")
                        .about("Grant an exception: a requirement held at a lower level, with a reason, until a time (needs identity_policy:manage)")
                        .arg(system_arg())
                        .arg(
                            Arg::new("requirement")
                                .long("requirement")
                                .value_name("REQUIREMENT")
                                .required(true)
                                .value_parser(["workload_identity_enforced"])
                                .help("The requirement the exception lowers"),
                        )
                        .arg(
                            Arg::new("level")
                                .long("level")
                                .value_name("LEVEL")
                                .required(true)
                                .value_parser(["bound_key"])
                                .help("The level the requirement is held to instead"),
                        )
                        .arg(
                            Arg::new("justification")
                                .long("justification")
                                .value_name("TEXT")
                                .required(true)
                                .help("Why: recorded with the exception and every transition it lets through"),
                        )
                        .arg(
                            Arg::new("expires")
                                .long("expires")
                                .value_name("TIME")
                                .required(true)
                                .help("When the exception lapses, RFC 3339 (2027-01-31T00:00:00Z)"),
                        ),
                )
                .subcommand(
                    clap::Command::new("revoke")
                        .about("Revoke an exception before it lapses (needs identity_policy:manage)")
                        .arg(system_arg())
                        .arg(
                            Arg::new("exception")
                                .value_name("EXCEPTION")
                                .required(true)
                                .help("The exception's id (`brutor systems gate-exceptions list`)"),
                        ),
                ),
        )
        .subcommand(
            clap::Command::new("documentation")
                .about("The AI System's compliance documentation skeleton for a framework, sealed as evidence (needs compliance:read)")
                .arg(system_arg())
                .arg(
                    Arg::new("framework")
                        .long("framework")
                        .value_name("FRAMEWORK")
                        .required(true)
                        .help("The framework's id (eu-ai-act, iso-42001, nist-ai-rmf, ...)"),
                )
                .arg(
                    Arg::new("output-file")
                        .short('o')
                        .long("output-file")
                        .value_name("FILE")
                        .help("Write the document to FILE as the server sent it (`-`: stdout, the document alone)"),
                ),
        )
}

fn run(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    match m.subcommand() {
        Some(("list", m)) => list(m, ctx),
        Some(("show", m)) => show(m, ctx),
        Some(("health", m)) => health(m, ctx),
        Some(("lifecycle", m)) => lifecycle(m, ctx),
        Some(("gate-exceptions", m)) => match m.subcommand() {
            Some(("list", m)) => exceptions_list(m, ctx),
            Some(("grant", m)) => exceptions_grant(m, ctx),
            Some(("revoke", m)) => exceptions_revoke(m, ctx),
            _ => {
                Err(CliError::usage("brutor systems gate-exceptions list | grant | revoke").into())
            }
        },
        Some(("documentation", m)) => documentation(m, ctx),
        _ => Err(CliError::usage("brutor systems: name a command (`--help`)").into()),
    }
}

fn opt(m: &ArgMatches, name: &str) -> Option<String> {
    m.get_one::<String>(name).cloned()
}

// ------------------------------------------------------------------ list, show, health

server_item!(
    /// An AI System in a list, as the server sent it.
    SystemItem,
    "AiSystemList",
    [
        ("SYSTEM", "id"),
        ("NAME", "name"),
        ("STAGE", "lifecycle_stage"),
        ("RISK", "risk_tier_effective"),
        ("OWNER", "owner"),
        ("HEALTH", "health_state"),
        ("DRIFT", "open_drift_events"),
    ]
);

fn list(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let tenant_id = tenant(ctx)?;
    let client = ctx.session.admin()?;
    let list: List<SystemItem> = paging::collect(
        m,
        |offset, limit| {
            let query = types::GetAiSystemsQuery {
                lifecycle_stage: opt(m, "stage"),
                risk_tier: opt(m, "risk-tier"),
                owner: opt(m, "owner"),
                system_kind: opt(m, "kind"),
                undocumented_only: Some(m.get_flag("undocumented")),
                include_inactive: Some(m.get_flag("include-inactive")),
                include_health: Some(true),
                limit: Some(limit),
                offset: Some(offset),
                tenant_id: tenant_id.clone(),
                ..Default::default()
            };
            let page = ctx.session.run(client.get_ai_systems(&query))?;
            Ok(Page {
                items: page
                    .systems
                    .iter()
                    .map(|s| SystemItem::of(s, "AI System"))
                    .collect::<Result<_, _>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_AI_SYSTEMS,
    )?;
    ctx.emit(&list)
}

server_document!(
    /// One AI System, as the server describes it.
    AiSystem,
    "AiSystem",
    |doc, t| {
        t.field("system", cell(&doc["id"]));
        t.field("name", cell(&doc["name"]));
        t.field("stage", cell(&doc["lifecycle_stage"]));
        t.field("risk tier", cell(&doc["eu_ai_act_risk_tier"]));
        t.field("owner", cell(&doc["owner"]));
        t.field("intended use", cell(&doc["intended_use"]));
        t.field("active", cell(&doc["is_active"]));
    }
);

fn show(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let client = ctx.session.admin()?;
    let query = types::GetResourceGroupsGroupIdQuery::default();
    let group = ctx
        .session
        .run(client.get_resource_groups_group_id(system, &query))?;
    let doc = members(to_value(&group)?, "AI System")?;
    // An AI System is a resource group of its own type: any other group is
    // not one, whatever its id.
    if doc.get("group_type").and_then(Value::as_str) != Some("ai_system") {
        return Err(
            CliError::new(CliCode::NotFound, format!("{system:?} is not an AI System"))
                .with_detail("ai_system_id", system.to_owned())
                .with_hint("`brutor systems list`")
                .into(),
        );
    }
    ctx.emit(&AiSystem { members: doc })
}

server_document!(
    /// An AI System's health, as the server computed it.
    AiSystemHealth,
    "AiSystemHealth",
    |doc, t| {
        t.field("system", cell(&doc["ai_system_id"]));
        t.field(
            "health",
            format!(
                "{} ({})",
                cell(&doc["health_state"]),
                cell(&doc["health_score"])
            ),
        );
        t.field("computed", cell(&doc["computed_at"]));
        t.field("open drift", cell(&doc["open_drift_events"]));
        t.field("runs (24h)", cell(&doc["runs_24h"]));
        for r in doc["reasons"].as_array().into_iter().flatten() {
            t.line(format!("  - {}", cell(r)));
        }
    }
);

fn health(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let query = types::GetAiSystemsAiSystemIdHealthQuery {
        refresh: Some(m.get_flag("refresh")),
        tenant_id: tenant(ctx)?,
    };
    let client = ctx.session.admin()?;
    let h = ctx
        .session
        .run(client.get_ai_systems_ai_system_id_health(system, &query))?;
    ctx.emit(&AiSystemHealth {
        members: members(to_value(&h)?, "health")?,
    })
}

// ------------------------------------------------------------------ lifecycle

/// The rows of the gate's requirements: `[ok]` or `[MISSING]`, the label, and
/// for a missing one why.
fn requirement_lines(t: &mut Table, requirements: &Value, indent: &str) {
    for r in requirements.as_array().into_iter().flatten() {
        let met = r["satisfied"] == Value::Bool(true);
        let mut line = format!(
            "{indent}[{}] {}",
            if met { "ok" } else { "MISSING" },
            cell(&r["label"])
        );
        if !met && !r["detail"].is_null() {
            line.push_str(&format!(": {}", cell(&r["detail"])));
        }
        t.line(line);
    }
}

server_document!(
    /// An AI System's lifecycle, as the server sent it.
    Lifecycle,
    "Lifecycle",
    |doc, t| {
        t.field("system", cell(&doc["ai_system_id"]));
        t.field("stage", cell(&doc["current_stage"]));
        for tr in doc["transitions"].as_array().into_iter().flatten() {
            t.line(format!(
                "-> {}: {}",
                cell(&tr["to_stage"]),
                if tr["allowed"] == Value::Bool(true) {
                    "allowed".to_owned()
                } else {
                    format!("{} missing", tr["unmet"].as_array().map_or(0, Vec::len))
                }
            ));
            requirement_lines(t, &tr["requirements"], "     ");
        }
    }
);

fn decision_table(doc: &Value, t: &mut Table) {
    let d = &doc["decision"];
    t.field("system", cell(&doc["ai_system_id"]));
    t.field(
        "move",
        format!("{} -> {}", cell(&doc["from_stage"]), cell(&doc["to_stage"])),
    );
    t.field("approved by", cell(&doc["approved_by"]));
    requirement_lines(t, &d["requirements"], "  ");
}

server_document!(
    /// The gate's answer about a move it did not make (`dry_run`).
    LifecycleCheck,
    "LifecycleCheck",
    |doc, t| {
        let allowed = doc["decision"]["allowed"] == Value::Bool(true);
        t.field(
            "gate",
            if allowed {
                "PASSED: the move would be made".to_owned()
            } else {
                format!(
                    "FAILED: {} requirement(s) missing",
                    doc["decision"]["unmet"].as_array().map_or(0, Vec::len)
                )
            },
        );
        decision_table(doc, t);
    }
);

server_document!(
    /// A lifecycle transition that was made, as the server recorded it.
    LifecycleTransition,
    "LifecycleTransition",
    |doc, t| {
        t.field("moved", "yes");
        decision_table(doc, t);
        t.field("recorded by", cell(&doc["recorded_by"]));
    }
);

fn lifecycle(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let Some(to) = opt(m, "to") else {
        let query = types::GetAiSystemsAiSystemIdLifecycleQuery {
            tenant_id: tenant(ctx)?,
        };
        let client = ctx.session.admin()?;
        let l = ctx
            .session
            .run(client.get_ai_systems_ai_system_id_lifecycle(system, &query))?;
        return ctx.emit(&Lifecycle {
            members: members(to_value(&l)?, "lifecycle")?,
        });
    };
    let check = m.get_flag("check");
    let body = types::TransitionRequest {
        to_stage: to.clone(),
        approved_by: opt(m, "approved-by"),
        successor_id: opt(m, "successor"),
        no_successor: Some(m.get_flag("no-successor")),
    };
    let query = types::PostAiSystemsAiSystemIdLifecycleQuery {
        dry_run: Some(check),
        tenant_id: tenant(ctx)?,
    };
    let client = ctx.session.admin()?;
    let result = ctx
        .session
        .run(client.post_ai_systems_ai_system_id_lifecycle(system, &query, &body))
        .map_err(gate_refusal)?;
    let doc = members(to_value(&result)?, "lifecycle transition")?;
    if !check {
        return ctx.emit(&LifecycleTransition { members: doc });
    }
    // A dry run that the server did not run as one would have moved the
    // system: never reported as a check.
    if result.dry_run != Some(true) {
        return Err(CliError::new(
            CliCode::InvalidResponse,
            "the server did not answer the check as a dry run: this control plane is older than the CLI; \
             see `brutor systems lifecycle SYSTEM` for the stage it is at now",
        )
        .into());
    }
    let allowed = result.decision.allowed;
    let unmet: Vec<String> = result
        .decision
        .unmet
        .iter()
        .map(|r| r.key.clone())
        .collect();
    ctx.emit(&LifecycleCheck { members: doc })?;
    if allowed {
        Ok(())
    } else {
        ctx.note(&format!(
            "the lifecycle gate would refuse the move to {to}: {}",
            unmet.join(", ")
        ));
        Err(CommandError::verdict(Exit::GateFailed))
    }
}

/// The gate's refusal of a move, with what is missing in its message's hint.
fn gate_refusal(e: CliError) -> CliError {
    if e.code != "lifecycle_gate_refused" {
        return e;
    }
    let missing: Vec<String> = e
        .details
        .get("decision")
        .and_then(|d| d["unmet"].as_array())
        .into_iter()
        .flatten()
        .map(|r| cell(&r["label"]))
        .collect();
    let hint = if missing.is_empty() {
        "`--check` lists what the move requires".to_owned()
    } else {
        format!(
            "missing: {}; `--check` lists every requirement",
            missing.join("; ")
        )
    };
    e.with_hint(hint)
}

// ------------------------------------------------------------------ gate exceptions

server_item!(
    /// A gate exception in a list, as the server sent it.
    GateExceptionItem,
    "GateExceptionList",
    [
        ("EXCEPTION", "id"),
        ("REQUIREMENT", "requirement"),
        ("LEVEL", "granted_level"),
        ("ACTIVE", "active"),
        ("EXPIRES", "expires_at"),
        ("GRANTED BY", "granted_by"),
    ]
);

fn exception_table(doc: &Value, t: &mut Table) {
    t.field("exception", cell(&doc["id"]));
    t.field("system", cell(&doc["ai_system_id"]));
    t.field("requirement", cell(&doc["requirement"]));
    t.field("level", cell(&doc["granted_level"]));
    t.field("active", cell(&doc["active"]));
    t.field("expires", cell(&doc["expires_at"]));
    t.field("justification", cell(&doc["justification"]));
    t.field("granted by", cell(&doc["granted_by"]));
}

server_document!(
    /// A gate exception, as the server recorded it.
    GateException,
    "GateException",
    |doc, t| {
        exception_table(doc, t);
    }
);

/// A revoked exception: the CLI's report of a call the server answers with no body.
#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
pub struct GateExceptionRevoked {
    /// The AI System.
    pub ai_system_id: String,
    /// The exception's id.
    pub exception_id: String,
    /// Always true: the server revoked it.
    pub revoked: bool,
}

impl crate::output::kinds::Kind for GateExceptionRevoked {
    const KIND: &'static str = "GateExceptionRevoked";
    fn table(doc: &Value, t: &mut Table) {
        t.field("revoked", cell(&doc["exception_id"]));
        t.field("system", cell(&doc["ai_system_id"]));
    }
}

fn exceptions_list(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?.to_owned();
    let client = ctx.session.admin()?;
    let list: List<GateExceptionItem> = paging::collect(
        m,
        |offset, limit| {
            let query = types::GetAiSystemsAiSystemIdGateExceptionsQuery {
                limit: Some(limit),
                offset: Some(offset),
            };
            let page = ctx
                .session
                .run(client.get_ai_systems_ai_system_id_gate_exceptions(&system, &query))?;
            Ok(Page {
                items: page
                    .items
                    .iter()
                    .map(|e| GateExceptionItem::of(e, "gate exception"))
                    .collect::<Result<_, _>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_AI_SYSTEMS_AI_SYSTEM_ID_GATE_EXCEPTIONS,
    )?;
    ctx.emit(&list)
}

fn enum_value<T: serde::de::DeserializeOwned>(flag: &str, value: &str) -> Result<T, CliError> {
    serde_json::from_value(json!(value))
        .map_err(|_| CliError::usage(format!("--{flag} {value}: not a value this server accepts")))
}

fn exceptions_grant(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let body = types::GateExceptionCreate {
        requirement: enum_value("requirement", arg(m, "requirement")?)?,
        granted_level: enum_value("level", arg(m, "level")?)?,
        justification: arg(m, "justification")?.to_owned(),
        expires_at: arg(m, "expires")?.to_owned(),
    };
    let client = ctx.session.admin()?;
    let e = ctx
        .session
        .run(client.post_ai_systems_ai_system_id_gate_exceptions(system, &body))?;
    ctx.emit(&GateException {
        members: members(to_value(&e)?, "gate exception")?,
    })
}

fn exceptions_revoke(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let exception = arg(m, "exception")?;
    let client = ctx.session.admin()?;
    ctx.session.run(
        client.delete_ai_systems_ai_system_id_gate_exceptions_exception_id(system, exception),
    )?;
    ctx.emit(&GateExceptionRevoked {
        ai_system_id: system.to_owned(),
        exception_id: exception.to_owned(),
        revoked: true,
    })
}

// ------------------------------------------------------------------ documentation

server_document!(
    /// The compliance documentation skeleton, unaltered (it is sealed by its digest).
    Documentation,
    "Documentation",
    |doc, t| {
        t.field("document", cell(&doc["id"]));
        t.field("system", cell(&doc["ai_system_id"]));
        t.field("framework", cell(&doc["framework_id"]));
        t.field("contract", cell(&doc["contract_version"]));
        t.field("digest", cell(&doc["digest"]));
        t.field("sealed", cell(&doc["seal"]["status"]));
        t.field("reused", cell(&doc["reused"]));
    }
);

fn documentation(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let framework = arg(m, "framework")?;
    let query = types::GetAiSystemsAiSystemIdDocumentationQuery {
        format: Some("json".to_owned()),
        framework: Some(framework.to_owned()),
        tenant_id: tenant(ctx)?,
    };
    let op = &ops::GET_AI_SYSTEMS_AI_SYSTEM_ID_DOCUMENTATION;
    let path = format!(
        "/v1/admin/ai-systems/{}/documentation",
        paging::segment(op, "ai_system_id", system)?
    );
    // Sealed by its digest: passed through as the server wrote it.
    let value = paging::document(ctx, op, path, &query, None::<&()>)?;
    if let Some(target) = m.get_one::<String>("output-file") {
        let mut facts = Map::new();
        facts.insert("framework_id".into(), value["framework_id"].clone());
        facts.insert("digest".into(), value["digest"].clone());
        return files::export(ctx, target, DOCUMENTATION_CONTENT, &value, facts);
    }
    ctx.emit(&Documentation {
        members: members(value, "documentation")?,
    })
}
