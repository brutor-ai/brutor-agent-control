// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor contracts`: an AI System's contract versions. A contract pins
//! the configuration a system runs with (its closure) under a hash; minting
//! one is configuration work, approving, rejecting and promoting it is human
//! oversight.
//!
//! A decision (`approve`, `reject`, `promote`) is a person's, at a terminal,
//! and the CLI cannot be told otherwise:
//!
//! 1. It needs a person: never a service account's token or a read-only
//!    profile (exit 4), and an interactive terminal: standard input and
//!    standard error are terminals, and neither `--no-input`, `CI` nor
//!    `BRUTOR_NO_INPUT` is set (exit 2). Both before any request; there is
//!    no `--yes` ([`crate::decision`], as for a held tool call).
//! 2. It shows the contract at the terminal (the system, the version, the
//!    full hash, who minted it, what changed) and reads a confirmation code
//!    from the terminal itself, never standard input: the last six
//!    characters of the hash. A wrong code is exit 2 and nothing is sent.
//! 3. The server enforces the rest: step-up (a fresh code of the person's
//!    authenticator for a CLI session, asked for at the terminal when the
//!    server answers `428 step_up_required`), the permission
//!    `ai_system_contract:approve` (never a service account's), and the
//!    separation of duty (the person who minted a draft may not approve or
//!    promote it: `403 self_approval_refused`, exit 4).
//!
//! `export` writes the portable contract document byte for byte as the
//! server built it, so its hash and approval trail still verify.

use brutor_api::control_plane::{operations as ops, types};
use clap::{Arg, ArgAction, ArgMatches};
use serde_json::{Map, Value, json};

use super::assurance::{arg, tenant};
use super::files::{self, members, to_value};
use super::paging::{self, Page};
use super::systems::system_arg;
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::output::kinds::{KindEntry, List};
use crate::output::table::{Table, cell};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context, OutputVariant};
use crate::{decision, server_document, server_item, step_up};

/// The content name of an exported contract document.
pub const CONTRACT_CONTENT: &str = "ai.brutor/ai-system-contract";

/// The exit codes of a decision: a server call's, and conflicts (already
/// decided, not a draft).
const DECISION_EXITS: &[Exit] = &[
    Exit::NotAuthenticated,
    Exit::PermissionDenied,
    Exit::NotFound,
    Exit::Conflict,
    Exit::Refused,
    Exit::Unavailable,
    Exit::NotAvailable,
];

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<List<ContractItem>>(
            "A page of an AI System's contract versions, newest first (`brutor contracts list`)",
        ),
        KindEntry::cli::<Contract>(
            "One contract version: its hash, status, who minted and approved it, and the closure it pins (`brutor contracts show`, `approve`, `reject`, `promote`)",
        ),
        KindEntry::cli::<ContractMinted>(
            "A contract minted from the AI System's configuration, or the one it already matches (`brutor contracts mint`)",
        ),
        KindEntry::cli::<ContractDiff>(
            "What a contract version changed from the one before it, widened, narrowed and changed (`brutor contracts diff`)",
        ),
        KindEntry::cli::<ContractDocument>(
            "A contract version as the portable AI System Contract document: closure, hash and approval trail (`brutor contracts export`)",
        ),
    ]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "contracts",
            "AI System contracts: list, show, diff and export versions; mint a draft; approve, reject or promote one (a person at a terminal)",
            command,
            run,
        )
        .with_output_variants(&[
            OutputVariant {
                path: "export",
                kind: "ExportedFile",
                when: "With --output-file FILE",
            },
        ])
        .with_outputs(&[
            CommandOutput {
                path: "list",
                kind: "ContractList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "show",
                kind: "Contract",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "diff",
                kind: "ContractDiff",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "export",
                kind: "ContractDocument",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "mint",
                kind: "ContractMinted",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "approve",
                kind: "Contract",
                exit_codes: DECISION_EXITS,
            },
            CommandOutput {
                path: "reject",
                kind: "Contract",
                exit_codes: DECISION_EXITS,
            },
            CommandOutput {
                path: "promote",
                kind: "Contract",
                exit_codes: DECISION_EXITS,
            },
        ]),
    ]
}

fn version_arg(required: bool) -> Arg {
    Arg::new("version")
        .value_name("VERSION")
        .required(required)
        .value_parser(clap::value_parser!(i64).range(1..))
        .help(if required {
            "The contract version (`brutor contracts list SYSTEM`)"
        } else {
            "The contract version (default: the one in force)"
        })
}

fn decision(name: &'static str, about: &'static str) -> clap::Command {
    clap::Command::new(name)
        .about(about)
        .arg(system_arg())
        .arg(version_arg(true))
}

fn command() -> clap::Command {
    clap::Command::new("contracts")
        .subcommand_required(true)
        .subcommand(paging::args(
            clap::Command::new("list")
                .about("The AI System's contract versions, newest first")
                .arg(system_arg()),
        ))
        .subcommand(
            clap::Command::new("show")
                .about("One contract version with the closure it pins (default: the one in force)")
                .arg(system_arg())
                .arg(version_arg(false)),
        )
        .subcommand(
            clap::Command::new("diff")
                .about("What the version changed from the one before it: widened, narrowed, changed")
                .arg(system_arg())
                .arg(version_arg(true)),
        )
        .subcommand(
            clap::Command::new("export")
                .about("The version as the portable contract document, byte for byte as the server built it (its hash verifies)")
                .arg(system_arg())
                .arg(version_arg(true))
                .arg(
                    Arg::new("output-file")
                        .short('o')
                        .long("output-file")
                        .value_name("FILE")
                        .help("Write the document to FILE (`-`: stdout, the document alone)"),
                ),
        )
        .subcommand(
            clap::Command::new("mint")
                .about("Mint a draft from the AI System's configuration as it resolves now (needs resourcegroup:update)")
                .arg(system_arg())
                .arg(
                    Arg::new("force")
                        .long("force")
                        .action(ArgAction::SetTrue)
                        .help("Mint even when the configuration matches the latest version (a re-attestation: an empty diff)"),
                ),
        )
        .subcommand(
            decision(
                "approve",
                "Approve a draft: a person at a terminal, a typed confirmation, step-up; never the person who minted it (needs ai_system_contract:approve)",
            )
            .arg(
                Arg::new("note")
                    .long("note")
                    .value_name("TEXT")
                    .help("A note recorded with the approval"),
            ),
        )
        .subcommand(
            decision(
                "reject",
                "Reject a draft: a person at a terminal, a typed confirmation, step-up (needs ai_system_contract:approve)",
            )
            .arg(
                Arg::new("reason")
                    .long("reason")
                    .value_name("TEXT")
                    .required(true)
                    .help("Why: recorded with the rejection"),
            ),
        )
        .subcommand(decision(
            "promote",
            "Make an approved version the one that governs runs: a person at a terminal, a typed confirmation, step-up; never the person who minted it (needs ai_system_contract:approve)",
        ))
}

fn run(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    match m.subcommand() {
        Some(("list", m)) => list(m, ctx),
        Some(("show", m)) => show(m, ctx),
        Some(("diff", m)) => diff(m, ctx),
        Some(("export", m)) => export(m, ctx),
        Some(("mint", m)) => mint(m, ctx),
        Some(("approve", m)) => decide("approve", m, ctx),
        Some(("reject", m)) => decide("reject", m, ctx),
        Some(("promote", m)) => decide("promote", m, ctx),
        _ => Err(CliError::usage("brutor contracts: name a command (`--help`)").into()),
    }
}

fn version(m: &ArgMatches) -> Result<i64, CliError> {
    m.get_one::<i64>("version")
        .copied()
        .ok_or_else(|| CliError::usage("missing <VERSION>"))
}

// ------------------------------------------------------------------ documents

server_item!(
    /// A contract version in a list, as the server sent it.
    ContractItem,
    "ContractList",
    [
        ("VERSION", "version"),
        ("STATUS", "status"),
        ("HASH", "short_hash"),
        ("ACTIVE", "is_active"),
        ("MINTED BY", "created_by"),
        ("APPROVED BY", "approved_by"),
        ("SELF-APPROVED", "self_approved"),
        ("CREATED", "created_at"),
    ]
);

/// The facts of a contract a person reads before deciding, and in `show`.
fn contract_table(doc: &Value, t: &mut Table) {
    t.field("contract", cell(&doc["id"]));
    t.field("system", cell(&doc["ai_system_id"]));
    t.field("version", cell(&doc["version"]));
    t.field("status", cell(&doc["status"]));
    t.field("hash", cell(&doc["contract_hash"]));
    t.field("in force", cell(&doc["is_active"]));
    t.field(
        "minted",
        format!(
            "by {} at {}",
            cell(&doc["created_by"]),
            cell(&doc["created_at"])
        ),
    );
    if !doc["approved_by"].is_null() {
        t.field(
            "approved",
            format!(
                "by {} at {}",
                cell(&doc["approved_by"]),
                cell(&doc["approved_at"])
            ),
        );
    }
    // An installation may allow the minter to approve their own draft; the
    // server then records it, and it is never shown as a second person's.
    if doc["self_approved"] == Value::Bool(true) {
        t.field(
            "self-approved",
            "yes: the person who minted it approved it (no second person did)",
        );
    }
    if !doc["promoted_at"].is_null() {
        t.field("promoted", cell(&doc["promoted_at"]));
    }
    if !doc["rejection_reason"].is_null() {
        t.field("rejected", cell(&doc["rejection_reason"]));
    }
    let d = &doc["diff_summary"];
    if d.is_object() {
        t.field(
            "changes",
            format!(
                "from v{}: {} widened, {} narrowed, {} changed{}",
                cell(&doc["diff_from_version"]),
                count(d, "widened"),
                count(d, "narrowed"),
                count(d, "changed"),
                if d["has_widened_permissions"] == Value::Bool(true) {
                    " (widens permissions)"
                } else {
                    ""
                }
            ),
        );
    }
}

fn count(d: &Value, side: &str) -> usize {
    d[format!("{side}_count")]
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or_else(|| d[side].as_array().map_or(0, Vec::len))
}

server_document!(
    /// One contract version, as the server sent it.
    Contract,
    "Contract",
    |doc, t| {
        contract_table(doc, t);
    }
);

server_document!(
    /// A mint's answer: the contract, and whether it is a new version.
    ContractMinted,
    "ContractMinted",
    |doc, t| {
        t.field(
            "minted",
            if doc["created"] == Value::Bool(true) {
                "a new draft"
            } else {
                "nothing: the configuration matches this version (`--force` mints a re-attestation)"
            },
        );
        contract_table(&doc["contract"], t);
    }
);

server_document!(
    /// A version's stored diff, as the server sent it.
    ContractDiff,
    "ContractDiff",
    |doc, t| {
        t.field("system", cell(&doc["ai_system_id"]));
        t.field(
            "version",
            format!(
                "v{} from v{}",
                cell(&doc["version"]),
                cell(&doc["diff_from_version"])
            ),
        );
        let s = &doc["summary"];
        for side in ["widened", "narrowed", "changed"] {
            for item in s[side].as_array().into_iter().flatten() {
                t.line(format!("  {side:<8} {}", diff_item(item)));
            }
        }
    }
);

fn diff_item(item: &Value) -> String {
    match item {
        Value::Object(o) => {
            let what = ["detail", "path", "field", "name", "id", "kind", "section"]
                .iter()
                .find_map(|k| o.get(*k).filter(|v| !v.is_null()))
                .map_or_else(|| cell(item), cell);
            match (o.get("from"), o.get("to")) {
                (Some(b), Some(a)) => format!("{what}: {} -> {}", cell(b), cell(a)),
                _ => what,
            }
        }
        other => cell(other),
    }
}

server_document!(
    /// The portable contract document, unaltered (hash-pinned).
    ContractDocument,
    "ContractDocument",
    |doc, t| {
        t.field(
            "spec",
            format!("{} {}", cell(&doc["spec"]), cell(&doc["spec_version"])),
        );
        t.field("system", cell(&doc["system"]["id"]));
        t.field("version", cell(&doc["contract"]["version"]));
        t.field("hash", cell(&doc["contract"]["hash"]));
        t.field("generated", cell(&doc["generated_at"]));
    }
);

// ------------------------------------------------------------------ reads

fn list(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?.to_owned();
    let tenant_id = tenant(ctx)?;
    let op = &ops::GET_AI_SYSTEMS_AI_SYSTEM_ID_CONTRACTS;
    let path = format!(
        "/v1/admin/ai-systems/{}/contracts",
        paging::segment(op, "ai_system_id", &system)?
    );
    let list: List<ContractItem> = paging::collect(
        m,
        |offset, limit| {
            let query = types::GetAiSystemsAiSystemIdContractsQuery {
                limit: Some(limit),
                offset: Some(offset),
                tenant_id: tenant_id.clone(),
            };
            // As the server sent it: what a person approves is what it stored.
            let page = paging::document(ctx, op, path.clone(), &query, None::<&()>)?;
            let number = |k: &str| {
                page[k].as_i64().ok_or_else(|| {
                    CliError::new(
                        CliCode::InvalidResponse,
                        format!("the server's contract list has no `{k}`"),
                    )
                })
            };
            Ok(Page {
                items: page["contracts"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|c| {
                        Ok(ContractItem {
                            members: members(c.clone(), "contract")?,
                        })
                    })
                    .collect::<Result<_, CliError>>()?,
                offset: number("offset")?,
                total: number("total")?,
            })
        },
        op,
    )?;
    ctx.emit(&list)
}

/// One version (`None`: the one in force), as the server sent it: what a
/// person approves is the closure it stored, member for member.
fn contract(ctx: &Context<'_>, system: &str, v: Option<i64>) -> Result<Value, CliError> {
    let query = types::GetAiSystemsAiSystemIdContractsVersionQuery {
        tenant_id: tenant(ctx)?,
    };
    let (op, tail) = match v {
        Some(v) => (
            &ops::GET_AI_SYSTEMS_AI_SYSTEM_ID_CONTRACTS_VERSION,
            v.to_string(),
        ),
        None => (
            &ops::GET_AI_SYSTEMS_AI_SYSTEM_ID_CONTRACTS_CURRENT,
            "current".to_owned(),
        ),
    };
    let path = format!(
        "/v1/admin/ai-systems/{}/contracts/{tail}",
        paging::segment(op, "ai_system_id", system)?
    );
    paging::document(ctx, op, path, &query, None::<&()>)
}

fn show(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let doc = contract(ctx, system, m.get_one::<i64>("version").copied())?;
    ctx.emit(&Contract {
        members: members(doc, "contract")?,
    })
}

fn diff(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let v = version(m)?;
    let op = &ops::GET_AI_SYSTEMS_AI_SYSTEM_ID_CONTRACTS_VERSION_DIFF;
    let query = types::GetAiSystemsAiSystemIdContractsVersionDiffQuery {
        tenant_id: tenant(ctx)?,
    };
    let path = format!(
        "/v1/admin/ai-systems/{}/contracts/{v}/diff",
        paging::segment(op, "ai_system_id", system)?
    );
    // The stored diff as stored: an item's members are not narrowed to a model.
    let value = paging::document(ctx, op, path, &query, None::<&()>)?;
    ctx.emit(&ContractDiff {
        members: members(value, "contract diff")?,
    })
}

fn export(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let v = version(m)?;
    let op = &ops::GET_AI_SYSTEMS_AI_SYSTEM_ID_CONTRACTS_VERSION_EXPORT;
    let query = types::GetAiSystemsAiSystemIdContractsVersionExportQuery {
        tenant_id: tenant(ctx)?,
    };
    let path = format!(
        "/v1/admin/ai-systems/{}/contracts/{v}/export",
        paging::segment(op, "ai_system_id", system)?
    );
    // Hash-pinned: passed through as the server built it, never through a
    // typed model that could drop or reorder a member.
    let value = paging::document(ctx, op, path, &query, None::<&()>)?;
    if let Some(target) = m.get_one::<String>("output-file") {
        let mut facts = Map::new();
        facts.insert("ai_system_id".into(), json!(system));
        facts.insert("version".into(), json!(v));
        facts.insert("contract_hash".into(), value["contract"]["hash"].clone());
        return files::export(ctx, target, CONTRACT_CONTENT, &value, facts);
    }
    ctx.emit(&ContractDocument {
        members: members(value, "contract document")?,
    })
}

fn mint(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let query = types::PostAiSystemsAiSystemIdContractsQuery {
        force: Some(m.get_flag("force")),
        tenant_id: tenant(ctx)?,
    };
    let client = ctx.session.admin()?;
    let r = ctx
        .session
        .run(client.post_ai_systems_ai_system_id_contracts(system, &query))?;
    let created = r.created;
    ctx.emit(&ContractMinted {
        members: members(to_value(&r)?, "minted contract")?,
    })?;
    if created {
        ctx.note(&format!(
            "a draft needs a person's approval (`brutor contracts approve {system} {}`): not yours, you minted it",
            r.contract.version
        ));
    }
    Ok(())
}

// ------------------------------------------------------------------ decisions

fn decide(name: &'static str, m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?;
    let v = version(m)?;
    // A person at a terminal with a credential of their own, before
    // anything is read or sent.
    decision::require_person(ctx, &format!("{name} v{v} of the contract of {system}"))?;
    let doc = contract(ctx, system, Some(v))?;
    let id = doc["id"].as_str().unwrap_or_default().to_owned();
    let hash = doc["contract_hash"].as_str().unwrap_or_default().to_owned();
    if id.is_empty() || hash.is_empty() {
        return Err(CliError::new(
            CliCode::InvalidResponse,
            "the server's contract has no id or hash to confirm a decision on",
        )
        .into());
    }
    // Confirmed by its hash, the content the decision is about.
    let digest = hash.rsplit(':').next().unwrap_or(&hash).to_owned();
    decision::confirm_subject(
        ctx,
        name,
        &decision::Subject {
            noun: "contract",
            code_of: "hash",
            value: &digest,
        },
        &decision_summary(&doc),
    )?;
    let tenant_id = tenant(ctx)?;
    let answer = match name {
        "approve" => {
            let body = types::ApproveRequest {
                note: m.get_one::<String>("note").cloned(),
            };
            let query = types::PostContractsContractIdApproveQuery { tenant_id };
            step_up::decide(ctx, |client| {
                let (id, query, body) = (id.clone(), query.clone(), body.clone());
                async move {
                    client
                        .post_contracts_contract_id_approve(&id, &query, Some(&body))
                        .await
                }
            })
        }
        "reject" => {
            let body = types::RejectRequest {
                reason: arg(m, "reason")?.to_owned(),
            };
            let query = types::PostContractsContractIdRejectQuery { tenant_id };
            step_up::decide(ctx, |client| {
                let (id, query, body) = (id.clone(), query.clone(), body.clone());
                async move {
                    client
                        .post_contracts_contract_id_reject(&id, &query, &body)
                        .await
                }
            })
        }
        _ => {
            let query = types::PostContractsContractIdPromoteQuery { tenant_id };
            step_up::decide(ctx, |client| {
                let (id, query) = (id.clone(), query.clone());
                async move { client.post_contracts_contract_id_promote(&id, &query).await }
            })
        }
    }
    .map_err(decision_refusal)?;
    ctx.emit(&Contract {
        members: members(to_value(&answer)?, "contract")?,
    })
}

/// The facts a person reads before deciding on a contract (the decision
/// module sanitises and redacts them).
fn decision_summary(doc: &Value) -> Vec<(&'static str, String)> {
    let mut t = vec![
        ("system", cell(&doc["ai_system_id"])),
        ("version", cell(&doc["version"])),
        ("status", cell(&doc["status"])),
        ("hash", cell(&doc["contract_hash"])),
        (
            "minted",
            format!(
                "by {} at {}",
                cell(&doc["created_by"]),
                cell(&doc["created_at"])
            ),
        ),
    ];
    if !doc["approved_by"].is_null() {
        t.push((
            "approved",
            format!(
                "by {} at {}",
                cell(&doc["approved_by"]),
                cell(&doc["approved_at"])
            ),
        ));
    }
    if doc["self_approved"] == Value::Bool(true) {
        t.push((
            "self-approved",
            "yes: no second person approved it".to_owned(),
        ));
    }
    let d = &doc["diff_summary"];
    t.push((
        "changes",
        if d.is_object() {
            format!(
                "from v{}: {} widened, {} narrowed, {} changed{}",
                cell(&doc["diff_from_version"]),
                count(d, "widened"),
                count(d, "narrowed"),
                count(d, "changed"),
                if d["has_widened_permissions"] == Value::Bool(true) {
                    " (widens permissions)"
                } else {
                    ""
                }
            )
        } else {
            "none recorded (the first version, or a re-attestation)".to_owned()
        },
    ));
    t
}

/// A refusal of a decision, with what to do about it.
fn decision_refusal(e: CliError) -> CliError {
    let hint = match e.code.as_str() {
        "self_approval_refused" => {
            "you minted this draft: another person holding ai_system_contract:approve must approve or promote it"
        }
        "decision_needs_a_person" => {
            "a contract decision is a person's: sign in as yourself (`brutor login`), not with a service account's token"
        }
        "step_up_failed" => {
            "the code was wrong or already used: run the command again with a fresh code"
        }
        _ => return e,
    };
    e.with_hint(hint)
}
