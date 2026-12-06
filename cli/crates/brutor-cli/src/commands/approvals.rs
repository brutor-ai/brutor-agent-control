// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor approvals`: the tool calls the gateway held for a person's
//! decision.
//!
//! `list`, `show` and `watch` read, and any credential that may read
//! approvals may use them: an agent watches the queue as JSON Lines.
//! `approve` and `reject` decide, and only a person at a terminal does: no
//! service account, no read-only profile, no `--yes`, never without a
//! terminal (exit 2); the request is shown and the person types its
//! confirmation code; the server asks a CLI session for a fresh code of the
//! person's authenticator ([`crate::step_up::decide`]). The product's rules
//! are the server's: the person who raised a request may not approve it
//! (`self_approval_refused`, exit 4), a decision is made once (exit 6), a
//! request past its deadline is expired (exit 5). A reject needs its reason,
//! as in the Admin Console; the approval token an approve answers with is
//! the requester's and is never shown.

use std::collections::HashSet;
use std::time::Duration;

use brutor_api::control_plane::{operations, types};
use clap::{Arg, ArgMatches};
use serde::Serialize;
use serde_json::{Map, Value};

use super::files::{members, to_value};
use super::paging::{self, Page};
use crate::decision;
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::output::kinds::{KindEntry, List, ListItem};
use crate::output::table::cell;
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context};
use crate::server_document;

/// The statuses `list --status` takes (the server's filter).
pub const STATUSES: [&str; 6] = [
    "pending", "approved", "consumed", "rejected", "expired", "all",
];

/// The longest note the server keeps, in characters.
pub const NOTE_MAX: usize = 1000;

/// `watch`'s default and bounds between polls, in seconds.
pub const WATCH_INTERVAL: u64 = 10;
const WATCH_INTERVAL_MIN: u64 = 2;
const WATCH_INTERVAL_MAX: u64 = 3600;
/// The longest wait after failed polls, in seconds.
pub const WATCH_BACKOFF_MAX: u64 = 300;

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<Approval>(
            "A held tool call with its arguments as the server redacts them (`brutor approvals show`)",
        ),
        KindEntry::cli::<List<ApprovalItem>>(
            "A page of held tool calls, newest first (`brutor approvals list`)",
        ),
        KindEntry::cli::<PendingApproval>(
            "A pending held tool call, the moment `brutor approvals watch` saw it (one per line)",
        ),
        KindEntry::cli::<ApprovalDecision>(
            "A decision on a held tool call, without the requester's approval token (`brutor approvals approve|reject`)",
        ),
    ]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "approvals",
            "Tool calls held for a person's decision: list, show and watch them; approve or reject one at a terminal",
            command,
            run,
        )
        .with_outputs(&[
            CommandOutput {
                path: "list",
                kind: "ApprovalList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "show",
                kind: "Approval",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "watch",
                kind: "PendingApproval",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "approve",
                kind: "ApprovalDecision",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "reject",
                kind: "ApprovalDecision",
                exit_codes: Exit::SERVER,
            },
        ]),
    ]
}

fn id_arg() -> Arg {
    Arg::new("approval_id")
        .value_name("ID")
        .required(true)
        .help("The request's id (`brutor approvals list`)")
}

fn group_arg() -> Arg {
    Arg::new("group")
        .long("group")
        .value_name("GROUP")
        .help("Only the requests of this resource group")
}

fn note_arg(required: bool) -> Arg {
    let a = Arg::new("note")
        .long("note")
        .value_name("TEXT")
        .value_parser(parse_note);
    if required {
        a.required(true)
            .help("Why the call is rejected (recorded with the decision; at most 1000 characters)")
    } else {
        a.help("A note recorded with the decision (at most 1000 characters)")
    }
}

fn parse_note(text: &str) -> Result<String, String> {
    let t = text.trim();
    if t.is_empty() {
        return Err("a note is not blank".into());
    }
    if t.chars().count() > NOTE_MAX {
        return Err(format!("a note is at most {NOTE_MAX} characters"));
    }
    Ok(t.to_owned())
}

fn command() -> clap::Command {
    clap::Command::new("approvals")
        .subcommand_required(true)
        .subcommand(paging::args(
            clap::Command::new("list")
                .about("Held tool calls, newest first (pending by default)")
                .arg(
                    Arg::new("status")
                        .long("status")
                        .value_name("STATUS")
                        .value_parser(STATUSES)
                        .default_value("pending")
                        .help("Only those with this status (approved includes consumed; expired includes pending past the deadline)"),
                )
                .arg(group_arg())
                .arg(
                    Arg::new("trace-root")
                        .long("trace-root")
                        .value_name("ID")
                        .help("Only the requests one call raised (its trace root)"),
                ),
        ))
        .subcommand(
            clap::Command::new("show")
                .about("One request: capability, server, requester, arguments, deadline, decision")
                .arg(id_arg()),
        )
        .subcommand(
            clap::Command::new("watch")
                .about("Stream each new pending request as it arrives (JSON Lines with --output jsonl); polls with backoff")
                .arg(group_arg())
                .arg(
                    Arg::new("interval")
                        .long("interval")
                        .value_name("SECONDS")
                        .value_parser(clap::value_parser!(u64).range(WATCH_INTERVAL_MIN..=WATCH_INTERVAL_MAX))
                        .default_value("10")
                        .help("Seconds between polls (2 to 3600)"),
                )
                .arg(
                    Arg::new("new-only")
                        .long("new-only")
                        .action(clap::ArgAction::SetTrue)
                        .help("Skip the requests already pending when watch starts"),
                )
                .arg(
                    Arg::new("count")
                        .long("count")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64).range(1..))
                        .help("Stop after N requests (default: until interrupted)"),
                ),
        )
        .subcommand(
            clap::Command::new("approve")
                .about("Approve a request: at a terminal only, with its confirmation code and, for a CLI session, a fresh code of your authenticator")
                .arg(id_arg())
                .arg(note_arg(false)),
        )
        .subcommand(
            clap::Command::new("reject")
                .about("Reject a request with its reason: at a terminal only, with its confirmation code and, for a CLI session, a fresh code of your authenticator")
                .arg(id_arg())
                .arg(note_arg(true)),
        )
}

fn run(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    match m.subcommand() {
        Some(("list", m)) => list(m, ctx),
        Some(("show", m)) => show(m, ctx),
        Some(("watch", m)) => watch(m, ctx),
        Some(("approve", m)) => decide(m, ctx, Verb::Approve),
        Some(("reject", m)) => decide(m, ctx, Verb::Reject),
        _ => Err(CliError::usage("brutor approvals: name a command (`--help`)").into()),
    }
}

fn approval_id(m: &ArgMatches) -> Result<&str, CliError> {
    m.get_one::<String>("approval_id")
        .map(String::as_str)
        .ok_or_else(|| CliError::usage("missing <ID>"))
}

// ------------------------------------------------------------------ kinds

/// A held tool call in a list, as the server sent it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ApprovalItem {
    /// The request's members, as the server sent them.
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl ListItem for ApprovalItem {
    const LIST_KIND: &'static str = "ApprovalList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("ID", "id"),
        ("CAPABILITY", "capability_name"),
        ("SERVER", "server_name"),
        ("REQUESTER", "requester_display"),
        ("STATUS", "decision"),
        ("CREATED", "created_at"),
        ("EXPIRES", "expires_at"),
    ];
}

server_document!(
    /// A held tool call, as the server sent it.
    Approval,
    "Approval",
    |doc, t| {
        t.field("id", cell(&doc["id"]));
        t.field("status", cell(&doc["status"]));
        t.field("capability", capability(doc));
        t.field("requester", requester(doc));
        t.field("arguments", arguments(&doc["call_arguments"]));
        t.field("created", cell(&doc["created_at"]));
        t.field("deadline", cell(&doc["expires_at"]));
        if !doc["resolved_at"].is_null() {
            t.field(
                "decided",
                format!(
                    "{} by {}",
                    cell(&doc["resolved_at"]),
                    cell(&doc["resolved_by"])
                ),
            );
        }
        if !doc["resolution_note"].is_null() {
            t.field("note", cell(&doc["resolution_note"]));
        }
    }
);

server_document!(
    /// A pending held tool call, as the list showed it when `watch` saw it.
    PendingApproval,
    "PendingApproval",
    |doc, t| {
        t.columns(ApprovalItem::COLUMNS.iter().map(|(h, _)| *h));
        t.row(ApprovalItem::COLUMNS.iter().map(|(_, f)| cell(&doc[*f])));
    }
);

server_document!(
    /// A decision, as the server answered it, without the approval token
    /// (the requester redeems it; the approver never needs it).
    ApprovalDecision,
    "ApprovalDecision",
    |doc, t| {
        t.field("id", cell(&doc["id"]));
        t.field("status", cell(&doc["status"]));
        t.field(
            "decided",
            format!(
                "{} by {}",
                cell(&doc["resolved_at"]),
                cell(&doc["resolved_by"])
            ),
        );
        t.field("message", cell(&doc["message"]));
    }
);

fn capability(doc: &Value) -> String {
    format!(
        "{} {} on {}",
        cell(&doc["capability_type"]),
        cell(&doc["capability_name"]),
        cell(&doc["server_name"])
    )
}

fn requester(doc: &Value) -> String {
    format!(
        "{} {} (group {})",
        cell(&doc["requester_type"]),
        cell(&doc["requester_display"]),
        cell(&doc["requester_group_id"])
    )
}

/// The longest argument text shown before a decision.
const ARGUMENTS_SHOWN: usize = 2000;

fn arguments(v: &Value) -> String {
    if v.is_null() {
        return "-".to_owned();
    }
    let text = v.to_string();
    if text.chars().count() <= ARGUMENTS_SHOWN {
        return text;
    }
    let cut: String = text.chars().take(ARGUMENTS_SHOWN).collect();
    format!("{cut}... (`brutor approvals show ID --json` has them all)")
}

// ------------------------------------------------------------------ read

fn list(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let client = ctx.session.admin()?;
    let status = m.get_one::<String>("status").cloned();
    let group = m.get_one::<String>("group").cloned();
    let trace_root = m.get_one::<String>("trace-root").cloned();
    let list: List<ApprovalItem> = paging::collect(
        m,
        |offset, limit| {
            let query = types::GetApprovalsQuery {
                group_id: group.clone(),
                limit: Some(limit),
                offset: Some(offset),
                status_filter: status.clone(),
                trace_root_id: trace_root.clone(),
            };
            page(ctx, &client, &query)
        },
        &operations::GET_APPROVALS,
    )?;
    ctx.emit(&list)
}

fn page(
    ctx: &Context<'_>,
    client: &brutor_api::control_plane::Client<crate::http::HttpTransport>,
    query: &types::GetApprovalsQuery,
) -> Result<Page<ApprovalItem>, CliError> {
    let page = ctx.session.run(client.get_approvals(query))?;
    Ok(Page {
        items: page
            .items
            .iter()
            .map(|r| {
                Ok(ApprovalItem {
                    members: members(to_value(r)?, "approval request")?,
                })
            })
            .collect::<Result<_, CliError>>()?,
        offset: page.offset,
        total: page.total,
    })
}

fn fetch(ctx: &Context<'_>, id: &str) -> Result<Map<String, Value>, CliError> {
    let client = ctx.session.admin()?;
    let r = ctx.session.run(client.get_approvals_approval_id(id))?;
    members(to_value(&r.approval)?, "approval request")
}

fn show(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let members = fetch(ctx, approval_id(m)?)?;
    ctx.emit(&Approval { members })
}

/// Whether a failed poll is worth another: the server or the network, for
/// now; anything else (the credential, the permission) will not change.
fn transient(e: &CliError) -> bool {
    e.exit == Exit::Unavailable
}

/// The wait after `failures` failed polls in a row: the interval, doubled
/// per failure, at most [`WATCH_BACKOFF_MAX`] (never shorter than the interval).
pub fn backoff(interval: u64, failures: u32) -> Duration {
    let doubled = interval.saturating_mul(1u64 << failures.min(16));
    Duration::from_secs(doubled.min(WATCH_BACKOFF_MAX.max(interval)))
}

fn watch(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let client = ctx.session.admin()?;
    let group = m.get_one::<String>("group").cloned();
    let interval = m
        .get_one::<u64>("interval")
        .copied()
        .unwrap_or(WATCH_INTERVAL);
    let count = m.get_one::<u64>("count").copied();
    let mut skip_first = m.get_flag("new-only");
    let output = ctx.output;
    let mut stream = output.stream::<PendingApproval>();
    let mut seen: HashSet<String> = HashSet::new();
    let mut emitted = 0u64;
    let mut failures = 0u32;
    loop {
        let polled = paging::collect_all(
            |offset, limit| {
                let query = types::GetApprovalsQuery {
                    group_id: group.clone(),
                    limit: Some(limit),
                    offset: Some(offset),
                    status_filter: Some("pending".into()),
                    trace_root_id: None,
                };
                page(ctx, &client, &query)
            },
            &operations::GET_APPROVALS,
        );
        let wait = match polled {
            Ok(list) => {
                if failures > 0 {
                    ctx.note("watch: the server answers again");
                }
                failures = 0;
                let now: HashSet<String> = list
                    .items
                    .iter()
                    .filter_map(|i| {
                        i.members
                            .get("id")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .collect();
                // Oldest first: the stream is in the order requests arrived.
                for item in list.items.into_iter().rev() {
                    let Some(id) = item.members.get("id").and_then(Value::as_str) else {
                        continue;
                    };
                    if skip_first || seen.contains(id) {
                        continue;
                    }
                    ctx.flush();
                    stream.item(
                        ctx.out,
                        &PendingApproval {
                            members: item.members,
                        },
                    )?;
                    emitted += 1;
                    if count.is_some_and(|n| emitted >= n) {
                        return Ok(());
                    }
                }
                // Only what is pending now: a decided request never returns.
                seen = now;
                skip_first = false;
                Duration::from_secs(interval)
            }
            Err(e) if transient(&e) => {
                failures = failures.saturating_add(1);
                let wait = backoff(interval, failures);
                ctx.note(&format!(
                    "watch: {} ({}); polling again in {}s",
                    e.message,
                    e.code,
                    wait.as_secs()
                ));
                wait
            }
            Err(e) => return Err(e.into()),
        };
        ctx.session.host.sleep(wait);
    }
}

// ------------------------------------------------------------------ decide

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verb {
    Approve,
    Reject,
}

impl Verb {
    fn name(self) -> &'static str {
        match self {
            Verb::Approve => "approve",
            Verb::Reject => "reject",
        }
    }
}

fn decide(m: &ArgMatches, ctx: &mut Context<'_>, verb: Verb) -> Result<(), CommandError> {
    let id = approval_id(m)?.to_owned();
    let note = m.get_one::<String>("note").cloned();
    decision::require_person(ctx, &format!("{} the request {id}", verb.name()))?;

    let request = fetch(ctx, &id)?;
    let status = request.get("status").and_then(Value::as_str).unwrap_or("");
    if status != "pending" {
        return Err(CliError::new(
            CliCode::Conflict,
            format!("the request {id} is {status}, not pending: there is nothing to decide"),
        )
        .with_detail("status", status.to_owned())
        .into());
    }
    let doc = Value::Object(request.clone());
    let mut summary = vec![
        ("request", id.clone()),
        ("capability", capability(&doc)),
        ("requester", requester(&doc)),
        ("arguments", arguments(&doc["call_arguments"])),
        ("deadline", cell(&doc["expires_at"])),
    ];
    if let Some(n) = &note {
        summary.push(("note", n.clone()));
    }
    decision::confirm(ctx, verb.name(), &id, &summary)?;

    let body = types::ToolApprovalResolveRequest { note };
    let decided = crate::step_up::decide(ctx, |c| {
        let (id, body) = (id.clone(), body.clone());
        async move {
            match verb {
                Verb::Approve => c.post_approvals_approval_id_approve(&id, Some(&body)).await,
                Verb::Reject => c.post_approvals_approval_id_reject(&id, Some(&body)).await,
            }
        }
    })
    .map_err(explain)?;
    if let Some(token) = &decided.approval_token {
        ctx.output.redactor.register(token);
    }
    let mut members = members(to_value(&decided)?, "decision")?;
    members.remove("approval_token");
    ctx.emit(&ApprovalDecision { members })
}

/// The server's refusal, with what to do about it.
fn explain(e: CliError) -> CliError {
    match e.code.as_str() {
        "self_approval_refused" => e.with_hint(
            "the rule is the product's: another administrator, or a member of the request's resource group, \
             must approve it (you may still reject it)",
        ),
        "step_up_failed" => {
            e.with_hint("a code is accepted once: wait for your authenticator's next code, then run the command again")
        }
        _ => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_from_the_interval_up_to_the_cap() {
        assert_eq!(backoff(10, 1), Duration::from_secs(20));
        assert_eq!(backoff(10, 2), Duration::from_secs(40));
        assert_eq!(backoff(10, 30), Duration::from_secs(WATCH_BACKOFF_MAX));
        // An interval longer than the cap is never shortened.
        assert_eq!(backoff(3600, 3), Duration::from_secs(3600));
    }

    #[test]
    fn notes_are_trimmed_bounded_and_never_blank() {
        assert_eq!(parse_note("  ok "), Ok("ok".to_owned()));
        assert!(parse_note("   ").is_err());
        assert!(parse_note(&"é".repeat(NOTE_MAX)).is_ok());
        assert!(parse_note(&"é".repeat(NOTE_MAX + 1)).is_err());
    }

    #[test]
    fn long_arguments_are_cut_and_say_where_the_rest_is() {
        let v = serde_json::json!({"text": "x".repeat(5000)});
        let shown = arguments(&v);
        assert!(shown.chars().count() < 2100);
        assert!(shown.ends_with("has them all)"));
        assert_eq!(arguments(&Value::Null), "-");
    }
}
