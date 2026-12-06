// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor runs`: an AI System's runs and what happened in them, through the
//! Admin API; and opening and ending a run through the gateway with the
//! profile's runtime key (`runs open`, `runs end`), for agent tests in CI.
//!
//! A run's history grows while the run is open, so `runs events` is paged by
//! its sequence (the cursor is the last `seq` read, never an offset: a page
//! read later cannot skip or repeat an event). `--follow` prints each new
//! event as it is recorded, one document per line, until the run is
//! finalized.

use std::time::Duration;

use brutor_api::control_plane::{operations as ops, types};
use clap::{Arg, ArgAction, ArgMatches};
use serde_json::{Map, Value};

use super::assurance::{arg, tenant};
use super::files::{members, period_hours, to_value};
use super::paging::{self, CursorPage, Page};
use super::runtime::{RUNTIME, runtime_client};
use crate::error::CliError;
use crate::exit::Exit;
use crate::output::kinds::{KindEntry, List};
use crate::output::table::{Table, cell};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context, OutputVariant};
use crate::{server_document, server_item};

/// The states a run can be ended in by its caller.
pub const END_STATES: [&str; 5] = [
    "completed",
    "completed_degraded",
    "errored",
    "exhausted",
    "cancelled",
];

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<List<RunItem>>(
            "A page of an AI System's runs, newest first (`brutor runs list`)",
        ),
        KindEntry::cli::<Run>(
            "One run: how it ended, its cost, tokens, actions, contract and conformance (`brutor runs show`)",
        ),
        KindEntry::cli::<List<RunEventItem>>(
            "A page of a run's history, in sequence (`brutor runs events`; `next` is the sequence to read after)",
        ),
        KindEntry::cli::<RunEvent>(
            "One recorded step of a run, as `brutor runs events --follow` prints it (one document per line)",
        ),
        KindEntry::cli::<RunTrajectory>(
            "A run's steps and turns, with their actions, tokens and cost (`brutor runs trajectory`)",
        ),
        KindEntry::cli::<List<PolicyDecisionItem>>(
            "A page of the run-policy verdicts on a run's steps, with the events each relied on (`brutor runs policy-decisions`)",
        ),
        KindEntry::cli::<List<ConsequenceItem>>(
            "A page of a run's guardrail trips and the actions that followed them (`brutor runs consequences`)",
        ),
        KindEntry::cli::<RunOpened>(
            "A run opened through the gateway: its handle, root task and expiry (`brutor runs open`)",
        ),
        KindEntry::cli::<RunEnded>(
            "A run ended through the gateway: its terminal state, class, outcome and cost (`brutor runs end`)",
        ),
    ]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "runs",
            "Runs: list and inspect an AI System's runs; open and end one with the runtime key",
            command,
            run,
        )
        .with_output_variants(&[OutputVariant {
            path: "events",
            kind: "RunEvent",
            when: "With --follow (JSON Lines: one document per line)",
        }])
        .with_outputs(&[
            CommandOutput {
                path: "list",
                kind: "RunList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "show",
                kind: "Run",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "events",
                kind: "RunEventList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "trajectory",
                kind: "RunTrajectory",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "policy-decisions",
                kind: "RunPolicyDecisionList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "consequences",
                kind: "RunConsequenceList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "open",
                kind: "RunOpened",
                exit_codes: RUNTIME,
            },
            CommandOutput {
                path: "end",
                kind: "RunEnded",
                exit_codes: RUNTIME,
            },
        ]),
    ]
}

fn run_arg() -> Arg {
    Arg::new("run")
        .value_name("RUN")
        .required(true)
        .help("The run's id, or its root task id (`brutor runs list`)")
}

fn command() -> clap::Command {
    clap::Command::new("runs")
        .subcommand_required(true)
        .subcommand(paging::args(
            clap::Command::new("list")
                .about("An AI System's runs, newest first")
                .arg(
                    Arg::new("system")
                        .long("system")
                        .value_name("SYSTEM")
                        .required(true)
                        .help("The AI System's id (`brutor systems list`)"),
                )
                .arg(
                    Arg::new("period")
                        .long("period")
                        .value_name("DURATION")
                        .default_value("7d")
                        .value_parser(period_hours)
                        .help("Runs of this period: hours or days, as 24h or 7d (1h to 365d)"),
                )
                .arg(
                    Arg::new("state")
                        .long("state")
                        .value_name("STATE")
                        .help("Only runs that ended in this state (completed, completed_degraded, errored, exhausted, cancelled, abandoned)"),
                )
                .arg(
                    Arg::new("class")
                        .long("class")
                        .value_name("CLASS")
                        .help("Only runs of this class (success, no_work, deviation, failed, not_decisive)"),
                )
                .arg(
                    Arg::new("search")
                        .long("search")
                        .value_name("TEXT")
                        .help("Only runs whose id, root task, agent or client matches TEXT"),
                ),
        ))
        .subcommand(
            clap::Command::new("show")
                .about("One run: how it ended, cost, tokens, actions, contract and conformance")
                .arg(run_arg()),
        )
        .subcommand(
            paging::args(
                clap::Command::new("events")
                    .about("The run's history in sequence: each step, its decision, outcome, inputs and facts")
                    .arg(run_arg()),
            )
            .arg(
                Arg::new("follow")
                    .long("follow")
                    .short('f')
                    .action(ArgAction::SetTrue)
                    .conflicts_with("all")
                    .help("Print each event as it is recorded, one document per line, until the run is finalized"),
            )
            .arg(
                Arg::new("interval")
                    .long("interval")
                    .value_name("SECONDS")
                    .default_value("2")
                    .value_parser(clap::value_parser!(u64).range(1..=60))
                    .requires("follow")
                    .help("With --follow: how often to ask for new events"),
            ),
        )
        .subcommand(
            clap::Command::new("trajectory")
                .about("The run's steps and turns, with their actions, tokens and cost")
                .arg(run_arg())
                .arg(
                    Arg::new("step")
                        .long("step")
                        .value_name("STEP")
                        .help("Only this step's turns"),
                ),
        )
        .subcommand(paging::args(
            clap::Command::new("policy-decisions")
                .about("Every run-policy verdict on the run's steps, with the events each relied on")
                .arg(run_arg()),
        ))
        .subcommand(paging::args(
            clap::Command::new("consequences")
                .about("The run's guardrail trips and the actions that followed them")
                .arg(run_arg())
                .arg(
                    Arg::new("within")
                        .long("within")
                        .value_name("N")
                        .value_parser(clap::value_parser!(i64).range(1..))
                        .help("Only actions at most N actions after a trip"),
                ),
        ))
        .subcommand(
            clap::Command::new("open")
                .about("Open a run through the gateway with the runtime key; send its handle as X-Brutor-Run-Id on each call of the run")
                .arg(
                    Arg::new("group")
                        .long("group")
                        .value_name("GROUP")
                        .help("The acting resource group, for a caller that is a member of several (X-Resource-Group)"),
                ),
        )
        .subcommand(
            clap::Command::new("end")
                .about("End a run through the gateway with the runtime key, and record how it ended")
                .arg(
                    Arg::new("run")
                        .value_name("RUN")
                        .required(true)
                        .help("The run handle `brutor runs open` printed, or the run's root task id"),
                )
                .arg(
                    Arg::new("state")
                        .long("state")
                        .value_name("STATE")
                        .value_parser(END_STATES)
                        .help("How it ended (default: the gateway infers it); exhausted is the one it cannot observe"),
                )
                .arg(
                    Arg::new("outcome")
                        .long("outcome")
                        .value_name("OUTCOME")
                        .help("The outcome it ended in, as the AI System's contract declares it (`<outcome>` or `<outcome>.<variant>`)"),
                ),
        )
}

fn run(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    match m.subcommand() {
        Some(("list", m)) => list(m, ctx),
        Some(("show", m)) => show(m, ctx),
        Some(("events", m)) => events(m, ctx),
        Some(("trajectory", m)) => trajectory(m, ctx),
        Some(("policy-decisions", m)) => policy_decisions(m, ctx),
        Some(("consequences", m)) => consequences(m, ctx),
        Some(("open", m)) => open(m, ctx),
        Some(("end", m)) => end(m, ctx),
        _ => Err(CliError::usage("brutor runs: name a command (`--help`)").into()),
    }
}

fn opt(m: &ArgMatches, name: &str) -> Option<String> {
    m.get_one::<String>(name).cloned()
}

// ------------------------------------------------------------------ list, show

server_item!(
    /// A run in a list, as the server sent it.
    RunItem,
    "RunList",
    [
        ("RUN", "id"),
        ("STARTED", "started_at"),
        ("STATE", "terminal_state"),
        ("CLASS", "run_class"),
        ("ACTIONS", "action_count"),
        ("COST USD", "total_cost_usd"),
        ("OUTCOME", "outcome_id"),
    ]
);

fn list(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let system = arg(m, "system")?.to_owned();
    let tenant_id = tenant(ctx)?;
    let period = m.get_one::<u32>("period").map(|h| i64::from(*h));
    let client = ctx.session.admin()?;
    let list: List<RunItem> = paging::collect(
        m,
        |offset, limit| {
            let query = types::GetAiSystemsAiSystemIdRunsQuery {
                limit: Some(limit),
                offset: Some(offset),
                period_hours: period,
                q: opt(m, "search"),
                run_class: opt(m, "class"),
                terminal_state: opt(m, "state"),
                tenant_id: tenant_id.clone(),
            };
            let page = ctx
                .session
                .run(client.get_ai_systems_ai_system_id_runs(&system, &query))?;
            Ok(Page {
                items: page
                    .runs
                    .iter()
                    .map(|r| RunItem::of(r, "run"))
                    .collect::<Result<_, _>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_AI_SYSTEMS_AI_SYSTEM_ID_RUNS,
    )?;
    ctx.emit(&list)
}

server_document!(
    /// One run, as the server sent it.
    Run,
    "Run",
    |doc, t| {
        t.field("run", cell(&doc["id"]));
        t.field("root task", cell(&doc["root_task_id"]));
        t.field("system", cell(&doc["ai_system_id"]));
        t.field(
            "ended",
            format!(
                "{} ({}, by {})",
                cell(&doc["terminal_state"]),
                cell(&doc["run_class"]),
                cell(&doc["finalized_by"])
            ),
        );
        t.field("started", cell(&doc["started_at"]));
        t.field("duration ms", cell(&doc["duration_ms"]));
        t.field("actions", cell(&doc["action_count"]));
        t.field("tokens", cell(&doc["total_tokens"]));
        t.field("cost usd", cell(&doc["total_cost_usd"]));
        t.field(
            "outcome",
            format!(
                "{} ({})",
                cell(&doc["outcome_id"]),
                cell(&doc["outcome_conformance"])
            ),
        );
        t.field("contract", cell(&doc["contract_id"]));
        t.field("chain", cell(&doc["chain_integrity"]));
    }
);

fn show(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = arg(m, "run")?;
    let query = types::GetRunsRunIdQuery {
        tenant_id: tenant(ctx)?,
    };
    let client = ctx.session.admin()?;
    let r = ctx.session.run(client.get_runs_run_id(id, &query))?;
    ctx.emit(&Run {
        members: members(to_value(&r)?, "run")?,
    })
}

// ------------------------------------------------------------------ events

server_item!(
    /// A recorded step of a run in a page, as the server sent it.
    RunEventItem,
    "RunEventList",
    [
        ("SEQ", "seq"),
        ("AT", "occurred_at"),
        ("PHASE", "phase"),
        ("ACTION", "action"),
        ("DECISION", "decision"),
        ("SUCCESS", "success"),
    ]
);

server_document!(
    /// One recorded step of a run, as the server sent it (`--follow`).
    RunEvent,
    "RunEvent",
    |doc, t| {
        t.columns(["SEQ", "AT", "PHASE", "ACTION", "DECISION", "SUCCESS"]);
        t.row(
            [
                "seq",
                "occurred_at",
                "phase",
                "action",
                "decision",
                "success",
            ]
            .iter()
            .map(|f| cell(&doc[*f])),
        );
    }
);

fn events(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = arg(m, "run")?.to_owned();
    let tenant_id = tenant(ctx)?;
    let session = ctx.session;
    let client = session.admin()?;
    let op = &ops::GET_RUNS_RUN_ID_EVENTS;
    let fetch = |after: i64, limit: i64| -> Result<types::RunEventsResponse, CliError> {
        let query = types::GetRunsRunIdEventsQuery {
            after_seq: Some(after),
            limit: Some(limit),
            tenant_id: tenant_id.clone(),
        };
        session.run(client.get_runs_run_id_events(&id, &query))
    };
    if !m.get_flag("follow") {
        let list: List<RunEventItem> = paging::collect_cursor(
            m,
            |after, limit| {
                let page = fetch(after, limit)?;
                Ok(CursorPage {
                    items: page
                        .events
                        .iter()
                        .map(|e| RunEventItem::of(e, "run event"))
                        .collect::<Result<_, _>>()?,
                    next: page.next_after_seq,
                })
            },
            op,
        )?;
        return ctx.emit(&list);
    }
    let (mut after, limit) = paging::cursor_start(m, op)?;
    let interval = Duration::from_secs(m.get_one::<u64>("interval").copied().unwrap_or(2));
    let output = ctx.output;
    let mut stream = output.stream::<RunEvent>();
    loop {
        let page = fetch(after, limit)?;
        let mut last = after;
        for e in &page.events {
            let doc = RunEvent {
                members: members(to_value(e)?, "run event")?,
            };
            session.flush(ctx.err);
            stream.item(ctx.out, &doc)?;
            last = last.max(e.seq);
        }
        match page.next_after_seq {
            // More is recorded already: read it at once.
            Some(next) if next > after && !page.events.is_empty() => after = next,
            _ => {
                after = last;
                // The run is finalized (it has a run id) and every event of
                // it is read: nothing more will come.
                if page.run_id.is_some() {
                    return Ok(());
                }
                std::thread::sleep(interval);
            }
        }
    }
}

// ------------------------------------------------------------------ trajectory, verdicts, consequences

server_document!(
    /// A run's steps and turns, as the server sent them.
    RunTrajectory,
    "RunTrajectory",
    |doc, t| {
        trajectory_table(doc, t);
    }
);

fn trajectory_table(doc: &Value, t: &mut Table) {
    t.columns([
        "STEP", "NAME", "TURNS", "ACTIONS", "TOKENS", "COST USD", "FIRST AT",
    ]);
    for s in doc["steps"].as_array().into_iter().flatten() {
        t.row(
            [
                "step_id",
                "step_name",
                "turns",
                "actions",
                "tokens",
                "cost_usd",
                "first_at",
            ]
            .iter()
            .map(|f| cell(&s[*f])),
        );
    }
}

fn trajectory(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = arg(m, "run")?;
    let step_id = opt(m, "step");
    let tenant_id = tenant(ctx)?;
    let client = ctx.session.admin()?;
    let session = ctx.session;
    // The turns are paged on the server: every page, one trajectory.
    let whole = paging::whole_document(
        |offset, limit| {
            let query = types::GetRunsRunIdTrajectoryQuery {
                limit: Some(limit),
                offset: Some(offset),
                step_id: step_id.clone(),
                tenant_id: tenant_id.clone(),
            };
            let page = session.run(client.get_runs_run_id_trajectory(id, &query))?;
            members(to_value(&page)?, "trajectory")
        },
        "turns",
        &ops::GET_RUNS_RUN_ID_TRAJECTORY,
    )?;
    let mut whole = whole;
    // The steps are a list whether or not the run has any (the typed answer
    // leaves an empty one out).
    whole
        .entry("steps")
        .or_insert_with(|| Value::Array(Vec::new()));
    ctx.emit(&RunTrajectory { members: whole })
}

server_item!(
    /// A run-policy verdict, as the server sent it.
    PolicyDecisionItem,
    "RunPolicyDecisionList",
    [
        ("SEQ", "seq"),
        ("POLICY", "policy_id"),
        ("VERSION", "policy_version"),
        ("MODE", "mode"),
        ("VERDICT", "verdict"),
        ("REASON", "reason"),
    ]
);

fn policy_decisions(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = arg(m, "run")?.to_owned();
    let tenant_id = tenant(ctx)?;
    let client = ctx.session.admin()?;
    let list: List<PolicyDecisionItem> = paging::collect(
        m,
        |offset, limit| {
            let query = types::GetRunsRunIdPolicyDecisionsQuery {
                limit: Some(limit),
                offset: Some(offset),
                tenant_id: tenant_id.clone(),
            };
            let page = ctx
                .session
                .run(client.get_runs_run_id_policy_decisions(&id, &query))?;
            Ok(Page {
                items: page
                    .decisions
                    .iter()
                    .map(|d| PolicyDecisionItem::of(d, "policy decision"))
                    .collect::<Result<_, _>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_RUNS_RUN_ID_POLICY_DECISIONS,
    )?;
    ctx.emit(&list)
}

server_item!(
    /// A guardrail trip and an action after it, as the server sent them.
    ConsequenceItem,
    "RunConsequenceList",
    [
        ("TRIP", "trip_action_no"),
        ("CHECK", "trip_check"),
        ("BLOCKED", "trip_blocked"),
        ("AFTER", "after_action_no"),
        ("APART", "actions_apart"),
        ("CAPABILITY", "after_capability"),
    ]
);

fn consequences(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = arg(m, "run")?.to_owned();
    let tenant_id = tenant(ctx)?;
    let within = m.get_one::<i64>("within").copied();
    let client = ctx.session.admin()?;
    let list: List<ConsequenceItem> = paging::collect(
        m,
        |offset, limit| {
            let query = types::GetRunsRunIdConsequencesQuery {
                limit: Some(limit),
                offset: Some(offset),
                tenant_id: tenant_id.clone(),
                within,
            };
            let page = ctx
                .session
                .run(client.get_runs_run_id_consequences(&id, &query))?;
            Ok(Page {
                items: page
                    .pairs
                    .iter()
                    .map(|p| ConsequenceItem::of(p, "consequence"))
                    .collect::<Result<_, _>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_RUNS_RUN_ID_CONSEQUENCES,
    )?;
    ctx.emit(&list)
}

// ------------------------------------------------------------------ open, end (Runtime API)

server_document!(
    /// A run opened through the gateway, as it answered.
    RunOpened,
    "RunOpened",
    |doc, t| {
        t.field("run", cell(&doc["run"]));
        t.field("root task", cell(&doc["root_task_id"]));
        t.field("system", cell(&doc["ai_system_id"]));
        t.field("expires", cell(&doc["expires_at"]));
    }
);

server_document!(
    /// A run ended through the gateway, as it answered.
    RunEnded,
    "RunEnded",
    |doc, t| {
        t.field("run", cell(&doc["run_id"]));
        t.field("root task", cell(&doc["root_task_id"]));
        t.field(
            "ended",
            format!(
                "{} ({})",
                cell(&doc["terminal_state"]),
                cell(&doc["run_class"])
            ),
        );
        t.field(
            "outcome",
            format!(
                "{} ({})",
                cell(&doc["outcome_id"]),
                cell(&doc["outcome_conformance"])
            ),
        );
        t.field("actions", cell(&doc["action_count"]));
        t.field("cost usd", cell(&doc["total_cost_usd"]));
        if doc["reopened"] == Value::Bool(true) {
            t.field("reopened", "yes: a late step reopened the finalized run");
        }
    }
);

fn open(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    use brutor_api::runtime::types as rt;
    let client = runtime_client(ctx.session)?;
    let headers = rt::PostRunsHeaders {
        x_resource_group: opt(m, "group"),
    };
    let body = rt::OpenRunRequest(Map::new());
    let r = ctx.session.run(client.post_runs(&headers, &body))?;
    ctx.emit(&RunOpened {
        members: members(to_value(&r)?, "run")?,
    })
}

fn end(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    use brutor_api::runtime::types as rt;
    let id = arg(m, "run")?;
    let client = runtime_client(ctx.session)?;
    let body = rt::EndRunRequest {
        outcome_id: opt(m, "outcome"),
        state: opt(m, "state"),
    };
    let r = ctx
        .session
        .run(client.post_runs_root_task_id_end(id, &body))?;
    ctx.emit(&RunEnded {
        members: members(to_value(&r)?, "run")?,
    })
}
