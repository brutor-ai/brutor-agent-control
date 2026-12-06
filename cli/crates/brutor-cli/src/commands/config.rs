// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Configuration as code: `brutor validate`, `diff`, `apply`, `export`,
//! `get`, `delete` and `stacks`, over the Declarative Configuration API
//! (`/v1/admin/config`) and the configuration providers.
//!
//! The server plans and applies, one stack in one transaction. The CLI
//! reads the files, checks them, resolves secrets, packs skill
//! directories, routes each document to its owner, lets providers expand,
//! renders one merged plan, and applies it in order: Agent Control's stacks
//! first, then each provider's. There is no distributed transaction: when
//! a later part fails, the result says which committed, and a re-run
//! converges (both sides are idempotent on digests).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use brutor_api::control_plane::{operations as ops, types};
use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::config::bundles::{self, Bundle};
use crate::config::expand::{self, Expansion};
use crate::config::identity::Identity;
use crate::config::load::{self, Doc, Source, StackChoice};
use crate::config::plan::{self, ExpansionRecord, MergedPlan, PlanPart, Summary};
use crate::config::provider::{self, Endpoint, Provider};
use crate::config::schemas::{self, AgentControl, SchemaOrigin, SecretSlot, Validators};
use crate::config::{
    AGENT_CONTROL, Problem, STACK_KIND, jcs, problems_error, secrets, stack_document,
};
use crate::credentials::CredentialKind;
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::output::kinds::{Kind, KindEntry};
use crate::output::table::{Table, cell};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context, OutputVariant};

/// How often `apply --wait` looks again.
const POLL: Duration = Duration::from_secs(2);

/// The exit codes of the commands that plan.
const PLAN_EXITS: &[Exit] = &[
    Exit::NotAuthenticated,
    Exit::PermissionDenied,
    Exit::NotFound,
    Exit::Conflict,
    Exit::Refused,
    Exit::Changes,
    Exit::Unavailable,
    Exit::NotAvailable,
];
const APPLY_EXITS: &[Exit] = &[
    Exit::NotAuthenticated,
    Exit::PermissionDenied,
    Exit::NotFound,
    Exit::Conflict,
    Exit::Refused,
    Exit::Pending,
    Exit::Unavailable,
    Exit::NotAvailable,
];
const VALIDATE_EXITS: &[Exit] = &[Exit::NotAvailable];

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<ConfigValidation>(
            "Configuration files checked offline: their documents, owners and the schemas used (`brutor validate`)",
        ),
        KindEntry::cli::<MergedPlan>(
            "The merged plan of configuration documents: one part per owner and stack, one summary (`brutor diff`, `apply --dry-run`)",
        ),
        KindEntry::cli::<ApplyOutcome>(
            "What an apply did, per owner and stack: committed, unchanged, failed or not attempted (`brutor apply`, `brutor delete`)",
        ),
        KindEntry::cli::<ConfigExportDoc>(
            "The live configuration as documents, or the files written (`brutor export`)",
        ),
        KindEntry::cli::<ConfigDocumentList>("Configuration documents of one kind (`brutor get`)"),
        KindEntry::cli::<StackList>(
            "The configuration stacks and what each owns (`brutor stacks list`)",
        ),
        KindEntry::cli::<StackDoc>(
            "One configuration stack and its members (`brutor stacks show`)",
        ),
        KindEntry::cli::<StackReleased>(
            "A stack released: it owns nothing any more and its Stack document is deleted; no resource was (`brutor stacks release`)",
        ),
    ]
}

/// The groups of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community("validate", "Check configuration files without applying them: syntax, kinds, the server's JSON Schemas (this CLI's own offline), secrets, labels, skill directories", validate_command, run_validate)
            .with_outputs(&[CommandOutput { path: "", kind: "ConfigValidation", exit_codes: VALIDATE_EXITS }]),
        CommandGroup::community("diff", "Plan configuration files against the live configuration and show what an apply would change", diff_command, run_diff)
            .with_outputs(&[CommandOutput { path: "", kind: "Plan", exit_codes: PLAN_EXITS }]),
        CommandGroup::community("apply", "Apply configuration files (or a saved plan): Agent Control first, then each provider, each in one transaction", apply_command, run_apply)
            .with_outputs(&[CommandOutput { path: "", kind: "ApplyResult", exit_codes: APPLY_EXITS }])
            .with_output_variants(&[OutputVariant { path: "", kind: "Plan", when: "With --dry-run" }]),
        CommandGroup::community("export", "Export the live configuration as documents, or as files with skill directories (`-o DIR`)", export_command, run_export)
            .with_outputs(&[CommandOutput { path: "", kind: "ConfigExport", exit_codes: Exit::SERVER }]),
        CommandGroup::community("get", "Show the configuration documents of a kind, or one of them", get_command, run_get)
            .with_outputs(&[CommandOutput { path: "", kind: "ConfigDocumentList", exit_codes: Exit::SERVER }]),
        CommandGroup::community("delete", "Delete one resource a stack owns (an apply that prunes it alone)", delete_command, run_delete)
            .with_outputs(&[CommandOutput { path: "", kind: "ApplyResult", exit_codes: APPLY_EXITS }]),
        CommandGroup::community("stacks", "The configuration stacks: each one's Stack document and what it owns; release one (gives up ownership and deletes its Stack document, no resource)", stacks_command, run_stacks)
            .with_outputs(&[
                CommandOutput { path: "list", kind: "ConfigStackList", exit_codes: Exit::SERVER },
                CommandOutput { path: "show", kind: "ConfigStack", exit_codes: Exit::SERVER },
                CommandOutput { path: "release", kind: "ConfigStackReleased", exit_codes: Exit::SERVER },
            ]),
    ]
}

// ------------------------------------------------------------------ arguments

fn files_arg(required: bool) -> Arg {
    Arg::new("filename")
        .short('f')
        .long("filename")
        .value_name("PATH")
        .action(ArgAction::Append)
        .num_args(1..)
        .required(required)
        .help("Configuration files or directories (`-` reads standard input), repeatable")
}

fn stack_arg() -> Arg {
    Arg::new("stack")
        .long("stack")
        .value_name("STACK")
        .help("The stack, when neither a document's metadata.stack nor a Stack document names it")
}

fn confirm_arg() -> Arg {
    Arg::new("confirm")
        .long("confirm")
        .value_name("STACK")
        .help("The stack's name, typed: the confirmation a provider asks for when the apply changes a prod-class environment (needed when brutor cannot ask; --yes never gives it)")
}

fn flag(name: &'static str, help: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .action(ArgAction::SetTrue)
        .help(help)
}

fn plan_args(c: clap::Command) -> clap::Command {
    c.arg(stack_arg())
        .arg(flag("prune", "Delete the resources the stack owns that the documents no longer name (default: the Stack document's spec.prune, else keep them)"))
        .arg(flag("adopt", "Take over resources of the same name that no stack owns (otherwise the apply refuses them)"))
        .arg(flag("mint-contracts", "After the commit, mint a draft contract for each AI System whose resolved configuration changed"))
}

fn validate_command() -> clap::Command {
    clap::Command::new("validate")
        .arg(files_arg(true))
        .arg(flag("offline", "Do not ask the server for its schemas: use the profile's cached ones, else this CLI's own"))
}

fn diff_command() -> clap::Command {
    plan_args(clap::Command::new("diff").arg(files_arg(true)))
        .arg(flag("exit-code", "Exit 8 when the plan has changes (0: none)"))
        .arg(Arg::new("save-plan").long("save-plan").value_name("FILE").help("Save the plan to FILE for `brutor apply --plan FILE` (valid for an hour; it holds no secret)"))
}

fn apply_command() -> clap::Command {
    plan_args(clap::Command::new("apply").arg(files_arg(false)))
        .arg(Arg::new("plan").long("plan").value_name("FILE").conflicts_with_all(["filename", "stack", "prune", "adopt", "mint-contracts"]).help("Apply a saved plan (`diff --save-plan`): refused when anything it was made against changed"))
        .arg(flag("yes", "Do not ask for confirmation (needed when brutor cannot ask and the plan deletes or adopts)"))
        .arg(confirm_arg())
        .arg(flag("dry-run", "Plan only: the same as `brutor diff`"))
        .arg(flag("wait", "Wait for the follow-ups the apply leaves waiting (skill scans and publication), applying again when admission clears; exit 10 on timeout"))
        .arg(Arg::new("wait-timeout").long("wait-timeout").value_name("SECONDS").requires("wait").value_parser(clap::value_parser!(u64)).default_value("600").help("With --wait: give up after SECONDS"))
        .group(clap::ArgGroup::new("input").args(["filename", "plan"]).required(true))
}

fn export_command() -> clap::Command {
    clap::Command::new("export")
        .arg(Arg::new("kind").long("kind").value_name("KIND").action(ArgAction::Append).help("Only this kind (repeatable; an Agent Control kind or a provider's)"))
        .arg(stack_arg().help("Only the resources this stack owns"))
        .arg(Arg::new("name").long("name").value_name("NAME").help("Only the resources of this name"))
        .arg(flag("full", "Every field, defaults included"))
        .arg(Arg::new("generated").long("generated").value_name("WHICH").value_parser(["all", "only", "exclude"]).default_value("all").help("Documents a tool generated (ai.brutor/generated-by): all, only them, or none of them"))
        .arg(Arg::new("output-dir").short('o').long("output-dir").value_name("DIR|-").help("Write one file per document under DIR (with each skill's directory), or `-`: the documents alone as YAML on stdout"))
}

fn get_command() -> clap::Command {
    clap::Command::new("get")
        .arg(
            Arg::new("kind")
                .value_name("KIND")
                .required(true)
                .help("The kind (Guardrail, AISystem, ..., or a provider's)"),
        )
        .arg(
            Arg::new("name")
                .value_name("NAME")
                .help("One resource of the kind"),
        )
        .arg(flag("full", "Every field, defaults included"))
}

fn delete_command() -> clap::Command {
    clap::Command::new("delete")
        .arg(
            Arg::new("kind")
                .value_name("KIND")
                .required(true)
                .help("The kind"),
        )
        .arg(
            Arg::new("name")
                .value_name("NAME")
                .required(true)
                .help("The resource's name"),
        )
        .arg(stack_arg().help("The stack that owns it (default: the one that does)"))
        .arg(flag(
            "yes",
            "Do not ask for confirmation (needed when brutor cannot ask)",
        ))
        .arg(confirm_arg())
}

fn stacks_command() -> clap::Command {
    clap::Command::new("stacks")
        .subcommand_required(true)
        .subcommand(clap::Command::new("list").about("The stacks and what each owns"))
        .subcommand(
            clap::Command::new("show")
                .about("One stack: each resource it owns")
                .arg(Arg::new("stack").value_name("STACK").required(true)),
        )
        .subcommand(
            clap::Command::new("release")
                .about("Give up a stack's ownership of everything it owns and delete its Stack document; no resource is deleted")
                .arg(Arg::new("stack").value_name("STACK").required(true))
                .arg(flag(
                    "yes",
                    "Do not ask for confirmation (needed when brutor cannot ask)",
                )),
        )
}

fn arg<'a>(m: &'a ArgMatches, name: &str) -> Option<&'a str> {
    m.try_get_one::<String>(name)
        .ok()
        .flatten()
        .map(String::as_str)
}

fn on(m: &ArgMatches, name: &str) -> bool {
    m.try_get_one::<bool>(name)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

fn paths(m: &ArgMatches) -> Vec<String> {
    m.get_many::<String>("filename")
        .into_iter()
        .flatten()
        .cloned()
        .collect()
}

fn tenant(ctx: &Context<'_>) -> Result<Option<String>, CliError> {
    Ok(ctx.session.selection()?.tenant.clone())
}

fn read_stdin(host: &dyn crate::host::Host) -> impl FnMut() -> Result<String, CliError> + '_ {
    move || {
        let mut text = String::new();
        while let Some(line) = host
            .stdin_line()
            .map_err(|e| CliError::usage(format!("cannot read standard input: {e}")))?
        {
            text.push_str(&line);
            text.push('\n');
        }
        Ok(text)
    }
}

// ------------------------------------------------------------------ documents

/// `ConfigValidation`.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ConfigValidation {
    /// Every check passed.
    pub valid: bool,
    /// How many documents (the Stack document aside).
    pub documents: usize,
    /// How many of each kind.
    pub kinds: BTreeMap<String, usize>,
    /// The owner of each kind: `agent-control` or `provider:<name>`.
    pub owners: BTreeMap<String, String>,
    /// The stack the documents belong to, if they name one.
    pub stack: Option<String>,
    /// Where Agent Control's schemas came from: `server` (asked this run), `cache` (the server's, kept for its API digest) or `builtin` (this CLI's own version).
    pub schemas: SchemaOrigin,
    /// The server API the schemas are of (`null`: built in).
    pub api_sha256: Option<String>,
    /// The directories packed and checked (skills, agents): kind, name and `sha256:` digest.
    pub bundles: Vec<BundleRef>,
    /// What an offline check cannot do: references to live resources, permissions, a provider's expansion.
    pub notes: Vec<String>,
}

/// A packed skill directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct BundleRef {
    /// The document's kind: `Skill` (a skill directory) or `Agent` (an agent directory).
    pub kind: String,
    /// The document's name.
    pub name: String,
    /// `sha256:<hex>` of the zip.
    pub sha256: String,
    /// The directory, as the document names it.
    pub source: String,
}

impl Kind for ConfigValidation {
    const KIND: &'static str = "ConfigValidation";
    fn table(doc: &Value, t: &mut Table) {
        t.field("valid", cell(&doc["valid"]));
        t.field("documents", cell(&doc["documents"]));
        t.field("stack", cell(&doc["stack"]));
        t.field("schemas", cell(&doc["schemas"]));
        for (k, n) in doc["kinds"].as_object().into_iter().flatten() {
            t.line(format!("  {k}: {} ({})", cell(n), cell(&doc["owners"][k])));
        }
        for b in doc["bundles"].as_array().into_iter().flatten() {
            t.line(format!(
                "  {} {}: {} {}",
                cell(&b["kind"]).to_lowercase(),
                cell(&b["name"]),
                cell(&b["source"]),
                cell(&b["sha256"])
            ));
        }
        for n in doc["notes"].as_array().into_iter().flatten() {
            t.line(format!("note: {}", cell(n)));
        }
    }
}

/// One owner's and stack's outcome of an apply.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct PartResult {
    /// `agent-control`, or `provider:<name>`.
    pub owner: String,
    /// The stack.
    pub stack: String,
    /// For a stack an expansion generated: the provider.
    pub expanded_by: Option<String>,
    /// `committed` (written), `unchanged` (nothing to write), `failed` (refused: nothing of this part was written), `not_attempted` (an earlier part failed).
    pub state: String,
    /// The owner's `ApplyResult`, when it answered one.
    pub result: Option<Value>,
    /// The error, when it failed.
    pub error: Option<Value>,
}

/// `ApplyResult`.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ApplyOutcome {
    /// The tenant.
    pub tenant_id: Option<String>,
    /// The merged plan's digest.
    pub digest: String,
    /// Every part's counts together, as planned.
    pub summary: Summary,
    /// The parts that committed (`owner/stack`).
    pub committed: Vec<String>,
    /// Each part, in the order applied.
    pub results: Vec<PartResult>,
    /// The follow-ups that still wait (admission): apply again when they clear, or `--wait`.
    pub waiting: Vec<Value>,
    /// Warnings.
    pub warnings: Vec<String>,
}

impl Kind for ApplyOutcome {
    const KIND: &'static str = "ApplyResult";
    fn table(doc: &Value, t: &mut Table) {
        for r in doc["results"].as_array().into_iter().flatten() {
            let owner = cell(&r["owner"]);
            let who = owner
                .strip_prefix("provider:")
                .map(|p| format!("Provider {p}"))
                .unwrap_or_else(|| "Agent Control".into());
            t.line(format!(
                "{who}, stack {}: {}",
                cell(&r["stack"]),
                cell(&r["state"])
            ));
            for a in r["result"]["resources"].as_array().into_iter().flatten() {
                if a["action"] != "noop" {
                    t.line(format!(
                        "  {} {}/{}",
                        cell(&a["action"]),
                        cell(&a["kind"]),
                        cell(&a["name"])
                    ));
                }
            }
            for f in r["result"]["followups"].as_array().into_iter().flatten() {
                t.line(format!(
                    "  follow-up {} {}/{}: {}",
                    cell(&f["kind"]),
                    cell(&f["resource"]["kind"]),
                    cell(&f["resource"]["name"]),
                    cell(&f["state"])
                ));
            }
            if r["error"].is_object() {
                t.line(format!(
                    "  {}: {}",
                    cell(&r["error"]["code"]),
                    cell(&r["error"]["message"])
                ));
            }
        }
        for w in doc["warnings"].as_array().into_iter().flatten() {
            t.line(format!("warning: {}", cell(w)));
        }
        let s = &doc["summary"];
        t.line(format!(
            "Applied: {} created, {} updated, {} deleted, {} adopted",
            cell(&s["create"]),
            cell(&s["update"]),
            cell(&s["delete"]),
            cell(&s["adopt"])
        ));
    }
}

/// `ConfigExport`.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ConfigExportDoc {
    /// The tenant.
    pub tenant_id: Option<String>,
    /// The documents (with `-o DIR`: not repeated here, see `files`).
    pub documents: Vec<Value>,
    /// With `-o DIR`: the files written, relative to DIR.
    pub files: Vec<String>,
    /// With `-o DIR`: the directory.
    pub directory: Option<String>,
    /// Kinds left out because the caller may not read them.
    pub skipped_kinds: Vec<String>,
    /// Warnings.
    pub warnings: Vec<String>,
}

impl Kind for ConfigExportDoc {
    const KIND: &'static str = "ConfigExport";
    fn table(doc: &Value, t: &mut Table) {
        if let Some(d) = doc["directory"].as_str() {
            t.field("directory", d);
            for f in doc["files"].as_array().into_iter().flatten() {
                t.line(format!("  {}", cell(f)));
            }
        } else {
            t.columns(["kind", "name", "stack", "generated by"]);
            for d in doc["documents"].as_array().into_iter().flatten() {
                t.row([
                    cell(&d["kind"]),
                    cell(&d["metadata"]["name"]),
                    cell(&d["metadata"]["stack"]),
                    cell(&d["metadata"]["labels"]["ai.brutor/generated-by"]),
                ]);
            }
            t.when_empty("no documents");
        }
        for k in doc["skipped_kinds"].as_array().into_iter().flatten() {
            t.line(format!("skipped (no read permission): {}", cell(k)));
        }
        for w in doc["warnings"].as_array().into_iter().flatten() {
            t.line(format!("warning: {}", cell(w)));
        }
    }
}

/// `ConfigDocumentList`.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ConfigDocumentList {
    /// The documents, as an export writes them.
    pub items: Vec<Value>,
    /// Always null: the documents of a kind are answered whole.
    pub next: Option<String>,
}

impl Kind for ConfigDocumentList {
    const KIND: &'static str = "ConfigDocumentList";
    fn table(doc: &Value, t: &mut Table) {
        let items = doc["items"].as_array().cloned().unwrap_or_default();
        if items.len() == 1 {
            let d = &items[0];
            t.field("kind", cell(&d["kind"]));
            t.field("name", cell(&d["metadata"]["name"]));
            t.field("stack", cell(&d["metadata"]["stack"]));
            t.line(
                crate::output::yaml(&d["spec"])
                    .unwrap_or_default()
                    .trim_end()
                    .to_owned(),
            );
            return;
        }
        t.columns(["kind", "name", "stack", "generated by"]);
        for d in &items {
            t.row([
                cell(&d["kind"]),
                cell(&d["metadata"]["name"]),
                cell(&d["metadata"]["stack"]),
                cell(&d["metadata"]["labels"]["ai.brutor/generated-by"]),
            ]);
        }
        t.when_empty("none");
    }
}

/// A stack's default prune and generator, from its stored Stack document
/// (`-` and none: no Stack document was applied for it).
fn stack_document_cells(document: &Value) -> (String, String) {
    if document.is_null() {
        return ("-".into(), "-".into());
    }
    let prune = document["spec"]["prune"].as_bool().unwrap_or(false);
    let generator = crate::config::labels::generated_by(document).unwrap_or("-");
    (prune.to_string(), generator.to_owned())
}

crate::server_document!(
    /// `GET /v1/admin/config/stacks`, as the server sent it.
    StackList,
    "ConfigStackList",
    |doc, t| {
        t.columns([
            "stack",
            "resources",
            "kinds",
            "prune",
            "generator",
            "last applied",
            "by",
        ]);
        for s in doc["stacks"].as_array().into_iter().flatten() {
            let kinds: Vec<String> = s["kinds"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(k, n)| format!("{k}={}", cell(n)))
                .collect();
            let (prune, generator) = stack_document_cells(&s["document"]);
            t.row([
                cell(&s["name"]),
                cell(&s["resources"]),
                kinds.join(" "),
                prune,
                generator,
                cell(&s["last_applied_at"]),
                cell(&s["last_applied_by"]),
            ]);
        }
        t.when_empty("no stacks");
    }
);

crate::server_document!(
    /// `GET /v1/admin/config/stacks/{name}`, as the server sent it.
    StackDoc,
    "ConfigStack",
    |doc, t| {
        t.field("stack", cell(&doc["name"]));
        let (prune, generator) = stack_document_cells(&doc["document"]);
        if !doc["document"].is_null() {
            t.field(
                "description",
                cell(&doc["document"]["metadata"]["description"]),
            );
        }
        t.field("prune", prune);
        t.field("generator", generator);
        t.field("resources", cell(&doc["resources"]));
        t.field(
            "last applied",
            format!(
                "{} by {}",
                cell(&doc["last_applied_at"]),
                cell(&doc["last_applied_by"])
            ),
        );
        t.columns([
            "kind",
            "name",
            "exists",
            "applied",
            "by",
            "channel",
            "generated by",
        ]);
        for m in doc["members"].as_array().into_iter().flatten() {
            t.row([
                cell(&m["kind"]),
                cell(&m["name"]),
                cell(&m["exists"]),
                cell(&m["applied_at"]),
                cell(&m["applied_by"]),
                cell(&m["channel"]),
                cell(&m["generated_by"]),
            ]);
        }
    }
);

crate::server_document!(
    /// `DELETE /v1/admin/config/stacks/{name}`, as the server sent it.
    StackReleased,
    "ConfigStackReleased",
    |doc, t| {
        t.line(format!(
            "released {}: it owns nothing now ({} resources released, none deleted{})",
            cell(&doc["name"]),
            cell(&doc["released"]),
            if doc["document_deleted"].as_bool() == Some(true) {
                "; its Stack document deleted"
            } else {
                ""
            }
        ));
    }
);

// ------------------------------------------------------------------ the engine

/// One part to plan: one owner, one stack.
#[derive(Debug, Clone)]
struct PartInput {
    owner: String,
    provider: Option<usize>,
    stack: String,
    expanded_by: Option<String>,
    generated_from: Option<String>,
    docs: Vec<Doc>,
    stack_doc: Option<Value>,
    prune: Option<bool>,
    prune_only: Option<Vec<Value>>,
    adopt: bool,
    mint: bool,
}

impl PartInput {
    /// The documents sent: the Stack document first, without its
    /// client-only `spec.include` (never sent, stored or digested).
    fn documents(&self) -> Vec<Value> {
        self.stack_doc
            .iter()
            .map(crate::config::sent_stack_document)
            .chain(self.docs.iter().map(|d| d.value.clone()))
            .collect()
    }

    fn request(&self) -> Value {
        let mut r = json!({"documents": self.documents(), "stack": self.stack, "adopt": self.adopt, "mint_contracts": self.mint});
        if let Some(p) = self.prune {
            r["prune"] = json!(p);
        }
        if let Some(only) = &self.prune_only {
            r["prune_only"] = json!(only);
        }
        r
    }
}

struct Engine<'a, 'c> {
    ctx: &'a mut Context<'c>,
    ac: AgentControl,
    providers: Vec<Provider>,
    tenant: Option<String>,
    /// The stack's name, typed or passed with `--confirm`: a provider's
    /// apply of that stack carries it as `X-Brutor-Confirm`.
    confirmation: Option<String>,
}

/// Agent Control's kinds and schemas: the server's (cached per API) online,
/// the profile's cache or this CLI's own offline.
fn agent_control(ctx: &Context<'_>, online: bool) -> Result<AgentControl, CliError> {
    let env = ctx.session.host.env();
    let account = ctx
        .session
        .selection()
        .ok()
        .and_then(|s| s.account().ok())
        .map(|a| a.to_string());
    if !online {
        if let Some(c) = account
            .as_deref()
            .and_then(|a| schemas::read_cache_for(env, a))
        {
            return Ok(c);
        }
        return Ok(AgentControl::builtin());
    }
    let client = ctx.session.admin()?;
    // A credential that may not read the version: the schemas are asked
    // for, not looked up in the cache by the server's API digest.
    let api = match ctx.session.server_version() {
        Ok(v) => v.and_then(|v| v.api.as_ref().map(|a| a.sha256.clone())),
        Err(e) if e.exit == Exit::PermissionDenied => None,
        Err(e) => return Err(e),
    };
    if let Some(api) = &api
        && let Some(c) = schemas::read_cache(env, api)
    {
        if let Some(a) = &account {
            schemas::write_cache(env, a, &c);
        }
        return Ok(c);
    }
    let kinds = ctx.session.run(client.get_config_kinds())?;
    let schema = ctx
        .session
        .run(client.get_config_schema(&types::GetConfigSchemaQuery::default()))?;
    let ac = AgentControl::from_answers(
        api,
        SchemaOrigin::Server,
        &serde_json::to_value(&kinds).unwrap_or_default(),
        &serde_json::to_value(&schema).unwrap_or_default(),
    )
    .map_err(|e| {
        CliError::new(
            CliCode::InvalidResponse,
            format!("GET /v1/admin/config/kinds: {e}"),
        )
    })?;
    if let Some(a) = &account {
        schemas::write_cache(env, a, &ac);
    }
    Ok(ac)
}

/// `validate`'s schemas: the server's when the profile can reach it (one
/// `GET /version`, then the schemas cached for its API digest, or asked for
/// and cached), so an older CLI never refuses what its server accepts;
/// otherwise, or with `--offline`, the profile's cache, else this CLI's own.
/// Why the server's were not used is the note (none when there is no
/// profile or credential to ask with, or `--offline` says not to).
fn validate_schemas(ctx: &Context<'_>, offline: bool) -> (AgentControl, Option<String>) {
    let offline_schemas = || agent_control(ctx, false).unwrap_or_else(|_| AgentControl::builtin());
    let can_ask = !offline
        && ctx.session.selection().is_ok()
        && matches!(ctx.session.credential(CredentialKind::Admin), Ok(Some(_)));
    if !can_ask {
        return (offline_schemas(), None);
    }
    match agent_control(ctx, true) {
        Ok(ac) => (ac, None),
        Err(e) => (
            offline_schemas(),
            Some(format!(
                "the server's schemas could not be read ({}): checked with the cached or built-in ones",
                e.message
            )),
        ),
    }
}

fn ac_docs_problems(
    ac: &AgentControl,
    providers: &[Provider],
    docs: &[Doc],
    full_schema: bool,
    validators: &mut Validators,
) -> Result<Vec<Problem>, CliError> {
    let mut problems = Vec::new();
    let mut unknown: BTreeMap<String, String> = BTreeMap::new();
    let mut unavailable: BTreeMap<String, String> = BTreeMap::new();
    for d in docs {
        let kind = d.kind();
        let id = d.id();
        let at = d.source.at();
        let schema = if ac.owns(kind) {
            match ac.schemas.get(kind) {
                Some(s) => Some(s.clone()),
                None => {
                    unavailable.insert(kind.to_owned(), at.clone());
                    None
                }
            }
        } else if let Some(p) = providers.iter().find(|p| p.owns(kind)) {
            p.kind(kind).map(|k| k.schema.clone())
        } else {
            unknown.insert(kind.to_owned(), at.clone());
            None
        };
        let Some(schema) = schema else { continue };
        let mut literal_paths = Vec::new();
        for (path, slot) in schemas::secret_fields(&schema, &d.value) {
            if slot == SecretSlot::Literal {
                problems.push(Problem::new(id.clone(), at.clone(), path.clone(), "secret_literal", "a secret is written as a value: write {secretRef: {env: NAME}} or {secretRef: {file: PATH}}"));
                literal_paths.push(path);
            }
        }
        secrets::references(&d.value, &id, &at, &mut problems);
        for (path, message) in schemas::decimal_integers(&schema, &d.value) {
            problems.push(Problem::new(
                id.clone(),
                at.clone(),
                path.clone(),
                "decimal_integer",
                message,
            ));
            literal_paths.push(path);
        }
        if full_schema {
            for (path, message) in validators.check(kind, &schema, &d.value) {
                if literal_paths.iter().any(|l| path.starts_with(l.as_str())) {
                    continue;
                }
                problems.push(Problem::new(
                    id.clone(),
                    at.clone(),
                    path,
                    "schema",
                    message,
                ));
            }
        }
    }
    if !unknown.is_empty() {
        let kinds: Vec<String> = unknown.keys().cloned().collect();
        return Err(CliError::new(
            CliCode::KindNotAvailable,
            format!("no owner for the kinds {}: neither this server's nor an installed configuration provider's; nothing was applied", kinds.join(", ")),
        )
        .with_detail("kinds", kinds)
        .with_detail("documents", unknown.values().cloned().collect::<Vec<_>>())
        .with_hint("register the provider that owns them: `brutor profile set config_providers NAME` (brutor-NAME on PATH)"));
    }
    if !unavailable.is_empty() {
        let kinds: Vec<String> = unavailable.keys().cloned().collect();
        return Err(CliError::new(
            CliCode::SchemaUnavailable,
            format!(
                "no JSON Schema of {} is available offline",
                kinds.join(", ")
            ),
        )
        .with_detail("kinds", kinds)
        .with_hint("`brutor diff` against the server caches its schemas"));
    }
    Ok(problems)
}

/// The bundles of `docs`, which `owner` plans.
fn local_bundles(docs: &[Doc], owner: &str) -> Result<Vec<Bundle>, CliError> {
    let mut problems = Vec::new();
    let refs: Vec<(&Value, &Source)> = docs.iter().map(|d| (&d.value, &d.source)).collect();
    let b = bundles::pack(
        &refs,
        &|_| Some(owner.to_owned()),
        &bundles::Limits::PRODUCT,
        &mut problems,
    );
    if !problems.is_empty() {
        return Err(problems_error(
            CliCode::InvalidFile,
            "the directories cannot be sent",
            problems,
        ));
    }
    Ok(b)
}

impl<'a, 'c> Engine<'a, 'c> {
    fn new(ctx: &'a mut Context<'c>) -> Result<Self, CliError> {
        let ac = agent_control(ctx, true)?;
        let providers = provider::registered(ctx.session, &ac, false)?;
        let tenant = tenant(ctx)?;
        Ok(Self {
            ctx,
            ac,
            providers,
            tenant,
            confirmation: None,
        })
    }

    /// The `--confirm` of an apply: the name of a stack of the plan (the
    /// hand-written documents', or a provider's part's), checked before
    /// anything is written.
    fn take_confirmation(&mut self, m: &ArgMatches, stacks: &[&str]) -> Result<(), CliError> {
        let Some(given) = arg(m, "confirm") else {
            return Ok(());
        };
        if !stacks.contains(&given) {
            let mut known: Vec<&str> = stacks.to_vec();
            known.sort_unstable();
            known.dedup();
            return Err(CliError::usage(format!(
                "--confirm names the stack the apply changes: {given:?} is not {}; nothing was changed",
                known
                    .iter()
                    .map(|s| format!("{s:?}"))
                    .collect::<Vec<_>>()
                    .join(" or ")
            ))
            .with_detail("confirm", given)
            .with_detail("stacks", known));
        }
        self.confirmation = Some(given.to_owned());
        Ok(())
    }

    /// A provider's apply asked for its typed confirmation
    /// (`confirmation_required`): the stack's name typed at the terminal,
    /// or the refusal, with the flag that gives it, when brutor may not
    /// ask. `--yes` never stands for it.
    fn typed_confirmation(
        &mut self,
        p: &Provider,
        part: &PartInput,
        refusal: CliError,
        sent: bool,
    ) -> Result<String, CliError> {
        let field = |k: &str| {
            refusal
                .details
                .get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let (object, class) = (field("object"), field("class"));
        if object != part.stack {
            // Not the stack: nothing `--confirm` can give.
            return Err(refusal);
        }
        let flag = format!("--confirm {object}");
        if sent {
            return Err(refusal.with_hint(format!("pass {flag}")));
        }
        if let Some(why) = self.ctx.interaction.refused() {
            return Err(refusal
                .with_detail("pass", flag.clone())
                .with_detail("reason", why.name())
                .with_hint(format!(
                    "the plan changes a prod-class environment: pass {flag} (brutor does not prompt: {})",
                    why.reason()
                )));
        }
        self.ctx.flush();
        let class = if class.is_empty() {
            "dangerous".to_owned()
        } else {
            class
        };
        let answer = self
            .ctx
            .session
            .host
            .ask_terminal(&format!(
                "The {} apply of the stack {object} is a {class} change (a prod-class environment). Type the stack's name to confirm: ",
                p.name
            ))
            .map_err(|e| CliError::usage(format!("cannot read the confirmation: {e}")))?;
        let typed = answer.trim();
        if typed != object {
            return Err(CliError::usage(format!(
                "not confirmed: {typed:?} is not {object:?}; {} changed nothing",
                p.name
            ))
            .with_detail("provider", p.name.clone())
            .with_hint(format!("type {object}, or pass {flag}")));
        }
        Ok(typed.to_owned())
    }

    fn owner_of(&self, kind: &str) -> Option<Option<usize>> {
        if self.ac.owns(kind) {
            Some(None)
        } else {
            self.providers.iter().position(|p| p.owns(kind)).map(Some)
        }
    }

    /// Check the hand-written documents, expand, and split into parts.
    fn parts(
        &mut self,
        loaded: &load::Loaded,
        stack: Option<StackChoice>,
        m: &ArgMatches,
    ) -> Result<(Vec<PartInput>, Vec<Expansion>), CliError> {
        let mut validators = Validators::default();
        let problems = ac_docs_problems(
            &self.ac,
            &self.providers,
            &loaded.docs,
            false,
            &mut validators,
        )?;
        if !problems.is_empty() {
            return Err(problems_error(
                CliCode::InvalidFile,
                "the documents are not valid",
                problems,
            ));
        }
        let (prune, adopt, mint) = (
            on(m, "prune").then_some(true),
            on(m, "adopt"),
            on(m, "mint-contracts"),
        );
        let prune = prune.or(stack.as_ref().and_then(|s| s.prune));
        let mut ac_docs = Vec::new();
        let mut by_provider: BTreeMap<usize, Vec<Doc>> = BTreeMap::new();
        for d in &loaded.docs {
            match self.owner_of(d.kind()) {
                Some(None) => ac_docs.push(d.clone()),
                Some(Some(i)) => by_provider.entry(i).or_default().push(d.clone()),
                None => unreachable_kind(d)?,
            }
        }
        let needs_stack = !ac_docs.is_empty() || !by_provider.is_empty();
        let stack_name = match (&stack, needs_stack) {
            (Some(s), _) => s.name.clone(),
            (None, true) => {
                return Err(CliError::usage(
                    "the documents name no stack: give --stack, a document's metadata.stack, or a Stack document",
                ));
            }
            (None, false) => return Err(CliError::usage("no documents")),
        };
        // Expansion.
        let mut expansions = Vec::new();
        for (i, docs) in &by_provider {
            let p = self.providers[*i].clone();
            let inputs: Vec<&Doc> = docs
                .iter()
                .filter(|d| p.kind(d.kind()).is_some_and(|k| k.expands))
                .collect();
            if inputs.is_empty() {
                continue;
            }
            expansions.push(self.expand(&p, &inputs)?);
        }
        expand::check_conflicts(&ac_docs, &expansions)?;
        // Agent Control gets the files' own Stack document, if any (it is
        // stored: one made up here would overwrite the stored one); a
        // provider always gets one, naming the stack.
        let files_stack_doc = loaded.stack.as_ref().map(|s| s.value.clone());
        let stack_doc = files_stack_doc
            .clone()
            .unwrap_or_else(|| stack_document(&stack_name, None));
        let mut parts = Vec::new();
        let mut hand = PartInput {
            owner: AGENT_CONTROL.into(),
            provider: None,
            stack: stack_name.clone(),
            expanded_by: None,
            generated_from: None,
            docs: ac_docs,
            stack_doc: files_stack_doc,
            prune,
            prune_only: None,
            adopt,
            mint,
        };
        let mut generated_parts = Vec::new();
        for e in &expansions {
            for s in &e.stacks {
                let docs: Vec<Doc> = e
                    .docs
                    .iter()
                    .filter(|g| g.value["metadata"]["stack"] == s.name.as_str())
                    .map(|g| Doc {
                        value: g.value.clone(),
                        source: g.source.clone(),
                    })
                    .collect();
                if s.name == stack_name {
                    hand.docs.extend(docs);
                    continue;
                }
                generated_parts.push(PartInput {
                    owner: AGENT_CONTROL.into(),
                    provider: None,
                    stack: s.name.clone(),
                    expanded_by: Some(e.provider.clone()),
                    generated_from: Some(s.owner.clone()),
                    docs,
                    stack_doc: e.stack_docs.get(&s.name).cloned(),
                    prune: None,
                    prune_only: None,
                    adopt,
                    mint,
                });
            }
        }
        if !hand.docs.is_empty()
            || prune == Some(true)
            || loaded.stack.is_some() && by_provider.is_empty()
        {
            parts.push(hand);
        }
        parts.extend(generated_parts);
        for (i, docs) in by_provider {
            parts.push(PartInput {
                owner: self.providers[i].owner(),
                provider: Some(i),
                stack: stack_name.clone(),
                expanded_by: None,
                generated_from: None,
                docs,
                stack_doc: Some(stack_doc.clone()),
                prune,
                prune_only: None,
                adopt,
                mint: false,
            });
        }
        Ok((parts, expansions))
    }

    fn expand(&mut self, p: &Provider, inputs: &[&Doc]) -> Result<Expansion, CliError> {
        let request = provider::expand_request(
            self.tenant.clone(),
            inputs.iter().map(|d| d.value.clone()).collect(),
        );
        let body =
            serde_json::to_value(&request).map_err(|e| CliError::unexpected(e.to_string()))?;
        let answer = provider::call(
            self.ctx.session,
            p,
            Endpoint::Expand,
            Some(&body),
            &[],
            &[],
            None,
        )?;
        expand::check(p, &self.providers, &self.ac, &request, inputs, answer)
    }

    fn secrets_of(
        &self,
        part: &PartInput,
    ) -> Result<BTreeMap<String, zeroize::Zeroizing<String>>, CliError> {
        if !provider::resolves_secrets_for(&part.owner) {
            return Ok(BTreeMap::new());
        }
        let mut problems = Vec::new();
        let refs: Vec<(&Value, &Source)> =
            part.docs.iter().map(|d| (&d.value, &d.source)).collect();
        let redactor = &self.ctx.output.redactor;
        let s = secrets::resolve(
            &refs,
            self.ctx.session.host.env(),
            &|v| redactor.register(v),
            &mut problems,
        );
        if !problems.is_empty() {
            return Err(problems_error(
                CliCode::InvalidFile,
                "the secrets cannot be resolved",
                problems,
            ));
        }
        Ok(s)
    }

    /// Plan (or, with `plan`, apply) one part; the owner's answer and the bundles sent.
    fn send(
        &mut self,
        part: &PartInput,
        saved: Option<&Value>,
    ) -> Result<(Value, Vec<Bundle>), CliError> {
        let secrets = self.secrets_of(part)?;
        let mut body = part.request();
        if !secrets.is_empty() {
            body["secrets"] = json!(
                secrets
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_str().to_owned()))
                    .collect::<BTreeMap<_, _>>()
            );
        }
        if let Some(p) = saved {
            body["plan"] = p.clone();
        }
        let apply = saved.is_some();
        match part.provider {
            Some(i) => {
                let p = self.providers[i].clone();
                let bundles = local_bundles(&part.docs, &part.owner)?;
                if !bundles.is_empty() {
                    let size = serde_json::to_vec(&body).map(|v| v.len()).unwrap_or(0);
                    bundles::check_agent_request(size, &bundles)?;
                }
                let endpoint = if apply {
                    Endpoint::Apply
                } else {
                    Endpoint::Plan
                };
                // The typed confirmation goes with an apply of the stack it
                // names, and only when the person gave it.
                let given = self
                    .confirmation
                    .clone()
                    .filter(|c| apply && *c == part.stack);
                let first = provider::call(
                    self.ctx.session,
                    &p,
                    endpoint,
                    Some(&body),
                    &bundles,
                    &[],
                    given.as_deref(),
                );
                let answer = match first {
                    Err(e) if apply && e.code == provider::CONFIRMATION_REQUIRED => {
                        let typed = self.typed_confirmation(&p, part, e, given.is_some())?;
                        let again = provider::call(
                            self.ctx.session,
                            &p,
                            endpoint,
                            Some(&body),
                            &bundles,
                            &[],
                            Some(&typed),
                        )?;
                        self.confirmation = Some(typed);
                        again
                    }
                    other => other?,
                };
                let want = if apply { "ApplyResult" } else { "Plan" };
                if answer["kind"] != want
                    || answer["api_version"] != crate::config::PLAN_API_VERSION
                {
                    return Err(CliError::new(
                        CliCode::ProviderContract,
                        format!("the configuration provider {} answered no {want}", p.name),
                    )
                    .with_detail("provider", p.name.clone()));
                }
                Ok((answer, bundles))
            }
            None => {
                let bundles = local_bundles(&part.docs, &part.owner)?;
                let answer = self.send_ac(&body, &bundles, apply)?;
                Ok((answer, bundles))
            }
        }
    }

    fn send_ac(&self, body: &Value, bundles: &[Bundle], apply: bool) -> Result<Value, CliError> {
        let op: &'static brutor_api::Operation = if apply {
            &ops::POST_CONFIG_APPLY
        } else {
            &ops::POST_CONFIG_PLAN
        };
        let path = if apply {
            "/v1/admin/config/apply"
        } else {
            "/v1/admin/config/plan"
        };
        let session = self.ctx.session;
        let transport = session.admin_transport()?;
        session.connect()?;
        let mut request = brutor_api::Request::new(op, path.to_owned(), "application/json");
        if let Some(t) = &self.tenant {
            request.query = vec![("tenant_id".to_owned(), t.clone())];
        }
        request.body = bundles::body(op, body, bundles)?;
        let answer: Value = session.run(async move {
            let r = brutor_api::support::send(&transport, request).await?;
            brutor_api::support::decode_json::<Value>(op, r)
        })?;
        // Kept as the server wrote it (a saved plan goes back byte for byte),
        // and held to the type the document declares.
        let typed = if apply {
            serde_json::from_value::<types::ConfigApplyResult>(answer.clone()).map(|_| ())
        } else {
            serde_json::from_value::<types::ConfigPlan>(answer.clone()).map(|_| ())
        };
        typed.map_err(|e| {
            CliError::new(
                CliCode::InvalidResponse,
                format!("the answer of {op} is not what it documents: {e}"),
            )
            .with_operation(op.to_string())
        })?;
        Ok(answer)
    }

    fn plan_all(
        &mut self,
        parts: &[PartInput],
        expansions: &[Expansion],
    ) -> Result<(MergedPlan, Vec<Vec<Bundle>>), CliError> {
        let mut planned = Vec::new();
        let mut all_bundles = Vec::new();
        for part in parts {
            let (plan, bundles) = self.send(part, None).map_err(|e| with_part(e, part))?;
            all_bundles.push(bundles);
            planned.push(PlanPart {
                owner: part.owner.clone(),
                provider_version: part
                    .provider
                    .map(|i| self.providers[i].description.provider.version.clone()),
                stack: part.stack.clone(),
                expanded_by: part.expanded_by.clone(),
                generated_from: part.generated_from.clone(),
                plan,
            });
        }
        Ok((
            self.merge(planned, expansions, parts.first().map(|p| p.stack.clone())),
            all_bundles,
        ))
    }

    fn merge(
        &self,
        parts: Vec<PlanPart>,
        expansions: &[Expansion],
        stack: Option<String>,
    ) -> MergedPlan {
        let mut summary = Summary::default();
        for p in &parts {
            summary.add(&p.plan);
        }
        let mut warnings = plan::warnings(&parts);
        let records: Vec<ExpansionRecord> = expansions
            .iter()
            .map(|e| {
                for w in &e.warnings {
                    warnings.push(format!(
                        "{} (expansion): {} {}",
                        e.provider, w.code, w.message
                    ));
                }
                ExpansionRecord {
                    provider: e.provider.clone(),
                    input_digest: e.input_digest.clone(),
                    output_digest: e.output_digest.clone(),
                    stacks: e
                        .stacks
                        .iter()
                        .map(|s| json!({"name": s.name, "owner": s.owner}))
                        .collect(),
                    generated: e
                        .docs
                        .iter()
                        .map(|g| Identity::of(&g.value).key())
                        .collect(),
                    warnings: e
                        .warnings
                        .iter()
                        .map(|w| serde_json::to_value(w).unwrap_or_default())
                        .collect(),
                }
            })
            .collect();
        let tenant_id = parts
            .iter()
            .find_map(|p| p.plan["tenant_id"].as_str().map(str::to_owned))
            .or_else(|| self.tenant.clone());
        let digest = jcs::digest(&json!({"parts": parts, "expansions": records}));
        MergedPlan {
            tenant_id,
            stack,
            digest,
            expires_at: plan::expires_at(&parts),
            changes: summary.changes()
                || parts.iter().any(|p| {
                    p.plan["forgotten"]
                        .as_array()
                        .is_some_and(|f| !f.is_empty())
                }),
            summary,
            parts,
            expansions: records,
            warnings,
            saved_to: None,
        }
    }

    /// The `cli` member of a saved plan.
    fn saved_cli(
        &self,
        parts: &[PartInput],
        merged: &MergedPlan,
        bundles: &[Vec<Bundle>],
        expansions: &[Expansion],
        inputs: &BTreeMap<String, Vec<Doc>>,
    ) -> Value {
        let source = |s: &Source| json!({"file": s.file, "index": s.index, "dir": s.dir.display().to_string(), "root": s.root.display().to_string()});
        let parts: Vec<Value> = parts
            .iter()
            .zip(&merged.parts)
            .zip(bundles)
            .map(|((p, planned), b)| {
                json!({
                    "owner": p.owner,
                    "stack": p.stack,
                    "provider_version": planned.provider_version,
                    "expanded_by": p.expanded_by,
                    "generated_from": p.generated_from,
                    "request": p.request(),
                    "sources": p.docs.iter().map(|d| source(&d.source)).collect::<Vec<_>>(),
                    "bundles": b.iter().map(|b| json!({"kind": b.kind, "name": b.name, "sha256": b.sha256, "source": b.source})).collect::<Vec<_>>(),
                    "plan": planned.plan,
                })
            })
            .collect();
        let expansions: Vec<Value> = expansions
            .iter()
            .map(|e| {
                let docs = inputs.get(&e.provider).cloned().unwrap_or_default();
                json!({
                    "provider": e.provider,
                    "input_digest": e.input_digest,
                    "output_digest": e.output_digest,
                    "documents": docs.iter().map(|d| d.value.clone()).collect::<Vec<_>>(),
                    "sources": docs.iter().map(|d| source(&d.source)).collect::<Vec<_>>(),
                })
            })
            .collect();
        json!({"format": plan::SAVED_FORMAT, "digest": merged.digest, "parts": parts, "expansions": expansions})
    }
}

fn unreachable_kind(d: &Doc) -> Result<(), CliError> {
    Err(CliError::new(
        CliCode::KindNotAvailable,
        format!("no owner for {} ({})", d.kind(), d.source.at()),
    )
    .with_detail("kinds", vec![d.kind().to_owned()]))
}

fn with_part(mut e: CliError, part: &PartInput) -> CliError {
    e.details.insert("owner".into(), json!(part.owner));
    e.details.insert("stack".into(), json!(part.stack));
    e
}

fn provider_inputs(engine: &Engine<'_, '_>, loaded: &load::Loaded) -> BTreeMap<String, Vec<Doc>> {
    let mut out: BTreeMap<String, Vec<Doc>> = BTreeMap::new();
    for d in &loaded.docs {
        if let Some(p) = engine
            .providers
            .iter()
            .find(|p| p.kind(d.kind()).is_some_and(|k| k.expands))
        {
            out.entry(p.name.clone()).or_default().push(d.clone());
        }
    }
    out
}

// ------------------------------------------------------------------ validate

fn run_validate(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let loaded = load::load(&paths(m), &mut read_stdin(ctx.session.host))?;
    let stack = load::resolve_stack(&loaded.docs, loaded.stack.as_ref(), None)?;
    let (ac, unread) = validate_schemas(ctx, m.get_flag("offline"));
    let providers = provider::registered(ctx.session, &ac, true)?;
    let mut validators = Validators::default();
    let mut problems = ac_docs_problems(&ac, &providers, &loaded.docs, true, &mut validators)?;
    let refs: Vec<(&Value, &Source)> = loaded.docs.iter().map(|d| (&d.value, &d.source)).collect();
    let owner_of = |kind: &str| {
        if ac.owns(kind) {
            Some(AGENT_CONTROL.to_owned())
        } else {
            providers.iter().find(|p| p.owns(kind)).map(Provider::owner)
        }
    };
    let packed = bundles::pack(&refs, &owner_of, &bundles::Limits::PRODUCT, &mut problems);
    if !problems.is_empty() {
        return Err(problems_error(
            CliCode::InvalidFile,
            "the documents are not valid",
            problems,
        )
        .into());
    }
    let mut kinds = BTreeMap::new();
    let mut owners = BTreeMap::new();
    let mut notes = vec!["references to live resources, permissions and conflicts are checked by `brutor diff` (the server's plan)".to_owned()];
    for d in &loaded.docs {
        *kinds.entry(d.kind().to_owned()).or_insert(0) += 1;
        let owner = providers
            .iter()
            .find(|p| p.owns(d.kind()))
            .map(Provider::owner)
            .unwrap_or_else(|| AGENT_CONTROL.into());
        owners.insert(d.kind().to_owned(), owner);
    }
    if loaded.docs.iter().any(|d| {
        providers
            .iter()
            .any(|p| p.kind(d.kind()).is_some_and(|k| k.expands))
    }) {
        notes.push(
            "documents of kinds that expand are expanded by their provider in `brutor diff`".into(),
        );
    }
    notes.extend(unread);
    if ac.origin == SchemaOrigin::Builtin {
        notes.push(format!(
            "Agent Control's schemas are this CLI's own ({}): a profile signed in to the server checks with the server's",
            env!("CARGO_PKG_VERSION")
        ));
    }
    ctx.emit(&ConfigValidation {
        valid: true,
        documents: loaded.docs.len(),
        kinds,
        owners,
        stack: stack.map(|s| s.name),
        schemas: ac.origin,
        api_sha256: ac.api.clone(),
        bundles: packed
            .into_iter()
            .map(|b| BundleRef {
                kind: b.kind,
                name: b.name,
                sha256: b.sha256,
                source: b.source,
            })
            .collect(),
        notes,
    })
}

// ------------------------------------------------------------------ diff

fn plan_files(
    m: &ArgMatches,
    ctx: &mut Context<'_>,
) -> Result<(MergedPlan, Option<Value>, bool), CliError> {
    let loaded = load::load(&paths(m), &mut read_stdin(ctx.session.host))?;
    let stack = load::resolve_stack(&loaded.docs, loaded.stack.as_ref(), arg(m, "stack"))?;
    let mut engine = Engine::new(ctx)?;
    let (parts, expansions) = engine.parts(&loaded, stack, m)?;
    let (mut merged, bundles) = engine.plan_all(&parts, &expansions)?;
    let destructive = merged.summary.destructive();
    let inputs = provider_inputs(&engine, &loaded);
    let cli = engine.saved_cli(&parts, &merged, &bundles, &expansions, &inputs);
    let saved = plan::saved(&merged, cli);
    merged.digest = saved["plan_digest"].as_str().unwrap_or_default().to_owned();
    Ok((merged, Some(saved), destructive))
}

fn run_diff(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let (mut merged, saved, _) = plan_files(m, ctx)?;
    if let (Some(path), Some(saved)) = (arg(m, "save-plan"), saved) {
        let text =
            serde_json::to_vec_pretty(&saved).map_err(|e| CliError::unexpected(e.to_string()))?;
        crate::commands::files::write_atomically(Path::new(path), &text)?;
        merged.saved_to = Some(path.to_owned());
    }
    let changes = merged.changes;
    ctx.emit(&merged)?;
    if on(m, "exit-code") && changes {
        return Err(CommandError::verdict(Exit::Changes));
    }
    Ok(())
}

// ------------------------------------------------------------------ apply

fn confirm(
    ctx: &mut Context<'_>,
    merged: &MergedPlan,
    yes: bool,
    what: &str,
) -> Result<(), CliError> {
    if yes {
        return Ok(());
    }
    if !ctx.interaction.is_interactive() {
        if merged.summary.destructive() {
            return ctx.interaction.require_confirmation(false, what);
        }
        return Ok(());
    }
    let doc = ctx.output.document(merged)?;
    let mut t = Table::default();
    plan::render(&doc, &mut t);
    let text = t.render(&ctx.output.redactor);
    let _ = std::io::Write::write_all(ctx.err, text.as_bytes());
    ctx.flush();
    let answer = ctx
        .session
        .host
        .ask_terminal(&format!("brutor will {what}. Go ahead? [y/N] "))
        .map_err(|e| CliError::usage(format!("cannot read the confirmation: {e}")))?;
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        Err(CliError::usage("not confirmed: nothing was changed"))
    }
}

/// The stacks a `--confirm` may name: the hand-written documents' and
/// each provider's part's.
fn plan_stacks(merged: &MergedPlan) -> Vec<&str> {
    merged
        .stack
        .as_deref()
        .into_iter()
        .chain(
            merged
                .parts
                .iter()
                .filter(|p| p.owner.starts_with("provider:"))
                .map(|p| p.stack.as_str()),
        )
        .collect()
}

fn what(merged: &MergedPlan) -> String {
    let s = &merged.summary;
    format!(
        "apply the plan ({} to create, {} to update, {} to delete, {} to adopt)",
        s.create, s.update, s.delete, s.adopt
    )
}

fn run_apply(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    if let Some(path) = arg(m, "plan") {
        return apply_saved(path, m, ctx);
    }
    if on(m, "dry-run") {
        let (merged, _, _) = plan_files(m, ctx)?;
        return ctx.emit(&merged);
    }
    let loaded = load::load(&paths(m), &mut read_stdin(ctx.session.host))?;
    let stack = load::resolve_stack(&loaded.docs, loaded.stack.as_ref(), arg(m, "stack"))?;
    let mut engine = Engine::new(ctx)?;
    let (parts, expansions) = engine.parts(&loaded, stack, m)?;
    let (merged, _) = engine.plan_all(&parts, &expansions)?;
    engine.take_confirmation(m, &plan_stacks(&merged))?;
    confirm(engine.ctx, &merged, on(m, "yes"), &what(&merged))?;
    let plans: Vec<Value> = merged.parts.iter().map(|p| p.plan.clone()).collect();
    apply_parts(&mut engine, &parts, plans, &merged, m)
}

fn apply_parts(
    engine: &mut Engine<'_, '_>,
    parts: &[PartInput],
    plans: Vec<Value>,
    merged: &MergedPlan,
    m: &ArgMatches,
) -> Result<(), CommandError> {
    let mut outcome = ApplyOutcome {
        tenant_id: merged.tenant_id.clone(),
        digest: merged.digest.clone(),
        summary: merged.summary.clone(),
        committed: Vec::new(),
        results: Vec::new(),
        waiting: Vec::new(),
        warnings: merged.warnings.clone(),
    };
    let mut failure: Option<CliError> = None;
    for (part, plan) in parts.iter().zip(plans) {
        let mut result = PartResult {
            owner: part.owner.clone(),
            stack: part.stack.clone(),
            expanded_by: part.expanded_by.clone(),
            state: "not_attempted".into(),
            result: None,
            error: None,
        };
        if failure.is_some() {
            outcome.results.push(result);
            continue;
        }
        if !has_work(&plan) {
            result.state = "unchanged".into();
            result.result = Some(json!({"resources": [], "followups": plan["followups"]}));
            outcome.results.push(result);
            continue;
        }
        match engine.send(part, Some(&plan)) {
            Ok((r, _)) => {
                result.state = if r["committed"] == Value::Bool(true) {
                    "committed".into()
                } else {
                    "unchanged".into()
                };
                if r["committed"] == Value::Bool(true) {
                    outcome
                        .committed
                        .push(format!("{}/{}", part.owner, part.stack));
                }
                outcome.waiting.extend(waiting(&r));
                for f in r["followups"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|f| f["state"] == "failed")
                {
                    outcome.warnings.push(format!(
                        "the follow-up {} of {}/{} failed: {} (the commit stands)",
                        cell(&f["kind"]),
                        cell(&f["resource"]["kind"]),
                        cell(&f["resource"]["name"]),
                        cell(&f["detail"])
                    ));
                }
                result.result = Some(r);
            }
            Err(e) => {
                let e = with_part(e, part);
                result.state = "failed".into();
                result.error = Some(e.to_value());
                failure = Some(e);
            }
        }
        outcome.results.push(result);
    }
    if let Some(e) = failure {
        if outcome.committed.is_empty() {
            return Err(e.into());
        }
        // Some owners committed: the honest result on stdout, the failure's exit.
        let hint = match e.hint.as_deref() {
            Some(h) => format!("{h}; the parts before it committed: apply again, it converges"),
            None => "the parts before it committed; apply again: it converges".to_owned(),
        };
        let e = e
            .with_detail("committed", outcome.committed.clone())
            .with_hint(hint);
        engine.ctx.emit(&outcome)?;
        return Err(e.into());
    }
    if !outcome.waiting.is_empty() && on(m, "wait") {
        let timeout = Duration::from_secs(m.get_one::<u64>("wait-timeout").copied().unwrap_or(600));
        wait(engine, parts, &mut outcome, timeout)?;
    }
    let pending = !outcome.waiting.is_empty() && on(m, "wait");
    engine.ctx.emit(&outcome)?;
    if pending {
        return Err(CommandError::verdict(Exit::Pending));
    }
    Ok(())
}

fn has_work(plan: &Value) -> bool {
    plan["resources"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|r| !matches!(r["action"].as_str(), Some("noop" | "pending")))
        || plan["forgotten"].as_array().is_some_and(|f| !f.is_empty())
}

/// The follow-ups that wait on something outside the apply.
fn waiting(result: &Value) -> Vec<Value> {
    result["followups"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| {
            f["state"] == "pending" || (f["kind"] == "skill_scan" && f["state"] == "queued")
        })
        .cloned()
        .collect()
}

/// `--wait`: plan the parts again until what waited is applied or nothing waits.
fn wait(
    engine: &mut Engine<'_, '_>,
    parts: &[PartInput],
    outcome: &mut ApplyOutcome,
    timeout: Duration,
) -> Result<(), CliError> {
    let started = Instant::now();
    loop {
        let mut still = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            let (plan, _) = engine.send(part, None)?;
            if has_work(&plan) {
                let (r, _) = engine.send(part, Some(&plan))?;
                still.extend(waiting(&r));
                if let Some(slot) = outcome.results.get_mut(i) {
                    slot.state = "committed".into();
                    slot.result = Some(r);
                }
            } else {
                still.extend(
                    plan["followups"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|f| f["state"] == "pending")
                        .cloned(),
                );
            }
        }
        outcome.waiting = still;
        if outcome.waiting.is_empty() || started.elapsed() >= timeout {
            return Ok(());
        }
        engine.ctx.flush();
        std::thread::sleep(POLL.min(timeout.saturating_sub(started.elapsed())));
    }
}

fn source_of(v: &Value) -> Source {
    Source {
        file: v["file"].as_str().unwrap_or("-").to_owned(),
        index: v["index"].as_u64().unwrap_or(0) as usize,
        dir: PathBuf::from(v["dir"].as_str().unwrap_or(".")),
        root: PathBuf::from(v["root"].as_str().unwrap_or(".")),
    }
}

fn apply_saved(path: &str, m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        CliError::new(CliCode::InvalidFile, format!("cannot read {path}: {e}"))
            .with_detail("path", path)
    })?;
    let saved = plan::read_saved(path, &text)?;
    let saved = Value::Object(saved);
    let mut engine = Engine::new(ctx)?;
    if let (Some(t), Some(mine)) = (saved["tenant_id"].as_str(), engine.tenant.as_deref())
        && t != mine
    {
        return Err(CliError::new(
            CliCode::Conflict,
            format!("{path} is a plan of the tenant {t:?}, and this session acts on {mine:?}"),
        )
        .with_detail("plan_tenant", t)
        .into());
    }
    if let Some(expires) = saved["expires_at"].as_str()
        && expired(expires)
    {
        return Err(CliError::new(
            CliCode::PlanExpired,
            format!("{path} expired at {expires}: plan again"),
        )
        .with_detail("expires_at", expires)
        .into());
    }
    let cli = &saved["cli"];
    // Each expansion again: its output must be the one planned.
    for e in cli["expansions"].as_array().into_iter().flatten() {
        let name = e["provider"].as_str().unwrap_or_default();
        let p = engine.providers.iter().find(|p| p.name == name).cloned().ok_or_else(|| {
            CliError::new(CliCode::ProviderNotInstalled, format!("{path} was planned with the configuration provider {name}, which is not registered here")).with_detail("provider", name)
        })?;
        let docs: Vec<Doc> = e["documents"]
            .as_array()
            .into_iter()
            .flatten()
            .zip(e["sources"].as_array().into_iter().flatten())
            .map(|(v, s)| Doc {
                value: v.clone(),
                source: source_of(s),
            })
            .collect();
        let refs: Vec<&Doc> = docs.iter().collect();
        let again = engine.expand(&p, &refs)?;
        if again.output_digest != e["output_digest"].as_str().unwrap_or_default() {
            return Err(CliError::new(
                CliCode::StalePlan,
                format!("the expansion of {name} changed since {path} was planned: plan again"),
            )
            .with_detail("provider", name)
            .with_detail("planned_output_digest", e["output_digest"].clone())
            .with_detail("output_digest", again.output_digest)
            .into());
        }
    }
    let mut parts = Vec::new();
    let mut plans = Vec::new();
    let mut planned = Vec::new();
    let mut packed = Vec::new();
    for p in cli["parts"].as_array().into_iter().flatten() {
        packed.push(saved_bundles(&p["bundles"]));
        let owner = p["owner"].as_str().unwrap_or_default().to_owned();
        let provider = match owner.strip_prefix("provider:") {
            Some(n) => Some(engine.providers.iter().position(|x| x.name == n).ok_or_else(|| {
                CliError::new(CliCode::ProviderNotInstalled, format!("{path} has a part of the configuration provider {n}, which is not registered here")).with_detail("provider", n)
            })?),
            None => None,
        };
        let req = &p["request"];
        let all: Vec<Value> = req["documents"].as_array().cloned().unwrap_or_default();
        let stack_doc = all.iter().find(|d| d["kind"] == STACK_KIND).cloned();
        let docs: Vec<Doc> = all
            .into_iter()
            .filter(|d| d["kind"] != STACK_KIND)
            .zip(p["sources"].as_array().cloned().unwrap_or_default())
            .map(|(v, s)| Doc {
                value: v,
                source: source_of(&s),
            })
            .collect();
        parts.push(PartInput {
            owner: owner.clone(),
            provider,
            stack: p["stack"].as_str().unwrap_or_default().to_owned(),
            expanded_by: p["expanded_by"].as_str().map(str::to_owned),
            generated_from: p["generated_from"].as_str().map(str::to_owned),
            docs,
            stack_doc,
            prune: req["prune"].as_bool(),
            prune_only: req["prune_only"].as_array().cloned(),
            adopt: req["adopt"].as_bool().unwrap_or(false),
            mint: req["mint_contracts"].as_bool().unwrap_or(false),
        });
        plans.push(p["plan"].clone());
        planned.push(PlanPart {
            owner,
            provider_version: p["provider_version"].as_str().map(str::to_owned),
            stack: p["stack"].as_str().unwrap_or_default().to_owned(),
            expanded_by: p["expanded_by"].as_str().map(str::to_owned),
            generated_from: p["generated_from"].as_str().map(str::to_owned),
            plan: p["plan"].clone(),
        });
    }
    // Before anything is written: every part as it was planned. A part
    // that changed is a stale plan, refused before the first commit.
    for ((part, plan), was) in parts.iter().zip(&plans).zip(&packed) {
        let (now, bundles) = engine.send(part, None).map_err(|e| with_part(e, part))?;
        // Every directory as it was packed: the saved plan binds its digest.
        let is: BTreeMap<(String, String), String> = bundles
            .iter()
            .map(|b| ((b.kind.clone(), b.name.clone()), b.sha256.clone()))
            .collect();
        if let Some(((kind, name), _)) = was
            .iter()
            .chain(is.iter())
            .find(|(k, sha)| was.get(*k) != Some(*sha) || is.get(*k) != Some(*sha))
        {
            return Err(with_part(
                CliError::new(
                    CliCode::StalePlan,
                    format!(
                        "the directory of {kind}/{name} changed since {path} was planned: plan again"
                    ),
                )
                .with_detail("document", format!("{kind}/{name}"))
                .with_detail("planned_sha256", was.get(&(kind.clone(), name.clone())).cloned())
                .with_detail("sha256", is.get(&(kind.clone(), name.clone())).cloned()),
                part,
            )
            .into());
        }
        let want: Vec<&str> = plan["resources"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| r["kind"] == "Skill")
            .filter_map(|r| r["skill"]["bundle"]["sha256"].as_str())
            .collect();
        let got: Vec<&str> = bundles.iter().map(|b| b.sha256.as_str()).collect();
        if now["plan_digest"] != plan["plan_digest"] || want.iter().any(|w| !got.contains(w)) {
            return Err(with_part(
                CliError::new(
                    CliCode::StalePlan,
                    format!(
                        "what {path} was planned against has changed ({} stack {}): plan again",
                        part.owner, part.stack
                    ),
                ),
                part,
            )
            .into());
        }
    }
    let merged = engine.merge(planned, &[], saved["stack"].as_str().map(str::to_owned));
    let merged = MergedPlan {
        digest: saved["plan_digest"].as_str().unwrap_or_default().to_owned(),
        ..merged
    };
    engine.take_confirmation(m, &plan_stacks(&merged))?;
    confirm(engine.ctx, &merged, on(m, "yes"), &what(&merged))?;
    apply_parts(&mut engine, &parts, plans, &merged, m)
}

/// The bundles a saved plan's part recorded: `(kind, name)` to `sha256`.
fn saved_bundles(v: &Value) -> BTreeMap<(String, String), String> {
    v.as_array()
        .into_iter()
        .flatten()
        .map(|b| {
            (
                (
                    b["kind"].as_str().unwrap_or_default().to_owned(),
                    b["name"].as_str().unwrap_or_default().to_owned(),
                ),
                b["sha256"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

/// Whether an RFC 3339 UTC time (`2026-11-26T12:00:00Z`) is past.
fn expired(at: &str) -> bool {
    let parse = || -> Option<u64> {
        let (date, time) = at.trim_end_matches('Z').split_once('T')?;
        let mut d = date.split('-').map(|x| x.parse::<i64>().ok());
        let (y, mo, da) = (d.next()??, d.next()??, d.next()??);
        let mut t = time
            .split(':')
            .map(|x| x.split('.').next().and_then(|x| x.parse::<i64>().ok()));
        let (h, mi, s) = (t.next()??, t.next()??, t.next().flatten().unwrap_or(0));
        // Days from the civil date (Howard Hinnant's algorithm).
        let y2 = if mo <= 2 { y - 1 } else { y };
        let era = y2.div_euclid(400);
        let yoe = y2 - era * 400;
        let doy = (153 * (mo + if mo > 2 { -3 } else { 9 }) + 2) / 5 + da - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        u64::try_from(days * 86_400 + h * 3600 + mi * 60 + s).ok()
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    parse().is_some_and(|t| now >= t)
}

// ------------------------------------------------------------------ export, get

/// An export: the documents, the kinds skipped, the warnings, the tenant.
type Exported = (Vec<Value>, Vec<String>, Vec<String>, Option<String>);

fn export_documents(
    ctx: &mut Context<'_>,
    kinds: &[String],
    stack: Option<&str>,
    full: bool,
    generated: &str,
) -> Result<Exported, CliError> {
    let ac = agent_control(ctx, true)?;
    let providers = provider::registered(ctx.session, &ac, false)?;
    let (mut ac_kinds, mut by_provider): (Vec<String>, BTreeMap<usize, Vec<String>>) =
        (Vec::new(), BTreeMap::new());
    for k in kinds {
        if ac.owns(k) {
            ac_kinds.push(k.clone());
        } else if let Some(i) = providers.iter().position(|p| p.owns(k)) {
            by_provider.entry(i).or_default().push(k.clone());
        } else {
            return Err(CliError::new(
                CliCode::KindNotAvailable,
                format!(
                    "{k} is neither this server's kind nor an installed configuration provider's"
                ),
            )
            .with_detail("kinds", vec![k.clone()]));
        }
    }
    let all = kinds.is_empty();
    let mut documents = Vec::new();
    let (mut skipped, mut warnings) = (Vec::new(), Vec::new());
    let mut tenant_id = None;
    if all || !ac_kinds.is_empty() {
        let client = ctx.session.admin()?;
        let query = types::GetConfigExportQuery {
            kind: (!ac_kinds.is_empty()).then_some(ac_kinds),
            stack: stack.map(str::to_owned),
            full: Some(full),
            generated: generated.parse().ok(),
            tenant_id: tenant(ctx)?,
        };
        let e = ctx.session.run(client.get_config_export(&query))?;
        let v = serde_json::to_value(&e).unwrap_or_default();
        tenant_id = v["tenant_id"].as_str().map(str::to_owned);
        documents.extend(v["documents"].as_array().cloned().unwrap_or_default());
        skipped.extend(
            v["skipped_kinds"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_str().map(str::to_owned)),
        );
        warnings.extend(
            v["warnings"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_str().map(str::to_owned)),
        );
    }
    let wanted: Vec<(usize, Vec<String>)> = if all {
        (0..providers.len()).map(|i| (i, Vec::new())).collect()
    } else {
        by_provider.into_iter().collect()
    };
    for (i, ks) in wanted {
        let p = &providers[i];
        if p.description.endpoints.export.is_none() {
            warnings.push(format!(
                "the configuration provider {} has no export",
                p.name
            ));
            continue;
        }
        let mut q: Vec<(String, String)> =
            ks.iter().map(|k| ("kind".to_owned(), k.clone())).collect();
        if let Some(s) = stack {
            q.push(("stack".into(), s.into()));
        }
        q.push(("full".into(), full.to_string()));
        q.push(("generated".into(), generated.into()));
        let v = provider::call(ctx.session, p, Endpoint::Export, None, &[], &q, None)?;
        documents.extend(v["documents"].as_array().cloned().unwrap_or_default());
        warnings.extend(
            v["warnings"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_str().map(str::to_owned)),
        );
    }
    Ok((documents, skipped, warnings, tenant_id))
}

fn file_slug(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    s = s.trim_matches('-').to_owned();
    if s.is_empty() {
        "resource".into()
    } else {
        s.chars().take(100).collect()
    }
}

fn kebab(kind: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = kind.chars().collect();
    for (i, c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase()
            && i > 0
            && (chars[i - 1].is_ascii_lowercase()
                || chars.get(i + 1).is_some_and(char::is_ascii_lowercase))
        {
            out.push('-');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

fn run_export(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let kinds: Vec<String> = m
        .get_many::<String>("kind")
        .into_iter()
        .flatten()
        .cloned()
        .collect();
    let (mut documents, skipped, mut warnings, tenant_id) = export_documents(
        ctx,
        &kinds,
        arg(m, "stack"),
        on(m, "full"),
        arg(m, "generated").unwrap_or("all"),
    )?;
    if let Some(n) = arg(m, "name") {
        documents.retain(|d| d["metadata"]["name"] == n);
    }
    match arg(m, "output-dir") {
        Some("-") => {
            let mut text = String::new();
            for d in &documents {
                text.push_str("---\n");
                text.push_str(&crate::output::yaml(d)?);
            }
            ctx.flush();
            std::io::Write::write_all(ctx.out, text.as_bytes()).map_err(CommandError::from)?;
            if documents
                .iter()
                .any(|d| bundles::takes_skill(d["kind"].as_str().unwrap_or_default()))
            {
                ctx.note("brutor: a Skill document's directory is not written to stdout: `brutor export -o DIR` writes it");
            }
            Ok(())
        }
        Some(dir) => {
            let files = write_export(
                ctx,
                Path::new(dir),
                &documents,
                arg(m, "stack"),
                &mut warnings,
            )?;
            ctx.emit(&ConfigExportDoc {
                tenant_id,
                documents: Vec::new(),
                files,
                directory: Some(dir.to_owned()),
                skipped_kinds: skipped,
                warnings,
            })
        }
        None => ctx.emit(&ConfigExportDoc {
            tenant_id,
            documents,
            files: Vec::new(),
            directory: None,
            skipped_kinds: skipped,
            warnings,
        }),
    }
}

/// One file per document (`<kind>/<name>.yaml`), each skill's directory
/// (`skills/<name>/`, its head version, as the export describes it) and,
/// for one stack, its Stack document as `stack.yaml` (the stored one, with
/// `include` naming every file of the directory).
fn write_export(
    ctx: &mut Context<'_>,
    dir: &Path,
    documents: &[Value],
    stack: Option<&str>,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>, CliError> {
    let fail = |e: std::io::Error, p: &Path| {
        CliError::new(
            CliCode::OutputFailed,
            format!("cannot write {}: {e}", p.display()),
        )
    };
    std::fs::create_dir_all(dir).map_err(|e| fail(e, dir))?;
    let mut files = Vec::new();
    let mut used = std::collections::BTreeSet::new();
    // One stack's own document is the directory's `stack.yaml` (below).
    let own =
        |d: &Value| stack.is_some_and(|s| d["kind"] == STACK_KIND && d["metadata"]["name"] == s);
    for d in documents.iter().filter(|d| !own(d)) {
        let kind = d["kind"].as_str().unwrap_or("Unknown");
        let name = d["metadata"]["name"].as_str().unwrap_or("resource");
        let mut slug = file_slug(name);
        let mut n = 2;
        while !used.insert(format!("{kind}/{slug}")) {
            slug = format!("{}-{n}", file_slug(name));
            n += 1;
        }
        let rel = format!("{}/{slug}.yaml", kebab(kind));
        let mut doc = d.clone();
        if bundles::takes_skill(kind) {
            let skill_rel = format!("skills/{name}");
            match export_skill(ctx, name, &dir.join(&skill_rel)) {
                Ok(written) => {
                    files.extend(written.into_iter().map(|f| format!("{skill_rel}/{f}")));
                    doc["spec"]["source"] = json!(format!("../{skill_rel}"));
                }
                Err(e) => warnings.push(format!(
                    "the directory of the skill {name} was not written: {}",
                    e.message
                )),
            }
        }
        let path = dir.join(&rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| fail(e, parent))?;
        }
        crate::commands::files::write_atomically(&path, crate::output::yaml(&doc)?.as_bytes())?;
        files.push(rel);
    }
    if let Some(s) = stack {
        // The stack's stored document, as the server exported it, or (a
        // stack no Stack document was applied for) a new one; its
        // client-only `include` is every file of the directory.
        let mut doc = documents
            .iter()
            .find(|d| own(d))
            .cloned()
            .unwrap_or_else(|| stack_document(s, None));
        if !doc["spec"].is_object() {
            doc["spec"] = json!({});
        }
        doc["spec"]["include"] = json!(["**/*.yaml"]);
        crate::commands::files::write_atomically(
            &dir.join("stack.yaml"),
            crate::output::yaml(&doc)?.as_bytes(),
        )?;
        files.push("stack.yaml".into());
    }
    files.sort();
    Ok(files)
}

/// Unpack the head version of the skill `name` into `target` (a new directory).
fn export_skill(ctx: &mut Context<'_>, name: &str, target: &Path) -> Result<Vec<String>, CliError> {
    let client = ctx.session.admin()?;
    let versions = ctx.session.run(client.get_skill_versions_name(name))?;
    let id = versions
        .versions
        .first()
        .and_then(|v| v.get("skill_id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            CliError::new(
                CliCode::NotFound,
                format!("the skill {name} has no version"),
            )
        })?;
    let download = ctx
        .session
        .run(client.post_agent_skills_skill_id_export(&id))?;
    if target.exists() {
        return Err(CliError::usage(format!(
            "{} exists: export into a new directory",
            target.display()
        )));
    }
    crate::bundle::unpack_zip(&download.data, target, &crate::bundle::UnpackLimits::SKILL)
        .map_err(|e| {
            CliError::new(
                CliCode::InvalidResponse,
                format!("the export of {name}: {e}"),
            )
        })?;
    // The zip holds one folder, the skill's: its files are the directory's.
    let inner = target.join(name);
    if inner.join(crate::skill_archive::SKILL_MD).is_file() {
        let tmp = target.with_extension("unpacking");
        std::fs::rename(&inner, &tmp)
            .and_then(|()| std::fs::remove_dir_all(target))
            .and_then(|()| std::fs::rename(&tmp, target))
            .map_err(|e| CliError::new(CliCode::OutputFailed, e.to_string()))?;
    }
    let mut out = Vec::new();
    collect_files(target, target, &mut out);
    out.sort();
    Ok(out)
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<String>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_files(root, &p, out);
        } else if let Ok(rel) = p.strip_prefix(root) {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
}

fn run_get(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let kind = arg(m, "kind").unwrap_or_default().to_owned();
    let (mut documents, _, _, _) =
        export_documents(ctx, std::slice::from_ref(&kind), None, on(m, "full"), "all")?;
    if let Some(n) = arg(m, "name") {
        documents.retain(|d| d["metadata"]["name"] == n);
        if documents.is_empty() {
            return Err(CliError::new(CliCode::NotFound, format!("no {kind} {n:?}"))
                .with_detail("kind", kind)
                .with_detail("name", n)
                .into());
        }
    }
    ctx.emit(&ConfigDocumentList {
        items: documents,
        next: None,
    })
}

// ------------------------------------------------------------------ delete

fn run_delete(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let kind = arg(m, "kind").unwrap_or_default().to_owned();
    let name = arg(m, "name").unwrap_or_default().to_owned();
    if kind == STACK_KIND {
        return Err(CliError::usage(format!(
            "a stack's own Stack document is never deleted on its own: `brutor stacks release {name}` releases the stack and deletes it"
        ))
        .into());
    }
    let mut engine = Engine::new(ctx)?;
    let provider =
        match engine.owner_of(&kind) {
            Some(p) => p,
            None => return Err(CliError::new(
                CliCode::KindNotAvailable,
                format!(
                    "{kind} is neither this server's kind nor an installed configuration provider's"
                ),
            )
            .with_detail("kinds", vec![kind])
            .into()),
        };
    let stack = match (arg(m, "stack"), provider) {
        (Some(s), _) => s.to_owned(),
        (None, Some(_)) => {
            return Err(CliError::usage(format!(
                "{kind} is a provider's kind: name its stack with --stack"
            ))
            .into());
        }
        (None, None) => {
            let client = engine.ctx.session.admin()?;
            let owned = engine.ctx.session.run(client.get_config_ownership(
                &types::GetConfigOwnershipQuery {
                    kind: Some(kind.clone()),
                    tenant_id: engine.tenant.clone(),
                },
            ))?;
            let v = serde_json::to_value(&owned).unwrap_or_default();
            v["resources"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|r| r["name"] == name.as_str())
                .and_then(|r| r["stack"].as_str().map(str::to_owned))
                .ok_or_else(|| {
                    CliError::new(CliCode::NotOwned, format!("no stack owns {kind} {name:?}: `brutor delete` deletes what a stack owns (use the Admin Console for the rest)"))
                        .with_detail("kind", kind.clone())
                        .with_detail("name", name.clone())
                })?
        }
    };
    let part = PartInput {
        owner: provider
            .map(|i| engine.providers[i].owner())
            .unwrap_or_else(|| AGENT_CONTROL.into()),
        provider,
        stack: stack.clone(),
        expanded_by: None,
        generated_from: None,
        docs: Vec::new(),
        stack_doc: None,
        prune: None,
        prune_only: Some(vec![json!({"kind": kind, "name": name})]),
        adopt: false,
        mint: false,
    };
    let (plan, _) = engine.send(&part, None)?;
    let deletes: Vec<&Value> = plan["resources"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r["action"] == "delete")
        .collect();
    if deletes.len() != 1
        || deletes[0]["kind"] != kind.as_str()
        || deletes[0]["name"] != name.as_str()
    {
        return Err(CliError::new(
            CliCode::NotOwned,
            format!("the stack {stack} owns no {kind} {name:?}"),
        )
        .with_detail("stack", stack)
        .with_detail("kind", kind)
        .with_detail("name", name)
        .into());
    }
    let planned = vec![PlanPart {
        owner: part.owner.clone(),
        provider_version: None,
        stack: stack.clone(),
        expanded_by: None,
        generated_from: None,
        plan: plan.clone(),
    }];
    let merged = engine.merge(planned, &[], Some(stack.clone()));
    engine.take_confirmation(m, &plan_stacks(&merged))?;
    confirm(
        engine.ctx,
        &merged,
        on(m, "yes"),
        &format!("delete {kind} {name} (stack {stack})"),
    )?;
    apply_parts(&mut engine, &[part], vec![plan], &merged, m)
}

// ------------------------------------------------------------------ stacks

fn run_stacks(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let client = ctx.session.admin()?;
    let tenant_id = tenant(ctx)?;
    match m.subcommand() {
        Some(("list", _)) => {
            let v = ctx
                .session
                .run(client.get_config_stacks(&types::GetConfigStacksQuery { tenant_id }))?;
            ctx.emit(&StackList {
                members: members(&v)?,
            })
        }
        Some(("show", m)) => {
            let name = arg(m, "stack").unwrap_or_default();
            let v = ctx.session.run(
                client.get_config_stacks_name(name, &types::GetConfigStacksNameQuery { tenant_id }),
            )?;
            ctx.emit(&StackDoc {
                members: members(&v)?,
            })
        }
        Some(("release", m)) => {
            let name = arg(m, "stack").unwrap_or_default().to_owned();
            let what = format!(
                "release the stack {name} (it then owns nothing and its Stack document is deleted; no resource is deleted, and its next apply must adopt)"
            );
            if !on(m, "yes") {
                ctx.interaction.require_confirmation(false, &what)?;
                ctx.flush();
                let answer = ctx
                    .session
                    .host
                    .ask_terminal(&format!("brutor will {what}. Go ahead? [y/N] "))
                    .map_err(|e| CliError::usage(format!("cannot read the confirmation: {e}")))?;
                if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                    return Err(CliError::usage("not confirmed: nothing was changed").into());
                }
            }
            let v = ctx.session.run(client.delete_config_stacks_name(
                &name,
                &types::DeleteConfigStacksNameQuery { tenant_id },
            ))?;
            ctx.emit(&StackReleased {
                members: members(&v)?,
            })
        }
        _ => Err(CliError::usage("brutor stacks: name a command (`--help`)").into()),
    }
}

fn members<T: Serialize>(v: &T) -> Result<Map<String, Value>, CliError> {
    crate::commands::files::members(crate::commands::files::to_value(v)?, "the answer")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names() {
        assert_eq!(kebab("AISystem"), "ai-system");
        assert_eq!(kebab("MCPServer"), "mcp-server");
        assert_eq!(kebab("ResourceGroup"), "resource-group");
        assert_eq!(file_slug("Payments API / v2"), "payments-api---v2");
        assert_eq!(file_slug("../.."), "resource");
    }

    fn part(stack_doc: Option<Value>) -> PartInput {
        PartInput {
            owner: AGENT_CONTROL.into(),
            provider: None,
            stack: "lending".into(),
            expanded_by: None,
            generated_from: None,
            docs: Vec::new(),
            stack_doc,
            prune: None,
            prune_only: None,
            adopt: false,
            mint: false,
        }
    }

    #[test]
    fn a_stack_documents_include_is_never_sent() {
        let doc = json!({"apiVersion": crate::config::API_VERSION, "kind": STACK_KIND,
            "metadata": {"name": "lending", "labels": {"team": "l"}},
            "spec": {"include": ["config/**/*.yaml"], "prune": true}});
        let sent = part(Some(doc.clone())).request();
        assert_eq!(
            sent["documents"],
            json!([{"apiVersion": crate::config::API_VERSION, "kind": STACK_KIND,
                "metadata": {"name": "lending", "labels": {"team": "l"}}, "spec": {"prune": true}}])
        );
        // The files' document itself is left as it is (a saved plan file keeps what was sent).
        assert_eq!(doc["spec"]["include"], json!(["config/**/*.yaml"]));
        // Without one, none is made up: the stack is named, its stored document left as it is.
        let bare = part(None).request();
        assert_eq!(bare["documents"], json!([]));
        assert_eq!(bare["stack"], "lending");
    }

    #[test]
    fn the_stack_cells_read_the_stored_document() {
        assert_eq!(stack_document_cells(&Value::Null), ("-".into(), "-".into()));
        let doc = json!({"kind": "Stack", "metadata": {"name": "s", "labels": {"ai.brutor/generated-by": "Agent/x"}},
            "spec": {"prune": true}});
        assert_eq!(
            stack_document_cells(&doc),
            ("true".into(), "Agent/x".into())
        );
        assert_eq!(
            stack_document_cells(&json!({"metadata": {"name": "s"}, "spec": {}})),
            ("false".into(), "-".into())
        );
    }

    #[test]
    fn expiry() {
        assert!(expired("2000-01-01T00:00:00Z"));
        assert!(!expired("2999-01-01T00:00:00Z"));
        assert!(!expired("not a time"));
    }
}
