// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor service-accounts`: the accounts CI and automation sign in with
//! (`bsa_…` tokens): `list`, `show`, `create`, `update`, `delete`, and
//! `token issue|revoke`.
//!
//! Least privilege: `--from-plan FILE` takes the permissions of a saved
//! configuration plan (`brutor diff --save-plan`), exactly its
//! `required_permissions` and never more, refusing a plan that is not one,
//! whose resources name a permission its list does not, that belongs to
//! another tenant, or that needs a permission no service account may hold.
//! `--dry-run` shows the proposal without creating anything.
//!
//! A new token is shown once, as `brutor keys` shows a new key: to a
//! terminal, or as the member `token` of an explicit `--output` document.

use std::collections::BTreeSet;

use brutor_api::control_plane::{operations as ops, types};
use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::{Map, Value};

use super::files::{members, read_json, to_value};
use super::keys::confirm;
use super::paging::{self, Page};
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::output::kinds::{Kind, KindEntry, List, ListItem};
use crate::output::table::{Table, cell};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context, OutputVariant};

/// The member a new token's secret is shown as (the server's name for it).
pub const TOKEN_FIELD: &str = "token";

/// The `apiVersion` of a saved configuration plan.
pub const PLAN_API_VERSION: &str = "ai.brutor/config-plan/v1";

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<List<ServiceAccountItem>>(
            "A page of service accounts, with the permissions no service account may hold (`brutor service-accounts list`)",
        ),
        KindEntry::cli::<ServiceAccount>(
            "A service account and its tokens (never their secrets), and the plan its permissions came from (`brutor service-accounts show|create|update`)",
        ),
        KindEntry::cli::<ServiceAccountProposal>(
            "The least-privilege permissions a saved configuration plan needs, proposed for a service account or token (`--from-plan FILE --dry-run`)",
        ),
        KindEntry::cli::<ServiceAccountDeleted>(
            "A deleted service account (`brutor service-accounts delete`)",
        ),
        KindEntry::cli::<ServiceAccountToken>(
            "A new service-account token: its secret shown once as `token` (`brutor service-accounts token issue`)",
        ),
        KindEntry::cli::<ServiceAccountTokenRevoked>(
            "A revoked service-account token (`brutor service-accounts token revoke`)",
        ),
    ]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "service-accounts",
            "Service accounts for CI and automation: least-privilege permissions (from a saved plan), tokens shown once",
            command,
            run,
        )
        .with_output_variants(&[
            OutputVariant {
                path: "create",
                kind: "ServiceAccountProposal",
                when: "With --dry-run and --from-plan",
            },
            OutputVariant {
                path: "update",
                kind: "ServiceAccountProposal",
                when: "With --dry-run and --from-plan",
            },
            OutputVariant {
                path: "token issue",
                kind: "ServiceAccountProposal",
                when: "With --dry-run and --from-plan",
            },
        ])
        .with_outputs(&[
            CommandOutput {
                path: "list",
                kind: "ServiceAccountList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "show",
                kind: "ServiceAccount",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "create",
                kind: "ServiceAccount",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "update",
                kind: "ServiceAccount",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "delete",
                kind: "ServiceAccountDeleted",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "token issue",
                kind: "ServiceAccountToken",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "token revoke",
                kind: "ServiceAccountTokenRevoked",
                exit_codes: Exit::SERVER,
            },
        ]),
    ]
}

fn account_arg() -> Arg {
    Arg::new("account")
        .value_name("ACCOUNT")
        .required(true)
        .help("The service account: its id or its exact name")
}

fn permission_args(c: clap::Command, required: bool) -> clap::Command {
    c.arg(
        Arg::new("permission")
            .long("permission")
            .value_name("PERMISSION")
            .action(ArgAction::Append)
            .required(required)
            .conflicts_with("from-plan")
            .help("A permission (repeatable): the whole set"),
    )
    .arg(
        Arg::new("from-plan")
            .long("from-plan")
            .value_name("PLAN")
            .help("Exactly the permissions a saved plan needs (`brutor diff --save-plan PLAN`), and no more"),
    )
    .arg(
        Arg::new("dry-run")
            .long("dry-run")
            .action(ArgAction::SetTrue)
            .requires("from-plan")
            .help("With --from-plan: show the proposed permissions, change nothing"),
    )
}

fn command() -> clap::Command {
    let create = clap::Command::new("create")
        .about("Create a service account with exactly the permissions given, or those a saved plan needs")
        .arg(Arg::new("name").value_name("NAME").required(true).help("Its name"))
        .arg(Arg::new("description").long("description").value_name("TEXT").help("What it is for"))
        .group(clap::ArgGroup::new("grant").args(["permission", "from-plan"]).required(true));
    let update = clap::Command::new("update")
        .about("Change a service account: its permissions (the whole set), description, or whether it may sign in")
        .arg(account_arg())
        .arg(Arg::new("description").long("description").value_name("TEXT").help("What it is for"))
        .arg(Arg::new("disable").long("disable").action(ArgAction::SetTrue).conflicts_with("enable").help("Its tokens stop working until enabled"))
        .arg(Arg::new("enable").long("enable").action(ArgAction::SetTrue).help("Its tokens work again"));
    let issue = clap::Command::new("issue")
        .about("Issue a token (`bsa_…`), shown once (a terminal, or `--output json` to a pipe); optionally narrower than its account")
        .arg(account_arg())
        .arg(Arg::new("name").long("name").value_name("NAME").required(true).help("The token's name (where it is used: `github-release`)"))
        .arg(Arg::new("expires-in-days").long("expires-in-days").value_name("DAYS").value_parser(clap::value_parser!(i64).range(1..)).help("Days until it expires (default and ceiling: the server's)"));
    clap::Command::new("service-accounts")
        .subcommand_required(true)
        .subcommand(paging::args(
            clap::Command::new("list").about("The service accounts: name, whether active, permissions, last use"),
        ))
        .subcommand(clap::Command::new("show").about("A service account and its tokens (never their secrets)").arg(account_arg()))
        .subcommand(permission_args(create, false))
        .subcommand(permission_args(update, false))
        .subcommand(
            clap::Command::new("delete")
                .about("Delete a service account and its tokens (asks for confirmation; `--yes` when not at a terminal)")
                .arg(account_arg())
                .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue).help("Do not ask")),
        )
        .subcommand(
            clap::Command::new("token")
                .about("A service account's tokens")
                .subcommand_required(true)
                .subcommand(permission_args(issue, false))
                .subcommand(
                    clap::Command::new("revoke")
                        .about("Revoke a token (asks for confirmation; `--yes` when not at a terminal)")
                        .arg(account_arg())
                        .arg(Arg::new("token_id").value_name("TOKEN").required(true).help("The token's id (`brutor service-accounts show`)"))
                        .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue).help("Do not ask")),
                ),
        )
}

fn run(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    match m.subcommand() {
        Some(("list", m)) => list(m, ctx),
        Some(("show", m)) => show(m, ctx),
        Some(("create", m)) => create(m, ctx),
        Some(("update", m)) => update(m, ctx),
        Some(("delete", m)) => delete(m, ctx),
        Some(("token", t)) => match t.subcommand() {
            Some(("issue", m)) => issue(m, ctx),
            Some(("revoke", m)) => revoke(m, ctx),
            _ => Err(CliError::usage("brutor service-accounts token issue | revoke").into()),
        },
        _ => Err(CliError::usage("brutor service-accounts: name a command (`--help`)").into()),
    }
}

fn arg<'a>(m: &'a ArgMatches, name: &str) -> Option<&'a str> {
    m.get_one::<String>(name).map(String::as_str)
}

// ------------------------------------------------------------------ the plan

/// The permissions a saved plan needs, and where they came from.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct PlanSource {
    /// The plan file.
    pub path: String,
    /// The plan's stack.
    pub stack: String,
    /// The plan's tenant.
    pub tenant_id: String,
    /// The plan's digest (`plan_digest`).
    pub plan_digest: String,
    /// When the server made it.
    pub generated_at: String,
    /// What each permission is for: the reads the plan made, and each
    /// resource's write (`KIND NAME: ACTION`).
    pub reasons: Map<String, Value>,
}

/// `required_permissions` of the plan at `path`: exactly that set, after the
/// checks that it is a plan and agrees with itself. The plan's signature is
/// the server's to check (an apply of a tampered plan is refused); what the
/// CLI proposes is never more than the plan's own list.
pub fn plan_permissions(path: &str) -> Result<(BTreeSet<String>, PlanSource), CliError> {
    let plan = read_json(path)?;
    plan_permissions_of(&plan, path)
}

fn bad_plan(path: &str, why: impl Into<String>) -> CliError {
    CliError::new(CliCode::InvalidFile, format!("{path}: {}", why.into()))
        .with_detail("path", path.to_owned())
        .with_hint("save one with `brutor diff -f DOCS --save-plan PLAN`")
}

/// [`plan_permissions`] of a plan already read.
pub fn plan_permissions_of(
    plan: &Value,
    path: &str,
) -> Result<(BTreeSet<String>, PlanSource), CliError> {
    let text = |name: &str| -> Result<String, CliError> {
        plan.get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| bad_plan(path, format!("not a saved plan: `{name}` is missing")))
    };
    if plan.get("api_version").and_then(Value::as_str) != Some(PLAN_API_VERSION)
        || plan.get("kind").and_then(Value::as_str) != Some("Plan")
    {
        return Err(bad_plan(
            path,
            format!("not a saved plan (`api_version: {PLAN_API_VERSION}`, `kind: Plan`)"),
        ));
    }
    let listed = plan
        .get("required_permissions")
        .and_then(Value::as_array)
        .ok_or_else(|| bad_plan(path, "the plan has no `required_permissions` list"))?;
    let mut required = BTreeSet::new();
    for p in listed {
        let p = p
            .as_str()
            .filter(|p| valid_permission(p))
            .ok_or_else(|| bad_plan(path, format!("{p} is not a permission")))?;
        required.insert(p.to_owned());
    }
    if required.is_empty() {
        return Err(bad_plan(
            path,
            "the plan needs no permission: there is nothing to grant",
        ));
    }
    let mut reasons: Map<String, Value> = Map::new();
    let empty = Vec::new();
    for r in plan
        .get("resources")
        .and_then(Value::as_array)
        .unwrap_or(&empty)
    {
        let Some(p) = r.get("required_permission").and_then(Value::as_str) else {
            continue;
        };
        if !required.contains(p) {
            return Err(bad_plan(
                path,
                format!(
                    "a resource needs {p:?}, which the plan's `required_permissions` does not list: the plan does not agree with itself"
                ),
            ));
        }
        let why = format!(
            "{} {}: {}",
            r.get("kind").and_then(Value::as_str).unwrap_or("?"),
            r.get("name").and_then(Value::as_str).unwrap_or("?"),
            r.get("action").and_then(Value::as_str).unwrap_or("?"),
        );
        if let Value::Array(list) = reasons
            .entry(p.to_owned())
            .or_insert_with(|| Value::Array(Vec::new()))
        {
            list.push(Value::String(why));
        }
    }
    for p in &required {
        reasons.entry(p.clone()).or_insert_with(|| {
            Value::Array(vec![Value::String(
                "read: the plan reads the live configuration".to_owned(),
            )])
        });
    }
    // The permissions' order, not the resources'.
    let reasons: Map<String, Value> = required
        .iter()
        .filter_map(|p| reasons.get(p).map(|v| (p.clone(), v.clone())))
        .collect();
    Ok((
        required,
        PlanSource {
            path: path.to_owned(),
            stack: text("stack")?,
            tenant_id: text("tenant_id")?,
            plan_digest: text("plan_digest")?,
            generated_at: text("generated_at")?,
            reasons,
        },
    ))
}

/// `resource:action` or deeper (`ai_system:read`, `admin:audit:read`).
pub fn valid_permission(p: &str) -> bool {
    let mut parts = p.split(':');
    let ok = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    p.len() <= 128 && parts.clone().count() >= 2 && parts.all(ok)
}

/// Permissions to grant, and the plan they came from.
type Grant = (Vec<String>, Option<PlanSource>);

/// The permissions the flags grant: `--permission` as given, or the plan's,
/// checked against the server's list of permissions no service account may
/// hold and the session's tenant.
fn granted(m: &ArgMatches, ctx: &Context<'_>) -> Result<Option<Grant>, CliError> {
    if let Some(path) = arg(m, "from-plan") {
        let (perms, source) = plan_permissions(path)?;
        let client = ctx.session.admin()?;
        let session = ctx.session.run(client.get_session())?;
        if let Some(t) = session.tenant_id.as_deref()
            && t != source.tenant_id
        {
            return Err(CliError::new(
                CliCode::Conflict,
                format!(
                    "{path} is a plan of the tenant {:?}, and this session acts on {t:?}",
                    source.tenant_id
                ),
            )
            .with_detail("plan_tenant", source.tenant_id.clone())
            .with_detail("tenant", t.to_owned()));
        }
        refuse_not_grantable(ctx, &perms)?;
        return Ok(Some((perms.into_iter().collect(), Some(source))));
    }
    let Some(given) = m.get_many::<String>("permission") else {
        return Ok(None);
    };
    let set: BTreeSet<String> = given.cloned().collect();
    if let Some(bad) = set.iter().find(|p| !valid_permission(p)) {
        return Err(CliError::usage(format!(
            "--permission {bad:?} is not a permission (`resource:action`)"
        )));
    }
    Ok(Some((set.into_iter().collect(), None)))
}

/// A plan that needs a permission no service account may hold is refused
/// here, by name, before anything is created.
fn refuse_not_grantable(ctx: &Context<'_>, perms: &BTreeSet<String>) -> Result<(), CliError> {
    let client = ctx.session.admin()?;
    let page = ctx.session.run(
        client.get_service_accounts(&types::GetServiceAccountsQuery {
            limit: Some(1),
            offset: Some(0),
        }),
    )?;
    let refused: Vec<String> = page
        .not_grantable
        .iter()
        .filter(|p| perms.contains(*p))
        .cloned()
        .collect();
    if refused.is_empty() {
        return Ok(());
    }
    Err(CliError::new(
        CliCode::PermissionDenied,
        format!(
            "the plan needs {}, which no service account may hold: apply this plan as a person",
            refused.join(", ")
        ),
    )
    .with_detail("not_grantable", Value::from(refused)))
}

// ------------------------------------------------------------------ resolve

/// The id of the account `given` names: an id, else an exact name.
fn account_id(ctx: &Context<'_>, given: &str) -> Result<String, CliError> {
    let all = all_accounts(ctx)?;
    if all.iter().any(|a| a.id == given) {
        return Ok(given.to_owned());
    }
    let named: Vec<&types::ServiceAccountInfo> = all.iter().filter(|a| a.name == given).collect();
    match named.as_slice() {
        [one] => Ok(one.id.clone()),
        [] => Err(CliError::new(
            CliCode::NotFound,
            format!("no service account has the id or name {given:?}"),
        )
        .with_hint("`brutor service-accounts list`")),
        many => Err(CliError::usage(format!(
            "{} service accounts are named {given:?}: pass the id",
            many.len()
        ))),
    }
}

fn all_accounts(ctx: &Context<'_>) -> Result<Vec<types::ServiceAccountInfo>, CliError> {
    let client = ctx.session.admin()?;
    let mut out = Vec::new();
    let mut offset = 0;
    let limit = match ops::GET_SERVICE_ACCOUNTS.pagination {
        Some(brutor_api::Pagination::Offset { limit_max, .. }) => {
            i64::try_from(limit_max).unwrap_or(100)
        }
        _ => 100,
    };
    loop {
        let page = ctx.session.run(client.get_service_accounts(
            &types::GetServiceAccountsQuery {
                limit: Some(limit),
                offset: Some(offset),
            },
        ))?;
        let got = i64::try_from(page.service_accounts.len()).unwrap_or(i64::MAX);
        out.extend(page.service_accounts);
        offset = page.offset.saturating_add(got);
        if got == 0 || offset >= page.total {
            return Ok(out);
        }
    }
}

// ------------------------------------------------------------------ list, show

/// A service account in a list, as the server sent it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ServiceAccountItem {
    /// The account's members, as the server sent them (`ServiceAccountInfo`).
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl ListItem for ServiceAccountItem {
    const LIST_KIND: &'static str = "ServiceAccountList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("ACCOUNT", "id"),
        ("NAME", "name"),
        ("ACTIVE", "is_active"),
        ("PERMISSIONS", "permissions"),
        ("LAST USED", "last_used_at"),
    ];
}

fn list(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let client = ctx.session.admin()?;
    let session = ctx.session;
    let list: List<ServiceAccountItem> = paging::collect(
        m,
        |offset, limit| {
            let page = session.run(client.get_service_accounts(
                &types::GetServiceAccountsQuery {
                    limit: Some(limit),
                    offset: Some(offset),
                },
            ))?;
            Ok(Page {
                items: page
                    .service_accounts
                    .iter()
                    .map(|a| {
                        Ok(ServiceAccountItem {
                            members: members(to_value(a)?, "service account")?,
                        })
                    })
                    .collect::<Result<_, CliError>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_SERVICE_ACCOUNTS,
    )?;
    ctx.emit(&list)
}

/// A service account and, from `show`, its tokens, as the server sent them.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ServiceAccount {
    /// Derived: with `--from-plan`, the plan the permissions came from; else null.
    pub from_plan: Option<PlanSource>,
    /// The account's members, as the server sent them (`ServiceAccountInfo`), and from `show`
    /// `tokens`: every page of the account's tokens (`TokenInfo`, never a secret), newest first.
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl Kind for ServiceAccount {
    const KIND: &'static str = "ServiceAccount";
    fn table(doc: &Value, t: &mut Table) {
        t.field("account", cell(&doc["id"]));
        t.field("name", cell(&doc["name"]));
        t.field("active", cell(&doc["is_active"]));
        t.field("permissions", cell(&doc["permissions"]));
        if doc["from_plan"].is_object() {
            t.field("from plan", cell(&doc["from_plan"]["path"]));
            t.field("stack", cell(&doc["from_plan"]["stack"]));
        }
        for tok in doc["tokens"].as_array().into_iter().flatten() {
            t.field(
                "token",
                format!(
                    "{} {} ({}, expires {})",
                    cell(&tok["id"]),
                    cell(&tok["name"]),
                    cell(&tok["state"]),
                    cell(&tok["expires_at"])
                ),
            );
        }
    }
}

fn detail(
    answer: &types::ServiceAccountInfo,
    from_plan: Option<PlanSource>,
) -> Result<ServiceAccount, CliError> {
    Ok(ServiceAccount {
        from_plan,
        members: members(to_value(answer)?, "service account")?,
    })
}

fn show(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = account_id(ctx, arg(m, "account").unwrap_or_default())?;
    let client = ctx.session.admin()?;
    let answer = ctx
        .session
        .run(client.get_service_accounts_account_id(&id))?;
    let mut shown = detail(&answer, None)?;
    // The account's tokens are their own paged list on the server.
    let session = ctx.session;
    let tokens = paging::whole_document(
        |offset, limit| {
            let page = session.run(client.get_service_accounts_account_id_tokens(
                &id,
                &types::GetServiceAccountsAccountIdTokensQuery {
                    limit: Some(limit),
                    offset: Some(offset),
                },
            ))?;
            members(to_value(&page)?, "token page")
        },
        "tokens",
        &ops::GET_SERVICE_ACCOUNTS_ACCOUNT_ID_TOKENS,
    )?;
    shown.members.insert(
        "tokens".to_owned(),
        tokens
            .get("tokens")
            .cloned()
            .unwrap_or(Value::Array(Vec::new())),
    );
    ctx.emit(&shown)
}

// ------------------------------------------------------------------ create, update

/// The permissions a plan needs, proposed and not granted (`--dry-run`).
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ServiceAccountProposal {
    /// What would be created or changed: `service account NAME`, or `token NAME of ACCOUNT`.
    pub subject: String,
    /// Exactly the plan's `required_permissions`.
    pub permissions: Vec<String>,
    /// The plan.
    pub from_plan: PlanSource,
}

impl Kind for ServiceAccountProposal {
    const KIND: &'static str = "ServiceAccountProposal";
    fn table(doc: &Value, t: &mut Table) {
        t.field("would grant", cell(&doc["subject"]));
        t.field("plan", cell(&doc["from_plan"]["path"]));
        t.field("stack", cell(&doc["from_plan"]["stack"]));
        if let Some(reasons) = doc["from_plan"]["reasons"].as_object() {
            for (p, why) in reasons {
                t.field(p, cell(why));
            }
        }
    }
}

fn create(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let name = arg(m, "name").unwrap_or_default().to_owned();
    let (permissions, source) =
        granted(m, ctx)?.ok_or_else(|| CliError::usage("pass --permission or --from-plan"))?;
    if m.get_flag("dry-run") {
        return propose(ctx, format!("service account {name}"), permissions, source);
    }
    let client = ctx.session.admin()?;
    let answer = ctx
        .session
        .run(client.post_service_accounts(&types::CreateServiceAccount {
            name,
            description: arg(m, "description").map(str::to_owned),
            permissions,
        }))?;
    ctx.emit(&detail(&answer, source)?)
}

fn propose(
    ctx: &mut Context<'_>,
    subject: String,
    permissions: Vec<String>,
    source: Option<PlanSource>,
) -> Result<(), CommandError> {
    let from_plan = source.ok_or_else(|| CliError::usage("--dry-run needs --from-plan"))?;
    ctx.emit(&ServiceAccountProposal {
        subject,
        permissions,
        from_plan,
    })
}

fn update(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let given = arg(m, "account").unwrap_or_default();
    let grant = granted(m, ctx)?;
    if m.get_flag("dry-run") {
        let (permissions, source) = grant.unwrap_or_default();
        return propose(ctx, format!("service account {given}"), permissions, source);
    }
    let id = account_id(ctx, given)?;
    let is_active = if m.get_flag("disable") {
        Some(false)
    } else if m.get_flag("enable") {
        Some(true)
    } else {
        None
    };
    let description = arg(m, "description").map(str::to_owned);
    if grant.is_none() && is_active.is_none() && description.is_none() {
        return Err(CliError::usage(
            "nothing to change: pass --permission, --from-plan, --description, --enable or --disable",
        )
        .into());
    }
    let (permissions, source) = match grant {
        Some((p, s)) => (Some(p), s),
        None => (None, None),
    };
    let client = ctx.session.admin()?;
    let answer = ctx.session.run(client.patch_service_accounts_account_id(
        &id,
        &types::UpdateServiceAccount {
            description,
            is_active,
            permissions,
        },
    ))?;
    ctx.emit(&detail(&answer, source)?)
}

// ------------------------------------------------------------------ delete

/// A deleted service account.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ServiceAccountDeleted {
    /// The account's id.
    pub id: String,
    /// Always true: it and its tokens are gone.
    pub deleted: bool,
}

impl Kind for ServiceAccountDeleted {
    const KIND: &'static str = "ServiceAccountDeleted";
    fn table(doc: &Value, t: &mut Table) {
        t.field("deleted", cell(&doc["id"]));
    }
}

fn delete(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = account_id(ctx, arg(m, "account").unwrap_or_default())?;
    confirm(
        m,
        ctx,
        &format!("delete the service account {id} and its tokens"),
    )?;
    let client = ctx.session.admin()?;
    ctx.session
        .run(client.delete_service_accounts_account_id(&id))?;
    ctx.emit(&ServiceAccountDeleted { id, deleted: true })
}

// ------------------------------------------------------------------ tokens

/// A new token: the server's answer without its secret, which the CLI
/// writes once as `token`.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ServiceAccountToken {
    /// The token (`bsa_…`), shown once: present only on the one document
    /// written to a terminal or to an explicit `--output`. It cannot be read again.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(extend("writeOnly" = true))]
    pub token: Option<String>,
    /// Derived: with `--from-plan`, the plan its permissions came from; else null.
    pub from_plan: Option<PlanSource>,
    /// The token's other members, as the server sent them (`IssuedToken`).
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl Kind for ServiceAccountToken {
    const KIND: &'static str = "ServiceAccountToken";
    fn table(doc: &Value, t: &mut Table) {
        t.field("token id", cell(&doc["id"]));
        t.field("name", cell(&doc["name"]));
        t.field("account", cell(&doc["service_account_id"]));
        t.field("prefix", cell(&doc["token_prefix"]));
        t.field("permissions", cell(&doc["permissions"]));
        t.field("expires", cell(&doc["expires_at"]));
    }
}

fn issue(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let given = arg(m, "account").unwrap_or_default();
    let name = arg(m, "name").unwrap_or_default().to_owned();
    let grant = granted(m, ctx)?;
    if m.get_flag("dry-run") {
        let (permissions, source) = grant.unwrap_or_default();
        return propose(ctx, format!("token {name} of {given}"), permissions, source);
    }
    // Where the secret goes is decided before it exists.
    ctx.secret_destination("service-account token")?;
    let id = account_id(ctx, given)?;
    let (permissions, source) = match grant {
        Some((p, s)) => (Some(p), s),
        None => (None, None),
    };
    let client = ctx.session.admin()?;
    let issued = ctx
        .session
        .run(client.post_service_accounts_account_id_tokens(
            &id,
            &types::IssueToken {
                name,
                expires_in_days: m.get_one::<i64>("expires-in-days").copied(),
                permissions,
            },
        ))?;
    let secret = zeroize::Zeroizing::new(issued.token.clone());
    if secret.is_empty() {
        return Err(CliError::new(
            CliCode::InvalidResponse,
            "the server's answer has no token (it exists: revoke it with `brutor service-accounts token revoke`)",
        )
        .into());
    }
    ctx.output.redactor.register(&secret);
    let mut members = members(to_value(&issued)?, "token")?;
    members.remove(TOKEN_FIELD);
    ctx.emit_secret(
        &ServiceAccountToken {
            token: None,
            from_plan: source,
            members,
        },
        TOKEN_FIELD,
        &secret,
    )
}

/// A revoked token, as the server sent it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ServiceAccountTokenRevoked {
    /// The token's members, as the server sent them (`TokenInfo`, never the secret).
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl Kind for ServiceAccountTokenRevoked {
    const KIND: &'static str = "ServiceAccountTokenRevoked";
    fn table(doc: &Value, t: &mut Table) {
        t.field("revoked", cell(&doc["id"]));
        t.field("name", cell(&doc["name"]));
        t.field("state", cell(&doc["state"]));
        t.field("at", cell(&doc["revoked_at"]));
    }
}

fn revoke(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let id = account_id(ctx, arg(m, "account").unwrap_or_default())?;
    let token = arg(m, "token_id").unwrap_or_default();
    confirm(
        m,
        ctx,
        &format!("revoke the token {token} of the service account {id}"),
    )?;
    let client = ctx.session.admin()?;
    let answer = ctx
        .session
        .run(client.delete_service_accounts_account_id_tokens_token_id(&id, token))?;
    ctx.emit(&ServiceAccountTokenRevoked {
        members: members(to_value(&answer)?, "token")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn plan(required: &[&str], resources: Value) -> Value {
        json!({"api_version": PLAN_API_VERSION, "kind": "Plan", "tenant_id": "default", "stack": "prod",
               "prune": false, "adopt": false, "generated_at": "2026-11-26T10:00:00Z",
               "expires_at": "2026-11-26T11:00:00Z", "plan_digest": "sha256:abc", "signature": "s",
               "resources": resources, "required_permissions": required, "missing_permissions": []})
    }

    #[test]
    fn exactly_the_plans_permissions() {
        let p = plan(
            &[
                "guardrail:read",
                "guardrail:create",
                "llm:read",
                "llm:update",
            ],
            json!([
                {"kind": "Guardrail", "name": "pii", "action": "create", "required_permission": "guardrail:create"},
                {"kind": "Model", "name": "gpt", "action": "update", "required_permission": "llm:update"},
                {"kind": "Model", "name": "same", "action": "noop", "required_permission": null}
            ]),
        );
        let Ok((perms, source)) = plan_permissions_of(&p, "plan.json") else {
            panic!("plan")
        };
        assert_eq!(
            perms.into_iter().collect::<Vec<_>>(),
            [
                "guardrail:create",
                "guardrail:read",
                "llm:read",
                "llm:update"
            ]
        );
        assert_eq!(
            source.reasons["guardrail:create"],
            json!(["Guardrail pii: create"])
        );
        assert_eq!(source.stack, "prod");
    }

    #[test]
    fn never_more_than_the_list_even_when_a_resource_asks() {
        let p = plan(
            &["guardrail:read"],
            json!([{"kind": "Guardrail", "name": "pii", "action": "delete", "required_permission": "guardrail:delete"}]),
        );
        let e = plan_permissions_of(&p, "plan.json")
            .err()
            .map(|e| e.message.clone());
        assert!(e.is_some_and(|m| m.contains("does not agree")));
    }

    #[test]
    fn what_is_not_a_plan_is_refused() {
        for bad in [
            json!({"kind": "Plan", "required_permissions": ["a:b"]}),
            json!({"api_version": PLAN_API_VERSION, "kind": "ApplyResult", "required_permissions": ["a:b"]}),
            plan(&[], json!([])),
            plan(&["system:admin; drop"], json!([])),
            plan(&["*"], json!([])),
            json!({"api_version": PLAN_API_VERSION, "kind": "Plan", "required_permissions": "a:b"}),
        ] {
            assert!(plan_permissions_of(&bad, "p.json").is_err(), "{bad}");
        }
    }

    #[test]
    fn permission_grammar() {
        for ok in ["llm:read", "admin:audit:read", "ai_system_contract:approve"] {
            assert!(valid_permission(ok), "{ok}");
        }
        for bad in [
            "",
            "llm",
            ":read",
            "llm:",
            "LLM:read",
            "llm:*",
            "a b:c",
            "llm::read",
        ] {
            assert!(!valid_permission(bad), "{bad}");
        }
    }
}
