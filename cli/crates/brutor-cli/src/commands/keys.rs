// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor keys`: a resource group's runtime API keys (`sk_brutor_api_…`):
//! `list`, `create`, `rotate`, `disable`, `enable`, `revoke`.
//!
//! A new key's secret leaves the server once, in the answer to `create` or
//! `rotate`, and the CLI shows it once: to a terminal, or as the member
//! `key_value` of a document whose `--output` was named on the command line
//! (a pipe into a secret store). Anywhere else (a table to a pipe, or only
//! `BRUTOR_OUTPUT` set) the command is refused before the key is minted.
//! The secret is registered with the redactor first, so no note, `--verbose`
//! line or error document can carry it. `create --for-me` keeps the key as
//! the profile's runtime key in the OS keychain and never prints it.

use brutor_api::control_plane::{operations as ops, types};
use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::{Map, Value};

use super::files::{members, period_hours, to_value};
use super::paging::{self, Page};
use crate::credentials::{CredentialKind, Secret};
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::output::kinds::{Kind, KindEntry, List, ListItem};
use crate::output::table::{Table, cell};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context};

/// The member a new key's secret is shown as (the server's name for it).
pub const SECRET_FIELD: &str = "key_value";

/// The members of the server's answer that repeat the secret under other
/// names; the CLI's document carries it once, as [`SECRET_FIELD`].
const SECRET_ALIASES: &[&str] = &["key_value", "full_key", "key"];

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<List<KeyItem>>(
            "A page of a resource group's API keys, never their secrets (`brutor keys list`)",
        ),
        KindEntry::cli::<ApiKeyCreated>(
            "A new API key: its secret shown once as `key_value`, or kept in the keychain with `--for-me` (`brutor keys create`, `brutor keys rotate`)",
        ),
        KindEntry::cli::<ApiKeyChange>(
            "A key disabled, enabled or revoked (`brutor keys disable|enable|revoke`)",
        ),
    ]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "keys",
            "Runtime API keys of a resource group: list, create (shown once), rotate, disable, enable, revoke",
            command,
            run,
        )
        .with_outputs(&[
            CommandOutput {
                path: "list",
                kind: "ApiKeyList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "create",
                kind: "ApiKeyCreated",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "rotate",
                kind: "ApiKeyCreated",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "disable",
                kind: "ApiKeyChange",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "enable",
                kind: "ApiKeyChange",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "revoke",
                kind: "ApiKeyChange",
                exit_codes: Exit::SERVER,
            },
        ]),
    ]
}

fn group_arg() -> Arg {
    Arg::new("group")
        .long("group")
        .value_name("GROUP")
        .required(true)
        .help("The resource group: its id or its exact name")
}

fn key_arg() -> Arg {
    Arg::new("key_id")
        .value_name("KEY")
        .required(true)
        .help("The key's id (`brutor keys list --group G`)")
}

fn expiry_args(c: clap::Command) -> clap::Command {
    c.arg(
        Arg::new("expires-at")
            .long("expires-at")
            .value_name("TIME")
            .help("When the key stops working (ISO 8601, `2027-01-31T00:00:00Z`)"),
    )
    .arg(
        Arg::new("expires-in")
            .long("expires-in")
            .value_name("PERIOD")
            .conflicts_with("expires-at")
            .value_parser(period_hours)
            .help("The key stops working after PERIOD (`720h`, `30d`)"),
    )
}

fn command() -> clap::Command {
    clap::Command::new("keys")
        .subcommand_required(true)
        .subcommand(paging::args(
            clap::Command::new("list")
                .about("A resource group's API keys, newest first: id, name, prefix, state (never a secret)")
                .arg(group_arg()),
        ))
        .subcommand(expiry_args(
            clap::Command::new("create")
                .about("Create an API key; its secret is shown once (a terminal, or `--output json` to a pipe), or kept in the keychain with --for-me")
                .arg(group_arg())
                .arg(Arg::new("name").long("name").value_name("NAME").required_unless_present("for-me").help("The key's name (default with --for-me: `brutor-cli on HOST (PROFILE)`)"))
                .arg(Arg::new("description").long("description").value_name("TEXT").help("What the key is for"))
                .arg(Arg::new("allowed-cidr").long("allowed-cidr").value_name("CIDR").action(ArgAction::Append).help("A network the key may be used from (repeatable; `10.1.2.0/24`)"))
                .arg(Arg::new("agent").long("agent").value_name("AGENT").help("Bind the key to an agent identity (calls are attributed to it)"))
                .arg(Arg::new("disabled").long("disabled").action(ArgAction::SetTrue).help("Create it disabled (`brutor keys enable` later)"))
                .arg(Arg::new("for-me").long("for-me").action(ArgAction::SetTrue).conflicts_with("disabled").help("Keep the key as this profile's runtime key in the OS keychain; it is never printed")),
        ))
        .subcommand(expiry_args(
            clap::Command::new("rotate")
                .about("Issue a successor key (shown once, as `create` shows it); the old one keeps working for the overlap, then stops")
                .arg(key_arg())
                .arg(Arg::new("overlap-hours").long("overlap-hours").value_name("HOURS").value_parser(clap::value_parser!(i64).range(0..)).help("How long the old key keeps working (default: the server's)")),
        ))
        .subcommand(clap::Command::new("disable").about("Disable a key (it is refused until enabled)").arg(key_arg()))
        .subcommand(clap::Command::new("enable").about("Enable a disabled key").arg(key_arg()))
        .subcommand(
            clap::Command::new("revoke")
                .about("Revoke a key for good (asks for confirmation; `--yes` when not at a terminal)")
                .arg(key_arg())
                .arg(Arg::new("reason").long("reason").value_name("TEXT").help("Why, recorded with the revocation"))
                .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue).help("Do not ask")),
        )
}

fn run(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    match m.subcommand() {
        Some(("list", m)) => list(m, ctx),
        Some(("create", m)) => create(m, ctx),
        Some(("rotate", m)) => rotate(m, ctx),
        Some(("disable", m)) => change(m, ctx, Change::Disable),
        Some(("enable", m)) => change(m, ctx, Change::Enable),
        Some(("revoke", m)) => change(m, ctx, Change::Revoke),
        _ => Err(CliError::usage("brutor keys: name a command (`--help`)").into()),
    }
}

fn arg<'a>(m: &'a ArgMatches, name: &str) -> Option<&'a str> {
    m.get_one::<String>(name).map(String::as_str)
}

fn key_id(m: &ArgMatches) -> Result<&str, CliError> {
    arg(m, "key_id").ok_or_else(|| CliError::usage("missing <KEY>"))
}

/// The expiry the flags give, as the server takes it (ISO 8601): `--expires-at`
/// as written (the server checks it), `--expires-in` from now.
fn expiry(m: &ArgMatches) -> Result<Option<String>, CliError> {
    if let Some(hours) = m.get_one::<u32>("expires-in") {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| CliError::unexpected("the clock is before 1970"))?
            .as_secs();
        return Ok(Some(rfc3339(now + u64::from(*hours) * 3600)));
    }
    Ok(arg(m, "expires-at").map(str::to_owned))
}

/// `secs` after the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ` (the proleptic
/// Gregorian calendar, UTC).
pub fn rfc3339(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Days to a civil date (H. Hinnant's algorithm), from 0000-03-01.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

// ------------------------------------------------------------------ groups

/// The group `--group` names: an exact name among the groups the server
/// finds for it, else the text as the group's id (the key operations then
/// answer 404 for an id that is not one).
pub fn resolve_group(ctx: &Context<'_>, given: &str) -> Result<(String, Option<String>), CliError> {
    let client = ctx.session.admin()?;
    let found: List<GroupItem> = paging::collect_all(
        |offset, limit| {
            let page =
                ctx.session
                    .run(client.get_resource_groups(&types::GetResourceGroupsQuery {
                        q: Some(given.to_owned()),
                        limit: Some(limit),
                        offset: Some(offset),
                        ..Default::default()
                    }))?;
            Ok(Page {
                items: page
                    .groups
                    .iter()
                    .map(|g| GroupItem {
                        id: g.id.clone(),
                        name: g.name.clone(),
                    })
                    .collect(),
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_RESOURCE_GROUPS,
    )?;
    if let Some(g) = found.items.iter().find(|g| g.id == given) {
        return Ok((g.id.clone(), Some(g.name.clone())));
    }
    let named: Vec<&GroupItem> = found.items.iter().filter(|g| g.name == given).collect();
    match named.as_slice() {
        [] => Ok((given.to_owned(), None)),
        [one] => Ok((one.id.clone(), Some(one.name.clone()))),
        many => Err(CliError::usage(format!(
            "{} resource groups are named {given:?}: pass the id",
            many.len()
        ))
        .with_detail(
            "ids",
            Value::from(many.iter().map(|g| g.id.clone()).collect::<Vec<_>>()),
        )),
    }
}

/// A resource group found by name (internal).
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct GroupItem {
    id: String,
    name: String,
}

impl ListItem for GroupItem {
    const LIST_KIND: &'static str = "ResourceGroupList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[("GROUP", "id"), ("NAME", "name")];
}

// ------------------------------------------------------------------ list

/// An API key in a list, as the server sent it (never its secret), and its state.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct KeyItem {
    /// Derived: `active`, `disabled`, `revoked` or `expired` (from `revoked`,
    /// `is_expired` and `enabled`, in that order).
    pub state: String,
    /// The key's members, as the server sent them (`APIKeySummary`).
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl ListItem for KeyItem {
    const LIST_KIND: &'static str = "ApiKeyList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("KEY", "id"),
        ("NAME", "name"),
        ("PREFIX", "key_prefix"),
        ("STATE", "state"),
        ("EXPIRES", "expires_at"),
        ("LAST USED", "last_used_at"),
    ];
}

/// A key's state, from the server's flags.
pub fn key_state(k: &types::ApiKeySummary) -> &'static str {
    if k.revoked {
        "revoked"
    } else if k.is_expired {
        "expired"
    } else if !k.enabled {
        "disabled"
    } else {
        "active"
    }
}

fn list(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let given = arg(m, "group").ok_or_else(|| CliError::usage("missing --group"))?;
    let (group_id, _) = resolve_group(ctx, given)?;
    let client = ctx.session.admin()?;
    let session = ctx.session;
    let list: List<KeyItem> = paging::collect(
        m,
        |offset, limit| {
            let page = session.run(client.get_resource_groups_group_id_api_keys(
                &group_id,
                &types::GetResourceGroupsGroupIdApiKeysQuery {
                    limit: Some(limit),
                    offset: Some(offset),
                },
            ))?;
            Ok(Page {
                items: page
                    .keys
                    .iter()
                    .map(|k| {
                        Ok(KeyItem {
                            state: key_state(k).to_owned(),
                            members: members(to_value(k)?, "API key")?,
                        })
                    })
                    .collect::<Result<_, CliError>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_RESOURCE_GROUPS_GROUP_ID_API_KEYS,
    )?;
    ctx.emit(&list)
}

// ------------------------------------------------------------------ create, rotate

/// A new API key: the server's answer without its secret, which the CLI
/// writes once as `key_value` (or keeps in the keychain with `--for-me`).
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ApiKeyCreated {
    /// The key's secret (`sk_brutor_api_…`), shown once: present only on
    /// the one document written to a terminal or to an explicit `--output`;
    /// absent with `--for-me`. It cannot be read again.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(extend("writeOnly" = true))]
    pub key_value: Option<String>,
    /// With `--for-me`: where the key was kept (`keychain`, or the
    /// credentials file with `--insecure-file-storage`); else null.
    pub stored: Option<String>,
    /// With `--for-me`: the profile whose runtime key it now is; else null.
    pub profile: Option<String>,
    /// The key's other members, as the server sent them
    /// (`APIKeyCreatedResponse`, or `APIKeyRotatedResponse` with
    /// `predecessor`), without `full_key` and `key`, which repeat the secret.
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl Kind for ApiKeyCreated {
    const KIND: &'static str = "ApiKeyCreated";
    fn table(doc: &Value, t: &mut Table) {
        t.field("key", cell(&doc["id"]));
        t.field("name", cell(&doc["name"]));
        t.field("prefix", cell(&doc["key_prefix"]));
        t.field("group", cell(&doc["group_name"]));
        t.field("expires", cell(&doc["expires_at"]));
        if let Some(p) = doc.get("predecessor").filter(|p| p.is_object()) {
            t.field("replaces", cell(&p["id"]));
            t.field("old key stops", cell(&p["rotation_overlap_until"]));
        }
        if !doc["stored"].is_null() {
            t.field("stored", cell(&doc["stored"]));
            t.field("profile", cell(&doc["profile"]));
        }
    }
}

/// The server's answer split into its members (without any copy of the
/// secret) and the secret.
fn split_secret(value: Value) -> Result<(Map<String, Value>, Secret), CliError> {
    let mut m = members(value, "new API key")?;
    let mut secret = None;
    for alias in SECRET_ALIASES {
        if let Some(Value::String(s)) = m.remove(*alias)
            && secret.is_none()
            && !s.is_empty()
        {
            secret = Some(s);
        }
    }
    let secret = secret.ok_or_else(|| {
        CliError::new(
            CliCode::InvalidResponse,
            "the server's answer has no key: nothing to show (the key exists; revoke it with `brutor keys revoke`)",
        )
    })?;
    let secret = Secret::new(secret).map_err(|e| {
        CliError::new(
            CliCode::InvalidResponse,
            format!("the server's key cannot be held: {e}"),
        )
    })?;
    Ok((m, secret))
}

fn create(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let for_me = m.get_flag("for-me");
    // Where the secret goes is decided before it exists.
    let store_policy = if for_me {
        Some(for_me_preflight(ctx)?)
    } else {
        ctx.secret_destination("API key")?;
        None
    };
    let given = arg(m, "group").ok_or_else(|| CliError::usage("missing --group"))?;
    let (group_id, _) = resolve_group(ctx, given)?;
    let sel = ctx.session.selection()?.clone();
    let name = match arg(m, "name") {
        Some(n) => n.to_owned(),
        None => format!(
            "brutor-cli on {} ({})",
            ctx.session
                .host
                .hostname()
                .unwrap_or_else(|| "this machine".to_owned()),
            sel.name
        ),
    };
    let body = types::ApiKeyCreate {
        name,
        description: arg(m, "description").map(str::to_owned),
        access_mode: Some("shared".to_owned()),
        user_id: None,
        expires_at: expiry(m)?,
        enabled: Some(!m.get_flag("disabled")),
        agent_id: arg(m, "agent").map(str::to_owned),
        allowed_cidrs: m
            .get_many::<String>("allowed-cidr")
            .map(|v| v.map(|c| Value::String(c.clone())).collect()),
    };
    let client = ctx.session.admin()?;
    let created = ctx
        .session
        .run(client.post_resource_groups_group_id_api_keys(&group_id, &body))?;
    let (members, secret) = split_secret(to_value(&created)?)?;
    ctx.output.redactor.register(secret.expose());
    match store_policy {
        Some(policy) => keep_for_me(ctx, members, &secret, policy, &created.id),
        None => ctx.emit_secret(
            &ApiKeyCreated {
                key_value: None,
                stored: None,
                profile: None,
                members,
            },
            SECRET_FIELD,
            secret.expose(),
        ),
    }
}

/// `--for-me`: the store must be reachable before the key is minted.
fn for_me_preflight(ctx: &mut Context<'_>) -> Result<crate::credentials::StoragePolicy, CliError> {
    let sel = ctx.session.selection()?.clone();
    let policy = sel.storage.policy();
    let account = sel.account()?;
    let store = ctx
        .session
        .host
        .store(policy)
        .map_err(crate::session::credential_error)?;
    if store
        .get(CredentialKind::Runtime, &account)
        .map_err(crate::session::credential_error)?
        .is_some()
    {
        ctx.session.note(format!(
            "the profile {:?} already has a runtime key: it is replaced here (the old key keeps working until you revoke it)",
            sel.name
        ));
    }
    if ctx
        .session
        .host
        .env()
        .var_os(CredentialKind::Runtime.env_var())
        .is_some()
    {
        ctx.session.note(format!(
            "{} is set: it overrides the stored key while it is",
            CredentialKind::Runtime.env_var()
        ));
    }
    Ok(policy)
}

fn keep_for_me(
    ctx: &mut Context<'_>,
    members: Map<String, Value>,
    secret: &Secret,
    policy: crate::credentials::StoragePolicy,
    key_id: &str,
) -> Result<(), CommandError> {
    let sel = ctx.session.selection()?.clone();
    let source = match ctx
        .session
        .store_credential(CredentialKind::Runtime, secret, policy)
    {
        Ok(s) => s,
        Err(e) => {
            // A key nobody holds must not stay alive.
            let client = ctx.session.admin()?;
            let revoked = ctx
                .session
                .run(client.post_resource_groups_api_keys_key_id_revoke(
                    key_id,
                    Some(&Some(types::ApiKeyRevokeRequest {
                        reason: Some(
                            "brutor keys create --for-me: the key could not be stored".to_owned(),
                        ),
                    })),
                ));
            let e = e.with_detail("key_id", key_id.to_owned());
            return Err(match revoked {
                Ok(_) => e.with_hint("the key was revoked: nothing is left behind"),
                Err(_) => e.with_hint(format!(
                    "the key could not be revoked either: revoke it (`brutor keys revoke {key_id}`)"
                )),
            }
            .into());
        }
    };
    let stored = match source {
        crate::credentials::Source::Keychain => "keychain".to_owned(),
        crate::credentials::Source::InsecureFile(p) => p.display().to_string(),
        other => format!("{other:?}"),
    };
    ctx.emit(&ApiKeyCreated {
        key_value: None,
        stored: Some(stored),
        profile: Some(sel.name),
        members,
    })
}

fn rotate(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    ctx.secret_destination("API key")?;
    let id = key_id(m)?;
    let body = types::ApiKeyRotate {
        expires_at: expiry(m)?,
        overlap_hours: m.get_one::<i64>("overlap-hours").copied(),
    };
    let client = ctx.session.admin()?;
    let rotated = ctx
        .session
        .run(client.post_resource_groups_api_keys_key_id_rotate(id, &body))?;
    let (members, secret) = split_secret(to_value(&rotated)?)?;
    ctx.emit_secret(
        &ApiKeyCreated {
            key_value: None,
            stored: None,
            profile: None,
            members,
        },
        SECRET_FIELD,
        secret.expose(),
    )
}

// ------------------------------------------------------------------ disable, enable, revoke

/// A key's change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Disable,
    Enable,
    Revoke,
}

/// A key disabled, enabled or revoked.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ApiKeyChange {
    /// Derived: `disabled`, `enabled` or `revoked`: what was done.
    pub change: String,
    /// The server's answer (`APIKeyActionResponse`: `key_id`, `message`).
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl Kind for ApiKeyChange {
    const KIND: &'static str = "ApiKeyChange";
    fn table(doc: &Value, t: &mut Table) {
        t.field("key", cell(&doc["key_id"]));
        t.field("change", cell(&doc["change"]));
        t.field("message", cell(&doc["message"]));
    }
}

fn change(m: &ArgMatches, ctx: &mut Context<'_>, change: Change) -> Result<(), CommandError> {
    let id = key_id(m)?;
    if change == Change::Revoke {
        confirm(m, ctx, &format!("revoke the API key {id} for good"))?;
    }
    let client = ctx.session.admin()?;
    let session = ctx.session;
    let (answer, word) = match change {
        Change::Disable => (
            session.run(client.post_resource_groups_api_keys_key_id_disable(id))?,
            "disabled",
        ),
        Change::Enable => (
            session.run(client.post_resource_groups_api_keys_key_id_enable(id))?,
            "enabled",
        ),
        Change::Revoke => {
            let body = types::ApiKeyRevokeRequest {
                reason: arg(m, "reason").map(str::to_owned),
            };
            (
                session.run(
                    client.post_resource_groups_api_keys_key_id_revoke(id, Some(&Some(body))),
                )?,
                "revoked",
            )
        }
    };
    ctx.emit(&ApiKeyChange {
        change: word.to_owned(),
        members: members(to_value(&answer)?, "key change")?,
    })
}

/// A destructive change: `--yes`, or a person at a terminal answers `y`.
pub fn confirm(m: &ArgMatches, ctx: &mut Context<'_>, what: &str) -> Result<(), CliError> {
    if m.get_flag("yes") {
        return Ok(());
    }
    ctx.interaction.require_confirmation(false, what)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_798_761_599), "2026-12-31T23:59:59Z");
        assert_eq!(rfc3339(4_107_542_400), "2100-03-01T00:00:00Z");
    }

    #[test]
    fn the_secret_is_taken_out_of_every_alias() {
        let v = serde_json::json!({"id": "k1", "key_value": "sk_brutor_api_0123456789abcdef0123456789abcdef",
            "full_key": "sk_brutor_api_0123456789abcdef0123456789abcdef", "key": "sk_brutor_api_0123456789abcdef0123456789abcdef",
            "key_prefix": "sk_brutor_api_012345"});
        let Ok((m, s)) = split_secret(v) else {
            panic!("split")
        };
        assert_eq!(s.expose(), "sk_brutor_api_0123456789abcdef0123456789abcdef");
        assert!(
            !m.contains_key("key_value") && !m.contains_key("full_key") && !m.contains_key("key")
        );
        assert_eq!(m["key_prefix"], "sk_brutor_api_012345");
    }

    #[test]
    fn an_answer_without_a_secret_is_refused() {
        assert!(split_secret(serde_json::json!({"id": "k1", "key_value": ""})).is_err());
    }
}
