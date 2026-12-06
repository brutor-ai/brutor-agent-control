// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor profile list | show | use | set | unset | delete`.
//!
//! A profile never shows a credential: `show` says only where each of the
//! two is kept. Making a read-only profile writable takes a person at the
//! terminal (no flag does it), so a coding agent signed in read-only cannot
//! widen its own profile.

use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::Value;

use crate::credentials::{CredentialKind, StoragePolicy};
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::http::Credential;
use crate::output::kinds::{Kind, KindEntry, List, ListItem};
use crate::output::table::{Table, cell};
use crate::profile::{
    ConfigFile, Profile, SETTABLE_KEYS, normalize_url, service_var, validate_profile_name,
    validate_service_name,
};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context};

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<List<ProfileSummary>>("The profiles (`brutor profile list`)"),
        KindEntry::cli::<ProfileDoc>(
            "One profile: its servers, its settings, where its credentials are kept (never the credentials)",
        ),
        KindEntry::cli::<ProfileDeleted>("A deleted profile (`brutor profile delete`)"),
    ]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "profile",
            "Profiles: named connections to a Brutor installation (no credential is ever shown)",
            command,
            run,
        )
        .with_outputs(&[
            CommandOutput {
                path: "list",
                kind: "ProfileList",
                exit_codes: &[],
            },
            CommandOutput {
                path: "show",
                kind: "Profile",
                exit_codes: &[Exit::NotFound],
            },
            CommandOutput {
                path: "use",
                kind: "Profile",
                exit_codes: &[Exit::NotFound],
            },
            CommandOutput {
                path: "set",
                kind: "Profile",
                exit_codes: &[],
            },
            CommandOutput {
                path: "unset",
                kind: "Profile",
                exit_codes: &[Exit::NotFound],
            },
            CommandOutput {
                path: "delete",
                kind: "ProfileDeleted",
                exit_codes: &[Exit::NotFound],
            },
        ]),
    ]
}

fn name_arg(required: bool) -> Arg {
    Arg::new("name")
        .value_name("NAME")
        .required(required)
        .help("The profile")
}

fn command() -> clap::Command {
    let key = Arg::new("key")
        .value_name("KEY")
        .required(true)
        .help("control_plane, gateway, tenant, read_only, ca_file, services.<name>, or config_providers (comma-separated provider names)");
    clap::Command::new("profile")
        .subcommand_required(true)
        .subcommand(clap::Command::new("list").about("List the profiles"))
        .subcommand(
            clap::Command::new("show")
                .about("Show a profile (default: the one in use)")
                .arg(name_arg(false)),
        )
        .subcommand(
            clap::Command::new("use")
                .about("Make a profile the one used when none is named")
                .arg(name_arg(true)),
        )
        .subcommand(
            clap::Command::new("set")
                .about("Set a setting of the profile in use (--profile names another; created when new)")
                .arg(key.clone())
                .arg(Arg::new("value").value_name("VALUE").required(true)),
        )
        .subcommand(
            clap::Command::new("unset")
                .about("Remove a setting of the profile in use")
                .arg(key),
        )
        .subcommand(
            clap::Command::new("delete")
                .about("Delete a profile: end its session, remove its credentials and its settings")
                .arg(name_arg(true))
                .arg(
                    Arg::new("yes")
                        .long("yes")
                        .action(ArgAction::SetTrue)
                        .help("Do not ask for confirmation"),
                ),
        )
}

/// A row of `profile list`.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ProfileSummary {
    /// Its name.
    pub name: String,
    /// The one used when none is named.
    pub current: bool,
    /// The control plane.
    pub control_plane: Option<String>,
    /// The gateway.
    pub gateway: Option<String>,
    /// Read-only.
    pub read_only: bool,
}

impl ListItem for ProfileSummary {
    const LIST_KIND: &'static str = "ProfileList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("name", "name"),
        ("current", "current"),
        ("control plane", "control_plane"),
        ("gateway", "gateway"),
        ("read-only", "read_only"),
    ];
}

/// Where each of a profile's credentials is.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct CredentialPlaces {
    /// The admin credential: `keychain`, `file`, `none`, or why it cannot be told.
    pub admin: String,
    /// The runtime key, the same way.
    pub runtime: String,
}

/// One profile.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ProfileDoc {
    /// Its name.
    pub name: String,
    /// The one used when none is named.
    pub current: bool,
    /// Whether the profiles file has it yet.
    pub saved: bool,
    /// The control plane.
    pub control_plane: Option<String>,
    /// The gateway.
    pub gateway: Option<String>,
    /// The tenant.
    pub tenant: Option<String>,
    /// Read-only.
    pub read_only: bool,
    /// Extra CA certificates.
    pub ca_file: Option<PathBuf>,
    /// `keychain` or `file`.
    pub credential_storage: String,
    /// The service URLs, by name, with the variable that overrides each.
    pub services: BTreeMap<String, ServiceUrl>,
    /// The configuration providers registered with it (`brutor-<name>`).
    pub config_providers: Vec<String>,
    /// Where its credentials are kept (never the credentials).
    pub kept_in: CredentialPlaces,
    /// The profiles file.
    pub config_file: PathBuf,
}

/// A service URL of a profile.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ServiceUrl {
    /// The URL.
    pub url: String,
    /// The variable that overrides it and that an external subcommand receives.
    pub variable: String,
}

impl Kind for ProfileDoc {
    const KIND: &'static str = "Profile";
    fn table(doc: &Value, t: &mut Table) {
        for f in [
            "name",
            "current",
            "control_plane",
            "gateway",
            "tenant",
            "read_only",
            "ca_file",
            "credential_storage",
        ] {
            t.field(f, cell(&doc[f]));
        }
        if let Some(s) = doc["services"].as_object() {
            for (name, v) in s {
                t.field(&format!("services.{name}"), cell(&v["url"]));
            }
        }
        if let Some(list) = doc["config_providers"].as_array().filter(|l| !l.is_empty()) {
            let names: Vec<String> = list.iter().map(cell).collect();
            t.field("config_providers", names.join(", "));
        }
        t.field("admin credential in", cell(&doc["kept_in"]["admin"]));
        t.field("runtime key in", cell(&doc["kept_in"]["runtime"]));
    }
}

/// A deleted profile.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ProfileDeleted {
    /// Its name.
    pub name: String,
    /// Whether its session was ended on the server.
    pub session_ended: bool,
    /// The credentials removed: `admin`, `runtime`.
    pub removed: Vec<String>,
}

impl Kind for ProfileDeleted {
    const KIND: &'static str = "ProfileDeleted";
    fn table(doc: &Value, t: &mut Table) {
        for f in ["name", "session_ended", "removed"] {
            t.field(f, cell(&doc[f]));
        }
    }
}

fn run(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let path = ConfigFile::path(ctx.session.host.env())?;
    let file = ConfigFile::load(&path)?;
    match m.subcommand() {
        Some(("list", _)) => {
            let items = file
                .profiles
                .iter()
                .map(|(name, p)| ProfileSummary {
                    name: name.clone(),
                    current: file.current.as_deref() == Some(name.as_str()),
                    control_plane: p.control_plane.clone(),
                    gateway: p.gateway.clone(),
                    read_only: p.read_only,
                })
                .collect();
            ctx.emit(&List { items, next: None })
        }
        Some(("show", sub)) => {
            let name = match sub.get_one::<String>("name") {
                Some(n) => n.clone(),
                None => ctx.session.selection()?.name.clone(),
            };
            validate_profile_name(&name)?;
            if !file.profiles.contains_key(&name) && sub.get_one::<String>("name").is_some() {
                return Err(not_found(&name).into());
            }
            let doc = describe(ctx, &file, &path, &name);
            ctx.emit(&doc)
        }
        Some(("use", sub)) => {
            let name = required(sub, "name")?;
            validate_profile_name(&name)?;
            if !file.profiles.contains_key(&name) {
                return Err(not_found(&name).into());
            }
            let mut file = file;
            file.current = Some(name.clone());
            file.save(&path)?;
            let doc = describe(ctx, &file, &path, &name);
            ctx.emit(&doc)
        }
        Some(("set", sub)) => {
            let key = required(sub, "key")?;
            let value = required(sub, "value")?;
            let name = ctx.session.selection()?.name.clone();
            let mut file = file;
            let mut p = file.profiles.get(&name).cloned().unwrap_or_default();
            set(ctx, &name, &mut p, &key, Some(&value))?;
            file.profiles.insert(name.clone(), p);
            if file.current.is_none() {
                file.current = Some(name.clone());
            }
            file.save(&path)?;
            let doc = describe(ctx, &file, &path, &name);
            ctx.emit(&doc)
        }
        Some(("unset", sub)) => {
            let key = required(sub, "key")?;
            let name = ctx.session.selection()?.name.clone();
            let mut file = file;
            let Some(mut p) = file.profiles.get(&name).cloned() else {
                return Err(not_found(&name).into());
            };
            set(ctx, &name, &mut p, &key, None)?;
            file.profiles.insert(name.clone(), p);
            file.save(&path)?;
            let doc = describe(ctx, &file, &path, &name);
            ctx.emit(&doc)
        }
        Some(("delete", sub)) => {
            let name = required(sub, "name")?;
            validate_profile_name(&name)?;
            let Some(p) = file.profiles.get(&name).cloned() else {
                return Err(not_found(&name).into());
            };
            ctx.interaction.require_confirmation(
                sub.get_flag("yes"),
                &format!("delete the profile {name:?}"),
            )?;
            if !sub.get_flag("yes") {
                confirm(ctx, &name, "delete it")?;
            }
            let doc = delete(ctx, &name, &p)?;
            let mut file = file;
            file.profiles.remove(&name);
            if file.current.as_deref() == Some(name.as_str()) {
                file.current = None;
            }
            file.save(&path)?;
            ctx.emit(&doc)
        }
        _ => Err(CliError::usage("brutor profile list | show | use | set | unset | delete").into()),
    }
}

fn required(m: &ArgMatches, id: &str) -> Result<String, CliError> {
    m.get_one::<String>(id)
        .cloned()
        .ok_or_else(|| CliError::usage(format!("{id} is required")))
}

fn not_found(name: &str) -> CliError {
    CliError::new(CliCode::NotFound, format!("no profile {name:?}"))
        .with_detail("profile", name.to_owned())
        .with_hint("`brutor profile list`")
}

/// A person at the terminal types the profile's name.
fn confirm(ctx: &mut Context<'_>, name: &str, what: &str) -> Result<(), CliError> {
    ctx.interaction.require(
        &format!("a person to confirm ({what})"),
        "nothing: it needs a person at a terminal",
    )?;
    ctx.flush();
    let answer = ctx
        .session
        .host
        .ask_terminal(&format!("Type the profile's name ({name}) to {what}: "))
        .map_err(|e| CliError::usage(format!("cannot read the confirmation: {e}")))?;
    if answer.trim() == name {
        Ok(())
    } else {
        Err(CliError::usage("not confirmed: nothing was changed"))
    }
}

fn set(
    ctx: &mut Context<'_>,
    name: &str,
    p: &mut Profile,
    key: &str,
    value: Option<&str>,
) -> Result<(), CliError> {
    let url = |v: Option<&str>, what: &str| v.map(|v| normalize_url(v, what)).transpose();
    match key {
        "control_plane" => p.control_plane = url(value, "control plane")?,
        "gateway" => p.gateway = url(value, "gateway")?,
        "tenant" => {
            p.tenant = value.map(str::to_owned);
            if let Some(t) = &p.tenant
                && !(1..=64).contains(&t.len())
            {
                return Err(CliError::usage("a tenant id is 1 to 64 characters"));
            }
        }
        "ca_file" => {
            p.ca_file = match value {
                Some(v) => {
                    let path = PathBuf::from(v);
                    if !path.is_absolute() {
                        return Err(CliError::usage("ca_file must be an absolute path"));
                    }
                    if !path.is_file() {
                        return Err(CliError::new(
                            CliCode::InvalidFile,
                            format!("ca_file {}: no such file", path.display()),
                        ));
                    }
                    Some(path)
                }
                None => None,
            }
        }
        "read_only" => {
            let on = match value {
                None => false,
                Some(v) => match v.to_ascii_lowercase().as_str() {
                    "true" | "yes" | "on" | "1" => true,
                    "false" | "no" | "off" | "0" => false,
                    _ => return Err(CliError::usage("read_only is true or false")),
                },
            };
            if p.read_only && !on {
                // Widening is a person's decision, never a flag's.
                confirm(ctx, name, "make it writable")?;
            }
            p.read_only = on;
        }
        "config_providers" => {
            p.config_providers = match value {
                Some(v) => crate::profile::parse_providers(v)?,
                None => Vec::new(),
            };
        }
        k if k.starts_with("services.") => {
            let svc = &k["services.".len()..];
            validate_service_name(svc)?;
            match value {
                Some(v) => {
                    p.services.insert(svc.to_owned(), normalize_url(v, svc)?);
                }
                None => {
                    if p.services.remove(svc).is_none() {
                        return Err(CliError::new(
                            CliCode::NotFound,
                            format!("the profile has no service {svc:?}"),
                        ));
                    }
                }
            }
        }
        other => {
            return Err(CliError::usage(format!(
                "no setting {other:?}: one of {}",
                SETTABLE_KEYS.join(", ")
            )));
        }
    }
    Ok(())
}

fn place(
    ctx: &Context<'_>,
    policy: StoragePolicy,
    kind: CredentialKind,
    name: &str,
    p: &Profile,
) -> String {
    let Some(cp) = &p.control_plane else {
        return "none".into();
    };
    let Ok(account) = crate::credentials::Account::new(name, cp) else {
        return "none".into();
    };
    match ctx
        .session
        .host
        .store(policy)
        .and_then(|s| s.get(kind, &account))
    {
        Ok(Some(_)) => p.credential_storage.name().into(),
        Ok(None) => "none".into(),
        Err(crate::credentials::CredentialError::KeychainUnavailable { .. }) => {
            "keychain unavailable".into()
        }
        Err(_) => "unreadable".into(),
    }
}

fn describe(
    ctx: &Context<'_>,
    file: &ConfigFile,
    path: &std::path::Path,
    name: &str,
) -> ProfileDoc {
    let saved = file.profiles.contains_key(name);
    let p = file.profiles.get(name).cloned().unwrap_or_default();
    let policy = p.credential_storage.policy();
    ProfileDoc {
        name: name.to_owned(),
        current: file.current.as_deref() == Some(name),
        saved,
        control_plane: p.control_plane.clone(),
        gateway: p.gateway.clone(),
        tenant: p.tenant.clone(),
        read_only: p.read_only,
        ca_file: p.ca_file.clone(),
        credential_storage: p.credential_storage.name().into(),
        services: p
            .services
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    ServiceUrl {
                        url: v.clone(),
                        variable: service_var(k),
                    },
                )
            })
            .collect(),
        config_providers: p.config_providers.clone(),
        kept_in: CredentialPlaces {
            admin: place(ctx, policy, CredentialKind::Admin, name, &p),
            runtime: place(ctx, policy, CredentialKind::Runtime, name, &p),
        },
        config_file: path.to_owned(),
    }
}

fn delete(ctx: &mut Context<'_>, name: &str, p: &Profile) -> Result<ProfileDeleted, CliError> {
    let mut doc = ProfileDeleted {
        name: name.to_owned(),
        session_ended: false,
        removed: Vec::new(),
    };
    let Some(cp) = &p.control_plane else {
        return Ok(doc);
    };
    let account =
        crate::credentials::Account::new(name, cp).map_err(|e| CliError::usage(e.to_string()))?;
    let store = ctx
        .session
        .host
        .store(p.credential_storage.policy())
        .map_err(crate::session::credential_error)?;
    if let Some(token) = store
        .get(CredentialKind::Admin, &account)
        .map_err(crate::session::credential_error)?
    {
        ctx.output.redactor.register(token.expose());
        if !token
            .expose()
            .starts_with(super::auth::SERVICE_ACCOUNT_PREFIX)
            && let Ok(t) = ctx.session.transport(cp, Credential::Bearer(token))
        {
            let client = brutor_api::control_plane::Client::new(t);
            doc.session_ended = ctx.session.run(client.post_users_logout()).is_ok();
        }
    }
    for (kind, label) in [
        (CredentialKind::Admin, "admin"),
        (CredentialKind::Runtime, "runtime"),
    ] {
        if store
            .delete(kind, &account)
            .map_err(crate::session::credential_error)?
        {
            doc.removed.push(label.into());
        }
    }
    Ok(doc)
}
