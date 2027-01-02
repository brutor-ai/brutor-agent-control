// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Signing in and out: `login`, `logout`, `whoami`, and the pipe-only
//! credential helpers `auth admin-token` and `auth runtime-key`.
//!
//! `login` is the device authorization flow by default (a person approves
//! the code in the Admin Console); `--password-stdin` is the password
//! sign-in for a host without a browser; `--with-token` stores a
//! service-account token; `--runtime-key-stdin` stores a gateway key. Every
//! admin sign-in asks for a session of kind `cli`, narrowed by `--read-only`
//! and `--scope`, and a read-only profile refuses any credential that is not
//! provably read-only. Credentials are read from standard input only (never
//! from an argument), kept in the OS keychain (or, asked for, the
//! `credentials` file), and never written anywhere else: the redactor learns
//! each one the moment it is read.

use std::time::{Duration, Instant};

use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::Value;

use crate::credentials::{CredentialKind, Resolved, Secret, Source, StoragePolicy};
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::http::Credential;
use crate::interaction::{Interaction, NonInteractive, Terminals};
use crate::output::kinds::{Kind, KindEntry};
use crate::output::table::{Table, cell};
use crate::profile::{ConfigFile, CredentialStorage, normalize_url};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context};
use crate::session::{Session, ops};
use brutor_api::control_plane::types;

/// The session kind a CLI sign-in asks for.
pub const CLI_SESSION_KIND: &str = "cli";
/// The prefix of a service account's token.
pub const SERVICE_ACCOUNT_PREFIX: &str = "bsa_";

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<Login>("The result of a sign-in (`brutor login`): never the credential"),
        KindEntry::cli::<Logout>("The result of `brutor logout`"),
        KindEntry::cli::<Whoami>(
            "Who the profile's credential is: principal, tenant, session, scope, servers, edition (`brutor whoami`)",
        ),
        KindEntry::raw(
            "Credential",
            "Not a document: the bare credential a helper writes to a pipe (`brutor auth admin-token`, `brutor auth runtime-key`)",
        ),
    ]
}

/// The groups of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "login",
            "Sign in: the device flow in the browser, or a password, a token or a runtime key from stdin",
            login_command,
            run_login,
        )
        .with_outputs(&[CommandOutput {
            path: "",
            kind: "Login",
            exit_codes: Exit::SERVER,
        }]),
        CommandGroup::community(
            "logout",
            "Sign out: end the session on the server and remove the stored credential",
            logout_command,
            run_logout,
        )
        .with_outputs(&[CommandOutput {
            path: "",
            kind: "Logout",
            exit_codes: Exit::SERVER,
        }]),
        CommandGroup::community(
            "whoami",
            "Who the profile's credential is: principal, tenant, session, scope, servers and edition",
            || clap::Command::new("whoami"),
            run_whoami,
        )
        .with_outputs(&[CommandOutput {
            path: "",
            kind: "Whoami",
            exit_codes: Exit::SERVER,
        }]),
        CommandGroup::community(
            "auth",
            "Credential helpers for other tools: print a credential to a pipe, never to a terminal",
            auth_command,
            run_auth,
        )
        .with_outputs(&[
            CommandOutput {
                path: "admin-token",
                kind: "Credential",
                exit_codes: &[Exit::NotAuthenticated, Exit::PermissionDenied],
            },
            CommandOutput {
                path: "runtime-key",
                kind: "Credential",
                exit_codes: &[Exit::NotAuthenticated],
            },
        ]),
    ]
}

fn login_command() -> clap::Command {
    let flag = |id: &'static str, help: &'static str| {
        Arg::new(id).long(id).action(ArgAction::SetTrue).help(help)
    };
    clap::Command::new("login")
        .arg(
            Arg::new("url")
                .value_name("URL")
                .value_hint(clap::ValueHint::Url)
                .help("The control plane's URL (a new profile needs one; same as --control-plane)"),
        )
        .arg(flag(
            "password-stdin",
            "Sign in a tenant administrator with the password read from stdin (a host without a browser); needs --username. A system administrator signs in with the device sign-in only",
        ))
        .arg(
            Arg::new("username")
                .long("username")
                .value_name("NAME")
                .help("The administrator's user name, for --password-stdin"),
        )
        .arg(flag(
            "otp-stdin",
            "With --password-stdin: read the two-factor code from the line after the password",
        ))
        .arg(flag(
            "with-token",
            "Store a service-account token read from stdin (a long-lived operations host)",
        ))
        .arg(flag(
            "runtime-key-stdin",
            "Store the gateway's runtime key read from stdin (a resource group's API key)",
        ))
        .arg(flag(
            "read-only",
            "Ask for a session with the read-only permissions only; the profile becomes read-only",
        ))
        .arg(
            Arg::new("scope")
                .long("scope")
                .value_name("PERMISSION")
                .action(ArgAction::Append)
                .value_delimiter(',')
                .help("Ask for these permissions only (repeat, or separate with commas)"),
        )
        .arg(flag(
            "no-browser",
            "Do not open the browser: print the address and the code only",
        ))
        .arg(flag(
            "insecure-file-storage",
            "Keep the credential in a file only you can read instead of the OS keychain (warned on every use)",
        ))
        .group(
            clap::ArgGroup::new("method")
                .args(["password-stdin", "with-token", "runtime-key-stdin"])
                .multiple(false),
        )
}

fn logout_command() -> clap::Command {
    clap::Command::new("logout").arg(
        Arg::new("runtime")
            .long("runtime")
            .action(ArgAction::SetTrue)
            .help("Also remove the stored runtime key (it is not revoked: it is the group's key)"),
    )
}

fn auth_command() -> clap::Command {
    clap::Command::new("auth")
        .subcommand_required(true)
        .subcommand(clap::Command::new("admin-token").about(
            "Print the profile's admin credential to a pipe (a read-only profile's is read-only)",
        ))
        .subcommand(
            clap::Command::new("runtime-key")
                .about("Print the profile's runtime key to a pipe (for a tool's credential helper)")
                .arg(
                    clap::Arg::new("mcp-headers")
                        .long("mcp-headers")
                        .action(clap::ArgAction::SetTrue)
                        .help("Print the HTTP headers an MCP client sends, as one JSON object ({\"Authorization\": \"Bearer ...\"}): Claude Code's headersHelper"),
                ),
        )
}

// ------------------------------------------------------------------ documents

/// The result of a sign-in.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct Login {
    /// The profile signed in.
    pub profile: String,
    /// `device`, `password`, `token` or `runtime_key`.
    pub method: String,
    /// The control plane.
    pub control_plane: String,
    /// The gateway, when known.
    pub gateway: Option<String>,
    /// The person or account signed in, when the server said.
    pub principal: Option<String>,
    /// The session's kind (`cli`; `service_account` for a token).
    pub session_kind: Option<String>,
    /// The permissions the session may use (`null`: all the person holds).
    pub scope: Option<Vec<String>>,
    /// Whether the profile is read-only.
    pub read_only: bool,
    /// When the session ends at the latest.
    pub expires_at: Option<String>,
    /// Which credential was stored: `admin` or `runtime`.
    pub stored: String,
    /// Where: `keychain` or `file`.
    pub storage: String,
}

impl Kind for Login {
    const KIND: &'static str = "Login";
    fn table(doc: &Value, t: &mut Table) {
        for f in [
            "profile",
            "method",
            "principal",
            "control_plane",
            "gateway",
            "session_kind",
            "read_only",
            "expires_at",
            "storage",
        ] {
            t.field(f, cell(&doc[f]));
        }
    }
}

/// The result of `brutor logout`.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct Logout {
    /// The profile.
    pub profile: String,
    /// Whether the server ended the session (a token of a service account is
    /// never revoked here).
    pub revoked: bool,
    /// The credentials removed from the store: `admin`, `runtime`.
    pub removed: Vec<String>,
    /// What else to know.
    pub note: Option<String>,
}

impl Kind for Logout {
    const KIND: &'static str = "Logout";
    fn table(doc: &Value, t: &mut Table) {
        for f in ["profile", "revoked", "removed", "note"] {
            t.field(f, cell(&doc[f]));
        }
    }
}

/// Who the profile's credential is.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct Whoami {
    /// The user name (or the service account).
    pub principal: Option<String>,
    /// The administrator's id.
    pub principal_id: Option<String>,
    /// `tenant`, `system`, or a contributed kind.
    pub admin_type: Option<String>,
    /// The tenant.
    pub tenant: Option<String>,
    /// The session's kind (`cli`, `console`, `service_account`).
    pub session_kind: Option<String>,
    /// The permissions the session may use (`null`: all the principal holds).
    pub scope: Option<Vec<String>>,
    /// The permissions the principal holds.
    pub permissions: Vec<String>,
    /// When the session ends at the latest.
    pub expires_at: Option<String>,
    /// A CLI session: when it ends unless a request comes first.
    pub idle_expires_at: Option<String>,
    /// The audit channel the server records this credential's actions under
    /// (`cli`, `console`, `automation`).
    pub channel: String,
    /// Whether a decision (an approval, a contract) made with this session
    /// needs a fresh code of the person's authenticator.
    pub step_up_for_decisions: bool,
    /// The profile.
    pub profile: String,
    /// Whether the profile is read-only.
    pub read_only: bool,
    /// Where the credential came from: `keychain`, `file`, `parent` (the
    /// parent brutor's credential channel), or the variable.
    pub credential_source: String,
    /// The control plane.
    pub control_plane: String,
    /// The gateway.
    pub gateway: Option<String>,
    /// The server's edition.
    pub edition: String,
}

impl Kind for Whoami {
    const KIND: &'static str = "Whoami";
    fn table(doc: &Value, t: &mut Table) {
        for f in [
            "principal",
            "tenant",
            "session_kind",
            "scope",
            "expires_at",
            "idle_expires_at",
            "channel",
            "step_up_for_decisions",
            "profile",
            "read_only",
            "credential_source",
            "control_plane",
            "gateway",
            "edition",
        ] {
            t.field(f, cell(&doc[f]));
        }
    }
}

// ------------------------------------------------------------------ shared

/// A source's name, as the documents write it.
pub fn source_name(s: &Source) -> String {
    match s {
        Source::Environment(v) => (*v).to_owned(),
        Source::Keychain => "keychain".to_owned(),
        Source::InsecureFile(_) => "file".to_owned(),
        Source::Parent => "parent".to_owned(),
    }
}

/// A secret read from stdin: refused from a terminal (it would echo), empty
/// or not a credential.
fn secret_from_stdin(ctx: &Context<'_>, what: &str, flag: &str) -> Result<Secret, CliError> {
    let host = ctx.session.host;
    if host.terminals().stdin {
        return Err(CliError::usage(format!(
            "{flag} reads the {what} from a pipe, and standard input is a terminal (it would show)"
        ))
        .with_hint(format!(
            "pipe it: `printf %s \"$SECRET\" | brutor login {flag}`"
        )));
    }
    let line = host
        .stdin_line()
        .map_err(|e| CliError::new(CliCode::InvalidFile, format!("cannot read stdin: {e}")))?
        .ok_or_else(|| CliError::usage(format!("{flag}: standard input is empty")))?;
    let secret = Secret::new(line.as_str()).map_err(|e| CliError::usage(format!("{flag}: {e}")))?;
    ctx.output.redactor.register(secret.expose());
    Ok(secret)
}

/// The fields of a session a sign-in answers.
#[derive(Debug, Clone, Default)]
struct Issued {
    access_token: String,
    session_kind: Option<String>,
    session_expires_at: Option<String>,
    scope: Option<Vec<String>>,
    principal: Option<String>,
}

impl Issued {
    /// The session a password step or its code step issued; an answer
    /// without a session token is not one.
    fn of_sign_in(answer: types::SignInResponse) -> Result<Self, CliError> {
        let access_token = answer.access_token.ok_or_else(|| {
            CliError::new(
                CliCode::InvalidResponse,
                "the sign-in's answer is not a session: it has no access_token",
            )
        })?;
        Ok(Self {
            access_token,
            session_kind: answer.session_kind.map(|k| k.to_string()),
            session_expires_at: answer.session_expires_at,
            scope: answer.scope,
            principal: Some(answer.admin.username),
        })
    }

    /// The session an approved device sign-in issued.
    fn of_device(answer: types::DeviceTokenResponse) -> Self {
        Self {
            access_token: answer.access_token,
            session_kind: Some(answer.session_kind.to_string()),
            session_expires_at: Some(answer.session_expires_at),
            scope: answer.scope,
            principal: Some(answer.username),
        }
    }
}

/// The most characters of a host label the server takes.
const MAX_HOST_LABEL: usize = 128;

/// The machine's name, as a device or password sign-in reports it.
fn host_label(session: &Session<'_>) -> Option<String> {
    session
        .host
        .hostname()
        .map(|h| h.chars().take(MAX_HOST_LABEL).collect())
}

/// What the person asked the session to be.
#[derive(Debug, Clone)]
struct Narrowing {
    read_only: bool,
    scope: Option<Vec<String>>,
}

impl Narrowing {
    fn device(&self, host_label: Option<String>) -> types::DeviceAuthorizationRequest {
        types::DeviceAuthorizationRequest {
            client_kind: Some(types::DeviceAuthorizationRequestClientKind::Cli),
            host_label,
            read_only: Some(self.read_only),
            scope: self.scope.clone(),
        }
    }

    fn password(
        &self,
        host_label: Option<String>,
        username: &str,
        password: &Secret,
        tenant: Option<String>,
    ) -> types::TenantAdminLoginRequest {
        types::TenantAdminLoginRequest {
            client_kind: Some(types::ClientKind::Cli),
            host_label,
            password: password.expose().to_owned(),
            proof_of_work: None,
            read_only: Some(self.read_only),
            scope: self.scope.clone(),
            tenant_id: tenant,
            username: username.to_owned(),
        }
    }
}

/// End `token`'s session on the server, best effort (a failure is a note).
fn revoke_quietly(session: &Session<'_>, base: &str, token: &Secret) -> bool {
    if token.expose().starts_with(SERVICE_ACCOUNT_PREFIX) {
        return false;
    }
    let Ok(t) = session.transport(base, Credential::Bearer(token.clone())) else {
        return false;
    };
    let client = brutor_api::control_plane::Client::new(t);
    session.run(client.post_users_logout()).is_ok()
}

/// Hold the issued session to what was asked: a `cli` session, and for a
/// read-only sign-in a narrowed scope. A session that fails is ended.
fn check_issued(
    session: &Session<'_>,
    base: &str,
    issued: &Issued,
    narrowing: &Narrowing,
    token: &Secret,
) -> Result<(), CliError> {
    let refuse = |message: String| {
        revoke_quietly(session, base, token);
        Err(CliError::new(CliCode::InvalidResponse, message)
            .with_hint("the server is older than this CLI: `brutor version` compares them"))
    };
    if issued.session_kind.as_deref() != Some(CLI_SESSION_KIND) {
        return refuse(format!(
            "the server issued a session of kind {:?}, not a CLI session: it was ended, nothing was stored",
            issued.session_kind.as_deref().unwrap_or("none")
        ));
    }
    if narrowing.read_only && issued.scope.as_ref().is_none_or(Vec::is_empty) {
        return refuse(
            "a read-only sign-in was answered with an unnarrowed session: it was ended, nothing was stored"
                .to_owned(),
        );
    }
    if let (Some(asked), Some(got)) = (&narrowing.scope, &issued.scope)
        && let Some(extra) = got.iter().find(|p| !asked.contains(p))
    {
        return refuse(format!(
            "the session holds {extra:?}, which --scope did not ask for: it was ended, nothing was stored"
        ));
    }
    Ok(())
}

// ------------------------------------------------------------------ login

fn run_login(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    login(m, ctx).map_err(CommandError::from)
}

fn login(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CliError> {
    let session = ctx.session;
    let env = session.host.env();
    // The profile, with the URL of the command line.
    let mut flags = session.flags.clone();
    if let Some(url) = m.get_one::<String>("url") {
        if flags.control_plane.as_ref().is_some_and(|f| f != url) {
            return Err(CliError::usage(
                "give the control plane's URL once: URL or --control-plane",
            ));
        }
        flags.control_plane = Some(url.clone());
    }
    let mut sel = crate::profile::Selection::resolve(&flags, env)?;
    let control_plane = sel.control_plane.clone().ok_or_else(|| {
        CliError::usage(format!(
            "the profile {:?} has no control plane URL: `brutor login URL`",
            sel.name
        ))
    })?;
    let read_only = m.get_flag("read-only") || sel.read_only;
    let scope: Option<Vec<String>> = m.get_many::<String>("scope").map(|v| {
        v.map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    });
    let storage = if m.get_flag("insecure-file-storage") {
        CredentialStorage::File
    } else {
        sel.storage
    };
    sel.storage = storage;
    sel.read_only = read_only;
    session.preselect(sel.clone())?;
    let policy: StoragePolicy = storage.policy();
    // The store first: a sign-in that cannot be kept is not started.
    let account = sel.account()?;
    let store = session
        .host
        .store(policy)
        .map_err(crate::session::credential_error)?;
    let previous = store
        .get(CredentialKind::Admin, &account)
        .map_err(crate::session::credential_error)?;
    if storage == CredentialStorage::File {
        session.note("warning: the credential will be kept in a file, not the OS keychain (--insecure-file-storage)");
    }

    if m.get_flag("runtime-key-stdin") {
        let key = secret_from_stdin(ctx, "runtime key", "--runtime-key-stdin")?;
        if let Some(gw) = &sel.gateway {
            let t = session.transport(gw, Credential::ApiKey(key.clone()))?;
            let client = brutor_api::runtime::Client::new(t);
            session.run(client.get_version())?;
        } else {
            session.note("the profile has no gateway URL: the key is stored unchecked");
        }
        let where_ = session.store_credential(CredentialKind::Runtime, &key, policy)?;
        save_profile(&sel, &control_plane, sel.gateway.clone(), false)?;
        return ctx
            .emit(&Login {
                profile: sel.name.clone(),
                method: "runtime_key".into(),
                control_plane,
                gateway: sel.gateway.clone(),
                principal: None,
                session_kind: None,
                scope: None,
                read_only,
                expires_at: None,
                stored: "runtime".into(),
                storage: source_name(&where_),
            })
            .map_err(CommandError::into_cli);
    }

    let info = session.auth_info()?.clone();
    let narrowing = Narrowing { read_only, scope };
    let (method, token, issued) = if m.get_flag("with-token") {
        if read_only {
            return Err(CliError::new(
                CliCode::PermissionDenied,
                "a read-only profile does not take a service-account token: brutor cannot hold it to read-only",
            )
            .with_hint("sign in with `brutor login --read-only`, or use a profile that is not read-only"));
        }
        if narrowing.scope.is_some() {
            return Err(CliError::usage(
                "--scope narrows a sign-in; a token's permissions are its account's",
            ));
        }
        let token = secret_from_stdin(ctx, "token", "--with-token")?;
        let t = session.transport(&control_plane, Credential::Bearer(token.clone()))?;
        let client = brutor_api::control_plane::Client::new(t);
        let s = session.run(client.get_session())?;
        let me = session.run(client.get_users_me()).ok();
        let kind = if token.expose().starts_with(SERVICE_ACCOUNT_PREFIX) {
            Some("service_account".to_owned())
        } else {
            s.session_kind.map(|k| k.to_string())
        };
        let issued = Issued {
            access_token: String::new(),
            session_kind: kind,
            session_expires_at: s.expires_at,
            scope: s.scope,
            principal: me.map(|m| m.username),
        };
        ("token", token, issued)
    } else if m.get_flag("password-stdin") {
        let (token, issued) = password_sign_in(m, ctx, &info, &sel, &control_plane, &narrowing)?;
        ("password", token, issued)
    } else {
        if m.get_flag("otp-stdin") || m.get_one::<String>("username").is_some() {
            return Err(CliError::usage(
                "--username and --otp-stdin go with --password-stdin",
            ));
        }
        if !info.sign_in.is_empty() && !info.sign_in.iter().any(|s| s.method == "device") {
            return Err(CliError::new(
                CliCode::NotAvailable,
                "this server offers no device sign-in",
            )
            .with_hint(
                "a tenant administrator can use `brutor login --password-stdin --username NAME`; \
                 a system administrator's CLI session comes from the device sign-in only",
            ));
        }
        let (token, issued) = device_sign_in(m, ctx, &control_plane, &narrowing)?;
        ("device", token, issued)
    };

    let where_ = match session.store_credential(CredentialKind::Admin, &token, policy) {
        Ok(w) => w,
        Err(e) => {
            if method != "token" {
                revoke_quietly(session, &control_plane, &token);
            }
            return Err(e);
        }
    };
    if let Some(old) = previous
        && old != token
        && revoke_quietly(session, &control_plane, &old)
    {
        session.verbose("ended the profile's previous session");
    }
    // The gateway: as configured, else as the control plane names it.
    let gateway = match &sel.gateway {
        Some(g) => Some(g.clone()),
        None => discover_gateway(session, &control_plane, &token),
    };
    save_profile(&sel, &control_plane, gateway.clone(), read_only)?;
    ctx.emit(&Login {
        profile: sel.name.clone(),
        method: method.into(),
        control_plane,
        gateway,
        principal: issued.principal.clone(),
        session_kind: issued.session_kind.clone(),
        scope: issued.scope.clone(),
        read_only,
        expires_at: issued.session_expires_at.clone(),
        stored: "admin".into(),
        storage: source_name(&where_),
    })
    .map_err(CommandError::into_cli)
}

fn discover_gateway(session: &Session<'_>, base: &str, token: &Secret) -> Option<String> {
    let t = session
        .transport(base, Credential::Bearer(token.clone()))
        .ok()?;
    // Where every tenant has an address of its own, the console is at the
    // control plane's `/`, and the address itself says where the gateway is.
    let (answer, member) = match session.call_json::<(), Value>(&t, &ops::ROOT, None) {
        Ok(root) => (root, "gateway_base_url"),
        Err(_) => {
            let anyone = session.transport(base, Credential::None).ok()?;
            let address = session.call_json::<(), Value>(&anyone, &ops::ADDRESS, None);
            (address.ok()?, "gateway")
        }
    };
    let url = answer.get(member)?.as_str()?;
    normalize_url(url, "gateway").ok()
}

/// Write the profile: its URLs, read-only, storage; current when the file names none.
fn save_profile(
    sel: &crate::profile::Selection,
    control_plane: &str,
    gateway: Option<String>,
    read_only: bool,
) -> Result<(), CliError> {
    let mut file = ConfigFile::load(&sel.config_path)?;
    if file.current.is_none() {
        file.current = Some(sel.name.clone());
    }
    let p = file.entry(&sel.name);
    p.control_plane = Some(control_plane.to_owned());
    if gateway.is_some() {
        p.gateway = gateway;
    }
    p.read_only = p.read_only || read_only;
    p.credential_storage = sel.storage;
    file.save(&sel.config_path)
}

/// What to do instead of the password sign-in, for a system administrator.
const DEVICE_ONLY_HINT: &str = "a system administrator signs in with `brutor login` (the device sign-in: \
     approve the code in the Admin Console); --password-stdin signs in a tenant administrator";

/// The password sign-in: a tenant administrator's (`POST
/// /v1/admin/users/tenant/login`), never a system administrator's, whose
/// CLI session comes from the device sign-in only. There is no fallback to
/// the system sign-in.
fn password_sign_in(
    m: &ArgMatches,
    ctx: &mut Context<'_>,
    info: &crate::session::AuthInfo,
    sel: &crate::profile::Selection,
    base: &str,
    narrowing: &Narrowing,
) -> Result<(Secret, Issued), CliError> {
    let session = ctx.session;
    let username = m
        .get_one::<String>("username")
        .ok_or_else(|| CliError::usage("--password-stdin needs --username NAME"))?;
    // Before the password is read: a server whose tenant password sign-in
    // issues no CLI session is not sent one.
    if info.password_refuses_cli("tenant") {
        return Err(CliError::new(
            CliCode::NotAvailable,
            "this server's password sign-in issues no CLI session",
        )
        .with_hint(
            "run `brutor login` (the device sign-in) and approve the code in the Admin Console",
        ));
    }
    // A server whose system administrator signs in by device only: a
    // refused password names the way that works.
    let system_device_only = info.password_refuses_cli("system");
    let password = secret_from_stdin(ctx, "password", "--password-stdin")?;
    let otp = if m.get_flag("otp-stdin") {
        let line = session
            .host
            .stdin_line()
            .map_err(|e| CliError::new(CliCode::InvalidFile, format!("cannot read stdin: {e}")))?
            .ok_or_else(|| {
                CliError::usage("--otp-stdin: no code on the line after the password")
            })?;
        Some(line.trim().to_owned())
    } else {
        None
    };
    let mut body = narrowing.password(host_label(session), username, &password, sel.tenant.clone());
    let t = session.transport(base, Credential::None)?;
    let client = brutor_api::control_plane::Client::new(t);
    let answer = session.run(client.post_users_tenant_login(&body));
    // The body held the password: nothing of it is kept.
    zeroize::Zeroize::zeroize(&mut body.password);
    drop(body);
    let answer = answer.map_err(|mut e| {
        if e.code == "device_sign_in_required" {
            e.hint = Some(DEVICE_ONLY_HINT.into());
        } else if system_device_only && e.exit == Exit::NotAuthenticated {
            e.hint = Some(format!(
                "check the user name and the password; {DEVICE_ONLY_HINT}"
            ));
        }
        e
    })?;
    let answer = if answer.requires_2fa == Some(true) {
        let temp = answer.temp_token.clone().ok_or_else(|| {
            CliError::new(
                CliCode::InvalidResponse,
                "a two-factor challenge without its temp_token",
            )
        })?;
        ctx.output.redactor.register(&temp);
        let code = match otp {
            Some(c) => c,
            None => {
                // The password came on stdin: the code needs a person at the terminal.
                let no_input = ctx.interaction.refused() == Some(NonInteractive::NoInputFlag);
                let at_terminal = Terminals {
                    stdin: true,
                    ..session.host.terminals()
                };
                Interaction::detect(no_input, session.host.env(), at_terminal).require(
                    "the two-factor code",
                    "--otp-stdin (the code on the line after the password)",
                )?;
                ctx.flush();
                session
                    .host
                    .ask_terminal("Two-factor code: ")
                    .map_err(|e| {
                        CliError::usage(format!("cannot read the code from the terminal: {e}"))
                    })?
                    .trim()
                    .to_owned()
            }
        };
        let body = types::TwoFactorLoginRequest {
            code: Some(code),
            passkey: None,
            temp_token: Some(temp),
        };
        session.run(client.post_users_login_2fa(&body))?
    } else if answer.requires_2fa_enrollment == Some(true) {
        return Err(CliError::new(
            CliCode::PermissionDenied,
            "this administrator must enrol a second factor first",
        )
        .with_hint("sign in to the Admin Console once to enrol, then run brutor login again"));
    } else {
        answer
    };
    let issued = Issued::of_sign_in(answer)?;
    let token = Secret::new(issued.access_token.as_str())
        .map_err(|e| CliError::new(CliCode::InvalidResponse, format!("the session token: {e}")))?;
    ctx.output.redactor.register(token.expose());
    check_issued(session, base, &issued, narrowing, &token)?;
    Ok((token, issued))
}

/// A URL a browser may be sent to: http or https with a host.
fn browsable(url: &str) -> bool {
    url::Url::parse(url)
        .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
}

fn device_sign_in(
    m: &ArgMatches,
    ctx: &mut Context<'_>,
    base: &str,
    narrowing: &Narrowing,
) -> Result<(Secret, Issued), CliError> {
    let session = ctx.session;
    ctx.interaction.require(
        "a person to approve the sign-in in the Admin Console",
        "--password-stdin (with --username) or --with-token",
    )?;
    let t = session.transport(base, Credential::None)?;
    let client = brutor_api::control_plane::Client::new(t);
    let body = narrowing.device(host_label(session));
    let auth = session.run(client.post_auth_device(Some(&body)))?;
    ctx.output.redactor.register(&auth.device_code);
    // RFC 8628: at least five seconds between polls; at most an hour to wait.
    let expires_in = u64::try_from(auth.expires_in).unwrap_or(0).min(3600);
    let mut interval = u64::try_from(auth.interval).unwrap_or(5).max(1);
    if !browsable(&auth.verification_uri) {
        return Err(CliError::new(
            CliCode::InvalidResponse,
            "the server's verification address is not an http or https URL",
        ));
    }
    ctx.flush();
    // Written whatever --quiet says: without it the person cannot sign in.
    let _ = writeln!(
        ctx.err,
        "To sign in, open {} and enter the code {}\n\
         (it expires in {} minutes; approve only a code you started here, on this machine)",
        crate::output::table::sanitize(&auth.verification_uri),
        crate::output::table::sanitize(&auth.user_code),
        expires_in.div_ceil(60),
    );
    let open = Some(auth.verification_uri_complete.as_str())
        .filter(|u| browsable(u))
        .unwrap_or(&auth.verification_uri);
    if !m.get_flag("no-browser") && session.host.open_browser(open) {
        let _ = writeln!(ctx.err, "(the browser was opened)");
    }
    let deadline = Instant::now() + Duration::from_secs(expires_in);
    let poll = types::DeviceTokenRequest {
        device_code: auth.device_code.clone(),
        grant_type: Some(types::DeviceTokenRequestGrantType::UrnIetfParamsOauthGrantTypeDeviceCode),
    };
    loop {
        if Instant::now() >= deadline {
            return Err(CliError::new(
                CliCode::NotAuthenticated,
                "the sign-in expired before it was approved: run brutor login again",
            ));
        }
        session.host.sleep(Duration::from_secs(interval));
        match session.run(client.post_auth_device_token(&poll)) {
            Ok(answer) => {
                let issued = Issued::of_device(answer);
                let token = Secret::new(issued.access_token.as_str()).map_err(|e| {
                    CliError::new(CliCode::InvalidResponse, format!("the session token: {e}"))
                })?;
                ctx.output.redactor.register(token.expose());
                check_issued(session, base, &issued, narrowing, &token)?;
                return Ok((token, issued));
            }
            // The server says the interval in force; never sooner than before.
            Err(e) if e.code == "authorization_pending" => {
                interval = e
                    .details
                    .get("interval")
                    .and_then(Value::as_u64)
                    .unwrap_or(interval)
                    .max(interval);
            }
            Err(e) if e.code == "slow_down" => {
                interval = e
                    .details
                    .get("interval")
                    .and_then(Value::as_u64)
                    .unwrap_or(interval + 5)
                    .max(interval);
            }
            Err(mut e) if e.code == "access_denied" => {
                e.exit = Exit::PermissionDenied;
                e.hint = Some("the sign-in was denied in the Admin Console".into());
                return Err(e);
            }
            Err(mut e) if e.code == "expired_token" => {
                e.exit = Exit::NotAuthenticated;
                return Err(e);
            }
            Err(e) => return Err(e),
        }
    }
}

// ------------------------------------------------------------------ logout

fn run_logout(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    logout(m, ctx).map_err(CommandError::from)
}

fn logout(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CliError> {
    let session = ctx.session;
    let env = session.host.env();
    if env.var_os(CredentialKind::Admin.env_var()).is_some() {
        return Err(CliError::usage(
            "BRUTOR_TOKEN is set: logout signs out of the stored credential, which the variable hides",
        )
        .with_hint("unset BRUTOR_TOKEN (it is never stored; revoke it with `brutor service-accounts`)"));
    }
    let sel = session.selection()?.clone();
    let account = sel.account()?;
    let store = session
        .host
        .store(sel.storage.policy())
        .map_err(crate::session::credential_error)?;
    let stored = store
        .get(CredentialKind::Admin, &account)
        .map_err(crate::session::credential_error)?;
    let mut doc = Logout {
        profile: sel.name.clone(),
        revoked: false,
        removed: Vec::new(),
        note: None,
    };
    let mut failure = None;
    if let Some(token) = &stored {
        ctx.output.redactor.register(token.expose());
        if token.expose().starts_with(SERVICE_ACCOUNT_PREFIX) {
            doc.note = Some(
                "a service account's token is not revoked by logout: `brutor service-accounts token revoke`"
                    .into(),
            );
        } else {
            let cp = sel.require_control_plane()?;
            let t = session.transport(cp, Credential::Bearer(token.clone()))?;
            let client = brutor_api::control_plane::Client::new(t);
            match session.run(client.post_users_logout()) {
                Ok(_) => doc.revoked = true,
                // Already ended on the server.
                Err(e) if e.exit == Exit::NotAuthenticated => {
                    doc.revoked = true;
                    doc.note = Some("the session had already ended on the server".into());
                }
                Err(e) => failure = Some(e),
            }
        }
        if store
            .delete(CredentialKind::Admin, &account)
            .map_err(crate::session::credential_error)?
        {
            doc.removed.push("admin".into());
        }
    } else {
        doc.note = Some("not signed in: the profile had no stored admin credential".into());
    }
    if m.get_flag("runtime")
        && store
            .delete(CredentialKind::Runtime, &account)
            .map_err(crate::session::credential_error)?
    {
        doc.removed.push("runtime".into());
    }
    if let Some(e) = failure {
        // The local copy is gone; the server could not be told.
        return Err(e
            .with_detail("removed", doc.removed.clone())
            .with_hint("the stored credential was removed, but the session may still be valid: end it in the Admin Console (sessions)"));
    }
    ctx.emit(&doc).map_err(CommandError::into_cli)
}

// ------------------------------------------------------------------ whoami

fn run_whoami(_: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    whoami(ctx).map_err(CommandError::from)
}

fn whoami(ctx: &mut Context<'_>) -> Result<(), CliError> {
    let session = ctx.session;
    let cred = session.require_admin_credential()?;
    let client = session.admin()?;
    let sel = session.selection()?.clone();
    let edition = session.auth_info()?.edition.clone();
    let s = session.run(client.get_session())?;
    let me = session.run(client.get_users_me()).ok();
    let service_account = cred.secret.expose().starts_with(SERVICE_ACCOUNT_PREFIX);
    let doc = Whoami {
        principal: me.as_ref().map(|m| m.username.clone()),
        principal_id: me.as_ref().map(|m| m.id.clone()),
        admin_type: Some(s.admin_type),
        tenant: s
            .tenant_id
            .or_else(|| me.as_ref().and_then(|m| m.tenant_id.clone())),
        session_kind: if service_account {
            Some("service_account".into())
        } else {
            s.session_kind.map(|k| k.to_string())
        },
        scope: s.scope,
        permissions: me
            .as_ref()
            .map(|m| m.permissions.clone())
            .unwrap_or_default(),
        expires_at: s.expires_at,
        idle_expires_at: s.idle_expires_at,
        channel: s.channel,
        step_up_for_decisions: s.step_up_for_decisions.unwrap_or(false),
        profile: sel.name.clone(),
        read_only: sel.read_only,
        credential_source: source_name(&cred.source),
        control_plane: sel.require_control_plane()?.to_owned(),
        gateway: sel.gateway.clone(),
        edition,
    };
    ctx.emit(&doc).map_err(CommandError::into_cli)
}

// ------------------------------------------------------------------ helpers

fn run_auth(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let (kind, name) = match m.subcommand_name() {
        Some("admin-token") => (CredentialKind::Admin, "admin credential"),
        Some("runtime-key") => (CredentialKind::Runtime, "runtime key"),
        _ => return Err(CliError::usage("brutor auth admin-token | runtime-key").into()),
    };
    let headers = m
        .subcommand_matches("runtime-key")
        .is_some_and(|r| r.get_flag("mcp-headers"));
    helper(ctx, kind, name, headers).map_err(CommandError::from)
}

/// Print the credential of `kind` to a pipe.
fn helper(
    ctx: &mut Context<'_>,
    kind: CredentialKind,
    name: &str,
    mcp_headers: bool,
) -> Result<(), CliError> {
    let session = ctx.session;
    if session.host.terminals().stdout {
        return Err(CliError::usage(format!(
            "brutor auth prints the {name} to a pipe only, and standard output is a terminal"
        ))
        .with_hint(
            "it is for a tool's credential helper: `brutor auth ... | the-tool --token-stdin`",
        ));
    }
    if ctx.output.format.is_structured() {
        return Err(CliError::usage(
            "a credential helper prints the bare credential: it has no --output form",
        ));
    }
    let sel = session.selection()?.clone();
    let cred = match inherited_credential(session, kind, &sel.name)? {
        Some(c) => Some(c),
        None => session.credential(kind)?,
    };
    let cred = cred.ok_or_else(|| {
        CliError::new(
            CliCode::NoCredential,
            format!("the profile {:?} has no {name}", sel.name),
        )
        .with_detail("profile", sel.name.clone())
        .with_hint(match kind {
            CredentialKind::Admin => "`brutor login`",
            CredentialKind::Runtime => "`brutor login --runtime-key-stdin`",
        })
    })?;
    session.verbose(format!(
        "credential helper: the {name} of the profile {:?} (from {}{}) handed to the pipe, for parent process {}",
        sel.name,
        source_name(&cred.source),
        if kind == CredentialKind::Admin && sel.read_only {
            ", read-only"
        } else {
            ""
        },
        parent_pid(),
    ));
    ctx.flush();
    // The one place a credential is written: bare (or as the one header an
    // MCP client sends), to the pipe the caller holds.
    let text = if mcp_headers {
        zeroize::Zeroizing::new(
            serde_json::json!({"Authorization": format!("Bearer {}", cred.secret.expose())})
                .to_string(),
        )
    } else {
        zeroize::Zeroizing::new(cred.secret.expose().to_owned())
    };
    ctx.out
        .write_all(text.as_bytes())
        .and_then(|()| ctx.out.write_all(b"\n"))
        .and_then(|()| ctx.out.flush())
        .map_err(|e| {
            CliError::new(
                CliCode::OutputFailed,
                format!("cannot write the credential: {e}"),
            )
        })
}

/// The credential of `kind` the parent `brutor` read from the environment,
/// through the credential channel it opened for its external subcommand
/// (`crate::channel`). None when this process has no channel, when a
/// credential variable is set here (it wins), or when the channel does not
/// serve this kind or profile (the store is read). A channel that is
/// named but cannot be asked is an error: the parent's credential is never
/// silently replaced by the store's.
fn inherited_credential(
    session: &Session<'_>,
    kind: CredentialKind,
    profile: &str,
) -> Result<Option<Resolved>, CliError> {
    let env = session.host.env();
    if env.var_os(kind.env_var()).is_some() {
        return Ok(None);
    }
    let Some(at) = crate::channel::inherited(env.var_os(crate::channel::VAR)) else {
        return Ok(None);
    };
    let fail = |e: crate::channel::ChannelError| {
        CliError::new(CliCode::NoCredential, e.to_string())
            .with_detail("variable", crate::channel::VAR)
            .with_hint("the credential channel lives as long as the external subcommand that brutor started")
    };
    let at = at.map_err(fail)?;
    match crate::channel::ask(at, kind, profile).map_err(fail)? {
        crate::channel::Answer::Credential(secret) => {
            session.output.redactor.register(secret.expose());
            Ok(Some(Resolved {
                secret,
                source: Source::Parent,
            }))
        }
        crate::channel::Answer::NotServed => Ok(None),
    }
}

#[cfg(unix)]
fn parent_pid() -> String {
    std::os::unix::process::parent_id().to_string()
}

#[cfg(not(unix))]
fn parent_pid() -> String {
    "unknown".to_owned()
}
