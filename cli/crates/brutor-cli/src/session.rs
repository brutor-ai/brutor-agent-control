// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A run's connection to its servers: the profile, the credentials, the
//! transports, and what the control plane says about itself.
//!
//! On first use per process the session reads `GET /auth/info` (public) for
//! the edition and, signed in, `GET /version` for the version, the API
//! document's digest and the capabilities. Both are kept for the process
//! only. From them:
//!
//! * a `--tenant` against a Community server is refused;
//! * a server of another major.minor, or serving another API than the one
//!   this CLI was generated from, is one warning line (`--strict-version`:
//!   exit 12);
//! * the Community build against an Enterprise server says once a day per
//!   profile that an Enterprise build has more command groups;
//! * the [`FeatureGate`] of an extension's groups is the capabilities'.

use std::collections::BTreeMap;
use std::future::Future;
use std::io::Write;
use std::sync::{Mutex, OnceLock, PoisonError};

use brutor_api::{Method, Operation, Request};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client_id::ClientIdentity;
use crate::credentials::{self, CredentialError, CredentialKind, Resolved, Secret, Source};
use crate::error::{CliCode, CliError, HttpRefusal};
use crate::exit::Exit;
use crate::host::Host;
use crate::http::{Credential, HttpConfig, HttpFailure, HttpTransport, Log, LogEvent};
use crate::output::Output;
use crate::profile::{Flags, Origin, Selection, is_insecure_remote};
use crate::registry::{Availability, FeatureGate};
use crate::retry::RetryPolicy;

/// The API documents a build was generated from: name and digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiDocuments {
    /// Which build of `brutor` this is: `community` or `enterprise`.
    pub build: &'static str,
    /// The control plane's document.
    pub control_plane: (&'static str, &'static str),
    /// The gateway's document.
    pub runtime: (&'static str, &'static str),
}

/// The Community build's documents.
pub const COMMUNITY_DOCUMENTS: ApiDocuments = ApiDocuments {
    build: "community",
    control_plane: (
        "control-plane-community",
        brutor_api::control_plane::DOCUMENT_SHA256,
    ),
    runtime: ("core-community", brutor_api::runtime::DOCUMENT_SHA256),
};

const fn op(method: Method, path: &'static str, success: &'static [u16]) -> Operation {
    Operation {
        method,
        path,
        success,
        refusals: &[],
        pagination: None,
        marked_idempotent: false,
    }
}

/// The operations that start a session, before the generated client has a
/// credential to call with (their answers the generator cannot type: the
/// ledger records them refused, `untyped-answer`).
pub mod ops {
    use super::{Method, Operation, op};

    /// `GET /auth/info` (public).
    pub static AUTH_INFO: Operation = op(Method::Get, "/auth/info", &[200]);
    /// `GET /version`.
    pub static VERSION: Operation = op(Method::Get, "/version", &[200]);
    /// `GET /`: the installation's overview, with the gateway's URL.
    pub static ROOT: Operation = op(Method::Get, "/", &[200]);
    /// `GET /.well-known/brutor-address`: whose the control plane's address
    /// is, where every tenant has its own, with the gateway's.
    pub static ADDRESS: Operation = op(Method::Get, "/.well-known/brutor-address", &[200]);
    /// `GET /v1/version` on the gateway (any valid credential).
    pub static RUNTIME_VERSION: Operation = op(Method::Get, "/v1/version", &[200]);
    /// `GET /v1/auth/info` on the gateway (public).
    pub static RUNTIME_AUTH_INFO: Operation = op(Method::Get, "/v1/auth/info", &[200]);
    /// `GET /health` on the gateway.
    pub static GATEWAY_HEALTH: Operation = op(Method::Get, "/health", &[200, 503]);
}

/// `GET /auth/info`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct AuthInfo {
    /// `community` or `enterprise`.
    pub edition: String,
    /// The sign-in methods the server serves.
    #[serde(default)]
    pub sign_in: Vec<SignInMethod>,
}

/// One sign-in method of `/auth/info`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SignInMethod {
    /// `password` or `device`.
    pub method: String,
    /// The administrator it is for (`null` for the device sign-in).
    #[serde(default)]
    pub admin_type: Option<String>,
    /// Where it starts.
    pub endpoint: String,
    /// The kinds of session it issues (`console`, `cli`). A system
    /// administrator's password sign-in issues no `cli` session: its CLI
    /// session comes from the device sign-in only.
    #[serde(default)]
    pub client_kinds: Vec<String>,
}

impl AuthInfo {
    /// The password sign-in of `admin_type`, when the server lists one.
    pub fn password_for(&self, admin_type: &str) -> Option<&SignInMethod> {
        self.sign_in
            .iter()
            .find(|s| s.method == "password" && s.admin_type.as_deref() == Some(admin_type))
    }

    /// Whether the server says the password sign-in of `admin_type` issues
    /// no CLI session (a server that lists no kinds says nothing).
    pub fn password_refuses_cli(&self, admin_type: &str) -> bool {
        self.password_for(admin_type).is_some_and(|m| {
            !m.client_kinds.is_empty() && !m.client_kinds.iter().any(|k| k == "cli")
        })
    }
}

/// The API document a server serves.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct ApiDocument {
    /// Its name (`control-plane-community`).
    pub document: String,
    /// The SHA-256 of its canonical text.
    pub sha256: String,
}

/// One feature of `/version`.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub struct FeatureCapability {
    /// The server is composed of it.
    pub available: bool,
    /// The licence grants it (`null`: no licence).
    #[serde(default)]
    pub licensed: Option<bool>,
}

/// `GET /version` (control plane) and `GET /v1/version` (gateway).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ServerVersion {
    /// The version.
    pub version: String,
    /// `community` or `enterprise`.
    pub edition: String,
    /// The API document it serves.
    #[serde(default)]
    pub api: Option<ApiDocument>,
    /// Every Enterprise feature, by id.
    #[serde(default)]
    pub features: BTreeMap<String, FeatureCapability>,
}

/// How a server compares with this CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compat {
    /// Same major.minor.
    pub version: bool,
    /// The server serves the document this CLI was generated from
    /// (`None`: it serves another edition's document, or names none).
    pub api: Option<bool>,
    /// The server serves the Enterprise document and this is the Community build.
    pub enterprise_server: bool,
}

impl Compat {
    /// Whether anything differs that `--strict-version` refuses.
    pub fn mismatch(&self) -> bool {
        !self.version || self.api == Some(false)
    }
}

/// The major and minor of a version (`0.12` of `0.12.3-rc1`).
pub fn major_minor(version: &str) -> Option<(u64, u64)> {
    let mut parts = version
        .trim()
        .trim_start_matches('v')
        .split(['.', '-', '+']);
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// Compare `server` with this build, generated from `expected`.
pub fn compare(server: &ServerVersion, expected: (&str, &str)) -> Compat {
    let mine = major_minor(env!("CARGO_PKG_VERSION"));
    let version = mine.is_some() && mine == major_minor(&server.version);
    let (name, digest) = expected;
    let (api, enterprise_server) = match &server.api {
        Some(a) if a.document == name => (Some(a.sha256 == digest), false),
        Some(a) => (
            None,
            a.document.ends_with("-enterprise") && name.ends_with("-community"),
        ),
        None => (None, false),
    };
    Compat {
        version,
        api,
        enterprise_server,
    }
}

/// The error a call of the generated client (or of a bootstrap operation) ended in.
pub fn api_error(e: brutor_api::Error) -> CliError {
    match e {
        brutor_api::Error::Transport { operation, source } => {
            match source.downcast::<HttpFailure>() {
                Ok(f) => {
                    CliError::transport(f.failure, f.message).with_operation(operation.to_string())
                }
                Err(other) => CliError::new(CliCode::Network, other.to_string())
                    .with_operation(operation.to_string()),
            }
        }
        brutor_api::Error::Refused(r) => {
            let op = r.operation.to_string();
            let mut err = CliError::from_response(HttpRefusal {
                status: r.status,
                body: &r.body,
                request_id: r.request_id(),
                operation: Some(&op),
            });
            // A route this server does not have: a 404 or 405 the document
            // does not declare, with the framework's own body.
            let route_miss = !r.documented
                && matches!(r.status, 404 | 405)
                && (r.body.is_empty()
                    || r.json().is_some_and(|v| {
                        v.get("detail")
                            .and_then(Value::as_str)
                            .is_some_and(|d| d == "Not Found" || d == "Method Not Allowed")
                    }));
            if route_miss {
                err = CliError::new(
                    CliCode::NotAvailable,
                    format!("this server has no {op}: it is older or newer than this CLI"),
                )
                .with_operation(op)
                .with_detail("http_status", r.status)
                .with_hint("`brutor version` compares the server with this CLI");
            }
            err
        }
        brutor_api::Error::Decode {
            operation,
            status,
            message,
        } => CliError::new(
            CliCode::InvalidResponse,
            format!(
                "the answer of {operation} (status {status}) is not what it documents: {message}"
            ),
        )
        .with_operation(operation.to_string()),
        brutor_api::Error::Encode { operation, message } => {
            CliError::usage(format!("{operation}: {message}")).with_operation(operation.to_string())
        }
    }
}

/// The error a credential store ended in.
pub fn credential_error(e: CredentialError) -> CliError {
    match &e {
        CredentialError::KeychainUnavailable { env_var, .. } => {
            CliError::new(CliCode::KeychainUnavailable, e.to_string())
                .with_detail("variable", *env_var)
                .with_hint(format!(
                    "use {env_var} for this process, or sign in again with --insecure-file-storage"
                ))
        }
        CredentialError::InsecurePermissions { .. }
        | CredentialError::NotARegularFile { .. }
        | CredentialError::CorruptStored { .. }
        | CredentialError::Io { .. } => CliError::new(CliCode::InvalidFile, e.to_string()),
        CredentialError::EmptyEnvironment(v)
        | CredentialError::EnvironmentNotUnicode(v)
        | CredentialError::InvalidEnvironment { var: v, .. } => {
            CliError::usage(e.to_string()).with_detail("variable", *v)
        }
        _ => CliError::usage(e.to_string()),
    }
}

/// The day number (days since 1970) of now.
fn today() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

/// A run's servers and credentials.
pub struct Session<'a> {
    /// The machine.
    pub host: &'a dyn Host,
    /// The output contract (its redactor learns every credential the session holds).
    pub output: &'a Output,
    /// The selection flags given.
    pub flags: Flags,
    /// The documents this build was generated from.
    pub documents: ApiDocuments,
    /// Who the CLI says it is.
    pub identity: ClientIdentity,
    /// The retry backoff (tests shorten it).
    pub retry: RetryPolicy,
    selection: OnceLock<Result<Selection, CliError>>,
    auth_info: OnceLock<Result<AuthInfo, CliError>>,
    version: OnceLock<Result<Option<ServerVersion>, CliError>>,
    connected: OnceLock<Result<(), CliError>>,
    runtime: OnceLock<Result<tokio::runtime::Runtime, String>>,
    log: Log,
    notes: Mutex<Vec<String>>,
    warned_http: OnceLock<()>,
    warned_insecure_file: OnceLock<()>,
}

impl std::fmt::Debug for Session<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

impl<'a> Session<'a> {
    /// A session of `host`, writing through `output`.
    pub fn new(
        host: &'a dyn Host,
        output: &'a Output,
        flags: Flags,
        documents: ApiDocuments,
    ) -> Self {
        Self {
            identity: ClientIdentity::detect(host.env()),
            host,
            output,
            flags,
            documents,
            retry: RetryPolicy::default(),
            selection: OnceLock::new(),
            auth_info: OnceLock::new(),
            version: OnceLock::new(),
            connected: OnceLock::new(),
            runtime: OnceLock::new(),
            log: Log::default(),
            notes: Mutex::new(Vec::new()),
            warned_http: OnceLock::new(),
            warned_insecure_file: OnceLock::new(),
        }
    }

    /// A note for stderr, written at the next [`Self::flush`].
    pub fn note(&self, note: impl Into<String>) {
        self.notes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(note.into());
    }

    /// Write the request log (`--verbose`) and the notes so far.
    pub fn flush(&self, err: &mut dyn Write) {
        let events: Vec<LogEvent> =
            std::mem::take(&mut *self.log.lock().unwrap_or_else(PoisonError::into_inner));
        for e in events {
            match e {
                LogEvent::Request {
                    method,
                    url,
                    headers,
                } => {
                    let h: Vec<(&str, &str)> = headers
                        .iter()
                        .map(|(n, v)| (n.as_str(), v.as_str()))
                        .collect();
                    self.output.log_request(err, &method, &url, &h);
                }
                LogEvent::Response { status, headers } => {
                    let h: Vec<(&str, &str)> = headers
                        .iter()
                        .map(|(n, v)| (n.as_str(), v.as_str()))
                        .collect();
                    self.output.log_response(err, status, &h);
                }
                LogEvent::Note(n) => self.output.verbose(err, &n),
            }
        }
        let notes = std::mem::take(&mut *self.notes.lock().unwrap_or_else(PoisonError::into_inner));
        for n in notes {
            self.output.note(err, &format!("brutor: {n}"));
        }
    }

    /// A line in the `--verbose` log.
    pub fn verbose(&self, line: impl Into<String>) {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(LogEvent::Note(line.into()));
    }

    /// The profile and servers.
    pub fn selection(&self) -> Result<&Selection, CliError> {
        self.selection
            .get_or_init(|| Selection::resolve(&self.flags, self.host.env()))
            .as_ref()
            .map_err(Clone::clone)
    }

    /// Fix the selection before anything reads it (`brutor login URL` names
    /// the control plane on its command line). Refused once it was read.
    pub fn preselect(&self, selection: Selection) -> Result<(), CliError> {
        self.selection
            .set(Ok(selection))
            .map_err(|_| CliError::unexpected("the profile was read before the sign-in chose it"))
    }

    /// Run `future` to completion.
    pub fn block_on<F: Future>(&self, future: F) -> Result<F::Output, CliError> {
        let rt = self
            .runtime
            .get_or_init(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(|e| CliError::unexpected(format!("cannot start the I/O runtime: {e}")))?;
        Ok(rt.block_on(future))
    }

    /// Run a call of the generated client.
    pub fn run<T, F>(&self, future: F) -> Result<T, CliError>
    where
        F: Future<Output = Result<T, brutor_api::Error>>,
    {
        self.block_on(future)?.map_err(api_error)
    }

    /// A transport to `base` with `credential`.
    pub fn transport(&self, base: &str, credential: Credential) -> Result<HttpTransport, CliError> {
        let sel = self.selection()?;
        if !matches!(credential, Credential::None) && is_insecure_remote(base) {
            self.warned_http.get_or_init(|| {
                self.note(format!(
                    "warning: {base} is plain HTTP: the credential crosses the network unencrypted; use https"
                ));
            });
        }
        let ca_pem = match &sel.ca_file {
            Some(p) => Some(std::fs::read(p).map_err(|e| {
                CliError::new(
                    CliCode::InvalidFile,
                    format!("ca_file {}: {e}", p.display()),
                )
            })?),
            None => None,
        };
        HttpTransport::new(
            HttpConfig {
                base: base.to_owned(),
                credential,
                identity: self.identity.clone(),
                timeout: self.output.timeout,
                ca_pem,
                policy: self.retry,
            },
            self.log.clone(),
        )
        .map_err(|f| CliError::transport(f.failure, f.message))
    }

    /// Call a bootstrap operation and decode its JSON answer.
    pub fn call_json<B: Serialize, T: DeserializeOwned>(
        &self,
        transport: &HttpTransport,
        operation: &'static Operation,
        body: Option<&B>,
    ) -> Result<T, CliError> {
        let mut request = Request::new(operation, operation.path.to_owned(), "application/json");
        if let Some(b) = body {
            request.body = brutor_api::support::json_body(operation, b).map_err(api_error)?;
        }
        self.run(async {
            let r = brutor_api::support::send(transport, request).await?;
            brutor_api::support::decode_json(operation, r)
        })
    }

    /// The control plane's `/auth/info`, once per process.
    pub fn auth_info(&self) -> Result<&AuthInfo, CliError> {
        self.auth_info
            .get_or_init(|| {
                let cp = self.selection()?.require_control_plane()?.to_owned();
                let t = self.transport(&cp, Credential::None)?;
                self.call_json::<(), AuthInfo>(&t, &ops::AUTH_INFO, None)
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    /// Register a credential with the redactor, and say where it came from
    /// when that deserves a warning: once per run, however many calls the
    /// command makes with it.
    fn adopt(&self, resolved: Resolved) -> Resolved {
        self.output.redactor.register(resolved.secret.expose());
        if let Some(w) = resolved.warning() {
            self.warned_insecure_file
                .get_or_init(|| self.note(format!("warning: {w}")));
        }
        resolved
    }

    /// The profile's credential of `kind`: the variable, else the store.
    pub fn credential(&self, kind: CredentialKind) -> Result<Option<Resolved>, CliError> {
        let sel = self.selection()?;
        let env = self.host.env();
        if kind == CredentialKind::Admin && sel.read_only && env.var_os(kind.env_var()).is_some() {
            return Err(CliError::new(
                CliCode::PermissionDenied,
                format!(
                    "the profile {:?} is read-only and BRUTOR_TOKEN carries a credential brutor cannot hold to read-only",
                    sel.name
                ),
            )
            .with_detail("profile", sel.name.clone())
            .with_hint("unset BRUTOR_TOKEN, or use a profile that is not read-only"));
        }
        // The variable needs no store and no control plane; a store that cannot
        // open does not hide it.
        if let Some(found) = credentials::from_environment(kind, env).map_err(credential_error)? {
            return Ok(Some(self.adopt(found)));
        }
        let account = sel.account()?;
        let store = self
            .host
            .store(sel.storage.policy())
            .map_err(credential_error)?;
        credentials::resolve(kind, &account, env, store.as_ref())
            .map(|r| r.map(|r| self.adopt(r)))
            .map_err(credential_error)
    }

    /// The admin credential, or the error that says to sign in.
    pub fn require_admin_credential(&self) -> Result<Resolved, CliError> {
        let sel = self.selection()?;
        self.credential(CredentialKind::Admin)?.ok_or_else(|| {
            CliError::new(
                CliCode::NoCredential,
                format!(
                    "not signed in: the profile {:?} has no admin credential",
                    sel.name
                ),
            )
            .with_detail("profile", sel.name.clone())
            .with_hint("`brutor login`, or set BRUTOR_TOKEN")
        })
    }

    /// A transport to the control plane with the admin credential.
    pub fn admin_transport(&self) -> Result<HttpTransport, CliError> {
        let cred = self.require_admin_credential()?;
        let cp = self.selection()?.require_control_plane()?.to_owned();
        self.transport(&cp, Credential::Bearer(cred.secret))
    }

    /// The control plane's `/version`, once per process (`None`: not signed in).
    pub fn server_version(&self) -> Result<Option<&ServerVersion>, CliError> {
        self.version
            .get_or_init(|| {
                if self.credential(CredentialKind::Admin)?.is_none() {
                    return Ok(None);
                }
                let t = self.admin_transport()?;
                self.call_json::<(), ServerVersion>(&t, &ops::VERSION, None)
                    .map(Some)
            })
            .as_ref()
            .map(Option::as_ref)
            .map_err(Clone::clone)
    }

    /// The checks of a first use: the edition, the tenant, the version.
    pub fn connect(&self) -> Result<(), CliError> {
        self.connected.get_or_init(|| self.check_server()).clone()
    }

    fn check_server(&self) -> Result<(), CliError> {
        let sel = self.selection()?;
        let info = self.auth_info()?;
        if info.edition == "community"
            && matches!(sel.tenant_origin, Origin::Flag | Origin::Environment)
        {
            return Err(CliError::usage(
                "--tenant (or BRUTOR_TENANT) is for an Enterprise system administrator: \
                 this Community server has one tenant",
            )
            .with_detail("edition", "community"));
        }
        let v = match self.server_version() {
            Ok(Some(v)) => v,
            Ok(None) => return Ok(()),
            // A credential that may not read the version (a service account
            // with just what its job needs): its commands still run, the
            // versions are not compared. --strict-version asked for the
            // comparison, so it keeps the refusal.
            Err(e) if e.exit == Exit::PermissionDenied && !sel.strict_version => {
                self.note(
                    "warning: this credential may not read the control plane's version (it needs \
                     gateway:status:read): the versions were not compared",
                );
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let compat = compare(v, self.documents.control_plane);
        let mine = env!("CARGO_PKG_VERSION");
        if compat.mismatch() && sel.strict_version {
            return Err(CliError::new(
                CliCode::NotAvailable,
                format!(
                    "--strict-version: the control plane runs {} ({}), this CLI is {mine}",
                    v.version,
                    if compat.api == Some(false) {
                        "another API"
                    } else {
                        "another version"
                    }
                ),
            )
            .with_detail("server_version", v.version.clone())
            .with_detail("cli_version", mine)
            .with_hint("install the CLI of the server's version: `brutor version` compares them"));
        }
        if !compat.version {
            self.note(format!(
                "warning: the control plane runs {}, this CLI is {mine}: only the same major.minor is supported",
                v.version
            ));
        } else if compat.api == Some(false) {
            self.note(
                "warning: the server's API differs from this CLI's; commands still run, an operation the server lacks exits 12",
            );
        }
        if compat.enterprise_server {
            self.enterprise_notice(&sel.name);
        }
        Ok(())
    }

    /// Once a day per profile: an Enterprise build has more groups. A run
    /// with `--quiet` writes no note, so it leaves the day's notice to the
    /// next run that does.
    fn enterprise_notice(&self, profile: &str) {
        if self.output.quiet {
            return;
        }
        let Ok(dir) = crate::paths::state_dir(self.host.env()) else {
            return;
        };
        let path = dir.join("notices.json");
        let mut seen: BTreeMap<String, u64> = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let key = format!("enterprise_build:{profile}");
        let day = today();
        if seen.get(&key) == Some(&day) {
            return;
        }
        self.note(
            "this server is the Enterprise Edition: the Enterprise build of brutor has more command groups",
        );
        seen.insert(key, day);
        if std::fs::create_dir_all(&dir).is_ok()
            && let Ok(text) = serde_json::to_vec(&seen)
        {
            let _ = std::fs::write(&path, text);
        }
    }

    /// The generated control plane client, signed in and checked.
    pub fn admin(&self) -> Result<brutor_api::control_plane::Client<HttpTransport>, CliError> {
        let t = self.admin_transport()?;
        self.connect()?;
        Ok(brutor_api::control_plane::Client::new(t))
    }

    /// The runtime credential's transport to the gateway, when the profile has both.
    pub fn runtime_transport(&self) -> Result<Option<HttpTransport>, CliError> {
        let Some(gw) = self.selection()?.gateway.clone() else {
            return Ok(None);
        };
        match self.credential(CredentialKind::Runtime)? {
            Some(r) => Ok(Some(self.transport(&gw, Credential::ApiKey(r.secret))?)),
            None => Ok(None),
        }
    }

    /// Store `secret` as the profile's credential of `kind`, registering it with the redactor.
    pub fn store_credential(
        &self,
        kind: CredentialKind,
        secret: &Secret,
        policy: credentials::StoragePolicy,
    ) -> Result<Source, CliError> {
        self.output.redactor.register(secret.expose());
        let sel = self.selection()?;
        let account = sel.account()?;
        let store = self.host.store(policy).map_err(credential_error)?;
        store
            .set(kind, &account, secret)
            .map_err(credential_error)?;
        Ok(match store.location() {
            credentials::StoreLocation::Keychain => Source::Keychain,
            credentials::StoreLocation::InsecureFile(p) => Source::InsecureFile(p),
        })
    }
}

impl FeatureGate for Session<'_> {
    fn availability(&self, feature: &str) -> Availability {
        // Never an error: a gate that cannot ask leaves the feature unknown.
        match self.server_version() {
            Ok(Some(v)) => match v.features.get(feature) {
                Some(c) if !c.available => Availability::NotInEdition,
                Some(c) if c.licensed == Some(false) => Availability::NotLicensed,
                Some(_) => Availability::Available,
                None => Availability::NotInEdition,
            },
            Ok(None) => match self.auth_info() {
                Ok(i) if i.edition == "community" => Availability::NotInEdition,
                _ => Availability::Unknown,
            },
            Err(_) => Availability::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(version: &str, doc: &str, sha: &str) -> ServerVersion {
        ServerVersion {
            version: version.into(),
            edition: "community".into(),
            api: Some(ApiDocument {
                document: doc.into(),
                sha256: sha.into(),
            }),
            features: BTreeMap::new(),
        }
    }

    #[test]
    fn versions() {
        assert_eq!(major_minor("0.12.3"), Some((0, 12)));
        assert_eq!(major_minor("v1.2.0-rc1"), Some((1, 2)));
        assert_eq!(major_minor("1"), None);
        assert_eq!(major_minor("x.y"), None);
    }

    #[test]
    fn comparisons() {
        let mine = env!("CARGO_PKG_VERSION");
        let exp = ("control-plane-community", "abc");
        let same = compare(&v(mine, "control-plane-community", "abc"), exp);
        assert!(!same.mismatch() && same.version && same.api == Some(true));
        let digest = compare(&v(mine, "control-plane-community", "def"), exp);
        assert!(digest.mismatch() && digest.api == Some(false));
        let old = compare(&v("0.1.0", "control-plane-community", "abc"), exp);
        assert!(old.mismatch() && !old.version);
        let ent = compare(&v(mine, "control-plane-enterprise", "zzz"), exp);
        assert!(!ent.mismatch() && ent.enterprise_server && ent.api.is_none());
    }

    #[test]
    fn a_route_miss_is_not_available_and_a_documented_404_is_not_found() {
        static OP: Operation = op(Method::Get, "/v1/admin/x", &[200]);
        let refused = |status, body: &str, documented| {
            api_error(brutor_api::Error::Refused(brutor_api::Refusal {
                operation: &OP,
                status,
                documented,
                content_type: Some("application/json".into()),
                headers: vec![],
                body: body.as_bytes().to_vec(),
            }))
        };
        assert_eq!(
            refused(404, r#"{"detail":"Not Found"}"#, false).code,
            "not_available"
        );
        assert_eq!(refused(405, "", false).exit.code(), 12);
        assert_eq!(
            refused(404, r#"{"detail":"no such run"}"#, false).code,
            "not_found"
        );
        assert_eq!(
            refused(404, r#"{"detail":"Not Found"}"#, true).code,
            "not_found"
        );
    }

    #[test]
    fn keychain_absent_is_its_own_refusal() {
        let e = credential_error(CredentialError::KeychainUnavailable {
            detail: "no secret service".into(),
            env_var: "BRUTOR_TOKEN",
        });
        assert_eq!(e.code, "keychain_unavailable");
        assert!(e.message.contains("BRUTOR_TOKEN"));
        assert!(e.message.contains("--insecure-file-storage"));
    }
}
