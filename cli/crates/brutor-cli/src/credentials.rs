// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Credentials: the OS keychain, an environment variable for one process, or,
//! only when asked, a file readable by its owner alone.
//!
//! A profile holds two credentials, one per plane: the **admin** credential
//! for the control plane (a CLI session or a service-account token) and the
//! **runtime** credential for the gateway (a resource group's API key). Each
//! is one keychain item: service [`CredentialKind::service`], account
//! `<profile>@<control plane URL>` ([`Account`]).
//!
//! Where they come from, in order ([`resolve`]):
//!
//! 1. the kind's environment variable (`BRUTOR_TOKEN`, `BRUTOR_API_KEY`):
//!    used for this process and never stored. Set but empty is an error, not
//!    "unset": a CI secret that expanded to nothing must not fall through to
//!    some other stored credential;
//! 2. the store the caller opened ([`open`]): the OS keychain (macOS
//!    Keychain, Windows Credential Manager, the Secret Service on Linux), or
//!    the insecure file when the person asked for it.
//!
//! No silent fallback: where no keychain is reachable (a headless Linux
//! session without a Secret Service), storing fails with
//! [`CredentialError::KeychainUnavailable`], which names the environment
//! variable and the explicit file option. A credential read from the file
//! carries a warning for every use ([`Resolved::warning`]).
//!
//! A credential never appears in a `Debug` rendering or an error message.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::env::Env;
use crate::paths::{self, NoBaseDir};

/// The keychain service of the admin credential.
pub const KEYCHAIN_SERVICE: &str = "ai.brutor.cli";
/// The keychain service of the runtime credential.
pub const RUNTIME_KEYCHAIN_SERVICE: &str = "ai.brutor.cli.runtime";
/// The insecure file's name, in the configuration directory.
pub const CREDENTIALS_FILE: &str = "credentials";
/// The longest credential accepted, in bytes.
pub const MAX_SECRET_BYTES: usize = 8192;

/// Which of a profile's two credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CredentialKind {
    /// The control plane credential: a CLI session or a service-account token.
    Admin,
    /// The gateway credential: a resource group's API key.
    Runtime,
}

impl CredentialKind {
    /// Both kinds.
    pub const ALL: [CredentialKind; 2] = [CredentialKind::Admin, CredentialKind::Runtime];

    /// The keychain service this kind is stored under.
    pub fn service(self) -> &'static str {
        match self {
            CredentialKind::Admin => KEYCHAIN_SERVICE,
            CredentialKind::Runtime => RUNTIME_KEYCHAIN_SERVICE,
        }
    }

    /// The environment variable that supplies this kind for one process.
    pub fn env_var(self) -> &'static str {
        match self {
            CredentialKind::Admin => "BRUTOR_TOKEN",
            CredentialKind::Runtime => "BRUTOR_API_KEY",
        }
    }
}

/// A credential's value. Not `Display`; `Debug` redacts it; zeroed on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// A credential, refused when empty, longer than [`MAX_SECRET_BYTES`], or
    /// holding whitespace or a control character (no token has one; a value
    /// with a newline would also split an HTTP header).
    pub fn new(value: impl Into<String>) -> Result<Self, CredentialError> {
        let value = Zeroizing::new(value.into());
        if value.is_empty() {
            return Err(CredentialError::EmptySecret);
        }
        if value.len() > MAX_SECRET_BYTES {
            return Err(CredentialError::SecretTooLong {
                max: MAX_SECRET_BYTES,
            });
        }
        if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(CredentialError::SecretCharacters);
        }
        Ok(Secret(value))
    }

    /// The value, for the one place that sends it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// The keychain account of a profile: `<profile>@<control plane URL>`, the
/// URL normalized (lower-case scheme and host, no default port, no trailing
/// slash), so `HTTP://Host:80/` and `http://host` are one account.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Account(String);

impl Account {
    /// The account of `profile` against `control_plane`.
    pub fn new(profile: &str, control_plane: &str) -> Result<Self, CredentialError> {
        validate_profile(profile)?;
        let url = normalize_control_plane(control_plane)?;
        Ok(Account(format!("{profile}@{url}")))
    }

    /// The account string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A profile name: 1 to 64 of `A-Z a-z 0-9 _ . -`, starting with a letter or
/// digit.
pub fn validate_profile(profile: &str) -> Result<(), CredentialError> {
    let ok = (1..=64).contains(&profile.len())
        && profile
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && profile
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if ok {
        Ok(())
    } else {
        Err(CredentialError::InvalidProfile(profile.to_owned()))
    }
}

fn normalize_control_plane(raw: &str) -> Result<String, CredentialError> {
    let bad = |reason: &'static str| CredentialError::InvalidControlPlane {
        url: raw.to_owned(),
        reason,
    };
    let url = url::Url::parse(raw.trim()).map_err(|_| bad("not a URL"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(bad("the scheme must be http or https"));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(bad("no host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad("a URL with a user name or password"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(bad("a URL with a query or fragment"));
    }
    let mut out = url.origin().ascii_serialization();
    out.push_str(url.path().trim_end_matches('/'));
    Ok(out)
}

/// Where a store keeps credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreLocation {
    /// The OS keychain.
    Keychain,
    /// The insecure file at this path.
    InsecureFile(PathBuf),
}

/// A place that keeps credentials.
pub trait SecretStore: fmt::Debug {
    /// Where this store keeps them.
    fn location(&self) -> StoreLocation;
    /// The credential of `kind` for `account`, `None` when there is none.
    fn get(
        &self,
        kind: CredentialKind,
        account: &Account,
    ) -> Result<Option<Secret>, CredentialError>;
    /// Store (or replace) the credential of `kind` for `account`.
    fn set(
        &self,
        kind: CredentialKind,
        account: &Account,
        secret: &Secret,
    ) -> Result<(), CredentialError>;
    /// Remove it; `false` when there was none.
    fn delete(&self, kind: CredentialKind, account: &Account) -> Result<bool, CredentialError>;
}

/// How the person chose to keep credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StoragePolicy {
    /// The OS keychain; refuse where there is none.
    #[default]
    Keychain,
    /// The file `credentials` in the configuration directory, mode 0600, with a
    /// warning on every use (`--insecure-file-storage`).
    InsecureFile,
}

/// The store of `policy`.
pub fn open(policy: StoragePolicy, env: &dyn Env) -> Result<Box<dyn SecretStore>, CredentialError> {
    Ok(match policy {
        StoragePolicy::Keychain => Box::new(Keychain),
        StoragePolicy::InsecureFile => Box::new(InsecureFile::new(
            paths::config_dir(env)?.join(CREDENTIALS_FILE),
        )),
    })
}

/// Where a resolved credential came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The named environment variable (never stored).
    Environment(&'static str),
    /// The OS keychain.
    Keychain,
    /// The insecure file at this path.
    InsecureFile(PathBuf),
    /// The parent `brutor`'s environment, through the credential channel it
    /// opened for its external subcommand (`crate::channel`).
    Parent,
}

/// A credential and where it came from.
#[derive(Debug, Clone)]
pub struct Resolved {
    /// The value.
    pub secret: Secret,
    /// Its source.
    pub source: Source,
}

impl Resolved {
    /// The warning to show for this use, when it came from the insecure file.
    pub fn warning(&self) -> Option<String> {
        match &self.source {
            Source::InsecureFile(path) => Some(format!(
                "the credential was read from {}, a file on disk rather than the OS keychain \
                 (--insecure-file-storage); anyone who can read it as you can use it",
                path.display()
            )),
            Source::Environment(_) | Source::Keychain | Source::Parent => None,
        }
    }
}

/// The credential the kind's environment variable holds (`None`: not set).
/// It needs no store, and so no account: who has only a gateway and a key
/// need not know the control plane's address.
pub fn from_environment(
    kind: CredentialKind,
    env: &dyn Env,
) -> Result<Option<Resolved>, CredentialError> {
    let var = kind.env_var();
    let Some(value) = env.var_os(var) else {
        return Ok(None);
    };
    if value.is_empty() {
        return Err(CredentialError::EmptyEnvironment(var));
    }
    let value = value
        .into_string()
        .map_err(|_| CredentialError::EnvironmentNotUnicode(var))?;
    let secret = Secret::new(value).map_err(|e| CredentialError::InvalidEnvironment {
        var,
        reason: Box::new(e),
    })?;
    Ok(Some(Resolved {
        secret,
        source: Source::Environment(var),
    }))
}

/// The credential of `kind` for `account`: the kind's environment variable,
/// else the store's. `None` when neither has one.
pub fn resolve(
    kind: CredentialKind,
    account: &Account,
    env: &dyn Env,
    store: &dyn SecretStore,
) -> Result<Option<Resolved>, CredentialError> {
    if let Some(found) = from_environment(kind, env)? {
        return Ok(Some(found));
    }
    let source = match store.location() {
        StoreLocation::Keychain => Source::Keychain,
        StoreLocation::InsecureFile(path) => Source::InsecureFile(path),
    };
    Ok(store
        .get(kind, account)?
        .map(|secret| Resolved { secret, source }))
}

// ---------------------------------------------------------------------------
// The OS keychain

/// The OS keychain: macOS Keychain, Windows Credential Manager, the Secret
/// Service on Linux. Elsewhere every call is [`CredentialError::KeychainUnavailable`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Keychain;

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
mod os_keychain {
    use super::{Account, CredentialError, CredentialKind, Secret};

    pub(super) fn entry(
        kind: CredentialKind,
        account: &Account,
    ) -> Result<keyring::AutoEntry, CredentialError> {
        keyring::AutoEntry::new(kind.service(), account.as_str()).map_err(|e| map(kind, e))
    }

    pub(super) fn get(
        kind: CredentialKind,
        account: &Account,
    ) -> Result<Option<Secret>, CredentialError> {
        match entry(kind, account)?.get_password() {
            Ok(value) => Secret::new(value)
                .map(Some)
                .map_err(|_| CredentialError::CorruptStored {
                    location: "the OS keychain".into(),
                }),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(map(kind, e)),
        }
    }

    pub(super) fn set(
        kind: CredentialKind,
        account: &Account,
        secret: &Secret,
    ) -> Result<(), CredentialError> {
        entry(kind, account)?
            .set_password(secret.expose())
            .map_err(|e| map(kind, e))
    }

    pub(super) fn delete(kind: CredentialKind, account: &Account) -> Result<bool, CredentialError> {
        match entry(kind, account)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(map(kind, e)),
        }
    }

    /// The keychain's errors, without the secret (keyring's errors never
    /// carry it; `BadEncoding` carries the stored bytes, which are dropped here).
    pub(super) fn map(kind: CredentialKind, e: keyring::Error) -> CredentialError {
        match e {
            keyring::Error::NoStorageAccess(inner) | keyring::Error::PlatformFailure(inner) => {
                CredentialError::KeychainUnavailable {
                    detail: inner.to_string(),
                    env_var: kind.env_var(),
                }
            }
            keyring::Error::TooLong(attribute, limit) => CredentialError::Keychain {
                detail: format!("the {attribute} is longer than the keychain's limit of {limit}"),
            },
            keyring::Error::BadEncoding(_) => CredentialError::CorruptStored {
                location: "the OS keychain".into(),
            },
            keyring::Error::Ambiguous(found) => CredentialError::Keychain {
                detail: format!("{} keychain items match this account", found.len()),
            },
            keyring::Error::Invalid(attribute, reason) => CredentialError::Keychain {
                detail: format!("invalid {attribute}: {reason}"),
            },
            keyring::Error::NoEntry => CredentialError::Keychain {
                detail: "no keychain item".into(),
            },
            other => CredentialError::Keychain {
                detail: other.to_string(),
            },
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
impl SecretStore for Keychain {
    fn location(&self) -> StoreLocation {
        StoreLocation::Keychain
    }
    fn get(
        &self,
        kind: CredentialKind,
        account: &Account,
    ) -> Result<Option<Secret>, CredentialError> {
        os_keychain::get(kind, account)
    }
    fn set(
        &self,
        kind: CredentialKind,
        account: &Account,
        secret: &Secret,
    ) -> Result<(), CredentialError> {
        os_keychain::set(kind, account, secret)
    }
    fn delete(&self, kind: CredentialKind, account: &Account) -> Result<bool, CredentialError> {
        os_keychain::delete(kind, account)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
impl SecretStore for Keychain {
    fn location(&self) -> StoreLocation {
        StoreLocation::Keychain
    }
    fn get(&self, kind: CredentialKind, _: &Account) -> Result<Option<Secret>, CredentialError> {
        Err(unsupported(kind))
    }
    fn set(&self, kind: CredentialKind, _: &Account, _: &Secret) -> Result<(), CredentialError> {
        Err(unsupported(kind))
    }
    fn delete(&self, kind: CredentialKind, _: &Account) -> Result<bool, CredentialError> {
        Err(unsupported(kind))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn unsupported(kind: CredentialKind) -> CredentialError {
    CredentialError::KeychainUnavailable {
        detail: "this platform has no supported OS keychain".into(),
        env_var: kind.env_var(),
    }
}

// ---------------------------------------------------------------------------
// The insecure file

/// The file store: one JSON object `{service: {account: secret}}`, mode 0600
/// in a 0700 directory on Unix. Refused on read when the file is not a
/// regular file (a symbolic link included) or anyone but its owner may read
/// or write it. Every write takes an exclusive lock on `<file>.lock`, writes a
/// new file beside it and renames it into place, so a crash or a concurrent
/// write never leaves half a file or loses another profile's credential.
#[derive(Debug, Clone)]
pub struct InsecureFile {
    path: PathBuf,
}

type FileContents = BTreeMap<String, BTreeMap<String, Zeroizing<String>>>;

impl InsecureFile {
    /// The store at `path`.
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Its path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn io(&self, source: io::Error) -> CredentialError {
        CredentialError::Io {
            path: self.path.clone(),
            source,
        }
    }

    fn lock(&self) -> Result<File, CredentialError> {
        let dir = self
            .path
            .parent()
            .ok_or_else(|| self.io(io::ErrorKind::InvalidInput.into()))?;
        create_private_dir(dir).map_err(|e| self.io(e))?;
        let mut lock_path = self.path.clone().into_os_string();
        lock_path.push(".lock");
        let lock = private_options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| self.io(e))?;
        lock.lock().map_err(|e| self.io(e))?;
        Ok(lock)
    }

    fn read(&self) -> Result<FileContents, CredentialError> {
        let meta = match fs::symlink_metadata(&self.path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(FileContents::new()),
            Err(e) => return Err(self.io(e)),
        };
        if !meta.file_type().is_file() {
            return Err(CredentialError::NotARegularFile {
                path: self.path.clone(),
            });
        }
        check_private(&self.path, &meta)?;
        let mut raw = Zeroizing::new(String::new());
        File::open(&self.path)
            .and_then(|mut f| f.read_to_string(&mut raw))
            .map_err(|e| self.io(e))?;
        serde_json::from_str::<FileContents>(&raw).map_err(|_| CredentialError::CorruptStored {
            location: self.path.display().to_string(),
        })
    }

    fn write(&self, contents: &FileContents) -> Result<(), CredentialError> {
        let dir = self
            .path
            .parent()
            .ok_or_else(|| self.io(io::ErrorKind::InvalidInput.into()))?;
        let body = Zeroizing::new(
            serde_json::to_string_pretty(contents).map_err(|e| self.io(io::Error::other(e)))?,
        );
        let mut tmp = private_tempfile()
            .tempfile_in(dir)
            .map_err(|e| self.io(e))?;
        tmp.write_all(body.as_bytes()).map_err(|e| self.io(e))?;
        tmp.as_file().sync_all().map_err(|e| self.io(e))?;
        tmp.persist(&self.path).map_err(|e| self.io(e.error))?;
        Ok(())
    }
}

impl SecretStore for InsecureFile {
    fn location(&self) -> StoreLocation {
        StoreLocation::InsecureFile(self.path.clone())
    }

    fn get(
        &self,
        kind: CredentialKind,
        account: &Account,
    ) -> Result<Option<Secret>, CredentialError> {
        let contents = self.read()?;
        match contents
            .get(kind.service())
            .and_then(|m| m.get(account.as_str()))
        {
            None => Ok(None),
            Some(value) => {
                Secret::new(value.as_str())
                    .map(Some)
                    .map_err(|_| CredentialError::CorruptStored {
                        location: self.path.display().to_string(),
                    })
            }
        }
    }

    fn set(
        &self,
        kind: CredentialKind,
        account: &Account,
        secret: &Secret,
    ) -> Result<(), CredentialError> {
        let _lock = self.lock()?;
        let mut contents = self.read()?;
        contents
            .entry(kind.service().to_owned())
            .or_default()
            .insert(
                account.as_str().to_owned(),
                Zeroizing::new(secret.expose().to_owned()),
            );
        self.write(&contents)
    }

    fn delete(&self, kind: CredentialKind, account: &Account) -> Result<bool, CredentialError> {
        let _lock = self.lock()?;
        let mut contents = self.read()?;
        let removed = contents
            .get_mut(kind.service())
            .and_then(|m| m.remove(account.as_str()))
            .is_some();
        if removed {
            contents.retain(|_, m| !m.is_empty());
            if contents.is_empty() {
                fs::remove_file(&self.path).map_err(|e| self.io(e))?;
            } else {
                self.write(&contents)?;
            }
        }
        Ok(removed)
    }
}

/// A temporary-file builder whose files only their owner may read: mode 0600
/// on Unix. On Windows the file is in the user's own profile directory,
/// whose ACL admits the user (and administrators) only.
fn private_tempfile() -> tempfile::Builder<'static, 'static> {
    let mut b = tempfile::Builder::new();
    b.prefix(".credentials.");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        b.permissions(fs::Permissions::from_mode(0o600));
    }
    b
}

#[cfg(unix)]
fn private_options() -> OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = OpenOptions::new();
    o.mode(0o600);
    o
}

#[cfg(not(unix))]
fn private_options() -> OpenOptions {
    OpenOptions::new()
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)
}

#[cfg(unix)]
fn check_private(path: &Path, meta: &fs::Metadata) -> Result<(), CredentialError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(CredentialError::InsecurePermissions {
            path: path.to_owned(),
            mode,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_: &Path, _: &fs::Metadata) -> Result<(), CredentialError> {
    Ok(())
}

/// Why a credential could not be read, stored or removed. No variant carries
/// the credential itself.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    /// A profile name outside the allowed form.
    #[error(
        "invalid profile name {0:?}: 1 to 64 letters, digits, '_', '.' or '-', starting with a letter or digit"
    )]
    InvalidProfile(String),
    /// A control plane URL that cannot name an account.
    #[error("invalid control plane URL {url:?}: {reason}")]
    InvalidControlPlane {
        /// The URL as given.
        url: String,
        /// Why.
        reason: &'static str,
    },
    /// An empty credential.
    #[error("the credential is empty")]
    EmptySecret,
    /// A credential over the length limit.
    #[error("the credential is longer than {max} bytes")]
    SecretTooLong {
        /// The limit.
        max: usize,
    },
    /// A credential with whitespace or a control character.
    #[error("the credential holds whitespace or a control character")]
    SecretCharacters,
    /// The variable is set to the empty string.
    #[error("{0} is set but empty: unset it, or give it the credential")]
    EmptyEnvironment(&'static str),
    /// The variable is not valid Unicode.
    #[error("{0} is not valid Unicode")]
    EnvironmentNotUnicode(&'static str),
    /// The variable's value is not a credential.
    #[error("{var} is not a credential: {reason}")]
    InvalidEnvironment {
        /// The variable.
        var: &'static str,
        /// Why.
        reason: Box<CredentialError>,
    },
    /// No OS keychain is reachable.
    #[error(
        "no OS keychain is reachable ({detail}): set {env_var} for this process, \
         or store it with --insecure-file-storage in a file only you can read"
    )]
    KeychainUnavailable {
        /// The platform's reason.
        detail: String,
        /// The variable that supplies this credential instead.
        env_var: &'static str,
    },
    /// The keychain refused the operation.
    #[error("the OS keychain refused: {detail}")]
    Keychain {
        /// The platform's reason.
        detail: String,
    },
    /// A stored value is not a credential.
    #[error("the credential stored in {location} is damaged: sign in again")]
    CorruptStored {
        /// The keychain, or the file's path.
        location: String,
    },
    /// The credentials file may be read or written by others.
    #[error(
        "{} has mode {mode:03o}: a credentials file must be readable and writable by its owner only (chmod 600)",
        path.display()
    )]
    InsecurePermissions {
        /// The file.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// The credentials path is a link, a directory or a device.
    #[error("{} is not a regular file", path.display())]
    NotARegularFile {
        /// The path.
        path: PathBuf,
    },
    /// The file could not be read or written.
    #[error("{}: {source}", path.display())]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
    /// No configuration directory.
    #[error(transparent)]
    Paths(#[from] NoBaseDir),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::MapEnv;

    fn account(profile: &str) -> Account {
        Account::new(profile, "http://localhost:5050").unwrap()
    }

    fn secret(v: &str) -> Secret {
        Secret::new(v).unwrap()
    }

    // ------------------------------------------------- the real keychain

    /// Run by hand before a release, on each system the CLI is made for:
    /// `cargo test -p brutor-cli --lib real_keychain -- --ignored`. It leaves
    /// nothing behind.
    #[test]
    #[ignore = "writes to and deletes from this computer's own keychain"]
    fn the_real_keychain_keeps_replaces_and_forgets_a_credential() {
        let store = Keychain;
        let ours = account(&format!("release-check-{}", std::process::id()));
        for kind in [CredentialKind::Admin, CredentialKind::Runtime] {
            assert!(store.get(kind, &ours).unwrap().is_none());
            // The second is as long as a session token.
            for value in ["first".to_owned(), "s".repeat(1200)] {
                store.set(kind, &ours, &secret(&value)).unwrap();
                let kept = store.get(kind, &ours).unwrap().unwrap();
                assert_eq!(kept.expose(), value);
            }
            assert!(store.delete(kind, &ours).unwrap());
            assert!(store.get(kind, &ours).unwrap().is_none());
            assert!(!store.delete(kind, &ours).unwrap());
        }
    }

    // ----------------------------------------------------------- accounts

    #[test]
    fn the_account_is_profile_at_the_normalized_control_plane() {
        assert_eq!(account("local").as_str(), "local@http://localhost:5050");
        let a = Account::new("prod", "HTTPS://Brutor.Example.COM:443/").unwrap();
        assert_eq!(a.as_str(), "prod@https://brutor.example.com");
        assert_eq!(
            a,
            Account::new("prod", "https://brutor.example.com").unwrap()
        );
        assert_eq!(
            Account::new("p", "https://h.example/api/")
                .unwrap()
                .as_str(),
            "p@https://h.example/api"
        );
        assert_eq!(
            Account::new("p", "http://h.example:8080").unwrap().as_str(),
            "p@http://h.example:8080"
        );
    }

    #[test]
    fn a_control_plane_url_that_cannot_name_an_account_is_refused() {
        for (url, why) in [
            ("localhost:5050", "the scheme must be http or https"),
            ("ftp://h.example", "the scheme must be http or https"),
            (
                "https://ada:pw@h.example",
                "a URL with a user name or password",
            ),
            (
                "https://ada@h.example",
                "a URL with a user name or password",
            ),
            (
                "https://h.example/?tenant=x",
                "a URL with a query or fragment",
            ),
            ("https://h.example/#x", "a URL with a query or fragment"),
            ("not a url", "not a URL"),
            ("", "not a URL"),
        ] {
            match Account::new("p", url) {
                Err(CredentialError::InvalidControlPlane { reason, .. }) => {
                    assert_eq!(reason, why, "{url}")
                }
                other => panic!("{url}: {other:?}"),
            }
        }
    }

    #[test]
    fn profile_names() {
        for ok in ["local", "prod-eu", "a", "ci_2", "v1.2", &"x".repeat(64)] {
            assert!(validate_profile(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-a",
            ".a",
            "_a",
            "a b",
            "a@b",
            "a/b",
            "é",
            &"x".repeat(65),
        ] {
            assert!(
                matches!(
                    validate_profile(bad),
                    Err(CredentialError::InvalidProfile(_))
                ),
                "{bad}"
            );
        }
    }

    // ------------------------------------------------------------ secrets

    #[test]
    fn a_secret_is_refused_when_it_cannot_be_a_token() {
        assert!(matches!(Secret::new(""), Err(CredentialError::EmptySecret)));
        assert!(matches!(
            Secret::new("a b"),
            Err(CredentialError::SecretCharacters)
        ));
        assert!(matches!(
            Secret::new("tok\n"),
            Err(CredentialError::SecretCharacters)
        ));
        assert!(matches!(
            Secret::new("t\u{0}k"),
            Err(CredentialError::SecretCharacters)
        ));
        assert!(matches!(
            Secret::new("t\u{7f}k"),
            Err(CredentialError::SecretCharacters)
        ));
        assert!(matches!(
            Secret::new("x".repeat(MAX_SECRET_BYTES + 1)),
            Err(CredentialError::SecretTooLong { .. })
        ));
        assert_eq!(
            Secret::new("x".repeat(MAX_SECRET_BYTES))
                .unwrap()
                .expose()
                .len(),
            MAX_SECRET_BYTES
        );
    }

    #[test]
    fn debug_never_shows_the_secret() {
        let s = secret("bcs_supersecretvalue");
        assert_eq!(format!("{s:?}"), "Secret(<redacted>)");
        let r = Resolved {
            secret: s,
            source: Source::Keychain,
        };
        assert!(!format!("{r:?}").contains("supersecret"));
    }

    // --------------------------------------------------------- resolution

    #[derive(Debug, Default)]
    struct Memory(std::sync::Mutex<BTreeMap<(CredentialKind, String), Secret>>);

    impl SecretStore for Memory {
        fn location(&self) -> StoreLocation {
            StoreLocation::Keychain
        }
        fn get(
            &self,
            kind: CredentialKind,
            account: &Account,
        ) -> Result<Option<Secret>, CredentialError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(&(kind, account.to_string()))
                .cloned())
        }
        fn set(
            &self,
            kind: CredentialKind,
            account: &Account,
            secret: &Secret,
        ) -> Result<(), CredentialError> {
            self.0
                .lock()
                .unwrap()
                .insert((kind, account.to_string()), secret.clone());
            Ok(())
        }
        fn delete(&self, kind: CredentialKind, account: &Account) -> Result<bool, CredentialError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .remove(&(kind, account.to_string()))
                .is_some())
        }
    }

    #[test]
    fn the_environment_wins_and_is_never_stored() {
        let store = Memory::default();
        store
            .set(
                CredentialKind::Admin,
                &account("local"),
                &secret("from-store"),
            )
            .unwrap();
        let env = MapEnv::new().with("BRUTOR_TOKEN", "from-env");
        let got = resolve(CredentialKind::Admin, &account("local"), &env, &store)
            .unwrap()
            .unwrap();
        assert_eq!(got.secret.expose(), "from-env");
        assert_eq!(got.source, Source::Environment("BRUTOR_TOKEN"));
        assert_eq!(got.warning(), None);
        // BRUTOR_TOKEN supplies the admin credential only
        let rt = resolve(CredentialKind::Runtime, &account("local"), &env, &store).unwrap();
        assert!(rt.is_none());
        let env = MapEnv::new().with("BRUTOR_API_KEY", "bak_1");
        let rt = resolve(CredentialKind::Runtime, &account("local"), &env, &store)
            .unwrap()
            .unwrap();
        assert_eq!(rt.source, Source::Environment("BRUTOR_API_KEY"));
        assert_eq!(
            store
                .get(CredentialKind::Runtime, &account("local"))
                .unwrap(),
            None,
            "an environment credential is not stored"
        );
    }

    #[test]
    fn a_set_but_empty_variable_is_an_error_not_a_fall_through() {
        let store = Memory::default();
        store
            .set(
                CredentialKind::Admin,
                &account("local"),
                &secret("someone-elses"),
            )
            .unwrap();
        let env = MapEnv::new().with("BRUTOR_TOKEN", "");
        let err = resolve(CredentialKind::Admin, &account("local"), &env, &store).unwrap_err();
        assert!(matches!(
            err,
            CredentialError::EmptyEnvironment("BRUTOR_TOKEN")
        ));
        assert_eq!(
            err.to_string(),
            "BRUTOR_TOKEN is set but empty: unset it, or give it the credential"
        );
    }

    #[test]
    fn an_invalid_variable_is_refused_without_echoing_it() {
        let env = MapEnv::new().with("BRUTOR_TOKEN", "bcs_secret with space");
        let err = resolve(
            CredentialKind::Admin,
            &account("local"),
            &env,
            &Memory::default(),
        )
        .unwrap_err();
        let text = err.to_string();
        assert!(
            text.starts_with("BRUTOR_TOKEN is not a credential"),
            "{text}"
        );
        assert!(!text.contains("bcs_secret"), "{text}");
    }

    #[test]
    fn nothing_anywhere_is_none() {
        let got = resolve(
            CredentialKind::Admin,
            &account("local"),
            &MapEnv::new(),
            &Memory::default(),
        )
        .unwrap();
        assert!(got.is_none());
    }

    #[test]
    fn the_keychain_refusal_names_the_variable_and_the_explicit_file_option() {
        let err = CredentialError::KeychainUnavailable {
            detail: "no Secret Service".into(),
            env_var: CredentialKind::Admin.env_var(),
        };
        assert_eq!(
            err.to_string(),
            "no OS keychain is reachable (no Secret Service): set BRUTOR_TOKEN for this process, \
             or store it with --insecure-file-storage in a file only you can read"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    #[test]
    fn keychain_errors_map_without_their_payload() {
        let unavailable = os_keychain::map(
            CredentialKind::Runtime,
            keyring::Error::PlatformFailure("no D-Bus session".into()),
        );
        assert!(matches!(
            unavailable,
            CredentialError::KeychainUnavailable {
                env_var: "BRUTOR_API_KEY",
                ..
            }
        ));
        let locked = os_keychain::map(
            CredentialKind::Admin,
            keyring::Error::NoStorageAccess("locked".into()),
        );
        assert!(matches!(
            locked,
            CredentialError::KeychainUnavailable {
                env_var: "BRUTOR_TOKEN",
                ..
            }
        ));
        let bad = os_keychain::map(
            CredentialKind::Admin,
            keyring::Error::BadEncoding(b"bcs_leak\xff".to_vec()),
        );
        assert!(!format!("{bad:?} {bad}").contains("bcs_leak"));
        assert!(matches!(bad, CredentialError::CorruptStored { .. }));
    }

    // --------------------------------------------------------- the file

    fn file_store() -> (tempfile::TempDir, InsecureFile) {
        let dir = tempfile::tempdir().unwrap();
        let store = InsecureFile::new(dir.path().join("brutor").join(CREDENTIALS_FILE));
        (dir, store)
    }

    #[test]
    fn the_file_round_trips_each_kind_and_account_separately() {
        let (_d, store) = file_store();
        assert_eq!(
            store.get(CredentialKind::Admin, &account("local")).unwrap(),
            None
        );
        store
            .set(CredentialKind::Admin, &account("local"), &secret("admin-1"))
            .unwrap();
        store
            .set(
                CredentialKind::Runtime,
                &account("local"),
                &secret("runtime-1"),
            )
            .unwrap();
        store
            .set(CredentialKind::Admin, &account("prod"), &secret("admin-2"))
            .unwrap();
        assert_eq!(
            store
                .get(CredentialKind::Admin, &account("local"))
                .unwrap()
                .unwrap()
                .expose(),
            "admin-1"
        );
        assert_eq!(
            store
                .get(CredentialKind::Runtime, &account("local"))
                .unwrap()
                .unwrap()
                .expose(),
            "runtime-1"
        );
        assert_eq!(
            store
                .get(CredentialKind::Admin, &account("prod"))
                .unwrap()
                .unwrap()
                .expose(),
            "admin-2"
        );
        assert_eq!(
            store
                .get(CredentialKind::Runtime, &account("prod"))
                .unwrap(),
            None
        );
        // replace
        store
            .set(
                CredentialKind::Admin,
                &account("local"),
                &secret("admin-1b"),
            )
            .unwrap();
        assert_eq!(
            store
                .get(CredentialKind::Admin, &account("local"))
                .unwrap()
                .unwrap()
                .expose(),
            "admin-1b"
        );
    }

    #[test]
    fn a_credential_from_the_file_warns_on_every_use() {
        let (_d, store) = file_store();
        store
            .set(CredentialKind::Admin, &account("local"), &secret("admin-1"))
            .unwrap();
        for _ in 0..2 {
            let got = resolve(
                CredentialKind::Admin,
                &account("local"),
                &MapEnv::new(),
                &store,
            )
            .unwrap()
            .unwrap();
            assert_eq!(got.source, Source::InsecureFile(store.path().to_owned()));
            let warning = got.warning().unwrap();
            assert!(warning.contains("--insecure-file-storage"), "{warning}");
            assert!(!warning.contains("admin-1"));
        }
    }

    #[test]
    fn delete_reports_whether_there_was_one_and_removes_the_empty_file() {
        let (_d, store) = file_store();
        assert!(
            !store
                .delete(CredentialKind::Admin, &account("local"))
                .unwrap()
        );
        store
            .set(CredentialKind::Admin, &account("local"), &secret("a"))
            .unwrap();
        store
            .set(CredentialKind::Admin, &account("prod"), &secret("b"))
            .unwrap();
        assert!(
            store
                .delete(CredentialKind::Admin, &account("local"))
                .unwrap()
        );
        assert!(
            !store
                .delete(CredentialKind::Admin, &account("local"))
                .unwrap()
        );
        assert!(store.path().exists());
        assert_eq!(
            store
                .get(CredentialKind::Admin, &account("prod"))
                .unwrap()
                .unwrap()
                .expose(),
            "b"
        );
        assert!(
            store
                .delete(CredentialKind::Admin, &account("prod"))
                .unwrap()
        );
        assert!(
            !store.path().exists(),
            "the last credential removed removes the file"
        );
    }

    #[test]
    fn no_temporary_file_is_left_beside_it() {
        let (_d, store) = file_store();
        for i in 0..5 {
            store
                .set(
                    CredentialKind::Admin,
                    &account("local"),
                    &secret(&format!("t{i}")),
                )
                .unwrap();
        }
        let mut names: Vec<_> = fs::read_dir(store.path().parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["credentials", "credentials.lock"]);
    }

    #[test]
    fn concurrent_writers_lose_nothing() {
        let (_d, store) = file_store();
        std::thread::scope(|s| {
            for i in 0..16 {
                let store = store.clone();
                s.spawn(move || {
                    store
                        .set(
                            CredentialKind::Admin,
                            &account(&format!("p{i}")),
                            &secret(&format!("t{i}")),
                        )
                        .unwrap();
                });
            }
        });
        for i in 0..16 {
            let got = store
                .get(CredentialKind::Admin, &account(&format!("p{i}")))
                .unwrap();
            assert_eq!(got.unwrap().expose(), format!("t{i}"));
        }
    }

    #[test]
    fn a_damaged_file_is_refused() {
        let (_d, store) = file_store();
        store
            .set(CredentialKind::Admin, &account("local"), &secret("a"))
            .unwrap();
        fs::write(store.path(), "{ not json").unwrap();
        assert!(matches!(
            store.get(CredentialKind::Admin, &account("local")),
            Err(CredentialError::CorruptStored { .. })
        ));
        fs::write(
            store.path(),
            r#"{"ai.brutor.cli": {"local@http://localhost:5050": "has space"}}"#,
        )
        .unwrap();
        assert!(matches!(
            store.get(CredentialKind::Admin, &account("local")),
            Err(CredentialError::CorruptStored { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_0600_in_a_0700_directory() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, store) = file_store();
        store
            .set(CredentialKind::Admin, &account("local"), &secret("a"))
            .unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(store.path()), 0o600);
        assert_eq!(mode(store.path().parent().unwrap()), 0o700);
        let mut lock = store.path().as_os_str().to_owned();
        lock.push(".lock");
        assert_eq!(mode(Path::new(&lock)), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_others_may_read_is_refused_and_not_rewritten() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, store) = file_store();
        store
            .set(CredentialKind::Admin, &account("local"), &secret("a"))
            .unwrap();
        for mode in [0o644, 0o640, 0o602, 0o660] {
            fs::set_permissions(store.path(), fs::Permissions::from_mode(mode)).unwrap();
            let err = store
                .get(CredentialKind::Admin, &account("local"))
                .unwrap_err();
            assert!(
                matches!(err, CredentialError::InsecurePermissions { .. }),
                "{mode:o}"
            );
            assert!(err.to_string().contains("chmod 600"));
            assert!(
                store
                    .set(CredentialKind::Admin, &account("local"), &secret("b"))
                    .is_err()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_refused() {
        let (d, store) = file_store();
        let elsewhere = d.path().join("elsewhere");
        fs::write(&elsewhere, "{}").unwrap();
        fs::create_dir_all(store.path().parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&elsewhere, store.path()).unwrap();
        assert!(matches!(
            store.get(CredentialKind::Admin, &account("local")),
            Err(CredentialError::NotARegularFile { .. })
        ));
        assert!(
            store
                .set(CredentialKind::Admin, &account("local"), &secret("a"))
                .is_err()
        );
        assert_eq!(
            fs::read_to_string(&elsewhere).unwrap(),
            "{}",
            "the link's target is untouched"
        );
    }

    #[test]
    fn open_chooses_the_store_of_the_policy() {
        assert_eq!(
            open(StoragePolicy::Keychain, &MapEnv::new())
                .unwrap()
                .location(),
            StoreLocation::Keychain
        );
        let dir = tempfile::tempdir().unwrap();
        let env = if cfg!(windows) {
            MapEnv::new().with("APPDATA", dir.path())
        } else {
            MapEnv::new().with("XDG_CONFIG_HOME", dir.path())
        };
        assert_eq!(
            open(StoragePolicy::InsecureFile, &env).unwrap().location(),
            StoreLocation::InsecureFile(dir.path().join("brutor").join("credentials"))
        );
        assert!(matches!(
            open(StoragePolicy::InsecureFile, &MapEnv::new()),
            Err(CredentialError::Paths(_))
        ));
    }
}
