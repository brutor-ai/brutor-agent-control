// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Profiles: named connections to one Brutor installation, in
//! `$XDG_CONFIG_HOME/brutor/config.toml` (`%APPDATA%\brutor\config.toml`).
//!
//! ```toml
//! current = "local"
//! [profiles.local]
//! control_plane = "http://localhost:5050"
//! gateway = "http://localhost:8100"
//! tenant = "default"
//! read_only = false
//! [profiles.local.services]
//! agents = "http://localhost:8300"
//! ```
//!
//! The file never holds a credential: those are in the OS keychain (or,
//! asked for, the `credentials` file), under the profile's account. Nor
//! does it hold anything the server said: the edition and capabilities are
//! read per process.
//!
//! Each setting is resolved in one order ([`Selection::resolve`]): the flag,
//! then the `BRUTOR_*` variable, then the profile.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Arg, ArgAction, ArgMatches};
use serde::{Deserialize, Serialize};

use crate::credentials::{self, StoragePolicy};
use crate::env::Env;
use crate::error::{CliCode, CliError};
use crate::paths;

/// The profiles file's name, in the configuration directory.
pub const CONFIG_FILE: &str = "config.toml";

/// The profile used when none is named and the file names no current one.
pub const DEFAULT_PROFILE: &str = "default";

/// The variable that names the profile.
pub const PROFILE_VAR: &str = "BRUTOR_PROFILE";
/// The variable that sets the control plane's URL.
pub const CONTROL_PLANE_VAR: &str = "BRUTOR_CONTROL_PLANE_URL";
/// The variable that sets the gateway's URL.
pub const GATEWAY_VAR: &str = "BRUTOR_GATEWAY_URL";
/// The variable that sets the tenant.
pub const TENANT_VAR: &str = "BRUTOR_TENANT";
/// The variables of the service URLs: `BRUTOR_SERVICE_<NAME>_URL`.
pub const SERVICE_VAR_PREFIX: &str = "BRUTOR_SERVICE_";
/// The end of a service URL's variable.
pub const SERVICE_VAR_SUFFIX: &str = "_URL";

/// The largest profiles file read.
const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// The profiles file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    /// The profile used when none is named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<String>,
    /// The profiles, by name.
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
}

/// Where a profile's credentials are kept.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStorage {
    /// The OS keychain.
    #[default]
    Keychain,
    /// The `credentials` file, mode 0600, warned on every use
    /// (`--insecure-file-storage`).
    File,
}

impl CredentialStorage {
    /// The store policy.
    pub fn policy(self) -> StoragePolicy {
        match self {
            CredentialStorage::Keychain => StoragePolicy::Keychain,
            CredentialStorage::File => StoragePolicy::InsecureFile,
        }
    }

    /// Its name in the file.
    pub fn name(self) -> &'static str {
        match self {
            CredentialStorage::Keychain => "keychain",
            CredentialStorage::File => "file",
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_keychain(s: &CredentialStorage) -> bool {
    *s == CredentialStorage::Keychain
}

/// One profile.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// The control plane's URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_plane: Option<String>,
    /// The gateway's URL (discovered at sign-in; overridable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    /// The tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Sign-ins ask for a read-only session, and the profile refuses any
    /// credential it cannot hold to read-only.
    #[serde(default, skip_serializing_if = "is_false")]
    pub read_only: bool,
    /// A PEM file of CA certificates trusted beside the OS roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// Where its credentials are kept.
    #[serde(default, skip_serializing_if = "is_keychain")]
    pub credential_storage: CredentialStorage,
    /// Other Brutor products' URLs, by service name (`agents`). Read by
    /// external subcommands, never by `brutor` itself.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub services: BTreeMap<String, String>,
    /// The configuration providers registered with this profile: external
    /// subcommands (`brutor-<name>`) that own configuration kinds of
    /// their own (`brutor diff`, `apply`, `export` route documents to them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_providers: Vec<String>,
}

/// The variable that names the configuration providers, instead of the profile's.
pub const CONFIG_PROVIDERS_VAR: &str = "BRUTOR_CONFIG_PROVIDERS";

/// The settings `brutor profile set` takes.
pub const SETTABLE_KEYS: &[&str] = &[
    "control_plane",
    "gateway",
    "tenant",
    "read_only",
    "ca_file",
    "services.<name>",
    "config_providers",
];

fn config_error(message: impl Into<String>) -> CliError {
    CliError::new(CliCode::InvalidFile, message)
}

/// A profile name: 1 to 64 of `A-Z a-z 0-9 _ . -`, starting with a letter or digit.
pub fn validate_profile_name(name: &str) -> Result<(), CliError> {
    credentials::validate_profile(name).map_err(|e| CliError::usage(e.to_string()))
}

/// A service name: `[a-z][a-z0-9_]{0,31}` (its variable is
/// `BRUTOR_SERVICE_<NAME>_URL`, upper-cased).
pub fn validate_service_name(name: &str) -> Result<(), CliError> {
    let ok = (1..=32).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        Ok(())
    } else {
        Err(CliError::usage(format!(
            "invalid service name {name:?}: 1 to 32 of a-z, 0-9 and '_', starting with a letter"
        )))
    }
}

/// The variable of service `name`.
pub fn service_var(name: &str) -> String {
    format!(
        "{SERVICE_VAR_PREFIX}{}{SERVICE_VAR_SUFFIX}",
        name.to_ascii_uppercase()
    )
}

/// A server URL as a profile keeps it: `http` or `https`, a host, no user
/// name or password, no query or fragment, no trailing slash.
pub fn normalize_url(raw: &str, what: &str) -> Result<String, CliError> {
    let bad = |why: &str| CliError::usage(format!("invalid {what} URL {raw:?}: {why}"));
    let url = url::Url::parse(raw.trim()).map_err(|_| bad("not a URL"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(bad("the scheme must be http or https"));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(bad("no host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad("a URL may not carry a user name or password"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(bad("a URL may not carry a query or fragment"));
    }
    let mut out = url.origin().ascii_serialization();
    out.push_str(url.path().trim_end_matches('/'));
    Ok(out)
}

/// Whether `url` is plain HTTP to a host other than this machine.
pub fn is_insecure_remote(url: &str) -> bool {
    let Ok(u) = url::Url::parse(url) else {
        return false;
    };
    if u.scheme() != "http" {
        return false;
    }
    match u.host() {
        Some(url::Host::Domain(d)) => d != "localhost" && !d.ends_with(".localhost"),
        Some(url::Host::Ipv4(ip)) => !ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => !ip.is_loopback(),
        None => false,
    }
}

impl ConfigFile {
    /// The file's path.
    pub fn path(env: &dyn Env) -> Result<PathBuf, CliError> {
        Ok(paths::config_dir(env)
            .map_err(|e| CliError::usage(e.to_string()))?
            .join(CONFIG_FILE))
    }

    /// The file at `path`; empty when there is none.
    pub fn load(path: &Path) -> Result<Self, CliError> {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(config_error(format!("{}: {e}", path.display()))),
        };
        if !meta.is_file() {
            return Err(config_error(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        if meta.len() > MAX_CONFIG_BYTES {
            return Err(config_error(format!(
                "{} is larger than {MAX_CONFIG_BYTES} bytes",
                path.display()
            )));
        }
        let text = fs::read_to_string(path)
            .map_err(|e| config_error(format!("{}: {e}", path.display())))?;
        let file: Self = toml::from_str(&text)
            .map_err(|e| config_error(format!("{}: {}", path.display(), e.message())))?;
        file.validate()
            .map_err(|e| config_error(format!("{}: {}", path.display(), e.message)))?;
        Ok(file)
    }

    /// Every name and URL is one the CLI would have written.
    fn validate(&self) -> Result<(), CliError> {
        if let Some(c) = &self.current {
            validate_profile_name(c)?;
        }
        for (name, p) in &self.profiles {
            validate_profile_name(name)?;
            for (what, url) in [("control plane", &p.control_plane), ("gateway", &p.gateway)] {
                if let Some(u) = url {
                    normalize_url(u, what)?;
                }
            }
            for (service, url) in &p.services {
                validate_service_name(service)?;
                normalize_url(url, service)?;
            }
        }
        Ok(())
    }

    /// Write the file at `path`: a new file beside it, renamed into place.
    pub fn save(&self, path: &Path) -> Result<(), CliError> {
        self.validate()?;
        let dir = path
            .parent()
            .ok_or_else(|| config_error(format!("{} has no directory", path.display())))?;
        create_dir(dir)?;
        let text = format!(
            "# Brutor CLI profiles. No credential is kept here: see `brutor profile show`.\n{}",
            toml::to_string(self).map_err(|e| CliError::unexpected(e.to_string()))?
        );
        let io = |e: std::io::Error| config_error(format!("{}: {e}", path.display()));
        let mut tmp = tempfile::Builder::new()
            .prefix(".config.toml.")
            .tempfile_in(dir)
            .map_err(io)?;
        tmp.write_all(text.as_bytes()).map_err(io)?;
        tmp.as_file().sync_all().map_err(io)?;
        tmp.persist(path).map_err(|e| io(e.error))?;
        Ok(())
    }

    /// The profile `name`, created empty when absent.
    pub fn entry(&mut self, name: &str) -> &mut Profile {
        self.profiles.entry(name.to_owned()).or_default()
    }
}

#[cfg(unix)]
fn create_dir(dir: &Path) -> Result<(), CliError> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| config_error(format!("{}: {e}", dir.display())))
}

#[cfg(not(unix))]
fn create_dir(dir: &Path) -> Result<(), CliError> {
    fs::create_dir_all(dir).map_err(|e| config_error(format!("{}: {e}", dir.display())))
}

/// The global flags that select the profile and the servers.
pub fn global_args(root: clap::Command) -> clap::Command {
    root.arg(
        Arg::new("profile")
            .long("profile")
            .global(true)
            .value_name("NAME")
            .help("The profile to use [env: BRUTOR_PROFILE]"),
    )
    .arg(
        Arg::new("control-plane")
            .long("control-plane")
            .global(true)
            .value_name("URL")
            .value_hint(clap::ValueHint::Url)
            .help("The control plane's URL, instead of the profile's [env: BRUTOR_CONTROL_PLANE_URL]"),
    )
    .arg(
        Arg::new("gateway")
            .long("gateway")
            .global(true)
            .value_name("URL")
            .value_hint(clap::ValueHint::Url)
            .help("The gateway's URL, instead of the profile's [env: BRUTOR_GATEWAY_URL]"),
    )
    .arg(
        Arg::new("tenant")
            .long("tenant")
            .global(true)
            .value_name("TENANT")
            .help("The tenant (an Enterprise system administrator's choice; refused by a Community server) [env: BRUTOR_TENANT]"),
    )
    .arg(
        Arg::new("strict-version")
            .long("strict-version")
            .global(true)
            .action(ArgAction::SetTrue)
            .help("Fail with exit 12 when the server's version or API differs from this CLI's"),
    )
}

/// Where a resolved setting came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// A flag.
    Flag,
    /// A variable.
    Environment,
    /// The profile.
    Profile,
    /// Nothing set it.
    Unset,
}

impl Origin {
    /// Its name.
    pub fn name(self) -> &'static str {
        match self {
            Origin::Flag => "flag",
            Origin::Environment => "environment",
            Origin::Profile => "profile",
            Origin::Unset => "unset",
        }
    }
}

/// The selection flags as given (from the parsed command line, or scanned
/// before it parses).
#[derive(Debug, Clone, Default)]
pub struct Flags {
    /// `--profile`.
    pub profile: Option<String>,
    /// `--control-plane`.
    pub control_plane: Option<String>,
    /// `--gateway`.
    pub gateway: Option<String>,
    /// `--tenant`.
    pub tenant: Option<String>,
    /// `--strict-version`.
    pub strict_version: bool,
}

impl Flags {
    /// From the parsed command line.
    pub fn from_matches(m: &ArgMatches) -> Self {
        let s = |id: &str| m.get_one::<String>(id).cloned();
        Self {
            profile: s("profile"),
            control_plane: s("control-plane"),
            gateway: s("gateway"),
            tenant: s("tenant"),
            strict_version: m.get_flag("strict-version"),
        }
    }

    /// Scanned from arguments that did not parse (to show help for the
    /// right server): `--profile` and `--control-plane` as far as they read.
    pub fn prescan(args: &[std::ffi::OsString]) -> Self {
        let mut f = Self::default();
        let mut it = args
            .iter()
            .skip(1)
            .map(|a| a.to_string_lossy().into_owned());
        while let Some(arg) = it.next() {
            if arg == "--" {
                break;
            }
            let (flag, inline) = match arg.split_once('=') {
                Some((k, v)) if k.starts_with("--") => (k.to_owned(), Some(v.to_owned())),
                _ => (arg.clone(), None),
            };
            let slot = match flag.as_str() {
                "--profile" => &mut f.profile,
                "--control-plane" => &mut f.control_plane,
                "--gateway" => &mut f.gateway,
                "--tenant" => &mut f.tenant,
                _ => continue,
            };
            *slot = inline.or_else(|| it.next());
        }
        f
    }
}

/// The profile and servers this run talks to, every setting resolved.
#[derive(Debug, Clone)]
pub struct Selection {
    /// The profiles file.
    pub config_path: PathBuf,
    /// The profile's name.
    pub name: String,
    /// Where the name came from.
    pub name_origin: Origin,
    /// The profile as stored (`None`: not in the file yet).
    pub stored: Option<Profile>,
    /// The control plane's URL, normalized.
    pub control_plane: Option<String>,
    /// Where it came from.
    pub control_plane_origin: Origin,
    /// The gateway's URL, normalized.
    pub gateway: Option<String>,
    /// Where it came from.
    pub gateway_origin: Origin,
    /// The tenant.
    pub tenant: Option<String>,
    /// Where it came from.
    pub tenant_origin: Origin,
    /// Read-only profile.
    pub read_only: bool,
    /// Extra CA certificates.
    pub ca_file: Option<PathBuf>,
    /// Where its credentials are.
    pub storage: CredentialStorage,
    /// The service URLs, the variables over the profile's.
    pub services: BTreeMap<String, String>,
    /// The configuration providers, by name (`BRUTOR_CONFIG_PROVIDERS`, else the profile's).
    pub config_providers: Vec<String>,
    /// `--strict-version`.
    pub strict_version: bool,
}

/// The provider names of a comma-separated list, each checked.
pub fn parse_providers(text: &str) -> Result<Vec<String>, CliError> {
    let mut out: Vec<String> = Vec::new();
    for name in text.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        if !crate::external::valid_name(name) {
            return Err(CliError::usage(format!(
                "{name:?} is not a configuration provider's name (brutor-<name>: lower-case letters, digits and '-')"
            )));
        }
        if !out.iter().any(|n| n == name) {
            out.push(name.to_owned());
        }
    }
    Ok(out)
}

fn pick(
    flag: Option<String>,
    env: &dyn Env,
    var: &str,
    profile: Option<&String>,
) -> Result<(Option<String>, Origin), CliError> {
    if let Some(v) = flag {
        return Ok((Some(v), Origin::Flag));
    }
    if let Some(v) = env.non_empty(var) {
        let v = v
            .into_string()
            .map_err(|_| CliError::usage(format!("{var} is not valid Unicode")))?;
        return Ok((Some(v), Origin::Environment));
    }
    Ok(match profile {
        Some(v) => (Some(v.clone()), Origin::Profile),
        None => (None, Origin::Unset),
    })
}

impl Selection {
    /// Resolve the flags, the environment and the profiles file.
    pub fn resolve(flags: &Flags, env: &dyn Env) -> Result<Self, CliError> {
        let config_path = ConfigFile::path(env)?;
        let file = ConfigFile::load(&config_path)?;
        Self::resolve_in(flags, env, config_path, &file)
    }

    /// The same, with the file already read.
    pub fn resolve_in(
        flags: &Flags,
        env: &dyn Env,
        config_path: PathBuf,
        file: &ConfigFile,
    ) -> Result<Self, CliError> {
        let (name, name_origin) = match pick(flags.profile.clone(), env, PROFILE_VAR, None)? {
            (Some(n), o) => (n, o),
            (None, _) => match &file.current {
                Some(c) => (c.clone(), Origin::Profile),
                None => (DEFAULT_PROFILE.to_owned(), Origin::Unset),
            },
        };
        validate_profile_name(&name)?;
        let stored = file.profiles.get(&name).cloned();
        let p = stored.clone().unwrap_or_default();
        let (cp, cp_origin) = pick(
            flags.control_plane.clone(),
            env,
            CONTROL_PLANE_VAR,
            p.control_plane.as_ref(),
        )?;
        let (gw, gw_origin) = pick(flags.gateway.clone(), env, GATEWAY_VAR, p.gateway.as_ref())?;
        let (tenant, tenant_origin) =
            pick(flags.tenant.clone(), env, TENANT_VAR, p.tenant.as_ref())?;
        let control_plane = cp.map(|u| normalize_url(&u, "control plane")).transpose()?;
        let gateway = gw.map(|u| normalize_url(&u, "gateway")).transpose()?;
        let mut services = BTreeMap::new();
        for (svc, url) in &p.services {
            services.insert(svc.clone(), url.clone());
        }
        // A variable may name a service the profile does not have.
        let names: Vec<String> = services.keys().cloned().collect();
        for svc in names {
            if let Some(v) = env.non_empty(&service_var(&svc)) {
                let v = v.to_string_lossy().into_owned();
                services.insert(svc.clone(), normalize_url(&v, &svc)?);
            }
        }
        let config_providers = match env.non_empty(CONFIG_PROVIDERS_VAR) {
            Some(v) => parse_providers(&v.to_string_lossy())?,
            None => p.config_providers.clone(),
        };
        Ok(Self {
            config_providers,
            config_path,
            name,
            name_origin,
            stored,
            control_plane,
            control_plane_origin: cp_origin,
            gateway,
            gateway_origin: gw_origin,
            tenant,
            tenant_origin,
            read_only: p.read_only,
            ca_file: p.ca_file,
            storage: p.credential_storage,
            services,
            strict_version: flags.strict_version,
        })
    }

    /// The control plane's URL, or the error that says how to give one.
    pub fn require_control_plane(&self) -> Result<&str, CliError> {
        self.control_plane.as_deref().ok_or_else(|| {
            CliError::new(
                CliCode::NoCredential,
                format!("the profile {:?} has no control plane URL", self.name),
            )
            .with_detail("profile", self.name.clone())
            .with_hint("`brutor login --control-plane URL`, or set BRUTOR_CONTROL_PLANE_URL")
        })
    }

    /// The keychain account of this profile's credentials.
    pub fn account(&self) -> Result<credentials::Account, CliError> {
        let cp = self.require_control_plane()?;
        credentials::Account::new(&self.name, cp).map_err(|e| CliError::usage(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::MapEnv;

    fn file(text: &str) -> ConfigFile {
        let f: ConfigFile = toml::from_str(text).unwrap();
        f.validate().unwrap();
        f
    }

    #[test]
    fn precedence_is_flag_then_variable_then_profile() {
        let f = file(
            r#"
current = "local"
[profiles.local]
control_plane = "http://localhost:5050/"
gateway = "http://localhost:8100"
tenant = "default"
[profiles.local.services]
agents = "http://localhost:8300"
"#,
        );
        let env = MapEnv::new();
        let s = Selection::resolve_in(&Flags::default(), &env, "/c".into(), &f).unwrap();
        assert_eq!(s.name, "local");
        assert_eq!(s.control_plane.as_deref(), Some("http://localhost:5050"));
        assert_eq!(s.control_plane_origin, Origin::Profile);
        assert_eq!(s.services["agents"], "http://localhost:8300");

        let env = MapEnv::new()
            .with(CONTROL_PLANE_VAR, "https://cp.example")
            .with("BRUTOR_SERVICE_AGENTS_URL", "https://agents.example");
        let s = Selection::resolve_in(&Flags::default(), &env, "/c".into(), &f).unwrap();
        assert_eq!(s.control_plane.as_deref(), Some("https://cp.example"));
        assert_eq!(s.control_plane_origin, Origin::Environment);
        assert_eq!(s.services["agents"], "https://agents.example");

        let flags = Flags {
            control_plane: Some("https://flag.example".into()),
            profile: Some("other".into()),
            ..Flags::default()
        };
        let s = Selection::resolve_in(&flags, &env, "/c".into(), &f).unwrap();
        assert_eq!(s.name, "other");
        assert!(s.stored.is_none());
        assert_eq!(s.control_plane.as_deref(), Some("https://flag.example"));
        assert_eq!(s.gateway, None);
    }

    #[test]
    fn the_default_profile_and_the_variable() {
        let f = ConfigFile::default();
        let s = Selection::resolve_in(&Flags::default(), &MapEnv::new(), "/c".into(), &f).unwrap();
        assert_eq!((s.name.as_str(), s.name_origin), ("default", Origin::Unset));
        let env = MapEnv::new().with(PROFILE_VAR, "ci");
        let s = Selection::resolve_in(&Flags::default(), &env, "/c".into(), &f).unwrap();
        assert_eq!(
            (s.name.as_str(), s.name_origin),
            ("ci", Origin::Environment)
        );
        let env = MapEnv::new().with(PROFILE_VAR, "../evil");
        assert!(Selection::resolve_in(&Flags::default(), &env, "/c".into(), &f).is_err());
    }

    #[test]
    fn a_file_with_a_credential_or_an_unknown_key_is_refused() {
        for bad in [
            "[profiles.x]\ntoken = \"bcs_xxxxxxxx\"\n",
            "[profiles.x]\ncontrol_plane = \"ftp://x\"\n",
            "[profiles.x]\ncontrol_plane = \"https://u:p@x\"\n",
            "[profiles.\"a b\"]\n",
            "[profiles.x.services]\n\"Bad-Name\" = \"https://x\"\n",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let p = dir.path().join(CONFIG_FILE);
            std::fs::write(&p, bad).unwrap();
            let e = ConfigFile::load(&p).unwrap_err();
            assert_eq!(e.code, "invalid_file", "{bad}");
        }
    }

    #[test]
    fn save_and_load_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("brutor").join(CONFIG_FILE);
        let mut f = ConfigFile {
            current: Some("local".into()),
            ..ConfigFile::default()
        };
        let e = f.entry("local");
        e.control_plane = Some("http://localhost:5050".into());
        e.read_only = true;
        e.credential_storage = CredentialStorage::File;
        e.services
            .insert("agents".into(), "http://localhost:8300".into());
        f.save(&p).unwrap();
        assert_eq!(ConfigFile::load(&p).unwrap(), f);
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains("read_only = true"), "{text}");
        assert!(ConfigFile::load(&dir.path().join("none.toml")).unwrap() == ConfigFile::default());
    }

    #[test]
    fn urls() {
        assert_eq!(
            normalize_url("HTTPS://CP.Example:443/base/", "x").unwrap(),
            "https://cp.example/base"
        );
        for bad in [
            "cp.example",
            "file:///etc/passwd",
            "https://a@b",
            "https://b/?q=1",
        ] {
            assert!(normalize_url(bad, "x").is_err(), "{bad}");
        }
        assert!(is_insecure_remote("http://cp.example"));
        assert!(!is_insecure_remote("http://localhost:5050"));
        assert!(!is_insecure_remote("http://127.0.0.1:5050"));
        assert!(!is_insecure_remote("https://cp.example"));
    }

    #[test]
    fn service_names_and_variables() {
        assert!(validate_service_name("agents").is_ok());
        assert!(validate_service_name("agent_runtime2").is_ok());
        for bad in ["", "Agents", "a-b", "1a", &"a".repeat(33)] {
            assert!(validate_service_name(bad).is_err(), "{bad}");
        }
        assert_eq!(service_var("agents"), "BRUTOR_SERVICE_AGENTS_URL");
    }

    #[test]
    fn prescan_reads_the_selection_flags() {
        let args: Vec<std::ffi::OsString> = [
            "brutor",
            "--profile",
            "p",
            "--control-plane=https://x",
            "--",
            "--tenant",
            "t",
        ]
        .iter()
        .map(Into::into)
        .collect();
        let f = Flags::prescan(&args);
        assert_eq!(f.profile.as_deref(), Some("p"));
        assert_eq!(f.control_plane.as_deref(), Some("https://x"));
        assert_eq!(f.tenant, None);
    }
}
