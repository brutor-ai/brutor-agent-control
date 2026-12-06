// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! External subcommands: `brutor <name> ...`, where `<name>` is no built-in
//! command, runs `brutor-<name>` from `PATH` (git-style), so other Brutor
//! products add their commands without this binary knowing them.
//!
//! * A built-in always wins; a name is `[a-z][a-z0-9-]{0,31}`.
//! * Only absolute `PATH` entries are searched, and never the working
//!   directory (even when an absolute entry names it).
//! * The child gets the **context, never a credential**: the profile, both
//!   URLs, the tenant, the output format, `BRUTOR_NO_INPUT`, the profile's
//!   service URLs and `BRUTOR_CLI_VERSION`; every credential variable is
//!   removed from its environment. It asks for a credential through the
//!   pipe-only helpers `brutor auth admin-token` and `brutor auth runtime-key`.
//!   A credential this process read from the environment reaches them
//!   through the credential channel (`crate::channel`), never a variable.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::channel::Channel;
use crate::channel::Served;
use crate::env::Env;
use crate::env_vars::REGISTRY;

/// The prefix of an external subcommand's executable.
pub const PREFIX: &str = "brutor-";

/// The variable that tells the child which CLI started it.
pub const CLI_VERSION_VAR: &str = "BRUTOR_CLI_VERSION";

/// Whether `name` may be an external subcommand: `[a-z][a-z0-9-]{0,31}`.
pub fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// The directories searched: the absolute `PATH` entries, in order, other
/// than the working directory.
fn search_dirs(env: &dyn Env, cwd: Option<&Path>) -> Vec<PathBuf> {
    let Some(path) = env.var_os("PATH") else {
        return Vec::new();
    };
    let cwd = cwd.and_then(|c| c.canonicalize().ok());
    std::env::split_paths(&path)
        .filter(|d| d.is_absolute())
        .filter(|d| match (&cwd, d.canonicalize()) {
            (Some(c), Ok(d)) => &d != c,
            _ => true,
        })
        .collect()
}

fn extensions(env: &dyn Env) -> Vec<OsString> {
    if !cfg!(windows) {
        return vec![OsString::new()];
    }
    env.non_empty("PATHEXT")
        .and_then(|v| v.into_string().ok())
        .unwrap_or_else(|| ".COM;.EXE".to_owned())
        .split(';')
        .filter(|e| matches!(e.to_ascii_lowercase().as_str(), ".exe" | ".com"))
        .map(OsString::from)
        .collect()
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    p.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.metadata().is_ok_and(|m| m.is_file())
}

/// The executable `brutor-<name>` resolves to, when `name` is valid and one is found.
pub fn resolve(name: &str, env: &dyn Env, cwd: Option<&Path>) -> Option<PathBuf> {
    if !valid_name(name) {
        return None;
    }
    let exts = extensions(env);
    for dir in search_dirs(env, cwd) {
        for ext in &exts {
            let mut file = OsString::from(PREFIX);
            file.push(name);
            file.push(ext);
            let p = dir.join(file);
            if is_executable(&p) {
                return Some(p);
            }
        }
    }
    None
}

/// Every external subcommand on `PATH` that no built-in shadows: name and
/// executable, the first of each name, sorted by name.
pub fn list(env: &dyn Env, cwd: Option<&Path>, builtins: &[&str]) -> Vec<(String, PathBuf)> {
    let exts = extensions(env);
    let mut found: Vec<(String, PathBuf)> = Vec::new();
    for dir in search_dirs(env, cwd) {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut names: Vec<(String, PathBuf)> = entries
            .filter_map(Result::ok)
            .filter_map(|e| {
                let file = e.file_name().into_string().ok()?;
                let rest = file.strip_prefix(PREFIX)?;
                let name = exts.iter().find_map(|x| {
                    let x = x.to_str()?;
                    if x.is_empty() {
                        Some(rest)
                    } else {
                        rest.strip_suffix(x)
                            .or_else(|| rest.strip_suffix(&x.to_ascii_lowercase()))
                    }
                })?;
                (valid_name(name) && !builtins.contains(&name) && is_executable(&e.path()))
                    .then(|| (name.to_owned(), e.path()))
            })
            .collect();
        names.sort();
        for (n, p) in names {
            if !found.iter().any(|(f, _)| *f == n) {
                found.push((n, p));
            }
        }
    }
    found.sort();
    found
}

/// The context the child gets.
#[derive(Debug, Clone, Default)]
pub struct ChildContext {
    /// The variables set, in order.
    pub set: Vec<(String, String)>,
}

/// The variables that carry a credential: removed from the child's environment.
pub fn credential_vars() -> impl Iterator<Item = &'static str> {
    REGISTRY.iter().filter(|v| v.secret).map(|v| v.name)
}

/// Run `program` with `args` and `context`, its standard streams this
/// process's; its exit code (a signal: 128 + the signal; unknown: 1).
///
/// `served`: the credentials this process read from the environment, which
/// the child's helpers get through the credential channel
/// (`crate::channel`), open while the child runs; never through a variable.
pub fn run(
    program: &Path,
    args: &[OsString],
    context: &ChildContext,
    served: Option<Served>,
) -> std::io::Result<u8> {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    for v in credential_vars() {
        cmd.env_remove(v);
    }
    for (k, v) in &context.set {
        cmd.env(k, v);
    }
    let status = spawn_and_wait(&mut cmd, served)?;
    if let Some(code) = status.code() {
        return Ok(u8::try_from(code).unwrap_or(1));
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return Ok(u8::try_from(128 + sig).unwrap_or(1));
        }
    }
    Ok(1)
}

fn spawn_and_wait(
    cmd: &mut std::process::Command,
    served: Option<Served>,
) -> std::io::Result<std::process::ExitStatus> {
    let Some(served) = served.filter(|s| !s.is_empty()) else {
        // No channel of ours. One this process was itself given (an
        // external subcommand that runs `brutor <other>`) stays usable by
        // the child: on Unix it inherits the descriptor, on Windows it is
        // in the parent's job and gets the variable.
        return cmd.status();
    };
    let mut channel = Channel::open(served)?;
    if let Some(v) = channel.variable() {
        cmd.env(crate::channel::VAR, v);
    }
    let mut child = channel.spawn(cmd)?;
    let status = child.wait();
    channel.close();
    status
}

/// The closest built-in or external name to `name`, for a "did you mean".
pub fn suggest<'a>(name: &str, candidates: impl IntoIterator<Item = &'a str>) -> Option<String> {
    candidates
        .into_iter()
        .map(|c| (strsim::jaro_winkler(name, c), c))
        .filter(|(score, _)| *score > 0.8)
        .max_by(|a, b| a.0.total_cmp(&b.0))
        .map(|(_, c)| c.to_owned())
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use crate::env::MapEnv;
    use std::os::unix::fs::PermissionsExt;

    fn exe(dir: &Path, name: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn names() {
        for ok in ["agent", "a", "agent-runtime", "x1"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in [
            "",
            "Agent",
            "1a",
            "-a",
            "a_b",
            "a/b",
            "..",
            "a.b",
            &"a".repeat(33),
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn only_absolute_path_entries_and_never_the_working_directory() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let cwd = tempfile::tempdir().unwrap();
        exe(cwd.path(), "brutor-agent");
        let in_b = exe(b.path(), "brutor-agent");
        // `.`, a relative entry, the working directory named absolutely, then b.
        let path = std::env::join_paths([
            PathBuf::from("."),
            PathBuf::from("rel"),
            cwd.path().to_owned(),
            a.path().to_owned(),
            b.path().to_owned(),
        ])
        .unwrap();
        let env = MapEnv::new().with("PATH", path);
        assert_eq!(resolve("agent", &env, Some(cwd.path())), Some(in_b.clone()));
        // Without b, nothing: the working directory's copy is never run.
        let env = MapEnv::new().with(
            "PATH",
            std::env::join_paths([cwd.path(), a.path()]).unwrap(),
        );
        assert_eq!(resolve("agent", &env, Some(cwd.path())), None);
    }

    #[test]
    fn a_bad_name_or_a_non_executable_never_resolves() {
        let d = tempfile::tempdir().unwrap();
        exe(d.path(), "brutor-Bad");
        std::fs::write(d.path().join("brutor-plain"), "").unwrap();
        exe(d.path(), "brutor-..");
        let env = MapEnv::new().with("PATH", d.path());
        assert_eq!(resolve("Bad", &env, None), None);
        assert_eq!(resolve("plain", &env, None), None);
        assert_eq!(resolve("..", &env, None), None);
    }

    #[test]
    fn the_list_skips_builtins_and_keeps_the_first_of_a_name() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let first = exe(a.path(), "brutor-agent");
        exe(b.path(), "brutor-agent");
        exe(b.path(), "brutor-login");
        let eval = exe(b.path(), "brutor-eval");
        let env = MapEnv::new().with("PATH", std::env::join_paths([a.path(), b.path()]).unwrap());
        assert_eq!(
            list(&env, None, &["login"]),
            [("agent".to_owned(), first), ("eval".to_owned(), eval)]
        );
    }

    #[test]
    fn suggestions() {
        assert_eq!(
            suggest("logni", ["login", "logout", "version"]).as_deref(),
            Some("login")
        );
        assert_eq!(suggest("zzz", ["login"]), None);
    }
}
