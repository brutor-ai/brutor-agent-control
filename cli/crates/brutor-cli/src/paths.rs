// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Where the CLI keeps its files.
//!
//! | | Linux and macOS | Windows |
//! |---|---|---|
//! | configuration (profiles, the insecure credentials file) | `$XDG_CONFIG_HOME/brutor`, else `~/.config/brutor` | `%APPDATA%\brutor` |
//! | state (installed skills, setup backups) | `$XDG_STATE_HOME/brutor`, else `~/.local/state/brutor` | `%LOCALAPPDATA%\brutor` |
//!
//! macOS uses the XDG locations too, as most command-line tools do, so the
//! same path works in every shell and in the docs. A relative `XDG_*` value is
//! ignored, as the XDG Base Directory specification requires.

use std::path::{Path, PathBuf};

use crate::env::{Env, MapEnv};

/// The directory name under each base.
pub const APP_DIR: &str = "brutor";

/// No base directory could be found.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("cannot find the {what} directory: set {hint}")]
pub struct NoBaseDir {
    what: &'static str,
    hint: &'static str,
}

/// Which family of base directories an OS has: the table above.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    /// Linux and macOS: the XDG variables, and `HOME`.
    Xdg,
    /// Windows: `APPDATA`, `LOCALAPPDATA` and `USERPROFILE`.
    Windows,
}

impl Family {
    /// The family of the OS this binary runs on.
    const HOST: Self = if cfg!(windows) {
        Self::Windows
    } else {
        Self::Xdg
    };
}

/// The configuration directory.
pub fn config_dir(env: &dyn Env) -> Result<PathBuf, NoBaseDir> {
    config_dir_of(Family::HOST, env)
}

/// The state directory.
pub fn state_dir(env: &dyn Env) -> Result<PathBuf, NoBaseDir> {
    state_dir_of(Family::HOST, env)
}

/// The cache directory (what can be fetched again: the configuration
/// kinds' schemas of a server, a provider's description).
pub fn cache_dir(env: &dyn Env) -> Result<PathBuf, NoBaseDir> {
    cache_dir_of(Family::HOST, env)
}

/// The user's home directory: `HOME`, or `USERPROFILE` on Windows.
pub fn home_dir(env: &dyn Env) -> Option<PathBuf> {
    home_dir_of(Family::HOST, env)
}

/// An environment whose every base directory is under `dir`, whatever the
/// OS: the home directory is `dir` (`HOME`, `USERPROFILE`), the
/// configuration base `dir` (`XDG_CONFIG_HOME`, `APPDATA`), the state base
/// `dir/state` (`XDG_STATE_HOME`, `LOCALAPPDATA`), so the configuration is in
/// `dir/brutor` and the state in `dir/state/brutor` on every OS. What a host
/// that must not read or write the person's own files starts from (the
/// tests' hosts): an environment that sets one family's variables alone
/// leaves the CLI no configuration directory on the other's OS.
pub fn contained_env(dir: &Path) -> MapEnv {
    let state = dir.join("state");
    MapEnv::new()
        .with("HOME", dir)
        .with("XDG_CONFIG_HOME", dir)
        .with("XDG_STATE_HOME", &state)
        .with("USERPROFILE", dir)
        .with("APPDATA", dir)
        .with("LOCALAPPDATA", &state)
}

fn config_dir_of(family: Family, env: &dyn Env) -> Result<PathBuf, NoBaseDir> {
    match family {
        Family::Windows => windows_dir(env, "APPDATA", "configuration"),
        Family::Xdg => xdg_dir(
            family,
            env,
            "XDG_CONFIG_HOME",
            &[".config"],
            "configuration",
        ),
    }
}

fn state_dir_of(family: Family, env: &dyn Env) -> Result<PathBuf, NoBaseDir> {
    match family {
        Family::Windows => windows_dir(env, "LOCALAPPDATA", "state"),
        Family::Xdg => xdg_dir(family, env, "XDG_STATE_HOME", &[".local", "state"], "state"),
    }
}

fn cache_dir_of(family: Family, env: &dyn Env) -> Result<PathBuf, NoBaseDir> {
    match family {
        Family::Windows => windows_dir(env, "LOCALAPPDATA", "cache").map(|d| d.join("cache")),
        Family::Xdg => xdg_dir(family, env, "XDG_CACHE_HOME", &[".cache"], "cache"),
    }
}

fn home_dir_of(family: Family, env: &dyn Env) -> Option<PathBuf> {
    let var = match family {
        Family::Windows => "USERPROFILE",
        Family::Xdg => "HOME",
    };
    env.non_empty(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// `path` as the person reads it: under their home directory, written from
/// `~` (`~/.config/brutor/config.toml`). Output that names a path is pasted
/// into tickets and CI logs; the home directory names the account.
pub fn for_display(path: &Path, env: &dyn Env) -> String {
    match home_dir(env).and_then(|home| path.strip_prefix(&home).ok().map(Path::to_path_buf)) {
        Some(rest) if rest.as_os_str().is_empty() => "~".to_owned(),
        Some(rest) => format!("~{}{}", std::path::MAIN_SEPARATOR, rest.display()),
        None => path.display().to_string(),
    }
}

fn xdg_dir(
    family: Family,
    env: &dyn Env,
    var: &'static str,
    fallback: &[&str],
    what: &'static str,
) -> Result<PathBuf, NoBaseDir> {
    if let Some(base) = env
        .non_empty(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        return Ok(base.join(APP_DIR));
    }
    let home = home_dir_of(family, env).ok_or(NoBaseDir {
        what,
        hint: match var {
            "XDG_CONFIG_HOME" => "HOME or XDG_CONFIG_HOME",
            "XDG_CACHE_HOME" => "HOME or XDG_CACHE_HOME",
            _ => "HOME or XDG_STATE_HOME",
        },
    })?;
    Ok(fallback.iter().fold(home, |p, s| p.join(s)).join(APP_DIR))
}

fn windows_dir(env: &dyn Env, var: &'static str, what: &'static str) -> Result<PathBuf, NoBaseDir> {
    env.non_empty(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|p| p.join(APP_DIR))
        .ok_or(NoBaseDir { what, hint: var })
}

#[cfg(test)]
mod every_os_tests {
    use super::*;

    /// Both families, on whichever OS runs the test: a host that set one
    /// family's variables alone passed on Linux and macOS and left the CLI
    /// no configuration directory on Windows.
    #[test]
    fn a_contained_environment_holds_every_base_directory_of_each_family() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let env = contained_env(d);
        for family in [Family::Xdg, Family::Windows] {
            assert_eq!(
                config_dir_of(family, &env).unwrap(),
                d.join(APP_DIR),
                "{family:?}"
            );
            assert_eq!(
                state_dir_of(family, &env).unwrap(),
                d.join("state").join(APP_DIR),
                "{family:?}"
            );
            assert!(
                cache_dir_of(family, &env).unwrap().starts_with(d),
                "{family:?}"
            );
            assert_eq!(home_dir_of(family, &env).unwrap(), d, "{family:?}");
        }
        assert_eq!(config_dir(&env).unwrap(), d.join(APP_DIR));
    }

    #[test]
    fn one_familys_variables_leave_the_other_without_a_configuration_directory() {
        let dir = tempfile::tempdir().unwrap();
        let xdg = MapEnv::new()
            .with("XDG_CONFIG_HOME", dir.path())
            .with("HOME", dir.path());
        assert!(config_dir_of(Family::Xdg, &xdg).is_ok());
        assert_eq!(
            config_dir_of(Family::Windows, &xdg)
                .unwrap_err()
                .to_string(),
            "cannot find the configuration directory: set APPDATA"
        );
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;
    use crate::env::MapEnv;

    #[test]
    fn xdg_variables_win_over_home() {
        let env = MapEnv::new()
            .with("HOME", "/u/ada")
            .with("XDG_CONFIG_HOME", "/cfg")
            .with("XDG_STATE_HOME", "/st");
        assert_eq!(config_dir(&env).unwrap(), PathBuf::from("/cfg/brutor"));
        assert_eq!(state_dir(&env).unwrap(), PathBuf::from("/st/brutor"));
    }

    #[test]
    fn a_path_under_home_is_shown_from_the_tilde() {
        let env = MapEnv::new().with("HOME", "/u/ada");
        let sep = std::path::MAIN_SEPARATOR;
        assert_eq!(
            for_display(&config_dir(&env).unwrap().join("config.toml"), &env),
            format!("~{sep}.config{sep}brutor{sep}config.toml")
        );
        assert_eq!(for_display(Path::new("/u/ada"), &env), "~");
        // Not under home (another account's, a prefix that is not a parent): as it is.
        assert_eq!(for_display(Path::new("/cfg/brutor"), &env), "/cfg/brutor");
        assert_eq!(for_display(Path::new("/u/adam/x"), &env), "/u/adam/x");
        assert_eq!(
            for_display(Path::new("/u/ada/x"), &MapEnv::new()),
            "/u/ada/x"
        );
    }

    #[test]
    fn home_fallbacks() {
        let env = MapEnv::new().with("HOME", "/u/ada");
        assert_eq!(
            config_dir(&env).unwrap(),
            PathBuf::from("/u/ada/.config/brutor")
        );
        assert_eq!(
            state_dir(&env).unwrap(),
            PathBuf::from("/u/ada/.local/state/brutor")
        );
    }

    #[test]
    fn a_relative_or_empty_xdg_value_is_ignored() {
        let env = MapEnv::new()
            .with("HOME", "/u/ada")
            .with("XDG_CONFIG_HOME", "relative/cfg")
            .with("XDG_STATE_HOME", "");
        assert_eq!(
            config_dir(&env).unwrap(),
            PathBuf::from("/u/ada/.config/brutor")
        );
        assert_eq!(
            state_dir(&env).unwrap(),
            PathBuf::from("/u/ada/.local/state/brutor")
        );
    }

    #[test]
    fn no_home_is_an_error_naming_the_variables() {
        let err = config_dir(&MapEnv::new().with("HOME", "relative")).unwrap_err();
        assert_eq!(
            err.to_string(),
            "cannot find the configuration directory: set HOME or XDG_CONFIG_HOME"
        );
        assert!(state_dir(&MapEnv::new()).is_err());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use crate::env::MapEnv;

    #[test]
    fn appdata_and_localappdata() {
        let env = MapEnv::new()
            .with("APPDATA", r"C:\Profiles\ada\AppData\Roaming")
            .with("LOCALAPPDATA", r"C:\Profiles\ada\AppData\Local");
        assert_eq!(
            config_dir(&env).unwrap(),
            PathBuf::from(r"C:\Profiles\ada\AppData\Roaming\brutor")
        );
        assert_eq!(
            state_dir(&env).unwrap(),
            PathBuf::from(r"C:\Profiles\ada\AppData\Local\brutor")
        );
        assert!(config_dir(&MapEnv::new()).is_err());
    }
}
