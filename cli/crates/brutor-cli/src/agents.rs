// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Which local AI tools are installed.
//!
//! One table, [`TOOLS`]: for each tool, its id (the value of `--tool`), the
//! configuration paths that betray it (relative to the home directory, per
//! platform, or under the directory a variable names), its executables, and
//! the user-level directory it loads Agent Skills from. A tool is detected
//! when any of its paths or executables exists. Detection only reads
//! metadata: it opens no file and runs nothing.
//!
//! A skills directory is in the table only when the tool's own
//! documentation states it (the link is beside it); a tool without one is
//! refused by the commands that write skills, never guessed.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::env::Env;
use crate::paths;

/// A platform, for the paths that differ between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// macOS.
    MacOs,
    /// Linux and the other Unixes.
    Linux,
    /// Windows.
    Windows,
}

impl Platform {
    /// The platform this binary was built for.
    pub const fn current() -> Platform {
        if cfg!(target_os = "macos") {
            Platform::MacOs
        } else if cfg!(windows) {
            Platform::Windows
        } else {
            Platform::Linux
        }
    }
}

/// Where a marker path is.
#[derive(Debug, Clone, Copy)]
pub enum Base {
    /// Under the home directory.
    Home,
    /// Under the directory the variable names, when it is set (absolute only).
    Var(&'static str),
}

/// A path whose existence betrays a tool.
#[derive(Debug, Clone, Copy)]
pub struct Marker {
    /// The platforms it applies to (empty: every platform).
    pub platforms: &'static [Platform],
    /// What it is relative to.
    pub base: Base,
    /// The relative path, `/`-separated (`""` is the base itself).
    pub path: &'static str,
}

/// A local AI tool the CLI can configure.
#[derive(Debug, Clone, Copy)]
pub struct Tool {
    /// The `--tool` value.
    pub id: &'static str,
    /// The tool's name.
    pub label: &'static str,
    /// Paths that betray it.
    pub markers: &'static [Marker],
    /// Its executables, looked up on `PATH` (`PATHEXT` on Windows).
    pub executables: &'static [&'static str],
    /// The user-level directory it loads Agent Skills from, as its
    /// documentation states it (`None`: none is documented).
    pub skills: Option<SkillsDir>,
}

/// Where a tool loads a user's Agent Skills from: `<dir>/<name>/SKILL.md`.
#[derive(Debug, Clone, Copy)]
pub struct SkillsDir {
    /// A variable that relocates the tool's directory (absolute only), and
    /// the skills directory's path under it.
    pub var: Option<(&'static str, &'static str)>,
    /// The path under the home directory otherwise, `/`-separated.
    pub home: &'static str,
    /// The documentation that states it.
    pub docs: &'static str,
}

impl SkillsDir {
    /// The directory on this host (`None`: no home directory).
    pub fn resolve(&self, env: &dyn Env) -> Option<PathBuf> {
        if let Some((var, rel)) = self.var
            && let Some(base) = env
                .non_empty(var)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        {
            return Some(join(&base, rel));
        }
        paths::home_dir(env).map(|h| join(&h, self.home))
    }
}

/// The shared directory of the Agent Skills convention, which Codex reads
/// and Cursor and Gemini CLI read beside their own.
const AGENTS_SKILLS: &str = ".agents/skills";

const ANY: &[Platform] = &[];
const MAC: &[Platform] = &[Platform::MacOs];
const LINUX: &[Platform] = &[Platform::Linux];

const fn home(platforms: &'static [Platform], path: &'static str) -> Marker {
    Marker {
        platforms,
        base: Base::Home,
        path,
    }
}

const fn var(var: &'static str, path: &'static str) -> Marker {
    Marker {
        platforms: ANY,
        base: Base::Var(var),
        path,
    }
}

/// The tools, in the order the CLI lists them.
pub const TOOLS: &[Tool] = &[
    Tool {
        id: "claude-code",
        label: "Claude Code",
        markers: &[
            var("CLAUDE_CONFIG_DIR", ""),
            home(ANY, ".claude"),
            home(ANY, ".claude.json"),
        ],
        executables: &["claude"],
        // https://code.claude.com/docs/en/skills: ~/.claude/skills/<name>/SKILL.md;
        // https://code.claude.com/docs/en/settings: CLAUDE_CONFIG_DIR relocates ~/.claude.
        skills: Some(SkillsDir {
            var: Some(("CLAUDE_CONFIG_DIR", "skills")),
            home: ".claude/skills",
            docs: "https://code.claude.com/docs/en/skills",
        }),
    },
    Tool {
        id: "codex",
        label: "Codex CLI",
        markers: &[var("CODEX_HOME", ""), home(ANY, ".codex")],
        executables: &["codex"],
        // https://learn.chatgpt.com/docs/build-skills: the USER scope is $HOME/.agents/skills.
        skills: Some(SkillsDir {
            var: None,
            home: AGENTS_SKILLS,
            docs: "https://learn.chatgpt.com/docs/build-skills",
        }),
    },
    Tool {
        id: "cursor",
        label: "Cursor",
        markers: &[
            home(ANY, ".cursor"),
            home(MAC, "Library/Application Support/Cursor"),
            home(LINUX, ".config/Cursor"),
            var("APPDATA", "Cursor"),
        ],
        executables: &["cursor"],
        // https://cursor.com/docs/context/skills: user-level ~/.agents/skills/ and ~/.cursor/skills/.
        skills: Some(SkillsDir {
            var: None,
            home: AGENTS_SKILLS,
            docs: "https://cursor.com/docs/context/skills",
        }),
    },
    Tool {
        id: "vscode",
        label: "VS Code",
        markers: &[
            home(MAC, "Library/Application Support/Code"),
            home(LINUX, ".config/Code"),
            var("APPDATA", "Code"),
            home(ANY, ".vscode"),
        ],
        executables: &["code"],
        // https://code.visualstudio.com/docs/copilot/customization/agent-skills:
        // the Copilot harness's personal skills are ~/.copilot/skills/.
        skills: Some(SkillsDir {
            var: None,
            home: ".copilot/skills",
            docs: "https://code.visualstudio.com/docs/copilot/customization/agent-skills",
        }),
    },
    Tool {
        id: "gemini",
        label: "Gemini CLI",
        markers: &[home(ANY, ".gemini")],
        executables: &["gemini"],
        // https://geminicli.com/docs/cli/skills: user skills are ~/.gemini/skills/
        // or the ~/.agents/skills/ alias, which takes precedence.
        skills: Some(SkillsDir {
            var: None,
            home: AGENTS_SKILLS,
            docs: "https://geminicli.com/docs/cli/skills",
        }),
    },
    Tool {
        id: "agents",
        label: "Agent Skills directory (~/.agents)",
        markers: &[home(ANY, ".agents")],
        executables: &[],
        // The Agent Skills convention's shared user directory.
        skills: Some(SkillsDir {
            var: None,
            home: AGENTS_SKILLS,
            docs: "https://learn.chatgpt.com/docs/build-skills",
        }),
    },
];

/// The tool with this `--tool` id.
pub fn tool(id: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.id == id)
}

/// The ids of the tools with a documented skills directory.
pub fn skill_tools() -> Vec<&'static str> {
    TOOLS
        .iter()
        .filter(|t| t.skills.is_some())
        .map(|t| t.id)
        .collect()
}

/// What betrayed a tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    /// A configuration path exists.
    Path(PathBuf),
    /// An executable is on `PATH`.
    Executable(PathBuf),
}

/// A tool and what was found of it (empty: not detected).
#[derive(Debug, Clone)]
pub struct Detection {
    /// The tool.
    pub tool: &'static Tool,
    /// What was found.
    pub evidence: Vec<Evidence>,
}

impl Detection {
    /// Whether anything of the tool was found.
    pub fn detected(&self) -> bool {
        !self.evidence.is_empty()
    }
}

/// Every tool of [`TOOLS`], each with what was found of it on this host.
pub fn detect(env: &dyn Env, platform: Platform) -> Vec<Detection> {
    let home = paths::home_dir(env);
    let path_dirs: Vec<PathBuf> = env
        .var_os("PATH")
        .map(|p| {
            std::env::split_paths(&p)
                .filter(|d| d.is_absolute())
                .collect()
        })
        .unwrap_or_default();
    let exts = executable_extensions(env, platform);
    TOOLS
        .iter()
        .map(|tool| {
            let mut evidence = Vec::new();
            for m in tool.markers {
                if !m.platforms.is_empty() && !m.platforms.contains(&platform) {
                    continue;
                }
                let base = match m.base {
                    Base::Home => home.clone(),
                    Base::Var(v) => env
                        .non_empty(v)
                        .map(PathBuf::from)
                        .filter(|p| p.is_absolute()),
                };
                let Some(base) = base else { continue };
                let p = join(&base, m.path);
                if p.symlink_metadata().is_ok() && !evidence.contains(&Evidence::Path(p.clone())) {
                    evidence.push(Evidence::Path(p));
                }
            }
            for exe in tool.executables {
                if let Some(p) = find_executable(exe, &path_dirs, &exts) {
                    evidence.push(Evidence::Executable(p));
                }
            }
            Detection { tool, evidence }
        })
        .collect()
}

/// The executable `name` on this host's `PATH`, if any.
pub fn on_path(env: &dyn Env, name: &str, platform: Platform) -> Option<PathBuf> {
    let dirs: Vec<PathBuf> = env
        .var_os("PATH")
        .map(|p| {
            std::env::split_paths(&p)
                .filter(|d| d.is_absolute())
                .collect()
        })
        .unwrap_or_default();
    find_executable(name, &dirs, &executable_extensions(env, platform))
}

fn join(base: &Path, rel: &str) -> PathBuf {
    rel.split('/')
        .filter(|s| !s.is_empty())
        .fold(base.to_owned(), |p, s| p.join(s))
}

fn executable_extensions(env: &dyn Env, platform: Platform) -> Vec<OsString> {
    if platform != Platform::Windows {
        return vec![OsString::new()];
    }
    let pathext = env
        .non_empty("PATHEXT")
        .and_then(|v| v.into_string().ok())
        .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".to_owned());
    pathext
        .split(';')
        .filter(|e| !e.is_empty())
        .map(|e| OsString::from(e.to_ascii_lowercase()))
        .collect()
}

fn find_executable(name: &str, dirs: &[PathBuf], exts: &[OsString]) -> Option<PathBuf> {
    for dir in dirs {
        for ext in exts {
            let mut file = OsString::from(name);
            file.push(ext);
            let p = dir.join(file);
            if is_executable(&p) {
                return Some(p);
            }
        }
    }
    None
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::MapEnv;

    fn found(d: &[Detection]) -> Vec<&'static str> {
        d.iter()
            .filter(|d| d.detected())
            .map(|d| d.tool.id)
            .collect()
    }

    fn home_env(home: &Path) -> MapEnv {
        if cfg!(windows) {
            MapEnv::new().with("USERPROFILE", home)
        } else {
            MapEnv::new().with("HOME", home)
        }
    }

    #[test]
    fn ids_are_unique_and_are_the_tool_values_of_the_command_line() {
        let mut ids: Vec<_> = TOOLS.iter().map(|t| t.id).collect();
        assert_eq!(
            ids,
            [
                "claude-code",
                "codex",
                "cursor",
                "vscode",
                "gemini",
                "agents"
            ]
        );
        ids.dedup();
        assert_eq!(ids.len(), TOOLS.len());
        assert_eq!(tool("codex").map(|t| t.label), Some("Codex CLI"));
        assert!(tool("goose").is_none());
    }

    #[test]
    fn skills_directories_are_the_documented_ones() {
        let home = tempfile::tempdir().unwrap();
        let env = home_env(home.path());
        let dir = |id: &str| {
            tool(id)
                .and_then(|t| t.skills)
                .and_then(|s| s.resolve(&env))
        };
        assert_eq!(
            dir("claude-code"),
            Some(home.path().join(".claude").join("skills"))
        );
        for shared in ["codex", "cursor", "gemini", "agents"] {
            assert_eq!(
                dir(shared),
                Some(home.path().join(".agents").join("skills")),
                "{shared}"
            );
        }
        assert_eq!(
            dir("vscode"),
            Some(home.path().join(".copilot").join("skills"))
        );
        // Every directory names the documentation that states it.
        for t in TOOLS {
            let s = t.skills.unwrap();
            assert!(s.docs.starts_with("https://"), "{}", t.id);
        }
        assert_eq!(skill_tools().len(), TOOLS.len());
        // CLAUDE_CONFIG_DIR relocates Claude Code's (absolute only).
        let elsewhere = tempfile::tempdir().unwrap();
        let moved = home_env(home.path()).with("CLAUDE_CONFIG_DIR", elsewhere.path());
        let s = tool("claude-code").and_then(|t| t.skills).unwrap();
        assert_eq!(s.resolve(&moved), Some(elsewhere.path().join("skills")));
        let relative = home_env(home.path()).with("CLAUDE_CONFIG_DIR", "rel");
        assert_eq!(
            s.resolve(&relative),
            Some(home.path().join(".claude").join("skills"))
        );
        assert_eq!(s.resolve(&MapEnv::new()), None);
    }

    #[test]
    fn an_empty_home_detects_nothing() {
        let home = tempfile::tempdir().unwrap();
        assert!(found(&detect(&home_env(home.path()), Platform::current())).is_empty());
        // no home at all is not an error either
        assert!(found(&detect(&MapEnv::new(), Platform::current())).is_empty());
    }

    #[test]
    fn home_markers() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join(".claude")).unwrap();
        std::fs::write(home.path().join(".claude.json"), "{}").unwrap();
        std::fs::create_dir(home.path().join(".gemini")).unwrap();
        std::fs::create_dir(home.path().join(".agents")).unwrap();
        let d = detect(&home_env(home.path()), Platform::current());
        assert_eq!(found(&d), ["claude-code", "gemini", "agents"]);
        assert_eq!(
            d[0].evidence,
            [
                Evidence::Path(home.path().join(".claude")),
                Evidence::Path(home.path().join(".claude.json"))
            ]
        );
    }

    #[test]
    fn platform_specific_markers_apply_on_their_platform_only() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join("Library/Application Support/Code")).unwrap();
        std::fs::create_dir_all(home.path().join(".config/Cursor")).unwrap();
        let env = home_env(home.path());
        assert_eq!(found(&detect(&env, Platform::MacOs)), ["vscode"]);
        assert_eq!(found(&detect(&env, Platform::Linux)), ["cursor"]);
        assert!(found(&detect(&env, Platform::Windows)).is_empty());
    }

    #[test]
    fn a_variable_names_a_tools_own_directory() {
        let home = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let appdata = tempfile::tempdir().unwrap();
        std::fs::create_dir(appdata.path().join("Code")).unwrap();
        let env = home_env(home.path())
            .with("CODEX_HOME", elsewhere.path())
            .with("CLAUDE_CONFIG_DIR", "relative/is/ignored")
            .with("APPDATA", appdata.path());
        let d = detect(&env, Platform::Windows);
        assert_eq!(found(&d), ["codex", "vscode"]);
        assert_eq!(d[1].evidence, [Evidence::Path(elsewhere.path().to_owned())]);
    }

    #[cfg(unix)]
    #[test]
    fn executables_on_path_count_only_when_executable() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let exe = bin.path().join("codex");
        std::fs::write(&exe, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let not_exe = bin.path().join("gemini");
        std::fs::write(&not_exe, "").unwrap();
        std::fs::set_permissions(&not_exe, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::create_dir(bin.path().join("claude")).unwrap(); // a directory is not an executable
        let path = std::env::join_paths(["relative/bin".into(), bin.path().to_owned()]).unwrap();
        let d = detect(&home_env(home.path()).with("PATH", path), Platform::Linux);
        assert_eq!(found(&d), ["codex"]);
        assert_eq!(d[1].evidence, [Evidence::Executable(exe)]);
    }

    #[test]
    fn windows_executables_use_pathext() {
        let home = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        std::fs::write(bin.path().join("code.cmd"), "").unwrap();
        std::fs::write(bin.path().join("gemini"), "").unwrap(); // no extension: not run by Windows
        #[cfg(unix)]
        for f in ["code.cmd", "gemini"] {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(bin.path().join(f), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        let env = home_env(home.path())
            .with("PATH", bin.path())
            .with("PATHEXT", ".EXE;.CMD");
        assert_eq!(found(&detect(&env, Platform::Windows)), ["vscode"]);
    }
}
