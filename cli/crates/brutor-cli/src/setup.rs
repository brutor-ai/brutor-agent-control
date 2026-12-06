// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor setup` and `brutor mcp connect`: point a local AI tool at the
//! gateway, keeping the runtime key out of its files.
//!
//! One function per tool says what the tool's own configuration needs
//! ([`plan`]): which file, which members, and what cannot be written (a
//! line for the shell profile, steps in a settings screen). Each format and
//! location is the tool's documented one, cited beside it. The runtime key
//! never goes into a file:
//!
//! | tool | model traffic | MCP servers |
//! |---|---|---|
//! | Claude Code | `apiKeyHelper` runs `brutor auth runtime-key` | `headersHelper` runs `brutor auth runtime-key --mcp-headers` |
//! | Codex CLI | the provider's `auth.command` runs `brutor auth runtime-key` | `bearer_token_env_var = "BRUTOR_API_KEY"` |
//! | Cursor | steps in Settings (no file) | `${env:BRUTOR_API_KEY}` in the header |
//! | VS Code | steps (Custom Endpoint) | `${input:brutor-runtime-key}`: VS Code asks once and keeps it in its secret storage |
//! | Gemini CLI | `GOOGLE_GEMINI_BASE_URL` and `GEMINI_API_KEY` in the shell | `${BRUTOR_API_KEY}` in the header |
//!
//! Applying a plan merges the members into the file (`tool_config`),
//! backs the file up first (timestamped, under the state directory) and
//! records each change in `setup-state.json`; `--undo` puts the file back
//! byte for byte when nothing changed it since, and otherwise puts back each
//! member that still holds the value setup wrote, leaving the rest.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::agents::Platform;
use crate::env::Env;
use crate::error::{CliCode, CliError};
use crate::paths;
use crate::tool_config::{self, Change, Format, Original, Wanted};

/// The tools `setup` configures, in its order.
pub const TOOLS: [&str; 5] = ["claude-code", "codex", "cursor", "vscode", "gemini"];

/// The variable the runtime key is read from where a tool can only read one.
pub const KEY_VAR: &str = "BRUTOR_API_KEY";

/// The id of the VS Code input that holds the key.
pub const VSCODE_INPUT: &str = "brutor-runtime-key";

/// An MCP server to configure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// Its id.
    pub id: String,
    /// Its name.
    pub name: String,
    /// The governed URL.
    pub url: String,
    /// It needs the person's own OAuth token.
    pub user_oauth: bool,
}

/// What to point the tools at.
#[derive(Debug, Clone)]
pub struct Target {
    /// The gateway's URL (no trailing slash).
    pub gateway: String,
    /// The program a credential helper runs (`brutor`, or its absolute path
    /// when `brutor` is not on `PATH`).
    pub program: String,
    /// The profile the helper names.
    pub profile: String,
    /// Configure model traffic (`false`: MCP servers only, `mcp connect`).
    pub models: bool,
    /// The MCP servers.
    pub servers: Vec<Server>,
}

impl Target {
    /// The helper's arguments: `auth runtime-key --profile P` and `extra`.
    pub fn helper_args(&self, extra: &[&str]) -> Vec<String> {
        let mut a = vec![
            "auth".to_owned(),
            "runtime-key".to_owned(),
            "--profile".to_owned(),
            self.profile.clone(),
        ];
        a.extend(extra.iter().map(|s| (*s).to_owned()));
        a
    }

    /// The helper as one shell command line.
    pub fn helper_line(&self, extra: &[&str]) -> String {
        std::iter::once(self.program.clone())
            .chain(self.helper_args(extra))
            .map(|s| shell_quote(&s))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The shell profile line that puts the key in [`KEY_VAR`].
    pub fn key_export(&self) -> String {
        format!("export {KEY_VAR}=\"$({})\"", self.helper_line(&[]))
    }
}

/// `s` quoted for a POSIX shell when it needs to be.
pub fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@%+".contains(c))
    {
        return s.to_owned();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The entry name of `server` in a tool's configuration: `brutor-` and its
/// name in lower case, letters, digits and hyphens (its id when the name
/// leaves nothing, or when two servers would share one).
pub fn entry_names(servers: &[Server]) -> Vec<String> {
    fn slug(s: &str) -> String {
        let mut out = String::new();
        for c in s.chars() {
            if c.is_ascii_alphanumeric() {
                out.push(c.to_ascii_lowercase());
            } else if !out.ends_with('-') && !out.is_empty() {
                out.push('-');
            }
        }
        out.trim_end_matches('-').to_owned()
    }
    let first: Vec<String> = servers
        .iter()
        .map(|s| {
            let n = slug(&s.name);
            if n.is_empty() { slug(&s.id) } else { n }
        })
        .collect();
    first
        .iter()
        .zip(servers)
        .map(|(n, s)| {
            let shared = first.iter().filter(|o| *o == n).count() > 1;
            if shared {
                format!("brutor-{n}-{}", slug(&s.id))
            } else {
                format!("brutor-{n}")
            }
        })
        .collect()
}

/// One file a tool's plan edits.
#[derive(Debug, Clone)]
pub struct FilePlan {
    /// The file.
    pub path: PathBuf,
    /// Its format.
    pub format: Format,
    /// What it is for, one line.
    pub purpose: &'static str,
    /// The members to set.
    pub wanted: Wanted,
    /// The tool's documentation of the file.
    pub docs: &'static str,
}

/// A tool's plan.
#[derive(Debug, Clone)]
pub struct ToolPlan {
    /// The tool's id.
    pub tool: &'static str,
    /// The files to edit.
    pub files: Vec<FilePlan>,
    /// Lines for the shell profile (none written by the CLI).
    pub shell: Vec<String>,
    /// Steps in the tool's settings, for what no file holds.
    pub steps: Vec<String>,
    /// Anything else to know.
    pub notes: Vec<String>,
}

fn key(path: &[&str]) -> Vec<String> {
    path.iter().map(|s| (*s).to_owned()).collect()
}

fn home(env: &dyn Env) -> Result<PathBuf, CliError> {
    paths::home_dir(env).ok_or_else(|| {
        CliError::usage("cannot find the home directory: set HOME (USERPROFILE on Windows)")
    })
}

/// A directory a variable names (absolute only), else `default`.
fn dir_var(env: &dyn Env, var: &str, default: PathBuf) -> PathBuf {
    env.non_empty(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or(default)
}

fn oauth_note(servers: &[Server]) -> Option<String> {
    let names: Vec<&str> = servers
        .iter()
        .filter(|s| s.user_oauth)
        .map(|s| s.name.as_str())
        .collect();
    (!names.is_empty()).then(|| {
        format!(
            "{} need your own OAuth sign-in: the tool is sent to the gateway's sign-in on first use \
             (or connect them in the Brutor Portal, Enterprise)",
            names.join(", ")
        )
    })
}

/// The plan of `tool` for `target` on this host.
pub fn plan(
    tool: &str,
    env: &dyn Env,
    platform: Platform,
    target: &Target,
) -> Result<ToolPlan, CliError> {
    let names = entry_names(&target.servers);
    let servers: Vec<(&String, &Server)> = names.iter().zip(&target.servers).collect();
    let home = home(env)?;
    let mut p = ToolPlan {
        tool: TOOLS
            .iter()
            .find(|t| **t == tool)
            .copied()
            .ok_or_else(|| CliError::usage(format!("unknown tool {tool:?}")))?,
        files: Vec::new(),
        shell: Vec::new(),
        steps: Vec::new(),
        notes: Vec::new(),
    };
    p.notes.extend(oauth_note(&target.servers));
    match tool {
        // https://code.claude.com/docs/en/settings (settings.json, CLAUDE_CONFIG_DIR),
        // https://code.claude.com/docs/en/llm-gateway-connect (apiKeyHelper, env.ANTHROPIC_BASE_URL),
        // https://code.claude.com/docs/en/mcp (user scope in ~/.claude.json, type "http", headersHelper).
        "claude-code" => {
            let config = env
                .non_empty("CLAUDE_CONFIG_DIR")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute());
            let dir = config.clone().unwrap_or_else(|| home.join(".claude"));
            if target.models {
                p.files.push(FilePlan {
                    path: dir.join("settings.json"),
                    format: Format::Json,
                    purpose: "model traffic through the gateway; the key from `brutor auth runtime-key`",
                    wanted: vec![
                        (key(&["env", "ANTHROPIC_BASE_URL"]), json!(target.gateway)),
                        (key(&["apiKeyHelper"]), json!(target.helper_line(&[]))),
                    ],
                    docs: "https://code.claude.com/docs/en/llm-gateway-connect",
                });
                for var in ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"] {
                    if env.non_empty(var).is_some() {
                        p.notes.push(format!(
                            "{var} is set in this environment: Claude Code uses it before apiKeyHelper; unset it"
                        ));
                    }
                }
            }
            if !servers.is_empty() {
                let file = match &config {
                    Some(d) => d.join(".claude.json"),
                    None => home.join(".claude.json"),
                };
                p.files.push(FilePlan {
                    path: file,
                    format: Format::Json,
                    purpose: "the MCP servers (user scope); headers from `brutor auth runtime-key --mcp-headers`",
                    wanted: servers
                        .iter()
                        .map(|(n, s)| {
                            (
                                key(&["mcpServers", n]),
                                json!({
                                    "type": "http",
                                    "url": s.url,
                                    "headersHelper": target.helper_line(&["--mcp-headers"]),
                                }),
                            )
                        })
                        .collect(),
                    docs: "https://code.claude.com/docs/en/mcp",
                });
            }
        }
        // https://learn.chatgpt.com/docs/config-file/config-reference
        // (model_provider, [model_providers.<id>] and its `auth` command,
        // [mcp_servers.<id>] url and bearer_token_env_var).
        "codex" => {
            let dir = dir_var(env, "CODEX_HOME", home.join(".codex"));
            let mut wanted = Vec::new();
            if target.models {
                wanted.push((key(&["model_provider"]), json!("brutor")));
                wanted.push((key(&["model_providers", "brutor", "name"]), json!("Brutor")));
                wanted.push((
                    key(&["model_providers", "brutor", "base_url"]),
                    json!(format!("{}/v1/proxy/llm", target.gateway)),
                ));
                wanted.push((
                    key(&["model_providers", "brutor", "wire_api"]),
                    json!("responses"),
                ));
                wanted.push((
                    key(&["model_providers", "brutor", "auth", "command"]),
                    json!(target.program),
                ));
                wanted.push((
                    key(&["model_providers", "brutor", "auth", "args"]),
                    json!(target.helper_args(&[])),
                ));
            }
            for (n, s) in &servers {
                wanted.push((key(&["mcp_servers", n, "url"]), json!(s.url)));
                wanted.push((
                    key(&["mcp_servers", n, "bearer_token_env_var"]),
                    json!(KEY_VAR),
                ));
            }
            if !servers.is_empty() {
                p.shell.push(target.key_export());
            }
            p.files.push(FilePlan {
                path: dir.join("config.toml"),
                format: Format::Toml,
                purpose: "the Brutor model provider (its token from `brutor auth runtime-key`) and the MCP servers",
                wanted,
                docs: "https://learn.chatgpt.com/docs/config-file/config-reference",
            });
        }
        // https://cursor.com/docs/context/mcp (~/.cursor/mcp.json, ${env:NAME});
        // https://cursor.com/docs/settings/api-keys (model keys in Settings only).
        "cursor" => {
            if !servers.is_empty() {
                p.files.push(FilePlan {
                    path: home.join(".cursor").join("mcp.json"),
                    format: Format::Json,
                    purpose: "the MCP servers; the key from BRUTOR_API_KEY",
                    wanted: servers
                        .iter()
                        .map(|(n, s)| {
                            (
                                key(&["mcpServers", n]),
                                json!({
                                    "url": s.url,
                                    "headers": {"Authorization": format!("Bearer ${{env:{KEY_VAR}}}")},
                                }),
                            )
                        })
                        .collect(),
                    docs: "https://cursor.com/docs/context/mcp",
                });
                p.shell.push(target.key_export());
                p.notes.push(
                    "Cursor reads BRUTOR_API_KEY from the environment it was started in: start it from a shell that has it (`cursor .`)".into(),
                );
            }
            if target.models {
                p.steps.push(format!(
                    "Cursor Settings > Models > API Keys: turn on the OpenAI API key, paste the key (`{} | pbcopy` on macOS), \
                     and, where your Cursor version offers an OpenAI base URL override, set it to {}/v1/proxy/llm (https://cursor.com/docs/settings/api-keys)",
                    target.helper_line(&[]),
                    target.gateway
                ));
            }
        }
        // https://code.visualstudio.com/docs/agents/reference/mcp-configuration
        // (user mcp.json: "servers", type "http", "inputs" with promptString
        // password, ${input:id}); the user directory is VS Code's per platform.
        // https://code.visualstudio.com/docs/agent-customization/language-models (Custom Endpoint).
        "vscode" => {
            if !servers.is_empty() {
                let user = match platform {
                    Platform::MacOs => home.join("Library/Application Support/Code/User"),
                    Platform::Linux => {
                        dir_var(env, "XDG_CONFIG_HOME", home.join(".config")).join("Code/User")
                    }
                    Platform::Windows => {
                        dir_var(env, "APPDATA", home.join("AppData/Roaming")).join("Code/User")
                    }
                };
                let path = user.join("mcp.json");
                let mut wanted: Wanted = servers
                    .iter()
                    .map(|(n, s)| {
                        (
                            key(&["servers", n]),
                            json!({
                                "type": "http",
                                "url": s.url,
                                "headers": {"Authorization": format!("Bearer ${{input:{VSCODE_INPUT}}}")},
                            }),
                        )
                    })
                    .collect();
                wanted.push((key(&["inputs"]), vscode_inputs(&path)?));
                p.files.push(FilePlan {
                    path,
                    format: Format::Json,
                    purpose: "the MCP servers; VS Code asks for the key once and keeps it in its secret storage",
                    wanted,
                    docs: "https://code.visualstudio.com/docs/agents/reference/mcp-configuration",
                });
                p.notes.push(format!(
                    "when VS Code asks for \"{VSCODE_INPUT}\", paste the key: `{} | pbcopy` on macOS",
                    target.helper_line(&[])
                ));
            }
            if target.models {
                p.steps.push(format!(
                    "Chat: Manage Language Models > Add Models > Custom Endpoint: URL {}/v1/proxy/llm, API type chat-completions, \
                     the key from `{}` (https://code.visualstudio.com/docs/agent-customization/language-models)",
                    target.gateway,
                    target.helper_line(&[])
                ));
            }
        }
        // https://geminicli.com/docs/reference/configuration (settings.json,
        // ${VAR} expansion, GOOGLE_GEMINI_BASE_URL, GEMINI_API_KEY);
        // https://geminicli.com/docs/tools/mcp-server (httpUrl, headers).
        "gemini" => {
            if !servers.is_empty() {
                p.files.push(FilePlan {
                    path: home.join(".gemini").join("settings.json"),
                    format: Format::Json,
                    purpose: "the MCP servers; the key from BRUTOR_API_KEY",
                    wanted: servers
                        .iter()
                        .map(|(n, s)| {
                            (
                                key(&["mcpServers", n]),
                                json!({
                                    "httpUrl": s.url,
                                    "headers": {"Authorization": format!("Bearer ${{{KEY_VAR}}}")},
                                }),
                            )
                        })
                        .collect(),
                    docs: "https://geminicli.com/docs/tools/mcp-server",
                });
            }
            p.shell.push(target.key_export());
            if target.models {
                p.shell.push(format!(
                    "export GOOGLE_GEMINI_BASE_URL={}",
                    shell_quote(&target.gateway)
                ));
                p.shell
                    .push(format!("export GEMINI_API_KEY=\"${KEY_VAR}\""));
                p.notes.push(
                    "choose \"Use Gemini API key\" when Gemini CLI asks how to sign in (/auth)"
                        .into(),
                );
            }
        }
        _ => {}
    }
    Ok(p)
}

/// VS Code's `inputs` with the key's input added (the file's own kept).
fn vscode_inputs(path: &Path) -> Result<Value, CliError> {
    let current = tool_config::parse_json(&Original::read(path)?)?;
    let mut inputs = match current.get("inputs") {
        None => Vec::new(),
        Some(Value::Array(a)) => a.clone(),
        Some(_) => {
            return Err(tool_config::file_error(
                path,
                "`inputs` is not an array".into(),
            ));
        }
    };
    if !inputs.iter().any(|i| i["id"] == VSCODE_INPUT) {
        inputs.push(json!({
            "type": "promptString",
            "id": VSCODE_INPUT,
            "description": "Brutor runtime key (brutor auth runtime-key)",
            "password": true,
        }));
    }
    Ok(Value::Array(inputs))
}

// ------------------------------------------------------------------ state

/// The file of `setup-state.json`.
pub const STATE_FILE: &str = "setup-state.json";

/// What setup did to one file, for `--undo`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileRecord {
    /// The file.
    pub path: PathBuf,
    /// The tool it configures.
    pub tool: String,
    /// Its format.
    pub format: Format,
    /// The copy of the file before setup first changed it (`None`: it did not exist).
    pub backup: Option<PathBuf>,
    /// The SHA-256 of the file as setup last wrote it.
    pub written_sha256: String,
    /// The members setup set, each with its value before setup first set it.
    pub changes: Vec<Change>,
}

/// `setup-state.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    /// The files, by path.
    pub files: Vec<FileRecord>,
}

impl State {
    /// The state file of this host.
    pub fn path(env: &dyn Env) -> Result<PathBuf, CliError> {
        Ok(paths::state_dir(env)
            .map_err(|e| CliError::usage(e.to_string()))?
            .join(STATE_FILE))
    }

    /// Read it (absent: empty).
    pub fn load(path: &Path) -> Result<Self, CliError> {
        match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| {
                CliError::new(
                    CliCode::InvalidFile,
                    format!(
                        "{} is not setup's state ({e}): undo by hand from the backups beside it",
                        path.display()
                    ),
                )
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(CliError::new(
                CliCode::InvalidFile,
                format!("cannot read {}: {e}", path.display()),
            )),
        }
    }

    /// Write it.
    pub fn save(&self, path: &Path) -> Result<(), CliError> {
        let mut text = serde_json::to_string_pretty(self)
            .map_err(|e| CliError::unexpected(format!("cannot serialise setup's state: {e}")))?;
        text.push('\n');
        tool_config::write_file(path, text.as_bytes())
    }

    /// The record of `path`.
    pub fn get(&self, path: &Path) -> Option<&FileRecord> {
        self.files.iter().find(|f| f.path == path)
    }
}

// ------------------------------------------------------------------ applying

/// What happened (or would happen) to one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FileAction {
    /// Created.
    Created,
    /// Changed.
    Modified,
    /// Already as wanted.
    Unchanged,
    /// Not written: a member setup would replace holds a value that is not setup's.
    Conflict,
    /// Put back byte for byte (`--undo`).
    Restored,
    /// Removed: setup created it and nothing changed it since (`--undo`).
    Removed,
    /// Setup's members put back, the file's other changes kept (`--undo`).
    Reverted,
}

/// The outcome for one file.
#[derive(Debug, Clone, PartialEq, Serialize, schemars::JsonSchema)]
pub struct FileOutcome {
    /// The file.
    pub path: String,
    /// What it is for.
    pub purpose: String,
    /// What happened.
    pub action: FileAction,
    /// The members setup sets (key paths, dot-joined).
    pub members: Vec<String>,
    /// The members that hold a value that is not setup's (a conflict), or
    /// that changed since setup wrote them (left by `--undo`).
    pub conflicts: Vec<String>,
    /// The backup of the file before setup first changed it.
    pub backup: Option<String>,
    /// The unified diff (`--dry-run`; empty when nothing changes).
    pub diff: Option<String>,
    /// The tool's documentation of the file.
    pub docs: Option<String>,
}

/// How to apply.
#[derive(Debug, Clone, Copy)]
pub struct Mode {
    /// Write nothing; show the diffs.
    pub dry_run: bool,
    /// Replace members that hold another value.
    pub replace: bool,
}

fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The UTC time `secs` after the epoch as `YYYYMMDDTHHMMSSZ`.
pub fn stamp(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Whether a member's present value is setup's own: recorded in the state
/// as what setup wrote there.
fn ours(record: Option<&FileRecord>, path: &[String], value: &Value) -> bool {
    record.is_some_and(|r| {
        r.changes
            .iter()
            .any(|c| c.path == path && &c.after == value)
    })
}

/// Whether `after` keeps all of `before`: an array setup appended to (VS
/// Code's `inputs`), so nothing of the user's is replaced.
fn extends(before: &Value, after: &Value) -> bool {
    match (before, after) {
        (Value::Array(b), Value::Array(a)) => a.len() > b.len() && a.starts_with(b),
        _ => false,
    }
}

/// Apply `plan`'s files (or show them, `mode.dry_run`), recording each
/// change in `state` (saved by the caller). `backups` is the directory this
/// run's backups go to.
pub fn apply(
    plan: &ToolPlan,
    mode: Mode,
    state: &mut State,
    backups: &Path,
) -> Result<Vec<FileOutcome>, CliError> {
    let mut out = Vec::new();
    for f in &plan.files {
        let original = Original::read(&f.path)?;
        let (text, changes) = tool_config::merge(&original, f.format, &f.wanted)?;
        let record = state.get(&f.path).cloned();
        let members: Vec<String> = f.wanted.iter().map(|(p, _)| p.join(".")).collect();
        let conflicts: Vec<String> = changes
            .iter()
            .filter(|c| {
                c.before
                    .as_ref()
                    .is_some_and(|b| !ours(record.as_ref(), &c.path, b) && !extends(b, &c.after))
            })
            .map(|c| c.path.join("."))
            .collect();
        let path = f.path.display().to_string();
        let mut outcome = FileOutcome {
            path: path.clone(),
            purpose: f.purpose.to_owned(),
            action: FileAction::Unchanged,
            members,
            conflicts: Vec::new(),
            backup: record
                .as_ref()
                .and_then(|r| r.backup.as_ref())
                .map(|b| b.display().to_string()),
            diff: None,
            docs: Some(f.docs.to_owned()),
        };
        if changes.is_empty() {
            out.push(outcome);
            continue;
        }
        let before_text = String::from_utf8_lossy(original.bytes.as_deref().unwrap_or_default());
        if mode.dry_run {
            outcome.diff = Some(tool_config::unified_diff(&path, &before_text, &text));
        }
        if !conflicts.is_empty() && !mode.replace {
            outcome.action = FileAction::Conflict;
            outcome.conflicts = conflicts;
            out.push(outcome);
            continue;
        }
        outcome.action = if original.bytes.is_none() {
            FileAction::Created
        } else {
            FileAction::Modified
        };
        if mode.dry_run {
            out.push(outcome);
            continue;
        }
        // The backup is of the file before setup first changed it: a later
        // run keeps the first one, and the first value of each member.
        let backup = match &record {
            Some(r) => r.backup.clone(),
            None => match &original.bytes {
                None => None,
                Some(bytes) => {
                    let name = f
                        .path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "file".into());
                    let index = state.files.len();
                    let b = backups.join(format!("{index:02}-{}-{name}", plan.tool));
                    tool_config::write_file(&b, bytes)?;
                    Some(b)
                }
            },
        };
        tool_config::write_file(&f.path, text.as_bytes())?;
        let mut all: Vec<Change> = record
            .as_ref()
            .map(|r| r.changes.clone())
            .unwrap_or_default();
        for c in changes {
            match all.iter_mut().find(|o| o.path == c.path) {
                Some(o) => o.after = c.after,
                None => all.push(c),
            }
        }
        let rec = FileRecord {
            path: f.path.clone(),
            tool: plan.tool.to_owned(),
            format: f.format,
            backup: backup.clone(),
            written_sha256: sha256(text.as_bytes()),
            changes: all,
        };
        state.files.retain(|r| r.path != f.path);
        state.files.push(rec);
        outcome.backup = backup.map(|b| b.display().to_string());
        out.push(outcome);
    }
    Ok(out)
}

/// The directory of this run's backups.
pub fn backup_dir(env: &dyn Env) -> Result<PathBuf, CliError> {
    Ok(paths::state_dir(env)
        .map_err(|e| CliError::usage(e.to_string()))?
        .join("setup-backups")
        .join(stamp(now_secs())))
}

/// Undo what setup recorded for `tools` (all when empty), or show it.
pub fn undo(
    state: &mut State,
    tools: &[&str],
    dry_run: bool,
) -> Result<Vec<FileOutcome>, CliError> {
    let mut out = Vec::new();
    let mut done: Vec<PathBuf> = Vec::new();
    for r in &state.files {
        if !tools.is_empty() && !tools.contains(&r.tool.as_str()) {
            continue;
        }
        let current = Original::read(&r.path)?;
        let path = r.path.display().to_string();
        let members: Vec<String> = r.changes.iter().map(|c| c.path.join(".")).collect();
        let untouched = current
            .bytes
            .as_deref()
            .is_some_and(|b| sha256(b) == r.written_sha256);
        let backup_bytes = match &r.backup {
            Some(b) => Some(std::fs::read(b).map_err(|e| {
                CliError::new(
                    CliCode::InvalidFile,
                    format!("the backup {} cannot be read: {e}", b.display()),
                )
            })?),
            None => None,
        };
        let now_text =
            String::from_utf8_lossy(current.bytes.as_deref().unwrap_or_default()).into_owned();
        let (action, new_bytes, conflicts) = if untouched {
            match &backup_bytes {
                Some(b) => (FileAction::Restored, Some(b.clone()), Vec::new()),
                None => (FileAction::Removed, None, Vec::new()),
            }
        } else if current.bytes.is_none() {
            // Deleted since: nothing to put back.
            (FileAction::Unchanged, None, Vec::new())
        } else {
            let (text, kept) = tool_config::revert(&current, r.format, &r.changes)?;
            (
                FileAction::Reverted,
                Some(text.into_bytes()),
                kept.iter().map(|p| p.join(".")).collect(),
            )
        };
        let diff = dry_run.then(|| {
            let after = new_bytes
                .as_deref()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default();
            tool_config::unified_diff(&path, &now_text, &after)
        });
        if !dry_run {
            match (&action, &new_bytes) {
                (FileAction::Removed, _) => {
                    if let Err(e) = std::fs::remove_file(&r.path)
                        && e.kind() != std::io::ErrorKind::NotFound
                    {
                        return Err(CliError::new(
                            CliCode::OutputFailed,
                            format!("cannot remove {}: {e}", r.path.display()),
                        ));
                    }
                }
                (FileAction::Unchanged, _) => {}
                (_, Some(b)) => tool_config::write_file(&r.path, b)?,
                (_, None) => {}
            }
            done.push(r.path.clone());
        }
        out.push(FileOutcome {
            path,
            purpose: format!("{}: what `brutor setup` changed", r.tool),
            action,
            members,
            conflicts,
            backup: r.backup.as_ref().map(|b| b.display().to_string()),
            diff,
            docs: None,
        });
    }
    state.files.retain(|r| !done.contains(&r.path));
    Ok(out)
}

/// The tools to configure: those named, `all` for every one, or (none
/// named) the ones detected on this host.
pub fn chosen(named: &[String], detected: &BTreeMap<&str, bool>) -> Vec<&'static str> {
    if named.iter().any(|n| n == "all") {
        return TOOLS.to_vec();
    }
    if named.is_empty() {
        return TOOLS
            .iter()
            .copied()
            .filter(|t| detected.get(t).copied().unwrap_or(false))
            .collect();
    }
    TOOLS
        .iter()
        .copied()
        .filter(|t| named.iter().any(|n| n == t))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stamp_is_utc() {
        assert_eq!(stamp(0), "19700101T000000Z");
        assert_eq!(stamp(1_795_651_200), "20261126T000000Z");
        assert_eq!(stamp(951_782_400 + 3_661), "20000229T010101Z");
    }

    #[test]
    fn quoting_is_for_a_posix_shell() {
        assert_eq!(shell_quote("brutor"), "brutor");
        assert_eq!(
            shell_quote("/opt/my tools/brutor"),
            "'/opt/my tools/brutor'"
        );
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn entry_names_are_slugs_and_unique() {
        let s = |id: &str, name: &str| Server {
            id: id.into(),
            name: name.into(),
            url: String::new(),
            user_oauth: false,
        };
        assert_eq!(
            entry_names(&[
                s("a1", "GitHub Tools"),
                s("b2", "github tools"),
                s("c3", "!!"),
                s("d4", "Jira")
            ]),
            [
                "brutor-github-tools-a1",
                "brutor-github-tools-b2",
                "brutor-c3",
                "brutor-jira"
            ]
        );
    }

    #[test]
    fn the_chosen_tools() {
        let detected: BTreeMap<&str, bool> = [("codex", true), ("cursor", false)].into();
        assert_eq!(chosen(&[], &detected), ["codex"]);
        assert_eq!(chosen(&["all".into()], &detected).len(), 5);
        assert_eq!(
            chosen(&["gemini".into(), "codex".into()], &detected),
            ["codex", "gemini"]
        );
    }
}
