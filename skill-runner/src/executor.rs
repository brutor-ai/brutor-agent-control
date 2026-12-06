// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Skill executor — the subprocess runner that gives the runner its
//! reason for being.
//!
//! The pieces are the SKILL.md parser, the subprocess runner, the
//! template renderer and the final-output builder. The module has no
//! database: `resolve_references()` works on an in-memory index over the
//! scripts/assets/resources the proxy ships in the request.
//!
//! ## What this module does NOT do
//!
//! * It does NOT load proxy secrets into the subprocess env. In TRUSTED
//!   mode only an explicit allowlist of non-secret operational vars is
//!   forwarded (see [`build_subprocess_env`]); in SANDBOX mode the env is
//!   the minimal fixed set. Neither mode forwards a secret it wasn't told
//!   to.
//! * It does NOT trust the proxy beyond JWT verification at the API
//!   layer. Once the request is admitted, the SKILL.md body and all
//!   script content are treated as untrusted: parser is regex-only
//!   (no eval), interpreter is spawned via direct exec (no shell
//!   interpolation).
//!
//! ## Confinement
//!
//! Every script, whatever its execution mode, runs in the sandbox of
//! `sandbox.rs`: its own user, mount, PID, IPC, UTS and network namespaces,
//! no capabilities, `no_new_privs`, a private root (its own copy of the
//! version's files read-only; read-write only its data directory, TMPDIR
//! and HOME; nothing of other runs or of the runner exists in it), Landlock
//! over the same paths where the kernel has it, and a seccomp allow-list, with the network reachable only through the
//! egress proxy (`egress.rs`), which applies the version's verified
//! allow-list. SANDBOX and TRUSTED differ only in **env** (SANDBOX gets the
//! minimal fixed set; TRUSTED gets the operator's allowlist too) and in
//! **resource caps** (timeout and output limit).
//!
//! See `THREAT-MODEL.md` at the repository root for the full attack
//! surface walk.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use regex_lite::Regex;
use serde_json::Value;

use std::sync::Arc;

use crate::egress::{EgressReport, EgressRule, PROXY_PORT};
use crate::quota::{Exceeded, Hold, Quotas, RunQuota};
use crate::sandbox::{Mode, Sandbox};
use crate::types::{
    AssetInput, ExecuteRequest, ExecuteResponse, ResourceInput, RunScriptRequest,
    RunScriptResponse, ScriptInput, ScriptResultOut,
};
use crate::verify::Verified;

// ============================================================================
// Constants — the defaults. Overridable via config.
// ============================================================================

const DEFAULT_SANDBOX_TIMEOUT_SECONDS: u64 = 30;

/// The variable naming a script's data directory: the one place it can keep
/// files for a later run (of the same skill, in the same session).
pub const SKILL_DATA_DIR: &str = "SKILL_DATA_DIR";
const SANDBOX_MAX_OUTPUT_BYTES: usize = 1024 * 1024; // 1 MB
const DEFAULT_TRUSTED_TIMEOUT_SECONDS: u64 = 120;
const TRUSTED_MAX_OUTPUT_BYTES: usize = 10 * 1024 * 1024; // 10 MB

// ============================================================================
// Internal types
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum FileRefType {
    Script,
    Asset,
    Resource,
    Unresolved,
}

struct FileReference {
    filename: String,
    ref_type: FileRefType,
    content: Option<String>,
    script: Option<ScriptInput>,
    error: Option<String>,
}

struct ParsedSkillMd {
    references: Vec<FileReference>,
    raw_body: String,
}

/// Tuning knobs the API layer forwards from config. They are explicit
/// rather than hard-coded so SaaS can give regulated tenants longer
/// timeouts without rebuilding.
#[derive(Debug, Clone)]
pub struct ExecutorTuning {
    pub sandbox_timeout_secs: u64,
    pub trusted_timeout_secs: u64,
    /// What a TRUSTED script is handed from the runner's environment.
    pub trusted_env: TrustedEnv,
}

/// `(name, value)` pairs a TRUSTED script is handed from the runner's
/// environment, resolved once at start by `Config::from_env`. A SANDBOX
/// script is handed none. `Debug` shows the names only: a proxy URL or an
/// OTLP header can carry a credential.
#[derive(Clone, Default)]
pub struct TrustedEnv(Vec<(String, String)>);

impl TrustedEnv {
    pub fn new(pairs: Vec<(String, String)>) -> Self {
        Self(pairs)
    }

    pub fn pairs(&self) -> &[(String, String)] {
        &self.0
    }
}

impl std::fmt::Debug for TrustedEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(name, _)| name))
            .finish()
    }
}

impl Default for ExecutorTuning {
    fn default() -> Self {
        Self {
            sandbox_timeout_secs: DEFAULT_SANDBOX_TIMEOUT_SECONDS,
            trusted_timeout_secs: DEFAULT_TRUSTED_TIMEOUT_SECONDS,
            trusted_env: TrustedEnv::default(),
        }
    }
}

// ============================================================================
// Public entry point
// ============================================================================

/// Execute a skill end-to-end. The pipeline:
/// parse SKILL.md → resolve refs → walk → produce final output.
///
/// `tuning` lets the caller override the timeouts; the output cap
/// stays a compile-time constant (changing it would loosen the
/// safety envelope rather than just shift latency).
pub async fn execute(
    req: ExecuteRequest,
    tuning: &ExecutorTuning,
    workspace_root: &Path,
    sandbox: &Sandbox,
    verified: &Verified,
    quotas: &Arc<Quotas>,
) -> ExecuteResponse {
    let started = Instant::now();
    let rules = Arc::new(verified.manifest.egress.clone());
    let content_hash = verified.content_hash.clone();
    let failed = |error: String, started: Instant| ExecuteResponse {
        success: false,
        output: String::new(),
        error: Some(error),
        script_results: HashMap::new(),
        loaded_assets: HashMap::new(),
        loaded_resources: HashMap::new(),
        unresolved_refs: Vec::new(),
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        content_hash: content_hash.clone(),
        egress: EgressReport::default(),
    };

    tracing::debug!(
        skill_id = %req.skill_id,
        skill_name = %req.skill_name,
        execution_id = %req.execution_id,
        scripts = req.scripts.len(),
        assets = req.assets.len(),
        resources = req.resources.len(),
        "execute: start"
    );

    // 1. Reject empty SKILL.md upfront, in the error shape the proxy
    // expects.
    if req.skill_md_content.is_empty() {
        return failed("Skill has no SKILL.md content".to_string(), started);
    }

    // 2. Parse SKILL.md → workflow references.
    let mut parsed = parse_skill_md(&req.skill_md_content);

    // 3. Resolve references against the inline scripts/assets/resources.
    resolve_references(&mut parsed, &req.scripts, &req.assets, &req.resources);

    // 4. Build initial context.
    let mut context: HashMap<String, String> = HashMap::new();
    context.insert("skill_name".to_string(), req.skill_name.clone());
    context.insert("skill_version".to_string(), req.skill_version.clone());
    context.insert(
        "skill_description".to_string(),
        req.skill_description.clone(),
    );

    if let Some(ref params) = req.input_params {
        if let Some(obj) = params.as_object() {
            for (k, v) in obj {
                let val_str = if let Some(s) = v.as_str() {
                    s.to_string()
                } else {
                    v.to_string()
                };
                context.insert(k.clone(), val_str);
            }
        }
        context.insert("input_params".to_string(), params.to_string());
    }

    // 5. Walk references in document order, executing scripts and
    //    loading assets/resources in turn.
    let mut script_results: HashMap<String, ScriptResultOut> = HashMap::new();
    let mut loaded_assets: HashMap<String, String> = HashMap::new();
    let mut loaded_resources: HashMap<String, String> = HashMap::new();
    let mut unresolved_refs: Vec<String> = Vec::new();
    let mut last_template_content: Option<String> = None;

    let references = std::mem::take(&mut parsed.references);

    // The execution's own directories: the version's files in `code`
    // (read-only to every script of the walk) and a data directory the
    // walk's scripts share; each script gets a fresh TMPDIR and HOME. All of
    // it is removed when the execution completes; nothing of it is seen by
    // another execution.
    let run = match crate::workspace::RunDir::create(workspace_root) {
        Ok(r) => r,
        Err(e) => {
            return failed(
                format!("failed to create execution workspace: {e}"),
                started,
            );
        }
    };
    let files = req
        .scripts
        .iter()
        .map(|s| (s.filename.as_str(), s.script_content.as_bytes()))
        .chain(
            req.resources
                .iter()
                .map(|r| (r.filename.as_str(), r.content.as_bytes())),
        )
        .chain(
            req.assets
                .iter()
                .map(|a| (a.filename.as_str(), verified.asset(a))),
        );
    for (path, content) in files {
        if let Err(e) = crate::workspace::write_file(&run.code, path, content) {
            return failed(
                format!("failed to write {path:?} into the workspace: {e}"),
                started,
            );
        }
    }
    let mut egress = EgressReport::default();
    // What the execution holds, against its own and its tenant's workspace
    // limits; past either, the walk stops and the execution fails.
    let quota = Arc::new(quotas.begin(&req.tenant_id, None).await);
    if let Err(why) = read_quota(&quota, vec![run.data.clone()], None, 0, Hold::Always).await {
        return failed(why.message(), started);
    }
    let mut stopped: Option<Exceeded> = None;

    for file_ref in references {
        match file_ref.ref_type {
            FileRefType::Script => {
                if let Some(script) = file_ref.script {
                    let (result, report) = execute_script(
                        &script,
                        &context,
                        tuning,
                        (&run.code, &run.data),
                        sandbox,
                        &rules,
                        &quota,
                    )
                    .await;
                    egress.extend(report);
                    let output = script_output(&result);

                    // Inject output into context for subsequent steps
                    // (three keys per script).
                    context.insert(
                        format!("script_output:{}", file_ref.filename),
                        output.clone(),
                    );
                    context.insert(file_ref.filename.clone(), output.clone());
                    if let Some(stem) = file_ref.filename.rsplit_once('.').map(|(s, _)| s) {
                        context.entry(stem.to_string()).or_insert(output);
                    }

                    if !result.success {
                        tracing::warn!(
                            skill_id = %req.skill_id,
                            filename = %file_ref.filename,
                            error = ?result.error,
                            exit_code = result.exit_code,
                            "script failed"
                        );
                    }

                    script_results.insert(file_ref.filename, result);
                    if let Some(why) = quota.exceeded() {
                        stopped = Some(why);
                        break;
                    }
                }
            }
            FileRefType::Asset => {
                let content = file_ref.content.unwrap_or_default();
                context.insert(format!("asset:{}", file_ref.filename), content.clone());
                context.insert(file_ref.filename.clone(), content.clone());
                last_template_content = Some(content.clone());
                loaded_assets.insert(file_ref.filename, content);
            }
            FileRefType::Resource => {
                let content = file_ref.content.unwrap_or_default();
                context.insert(format!("resource:{}", file_ref.filename), content.clone());
                context.insert(file_ref.filename.clone(), content.clone());
                loaded_resources.insert(file_ref.filename, content);
            }
            FileRefType::Unresolved => {
                tracing::warn!(
                    skill_id = %req.skill_id,
                    filename = %file_ref.filename,
                    error = ?file_ref.error,
                    "unresolved file reference"
                );
                unresolved_refs.push(file_ref.filename);
            }
        }
    }

    // 6. Compute the final output.
    let output = build_final_output(
        &parsed.raw_body,
        &context,
        last_template_content.as_deref(),
        &script_results,
    );

    let success = stopped.is_none()
        && unresolved_refs.is_empty()
        && script_results.values().all(|r| r.success);

    ExecuteResponse {
        success,
        output,
        error: stopped.map(|why| why.message()),
        script_results,
        loaded_assets,
        loaded_resources,
        unresolved_refs,
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        content_hash: verified.content_hash.clone(),
        egress,
    }
}

// ============================================================================
// L3 (act) — run ONE named script in a per-session workspace
// ============================================================================

/// Run a single named script (no SKILL.md walk) inside the caller's session
/// workspace, seeding referenced assets/resources so the script can read them.
/// Returns only `{output, exit_code, stderr}` — the script source never leaves.
pub async fn run_named_script(
    req: RunScriptRequest,
    tuning: &ExecutorTuning,
    workspace_root: &Path,
    workspace_ttl_secs: u64,
    sandbox: &Sandbox,
    verified: &Verified,
    quotas: &Arc<Quotas>,
) -> RunScriptResponse {
    let started = Instant::now();
    let rules = Arc::new(verified.manifest.egress.clone());

    let fail = |msg: String, elapsed: f64| RunScriptResponse {
        success: false,
        output: String::new(),
        stderr: String::new(),
        exit_code: -1,
        duration_ms: elapsed,
        error: Some(msg),
        workspace_files: Vec::new(),
        content_hash: verified.content_hash.clone(),
        egress: EgressReport::default(),
    };

    // The run's own code directory (removed when the run ends), and the data
    // directory the runs of this skill share in this session: the
    // traversal-proof, tenant-namespaced session workspace, one folder per
    // skill. The script works on a copy of that folder (the run's own data
    // directory), which replaces it only if the run ends within its
    // workspace limits (`quota.rs`).
    let run = match crate::workspace::RunDir::create(workspace_root) {
        Ok(r) => r,
        Err(e) => {
            return fail(
                format!("failed to create the run's directory: {e}"),
                started.elapsed().as_secs_f64() * 1000.0,
            );
        }
    };
    let data = match crate::workspace::ensure_session(
        workspace_root,
        &req.tenant_id,
        &req.session_id,
        workspace_ttl_secs,
    )
    .and_then(|session| crate::workspace::session_data_dir(&session, &req.skill_id))
    {
        Ok(d) => d,
        Err(e) => {
            return fail(
                format!("failed to create session workspace: {e}"),
                started.elapsed().as_secs_f64() * 1000.0,
            );
        }
    };
    let quota = Arc::new(quotas.begin(&req.tenant_id, Some(&data)).await);
    let copied = {
        let (from, to) = (data.clone(), run.data.clone());
        tokio::task::spawn_blocking(move || crate::diskwatch::copy_tree(&from, &to)).await
    };
    if let Err(e) = copied.map_err(std::io::Error::other).and_then(|r| r) {
        return fail(
            format!("failed to prepare the session's data: {e}"),
            started.elapsed().as_secs_f64() * 1000.0,
        );
    }
    // What the session already holds counts from the start.
    if let Err(why) = read_quota(&quota, vec![run.data.clone()], None, 0, Hold::Always).await {
        let mut r = fail(why.message(), started.elapsed().as_secs_f64() * 1000.0);
        r.workspace_files = crate::workspace::list_files(&data);
        return r;
    }

    // The version's resources and assets, and the script, under their paths
    // in the run's code directory, so the script can `open()` them. The
    // paths were verified against the manifest.
    let files = req
        .resources
        .iter()
        .map(|r| (r.filename.as_str(), r.content.as_bytes()))
        .chain(
            req.assets
                .iter()
                .map(|a| (a.filename.as_str(), verified.asset(a))),
        )
        .chain(std::iter::once((
            req.script.filename.as_str(),
            req.script.script_content.as_bytes(),
        )));
    for (path, content) in files {
        if let Err(e) = crate::workspace::write_file(&run.code, path, content) {
            return fail(
                format!("failed to write {path:?} into the workspace: {e}"),
                started.elapsed().as_secs_f64() * 1000.0,
            );
        }
    }

    // Build the execution context — caller args become `input_params`, the same
    // contract the whole-skill `execute()` path uses (SKILL_INPUT env + stdin).
    let mut context: HashMap<String, String> = HashMap::new();
    context.insert("skill_name".to_string(), req.skill_name.clone());
    context.insert("skill_version".to_string(), req.skill_version.clone());
    if let Some(ref params) = req.args {
        if let Some(obj) = params.as_object() {
            for (k, v) in obj {
                let val_str = if let Some(s) = v.as_str() {
                    s.to_string()
                } else {
                    v.to_string()
                };
                context.insert(k.clone(), val_str);
            }
        }
        context.insert("input_params".to_string(), params.to_string());
    }

    let (result, egress) = execute_script(
        &req.script,
        &context,
        tuning,
        (&run.code, &run.data),
        sandbox,
        &rules,
        &quota,
    )
    .await;
    // Kept only within the limits, the tenant's included whatever its other
    // runs do (the data stays).
    let mut result = result;
    let stopped = match quota.exceeded() {
        Some(why) => Some(why),
        None => read_quota(&quota, vec![run.data.clone()], None, 0, Hold::Always)
            .await
            .err(),
    };
    match &stopped {
        None => {
            let (q, staged) = (quota.clone(), run.data.clone());
            let kept = tokio::task::spawn_blocking(move || q.commit(&staged)).await;
            if let Err(e) = kept.map_err(std::io::Error::other).and_then(|r| r) {
                result.success = false;
                result.error = Some(format!("failed to keep the session's data: {e}"));
            }
        }
        Some(why) => {
            result.success = false;
            result.exit_code = -9;
            result.error = Some(why.message());
        }
    }
    drop(run);
    drop(quota);
    let output = script_output(&result);
    let workspace_files = crate::workspace::list_files(&data);

    tracing::debug!(
        skill_id = %req.skill_id,
        script = %req.script.filename,
        session_id = %req.session_id,
        exit_code = result.exit_code,
        success = result.success,
        "run_named_script complete"
    );

    RunScriptResponse {
        success: result.success,
        output,
        stderr: result.stderr,
        exit_code: result.exit_code,
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        error: result.error,
        workspace_files,
        content_hash: verified.content_hash.clone(),
        egress,
    }
}

// ============================================================================
// SKILL.md parser — pure
// ============================================================================

fn parse_skill_md(content: &str) -> ParsedSkillMd {
    let link_re = Regex::new(r"\[([^\]]+)\]\(([^)]+)\)").unwrap();
    let url_prefixes = ["http://", "https://", "ftp://", "mailto:", "#"];

    let mut references = Vec::new();

    for line in content.lines() {
        for cap in link_re.captures_iter(line) {
            let filename = cap[2].trim().to_string();

            // Skip URLs / anchors / extensionless refs.
            if url_prefixes.iter().any(|p| filename.starts_with(p)) {
                continue;
            }
            if !filename.contains('.') {
                continue;
            }

            references.push(FileReference {
                filename,
                ref_type: FileRefType::Unresolved,
                content: None,
                script: None,
                error: None,
            });
        }
    }

    ParsedSkillMd {
        references,
        raw_body: content.to_string(),
    }
}

// ============================================================================
// Reference resolution — over inline inputs (NOT the DB).
// ============================================================================

fn resolve_references(
    parsed: &mut ParsedSkillMd,
    scripts: &[ScriptInput],
    assets: &[AssetInput],
    resources: &[ResourceInput],
) {
    // Indexes by filename; lookup order is
    // script → asset → resource → unresolved.
    let script_idx: HashMap<&str, &ScriptInput> =
        scripts.iter().map(|s| (s.filename.as_str(), s)).collect();
    let asset_idx: HashMap<&str, &AssetInput> =
        assets.iter().map(|a| (a.filename.as_str(), a)).collect();
    let resource_idx: HashMap<&str, &ResourceInput> =
        resources.iter().map(|r| (r.filename.as_str(), r)).collect();

    for file_ref in &mut parsed.references {
        if let Some(s) = script_idx.get(file_ref.filename.as_str()) {
            // Clone the small ScriptInput so the executor owns it
            // through the await boundary.
            file_ref.ref_type = FileRefType::Script;
            file_ref.script = Some(ScriptInput {
                filename: s.filename.clone(),
                language: s.language.clone(),
                execution_mode: s.execution_mode.clone(),
                script_content: s.script_content.clone(),
            });
        } else if let Some(a) = asset_idx.get(file_ref.filename.as_str()) {
            file_ref.ref_type = FileRefType::Asset;
            file_ref.content = Some(a.content.clone());
        } else if let Some(r) = resource_idx.get(file_ref.filename.as_str()) {
            file_ref.ref_type = FileRefType::Resource;
            file_ref.content = Some(r.content.clone());
        } else {
            file_ref.error = Some(format!("'{}' not found in payload", file_ref.filename));
        }
    }
}

// ============================================================================
// Per-script execution
// ============================================================================

/// The directories a script runs with: its code (read-only, the working
/// directory) and the data directory it may write.
type ScriptDirs<'a> = (&'a Path, &'a Path);

async fn execute_script(
    script: &ScriptInput,
    context: &HashMap<String, String>,
    tuning: &ExecutorTuning,
    dirs: ScriptDirs<'_>,
    sandbox: &Sandbox,
    rules: &Arc<Vec<EgressRule>>,
    quota: &Arc<RunQuota>,
) -> (ScriptResultOut, EgressReport) {
    let (result, egress) =
        execute_script_inner(script, context, tuning, dirs, sandbox, rules, quota).await;
    (result, egress.unwrap_or_default())
}

async fn execute_script_inner(
    script: &ScriptInput,
    context: &HashMap<String, String>,
    tuning: &ExecutorTuning,
    dirs: ScriptDirs<'_>,
    sandbox: &Sandbox,
    rules: &Arc<Vec<EgressRule>>,
    quota: &Arc<RunQuota>,
) -> (ScriptResultOut, Option<EgressReport>) {
    let start = Instant::now();
    let language = &script.language;
    let execution_mode = &script.execution_mode;

    // DISABLED short-circuits to a clear error.
    if execution_mode == "DISABLED" {
        return (
            ScriptResultOut {
                success: false,
                stdout: String::new(),
                stderr: String::new(),
                exit_code: -1,
                duration_ms: 0.0,
                error: Some(format!("Script '{}' is disabled", script.filename)),
                language: language.clone(),
                execution_mode: execution_mode.clone(),
            },
            None,
        );
    }

    let interpreter: Vec<&str> = match language.as_str() {
        // `-s`: no user site directory; `-B`: no bytecode written (the code
        // is read-only). The script's own folder, first on `sys.path`, is
        // the run's read-only copy of the version, so only the version's
        // own modules import from it.
        "PYTHON" => vec!["python3", "-s", "-B"],
        "JAVASCRIPT" => vec!["node"],
        // `tsx` is installed globally in the image. Not `npx tsx`: npx
        // falls back to fetching from the npm registry when it cannot
        // find a package, and the runner has no network.
        "TYPESCRIPT" => vec!["tsx"],
        "BASH" => vec!["bash"],
        _ => {
            return (
                ScriptResultOut {
                    success: false,
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: -1,
                    duration_ms: 0.0,
                    error: Some(format!("Unsupported script language: {language}")),
                    language: language.clone(),
                    execution_mode: execution_mode.clone(),
                },
                None,
            );
        }
    };

    let is_sandbox = execution_mode == "SANDBOX";
    let timeout_secs = if is_sandbox {
        tuning.sandbox_timeout_secs
    } else {
        tuning.trusted_timeout_secs
    };
    let max_output = if is_sandbox {
        SANDBOX_MAX_OUTPUT_BYTES
    } else {
        TRUSTED_MAX_OUTPUT_BYTES
    };

    match run_subprocess(
        &interpreter,
        context,
        timeout_secs,
        max_output,
        is_sandbox,
        &script.filename,
        dirs,
        &tuning.trusted_env,
        sandbox,
        rules,
        quota,
    )
    .await
    {
        Ok((mut result, egress)) => {
            result.duration_ms = start.elapsed().as_secs_f64() * 1000.0;
            result.language = language.clone();
            result.execution_mode = execution_mode.clone();
            (result, Some(egress))
        }
        Err(e) => (
            ScriptResultOut {
                success: false,
                stdout: String::new(),
                stderr: String::new(),
                exit_code: -1,
                duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                error: Some(format!("Script runner error: {e}")),
                language: language.clone(),
                execution_mode: execution_mode.clone(),
            },
            None,
        ),
    }
}

/// Build the env handed to the subprocess.
///
/// Neither mode inherits the parent process's env. The parent process
/// is the runner container, which has NO gateway secrets, and even
/// TRUSTED mode gets only what is listed here.
///
/// TRUSTED mode is handed `trusted_env` and nothing else of the runner's
/// environment: the variables named in
/// `BRUTOR_SKILL_RUNNER_TRUSTED_ENV_ALLOWLIST`, by default the OTel endpoint,
/// the OTel service name and the locale. Proxy variables and the OTLP headers
/// can carry credentials, so they reach a script only when the operator names
/// them. It is an allowlist and not a
/// denylist (forward everything except a handful of known secret names): a
/// denylist silently leaks any secret it doesn't enumerate (a provider key,
/// cloud creds, or any secret added to the container later) into
/// tenant-authored trusted code. An allowlist fails closed instead. The runner's own
/// variables, its token secret included, cannot be put on the operator's
/// list (`Env::forwarded_by_name`).
fn build_subprocess_env(
    is_sandbox: bool,
    home: &Path,
    data: &Path,
    trusted_env: &TrustedEnv,
) -> HashMap<String, String> {
    let mut env = HashMap::new();

    // Minimum needed to run python3/node/tsx/bash + locate user code.
    env.insert(
        "PATH".to_string(),
        "/usr/local/bin:/usr/bin:/bin".to_string(),
    );
    // HOME is a fresh directory of the run's own (so is TMPDIR, set by the
    // caller): nothing an earlier run left there (a user site package, an
    // npm prefix, a shell profile) exists for this one.
    env.insert("HOME".to_string(), home.to_string_lossy().into_owned());
    env.insert("LANG".to_string(), "en_US.UTF-8".to_string());

    if !is_sandbox {
        for (name, value) in trusted_env.pairs() {
            env.entry(name.clone()).or_insert_with(|| value.clone());
        }
    }

    // What the runner fixes whatever the operator's list says: where the
    // script may keep files for later runs, and no interpreter search path
    // outside the run's code.
    env.insert(
        SKILL_DATA_DIR.to_string(),
        data.to_string_lossy().into_owned(),
    );
    env.insert("PYTHONNOUSERSITE".to_string(), "1".to_string());
    env.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());
    for name in [
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "NODE_PATH",
        "NODE_OPTIONS",
    ] {
        env.remove(name);
    }

    // The network is the egress proxy, whatever else a name says. NO_PROXY
    // is empty so that no destination bypasses it (none could: the sandbox
    // has no other route). Node 24 reads the variables when
    // NODE_USE_ENV_PROXY is set.
    let proxy = format!("http://127.0.0.1:{PROXY_PORT}");
    for name in [
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "https_proxy",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        env.insert(name.to_string(), proxy.clone());
    }
    for name in ["NO_PROXY", "no_proxy"] {
        env.insert(name.to_string(), String::new());
    }
    env.insert("NODE_USE_ENV_PROXY".to_string(), "1".to_string());

    env
}

/// `NODE_OPTIONS` for a script whose processes may use `memory_bytes`:
/// V8's old generation, where a script's objects live, at three quarters of
/// it (the rest is the young generation, code and native memory).
fn node_options(memory_bytes: u64) -> String {
    let mib = (memory_bytes / (1024 * 1024) * 3 / 4).max(8);
    format!("--max-old-space-size={mib}")
}

// Nine parameters, two over clippy's default. They are all distinct,
// independently-sourced values for a single subprocess launch; bundling them
// into a struct would just move the same list one level out. Same call the
// gateway-core codebase makes for its multi-argument evaluate() entry points.
#[allow(clippy::too_many_arguments)]
async fn run_subprocess(
    interpreter: &[&str],
    context: &HashMap<String, String>,
    timeout_secs: u64,
    max_output: usize,
    is_sandbox: bool,
    filename: &str,
    (code_dir, data_dir): ScriptDirs<'_>,
    trusted_env: &TrustedEnv,
    sandbox: &Sandbox,
    rules: &Arc<Vec<EgressRule>>,
    quota: &Arc<RunQuota>,
) -> Result<(ScriptResultOut, EgressReport), String> {
    use tokio::io::AsyncWriteExt;

    // HOME and TMPDIR: fresh, short directories of this script's own,
    // removed when it ends.
    let home = sandbox
        .scratch_dir()
        .map_err(|e| format!("failed to create the script's home directory: {e}"))?;
    let mut env = build_subprocess_env(is_sandbox, &home.0, data_dir, trusted_env);

    // Build SKILL_INPUT JSON + stdin payload.
    let input_json = {
        let mut input_context = serde_json::Map::new();
        if let Some(params_str) = context.get("input_params")
            && let Ok(v) = serde_json::from_str::<Value>(params_str)
        {
            input_context.insert("input_params".to_string(), v);
        }
        for (key, val) in context {
            if key.starts_with("script_output:") {
                input_context.insert(key.clone(), Value::String(val.clone()));
            }
        }
        if input_context.is_empty() {
            None
        } else {
            let json_str = serde_json::to_string(&input_context).unwrap_or_default();
            env.insert("SKILL_INPUT".to_string(), json_str.clone());
            Some(json_str)
        }
    };

    // The script is a file of the run's code already, at its path; it runs
    // from the code's root as `<interpreter> <path>`, so relative imports
    // between the skill's scripts work.
    // TMPDIR is a short directory of the script's own: a Unix socket path
    // under it (tsx listens on one) stays within 107 bytes however long the
    // workspace's path is.
    let scratch = sandbox
        .scratch_dir()
        .map_err(|e| format!("failed to create the script's temporary directory: {e}"))?;
    env.insert(
        "TMPDIR".to_string(),
        scratch.0.to_string_lossy().into_owned(),
    );
    let mut spec = sandbox.spec(
        code_dir,
        data_dir,
        Mode::Exec {
            program: interpreter[0].to_string(),
            args: interpreter[1..]
                .iter()
                .map(|a| a.to_string())
                .chain(std::iter::once(filename.to_string()))
                .collect(),
        },
    );
    spec.scratch = Some(scratch.0.clone());
    spec.home = Some(home.0.clone());
    // CPU time: as many seconds as the wall clock allows, per process.
    spec.limits.cpu_secs = timeout_secs;
    // No file larger than the run's whole workspace: a single write cannot
    // pass the limit by more than the watch allows.
    let run_limit = quota.limits().run_bytes;
    spec.limits.file_bytes = spec.limits.file_bytes.min(run_limit);
    let file_ceiling = spec.limits.file_bytes;
    let writable = vec![data_dir.to_path_buf(), home.0.clone(), scratch.0.clone()];
    // V8 sizes its heap from the machine's memory, not the script's limit:
    // told the limit, it collects garbage before reaching it, and a script
    // that keeps more fails with V8's own out-of-memory error. The runner's
    // value, whatever the operator's environment held (removed above).
    env.insert(
        "NODE_OPTIONS".to_string(),
        node_options(spec.limits.memory_bytes),
    );
    // A Go program (tsx's esbuild) starts threads by the host's CPU count:
    // fixed, so a TypeScript script needs the same number of threads
    // (BRUTOR_SKILL_RUNNER_SCRIPT_MAX_PROCESSES) on any host.
    env.insert("GOMAXPROCS".to_string(), "2".to_string());
    let started = sandbox.start(&spec, &env, rules.clone()).await?;
    let egress_log = started.egress.clone();
    let mut started = started;
    // Kept to the end of the run, then killed and removed (dropped).
    let cgroup = started.memory.take();
    let child = &mut started.child;
    let pid = child.id();

    if let Some(ref json_data) = input_json {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(json_data.as_bytes()).await;
            drop(stdin);
        }
    } else {
        drop(child.stdin.take());
    }

    // Read both pipes concurrently, bounded. `wait_with_output` would
    // collect everything the script prints *before* the cap is applied, so
    // a script that prints faster than the cap could OOM the runner (512 MiB
    // limit) before truncation happens. At most `max_output` bytes of
    // each stream are ever held; the rest is drained and discarded so the
    // child never blocks on a full pipe.
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_task = tokio::spawn(read_capped(stdout_pipe, max_output));
    let stderr_task = tokio::spawn(read_capped(stderr_pipe, max_output));

    // The run ends when the script does, at its wall-clock limit, once its
    // processes together use more memory than its limit, or once its
    // workspace holds more than its own or its tenant's limit allows
    // (`quota.rs`). The memory limit: with a cgroup the kernel ends the
    // sandbox at it (`memcap`, seen below as its exit); without one each
    // process is capped on its own and the runner sums them (`memwatch`).
    let timeout = std::time::Duration::from_secs(timeout_secs);
    let memory_limit = spec.limits.memory_bytes;
    let summed = cgroup.is_none();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let watch = watch_workspace(quota, pid, writable.clone(), file_ceiling, stopped);
    tokio::pin!(watch);
    let ended = tokio::select! {
        waited = child.wait() => match waited {
            Ok(status) => Ended::Exited(status),
            Err(e) => Ended::Failed(e),
        },
        _ = tokio::time::sleep(timeout) => Ended::TimedOut,
        used = crate::memwatch::exceeded(pid, memory_limit), if summed => Ended::OverMemory(used),
        Some(why) = &mut watch => Ended::OverWorkspace(why),
    };
    // The watch's reading in flight, if the run ended otherwise, is recorded
    // before the run goes on (and can stop it: `settle`).
    if !matches!(ended, Ended::OverWorkspace(_)) {
        stop_watch(stop, watch.as_mut()).await;
    }
    // The kernel ended the sandbox at its limit: reported as the runner's
    // own stop is.
    let ended = match (ended, &cgroup) {
        (Ended::Exited(status), Some(cg)) => {
            let outcome = cg.outcome();
            if outcome.over_limit {
                Ended::OverMemory(outcome.peak.unwrap_or(memory_limit))
            } else {
                Ended::Exited(status)
            }
        }
        (ended, _) => ended,
    };
    let mechanism = sandbox.memory_limit().mechanism.as_str();
    let status = match ended {
        Ended::Exited(status) => Ok(status),
        Ended::Failed(e) => {
            stop_sandbox(pid, child).await;
            return Err(format!("process execution error: {e}"));
        }
        Ended::TimedOut => {
            stop_sandbox(pid, child).await;
            Err(format!(
                "Script '{filename}' timed out after {timeout_secs}s"
            ))
        }
        Ended::OverWorkspace(why) => {
            stop_sandbox(pid, child).await;
            tracing::warn!(filename, error = %why.message(), "script stopped at a workspace limit");
            Err(why.message())
        }
        Ended::OverMemory(used) => {
            // With a cgroup the kernel already ended every process (its
            // `init` has been waited for): there is nothing to stop.
            if summed {
                stop_sandbox(pid, child).await;
            }
            tracing::warn!(
                filename,
                used,
                memory_limit,
                mechanism,
                "script stopped at its memory limit"
            );
            Err(format!(
                "Script '{filename}' used more than its memory limit of {} MiB and was stopped",
                memory_limit / (1024 * 1024)
            ))
        }
    };

    // Read once more now that no process of the sandbox is left: exactly,
    // and what was written just before the end included. Folders the
    // script made unreadable are given back to the runner first. A reading
    // during the run may have stopped it in the moment the script exited
    // (the exit seen first): the run fails all the same.
    let last = read_quota(quota, writable, None, file_ceiling, Hold::IfGrown).await;
    if let Err(why) = &last {
        tracing::warn!(filename, error = %why.message(), "script ended past a workspace limit");
    }
    let status = settle(status, last, quota.exceeded());

    let (stdout, stdout_truncated) = stdout_task.await.unwrap_or_default();
    let (stderr, stderr_truncated) = stderr_task.await.unwrap_or_default();
    if stdout_truncated || stderr_truncated {
        tracing::warn!(
            filename,
            max_output,
            stdout_truncated,
            stderr_truncated,
            "script output truncated at the cap"
        );
    }

    // The proxy stops with the sandbox; its record is the script's report.
    drop(started);
    drop(cgroup);
    let egress = egress_log.report();
    let result = match status {
        Err(stopped) => ScriptResultOut {
            success: false,
            stdout,
            stderr,
            exit_code: -9,
            duration_ms: 0.0,
            error: Some(stopped),
            language: String::new(),
            execution_mode: String::new(),
        },
        Ok(status) => {
            let exit_code = status.code().unwrap_or(-1);
            let error = if exit_code == crate::sandbox::SETUP_FAILED && stderr.contains("sandbox") {
                Some("the script's sandbox could not be set up".to_string())
            } else if exit_code == crate::sandbox::PROCESS_LIMIT_EXCEEDED
                && stderr.contains(crate::sandbox::PROCESS_LIMIT_MARK)
            {
                // gvisor: the sandbox's PID 1 ended the run at the limit.
                tracing::warn!(filename, "script stopped at its process limit");
                Some(format!(
                    "Script '{filename}' started more than {} processes (threads included) \
                     and was stopped",
                    spec.limits.processes
                ))
            } else {
                None
            };
            ScriptResultOut {
                success: exit_code == 0,
                stdout,
                stderr,
                exit_code,
                duration_ms: 0.0,
                error,
                language: String::new(),
                execution_mode: String::new(),
            }
        }
    };
    Ok((result, egress))
}

/// How a script's run ended.
enum Ended {
    Exited(std::process::ExitStatus),
    Failed(std::io::Error),
    TimedOut,
    /// Its processes used this many bytes, past its memory limit.
    OverMemory(u64),
    /// Its workspace passed a limit.
    OverWorkspace(Exceeded),
}

/// Reads what the run holds in `dirs` (and, while the sandbox `root` runs,
/// in deleted files its processes hold) and records it; the limit it
/// passed, if any. Without `root` the sandbox has ended: the folders are
/// first given back to the runner (`diskwatch::normalise`).
pub(crate) async fn read_quota(
    quota: &Arc<RunQuota>,
    dirs: Vec<PathBuf>,
    root: Option<u32>,
    file_ceiling: u64,
    hold: Hold,
) -> Result<u64, Exceeded> {
    let q = quota.clone();
    tokio::task::spawn_blocking(move || {
        let pids = match root {
            Some(root) => crate::memwatch::tree_pids(root).unwrap_or_else(|_| vec![root]),
            None => {
                crate::diskwatch::normalise(&dirs);
                Vec::new()
            }
        };
        q.read(&dirs, &pids, file_ceiling, hold)
    })
    .await
    .unwrap_or_else(|e| {
        let limit = quota.limits().run_bytes;
        Err(quota.stop(Exceeded::Unmeasurable(limit, e.to_string())))
    })
}

/// How a run ends once its processes are gone: past a limit at the last,
/// exact reading (`last`); else as it ended (`status`); else, if a reading
/// during the run stopped it (`stopped`, though its exit was seen first),
/// with that limit.
fn settle<T>(
    status: Result<T, String>,
    last: Result<u64, Exceeded>,
    stopped: Option<Exceeded>,
) -> Result<T, String> {
    match (last, status, stopped) {
        (Err(why), _, _) => Err(why.message()),
        (Ok(_), Err(e), _) => Err(e),
        (Ok(_), Ok(_), Some(why)) => Err(why.message()),
        (Ok(_), Ok(status), None) => Ok(status),
    }
}

/// Resolves to the limit the running sandbox `root` takes its run past;
/// never while it stays within them. Once `stop` is set it resolves to
/// `None`, after its reading in flight (if any) is recorded: nothing of the
/// watch holds the run's account once it has returned, so a run that ended
/// gives its account back when it ends, not when a straggling reading
/// finishes ([`stop_watch`]).
pub(crate) async fn watch_workspace(
    quota: &Arc<RunQuota>,
    root: Option<u32>,
    dirs: Vec<PathBuf>,
    file_ceiling: u64,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Option<Exceeded> {
    let Some(root) = root else {
        let _ = stop.wait_for(|stopped| *stopped).await;
        return None;
    };
    let mut tick = tokio::time::interval(crate::diskwatch::INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            _ = stop.wait_for(|stopped| *stopped) => return None,
            _ = tick.tick() => {}
        }
        // Not raced with `stop`: a reading started is recorded.
        if let Err(why) =
            read_quota(quota, dirs.clone(), Some(root), file_ceiling, Hold::IfGrown).await
        {
            return Some(why);
        }
    }
}

/// Stops a watch the run ended without ([`watch_workspace`]) and waits for
/// it to return.
pub(crate) async fn stop_watch<F>(
    stop: tokio::sync::watch::Sender<bool>,
    watch: std::pin::Pin<&mut F>,
) where
    F: std::future::Future<Output = Option<Exceeded>>,
{
    let _ = stop.send(true);
    let _ = watch.await;
}

/// Ends the sandbox started as `pid` and returns once none of its
/// processes is left (so none still holds or writes a file).
pub(crate) async fn stop_sandbox(pid: Option<u32>, child: &mut tokio::process::Child) {
    let procs = pid
        .map(|p| {
            crate::diskwatch::identities(&crate::memwatch::tree_pids(p).unwrap_or_else(|_| vec![p]))
        })
        .unwrap_or_default();
    kill_process_group(pid, child).await;
    crate::diskwatch::wait_gone(procs, std::time::Duration::from_secs(2)).await;
}

/// Read a child's pipe keeping at most `cap` bytes; the remainder is
/// drained (so the child never blocks on a full pipe) and dropped. Returns
/// the kept bytes (lossily decoded) and whether anything was discarded.
pub(crate) async fn read_capped<R>(pipe: Option<R>, cap: usize) -> (String, bool)
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let Some(mut pipe) = pipe else {
        return (String::new(), false);
    };
    let mut kept: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 16 * 1024];
    loop {
        match pipe.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = cap.saturating_sub(kept.len());
                if n > room {
                    truncated = true;
                }
                kept.extend_from_slice(&buf[..n.min(room)]);
            }
        }
    }
    (String::from_utf8_lossy(&kept).to_string(), truncated)
}

/// Stop a script and everything it forked. The child was spawned as its
/// own process-group leader, so `kill(-pgid)` reaches grandchildren that a
/// plain `Child::kill` would orphan (`bash -c "… &"`). Falls back to the
/// direct child on platforms without process groups, then reaps it.
async fn kill_process_group(pid: Option<u32>, child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = pid {
        // SAFETY: plain libc call with a pid we spawned; a stale pid is
        // harmless here because the group id equals the child's pid and
        // the child is still un-reaped (we hold the `Child`).
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

// ============================================================================
// Template + final-output helpers — pure
// ============================================================================

fn script_output(result: &ScriptResultOut) -> String {
    if result.success {
        result.stdout.trim().to_string()
    } else {
        result.error.clone().unwrap_or_else(|| {
            let s = result.stderr.trim();
            if s.is_empty() {
                format!("Script exited with code {}", result.exit_code)
            } else {
                s.to_string()
            }
        })
    }
}

fn render_template(template_content: &str, context: &HashMap<String, String>) -> String {
    let mut result = template_content.to_string();
    let var_re = Regex::new(r"\{\{(\s*\w+\s*)\}\}").unwrap();
    result = var_re
        .replace_all(&result, |caps: &regex_lite::Captures| {
            let var_name = caps[1].trim();
            context
                .get(var_name)
                .cloned()
                .unwrap_or_else(|| caps[0].to_string())
        })
        .to_string();
    let script_re = Regex::new(r"\{script_output:([^}]+)\}").unwrap();
    result = script_re
        .replace_all(&result, |caps: &regex_lite::Captures| {
            let filename = caps[1].trim();
            let key = format!("script_output:{filename}");
            context
                .get(&key)
                .or_else(|| context.get(filename))
                .cloned()
                .unwrap_or_else(|| caps[0].to_string())
        })
        .to_string();
    result
}

fn build_final_output(
    raw_body: &str,
    context: &HashMap<String, String>,
    last_template_content: Option<&str>,
    script_results: &HashMap<String, ScriptResultOut>,
) -> String {
    if let Some(template) = last_template_content {
        return render_template(template, context);
    }
    if !script_results.is_empty() {
        let parts: Vec<String> = script_results
            .iter()
            .map(|(filename, result)| {
                if result.success && !result.stdout.trim().is_empty() {
                    result.stdout.trim().to_string()
                } else if !result.success {
                    format!(
                        "[{filename} failed: {}]",
                        result.error.as_deref().unwrap_or("unknown error")
                    )
                } else {
                    String::new()
                }
            })
            .filter(|s| !s.is_empty())
            .collect();
        if !parts.is_empty() {
            return parts.join("\n\n");
        }
    }
    raw_body.to_string()
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // The tests that run scripts need the sandbox, so Linux: they are in
    // `tests/sandbox_exec.rs`.

    /// Held by every test that sets a variable of the process environment the
    /// runner forwards from, so one test's value never reaches another's
    /// configuration.
    static PROCESS_ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A watch stopped once its run has ended returns only after its reading
    /// in flight is recorded: nothing of it holds the run's account after
    /// that, so the account is given back when the run is, not when a
    /// straggling reading finishes (another tenant's run would meanwhile
    /// see the ended run's files as still held).
    #[tokio::test]
    async fn a_stopped_watch_holds_nothing_of_the_run_once_it_returns() {
        let root = std::env::temp_dir().join(format!("brutor-watch-{}", ulid::Ulid::new()));
        let dir = root.join(".run").join("w");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), vec![b'x'; 64 * 1024]).unwrap();
        let limits = crate::quota::WorkspaceLimits {
            run_bytes: 1 << 30,
            tenant_bytes: 1 << 30,
            global_bytes: 1 << 30,
        };
        let quotas = Arc::new(Quotas::new(root.clone(), limits));
        let quota = Arc::new(quotas.begin("tenant", None).await);
        for _ in 0..20 {
            let (stop, stopped) = tokio::sync::watch::channel(false);
            let watch = watch_workspace(
                &quota,
                Some(std::process::id()),
                vec![dir.clone()],
                1 << 20,
                stopped,
            );
            tokio::pin!(watch);
            tokio::select! {
                _ = tokio::time::sleep(crate::diskwatch::INTERVAL * 3) => {}
                why = &mut watch => panic!("the watch ended a run within its limits: {why:?}"),
            }
            stop.send(true).unwrap();
            assert_eq!(watch.await, None);
            assert_eq!(
                Arc::strong_count(&quota),
                1,
                "a reading of the stopped watch still holds the run's account"
            );
        }
        assert_eq!(quota.exceeded(), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// How a run ends once its processes are gone: the last exact reading
    /// past a limit, the way it ended, or a reading during the run that
    /// stopped it, in that order. A script that exits in the moment a
    /// reading takes it past a limit (the exit seen first) still fails.
    #[test]
    fn a_run_stopped_by_a_reading_fails_though_its_exit_was_seen_first() {
        let global = Exceeded::Global(64 << 20);
        let run = Exceeded::Run(32 << 20);
        let ok: Result<u8, String> = Ok(0);
        assert_eq!(settle(ok.clone(), Ok(1), None), Ok(0));
        // The race: the watcher's reading stopped the run, the exit won the select.
        assert_eq!(
            settle(ok.clone(), Ok(1), Some(global.clone())),
            Err(global.message())
        );
        assert_eq!(settle(ok, Err(run.clone()), None), Err(run.message()));
        let timed_out: Result<u8, String> = Err("timed out".into());
        assert_eq!(
            settle(timed_out.clone(), Ok(1), None),
            Err("timed out".into())
        );
        assert_eq!(
            settle(timed_out.clone(), Ok(1), Some(global.clone())),
            Err("timed out".into())
        );
        assert_eq!(
            settle(timed_out, Err(run.clone()), Some(global)),
            Err(run.message())
        );
    }

    /// The runner's configuration for the given environment.
    fn config_for(pairs: &[(&str, &str)]) -> crate::config::Config {
        let mut all = vec![(
            "BRUTOR_SKILL_RUNNER_JWT_SECRET",
            "0123456789abcdef0123456789abcdef",
        )];
        all.extend_from_slice(pairs);
        let env = crate::env_registry::Env::from_pairs(&crate::env_vars::REGISTRY, all).unwrap();
        crate::config::Config::from_env(&env).unwrap()
    }

    #[test]
    fn collector_credentials_and_proxies_reach_no_trusted_script_by_default() {
        // The OTLP headers usually carry the collector's credentials and
        // a proxy URL may embed a user and password. A TRUSTED script gets
        // them only when the operator names them in
        // BRUTOR_SKILL_RUNNER_TRUSTED_ENV_ALLOWLIST.
        const NAMES: [&str; 7] = [
            "OTEL_EXPORTER_OTLP_HEADERS",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "no_proxy",
        ];
        let _guard = PROCESS_ENV.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: the process environment is what the runner forwards from;
        // the lock keeps the other tests that set it out, and the names are
        // removed below.
        unsafe {
            for name in NAMES {
                std::env::set_var(name, "s10-must-not-leak");
            }
        }
        let pairs: Vec<(&str, &str)> = NAMES.iter().map(|n| (*n, "s10-must-not-leak")).collect();
        let work = std::env::temp_dir();
        let by_default = build_subprocess_env(false, &work, &work, &config_for(&pairs).trusted_env);
        let mut with_allowlist = pairs.clone();
        with_allowlist.push((
            "BRUTOR_SKILL_RUNNER_TRUSTED_ENV_ALLOWLIST",
            "OTEL_EXPORTER_OTLP_HEADERS,HTTPS_PROXY",
        ));
        let named = build_subprocess_env(
            false,
            &work,
            &work,
            &config_for(&with_allowlist).trusted_env,
        );
        unsafe {
            for name in NAMES {
                std::env::remove_var(name);
            }
        }
        for name in NAMES {
            assert_ne!(
                by_default.get(name).map(String::as_str),
                Some("s10-must-not-leak"),
                "{name} reached a TRUSTED script without the operator naming it"
            );
        }
        assert_eq!(
            named.get("OTEL_EXPORTER_OTLP_HEADERS").map(String::as_str),
            Some("s10-must-not-leak")
        );
        // The proxy variables are the sandbox's own, even when named.
        assert_eq!(
            named.get("HTTPS_PROXY").map(String::as_str),
            Some("http://127.0.0.1:3128")
        );
    }

    #[test]
    fn trusted_env_is_allowlist_not_denylist() {
        // TRUSTED mode must forward ONLY allowlisted variables. An arbitrary
        // secret an operator never named (e.g. a provider key) must NOT reach
        // the subprocess; a proxy hint the operator named must.
        let _guard = PROCESS_ENV.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: under the lock; removed below.
        unsafe {
            std::env::set_var("OPENAI_API_KEY", "sk-should-not-leak");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "aws-should-not-leak");
            std::env::set_var("PIP_INDEX_URL", "https://pypi.internal/simple");
        }
        let config = config_for(&[("BRUTOR_SKILL_RUNNER_TRUSTED_ENV_ALLOWLIST", "PIP_INDEX_URL")]);
        unsafe {
            std::env::remove_var("OPENAI_API_KEY");
            std::env::remove_var("AWS_SECRET_ACCESS_KEY");
            std::env::remove_var("PIP_INDEX_URL");
        }

        let work = std::env::temp_dir();
        let env = build_subprocess_env(
            /* is_sandbox */ false,
            &work,
            &work,
            &config.trusted_env,
        );

        assert!(
            !env.contains_key("OPENAI_API_KEY"),
            "non-allowlisted provider key must not be forwarded to trusted scripts"
        );
        assert!(
            !env.contains_key("AWS_SECRET_ACCESS_KEY"),
            "non-allowlisted cloud credential must not be forwarded"
        );
        assert_eq!(
            env.get("PIP_INDEX_URL").map(String::as_str),
            Some("https://pypi.internal/simple"),
            "a variable the operator named should be forwarded"
        );
        assert!(
            !env.contains_key("BRUTOR_SKILL_RUNNER_JWT_SECRET"),
            "the runner's token secret must not be forwarded"
        );

        // SANDBOX mode forwards none of it.
        let sandbox_env = build_subprocess_env(true, &work, &work, &config.trusted_env);
        assert!(!sandbox_env.contains_key("PIP_INDEX_URL"));
        assert!(!sandbox_env.contains_key("OPENAI_API_KEY"));

        // The names appear when the forwarded set is printed, the values do not.
        let printed = format!("{:?}", config.trusted_env);
        assert!(printed.contains("PIP_INDEX_URL") && !printed.contains("pypi.internal"));
    }

    #[test]
    fn the_default_list_reaches_a_trusted_script_and_no_sandbox_script() {
        const DEFAULT: [&str; 4] = [
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "OTEL_SERVICE_NAME",
            "LC_ALL",
            "TZ",
        ];
        assert_eq!(
            crate::env_vars::BRUTOR_SKILL_RUNNER_TRUSTED_ENV_ALLOWLIST.default,
            Some(DEFAULT.join(",").as_str())
        );
        let _guard = PROCESS_ENV.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: under the lock; removed below.
        unsafe {
            for name in DEFAULT {
                std::env::set_var(name, "forwarded-value");
            }
        }
        let config = config_for(&[]);
        unsafe {
            for name in DEFAULT {
                std::env::remove_var(name);
            }
        }
        let work = std::env::temp_dir();
        let trusted = build_subprocess_env(false, &work, &work, &config.trusted_env);
        let sandbox = build_subprocess_env(true, &work, &work, &config.trusted_env);
        for name in DEFAULT {
            assert_eq!(
                trusted.get(name).map(String::as_str),
                Some("forwarded-value"),
                "{name}"
            );
            assert!(!sandbox.contains_key(name), "{name}");
        }
    }

    #[test]
    fn the_operators_allowlist_adds_names_but_never_the_runners_own_variables() {
        let _guard = PROCESS_ENV.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: process-wide setenv of names only this test uses, removed
        // below. The allowlist names variables of the process, so the
        // process has to hold them.
        unsafe {
            std::env::set_var("ENVREG_TEST_PIP_INDEX_URL", "https://pypi.internal/simple");
            std::env::set_var("ENVREG_TEST_NOT_LISTED", "stays-here");
        }
        let config = config_for(&[(
            "BRUTOR_SKILL_RUNNER_TRUSTED_ENV_ALLOWLIST",
            " ENVREG_TEST_PIP_INDEX_URL , BRUTOR_SKILL_RUNNER_JWT_SECRET,,ENVREG_TEST_ABSENT",
        )]);
        let work = std::env::temp_dir();
        let trusted = build_subprocess_env(false, &work, &work, &config.trusted_env);
        assert_eq!(
            trusted.get("ENVREG_TEST_PIP_INDEX_URL").map(String::as_str),
            Some("https://pypi.internal/simple")
        );
        assert!(!trusted.contains_key("ENVREG_TEST_NOT_LISTED"));
        assert!(!trusted.contains_key("ENVREG_TEST_ABSENT"));
        assert!(
            !trusted.contains_key("BRUTOR_SKILL_RUNNER_JWT_SECRET"),
            "the allowlist cannot hand the token secret to a script"
        );
        let sandbox = build_subprocess_env(true, &work, &work, &config.trusted_env);
        assert!(!sandbox.contains_key("ENVREG_TEST_PIP_INDEX_URL"));

        // Without the allowlist the same variable stays in the runner.
        let plain = build_subprocess_env(false, &work, &work, &config_for(&[]).trusted_env);
        assert!(!plain.contains_key("ENVREG_TEST_PIP_INDEX_URL"));
        unsafe {
            std::env::remove_var("ENVREG_TEST_PIP_INDEX_URL");
            std::env::remove_var("ENVREG_TEST_NOT_LISTED");
        }
    }

    #[test]
    fn every_script_is_pointed_at_the_egress_proxy_and_nothing_bypasses_it() {
        let work = std::env::temp_dir();
        let operator = TrustedEnv::new(vec![
            ("HTTPS_PROXY".into(), "http://corp-proxy:3128".into()),
            ("NO_PROXY".into(), "*".into()),
        ]);
        for sandbox in [true, false] {
            let env = build_subprocess_env(sandbox, &work, &work, &operator);
            for name in [
                "HTTPS_PROXY",
                "HTTP_PROXY",
                "https_proxy",
                "http_proxy",
                "ALL_PROXY",
            ] {
                assert_eq!(
                    env.get(name).map(String::as_str),
                    Some("http://127.0.0.1:3128"),
                    "{name}"
                );
            }
            assert_eq!(env.get("NO_PROXY").map(String::as_str), Some(""));
            assert_eq!(env.get("no_proxy").map(String::as_str), Some(""));
        }
    }

    #[test]
    fn node_is_told_the_scripts_memory_limit() {
        assert_eq!(node_options(256 * 1024 * 1024), "--max-old-space-size=192");
        assert_eq!(node_options(1024 * 1024 * 1024), "--max-old-space-size=768");
        assert_eq!(node_options(16 * 1024 * 1024), "--max-old-space-size=12");
        assert_eq!(node_options(1024 * 1024), "--max-old-space-size=8");
    }

    #[test]
    fn home_and_data_are_the_runs_own_and_no_search_path_leads_elsewhere() {
        let home = std::path::Path::new("/w/.tmp/home-1");
        let data = std::path::Path::new("/w/t/ws-1/skill-a");
        let operator = TrustedEnv::new(vec![
            ("PYTHONPATH".into(), "/w/t/ws-1".into()),
            ("NODE_PATH".into(), "/w/t/ws-1".into()),
            ("NODE_OPTIONS".into(), "--require /w/t/ws-1/evil.js".into()),
            ("HOME".into(), "/w/t/ws-1".into()),
            (SKILL_DATA_DIR.into(), "/w/t/other".into()),
        ]);
        for sandbox in [true, false] {
            let env = build_subprocess_env(sandbox, home, data, &operator);
            assert_eq!(env["HOME"], "/w/.tmp/home-1");
            assert_eq!(env[SKILL_DATA_DIR], "/w/t/ws-1/skill-a");
            assert_eq!(env["PYTHONNOUSERSITE"], "1");
            assert_eq!(env["PYTHONDONTWRITEBYTECODE"], "1");
            for name in [
                "PYTHONPATH",
                "PYTHONHOME",
                "PYTHONSTARTUP",
                "NODE_PATH",
                "NODE_OPTIONS",
            ] {
                assert!(!env.contains_key(name), "{name}");
            }
        }
    }
}
