// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Skill runner client — the proxy's interface to the isolated
//! `brutor-skill-runner` container.
//!
//! Replaces the in-process `skill_executor::execute()` call at
//! `system_server.rs:911`. The proxy holds the source of truth in
//! Postgres; this module:
//!   1. Bulk-loads the skill's scripts + assets + resources from DB
//!      (same query the legacy executor did)
//!   2. Mints a short-lived JWT bound to this execution_id
//!   3. POSTs the self-contained payload to the runner
//!   4. Maps the runner's response back to the legacy
//!      `SkillExecutionOutput` shape so the call site doesn't notice
//!      the indirection
//!
//! The legacy executor stays in the tree as a fallback for
//! integration tests that don't run a runner container — see
//! [`execute_with_fallback`] for the gate.

use std::collections::HashMap;
use std::time::Duration;

use jsonwebtoken::{EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;

use crate::env_registry::{Env, EnvError};
use crate::env_vars;
use crate::models::db::{AgentSkill, AgentSkillAsset, AgentSkillResource, AgentSkillScript};
use crate::services::skill_types::{ScriptResult, SkillExecutionOutput};

// =============================================================================
// Public API — drop-in for skill_executor::execute
// =============================================================================

/// Runtime config for the runner client. Taken at call time from the
/// environment the gateway read at start (`env_vars::process`), which
/// avoids threading `AppConfig` through eight callers: a map lookup, not a
/// read of the process environment.
struct RunnerConfig {
    url: String,
    runner_secret: String,
    /// The runner's wall-clock limit of a SANDBOX script
    /// (`BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS`, read by both).
    sandbox_timeout_secs: u64,
    /// The runner's wall-clock limit of a TRUSTED script
    /// (`BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS`, read by both).
    trusted_timeout_secs: u64,
}

/// Lifetime, in seconds, of an execution token. One is minted per call, for
/// that call's exact body, and checked (and spent) by the runner when the
/// call arrives; the runner refuses a token valid for more than 120 s.
pub(crate) const EXECUTION_TOKEN_TTL_SECS: u64 = 60;

/// What the gateway waits beyond the runner's own limit: the request, the
/// workspace set-up and the answer.
pub const RUNNER_TIMEOUT_MARGIN_SECS: u64 = 15;

impl std::fmt::Debug for RunnerConfig {
    /// Without the secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunnerConfig")
            .field("url", &self.url)
            .field("sandbox_timeout_secs", &self.sandbox_timeout_secs)
            .field("trusted_timeout_secs", &self.trusted_timeout_secs)
            .finish_non_exhaustive()
    }
}

impl RunnerConfig {
    /// The runner settings `env` configures. A timeout of 0 is refused: the
    /// gateway does not start with it (`config::check`).
    fn from_env(env: &Env) -> Result<Self, EnvError> {
        Ok(Self {
            url: env.required_string(&env_vars::BRUTOR_SKILL_RUNNER_URL)?,
            // Unset is not refused here: the gateway starts, and an
            // execution fails with a message that names the variable.
            runner_secret: env
                .string(&env_vars::BRUTOR_SKILL_RUNNER_JWT_SECRET)
                .unwrap_or_default(),
            sandbox_timeout_secs: env_vars::positive(
                env,
                &env_vars::BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS,
            )?,
            trusted_timeout_secs: env_vars::positive(
                env,
                &env_vars::BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS,
            )?,
        })
    }

    /// How long the gateway waits for a runner call that runs scripts of
    /// `modes` (each once, in turn): the runner's limit for each, plus
    /// [`RUNNER_TIMEOUT_MARGIN_SECS`]. A mode other than SANDBOX gets the
    /// TRUSTED limit, as the runner gives it.
    fn call_timeout<'a>(&self, modes: impl IntoIterator<Item = &'a str>) -> Duration {
        let scripts: u64 = modes
            .into_iter()
            .map(|mode| {
                if mode.eq_ignore_ascii_case("sandbox") {
                    self.sandbox_timeout_secs
                } else {
                    self.trusted_timeout_secs
                }
            })
            .fold(0u64, u64::saturating_add);
        Duration::from_secs(scripts.saturating_add(RUNNER_TIMEOUT_MARGIN_SECS))
    }

    /// The settings of this process. The start refused what cannot be read
    /// (`config::check`); a configuration without a secret refuses every
    /// call, which is what stands in for one that cannot be read at all.
    fn of_process() -> Self {
        Self::from_env(&env_vars::process()).unwrap_or_else(|_| Self {
            url: String::new(),
            runner_secret: String::new(),
            sandbox_timeout_secs: 0,
            trusted_timeout_secs: 0,
        })
    }
}

/// The runner this process calls (`BRUTOR_SKILL_RUNNER_URL`) and the
/// credential it signs its tokens with (`BRUTOR_SKILL_RUNNER_JWT_SECRET`;
/// empty when unset): what the scan worker calls the runner with.
pub(crate) fn runner_endpoint_of_process() -> (String, String) {
    let config = RunnerConfig::of_process();
    (config.url, config.runner_secret)
}

/// What is wrong with the runner settings of `env`: see
/// [`RunnerConfig::from_env`].
pub fn check(env: &Env) -> Result<(), EnvError> {
    RunnerConfig::from_env(env).map(drop)
}

/// Execute via the remote runner. Mirrors the legacy
/// `skill_executor::execute` signature so callers swap one line.
///
/// Returns the same `SkillExecutionOutput` shape — the call site
/// remains agnostic about where the subprocess actually ran.
/// The shared HTTP client for every runner call.
///
/// `execute` and `run_script` each built a fresh
/// `reqwest::Client` per invocation. A client owns a connection pool and a
/// TLS context, so building one per call throws away keep-alive and pays a
/// new TLS handshake for every skill execution, against a service that is
/// almost always the same host on the same network.
///
/// A `OnceLock` rather than `state.http_client()` because neither entry point
/// takes `SharedState` — they take a pool — and threading state through both
/// and their callers to save an allocation would be a worse trade than one
/// process-wide client. It has no overall timeout of its own: each call sets
/// one from the runner's configured limits ([`RunnerConfig::call_timeout`]),
/// so a runner allowed to run a script for longer is waited for.
pub(crate) fn runner_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client);
    }
    // Never replaced by a default client when it cannot be built: that one
    // has no connect timeout. The gateway builds it at start
    // ([`init_runner_client`]), and a client that cannot be built refuses
    // the start.
    let client = crate::services::extra_ca::apply(reqwest::Client::builder())
        .connect_timeout(RUNNER_CONNECT_TIMEOUT)
        .build()
        .map_err(|e| format!("the skill runner client cannot be built: {e}"))?;
    Ok(CLIENT.get_or_init(|| client))
}

/// How long connecting to the runner may take.
const RUNNER_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Build the runner client. The gateway calls this at start, and a client
/// that cannot be built refuses the start.
pub fn init_runner_client() -> Result<(), String> {
    runner_client().map(drop)
}

pub async fn execute(
    db: &PgPool,
    skill: &AgentSkill,
    input_params: Option<&Value>,
) -> SkillExecutionOutput {
    let config = RunnerConfig::of_process();
    match execute_inner(db, &config, skill, input_params).await {
        Ok(out) => out,
        Err(e) => {
            tracing::error!(
                skill_id = %skill.id,
                error = %e.message,
                refusal = e.refusal.as_deref().unwrap_or(""),
                "skill runner call failed; returning structured failure"
            );
            let error = match &e.refusal {
                Some(code) if code == DISPATCH_REVOKED => {
                    format!("The skill version is revoked: {}", e.message)
                }
                Some(code) if code == SANDBOX_UNAVAILABLE => sandbox_unavailable_text(&e.message),
                Some(_) => format!("The skill runner refused the skill: {}", e.message),
                None => format!("Skill runner unavailable: {}", e.message),
            };
            SkillExecutionOutput {
                success: false,
                error: Some(error),
                refusal: e.refusal,
                ..Default::default()
            }
        }
    }
}

/// The runner's refusal codes: it refused the version's content (or had no
/// working sandbox) before it wrote or ran anything. The execution fails with
/// the code as its `error_type`, and the audit row has the subtype
/// `skill_content_refused`, so a refusal is never read as a runner outage.
pub const RUNNER_REFUSALS: [&str; 6] = [
    "content_hash_missing",
    "content_manifest_invalid",
    "content_hash_mismatch",
    "content_file_mismatch",
    "content_path_refused",
    SANDBOX_UNAVAILABLE,
];

/// How much of a runner's refusal message the gateway keeps: a sandbox that
/// is not ready names each failing check's reason and its remedy (Landlock's
/// alone is about 500 characters), which the caller and the execution's
/// record must read whole.
pub const RUNNER_MESSAGE_CHARS: usize = 2000;

/// The runner's refusal when its sandbox self-test has not passed: no skill
/// script runs, whatever the skill.
pub const SANDBOX_UNAVAILABLE: &str = "sandbox_unavailable";

/// What the caller reads when the runner refused for want of a sandbox:
/// the code, that nothing ran, and the runner's cause, which names the
/// remedy.
pub fn sandbox_unavailable_text(runner_message: &str) -> String {
    format!(
        "Agent Skill scripts are refused ({SANDBOX_UNAVAILABLE}), so nothing ran: \
         {runner_message}. The Admin Console shows the skill runner's state under System \
         Operations, Overview."
    )
}

/// Why a runner call produced no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerFailure {
    pub message: String,
    /// The runner's refusal code (one of [`RUNNER_REFUSALS`]) when the runner
    /// refused; `None` for every other failure (unreachable, timeout, a
    /// version without a content hash, a malformed answer).
    pub refusal: Option<String>,
}

impl RunnerFailure {
    fn local(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            refusal: None,
        }
    }
}

impl From<String> for RunnerFailure {
    fn from(message: String) -> Self {
        Self::local(message)
    }
}

impl std::fmt::Display for RunnerFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.refusal {
            Some(code) => write!(f, "{code}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

/// What a failed runner answer means: one of the runner's refusals (its code
/// and message), or any other HTTP failure.
fn runner_http_failure(status: reqwest::StatusCode, body: &[u8]) -> RunnerFailure {
    #[derive(Deserialize)]
    struct Envelope {
        error: String,
        #[serde(default)]
        message: String,
    }
    if let Ok(envelope) = serde_json::from_slice::<Envelope>(body)
        && RUNNER_REFUSALS.contains(&envelope.error.as_str())
    {
        return RunnerFailure {
            message: envelope
                .message
                .chars()
                .take(RUNNER_MESSAGE_CHARS)
                .collect(),
            refusal: Some(envelope.error),
        };
    }
    let body = String::from_utf8_lossy(body);
    RunnerFailure::local(format!(
        "runner returned HTTP {} — body: {}",
        status,
        // Cap the body to keep our logs sane.
        body.chars().take(500).collect::<String>()
    ))
}

/// The refusal code of a dispatch of a revoked version: the gateway's own,
/// before the runner is called (the execution's `error_type`).
pub const DISPATCH_REVOKED: &str = "skill_revoked";

/// The version's content hash and manifest, which the runner verifies the
/// files it is sent against, and its status, read at the dispatch. A version
/// leaves draft with both (the database computes them and fixes the
/// content); a version without them is refused here and the runner is not
/// called.
#[derive(Debug, sqlx::FromRow)]
struct ContentPin {
    content_hash: Option<String>,
    content_manifest: Option<String>,
    status: String,
    revocation_reason: Option<String>,
}

/// The dispatch check, the last read before the token is minted and the
/// version is sent: a version revoked after the call's gates passed (the
/// call was authorised, an approval was given, a run step was admitted) is
/// refused here, `skill_revoked`, and the runner is not called.
async fn load_content_pin(
    db: &PgPool,
    skill: &AgentSkill,
) -> Result<(String, String), RunnerFailure> {
    let pin: Option<ContentPin> = sqlx::query_as(
        "SELECT content_hash, content_manifest, status::text AS status, revocation_reason \
         FROM agent_skills WHERE id = $1 AND tenant_id = $2",
    )
    .bind(&skill.id)
    .bind(&skill.tenant_id)
    .fetch_optional(db)
    .await
    .map_err(|e| RunnerFailure::local(format!("load content hash: {e}")))?;
    match pin {
        Some(p) if p.status == super::skill_lifecycle::status::REVOKED => Err(RunnerFailure {
            message: format!(
                "skill '{}' version {} was revoked: {}",
                skill.name,
                skill.version,
                p.revocation_reason.unwrap_or_default()
            ),
            refusal: Some(DISPATCH_REVOKED.to_string()),
        }),
        Some(ContentPin {
            content_hash: Some(hash),
            content_manifest: Some(manifest),
            ..
        }) => Ok((hash, manifest)),
        Some(_) => Err(RunnerFailure::local(
            "the skill version has no content hash",
        )),
        None => Err(RunnerFailure::local(format!(
            "skill '{}' not found",
            skill.id
        ))),
    }
}

/// Result of a `run_script` — the model-facing output only. The
/// script source never leaves the runner.
#[derive(Debug, Clone)]
pub struct RunScriptResult {
    pub success: bool,
    pub output: String,
    pub stderr: String,
    pub exit_code: i32,
    pub error: Option<String>,
    /// The content hash the runner verified before it ran the script.
    pub content_hash: String,
    /// What the script reached on the network (the runner's egress report).
    pub egress: Value,
}

/// Who a session workspace belongs to: the authenticated principal, by the
/// identities its credential established (never anything the request only
/// states). `None` for a caller with none of them: such a caller gets a
/// workspace of its own for every call.
pub fn workspace_principal(auth: &crate::models::auth::AuthContext) -> Option<String> {
    let parts: Vec<String> = [
        ("agent", auth.actor_agent_id.clone()),
        ("user", auth.gateway_user_id.clone()),
        ("idp", auth.idp_user_id.clone()),
        ("key", auth.api_key_id.clone()),
        ("key_user", auth.api_key_user_id.map(|u| u.to_string())),
    ]
    .into_iter()
    .filter_map(|(name, value)| value.map(|v| format!("{name}={v}")))
    .collect();
    if !parts.is_empty() {
        return Some(parts.join("\n"));
    }
    auth.credential_ref
        .clone()
        .map(|r| format!("credential={r}"))
}

/// The session workspace key the runner is sent: HMAC-SHA256 under the
/// runner secret of (tenant, principal, correlation id), each length-prefixed,
/// in a context of its own. The correlation id is whatever the client sent
/// (`X-Correlation-ID`), so on its own it would let any principal of a
/// tenant open another's workspace; keyed to the principal, the same id from
/// another caller is another workspace, and the raw id never reaches the
/// runner's disk.
pub fn session_workspace_key(
    secret: &str,
    tenant_id: &str,
    principal: Option<&str>,
    correlation_id: &str,
) -> String {
    use hmac::Mac as _;
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes())
        .expect("HMAC takes a key of any length");
    mac.update(b"brutor-skill-session-workspace-v1\0");
    // An anonymous caller shares with no one, not even itself.
    let fresh;
    let principal = match principal {
        Some(p) => p,
        None => {
            fresh = format!("anonymous={}", ulid::Ulid::new());
            &fresh
        }
    };
    for field in [tenant_id, principal, correlation_id] {
        mac.update(&(field.len() as u64).to_be_bytes());
        mac.update(field.as_bytes());
    }
    format!("ws-{}", hex::encode(mac.finalize().into_bytes()))
}

/// Run ONE named script (chosen by the model from the L2
/// manifest) in the caller's session workspace, seeding the skill's
/// assets/resources alongside it. The workspace is keyed by
/// [`session_workspace_key`]: the tenant, the authenticated `caller` and the
/// MCP correlation id, so one caller's script runs in one workflow share it
/// and nobody else's do. Enforces the manifest allowlist (the script must
/// exist in this skill and not be DISABLED).
pub async fn run_script(
    db: &PgPool,
    skill: &AgentSkill,
    script_filename: &str,
    args: Option<&Value>,
    caller: &crate::models::auth::AuthContext,
    correlation_id: &str,
) -> Result<RunScriptResult, RunnerFailure> {
    let config = RunnerConfig::of_process();
    // The dispatch check first: a revoked version is refused whatever else.
    let (content_hash, content_manifest) = load_content_pin(db, skill).await?;
    if config.runner_secret.is_empty() {
        return Err(RunnerFailure::local(
            "BRUTOR_SKILL_RUNNER_JWT_SECRET is unset — refusing to call runner without auth",
        ));
    }
    let session_id = session_workspace_key(
        &config.runner_secret,
        &skill.tenant_id,
        workspace_principal(caller).as_deref(),
        correlation_id,
    );
    let session_id = session_id.as_str();

    // Allowlist: the named script must belong to this skill and be runnable.
    // Callers refuse earlier (`runnable_script`); this re-check keeps the
    // runner call safe on its own.
    let script = runnable_script(db, skill, script_filename)
        .await?
        .map_err(|refusal| RunnerFailure::local(refusal.message))?;

    // Seed the skill's assets/resources so the script can read referenced files.
    let assets = load_assets(db, &skill.id).await?;
    let resources = load_resources(db, &skill.id).await?;

    let execution_id = ulid::Ulid::new().to_string();
    let timeout = config.call_timeout([script.execution_mode.as_str()]);
    let req = RunScriptRequest {
        skill_id: skill.id.clone(),
        skill_name: skill.name.clone(),
        skill_version: skill.version.clone(),
        execution_id: execution_id.clone(),
        tenant_id: skill.tenant_id.clone(),
        session_id: session_id.to_string(),
        content_manifest,
        script: ScriptInput {
            filename: script.filename,
            language: script.language,
            execution_mode: script.execution_mode,
            script_content: script.script_content,
        },
        args: args.cloned(),
        assets: assets
            .into_iter()
            .map(|a| AssetInput {
                filename: a.filename,
                content: a.content,
                encoding: a.encoding,
            })
            .collect(),
        resources: resources
            .into_iter()
            .map(|r| ResourceInput {
                filename: r.filename,
                content: r.content,
            })
            .collect(),
    };

    // Refused here, naming the limit, rather than with the runner's 413.
    let body = super::skill_limits::runner_request_body(&req)?;
    let (status, body_bytes) = post_to_runner(
        &config,
        "/v1/runner/run_script",
        timeout,
        TokenBinding {
            execution_id: &execution_id,
            tenant_id: &skill.tenant_id,
            skill_id: &skill.id,
            session_id: Some(session_id),
            content_hash: &content_hash,
            body: &body,
            instance: "",
            purpose: TokenPurpose::Execution,
        },
    )
    .await?;
    if !status.is_success() {
        return Err(runner_http_failure(status, &body_bytes));
    }

    let rr: RunScriptResponse =
        serde_json::from_slice(&body_bytes).map_err(|e| format!("decode runner response: {e}"))?;
    verified_hash(&rr.content_hash, &content_hash)?;
    Ok(RunScriptResult {
        success: rr.success,
        output: rr.output,
        stderr: rr.stderr,
        exit_code: rr.exit_code,
        error: rr.error,
        content_hash: rr.content_hash,
        egress: rr.egress,
    })
}

/// The runner answers with the hash it verified; it must be the one this
/// call signed into its token. Anything else is a runner that did not do the
/// check it answers for, and its result is not used.
fn verified_hash(answered: &str, signed: &str) -> Result<(), String> {
    if answered == signed {
        Ok(())
    } else {
        Err(format!(
            "the skill runner answered for content hash {answered:?}, not the signed {signed}"
        ))
    }
}

async fn execute_inner(
    db: &PgPool,
    config: &RunnerConfig,
    skill: &AgentSkill,
    input_params: Option<&Value>,
) -> Result<SkillExecutionOutput, RunnerFailure> {
    // The dispatch check first (revoked: refused), with the version's
    // content hash: without one nothing is sent.
    let (content_hash, content_manifest) = load_content_pin(db, skill).await?;
    if config.runner_secret.is_empty() {
        return Err(RunnerFailure::local(
            "BRUTOR_SKILL_RUNNER_JWT_SECRET is unset — refusing to call runner without auth",
        ));
    }

    // 1. Load scripts/assets/resources from DB. Same bulk SELECTs the
    //    legacy executor's resolve_references did — kept here so the
    //    runner stays stateless (no DB credentials shipped to it).
    let scripts = load_scripts(db, &skill.id).await?;
    let assets = load_assets(db, &skill.id).await?;
    let resources = load_resources(db, &skill.id).await?;

    // 2. Build the wire request.
    let execution_id = ulid::Ulid::new().to_string();
    let timeout = config.call_timeout(scripts.iter().map(|s| s.execution_mode.as_str()));
    let req = ExecuteRequest {
        skill_id: skill.id.clone(),
        skill_name: skill.name.clone(),
        skill_version: skill.version.clone(),
        skill_description: skill.description.clone(),
        execution_id: execution_id.clone(),
        tenant_id: skill.tenant_id.clone(),
        skill_md_content: skill.skill_md_content.clone().unwrap_or_default(),
        input_params: input_params.cloned(),
        content_manifest,
        scripts: scripts
            .into_iter()
            .map(|s| ScriptInput {
                filename: s.filename,
                language: s.language,
                execution_mode: s.execution_mode,
                script_content: s.script_content,
            })
            .collect(),
        assets: assets
            .into_iter()
            .map(|a| AssetInput {
                filename: a.filename,
                content: a.content,
                encoding: a.encoding,
            })
            .collect(),
        resources: resources
            .into_iter()
            .map(|r| ResourceInput {
                filename: r.filename,
                content: r.content,
            })
            .collect(),
    };

    // 3. The body, then the token bound to it. A request larger than the
    //    runner accepts is refused here, naming the limit, rather than with
    //    the runner's 413.
    let body = super::skill_limits::runner_request_body(&req)?;

    // 4. POST, waiting as long as the runner may take for every script it
    //    was given (each once) plus the margin.
    let (status, body_bytes) = post_to_runner(
        config,
        "/v1/runner/execute",
        timeout,
        TokenBinding {
            execution_id: &execution_id,
            tenant_id: &skill.tenant_id,
            skill_id: &skill.id,
            session_id: None,
            content_hash: &content_hash,
            body: &body,
            instance: "",
            purpose: TokenPurpose::Execution,
        },
    )
    .await?;

    if !status.is_success() {
        return Err(runner_http_failure(status, &body_bytes));
    }

    let runner_resp: ExecuteResponse =
        serde_json::from_slice(&body_bytes).map_err(|e| format!("decode runner response: {e}"))?;
    verified_hash(&runner_resp.content_hash, &content_hash)?;

    Ok(to_legacy_output(runner_resp))
}

// =============================================================================
// DB loaders — identical SQL to the legacy resolve_references
// =============================================================================

/// Why a named script may not run in a skill.
#[derive(Debug)]
pub struct ScriptRefusal {
    pub message: String,
}

/// The manifest allowlist: the named script must belong to this skill and
/// not be DISABLED. `Ok(Err(_))` is a refusal of the caller's request (4xx);
/// `Err(_)` is a database failure, which the caller must treat as one
/// (fail closed). Callers check this before any gate admits the call, so a
/// script the skill does not allow never charges the group or records an
/// execution.
pub async fn runnable_script(
    db: &PgPool,
    skill: &AgentSkill,
    script_filename: &str,
) -> Result<Result<AgentSkillScript, ScriptRefusal>, String> {
    let scripts = load_scripts(db, &skill.id).await?;
    let Some(script) = scripts.into_iter().find(|s| s.filename == script_filename) else {
        return Ok(Err(ScriptRefusal {
            message: format!(
                "script '{script_filename}' is not part of skill '{}'",
                skill.name
            ),
        }));
    };
    if script.execution_mode.eq_ignore_ascii_case("disabled") {
        return Ok(Err(ScriptRefusal {
            message: format!("script '{script_filename}' is disabled"),
        }));
    }
    Ok(Ok(script))
}

pub(crate) async fn load_scripts<'e, E: sqlx::PgExecutor<'e>>(
    db: E,
    skill_id: &str,
) -> Result<Vec<AgentSkillScript>, String> {
    sqlx::query_as(
        r#"SELECT id, tenant_id, skill_id, filename, description, script_content,
                  script_hash, language::text AS language,
                  execution_mode::text AS execution_mode,
                  approved_by, approved_at, created_at, updated_at
           FROM agent_skill_scripts WHERE skill_id = $1"#,
    )
    .bind(skill_id)
    .fetch_all(db)
    .await
    .map_err(|e| format!("load scripts: {e}"))
}

pub(crate) async fn load_assets<'e, E: sqlx::PgExecutor<'e>>(
    db: E,
    skill_id: &str,
) -> Result<Vec<AgentSkillAsset>, String> {
    sqlx::query_as(
        r#"SELECT id, tenant_id, skill_id, asset_type::text AS asset_type, filename,
                  description, content, content_hash, mime_type, size_bytes,
                  encoding, created_at, updated_at
           FROM agent_skill_assets WHERE skill_id = $1"#,
    )
    .bind(skill_id)
    .fetch_all(db)
    .await
    .map_err(|e| format!("load assets: {e}"))
}

pub(crate) async fn load_resources<'e, E: sqlx::PgExecutor<'e>>(
    db: E,
    skill_id: &str,
) -> Result<Vec<AgentSkillResource>, String> {
    sqlx::query_as(
        r#"SELECT id, tenant_id, skill_id, resource_type::text AS resource_type,
                  filename, content, content_hash, mime_type, size_bytes,
                  created_at, updated_at
           FROM agent_skill_resources WHERE skill_id = $1"#,
    )
    .bind(skill_id)
    .fetch_all(db)
    .await
    .map_err(|e| format!("load resources: {e}"))
}

// =============================================================================
// The runner instance a token is for
// =============================================================================

/// The runner instance the gateway mints its tokens for: the id the runner
/// draws at every start, learned from its `421 token_wrong_instance` refusal
/// (which names it). Not known at the gateway's start: the first call is
/// refused, names the instance, and is sent again.
#[derive(Debug, Default)]
pub struct RunnerInstanceCache(std::sync::RwLock<Option<String>>);

impl RunnerInstanceCache {
    pub(crate) fn get(&self) -> Option<String> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn set(&self, instance: String) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Some(instance);
    }
}

/// The process's one record of the runner's instance.
fn runner_instance() -> &'static RunnerInstanceCache {
    static INSTANCE: std::sync::OnceLock<RunnerInstanceCache> = std::sync::OnceLock::new();
    INSTANCE.get_or_init(RunnerInstanceCache::default)
}

/// The instance a runner's `421 token_wrong_instance` refusal names: `ri-`
/// and 32 lowercase hex digits, or `None` for any other answer.
fn wrong_instance(status: reqwest::StatusCode, body: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Refusal {
        error: String,
        #[serde(default)]
        instance: String,
    }
    if status != reqwest::StatusCode::MISDIRECTED_REQUEST {
        return None;
    }
    let r: Refusal = serde_json::from_slice(body).ok()?;
    let well_formed = r.instance.len() == 35
        && r.instance.starts_with("ri-")
        && r.instance.as_bytes()[3..]
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    (r.error == "token_wrong_instance" && well_formed).then_some(r.instance)
}

/// One call to the runner, its token minted for the instance `known` holds
/// (`attempt` mints and sends). Refused `421 token_wrong_instance`, which
/// the runner answers before it looks at the request or spends the token,
/// the call is sent once more, minted for the instance the refusal names.
/// A second such refusal (another instance answered again: replicas
/// balanced per request) fails the call; nothing ran.
pub(crate) async fn send_to_instance<F, Fut>(
    known: &RunnerInstanceCache,
    mut attempt: F,
) -> Result<(reqwest::StatusCode, bytes::Bytes), RunnerFailure>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<(reqwest::StatusCode, bytes::Bytes), RunnerFailure>>,
{
    let (status, body) = attempt(known.get().unwrap_or_default()).await?;
    let Some(named) = wrong_instance(status, &body) else {
        return Ok((status, body));
    };
    known.set(named.clone());
    let (status, body) = attempt(named).await?;
    if let Some(again) = wrong_instance(status, &body) {
        known.set(again);
        return Err(RunnerFailure::local(
            "another runner instance answered each time (each execution token is good at \
             one runner instance; is more than one runner replica balanced per request \
             behind BRUTOR_SKILL_RUNNER_URL?); nothing ran",
        ));
    }
    Ok((status, body))
}

/// POST `body` to the runner at `path`, with a token minted for it and the
/// runner instance ([`send_to_instance`]).
async fn post_to_runner(
    config: &RunnerConfig,
    path: &str,
    timeout: Duration,
    binding: TokenBinding<'_>,
) -> Result<(reqwest::StatusCode, bytes::Bytes), RunnerFailure> {
    let client = runner_client()?;
    let url = format!("{}{path}", config.url.trim_end_matches('/'));
    send_to_instance(runner_instance(), |instance| {
        let token = mint_token(
            &config.runner_secret,
            &TokenBinding {
                instance: &instance,
                ..binding
            },
            EXECUTION_TOKEN_TTL_SECS,
        );
        let request = token.map(|token| {
            client
                .post(&url)
                .timeout(timeout)
                .bearer_auth(token)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(binding.body.to_vec())
        });
        async move {
            let resp = request?
                .send()
                .await
                .map_err(|e| format!("runner request: {e}"))?;
            let status = resp.status();
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| format!("read runner response: {e}"))?;
            Ok((status, bytes))
        }
    })
    .await
}

// =============================================================================
// JWT minting
// =============================================================================

#[derive(Debug, Serialize)]
struct Claims<'a> {
    exec: &'a str,
    tnt: &'a str,
    skl: &'a str,
    /// The session workspace key (`run_script` only).
    #[serde(skip_serializing_if = "Option::is_none")]
    ses: Option<&'a str>,
    /// The version's content hash. Signed, so a request body cannot be
    /// swapped for other content without the token.
    sha: &'a str,
    /// SHA-256 (hex) of the exact request body: tenant, skill, session,
    /// arguments and files cannot be rewritten under the token.
    bdy: String,
    /// Who the token is for. An execution token: the runner instance it is
    /// good at (the runner's id of its own process, new at every start): no
    /// other replica, and not the same runner after a restart, takes it, so
    /// a captured token replays nowhere. A scan token: [`SCAN_AUDIENCE`],
    /// which no execution route takes (and no scan route takes an instance).
    /// Absent on an execution token minted before the instance is known: the
    /// runner refuses a token that names no instance `421
    /// token_wrong_instance`, naming itself, while an empty `aud` is no
    /// instance id and only `401 unauthorized`.
    #[serde(skip_serializing_if = "Option::is_none")]
    aud: Option<&'a str>,
    /// A scan token's runner instance (`ins`), held by the runner as an
    /// execution token's `aud` is; absent on an execution token, and on a
    /// scan token minted before the instance is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    ins: Option<&'a str>,
    exp: u64,
}

/// The audience of a scan token (`POST /v1/runner/scan`): the runner's scan
/// route takes only it, and its execution routes never do.
pub const SCAN_AUDIENCE: &str = "brutor-skill-runner/scan";

/// What a token authorises: an execution (its `aud` the runner instance), or
/// a scan (`aud` [`SCAN_AUDIENCE`], the instance in `ins`). Both are signed
/// with the Core Gateway's runner credential
/// (`BRUTOR_SKILL_RUNNER_JWT_SECRET`); the audience keeps them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TokenPurpose {
    Execution,
    Scan,
}

/// What an execution token is bound to: one request, as sent, at one runner
/// instance.
#[derive(Clone, Copy)]
pub(crate) struct TokenBinding<'a> {
    pub(crate) execution_id: &'a str,
    pub(crate) tenant_id: &'a str,
    pub(crate) skill_id: &'a str,
    pub(crate) session_id: Option<&'a str>,
    pub(crate) content_hash: &'a str,
    pub(crate) body: &'a [u8],
    /// The runner instance ([`RunnerInstanceCache`]); empty when none is
    /// known yet, which the runner refuses naming itself.
    pub(crate) instance: &'a str,
    pub(crate) purpose: TokenPurpose,
}

pub(crate) fn mint_token(
    secret: &str,
    binding: &TokenBinding<'_>,
    ttl_secs: u64,
) -> Result<String, String> {
    use sha2::Digest as _;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?
        .as_secs();
    // No instance known yet (empty): the token names none.
    let known_instance = Some(binding.instance).filter(|i| !i.is_empty());
    let claims = Claims {
        exec: binding.execution_id,
        tnt: binding.tenant_id,
        skl: binding.skill_id,
        ses: binding.session_id,
        sha: binding.content_hash,
        bdy: hex::encode(sha2::Sha256::digest(binding.body)),
        aud: match binding.purpose {
            TokenPurpose::Execution => known_instance,
            TokenPurpose::Scan => Some(SCAN_AUDIENCE),
        },
        ins: match binding.purpose {
            TokenPurpose::Execution => None,
            TokenPurpose::Scan => known_instance,
        },
        exp: now + ttl_secs,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| format!("jwt sign: {e}"))
}

// =============================================================================
// Wire types — mirror brutor-skill-runner::types exactly
// =============================================================================

#[derive(Debug, Serialize)]
struct ExecuteRequest {
    skill_id: String,
    skill_name: String,
    skill_version: String,
    skill_description: String,
    execution_id: String,
    tenant_id: String,
    skill_md_content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_params: Option<Value>,
    /// The version's content manifest; the runner checks its SHA-256 against
    /// the token's `sha` and every file against it.
    content_manifest: String,
    scripts: Vec<ScriptInput>,
    assets: Vec<AssetInput>,
    resources: Vec<ResourceInput>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ScriptInput {
    pub(crate) filename: String,
    pub(crate) language: String,
    pub(crate) execution_mode: String,
    pub(crate) script_content: String,
}

/// An asset as stored: its text (`utf-8`) or its bytes in canonical base64
/// (`base64`). The runner hashes the raw bytes against the content manifest
/// (format 2) and writes them to the workspace.
#[derive(Debug, Serialize)]
pub(crate) struct AssetInput {
    pub(crate) filename: String,
    pub(crate) content: String,
    pub(crate) encoding: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct ResourceInput {
    pub(crate) filename: String,
    pub(crate) content: String,
}

// Mirror brutor-skill-runner::types::{RunScriptRequest,RunScriptResponse}.
#[derive(Debug, Serialize)]
struct RunScriptRequest {
    skill_id: String,
    skill_name: String,
    skill_version: String,
    execution_id: String,
    tenant_id: String,
    session_id: String,
    content_manifest: String,
    script: ScriptInput,
    #[serde(skip_serializing_if = "Option::is_none")]
    args: Option<Value>,
    assets: Vec<AssetInput>,
    resources: Vec<ResourceInput>,
}

#[derive(Debug, Deserialize)]
struct RunScriptResponse {
    success: bool,
    output: String,
    stderr: String,
    exit_code: i32,
    #[allow(dead_code)]
    duration_ms: f64,
    error: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    workspace_files: Vec<String>,
    content_hash: String,
    egress: Value,
}

#[derive(Debug, Deserialize)]
struct ExecuteResponse {
    success: bool,
    output: String,
    error: Option<String>,
    script_results: HashMap<String, ScriptResultOut>,
    loaded_assets: HashMap<String, String>,
    loaded_resources: HashMap<String, String>,
    unresolved_refs: Vec<String>,
    #[allow(dead_code)]
    duration_ms: f64,
    content_hash: String,
    egress: Value,
}

#[derive(Debug, Deserialize)]
struct ScriptResultOut {
    success: bool,
    stdout: String,
    stderr: String,
    exit_code: i32,
    duration_ms: f64,
    error: Option<String>,
    language: String,
    execution_mode: String,
}

// =============================================================================
// Response mapping — runner → legacy SkillExecutionOutput
// =============================================================================

fn to_legacy_output(resp: ExecuteResponse) -> SkillExecutionOutput {
    let script_results: HashMap<String, ScriptResult> = resp
        .script_results
        .into_iter()
        .map(|(filename, sr)| {
            (
                filename,
                ScriptResult {
                    success: sr.success,
                    stdout: sr.stdout,
                    stderr: sr.stderr,
                    exit_code: sr.exit_code,
                    duration_ms: sr.duration_ms,
                    error: sr.error,
                    language: if sr.language.is_empty() {
                        None
                    } else {
                        Some(sr.language)
                    },
                    execution_mode: if sr.execution_mode.is_empty() {
                        None
                    } else {
                        Some(sr.execution_mode)
                    },
                },
            )
        })
        .collect();

    SkillExecutionOutput {
        success: resp.success,
        output: resp.output,
        error: resp.error,
        script_results,
        loaded_assets: resp.loaded_assets,
        loaded_resources: resp.loaded_resources,
        unresolved_refs: resp.unresolved_refs,
        content_hash: Some(resp.content_hash),
        refusal: None,
        egress: Some(resp.egress),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
    use serde::Deserialize;

    const SECRET: &str = "unit-test-secret-32-chars-long-zzz";

    #[derive(Debug, Deserialize)]
    struct VerifiedClaims {
        exec: String,
        tnt: String,
        skl: String,
        #[serde(default)]
        ses: Option<String>,
        sha: String,
        bdy: String,
        aud: String,
        exp: u64,
    }

    const INSTANCE: &str = "ri-0123456789abcdef0123456789abcdef";

    fn decode_token(token: &str) -> VerifiedClaims {
        let mut v = Validation::new(Algorithm::HS256);
        v.leeway = 60;
        v.set_required_spec_claims(&["exp"]);
        v.set_audience(&[INSTANCE]);
        decode::<VerifiedClaims>(token, &DecodingKey::from_secret(SECRET.as_bytes()), &v)
            .expect("token should decode and verify under the test secret")
            .claims
    }

    fn binding<'a>(session_id: Option<&'a str>, body: &'a [u8]) -> TokenBinding<'a> {
        TokenBinding {
            execution_id: "exec-abc",
            tenant_id: "tenant-42",
            skill_id: "skill-x",
            session_id,
            content_hash: HASH,
            body,
            instance: INSTANCE,
            purpose: TokenPurpose::Execution,
        }
    }

    /// A scan token is signed with the same runner credential, for the scan
    /// audience, and still for one runner instance (`ins`); an execution
    /// token names no `ins`, and its audience is the instance. Neither
    /// passes for the other at the runner (`skill-runner/src/auth.rs`).
    #[test]
    fn a_scan_token_is_for_the_scan_audience_at_one_runner_instance() {
        #[derive(Deserialize)]
        struct Raw {
            aud: String,
            #[serde(default)]
            ins: Option<String>,
            exec: String,
            sha: String,
        }
        let decode_raw = |tok: &str| {
            let mut v = Validation::new(Algorithm::HS256);
            v.set_required_spec_claims(&["exp"]);
            v.validate_aud = false;
            decode::<Raw>(tok, &DecodingKey::from_secret(SECRET.as_bytes()), &v)
                .unwrap()
                .claims
        };
        let body = br#"{"scan_id":"scan-1"}"#;
        let scan = TokenBinding {
            execution_id: "scan-1",
            purpose: TokenPurpose::Scan,
            ..binding(None, body)
        };
        let claims = decode_raw(&mint_token(SECRET, &scan, EXECUTION_TOKEN_TTL_SECS).unwrap());
        assert_eq!(claims.aud, SCAN_AUDIENCE);
        assert_eq!(claims.ins.as_deref(), Some(INSTANCE));
        assert_eq!(
            (claims.exec.as_str(), claims.sha.as_str()),
            ("scan-1", HASH)
        );
        let exec = decode_raw(&mint_token(SECRET, &binding(None, body), 60).unwrap());
        assert_eq!((exec.aud.as_str(), exec.ins), (INSTANCE, None));
    }

    /// Before the gateway knows the runner's instance (its first call, or the
    /// first after it restarted), the token names no instance at all: no
    /// `aud` on an execution token, no `ins` on a scan token. The runner
    /// answers a token that names none with `421 token_wrong_instance`,
    /// naming itself, and the call is sent again for it
    /// ([`send_to_instance`]); an empty `aud` is not an instance id, which the
    /// runner refuses as plain `401 unauthorized`, so no skill ever ran.
    #[test]
    fn a_token_minted_before_the_instance_is_known_names_no_instance() {
        let decode_value = |tok: &str| {
            let mut v = Validation::new(Algorithm::HS256);
            v.set_required_spec_claims(&["exp"]);
            v.validate_aud = false;
            decode::<serde_json::Value>(tok, &DecodingKey::from_secret(SECRET.as_bytes()), &v)
                .unwrap()
                .claims
        };
        let body = br#"{"x":1}"#;
        let unknown = TokenBinding {
            instance: "",
            ..binding(Some("sess-1"), body)
        };
        let exec = decode_value(&mint_token(SECRET, &unknown, 60).unwrap());
        assert!(exec.get("aud").is_none(), "{exec}");
        assert!(exec.get("ins").is_none(), "{exec}");

        let scan = TokenBinding {
            purpose: TokenPurpose::Scan,
            ..unknown
        };
        let scan = decode_value(&mint_token(SECRET, &scan, 60).unwrap());
        assert_eq!(scan["aud"], SCAN_AUDIENCE);
        assert!(scan.get("ins").is_none(), "{scan}");
    }

    #[test]
    fn the_token_binds_tenant_skill_session_and_the_exact_body() {
        let body = br#"{"execution_id":"exec-abc"}"#;
        let tok = mint_token(
            SECRET,
            &binding(Some("ws-1"), body),
            EXECUTION_TOKEN_TTL_SECS,
        )
        .expect("mint_token should not fail under valid inputs");
        let claims = decode_token(&tok);
        assert_eq!(claims.exec, "exec-abc");
        assert_eq!(claims.tnt, "tenant-42");
        assert_eq!(claims.skl, "skill-x");
        assert_eq!(claims.ses.as_deref(), Some("ws-1"));
        assert_eq!(
            claims.sha, HASH,
            "the content hash is signed into the token"
        );
        use sha2::Digest as _;
        assert_eq!(claims.bdy, hex::encode(sha2::Sha256::digest(body)));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            claims.exp >= now + 55 && claims.exp <= now + 65,
            "exp should be roughly now + 60 (the runner refuses more than 120); got exp={} now={}",
            claims.exp,
            now
        );
        // An execute token names no session.
        let tok = mint_token(SECRET, &binding(None, body), 60).unwrap();
        assert_eq!(decode_token(&tok).ses, None);
        // Every token is for one runner instance.
        assert_eq!(decode_token(&tok).aud, INSTANCE);
    }

    /// The runner refuses a token minted for another instance (another
    /// replica, or itself before a restart) with `421 token_wrong_instance`
    /// and its own id; only that answer, with a well-formed id, is read as
    /// one.
    #[test]
    fn only_the_runners_wrong_instance_refusal_names_an_instance() {
        let named = br#"{"error":"token_wrong_instance","message":"m","instance":"ri-0123456789abcdef0123456789abcdef"}"#;
        assert_eq!(
            wrong_instance(reqwest::StatusCode::MISDIRECTED_REQUEST, named).as_deref(),
            Some(INSTANCE)
        );
        for (status, body) in [
            (reqwest::StatusCode::UNAUTHORIZED, &named[..]),
            (
                reqwest::StatusCode::MISDIRECTED_REQUEST,
                br#"{"error":"token_replayed","instance":"ri-0123456789abcdef0123456789abcdef"}"#,
            ),
            (
                reqwest::StatusCode::MISDIRECTED_REQUEST,
                br#"{"error":"token_wrong_instance","instance":"ri-NOT-HEX"}"#,
            ),
            (
                reqwest::StatusCode::MISDIRECTED_REQUEST,
                br#"{"error":"token_wrong_instance","instance":"ri-0123456789abcdef0123456789abcdef0"}"#,
            ),
            (reqwest::StatusCode::MISDIRECTED_REQUEST, b"not json"),
        ] {
            assert_eq!(wrong_instance(status, body), None, "{status} {body:?}");
        }
    }

    fn answer(
        status: u16,
        body: &str,
    ) -> Result<(reqwest::StatusCode, bytes::Bytes), RunnerFailure> {
        Ok((
            reqwest::StatusCode::from_u16(status).unwrap(),
            bytes::Bytes::from(body.to_string()),
        ))
    }

    fn refusal_naming(instance: &str) -> String {
        format!(r#"{{"error":"token_wrong_instance","message":"m","instance":"{instance}"}}"#)
    }

    /// The first call (or the first after the runner restarted) mints for
    /// the instance the gateway knows, learns the right one from the 421,
    /// and sends once more for it; the next call mints for it at once. A
    /// runner that names another instance again is a failure, never a loop.
    #[tokio::test]
    async fn the_gateway_mints_for_the_instance_the_runner_names_and_retries_once() {
        let known = RunnerInstanceCache::default();
        let other = "ri-ffffffffffffffffffffffffffffffff";
        let seen = std::sync::Mutex::new(Vec::new());
        let (status, body) = send_to_instance(&known, |instance| {
            seen.lock().unwrap().push(instance.clone());
            let refuse = instance != INSTANCE;
            async move {
                if refuse {
                    answer(421, &refusal_naming(INSTANCE))
                } else {
                    answer(200, "{}")
                }
            }
        })
        .await
        .unwrap();
        assert_eq!((status.as_u16(), &body[..]), (200, &b"{}"[..]));
        assert_eq!(
            *seen.lock().unwrap(),
            vec![String::new(), INSTANCE.to_string()]
        );
        assert_eq!(known.get().as_deref(), Some(INSTANCE));

        // Known now: one call.
        seen.lock().unwrap().clear();
        send_to_instance(&known, |instance| {
            seen.lock().unwrap().push(instance.clone());
            async move { answer(200, "{}") }
        })
        .await
        .unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![INSTANCE.to_string()]);

        // Another instance each time (requests balanced over replicas per
        // request): refused after the one retry, never sent a third time.
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let err = send_to_instance(&known, |instance| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let next = if instance == INSTANCE {
                other
            } else {
                INSTANCE
            };
            async move { answer(421, &refusal_naming(next)) }
        })
        .await
        .unwrap_err();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(
            err.message.contains("another runner instance"),
            "{}",
            err.message
        );

        // Any other answer is returned as it is, without a retry.
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let (status, _) = send_to_instance(&known, |_| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move { answer(401, r#"{"error":"token_replayed"}"#) }
        })
        .await
        .unwrap();
        assert_eq!(
            (
                status.as_u16(),
                calls.load(std::sync::atomic::Ordering::SeqCst)
            ),
            (401, 1)
        );
    }

    #[test]
    fn mint_token_signature_is_secret_specific() {
        let tok = mint_token(SECRET, &binding(None, b"{}"), 60).unwrap();
        // Verify the token DOES NOT validate under a different secret —
        // confirms HS256 with the right key, not unsigned alg.
        let mut v = Validation::new(Algorithm::HS256);
        v.leeway = 60;
        let result = decode::<VerifiedClaims>(
            &tok,
            &DecodingKey::from_secret(b"different-secret-not-the-right-one"),
            &v,
        );
        assert!(
            result.is_err(),
            "token should not verify under a wrong secret"
        );
    }

    /// A principal of the tenant who knows (or chooses) a victim's
    /// correlation id does not get the victim's workspace.
    #[test]
    fn the_workspace_is_the_callers_own_whatever_correlation_id_it_sends() {
        let key = |tenant: &str, principal: Option<&str>, corr: &str| {
            session_workspace_key(SECRET, tenant, principal, corr)
        };
        let victim = key("t-1", Some("agent=a-1"), "corr-1");
        assert_eq!(victim, key("t-1", Some("agent=a-1"), "corr-1"), "stable");
        assert_ne!(victim, key("t-1", Some("agent=a-2"), "corr-1"), "principal");
        assert_ne!(victim, key("t-2", Some("agent=a-1"), "corr-1"), "tenant");
        assert_ne!(victim, key("t-1", Some("agent=a-1"), "corr-2"), "session");
        // Length-prefixed: shifting bytes between fields is another key.
        assert_ne!(key("t-1", Some("ab"), "c"), key("t-1", Some("a"), "bc"));
        // Keyed: without the secret it cannot be computed.
        assert_ne!(
            victim,
            session_workspace_key(
                "another-secret-32-characters-long!",
                "t-1",
                Some("agent=a-1"),
                "corr-1"
            )
        );
        assert!(!victim.contains("corr-1"));
        // A caller without an established identity shares with no one.
        assert_ne!(key("t-1", None, "corr-1"), key("t-1", None, "corr-1"));
    }

    #[test]
    fn the_workspace_principal_is_what_the_credential_established() {
        use crate::models::auth::{AuthType, make_auth_context};
        let mut auth = make_auth_context(AuthType::Anonymous, "t-1");
        assert_eq!(workspace_principal(&auth), None);
        auth.api_key_id = Some("k-1".into());
        assert_eq!(workspace_principal(&auth).as_deref(), Some("key=k-1"));
        auth.actor_agent_id = Some("a-1".into());
        assert_eq!(
            workspace_principal(&auth).as_deref(),
            Some("agent=a-1\nkey=k-1")
        );
        let mut human = make_auth_context(AuthType::Anonymous, "t-1");
        human.credential_ref = Some("session:portal:u-1".into());
        assert_eq!(
            workspace_principal(&human).as_deref(),
            Some("credential=session:portal:u-1")
        );
    }

    const HASH: &str = "94de4173bcf7720b9518edf2c76e5b4b0fbe3e81db31feb81800913c69925545";

    #[test]
    fn every_runner_refusal_is_kept_with_its_code_and_nothing_else_is() {
        for code in RUNNER_REFUSALS {
            let body = serde_json::json!({"error": code, "message": "m", "line": 3});
            let failure = runner_http_failure(
                reqwest::StatusCode::UNPROCESSABLE_ENTITY,
                body.to_string().as_bytes(),
            );
            assert_eq!(failure.refusal.as_deref(), Some(code));
            assert_eq!(failure.message, "m");
        }
        // An auth failure, another code, a body that is not the envelope:
        // a runner failure, not a content refusal.
        for body in [
            r#"{"error":"unauthorized","message":"bad token"}"#,
            r#"{"error":"content_hash_mismatch_but_not","message":"x"}"#,
            "<html>bad gateway</html>",
        ] {
            let failure = runner_http_failure(reqwest::StatusCode::BAD_GATEWAY, body.as_bytes());
            assert!(failure.refusal.is_none(), "{body}");
            assert!(failure.message.contains("HTTP 502"), "{}", failure.message);
        }
    }

    #[test]
    fn a_runner_that_answers_for_another_hash_is_not_believed() {
        assert!(verified_hash(HASH, HASH).is_ok());
        assert!(verified_hash(&"0".repeat(64), HASH).is_err());
        assert!(verified_hash("", HASH).is_err());
    }

    #[test]
    fn the_wire_requests_carry_the_manifest() {
        let req = RunScriptRequest {
            skill_id: "s".into(),
            skill_name: "n".into(),
            skill_version: "1".into(),
            execution_id: "e".into(),
            tenant_id: "t".into(),
            session_id: "c".into(),
            content_manifest: "brutor-skill-manifest 2\n".into(),
            script: ScriptInput {
                filename: "scripts/run.py".into(),
                language: "PYTHON".into(),
                execution_mode: "SANDBOX".into(),
                script_content: "print(1)".into(),
            },
            args: None,
            assets: vec![AssetInput {
                filename: "assets/logo.png".into(),
                content: "iVBORw0KGgo=".into(),
                encoding: "base64".into(),
            }],
            resources: vec![],
        };
        let v = serde_json::to_value(&req).unwrap();
        assert_eq!(v["content_manifest"], "brutor-skill-manifest 2\n");
        // The runner hashes an asset's raw bytes: it is told how to decode it.
        assert_eq!(
            v["assets"][0],
            serde_json::json!({"filename": "assets/logo.png", "content": "iVBORw0KGgo=", "encoding": "base64"})
        );
    }

    #[test]
    fn to_legacy_output_maps_script_result_fields() {
        let mut script_results = HashMap::new();
        script_results.insert(
            "echo.py".to_string(),
            ScriptResultOut {
                success: true,
                stdout: "hi\n".into(),
                stderr: String::new(),
                exit_code: 0,
                duration_ms: 12.5,
                error: None,
                language: "PYTHON".into(),
                execution_mode: "SANDBOX".into(),
            },
        );
        let resp = ExecuteResponse {
            success: true,
            output: "hi".into(),
            error: None,
            script_results,
            loaded_assets: HashMap::new(),
            loaded_resources: HashMap::new(),
            unresolved_refs: vec![],
            duration_ms: 18.0,
            content_hash: "ab".repeat(32),
            egress: serde_json::json!({"allowed": [], "denied": []}),
        };
        let legacy = to_legacy_output(resp);
        assert!(legacy.success);
        assert_eq!(legacy.output, "hi");
        let sr = legacy.script_results.get("echo.py").unwrap();
        assert!(sr.success);
        assert_eq!(
            legacy.content_hash.as_deref(),
            Some("ab".repeat(32).as_str())
        );
        assert!(legacy.refusal.is_none());
        assert_eq!(sr.exit_code, 0);
        assert_eq!(sr.duration_ms, 12.5);
        assert_eq!(sr.language.as_deref(), Some("PYTHON"));
        assert_eq!(sr.execution_mode.as_deref(), Some("SANDBOX"));
    }

    #[test]
    fn to_legacy_output_treats_empty_language_as_none() {
        let mut script_results = HashMap::new();
        script_results.insert(
            "x.sh".to_string(),
            ScriptResultOut {
                success: false,
                stdout: String::new(),
                stderr: "boom".into(),
                exit_code: 1,
                duration_ms: 0.0,
                error: Some("nope".into()),
                language: String::new(),
                execution_mode: String::new(),
            },
        );
        let resp = ExecuteResponse {
            success: false,
            output: String::new(),
            error: Some("script failure".into()),
            script_results,
            loaded_assets: HashMap::new(),
            loaded_resources: HashMap::new(),
            unresolved_refs: vec![],
            duration_ms: 0.0,
            content_hash: "ab".repeat(32),
            egress: serde_json::json!({"allowed": [], "denied": []}),
        };
        let legacy = to_legacy_output(resp);
        let sr = legacy.script_results.get("x.sh").unwrap();
        // Empty strings on the wire become None on the legacy struct,
        // matching how the in-proxy executor reports unknown values.
        assert!(sr.language.is_none(), "empty language → None");
        assert!(sr.execution_mode.is_none(), "empty execution_mode → None");
        assert_eq!(sr.error.as_deref(), Some("nope"));
    }

    #[test]
    fn runner_config_defaults_when_env_unset() {
        let env = Env::from_pairs(&env_vars::REGISTRY, [] as [(&str, &str); 0]).unwrap();
        let cfg = RunnerConfig::from_env(&env).unwrap();
        assert_eq!(cfg.url, "http://skill-runner:8210");
        assert_eq!(cfg.runner_secret, "");
        // The runner's own defaults.
        assert_eq!(
            (cfg.sandbox_timeout_secs, cfg.trusted_timeout_secs),
            (30, 120)
        );
    }

    /// The gateway waits as long as the runner may run, plus a margin, instead of a fixed 180 s that cut off any trusted run the
    /// runner allowed more than about 175 s.
    #[test]
    fn the_call_timeout_follows_the_runners_configured_limits() {
        let env = Env::from_pairs(
            &env_vars::REGISTRY,
            [
                ("BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS", "45"),
                ("BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS", "300"),
            ],
        )
        .unwrap();
        let cfg = RunnerConfig::from_env(&env).unwrap();
        let margin = RUNNER_TIMEOUT_MARGIN_SECS;
        assert!(margin > 0 && margin <= 30, "a small margin");
        let secs = |modes: &[&str]| cfg.call_timeout(modes.iter().copied()).as_secs();
        assert_eq!(secs(&["TRUSTED"]), 300 + margin);
        assert!(secs(&["TRUSTED"]) > 180, "longer than the old fixed 180 s");
        assert_eq!(secs(&["SANDBOX"]), 45 + margin);
        assert_eq!(secs(&["sandbox", "TRUSTED"]), 345 + margin);
        // Anything the runner does not run as SANDBOX gets the longer limit.
        assert_eq!(secs(&["UNKNOWN"]), 300 + margin);
        assert_eq!(secs(&[]), margin);

        let defaults = Env::from_pairs(&env_vars::REGISTRY, [] as [(&str, &str); 0]).unwrap();
        let cfg = RunnerConfig::from_env(&defaults).unwrap();
        assert_eq!(
            cfg.call_timeout(["TRUSTED"]).as_secs(),
            120 + RUNNER_TIMEOUT_MARGIN_SECS
        );
    }

    #[test]
    fn the_runner_is_configured_by_the_new_names_and_its_secret_is_not_printed() {
        let env = Env::from_pairs(
            &env_vars::REGISTRY,
            [
                ("BRUTOR_SKILL_RUNNER_URL", "http://runner.test:9"),
                (
                    "BRUTOR_SKILL_RUNNER_JWT_SECRET",
                    "value-that-must-never-be-printed",
                ),
            ],
        )
        .unwrap();
        let cfg = RunnerConfig::from_env(&env).unwrap();
        assert_eq!(cfg.url, "http://runner.test:9");
        assert_eq!(cfg.runner_secret, "value-that-must-never-be-printed");
        assert!(!format!("{cfg:?}").contains("never-be-printed"));

        for name in [
            "BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS",
            "BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS",
        ] {
            let env = Env::from_pairs(&env_vars::REGISTRY, [(name, "0")]).unwrap();
            let refusal = check(&env).unwrap_err().to_string();
            assert!(
                refusal.contains(&format!("{name} is not valid")),
                "{refusal}"
            );
        }
    }
}
