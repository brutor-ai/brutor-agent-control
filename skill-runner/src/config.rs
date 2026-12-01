// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Configuration, read from the environment through the registry
//! (`src/env_vars.rs`).
//!
//! Deliberately small surface. The runner has **no** Postgres,
//! Redis, or upstream-API config — if a future change starts adding
//! those, it's a strong signal something is creeping back across
//! the trust boundary that exists for a reason.

use std::net::SocketAddr;
use std::path::PathBuf;

use crate::egress::OperatorNetworks;
use crate::env_registry::Env;
use crate::env_vars;
use crate::executor::TrustedEnv;
use crate::quota::{WorkspaceLimits, workspace_mount_bytes};
use crate::sandbox::{Backend, ScriptLimits};

/// Clock-skew tolerance, in seconds, on an execution token's expiry. The Core
/// Gateway mints five-minute tokens, so 30 s of skew needs no tuning.
pub const JWT_LEEWAY_SECS: u64 = 30;

/// The largest skill, in bytes of its files uncompressed: the Control Plane's
/// `SKILL_MAX_BYTES` (`app/constants/agent_skill.py`), which it checks at
/// upload, as Anthropic's Agent Skills do (30 MB per skill).
pub const SKILL_MAX_BYTES: usize = 30_000_000;

/// What a request carries besides the files: the JSON around them (field
/// names, file names, the script's arguments, the quoting of text files).
pub const REQUEST_FRAMING_BYTES: usize = 1_048_576;

/// Largest request body the runner accepts, in bytes; a larger one gets 413.
///
/// Derived from the largest skill: the Core Gateway sends a skill's SKILL.md,
/// scripts, assets and resources in one JSON request, a binary file
/// base64-encoded (4 bytes for every 3, rounded up), so the largest skill
/// arrives as at most `SKILL_MAX_BYTES` × 4/3 plus the framing:
/// 30,000,000 × 4/3 = 40,000,000, + 1,048,576 = 41,048,576 bytes (about
/// 41 MB). The Core Gateway (`src/services/skill_limits.rs`) writes the same
/// three definitions and refuses to send a larger request;
/// `tests/request_limit.rs` holds the two together.
pub const MAX_REQUEST_BYTES: usize = SKILL_MAX_BYTES.div_ceil(3) * 4 + REQUEST_FRAMING_BYTES;

/// Age, in seconds, after which a session workspace is removed.
pub const WORKSPACE_TTL_SECS: u64 = 3600;

#[derive(Debug, Clone)]
pub struct Config {
    /// The address the axum server binds. Default `0.0.0.0:8210`
    /// — picked to NOT collide with the kb-connector-sync service
    /// on `:8200` in the trial bundle.
    pub listen_addr: SocketAddr,

    /// HS256 secret used to verify JWTs minted by the proxy. MUST
    /// match `BRUTOR_SKILL_RUNNER_JWT_SECRET` on the Core Gateway side.
    /// Loaded at startup; the runner refuses to start if absent.
    pub jwt_secret: String,

    /// Optional override of the sandbox subprocess timeout. Default
    /// is 30s. Set higher for noisy demos.
    pub sandbox_timeout_secs: u64,

    /// Optional override of the trusted subprocess timeout. Default
    /// 120s.
    pub trusted_timeout_secs: u64,

    /// Root directory under which per-session skill workspaces
    /// live (`<root>/<tenant>/<session>`). L3 `skills__run_script` runs in a
    /// session-scoped workspace so a workflow's script runs can pass files to
    /// each other. Default `<temp_dir>/brutor-skill-workspaces`.
    pub workspace_root: PathBuf,

    /// What a TRUSTED script is handed from the runner's environment: the
    /// variables named in `BRUTOR_SKILL_RUNNER_TRUSTED_ENV_ALLOWLIST` (by
    /// default the OTLP endpoint, the OTel service name, `LC_ALL` and `TZ`)
    /// that are set.
    pub trusted_env: TrustedEnv,

    /// How scripts are confined (`BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND`).
    pub sandbox_backend: Backend,

    /// The private networks and names skills may reach
    /// (`BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS`): none by default.
    pub egress_private_networks: OperatorNetworks,

    /// Each script's memory, processes, file size and open files (its CPU
    /// time follows its wall-clock limit).
    pub script_limits: ScriptLimits,

    /// What a run, a tenant, and all tenants together may hold in the
    /// workspaces at once (`quota.rs`).
    pub workspace_limits: WorkspaceLimits,

    /// Requests run at once, in all and for one tenant.
    pub max_concurrent_runs: usize,
    pub max_concurrent_runs_per_tenant: usize,

    /// The container's process limit, as the operator declares it
    /// (`BRUTOR_SKILL_RUNNER_PIDS_LIMIT`); required under gVisor.
    pub pids_limit: Option<u64>,
}

/// Host processes and threads a runner under gVisor holds with no run
/// (gVisor's sentry and gofer, the runner's threads). Measured with runsc
/// 20261102.0 (systrap): about 45.
pub const GVISOR_HOST_PIDS_BASE: u64 = 45;

/// Host processes each process of a gVisor sandbox costs (its systrap stub
/// and the sentry thread that runs it). Measured: a run holding 64 processes
/// costs the host about 130.
pub const GVISOR_HOST_PIDS_PER_PROCESS: u64 = 2;

/// Host processes a gVisor sandbox costs beyond its processes.
pub const GVISOR_HOST_PIDS_PER_RUN: u64 = 2;

/// The container's process limit a runner under gVisor needs: every run at
/// once (the self-test is one of them, `Admission::self_test_slot`) at its
/// process limit. gVisor stops when the host refuses it a process, which
/// would end every tenant's runs, so the runner does not start below it.
pub fn gvisor_host_pids_needed(max_concurrent_runs: usize, processes_per_run: u64) -> u64 {
    GVISOR_HOST_PIDS_BASE
        + max_concurrent_runs as u64
            * (GVISOR_HOST_PIDS_PER_PROCESS * processes_per_run + GVISOR_HOST_PIDS_PER_RUN)
}

const MIB: u64 = 1024 * 1024;

/// `var`'s number, refused below `min`.
fn at_least(env: &Env, var: &'static crate::env_registry::EnvVar, min: u64) -> anyhow::Result<u64> {
    let n: u64 = env.number(var)?;
    if n < min {
        anyhow::bail!("{} must be at least {min}", var.name);
    }
    Ok(n)
}

/// `BRUTOR_SKILL_RUNNER_WORKSPACE_ROOT`, by default
/// `<temp_dir>/brutor-skill-workspaces`.
fn workspace_root(env: &Env) -> PathBuf {
    env.path(&env_vars::BRUTOR_SKILL_RUNNER_WORKSPACE_ROOT)
        .unwrap_or_else(|| {
            env.temp_dir(&env_vars::TMPDIR)
                .join("brutor-skill-workspaces")
        })
}

/// The global workspace limit in MiB: the operator's, at most the workspace
/// file system's `mount_bytes`, or three quarters of it; the run's and the
/// tenant's limits must fit in it.
fn global_workspace_mb(
    env: &Env,
    mount_bytes: u64,
    run_mb: u64,
    tenant_mb: u64,
) -> anyhow::Result<u64> {
    let var = &env_vars::BRUTOR_SKILL_RUNNER_GLOBAL_WORKSPACE_MB;
    let mount_mb = mount_bytes / MIB;
    let (global_mb, whence) = if env.is_set(var) {
        let n = at_least(env, var, 1)?;
        if n > mount_mb {
            anyhow::bail!(
                "{} must not be more than the workspace file system's {mount_mb} MiB \
                 (the runner's /tmp, or the file system of {})",
                var.name,
                env_vars::BRUTOR_SKILL_RUNNER_WORKSPACE_ROOT.name
            );
        }
        (n, String::new())
    } else {
        (
            WorkspaceLimits::default_global_bytes(mount_bytes) / MIB,
            format!(
                " ({} unset: 3/4 of the workspace file system's {mount_mb} MiB)",
                var.name
            ),
        )
    };
    for (limit, mb) in [
        (&env_vars::BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB, run_mb),
        (
            &env_vars::BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB,
            tenant_mb,
        ),
    ] {
        if mb > global_mb {
            anyhow::bail!(
                "{} must not be more than the global workspace limit of {global_mb} MiB{whence}",
                limit.name
            );
        }
    }
    Ok(global_mb)
}

impl Config {
    /// Build from the environment. Returns Err for missing /
    /// malformed values — the binary fails to start, which is the
    /// behaviour we want (silent fallback to defaults on secrets
    /// would be a security smell).
    ///
    /// The global workspace limit defaults to three quarters of the file
    /// system the workspace root is on, read here (at start).
    pub fn from_env(env: &Env) -> anyhow::Result<Self> {
        let root = workspace_root(env);
        let mount = workspace_mount_bytes(&root).map_err(|e| {
            anyhow::anyhow!(
                "the size of the workspace file system ({}) cannot be read: {e}",
                root.display()
            )
        })?;
        Self::from_env_on_mount(env, mount)
    }

    /// [`Config::from_env`] on a workspace file system of `mount_bytes`.
    pub fn from_env_on_mount(env: &Env, mount_bytes: u64) -> anyhow::Result<Self> {
        let listen_addr: SocketAddr = env.number(&env_vars::BRUTOR_SKILL_RUNNER_LISTEN_ADDR)?;

        let jwt_secret = env.required_string(&env_vars::BRUTOR_SKILL_RUNNER_JWT_SECRET)?;
        if jwt_secret.len() < 32 {
            anyhow::bail!(
                "{} must be at least 32 characters; generate with `openssl rand -hex 32`",
                env_vars::BRUTOR_SKILL_RUNNER_JWT_SECRET.name
            );
        }

        let workspace_root = workspace_root(env);

        let backend_var = &env_vars::BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND;
        let sandbox_backend = env
            .string(backend_var)
            .as_deref()
            .and_then(Backend::parse)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "{} must be one of: {}",
                    backend_var.name,
                    Backend::ACCEPTED.join(", ")
                )
            })?;

        let trusted_env =
            env.forwarded_by_name(&env.list(&env_vars::BRUTOR_SKILL_RUNNER_TRUSTED_ENV_ALLOWLIST));

        let networks_var = &env_vars::BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS;
        let egress_private_networks = OperatorNetworks::parse(&env.list(networks_var))
            .map_err(|e| anyhow::anyhow!("{}: {e}", networks_var.name))?;

        let script_limits = ScriptLimits {
            cpu_secs: 0,
            memory_bytes: at_least(env, &env_vars::BRUTOR_SKILL_RUNNER_SCRIPT_MEMORY_MB, 16)? * MIB,
            processes: at_least(env, &env_vars::BRUTOR_SKILL_RUNNER_SCRIPT_MAX_PROCESSES, 4)?,
            file_bytes: at_least(env, &env_vars::BRUTOR_SKILL_RUNNER_SCRIPT_MAX_FILE_MB, 1)? * MIB,
            open_files: ScriptLimits::OPEN_FILES,
        };
        let run_var = &env_vars::BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB;
        let run_mb = at_least(env, run_var, *WorkspaceLimits::RUN_MB.start())?;
        if run_mb > *WorkspaceLimits::RUN_MB.end() {
            anyhow::bail!(
                "{} must be at most {}",
                run_var.name,
                WorkspaceLimits::RUN_MB.end()
            );
        }
        let tenant_var = &env_vars::BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB;
        let tenant_mb: u64 = env.number(tenant_var)?;
        if tenant_mb < run_mb {
            anyhow::bail!("{} must not be less than {}", tenant_var.name, run_var.name);
        }
        if tenant_mb > WorkspaceLimits::TENANT_MB_MAX {
            anyhow::bail!(
                "{} must be at most {}",
                tenant_var.name,
                WorkspaceLimits::TENANT_MB_MAX
            );
        }
        let workspace_limits = WorkspaceLimits {
            run_bytes: run_mb * MIB,
            tenant_bytes: tenant_mb * MIB,
            global_bytes: global_workspace_mb(env, mount_bytes, run_mb, tenant_mb)? * MIB,
        };
        let max_concurrent_runs =
            at_least(env, &env_vars::BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS, 1)? as usize;
        let per_tenant_var = &env_vars::BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS_PER_TENANT;
        let max_concurrent_runs_per_tenant = at_least(env, per_tenant_var, 1)? as usize;
        if max_concurrent_runs_per_tenant > max_concurrent_runs {
            anyhow::bail!(
                "{} must not exceed {}",
                per_tenant_var.name,
                env_vars::BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS.name
            );
        }
        let pids_var = &env_vars::BRUTOR_SKILL_RUNNER_PIDS_LIMIT;
        let pids_limit: Option<u64> = env.parse(pids_var)?;
        if sandbox_backend == Backend::Gvisor {
            let needed = gvisor_host_pids_needed(max_concurrent_runs, script_limits.processes);
            let why = format!(
                "under gVisor every process of a sandbox costs the host about {GVISOR_HOST_PIDS_PER_PROCESS} \
                 of its own and gVisor stops when the host refuses it one: {needed} = \
                 {GVISOR_HOST_PIDS_BASE} + {} ({}) x ({GVISOR_HOST_PIDS_PER_PROCESS} x {} ({}) + \
                 {GVISOR_HOST_PIDS_PER_RUN})",
                env_vars::BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS.name,
                max_concurrent_runs,
                env_vars::BRUTOR_SKILL_RUNNER_SCRIPT_MAX_PROCESSES.name,
                script_limits.processes,
            );
            match pids_limit {
                None => anyhow::bail!(
                    "{} is required with the gvisor backend: set it to the container's process \
                     limit (Compose deploy.resources.limits.pids, Kubernetes podPidsLimit), at \
                     least {needed}; {why}",
                    pids_var.name
                ),
                Some(limit) if limit < needed => anyhow::bail!(
                    "{} is {limit}, below the {needed} the runs at once need under gVisor: raise \
                     the container's process limit and it, or lower {}; {why}",
                    pids_var.name,
                    env_vars::BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS.name
                ),
                Some(_) => {}
            }
        }

        Ok(Self {
            listen_addr,
            jwt_secret,
            sandbox_timeout_secs: env
                .number(&env_vars::BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS)?,
            trusted_timeout_secs: env
                .number(&env_vars::BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS)?,
            workspace_root,
            trusted_env: TrustedEnv::new(trusted_env),
            sandbox_backend,
            egress_private_networks,
            script_limits,
            workspace_limits,
            max_concurrent_runs,
            max_concurrent_runs_per_tenant,
            pids_limit,
        })
    }
}
