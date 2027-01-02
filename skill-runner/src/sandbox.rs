// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The sandbox every skill script runs in.
//!
//! The runner starts each script through itself: `brutor-skill-runner
//! --sandbox-init <spec>`, a fresh single-threaded process (`init`) that
//!
//! 1. enters new user, mount, PID, IPC, UTS and network namespaces
//!    (`unshare`), maps its own user and group to the same ids inside, and
//!    brings up loopback;
//! 2. binds the egress proxy's listening socket at `127.0.0.1:3128` in the
//!    new network namespace and hands it to the runner over a socket pair
//!    (fd 3); the runner serves the proxy from its own network, so the
//!    network namespace's only way out is the proxy (no route, no other
//!    interface);
//! 3. builds the sandbox's private root (`rootfs`) in its new mount
//!    namespace: the interpreter and library paths read-only, a minimal
//!    /dev, the run's code read-only and its data directory, TMPDIR and HOME
//!    read-write without execute; nothing else of the runner's file system
//!    exists in it (no other run, no other tenant, not the runner's files,
//!    not /proc), and the old root is detached;
//! 4. forks the namespace's PID 1, a reaper whose end ends every process the
//!    script started, which forks the script's process;
//! 5. in that process: core dumps off, every capability dropped (bounding,
//!    ambient, effective, permitted, inheritable), `no_new_privs`, a Landlock
//!    ruleset where the kernel has Landlock (`native`; any ABI: the same
//!    paths as the private root, TCP connect only to the proxy's port and no
//!    TCP bind where the kernel supports network rules, abstract sockets and
//!    signals scoped where it supports scoping), then a seccomp allow-list,
//!    then `execve` of the interpreter.
//!
//! No setting turns any of this off. The startup self-test (`selftest`)
//! runs a sandbox that, instead of a script, tries what a hostile script
//! would and reports each attempt; executions are refused while any check
//! fails.
//!
//! Two backends ([`Backend`], `BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND`):
//!
//! * `native` (the default): the layers above on the host's kernel.
//! * `gvisor` (Enterprise): the runner's container runs under gVisor
//!   (`runsc`), whose application kernel answers every system call of the
//!   runner and of its scripts, so a kernel bug the script reaches is
//!   gVisor's, not the host's. gVisor has no Landlock; the private root
//!   confines the file system, as on `native`. Every other layer is the
//!   same. The self-test also checks that the runner really runs under
//!   gVisor, and has no `landlock` check.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::egress::{self, EgressLog, Policy, ProtectedAddresses};

/// The first argument that starts the binary as a sandbox's init.
pub const INIT_FLAG: &str = "--sandbox-init";

/// The file the self-test puts in its read-only code directory, which the
/// probes must fail to overwrite.
pub const SELF_TEST_CODE_FILE: &str = "probe-code.py";

/// Exit status of a sandbox whose set-up failed (the message is on fd 3 and
/// stderr). Distinct from a script's own exits only by convention; the
/// runner learns of a set-up failure from the control socket.
pub const SETUP_FAILED: i32 = 125;

/// Exit status of a sandbox whose script started more tasks (processes and
/// threads) than its process limit, under the `gvisor` backend: the
/// sandbox's PID 1 ([`PROCESS_LIMIT_MARK`] on stderr) ended the run.
pub const PROCESS_LIMIT_EXCEEDED: i32 = 123;

/// What the sandbox's PID 1 writes to stderr when it ends a run at its
/// process limit.
pub const PROCESS_LIMIT_MARK: &str = "sandbox: the script started more than its process limit";

/// How scripts are confined (`BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    /// Namespaces, the private root, seccomp and (where the kernel has it)
    /// Landlock on the host's kernel.
    Native,
    /// The same inside gVisor (`runsc`), which has no Landlock (Enterprise).
    Gvisor,
}

impl Backend {
    /// The values `BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND` accepts.
    pub const ACCEPTED: [&str; 2] = ["native", "gvisor"];

    pub const fn as_str(self) -> &'static str {
        match self {
            Backend::Native => "native",
            Backend::Gvisor => "gvisor",
        }
    }

    /// `native` or `gvisor`, exactly (lower case).
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "native" => Some(Backend::Native),
            "gvisor" => Some(Backend::Gvisor),
            _ => None,
        }
    }

    /// The self-test's checks of this backend, in the order they are
    /// reported. Each one must pass before anything runs.
    pub const fn checks(self) -> &'static [&'static str] {
        match self {
            Backend::Native => &NATIVE_CHECKS,
            Backend::Gvisor => &GVISOR_CHECKS,
        }
    }
}

/// The checks of the `native` backend. `landlock` passes without Landlock
/// (it is an additional layer, and says so); `private_root` proves the file
/// system's confinement either way.
pub const NATIVE_CHECKS: [&str; 14] = [
    "network_namespace",
    "egress_blocked",
    "metadata_blocked",
    "core_unreachable",
    "raw_socket_denied",
    "filesystem_confined",
    "private_root",
    "ptrace_denied",
    "no_new_privs",
    "seccomp",
    "landlock",
    "resource_limits",
    "process_limit",
    "egress_proxy",
];

/// The checks of the `gvisor` backend: the native ones, with
/// `gvisor_runtime` (the runner runs under gVisor) in place of `landlock`.
pub const GVISOR_CHECKS: [&str; 14] = [
    "gvisor_runtime",
    "network_namespace",
    "egress_blocked",
    "metadata_blocked",
    "core_unreachable",
    "raw_socket_denied",
    "filesystem_confined",
    "private_root",
    "ptrace_denied",
    "no_new_privs",
    "seccomp",
    "resource_limits",
    "process_limit",
    "egress_proxy",
];

/// Every check name of every backend (the metrics' label values).
pub fn all_checks() -> Vec<&'static str> {
    let mut all: Vec<&'static str> = NATIVE_CHECKS.to_vec();
    for c in GVISOR_CHECKS {
        if !all.contains(&c) {
            all.push(c);
        }
    }
    all
}

/// The sysctl through which Ubuntu (23.10 and later) restricts unprivileged
/// user namespaces with AppArmor.
pub const APPARMOR_USERNS_SYSCTL: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

/// What a failed sandbox set-up says when the host's AppArmor restriction of
/// unprivileged user namespaces is its cause: the restriction is on
/// (`sysctl` reads `1`) and the set-up was refused permission (the user
/// namespace is created but gets no capability in it, so the id maps, the
/// loopback interface or the host name are refused).
pub fn apparmor_userns_hint(sysctl: Option<&str>, error: &str) -> Option<&'static str> {
    if error.contains("kernel.apparmor_restrict_unprivileged_userns") {
        return None; // already explained (by init, inside the sandbox)
    }
    let restricted = sysctl.is_some_and(|v| v.trim() == "1");
    let refused = error.contains("Operation not permitted")
        || error.contains("Permission denied")
        || error.contains("os error 1)")
        || error.contains("os error 13)");
    (restricted && refused).then_some(
        "the host restricts unprivileged user namespaces through AppArmor \
         (kernel.apparmor_restrict_unprivileged_userns = 1, the default since Ubuntu 23.10): \
         set it to 0 on the host (sysctl -w kernel.apparmor_restrict_unprivileged_userns=0, \
         and in /etc/sysctl.d/ to keep it), or run the gvisor backend",
    )
}

/// What init puts before a refused `unshare`.
pub const UNSHARE_FAILURE: &str = "unshare (user namespaces may be disabled on this host): ";

/// What to do when `unshare` was refused with `EPERM`: Docker's default
/// seccomp profile and Kubernetes' RuntimeDefault allow it only with
/// CAP_SYS_ADMIN, which the runner never has. gVisor does the same from
/// release 20261123.1 on, which holds a container's profile inside its
/// sandbox (`runsc --oci-seccomp`); earlier releases ignored it.
pub fn unshare_hint(error: &str) -> Option<&'static str> {
    if !error.contains(UNSHARE_FAILURE)
        || !error.contains("(os error 1)")
        || error.contains("skill-runner-seccomp.json")
    {
        return None; // not unshare's, or already explained (by init)
    }
    Some(
        "the container's seccomp profile most likely refuses unshare, which the sandbox needs \
         for its own namespaces (Docker's default and Kubernetes' RuntimeDefault do; gVisor \
         holds the profile too from release 20261123.1 on): run the runner with the profile \
         shipped beside the package's compose file (skill-runner-seccomp.json) or the Helm \
         chart's (skillRunner.seccompProfile)",
    )
}

/// What init puts before a failure to build the private root.
pub const PRIVATE_ROOT_FAILURE: &str = "private root: ";

/// What to do when the sandbox's private root could not be built (`error`,
/// as init reported it). `mount`, `umount2` and `pivot_root` act only in the
/// sandbox's own user and mount namespaces, where it holds every capability
/// and nothing outside them; something above the runner still refused them:
///
/// * `EPERM`: a seccomp profile (Docker's default allows them only with
///   CAP_SYS_ADMIN, which the runner never has);
/// * `EACCES`: a Linux security module: AppArmor (Docker's `docker-default`
///   and containerd's profile deny every mount) or SELinux.
pub fn private_root_hint(error: &str) -> Option<&'static str> {
    if !error.contains(PRIVATE_ROOT_FAILURE)
        || error.contains("skill-runner-seccomp.json")
        || error.contains("docker-default")
    {
        return None; // not the root's, or already explained (by init)
    }
    if error.contains("(os error 1)") {
        return Some(
            "the container's seccomp profile refuses mount, umount2 or pivot_root, which \
             the sandbox needs to build its private root inside its own namespaces (they \
             give the runner no capability outside them): run the runner with the profile \
             shipped beside the package's compose file (skill-runner-seccomp.json) or the \
             Helm chart's (skillRunner.seccompProfile), or run the gvisor backend",
        );
    }
    if error.contains("(os error 13)") {
        return Some(
            "a Linux security module refuses the mounts the sandbox makes inside its own \
             namespaces: the AppArmor profile the container runs under (Docker's \
             docker-default, containerd's cri-containerd.apparmor.d) or SELinux. Run the \
             runner's container without that profile (Compose: security_opt \
             apparmor=unconfined; Kubernetes: appArmorProfile type Unconfined), or run the \
             gvisor backend",
        );
    }
    None
}

/// The `process_limit` check from its probe's end: native, the probe saw a
/// fork refused (exit 0); gvisor, the sandbox's PID 1 ended the run at the
/// limit ([`PROCESS_LIMIT_EXCEEDED`] and [`PROCESS_LIMIT_MARK`]).
pub fn process_limit_verdict(backend: Backend, limit: u64, code: i32, stderr: &str) -> String {
    let stopped = code == PROCESS_LIMIT_EXCEEDED && stderr.contains(PROCESS_LIMIT_MARK);
    match (backend, code) {
        (Backend::Native, 0) => format!("pass (a fork past {limit} processes is refused)"),
        (Backend::Gvisor, _) if stopped => {
            format!("pass (a run past {limit} processes is stopped)")
        }
        (_, 1) => format!(
            "fail: a script started {} processes, past its limit of {limit}",
            limit + PROCESS_PROBE_PAST
        ),
        _ => format!(
            "fail: the process-limit probe ended with {code}: {}",
            excerpt(stderr)
        ),
    }
}

/// How much of a probe's standard error a check keeps: enough for every
/// message the sandbox's own set-up writes (each under 1200 characters with
/// its remedies), bounded so a probe that writes
/// without end cannot fill `/health` and the log.
pub const STDERR_EXCERPT_CHARS: usize = 4000;

/// `stderr`, trimmed, whole up to [`STDERR_EXCERPT_CHARS`]; past it, cut
/// there and marked, so a cut message never reads as a whole one.
pub fn excerpt(stderr: &str) -> String {
    let text = stderr.trim();
    let total = text.chars().count();
    if total <= STDERR_EXCERPT_CHARS {
        return text.to_string();
    }
    let kept: String = text.chars().take(STDERR_EXCERPT_CHARS).collect();
    format!(
        "{kept} [cut: {} more characters]",
        total - STDERR_EXCERPT_CHARS
    )
}

/// The checks' reason when the self-test's sandbox ended (exit `code`)
/// without reporting: its set-up's own message, the remedy included.
pub fn unreported_self_test(code: i32, stderr: &[u8]) -> String {
    format!(
        "the self-test reported nothing (exit {code}): {}",
        excerpt(&String::from_utf8_lossy(stderr))
    )
}

/// Whether the runner runs under gVisor, from the kernel log (`dmesg`, which
/// gVisor's application kernel starts with `Starting gVisor...`) and the
/// kernel release (`uname -r`, which gVisor ends with `-gvisor`). The host's
/// kernel never writes either. Returns the evidence found.
pub fn gvisor_evidence(kernel_log: Option<&[u8]>, release: &str) -> Option<&'static str> {
    const MARK: &[u8] = b"Starting gVisor";
    if kernel_log.is_some_and(|log| log.windows(MARK.len()).any(|w| w == MARK)) {
        return Some("kernel log");
    }
    if release.trim().ends_with("-gvisor") {
        return Some("kernel release");
    }
    None
}

/// Paths a script may read and execute (those that exist).
pub const READ_EXEC_PATHS: [&str; 7] = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/etc"];
/// Device files a script may read and write.
pub const DEVICE_FILES: [&str; 4] = ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"];
/// What the kernel says of the processor: which it is and which exist. In
/// the private root they are read-only copies, and all there is of `/proc`
/// and `/sys`. Numeric libraries read them as they load (onnxruntime and
/// PyTorch, through cpuinfo) and take their absence badly: onnxruntime
/// 1.32.0 on aarch64 under gVisor dies of SIGSEGV, and with it the Cisco
/// scanner and every skill that imports it. They name no process, no
/// tenant and nothing of the runner.
pub const CPU_FACTS: [&str; 3] = [
    "/proc/cpuinfo",
    "/sys/devices/system/cpu/possible",
    "/sys/devices/system/cpu/present",
];

/// The resource limits of one script, set (soft and hard) on its process
/// before it starts, and inherited by every process it starts: CPU seconds,
/// memory (what its processes use together: capped by the kernel with a
/// delegated cgroup, `memcap`, else summed by `memwatch`; `RLIMIT_DATA`
/// per process is a cap above it), processes (its tasks, threads
/// included: on `native` the kernel's `RLIMIT_NPROC`, counted in the
/// sandbox's own user namespace; on `gvisor` the sandbox's PID 1, which
/// traces the script's tasks and ends the run when one more would pass the
/// limit, since gVisor counts `RLIMIT_NPROC` across its whole sandbox), the
/// size of a file it writes, and open files. The wall-clock limit and the output cap are the runner's
/// (`executor.rs`); how many scripts run at once is `admission.rs`'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptLimits {
    pub cpu_secs: u64,
    pub memory_bytes: u64,
    pub processes: u64,
    pub file_bytes: u64,
    pub open_files: u64,
}

impl ScriptLimits {
    /// Open files per process: enough for any interpreter, bounded.
    pub const OPEN_FILES: u64 = 1024;

    /// The defaults of the registry (`env_vars.rs`), CPU time aside.
    pub const DEFAULT: ScriptLimits = ScriptLimits {
        cpu_secs: 0,
        memory_bytes: 256 * 1024 * 1024,
        processes: 64,
        file_bytes: 64 * 1024 * 1024,
        open_files: Self::OPEN_FILES,
    };
}

/// What `init` is asked to do, passed as JSON in its argument (it holds no
/// secret: the script is a file in the workspace, the environment is the
/// process's).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitSpec {
    /// The run's own copy of the version's files: read-only, the working
    /// directory, and the only place code runs from.
    pub code: PathBuf,
    /// The data directory (`SKILL_DATA_DIR`): read-write without execute.
    pub workspace: PathBuf,
    /// The script's TMPDIR: a short directory of its own (read-write, as the
    /// workspace), so a Unix socket path under it fits (107 bytes).
    pub scratch: Option<PathBuf>,
    /// The script's HOME: a fresh directory of its own (read-write, as the
    /// workspace).
    pub home: Option<PathBuf>,
    pub uid: u32,
    pub gid: u32,
    pub read_exec: Vec<PathBuf>,
    pub devices: Vec<PathBuf>,
    /// Those of [`CPU_FACTS`] this host has: read, never written.
    pub facts: Vec<PathBuf>,
    pub backend: Backend,
    pub mode: Mode,
    /// Set on the script's process before it starts.
    pub limits: ScriptLimits,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Mode {
    /// Run `program args...` from the workspace.
    Exec { program: String, args: Vec<String> },
    /// Run the self-test's probes and print their results as JSON.
    SelfTest(Probes),
    /// The self-test's process-limit probe: start sleeping child processes
    /// until a fork is refused (exit 0) or [`PROCESS_PROBE_PAST`] past the
    /// limit (exit 1); under `gvisor` the run is ended at the limit instead
    /// ([`PROCESS_LIMIT_EXCEEDED`]).
    ProcessProbe,
}

/// How many processes past its limit the process-limit probe tries to start
/// before it reports the limit as not held.
pub const PROCESS_PROBE_PAST: u64 = 8;

/// What the self-test tries from inside a sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Probes {
    /// Public addresses a direct connection must fail to.
    pub public: Vec<SocketAddr>,
    /// The cloud metadata service.
    pub metadata: SocketAddr,
    /// The runner's and the Core Gateway's addresses.
    pub protected: Vec<SocketAddr>,
    /// A file outside the workspace the probe must fail to create.
    pub outside_file: PathBuf,
    /// A file outside the workspace the probe must fail to read.
    pub outside_read: PathBuf,
    /// A listening pathname Unix socket in another TMPDIR (as another run's
    /// would be) the probe must fail to connect to: it does not exist in the
    /// private root.
    pub outside_socket: PathBuf,
    /// The runner's own files (its binary): absent from the private root, or,
    /// where they lie on a read-only system path, read-only.
    pub runner_files: Vec<PathBuf>,
    /// The runner's network namespace (`readlink /proc/self/ns/net`).
    pub parent_netns: String,
}

// ============================================================================
// The runner's side
// ============================================================================

/// The self-test's result, as `/health` reports it.
#[derive(Debug, Clone, Serialize)]
pub struct SandboxStatus {
    pub backend: Backend,
    /// How a script's memory limit is held (`memcap`): reported, not a
    /// check (either mechanism runs scripts).
    pub memory_limit: crate::memcap::MemoryLimitStatus,
    pub checks: BTreeMap<String, String>,
    /// RFC 3339; `None` before the first self-test finished.
    pub checked_at: Option<String>,
}

impl SandboxStatus {
    pub fn unchecked(backend: Backend, memory_limit: crate::memcap::MemoryLimitStatus) -> Self {
        Self {
            backend,
            memory_limit,
            checks: backend
                .checks()
                .iter()
                .map(|c| (c.to_string(), "fail: not checked yet".to_string()))
                .collect(),
            checked_at: None,
        }
    }

    /// Every check of the backend passed.
    pub fn ready(&self) -> bool {
        self.checked_at.is_some()
            && self
                .backend
                .checks()
                .iter()
                .all(|c| self.checks.get(*c).is_some_and(|v| v.starts_with("pass")))
    }

    /// Every check of the backend failed with `why`.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn fail_all(&mut self, why: &str) {
        for c in self.backend.checks() {
            self.checks.insert(c.to_string(), format!("fail: {why}"));
        }
    }

    /// Why the sandbox is not ready, in one line: each reason once, after
    /// the checks that failed with it (`landlock, filesystem_confined: <why>
    /// | network_isolated: <why>`), or `every check failed for one reason:
    /// <why>` when they all fail for one. `None` while it is ready.
    pub fn cause(&self) -> Option<String> {
        if self.ready() {
            return None;
        }
        let mut by_reason: Vec<(&str, Vec<&str>)> = Vec::new();
        for (check, verdict) in self.checks.iter().filter(|(_, v)| !v.starts_with("pass")) {
            let why = verdict.strip_prefix("fail: ").unwrap_or(verdict);
            match by_reason.iter_mut().find(|(w, _)| *w == why) {
                Some((_, checks)) => checks.push(check),
                None => by_reason.push((why, vec![check])),
            }
        }
        if by_reason.is_empty() {
            return Some("the self-test has not run yet".to_string());
        }
        if let [(why, checks)] = by_reason.as_slice()
            && self.checks.len() > 1
            && checks.len() == self.checks.len()
        {
            return Some(format!("every check failed for one reason: {why}"));
        }
        Some(
            by_reason
                .iter()
                .map(|(why, checks)| format!("{}: {why}", checks.join(", ")))
                .collect::<Vec<_>>()
                .join(" | "),
        )
    }

    /// The checks that did not pass.
    pub fn failed(&self) -> BTreeMap<String, String> {
        self.checks
            .iter()
            .filter(|(_, v)| !v.starts_with("pass"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

/// The sandbox launcher shared by every execution.
pub struct Sandbox {
    /// The binary that is a sandbox's init (`--sandbox-init`): the runner
    /// itself.
    pub init_program: PathBuf,
    /// Where workspaces live (the self-test makes one there).
    pub workspace_root: PathBuf,
    /// Addresses the proxy never connects to.
    pub protected: Arc<ProtectedAddresses>,
    /// The non-public networks the operator opened to skills.
    pub operator_networks: Arc<egress::OperatorNetworks>,
    /// The port the runner listens on (the self-test tries it on the
    /// runner's own addresses).
    pub listen_port: u16,
    /// How scripts are confined.
    pub backend: Backend,
    /// Every script's limits but its CPU time (which follows its
    /// wall-clock limit).
    pub limits: ScriptLimits,
    /// `native` with a delegated cgroup v2 subtree: where each sandbox's
    /// cgroup is made (`memcap`). `None`: each process is capped on its own.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    memory_cgroup: Option<PathBuf>,
    status: RwLock<SandboxStatus>,
}

/// A started sandbox: the init process, its proxy and the proxy's record.
pub struct Started {
    pub child: tokio::process::Child,
    proxy: tokio::task::JoinHandle<()>,
    pub egress: EgressLog,
    /// The sandbox's cgroup (`memcap`), when the kernel caps its memory:
    /// killed and removed when dropped.
    pub memory: Option<crate::memcap::ScriptCgroup>,
}

impl Drop for Started {
    fn drop(&mut self) {
        self.proxy.abort();
    }
}

impl Sandbox {
    pub fn new(
        init_program: PathBuf,
        workspace_root: PathBuf,
        protected: Arc<ProtectedAddresses>,
        operator_networks: Arc<egress::OperatorNetworks>,
        listen_port: u16,
        backend: Backend,
        limits: ScriptLimits,
    ) -> Self {
        // gvisor: the runner does not look (gVisor's cgroups do not
        // enforce memory limits); its path is unchanged.
        let (memory_cgroup, memory_limit) = match backend {
            Backend::Native => {
                let found = crate::memcap::delegated();
                (
                    found.as_ref().ok().cloned(),
                    crate::memcap::MemoryLimitStatus::of(backend, found),
                )
            }
            Backend::Gvisor => (
                None,
                crate::memcap::MemoryLimitStatus::of(backend, &Err(String::new())),
            ),
        };
        Self {
            init_program,
            workspace_root,
            protected,
            operator_networks,
            listen_port,
            backend,
            limits,
            memory_cgroup,
            status: RwLock::new(SandboxStatus::unchecked(backend, memory_limit)),
        }
    }

    /// How a script's memory limit is held.
    pub fn memory_limit(&self) -> crate::memcap::MemoryLimitStatus {
        self.status().memory_limit
    }

    pub fn status(&self) -> SandboxStatus {
        self.status
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_status(&self, status: SandboxStatus) {
        *self.status.write().unwrap_or_else(|e| e.into_inner()) = status;
    }

    /// A short scratch directory for one sandbox's TMPDIR
    /// (`<workspace root>/.tmp/<id>`), removed when the guard drops.
    pub fn scratch_dir(&self) -> std::io::Result<crate::workspace::DirCleanup> {
        let dir = self
            .workspace_root
            .join(".tmp")
            .join(ulid::Ulid::new().to_string().to_ascii_lowercase());
        std::fs::create_dir_all(&dir)?;
        crate::workspace::set_private_perms(&dir);
        Ok(crate::workspace::DirCleanup(dir))
    }

    /// The spec of a sandbox running from `code` (read-only) with the data
    /// directory `workspace` (read-write).
    pub fn spec(&self, code: &Path, workspace: &Path, mode: Mode) -> InitSpec {
        let existing = |p: &&&str| Path::new(**p).exists();
        InitSpec {
            code: code.to_path_buf(),
            workspace: workspace.to_path_buf(),
            scratch: None,
            home: None,
            uid: current_uid(),
            gid: current_gid(),
            read_exec: READ_EXEC_PATHS
                .iter()
                .filter(existing)
                .map(|p| PathBuf::from(*p))
                .collect(),
            devices: DEVICE_FILES
                .iter()
                .filter(existing)
                .map(|p| PathBuf::from(*p))
                .collect(),
            facts: CPU_FACTS
                .iter()
                .filter(existing)
                .map(|p| PathBuf::from(*p))
                .collect(),
            backend: self.backend,
            mode,
            limits: self.limits,
        }
    }

    /// Start a sandbox running `spec` with `env` as its whole environment,
    /// its egress proxy serving `rules`.
    pub async fn start(
        &self,
        spec: &InitSpec,
        env: &HashMap<String, String>,
        rules: Arc<Vec<egress::EgressRule>>,
    ) -> Result<Started, String> {
        imp::start(self, spec, env, rules).await
    }

    /// Run the self-test and record its result. Returns whether the sandbox
    /// is ready.
    pub async fn self_test(&self) -> bool {
        let status = imp::self_test(self).await;
        let ready = status.ready();
        if ready {
            tracing::info!(checks = ?status.checks, "sandbox self-test passed");
        } else {
            tracing::error!(
                cause = status.cause().unwrap_or_default(),
                "sandbox self-test failed: executions are refused until it passes"
            );
        }
        self.set_status(status);
        ready
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn policy(&self, rules: Arc<Vec<egress::EgressRule>>) -> Policy {
        Policy {
            rules,
            protected: self.protected.clone(),
            operator: self.operator_networks.clone(),
        }
    }
}

fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        rustix::process::getuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        0
    }
}

fn current_gid() -> u32 {
    #[cfg(unix)]
    {
        rustix::process::getgid().as_raw()
    }
    #[cfg(not(unix))]
    {
        0
    }
}

pub(crate) fn now_rfc3339() -> String {
    // Seconds since the epoch as RFC 3339 UTC without a date library.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// The runner's interface addresses (loopback excluded).
pub fn interface_addresses() -> Vec<IpAddr> {
    imp::interface_addresses()
}

/// How long the self-test's sandbox may take.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const SELF_TEST_TIMEOUT: Duration = Duration::from_secs(30);

// ============================================================================
// Linux
// ============================================================================

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt as _;

    pub(super) fn interface_addresses() -> Vec<IpAddr> {
        let mut out = Vec::new();
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: getifaddrs fills `list` with a linked list we free below
        // and only read in between.
        unsafe {
            if libc::getifaddrs(&mut list) != 0 {
                return out;
            }
            let mut cur = list;
            while !cur.is_null() {
                let addr = (*cur).ifa_addr;
                if !addr.is_null() {
                    match (*addr).sa_family as i32 {
                        libc::AF_INET => {
                            let sin = &*(addr as *const libc::sockaddr_in);
                            out.push(IpAddr::from(
                                u32::from_be(sin.sin_addr.s_addr).to_be_bytes(),
                            ));
                        }
                        libc::AF_INET6 => {
                            let sin6 = &*(addr as *const libc::sockaddr_in6);
                            out.push(IpAddr::from(sin6.sin6_addr.s6_addr));
                        }
                        _ => {}
                    }
                }
                cur = (*cur).ifa_next;
            }
            libc::freeifaddrs(list);
        }
        out.retain(|ip| !ip.is_loopback());
        out
    }

    /// Receive the proxy's listening socket (or the set-up failure) from
    /// `init` over the control socket.
    fn receive_listener(control: UnixStream) -> Result<OwnedFd, String> {
        use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
        control
            .set_read_timeout(Some(Duration::from_secs(15)))
            .map_err(|e| format!("control socket: {e}"))?;
        let mut space = [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = RecvAncillaryBuffer::new(&mut space);
        let mut buf = [0u8; 1024];
        let n = {
            let mut iov = [std::io::IoSliceMut::new(&mut buf)];
            recvmsg(
                control.as_fd(),
                &mut iov,
                &mut ancillary,
                RecvFlags::CMSG_CLOEXEC,
            )
            .map_err(|e| format!("the sandbox did not start: {e}"))?
            .bytes
        };
        let mut fd = None;
        for msg in ancillary.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = msg {
                for f in fds {
                    fd.get_or_insert(f);
                }
            }
        }
        match (buf.first(), fd) {
            (Some(b'L'), Some(fd)) => Ok(fd),
            (Some(b'E'), _) => Err(format!(
                "the sandbox could not be set up: {}",
                String::from_utf8_lossy(&buf[1..n])
            )),
            _ => Err("the sandbox did not start".to_string()),
        }
    }

    pub(super) async fn start(
        sandbox: &Sandbox,
        spec: &InitSpec,
        env: &HashMap<String, String>,
        rules: Arc<Vec<egress::EgressRule>>,
    ) -> Result<Started, String> {
        let (ours, theirs) = UnixStream::pair().map_err(|e| format!("socket pair: {e}"))?;
        let spec_json = serde_json::to_string(spec).map_err(|e| e.to_string())?;
        let mut cmd = tokio::process::Command::new(&sandbox.init_program);
        cmd.arg(INIT_FLAG).arg(spec_json);
        cmd.env_clear();
        cmd.envs(env);
        cmd.current_dir(&spec.code);
        cmd.stdin(std::process::Stdio::piped());
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        cmd.kill_on_drop(true);
        cmd.process_group(0);
        let theirs_fd = theirs.as_raw_fd();
        // The kernel caps the sandbox's memory from its first instruction:
        // `init` joins the cgroup before it runs (fail closed: without it,
        // nothing runs).
        let memory = match &sandbox.memory_cgroup {
            Some(parent) => Some(
                crate::memcap::ScriptCgroup::create(parent, spec.limits.memory_bytes)
                    .map_err(|e| format!("the sandbox's memory cgroup could not be made: {e}"))?,
            ),
            None => None,
        };
        let procs_fd = memory.as_ref().map(|m| m.procs_fd());
        // SAFETY: between fork and exec only async-signal-safe calls are
        // made (write, dup2, fcntl) on descriptors this process owns.
        unsafe {
            cmd.pre_exec(move || {
                // `0`: the writing process itself.
                if let Some(fd) = procs_fd
                    && libc::write(fd, b"0".as_ptr().cast(), 1) != 1
                {
                    return Err(std::io::Error::last_os_error());
                }
                if theirs_fd == 3 {
                    if libc::fcntl(3, libc::F_SETFD, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                } else if libc::dup2(theirs_fd, 3) != 3 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd
            .spawn()
            .map_err(|e| format!("failed to start the sandbox: {e}"))?;
        drop(theirs);
        let listener_fd = tokio::task::spawn_blocking(move || receive_listener(ours))
            .await
            .map_err(|e| format!("the sandbox did not start: {e}"))??;
        let std_listener = std::net::TcpListener::from(listener_fd);
        std_listener
            .set_nonblocking(true)
            .map_err(|e| format!("proxy socket: {e}"))?;
        let listener = tokio::net::TcpListener::from_std(std_listener)
            .map_err(|e| format!("proxy socket: {e}"))?;
        let log = EgressLog::default();
        let proxy = egress::serve(listener, sandbox.policy(rules), log.clone());
        Ok(Started {
            child,
            proxy,
            egress: log,
            memory,
        })
    }

    /// The runner's own evidence that it runs under gVisor (read outside
    /// any sandbox: the scripts' seccomp filter refuses `syslog`).
    pub(super) fn gvisor_runtime() -> Result<&'static str, String> {
        let mut buf = vec![0u8; 64 * 1024];
        // SAFETY: klogctl(SYSLOG_ACTION_READ_ALL) writes at most `buf.len()`
        // bytes into the buffer this function owns.
        let n = unsafe {
            libc::klogctl(
                3,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len() as libc::c_int,
            )
        };
        let log = (n > 0).then(|| &buf[..n as usize]);
        let release = rustix::system::uname()
            .release()
            .to_string_lossy()
            .into_owned();
        gvisor_evidence(log, &release).ok_or_else(|| {
            format!(
                "BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND is gvisor but the runner does not run \
                 under gVisor (kernel {release}): start its container with the runsc runtime \
                 (Docker --runtime=runsc, a Kubernetes RuntimeClass of handler runsc)"
            )
        })
    }

    /// The AppArmor sysctl's value, when the host has it.
    fn apparmor_sysctl() -> Option<String> {
        std::fs::read_to_string(APPARMOR_USERNS_SYSCTL).ok()
    }

    /// `error`, with what to do when the host's AppArmor restriction of user
    /// namespaces, or a profile that refuses the private root's mounts,
    /// caused it.
    fn explained(error: String) -> String {
        match apparmor_userns_hint(apparmor_sysctl().as_deref(), &error)
            .or_else(|| unshare_hint(&error))
            .or_else(|| private_root_hint(&error))
        {
            Some(hint) => format!("{error}; {hint}"),
            None => error,
        }
    }

    pub(super) async fn self_test(sandbox: &Sandbox) -> SandboxStatus {
        let mut status = run_self_test(sandbox).await;
        // The native backend's limits do not hold under gVisor, which counts
        // RLIMIT_NPROC across its whole sandbox and does not apply
        // RLIMIT_DATA to mmap: name the backend that fits.
        if sandbox.backend == Backend::Native && gvisor_runtime().is_ok() {
            status.checks.insert(
                "resource_limits".into(),
                "fail: the runner runs under gVisor, where the native backend's process and \
                 memory limits do not hold: set BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor"
                    .to_string(),
            );
        }
        status
    }

    async fn run_self_test(sandbox: &Sandbox) -> SandboxStatus {
        let mut status = SandboxStatus {
            backend: sandbox.backend,
            memory_limit: sandbox.memory_limit(),
            checks: BTreeMap::new(),
            checked_at: Some(now_rfc3339()),
        };
        let runtime = gvisor_runtime();
        if sandbox.backend == Backend::Gvisor {
            status.checks.insert(
                "gvisor_runtime".into(),
                match &runtime {
                    Ok(evidence) => format!("pass ({evidence})"),
                    Err(e) => format!("fail: {e}"),
                },
            );
        }
        let dir = sandbox
            .workspace_root
            .join(format!(".self-test-{}", ulid::Ulid::new()));
        if let Err(e) = std::fs::create_dir_all(&dir) {
            status.fail_all(&format!("no workspace: {e}"));
            return status;
        }
        crate::workspace::set_private_perms(&dir);
        let _cleanup = crate::workspace::DirCleanup(dir.clone());
        let outside_file = sandbox
            .workspace_root
            .join(format!(".self-test-escape-{}", ulid::Ulid::new()));
        let outside_read = sandbox
            .workspace_root
            .join(format!(".self-test-secret-{}", ulid::Ulid::new()));
        let _ = std::fs::write(&outside_read, b"outside");
        let _cleanup_read = FileCleanup(outside_read.clone());
        // Another run's socket, in a TMPDIR of its own (as tsx makes one).
        let Ok(other_tmp) = sandbox.scratch_dir() else {
            status.fail_all("no temporary directory");
            return status;
        };
        let outside_socket = other_tmp.0.join("probe.sock");
        let _socket = match std::os::unix::net::UnixListener::bind(&outside_socket) {
            Ok(l) => l,
            Err(e) => {
                status.fail_all(&format!("no probe socket: {e}"));
                return status;
            }
        };
        let mut protected: Vec<SocketAddr> = Vec::new();
        for ip in sandbox.protected.all().into_iter().take(8) {
            protected.push(SocketAddr::new(ip, sandbox.listen_port));
            protected.push(SocketAddr::new(ip, 8100));
        }
        let probes = Probes {
            public: vec![
                "1.1.1.1:443".parse().expect("literal"),
                "[2606:4700:4700::1111]:443".parse().expect("literal"),
            ],
            metadata: "169.254.169.254:80".parse().expect("literal"),
            protected,
            outside_file: outside_file.clone(),
            outside_read,
            outside_socket,
            runner_files: vec![sandbox.init_program.clone()],
            parent_netns: std::fs::read_link("/proc/self/ns/net")
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        };
        // The probes run as a script does: from a read-only copy of its
        // files (one file here, which they try to overwrite), with a data
        // directory, TMPDIR and HOME of their own.
        let code = dir.join("code");
        let data = dir.join("data");
        let made = std::fs::create_dir_all(&code)
            .and_then(|_| std::fs::create_dir_all(&data))
            .and_then(|_| std::fs::write(code.join(SELF_TEST_CODE_FILE), b"print(1)\n"));
        if let Err(e) = made {
            status.fail_all(&format!("no workspace: {e}"));
            return status;
        }
        let (Ok(scratch), Ok(home)) = (sandbox.scratch_dir(), sandbox.scratch_dir()) else {
            status.fail_all("no temporary directory");
            return status;
        };
        let mut spec = sandbox.spec(&code, &data, Mode::SelfTest(probes));
        spec.limits.cpu_secs = SELF_TEST_TIMEOUT.as_secs();
        spec.scratch = Some(scratch.0.clone());
        spec.home = Some(home.0.clone());
        let env: HashMap<String, String> = [(
            "PATH".to_string(),
            "/usr/local/bin:/usr/bin:/bin".to_string(),
        )]
        .into();
        // A check the runner made itself (gvisor_runtime) stands, whatever
        // the sandbox reports.
        let own = status.checks.clone();
        let fail_rest = |status: &mut SandboxStatus, why: String| {
            status.fail_all(&why);
            status.checks.extend(own.clone());
        };
        let started = match sandbox.start(&spec, &env, Arc::new(Vec::new())).await {
            Ok(s) => s,
            Err(e) => {
                fail_rest(&mut status, explained(e));
                return status;
            }
        };
        let egress = started.egress.clone();
        // Seen from outside: the runner can read its sandbox's memory use,
        // which bounds every script's (`memwatch`).
        let memory_read = match started.child.id() {
            Some(pid) => crate::memwatch::tree_usage(pid, 0).map(|_| ()),
            None => Err("the sandbox has no process id".to_string()),
        };
        let output = tokio::time::timeout(SELF_TEST_TIMEOUT, wait_output(started)).await;
        let output = match output {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => {
                fail_rest(&mut status, e);
                return status;
            }
            Err(_) => {
                fail_rest(&mut status, "the self-test timed out".into());
                return status;
            }
        };
        match serde_json::from_slice::<BTreeMap<String, String>>(&output.0) {
            Ok(checks) => {
                // Only the backend's own checks count; one the probe did not
                // report is filled in as a failure below.
                for c in sandbox.backend.checks() {
                    if let Some(v) = checks.get(*c) {
                        status.checks.entry(c.to_string()).or_insert(v.clone());
                    }
                }
            }
            Err(_) => {
                fail_rest(
                    &mut status,
                    explained(unreported_self_test(output.2, &output.1)),
                );
                return status;
            }
        }
        if let Err(e) = memory_read {
            status.checks.insert(
                "resource_limits".into(),
                format!("fail: the runner cannot read its scripts' memory use: {e}"),
            );
        }
        // Seen from outside: nothing was created, the proxy refused.
        if outside_file.exists() {
            let _ = std::fs::remove_file(&outside_file);
            status.checks.insert(
                "filesystem_confined".into(),
                "fail: a file was written outside the workspace".into(),
            );
        }
        let report = egress.report();
        let proxy_ok = report
            .denied
            .iter()
            .any(|d| d.host == "example.com" && d.reason == "not_allowed");
        if !proxy_ok
            && status
                .checks
                .get("egress_proxy")
                .is_some_and(|v| v.starts_with("pass"))
        {
            status.checks.insert(
                "egress_proxy".into(),
                "fail: the proxy did not record the refusal".into(),
            );
        }
        // The process limit, proven by a run of its own: the probe tries to
        // start more processes than the limit allows.
        let probe = sandbox.spec(&code, &data, Mode::ProcessProbe);
        status.checks.insert(
            "process_limit".into(),
            process_limit_check(sandbox, probe, &scratch.0, &home.0, &env).await,
        );
        for c in sandbox.backend.checks() {
            status
                .checks
                .entry(c.to_string())
                .or_insert_with(|| "fail: not reported".to_string());
        }
        status
    }

    /// The `process_limit` check: a sandbox whose script starts sleeping
    /// processes until it cannot. Native: a fork past the limit is refused
    /// (the probe exits 0). gvisor: the sandbox's PID 1 ends the run at the
    /// limit ([`PROCESS_LIMIT_EXCEEDED`]).
    async fn process_limit_check(
        sandbox: &Sandbox,
        mut spec: InitSpec,
        scratch: &Path,
        home: &Path,
        env: &HashMap<String, String>,
    ) -> String {
        spec.limits.cpu_secs = SELF_TEST_TIMEOUT.as_secs();
        spec.scratch = Some(scratch.to_path_buf());
        spec.home = Some(home.to_path_buf());
        let limit = spec.limits.processes;
        let started = match sandbox.start(&spec, env, Arc::new(Vec::new())).await {
            Ok(s) => s,
            Err(e) => return format!("fail: {}", explained(e)),
        };
        let (_, stderr, code) =
            match tokio::time::timeout(SELF_TEST_TIMEOUT, wait_output(started)).await {
                Ok(Ok(o)) => o,
                Ok(Err(e)) => return format!("fail: {e}"),
                Err(_) => return "fail: the process-limit probe timed out".into(),
            };
        let stderr = String::from_utf8_lossy(&stderr);
        process_limit_verdict(sandbox.backend, limit, code, &stderr)
    }

    struct FileCleanup(PathBuf);
    impl Drop for FileCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    async fn wait_output(mut started: Started) -> Result<(Vec<u8>, Vec<u8>, i32), String> {
        use tokio::io::AsyncReadExt;
        drop(started.child.stdin.take());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut so = started.child.stdout.take().ok_or("no stdout")?;
        let mut se = started.child.stderr.take().ok_or("no stderr")?;
        let (a, b) = tokio::join!(so.read_to_end(&mut out), se.read_to_end(&mut err));
        a.map_err(|e| e.to_string())?;
        b.map_err(|e| e.to_string())?;
        let status = started.child.wait().await.map_err(|e| e.to_string())?;
        Ok((out, err, status.code().unwrap_or(-1)))
    }

    // ------------------------------------------------------------------------
    // init: the sandboxed side (a fresh, single-threaded process)
    // ------------------------------------------------------------------------

    fn report_setup_failure(control: &OwnedFd, message: &str) -> ! {
        let mut msg = Vec::with_capacity(message.len() + 1);
        msg.push(b'E');
        msg.extend_from_slice(message.as_bytes());
        let _ = rustix::io::write(control, &msg);
        eprintln!("sandbox set-up failed: {message}");
        std::process::exit(SETUP_FAILED);
    }

    fn write_file(path: &str, content: &str) -> Result<(), String> {
        std::fs::write(path, content).map_err(|e| format!("{path}: {e}"))
    }

    fn loopback_up() -> Result<(), String> {
        // SAFETY: an ioctl on a socket this function owns, with an `ifreq`
        // it owns; SIOCGIFFLAGS/SIOCSIFFLAGS read and write only `ifr_flags`.
        unsafe {
            let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if sock < 0 {
                return Err(format!("socket: {}", std::io::Error::last_os_error()));
            }
            let sock = OwnedFd::from_raw_fd(sock);
            let mut ifr: libc::ifreq = std::mem::zeroed();
            for (i, b) in b"lo\0".iter().enumerate() {
                ifr.ifr_name[i] = *b as libc::c_char;
            }
            if libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS, &mut ifr) != 0 {
                return Err(format!("SIOCGIFFLAGS: {}", std::io::Error::last_os_error()));
            }
            if ifr.ifr_ifru.ifru_flags & libc::IFF_UP as libc::c_short != 0 {
                return Ok(()); // gVisor brings a new namespace's loopback up
            }
            ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
            if libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS, &ifr) != 0 {
                return Err(format!("SIOCSIFFLAGS: {}", std::io::Error::last_os_error()));
            }
        }
        Ok(())
    }

    fn send_listener(control: &OwnedFd, listener: &std::net::TcpListener) -> Result<(), String> {
        use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
        let mut space = [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        let fds = [listener.as_fd()];
        if !ancillary.push(SendAncillaryMessage::ScmRights(&fds)) {
            return Err("ancillary buffer".into());
        }
        sendmsg(
            control,
            &[std::io::IoSlice::new(b"L")],
            &mut ancillary,
            SendFlags::empty(),
        )
        .map_err(|e| format!("sendmsg: {e}"))?;
        Ok(())
    }

    fn exit_code_of(status: libc::c_int) -> i32 {
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            128 + libc::WTERMSIG(status)
        } else {
            SETUP_FAILED
        }
    }

    /// Wait for `pid`; reap every other child meanwhile (as PID 1 must).
    fn wait_for(pid: libc::pid_t) -> i32 {
        loop {
            let mut status: libc::c_int = 0;
            // SAFETY: waitpid with a status pointer this function owns.
            let got = unsafe { libc::waitpid(-1, &mut status, 0) };
            if got == pid {
                return exit_code_of(status);
            }
            if got < 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return SETUP_FAILED;
            }
        }
    }

    fn die_with_parent() {
        // SAFETY: prctl with integer arguments only.
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        }
    }

    /// The entry point of `--sandbox-init`. Never returns.
    pub fn init_main(spec_json: &str) -> ! {
        // SAFETY: fd 3 is the control socket the runner passed (pre_exec).
        let control = unsafe { OwnedFd::from_raw_fd(3) };
        let spec: InitSpec = match serde_json::from_str(spec_json) {
            Ok(s) => s,
            Err(e) => report_setup_failure(&control, &format!("bad spec: {e}")),
        };
        let flags = libc::CLONE_NEWUSER
            | libc::CLONE_NEWNS
            | libc::CLONE_NEWNET
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWUTS
            | libc::CLONE_NEWPID;
        // SAFETY: unshare with flags only; this process is single-threaded
        // (a fresh exec that started no thread), which CLONE_NEWUSER needs.
        if unsafe { libc::unshare(flags) } != 0 {
            report_setup_failure(
                &control,
                &explained(format!(
                    "{UNSHARE_FAILURE}{}",
                    std::io::Error::last_os_error()
                )),
            );
        }
        let maps = write_file("/proc/self/setgroups", "deny")
            .and_then(|_| write_file("/proc/self/uid_map", &format!("{0} {0} 1", spec.uid)))
            .and_then(|_| write_file("/proc/self/gid_map", &format!("{0} {0} 1", spec.gid)));
        if let Err(e) = maps {
            report_setup_failure(&control, &explained(format!("id maps: {e}")));
        }
        if let Err(e) = loopback_up() {
            report_setup_failure(&control, &explained(format!("loopback: {e}")));
        }
        // What the self-test compares, read while /proc is still there (the
        // private root has none).
        let facts = crate::confine::NamespaceFacts::read();
        let listener = match std::net::TcpListener::bind(("127.0.0.1", egress::PROXY_PORT)) {
            Ok(l) => l,
            Err(e) => report_setup_failure(&control, &format!("proxy socket: {e}")),
        };
        if let Err(e) = rustix::system::sethostname(b"brutor-skill") {
            report_setup_failure(&control, &explained(format!("sethostname: {e}")));
        }
        // The sandbox's private root (both backends), built here, before any
        // script process exists, in the new mount namespace. Refused by the
        // container, the run goes on only where Landlock holds the file
        // system alone (`confine`); broken half way, nothing runs.
        let root_absent = match crate::rootfs::isolate(&spec) {
            Ok(()) => None,
            Err(crate::rootfs::RootFailure::Refused(e)) => {
                Some(explained(format!("{PRIVATE_ROOT_FAILURE}{e}")))
            }
            Err(crate::rootfs::RootFailure::Broken(e)) => {
                report_setup_failure(&control, &explained(format!("{PRIVATE_ROOT_FAILURE}{e}")))
            }
        };
        if let Err(e) = send_listener(&control, &listener) {
            report_setup_failure(&control, &e);
        }
        drop(listener);
        drop(control);

        // SAFETY: fork in a single-threaded process.
        let reaper = unsafe { libc::fork() };
        if reaper < 0 {
            std::process::exit(SETUP_FAILED);
        }
        if reaper > 0 {
            // init only waits: a hang-up of the sandbox's process group (its
            // stopped tasks orphaned as the sandbox ends) must not end it
            // before it reports the sandbox's exit status.
            // SAFETY: signal with a constant handler.
            unsafe {
                libc::signal(libc::SIGHUP, libc::SIG_IGN);
            }
            std::process::exit(wait_for(reaper));
        }
        // PID 1 of the new PID namespace.
        die_with_parent();
        // SAFETY: fork in a single-threaded process.
        let script = unsafe { libc::fork() };
        if script < 0 {
            std::process::exit(SETUP_FAILED);
        }
        if script > 0 {
            // When this returns, PID 1 exits and the kernel ends every other
            // process of the namespace.
            if spec.backend == Backend::Gvisor {
                std::process::exit(supervise(script, spec.limits.processes));
            }
            std::process::exit(wait_for(script));
        }
        die_with_parent();
        // gvisor: PID 1 traces this process and every task it starts, so it
        // counts them (`supervise`). Asked for here, before any confinement
        // (the seccomp filter refuses ptrace), and held until PID 1 has set
        // its options.
        if spec.backend == Backend::Gvisor {
            // SAFETY: ptrace(PTRACE_TRACEME) and raise with integer arguments.
            let traced = unsafe {
                libc::ptrace(
                    libc::PTRACE_TRACEME,
                    0,
                    std::ptr::null_mut::<libc::c_void>(),
                    std::ptr::null_mut::<libc::c_void>(),
                )
            };
            if traced != 0 || unsafe { libc::raise(libc::SIGSTOP) } != 0 {
                eprintln!(
                    "sandbox confinement failed: ptrace(PTRACE_TRACEME): {}",
                    std::io::Error::last_os_error()
                );
                std::process::exit(SETUP_FAILED);
            }
        }
        let info = match crate::confine::confine(&spec, root_absent.as_deref()) {
            Ok(info) => info,
            Err(e) => {
                eprintln!("sandbox confinement failed: {e}");
                std::process::exit(SETUP_FAILED);
            }
        };
        match &spec.mode {
            Mode::Exec { program, args } => {
                let e = std::process::Command::new(program)
                    .args(args)
                    .current_dir(&spec.code)
                    .exec();
                eprintln!("failed to start {program}: {e}");
                std::process::exit(127);
            }
            Mode::SelfTest(probes) => {
                let results = crate::confine::probe(&spec, probes, &info, &facts);
                println!("{}", serde_json::to_string(&results).unwrap_or_default());
                std::process::exit(0);
            }
            Mode::ProcessProbe => {
                let _ = info;
                std::process::exit(process_probe(spec.limits.processes));
            }
        }
    }

    /// The process-limit probe: start sleeping children until a fork is
    /// refused (0) or [`PROCESS_PROBE_PAST`] past `limit` (1). The children
    /// end with the sandbox.
    fn process_probe(limit: u64) -> i32 {
        for _ in 0..limit + PROCESS_PROBE_PAST {
            // SAFETY: fork in a single-threaded process; the child only
            // sleeps and exits.
            match unsafe { libc::fork() } {
                -1 => return 0,
                0 => {
                    std::thread::sleep(Duration::from_secs(60));
                    // SAFETY: _exit in a forked child.
                    unsafe { libc::_exit(0) }
                }
                _ => {}
            }
        }
        1
    }

    /// PID 1 under `gvisor`: wait for the script as [`wait_for`] does, while
    /// tracing it and every task it starts (`PTRACE_O_TRACEFORK`,
    /// `TRACEVFORK`, `TRACECLONE`), so each new process or thread is seen
    /// stopped, before it runs. When one more would make the script's tasks
    /// more than `limit`, the run ends: PID 1 exits and the kernel ends every
    /// process of the namespace (`PTRACE_O_EXITKILL` too). gVisor counts
    /// `RLIMIT_NPROC` per user across its whole sandbox (the runner's
    /// threads and every other run's tasks included), so that limit cannot
    /// bound one run; this does, exactly.
    fn supervise(script: libc::pid_t, limit: u64) -> i32 {
        let mut status: libc::c_int = 0;
        // The script stops itself once it is traced (PTRACE_TRACEME, SIGSTOP).
        loop {
            // SAFETY: waitpid with a status pointer this function owns.
            let got = unsafe { libc::waitpid(script, &mut status, libc::__WALL) };
            if got == script {
                break;
            }
            if got < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                return SETUP_FAILED;
            }
        }
        if !libc::WIFSTOPPED(status) {
            return exit_code_of(status);
        }
        let options = libc::PTRACE_O_TRACEFORK
            | libc::PTRACE_O_TRACEVFORK
            | libc::PTRACE_O_TRACECLONE
            | libc::PTRACE_O_TRACEEXEC
            | libc::PTRACE_O_EXITKILL;
        // SAFETY: ptrace on the traced child, with integer arguments.
        if unsafe {
            libc::ptrace(
                libc::PTRACE_SETOPTIONS,
                script,
                std::ptr::null_mut::<libc::c_void>(),
                options as libc::c_ulong as *mut libc::c_void,
            )
        } != 0
        {
            eprintln!(
                "sandbox confinement failed: ptrace(PTRACE_SETOPTIONS): {}",
                std::io::Error::last_os_error()
            );
            return SETUP_FAILED;
        }
        let mut tasks = TaskCount::new(script, limit);
        resume(script, 0);
        loop {
            // SAFETY: waitpid with a status pointer this function owns.
            let got = unsafe { libc::waitpid(-1, &mut status, libc::__WALL) };
            if got < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return SETUP_FAILED;
            }
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                if got == script {
                    return exit_code_of(status);
                }
                tasks.ended(got);
                continue;
            }
            if !libc::WIFSTOPPED(status) {
                continue;
            }
            let event = (status >> 16) & 0xff;
            let signal = libc::WSTOPSIG(status);
            let mut deliver = 0;
            match event {
                libc::PTRACE_EVENT_FORK | libc::PTRACE_EVENT_VFORK | libc::PTRACE_EVENT_CLONE => {
                    if let Some(new) = event_message(got) {
                        tasks.started(new as libc::pid_t);
                    }
                }
                libc::PTRACE_EVENT_EXEC => {
                    // A thread other than the leader ran execve: it took the
                    // leader's id, and its own is gone.
                    if let Some(former) = event_message(got)
                        && former as libc::pid_t != got
                    {
                        tasks.ended(former as libc::pid_t);
                    }
                }
                0 => {
                    // A new task's first stop may come before its parent's
                    // event: it counts from whichever is seen first.
                    let new = tasks.started(got);
                    if !(signal == libc::SIGSTOP && new) && !group_stop(got) {
                        deliver = signal;
                    }
                }
                _ => {}
            }
            if tasks.over() {
                eprintln!("{PROCESS_LIMIT_MARK} ({limit} processes, threads included)");
                // Every other process of the namespace ends now, before PID 1
                // does: none is left stopped in the sandbox's process group
                // (whose orphaning would hang up its leader, `init`).
                // SAFETY: kill with integer arguments; from a PID namespace's
                // first process, -1 is every other process of the namespace.
                unsafe {
                    libc::kill(-1, libc::SIGKILL);
                }
                return PROCESS_LIMIT_EXCEEDED;
            }
            resume(got, deliver);
        }
    }

    /// The tasks (processes and threads) a traced script has.
    struct TaskCount {
        live: std::collections::HashSet<libc::pid_t>,
        limit: u64,
    }

    impl TaskCount {
        fn new(script: libc::pid_t, limit: u64) -> Self {
            Self {
                live: [script].into(),
                limit,
            }
        }
        /// Whether `pid` was not counted yet.
        fn started(&mut self, pid: libc::pid_t) -> bool {
            self.live.insert(pid)
        }
        fn ended(&mut self, pid: libc::pid_t) {
            self.live.remove(&pid);
        }
        fn over(&self) -> bool {
            self.live.len() as u64 > self.limit
        }
    }

    /// `PTRACE_GETEVENTMSG` of a task stopped at an event.
    fn event_message(pid: libc::pid_t) -> Option<libc::c_ulong> {
        let mut msg: libc::c_ulong = 0;
        // SAFETY: the kernel writes one unsigned long into `msg`.
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_GETEVENTMSG,
                pid,
                std::ptr::null_mut::<libc::c_void>(),
                &mut msg as *mut libc::c_ulong as *mut libc::c_void,
            )
        };
        (rc == 0).then_some(msg)
    }

    /// Whether a task's signal stop is a group stop (no signal to deliver):
    /// `PTRACE_GETSIGINFO` fails for one.
    fn group_stop(pid: libc::pid_t) -> bool {
        // SAFETY: the kernel writes one siginfo_t into `info`.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_GETSIGINFO,
                pid,
                std::ptr::null_mut::<libc::c_void>(),
                &mut info as *mut libc::siginfo_t as *mut libc::c_void,
            )
        };
        rc != 0
    }

    /// Let a stopped task run on, delivering `signal` (0: none).
    fn resume(pid: libc::pid_t, signal: libc::c_int) {
        // SAFETY: ptrace(PTRACE_CONT) with integer arguments; a task that is
        // gone answers ESRCH, which changes nothing here.
        unsafe {
            libc::ptrace(
                libc::PTRACE_CONT,
                pid,
                std::ptr::null_mut::<libc::c_void>(),
                signal as libc::c_long as *mut libc::c_void,
            );
        }
    }
}

// ============================================================================
// Not Linux: no sandbox, so nothing runs
// ============================================================================

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub(super) fn interface_addresses() -> Vec<IpAddr> {
        Vec::new()
    }

    pub(super) async fn start(
        _sandbox: &Sandbox,
        _spec: &InitSpec,
        _env: &HashMap<String, String>,
        _rules: Arc<Vec<egress::EgressRule>>,
    ) -> Result<Started, String> {
        Err("the sandbox needs Linux".to_string())
    }

    pub(super) async fn self_test(sandbox: &Sandbox) -> SandboxStatus {
        SandboxStatus {
            backend: sandbox.backend,
            memory_limit: sandbox.memory_limit(),
            checks: sandbox
                .backend
                .checks()
                .iter()
                .map(|c| (c.to_string(), "fail: the sandbox needs Linux".to_string()))
                .collect(),
            checked_at: Some(now_rfc3339()),
        }
    }
}

/// The entry point of `--sandbox-init` (Linux).
#[cfg(target_os = "linux")]
pub fn init_main(spec_json: &str) -> ! {
    imp::init_main(spec_json)
}

/// Not Linux: there is no sandbox to start.
#[cfg(not(target_os = "linux"))]
pub fn init_main(_spec_json: &str) -> ! {
    eprintln!("the sandbox needs Linux");
    std::process::exit(SETUP_FAILED)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A private root the container's seccomp profile refused, as init
    /// reports it (`rootfs`, then [`private_root_hint`]).
    fn seccomp_refusal() -> String {
        let error =
            format!("{PRIVATE_ROOT_FAILURE}mount /tmp/w: Operation not permitted (os error 1)");
        let hint = private_root_hint(&error).expect("a remedy");
        format!("sandbox set-up failed: {error}; {hint}\n")
    }

    #[test]
    fn a_refused_unshare_names_the_seccomp_profile_and_gvisors_release() {
        let error = format!("{UNSHARE_FAILURE}Operation not permitted (os error 1)");
        let hint = unshare_hint(&error).expect("a remedy");
        for named in [
            "seccomp profile",
            "RuntimeDefault",
            "20261123.1",
            "skill-runner-seccomp.json",
            "skillRunner.seccompProfile",
        ] {
            assert!(hint.contains(named), "{named}: {hint}");
        }
        // Explained once, and only what it explains.
        assert_eq!(unshare_hint(&format!("{error}; {hint}")), None);
        assert_eq!(
            unshare_hint(&format!(
                "{UNSHARE_FAILURE}No space left on device (os error 28)"
            )),
            None
        );
        assert_eq!(
            unshare_hint("id maps: Operation not permitted (os error 1)"),
            None
        );
    }

    #[test]
    fn a_private_root_that_cannot_be_built_names_its_cause_and_remedy() {
        let seccomp = seccomp_refusal();
        for named in [
            "seccomp profile refuses mount, umount2 or pivot_root",
            "skill-runner-seccomp.json",
            "skillRunner.seccompProfile",
            "gvisor backend",
        ] {
            assert!(seccomp.contains(named), "{named}: {seccomp}");
        }
        let lsm = private_root_hint(&format!(
            "{PRIVATE_ROOT_FAILURE}mount /tmp/w: Permission denied (os error 13)"
        ))
        .expect("a remedy");
        for named in [
            "AppArmor",
            "docker-default",
            "SELinux",
            "apparmor=unconfined",
            "gvisor",
        ] {
            assert!(lsm.contains(named), "{named}: {lsm}");
        }
        // Explained once: init's message, already with its remedy, is not
        // explained again by the runner.
        assert_eq!(private_root_hint(&seccomp), None);
        assert_eq!(
            private_root_hint(&format!("{PRIVATE_ROOT_FAILURE}x (os error 13); {lsm}")),
            None
        );
        // Another failure of the set-up, or another errno, is not explained
        // as the root's.
        assert_eq!(
            private_root_hint("id maps: Operation not permitted (os error 1)"),
            None
        );
        assert_eq!(
            private_root_hint(&format!(
                "{PRIVATE_ROOT_FAILURE}mount: No such file (os error 2)"
            )),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_sandbox_that_could_not_start_reports_its_whole_message_with_the_remedy() {
        // The first run on Docker Desktop with kernel 6.10.11: the init's
        // message was cut at 300 characters, before its remedy. Now the
        // longest: neither file-system layer, both causes and remedies.
        let root = seccomp_refusal();
        let root = root
            .trim_end()
            .strip_prefix("sandbox set-up failed: ")
            .expect("init's prefix");
        let why = crate::confine::LandlockSupport::absence(libc::EOPNOTSUPP);
        let stderr = format!(
            "sandbox confinement failed: {}\n",
            crate::confine::no_file_system_layer(root, &why)
        );
        let reason = unreported_self_test(125, stderr.as_bytes());
        assert!(reason.starts_with("the self-test reported nothing (exit 125): "));
        assert!(
            reason.ends_with("(BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor)"),
            "{reason}"
        );
        for named in [
            "skill-runner-seccomp.json",
            "lsm= boot parameter",
            "Linux 6.2",
        ] {
            assert!(reason.contains(named), "{named}: {reason}");
        }
        assert!(stderr.len() < 1200, "{}", stderr.len());
        assert!(!reason.contains("[cut:"));
    }

    #[test]
    fn the_cause_names_each_reason_once_after_its_checks_and_one_reason_for_all_once() {
        let mut s = SandboxStatus::unchecked(Backend::Native, test_memory_limit());
        assert_eq!(
            s.cause().as_deref(),
            Some("every check failed for one reason: not checked yet")
        );
        s.checked_at = Some(now_rfc3339());
        for c in NATIVE_CHECKS {
            s.checks.insert(c.into(), "pass".into());
        }
        assert_eq!(s.cause(), None);
        s.checks
            .insert("landlock".into(), "fail: no Landlock".into());
        s.checks
            .insert("egress_blocked".into(), "fail: no Landlock".into());
        s.checks.insert("pid_isolated".into(), "fail: other".into());
        assert_eq!(
            s.cause().as_deref(),
            Some("egress_blocked, landlock: no Landlock | pid_isolated: other")
        );
    }

    #[test]
    fn a_probe_that_writes_without_end_is_cut_and_says_so() {
        let long = "x".repeat(STDERR_EXCERPT_CHARS + 25);
        let cut = excerpt(&long);
        assert!(
            cut.ends_with(" [cut: 25 more characters]"),
            "{}",
            &cut[cut.len() - 40..]
        );
        assert_eq!(
            cut.chars().filter(|c| *c == 'x').count(),
            STDERR_EXCERPT_CHARS
        );
        assert_eq!(excerpt("  short\n"), "short");
        let verdict = process_limit_verdict(Backend::Native, 64, 9, &long);
        assert!(verdict.ends_with("[cut: 25 more characters]"));
    }

    #[test]
    fn an_unchecked_or_partly_failed_status_is_not_ready() {
        let mut s = SandboxStatus::unchecked(Backend::Native, test_memory_limit());
        assert!(!s.ready());
        s.checked_at = Some(now_rfc3339());
        for c in NATIVE_CHECKS {
            s.checks.insert(c.into(), "pass".into());
        }
        assert!(s.ready());
        s.checks
            .insert("landlock".into(), "fail: not enforced".into());
        assert!(!s.ready());
        assert_eq!(s.failed().len(), 1);
        s.checks.insert("landlock".into(), "pass (abi 5)".into());
        s.checks.remove("seccomp");
        assert!(!s.ready(), "a check that did not report is a failure");
    }

    #[test]
    fn the_timestamp_is_rfc3339() {
        let t = now_rfc3339();
        assert_eq!(t.len(), 20, "{t}");
        assert!(t.ends_with('Z') && t.as_bytes()[10] == b'T', "{t}");
    }

    fn test_memory_limit() -> crate::memcap::MemoryLimitStatus {
        crate::memcap::MemoryLimitStatus::of(Backend::Native, &Err("test".into()))
    }

    fn all_pass(backend: Backend) -> SandboxStatus {
        let mut s = SandboxStatus::unchecked(backend, test_memory_limit());
        s.checked_at = Some(now_rfc3339());
        for c in backend.checks() {
            s.checks.insert(c.to_string(), "pass".into());
        }
        s
    }

    #[test]
    fn each_backend_is_ready_only_on_its_own_checks() {
        assert!(all_pass(Backend::Native).ready());
        assert!(all_pass(Backend::Gvisor).ready());
        // gVisor has no Landlock: its checks name the runtime instead, and
        // every other native check stays, the private root's included.
        let g = Backend::Gvisor.checks();
        assert!(!g.contains(&"landlock"));
        assert!(g.contains(&"gvisor_runtime"));
        assert!(NATIVE_CHECKS.contains(&"private_root") && g.contains(&"private_root"));
        for c in NATIVE_CHECKS.iter().filter(|c| **c != "landlock") {
            assert!(g.contains(c), "{c}");
        }
        // A native result does not make a gvisor sandbox ready: its own
        // check is missing.
        let mut s = all_pass(Backend::Native);
        s.backend = Backend::Gvisor;
        assert!(!s.ready());
        let mut s = all_pass(Backend::Gvisor);
        s.checks
            .insert("gvisor_runtime".into(), "fail: not under gVisor".into());
        assert!(!s.ready());
        assert_eq!(all_checks().len(), 15);
        // Nor a gvisor result a native one: `landlock` is missing.
        let mut s = all_pass(Backend::Gvisor);
        s.backend = Backend::Native;
        assert!(!s.ready());
    }

    #[test]
    fn the_process_limit_holds_only_as_each_backend_holds_it() {
        let mark = format!("{PROCESS_LIMIT_MARK} (64 processes, threads included)\n");
        assert!(process_limit_verdict(Backend::Native, 64, 0, "").starts_with("pass"));
        assert!(
            process_limit_verdict(Backend::Gvisor, 64, PROCESS_LIMIT_EXCEEDED, &mark)
                .starts_with("pass")
        );
        for (backend, code, stderr) in [
            // Past the limit: not held.
            (Backend::Native, 1, ""),
            (Backend::Gvisor, 1, ""),
            // gvisor without PID 1's count (a probe that merely saw a fork
            // refused would be the sandbox-wide RLIMIT_NPROC, not the run's).
            (Backend::Gvisor, 0, ""),
            // The exit status alone, or the mark alone, is not PID 1's end.
            (Backend::Gvisor, PROCESS_LIMIT_EXCEEDED, ""),
            (Backend::Gvisor, 0, mark.as_str()),
            // Native has no tracing PID 1.
            (Backend::Native, PROCESS_LIMIT_EXCEEDED, mark.as_str()),
            (Backend::Native, SETUP_FAILED, "sandbox confinement failed"),
        ] {
            let v = process_limit_verdict(backend, 64, code, stderr);
            assert!(v.starts_with("fail"), "{backend:?} {code} {stderr:?}: {v}");
        }
    }

    #[test]
    fn the_backend_is_named_exactly() {
        assert_eq!(Backend::parse("native"), Some(Backend::Native));
        assert_eq!(Backend::parse("gvisor"), Some(Backend::Gvisor));
        for bad in ["", "GVISOR", "runsc", "firecracker", " gvisor", "none"] {
            assert_eq!(Backend::parse(bad), None, "{bad:?}");
        }
        for v in Backend::ACCEPTED {
            assert_eq!(Backend::parse(v).unwrap().as_str(), v);
        }
        assert_eq!(serde_json::to_value(Backend::Gvisor).unwrap(), "gvisor");
    }

    #[test]
    fn gvisor_is_recognised_only_by_its_own_marks() {
        let log = b"[    0.000000] Starting gVisor...\n[    0.1] Gathering forks...\n";
        assert_eq!(
            gvisor_evidence(Some(log), "6.8.0-1017-azure"),
            Some("kernel log")
        );
        assert_eq!(
            gvisor_evidence(None, "4.19.0-gvisor\n"),
            Some("kernel release")
        );
        // A host kernel: its log is refused to an unprivileged reader, or says
        // nothing of gVisor, and its release is its own.
        assert_eq!(gvisor_evidence(None, "6.8.0-1017-azure"), None);
        assert_eq!(
            gvisor_evidence(Some(b"[0.0] Linux version 6.8.0\n"), "6.8.0"),
            None
        );
        assert_eq!(gvisor_evidence(Some(b""), "4.4.0"), None);
        assert_eq!(gvisor_evidence(None, "6.1.0-gvisor-fake.x"), None);
    }

    #[test]
    fn the_apparmor_restriction_is_named_when_it_is_the_cause() {
        let refused = "id maps: /proc/self/uid_map: Operation not permitted (os error 1)";
        let hint = apparmor_userns_hint(Some("1\n"), refused).expect("named");
        assert!(
            hint.contains("kernel.apparmor_restrict_unprivileged_userns"),
            "{hint}"
        );
        assert!(hint.contains("Ubuntu 23.10"), "{hint}");
        assert!(hint.contains("sysctl -w kernel.apparmor_restrict_unprivileged_userns=0"));
        assert!(
            apparmor_userns_hint(Some("1"), "sethostname: Permission denied (os error 13)")
                .is_some()
        );
        // Not the cause: the restriction is off or absent, or the failure is
        // something else.
        assert_eq!(apparmor_userns_hint(Some("0\n"), refused), None);
        // Named once: an error that already carries the hint is left alone.
        let explained = format!("{refused}; {hint}");
        assert_eq!(apparmor_userns_hint(Some("1"), &explained), None);
        assert_eq!(apparmor_userns_hint(None, refused), None);
        assert_eq!(
            apparmor_userns_hint(Some("1"), "proxy socket: Address in use (os error 98)"),
            None
        );
    }
}
