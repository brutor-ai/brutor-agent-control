// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The kernel's own cap on a script's memory (the `native` backend).
//!
//! With a cgroup v2 subtree delegated to the runner's user, every sandbox
//! runs in a cgroup of its own whose `memory.max` is the script's memory
//! limit, with `memory.swap.max` 0 and `memory.oom.group` 1: the kernel
//! counts every page the sandbox's processes use together, at the moment
//! they use it, and when they need more than the limit it ends every one
//! of them (`oom_kill` in `memory.events`), which the runner reports as it
//! reports a script past its limit. However short a burst, it cannot pass
//! the limit: there is no reading to fall between. The runner's readings of
//! `/proc` (`memwatch`) then only report usage.
//!
//! Without one, each process is capped on its own (`RLIMIT_DATA`, set in
//! the sandbox before `execve`, `confine.rs`): at the limit plus what the
//! interpreters reserve and never use
//! ([`crate::memwatch::RESERVATION_ALLOWANCE`]: V8's code range for four
//! isolates and 256 MiB, 2304 MiB on x86_64 and 1280 MiB on aarch64), and the runner
//! sums the processes' use every 20 ms and stops the script past the
//! limit. A burst shorter than a reading can then pass the limit, up to
//! that per-process cap (and the container's memory).
//!
//! Why `RLIMIT_DATA` and not `RLIMIT_AS`: `RLIMIT_AS` counts address space
//! a process only reserves, and the runtimes reserve far more than they
//! use. Node 26 maps over 1 GiB of address space before a script's first line
//! (V8's code range and heap reservations) and 4 to 10 GiB more for each
//! WebAssembly memory (guard regions); Python 3.14 maps 14 MiB, and 64 MiB
//! more for each thread's malloc arena (590 MiB with eight threads, of
//! which it uses 5). A value that let both start would bound nothing a
//! script uses. `RLIMIT_DATA` counts only the writable private memory a
//! process maps, what it can actually fill: Node about 300 MiB at start on
//! aarch64 and 575 MiB on x86_64 (mostly V8's code range, per isolate:
//! tsx's loader thread doubles it), Python 6 MiB and 8 MiB per thread stack.
//!
//! Which mechanism is in force is decided once, when the runner starts,
//! and reported: on `/health` (`sandbox.memory_limit`), on `/metrics`
//! (`skill_runner_memory_limit_mechanism`) and in the log. A delegated
//! subtree is used only after a probe cgroup took every setting; otherwise
//! the reason is reported, never a silent fallback. Under the `gvisor`
//! backend the runner does not look, and reports `poll`: gVisor's cgroups
//! do not enforce memory limits, and its kernel does not apply
//! `RLIMIT_DATA` to `mmap` (only `RLIMIT_AS`), so the runner's readings and
//! the container's memory are what bound a script there.
//!
//! Delegation (what the runner looks for): its own cgroup, or that
//! cgroup's parent, writable by the runner's user (the directory,
//! `cgroup.procs` and `cgroup.subtree_control`) with the memory controller
//! available. When the runner is the only process of its cgroup (a
//! container's first process, a systemd service with `Delegate=yes`) it
//! moves itself into a leaf, `brutor-skill-runner`, and its sandboxes'
//! cgroups are that leaf's siblings; otherwise they are its own cgroup's
//! siblings. A container's cgroup file system is read-only unless the
//! runtime makes it writable (Docker `--security-opt writable-cgroups=true`)
//! and the container's cgroup is delegated to the runner's user.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::sandbox::Backend;

/// The name of the leaf the runner moves itself into.
pub const RUNNER_LEAF: &str = "brutor-skill-runner";

/// The prefix of each sandbox's cgroup (a ULID follows).
pub const RUN_PREFIX: &str = "brutor-run-";

/// How a script's memory limit is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mechanism {
    /// The kernel caps the sandbox's processes together (cgroup v2
    /// `memory.max`, no swap) and ends them at the limit.
    Cgroup,
    /// The kernel caps each process (`RLIMIT_DATA`, the limit plus the
    /// reservation allowance); the runner sums them every 20 ms.
    Rlimit,
    /// `gvisor`: the runner sums the processes every 20 ms; the container's
    /// memory bounds the rest (gVisor holds neither a cgroup's memory limit
    /// nor `RLIMIT_DATA` on `mmap`).
    Poll,
}

impl Mechanism {
    pub const ALL: [Mechanism; 3] = [Mechanism::Cgroup, Mechanism::Rlimit, Mechanism::Poll];

    pub const fn as_str(self) -> &'static str {
        match self {
            Mechanism::Cgroup => "cgroup",
            Mechanism::Rlimit => "rlimit",
            Mechanism::Poll => "poll",
        }
    }
}

/// What `/health` reports of the memory limit (`sandbox.memory_limit`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryLimitStatus {
    pub mechanism: Mechanism,
    /// `cgroup`: the cgroup the sandboxes' cgroups are made in. `rlimit`,
    /// `poll`: why no cgroup is used.
    pub detail: String,
}

impl MemoryLimitStatus {
    /// The status for a sandbox of `backend`, where `delegated` is the
    /// native backend's finding ([`delegated`]).
    pub fn of(backend: Backend, delegated: &Result<PathBuf, String>) -> Self {
        match (backend, delegated) {
            (Backend::Gvisor, _) => Self {
                mechanism: Mechanism::Poll,
                detail: "the gvisor backend: gVisor's cgroups do not enforce memory limits and \
                         its kernel does not apply RLIMIT_DATA to mmap; the runner's readings \
                         every 20 ms and the container's memory bound a script"
                    .to_string(),
            },
            (Backend::Native, Ok(dir)) => Self {
                mechanism: Mechanism::Cgroup,
                detail: dir.display().to_string(),
            },
            (Backend::Native, Err(why)) => Self {
                mechanism: Mechanism::Rlimit,
                detail: why.clone(),
            },
        }
    }
}

/// The unified hierarchy's path of a process, from its `/proc/<pid>/cgroup`
/// (the `0::<path>` line). `None`: no cgroup v2 hierarchy.
pub fn unified_path(proc_cgroup: &str) -> Option<&str> {
    proc_cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(|p| p.trim_end())
}

/// A cgroup2 mount, from `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgroup2Mount {
    /// The cgroup the mount shows at its mount point (`/` in a cgroup
    /// namespace's own mount).
    pub root: String,
    pub mount_point: PathBuf,
    pub read_only: bool,
}

/// The first cgroup2 mount in a `mountinfo`. Fields: id, parent,
/// major:minor, root, mount point, mount options, optional fields, `-`,
/// file system type, source, super options. (Paths with spaces are octal
/// escaped, `\040`.)
pub fn cgroup2_mount(mountinfo: &str) -> Option<Cgroup2Mount> {
    mountinfo.lines().find_map(|line| {
        let (before, after) = line.split_once(" - ")?;
        if after.split_whitespace().next()? != "cgroup2" {
            return None;
        }
        let f: Vec<&str> = before.split_whitespace().collect();
        let (root, mount_point, options) = (f.get(3)?, f.get(4)?, f.get(5)?);
        Some(Cgroup2Mount {
            root: unescape(root),
            mount_point: PathBuf::from(unescape(mount_point)),
            read_only: options.split(',').any(|o| o == "ro"),
        })
    })
}

fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The directory of the cgroup at `path` (from [`unified_path`]) under
/// `mount`, or `None` when the mount does not show it.
pub fn cgroup_dir(mount: &Cgroup2Mount, path: &str) -> Option<PathBuf> {
    let root = mount.root.trim_end_matches('/');
    let rest = if root.is_empty() {
        path
    } else {
        path.strip_prefix(root)?
    };
    if !(rest.is_empty() || rest.starts_with('/')) {
        return None;
    }
    let rest = rest.trim_start_matches('/');
    Some(if rest.is_empty() {
        mount.mount_point.clone()
    } else {
        mount.mount_point.join(rest)
    })
}

/// Whether a `cgroup.controllers` or `cgroup.subtree_control` names
/// `controller`.
pub fn names(list: &str, controller: &str) -> bool {
    list.split_whitespace().any(|c| c == controller)
}

/// What the runner found of the cgroup it runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    pub pid: u32,
    pub uid: u32,
    /// The runner's cgroup.
    pub own: PathBuf,
    /// Its `cgroup.controllers`.
    pub own_controllers: String,
    /// The processes of its `cgroup.procs`.
    pub own_procs: Vec<u32>,
    /// The directory, `cgroup.procs` and `cgroup.subtree_control` are
    /// writable by the runner.
    pub own_writable: bool,
    /// The parent cgroup, unless the runner's is the root of what it sees.
    pub parent: Option<ParentFacts>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentFacts {
    pub dir: PathBuf,
    pub controllers: String,
    pub subtree_control: String,
    pub writable: bool,
}

/// Where the sandboxes' cgroups go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// The runner is alone in its delegated cgroup: it moves into
    /// [`RUNNER_LEAF`] and enables the memory controller for the
    /// cgroup's children.
    Leaf { parent: PathBuf },
    /// The runner's cgroup holds other processes; its parent is delegated:
    /// the sandboxes' cgroups are its siblings.
    Sibling { parent: PathBuf, enable: bool },
}

/// Where the sandboxes' cgroups can go, or why nowhere.
pub fn plan(f: &Facts) -> Result<Plan, String> {
    let mut why = Vec::new();
    if !names(&f.own_controllers, "memory") {
        why.push(format!(
            "the memory controller is not available in the runner's cgroup {}",
            f.own.display()
        ));
    } else if !f.own_writable {
        why.push(format!(
            "the runner's cgroup {} is not delegated to its user (uid {}): the directory, \
             cgroup.procs and cgroup.subtree_control must be writable by it",
            f.own.display(),
            f.uid
        ));
    } else if f.own_procs != [f.pid] {
        why.push(format!(
            "the runner's cgroup {} holds {} other process(es), so it cannot hold the \
             sandboxes' cgroups (a cgroup with processes has no controllers for children)",
            f.own.display(),
            f.own_procs.iter().filter(|p| **p != f.pid).count()
        ));
    } else {
        return Ok(Plan::Leaf {
            parent: f.own.clone(),
        });
    }
    match &f.parent {
        None => why.push("its cgroup is the root of the hierarchy it sees".to_string()),
        Some(p) if !names(&p.controllers, "memory") => why.push(format!(
            "the memory controller is not available in its parent {}",
            p.dir.display()
        )),
        Some(p) if !p.writable => why.push(format!(
            "its parent {} is not delegated to it either",
            p.dir.display()
        )),
        Some(p) => {
            return Ok(Plan::Sibling {
                parent: p.dir.clone(),
                enable: !names(&p.subtree_control, "memory"),
            });
        }
    }
    Err(why.join("; "))
}

/// The OOM kills of a cgroup's `memory.events` (`oom_kill`, and
/// `oom_group_kill` when `memory.oom.group` killed the group).
pub fn oom_kills(events: &str) -> u64 {
    let field = |name: &str| {
        events
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    field("oom_kill").max(field("oom_group_kill"))
}

/// What a sandbox's cgroup recorded once its processes ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// The kernel ended the sandbox at its limit.
    pub over_limit: bool,
    /// The most memory the sandbox's processes used together
    /// (`memory.peak`, Linux 5.19), when the kernel reports it.
    pub peak: Option<u64>,
}

fn write(path: &Path, value: &str) -> Result<(), String> {
    std::fs::write(path, value).map_err(|e| format!("{}: {e}", path.display()))
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn writable(path: &Path) -> bool {
    rustix::fs::access(path, rustix::fs::Access::WRITE_OK).is_ok()
}

/// The facts of the runner's cgroup, read from `/proc` and the cgroup file
/// system.
fn facts() -> Result<Facts, String> {
    let proc_cgroup = read(Path::new("/proc/self/cgroup"))?;
    let path = unified_path(&proc_cgroup).ok_or(
        "the host has no cgroup v2 hierarchy (cgroup v1 only): the kernel cannot cap a group \
         of processes the runner can delegate",
    )?;
    let mountinfo = read(Path::new("/proc/self/mountinfo"))?;
    let mount = cgroup2_mount(&mountinfo).ok_or("no cgroup2 file system is mounted")?;
    if mount.read_only {
        return Err(read_only_reason(&mount.mount_point));
    }
    let own = cgroup_dir(&mount, path).ok_or_else(|| {
        format!(
            "the runner's cgroup {path} is outside the cgroup file system mounted at {}",
            mount.mount_point.display()
        )
    })?;
    let own_procs = read(&own.join("cgroup.procs"))?
        .split_whitespace()
        .filter_map(|p| p.parse().ok())
        .collect();
    let parent = (own != mount.mount_point)
        .then(|| own.parent().map(Path::to_path_buf))
        .flatten()
        .map(|dir| ParentFacts {
            controllers: read(&dir.join("cgroup.controllers")).unwrap_or_default(),
            subtree_control: read(&dir.join("cgroup.subtree_control")).unwrap_or_default(),
            writable: writable(&dir)
                && writable(&dir.join("cgroup.procs"))
                && writable(&dir.join("cgroup.subtree_control")),
            dir,
        });
    Ok(Facts {
        pid: std::process::id(),
        uid: rustix::process::getuid().as_raw(),
        own_controllers: read(&own.join("cgroup.controllers")).unwrap_or_default(),
        own_writable: writable(&own)
            && writable(&own.join("cgroup.procs"))
            && writable(&own.join("cgroup.subtree_control")),
        own_procs,
        own,
        parent,
    })
}

/// Carry out `plan`: the directory the sandboxes' cgroups go in.
fn apply(plan: &Plan) -> Result<PathBuf, String> {
    match plan {
        Plan::Leaf { parent } => {
            let leaf = parent.join(RUNNER_LEAF);
            match std::fs::create_dir(&leaf) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("{}: {e}", leaf.display())),
            }
            // Every thread of the runner moves with it.
            write(&leaf.join("cgroup.procs"), &std::process::id().to_string())?;
            // A process the container runtime starts in the meantime (a
            // health check's) joins the runner's cgroup for a moment: the
            // controller cannot be enabled while it is there.
            let control = parent.join("cgroup.subtree_control");
            let mut last = String::new();
            for _ in 0..50 {
                match std::fs::write(&control, "+memory") {
                    Ok(()) => return Ok(parent.clone()),
                    Err(e) => last = format!("{}: {e}", control.display()),
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(last)
        }
        Plan::Sibling { parent, enable } => {
            if *enable {
                write(&parent.join("cgroup.subtree_control"), "+memory")?;
            }
            Ok(parent.clone())
        }
    }
}

/// Whether the host has swap (`SwapTotal` of `/proc/meminfo` above 0).
fn host_has_swap() -> bool {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|m| {
            m.lines()
                .find_map(|l| l.strip_prefix("SwapTotal:"))
                .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
        })
        .is_some_and(|kib| kib > 0)
}

/// A sandbox's cgroup: made with its limits, joined by the sandbox's first
/// process before it runs anything, killed and removed when dropped.
#[derive(Debug)]
pub struct ScriptCgroup {
    dir: PathBuf,
    procs: std::fs::File,
}

impl ScriptCgroup {
    /// A new cgroup under `parent` that holds what its processes use
    /// together to `limit` bytes, without swap, and ends them all at it.
    pub fn create(parent: &Path, limit: u64) -> Result<Self, String> {
        let dir = parent.join(format!(
            "{RUN_PREFIX}{}",
            ulid::Ulid::new().to_string().to_ascii_lowercase()
        ));
        std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let made = Self::limit(&dir, limit).and_then(|()| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(dir.join("cgroup.procs"))
                .map_err(|e| format!("{}/cgroup.procs: {e}", dir.display()))
        });
        match made {
            Ok(procs) => Ok(Self { dir, procs }),
            Err(e) => {
                let _ = std::fs::remove_dir(&dir);
                Err(e)
            }
        }
    }

    fn limit(dir: &Path, limit: u64) -> Result<(), String> {
        // No swap: what the limit holds cannot move out of it. Without swap
        // accounting (no memory.swap.max) only a host without swap will do.
        let swap = dir.join("memory.swap.max");
        if swap.exists() {
            write(&swap, "0")?;
        } else if host_has_swap() {
            return Err(
                "the host has swap the kernel does not account to cgroups (no \
                 memory.swap.max): a script's memory could pass its limit into swap"
                    .to_string(),
            );
        }
        write(&dir.join("memory.max"), &limit.to_string())?;
        let set = read(&dir.join("memory.max"))?;
        if set.trim().parse::<u64>().ok() != Some(limit / 4096 * 4096)
            && set.trim().parse::<u64>().ok() != Some(limit)
        {
            return Err(format!("memory.max reads {} after {limit}", set.trim()));
        }
        write(&dir.join("memory.oom.group"), "1")?;
        read(&dir.join("memory.events")).map(|_| ())
    }

    /// The descriptor of its `cgroup.procs`, open for writing: the
    /// sandbox's first process writes `0` to it (itself) before `execve`.
    pub fn procs_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self.procs.as_raw_fd()
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// What the cgroup recorded (read once its processes have ended).
    pub fn outcome(&self) -> Outcome {
        Outcome {
            over_limit: read(&self.dir.join("memory.events"))
                .map(|e| oom_kills(&e) > 0)
                .unwrap_or(false),
            peak: read(&self.dir.join("memory.peak"))
                .ok()
                .and_then(|p| p.trim().parse().ok()),
        }
    }
}

impl Drop for ScriptCgroup {
    fn drop(&mut self) {
        // Anything left of the sandbox ends (cgroup.kill, Linux 5.14), then
        // the cgroup goes once it is empty: off the runtime's threads.
        let _ = std::fs::write(self.dir.join("cgroup.kill"), "1");
        let dir = std::mem::take(&mut self.dir);
        let _ = std::thread::Builder::new()
            .name("cgroup-rmdir".into())
            .spawn(move || {
                for _ in 0..500 {
                    match std::fs::remove_dir(&dir) {
                        Ok(()) => return,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                        Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
                    }
                }
                tracing::warn!(cgroup = %dir.display(), "a sandbox's cgroup could not be removed");
            });
    }
}

/// Check that `parent` takes a sandbox's settings: a probe cgroup made
/// with every one of them, then removed.
fn verify(parent: &Path) -> Result<(), String> {
    let probe = ScriptCgroup::create(parent, 16 * 1024 * 1024)?;
    drop(probe);
    Ok(())
}

/// Find and set up the delegated subtree (once per process).
fn detect() -> Result<PathBuf, String> {
    let facts = facts()?;
    let plan = plan(&facts)?;
    let parent = apply(&plan)?;
    verify(&parent)?;
    Ok(parent)
}

/// What the runner logs at its start when each process is capped on its own.
const RLIMIT_MESSAGE: &str = "script memory: no delegated cgroup v2 subtree; each process is \
     capped (RLIMIT_DATA, the limit plus allowance_mib) and the runner sums them every 20 ms, \
     so a burst shorter than that can pass the limit";

/// The words of the reason [`read_only_reason`] gives, by which
/// [`rlimit_is_expected`] knows it.
const READ_ONLY_MARK: &str = "is read-only (a container's is, unless the runtime makes it writable";

/// Why a read-only cgroup file system at `mount_point` delegates nothing.
fn read_only_reason(mount_point: &Path) -> String {
    format!(
        "the cgroup file system at {} {READ_ONLY_MARK}, e.g. Docker --security-opt \
         writable-cgroups=true, and the container's cgroup is delegated to the runner's user)",
        mount_point.display()
    )
}

/// Whether the rlimit mechanism is the design rather than a surprise: in a
/// container whose cgroup file system is read-only (Docker's and Compose's
/// default, which the packages keep: a writable one needs a runtime option
/// and a delegated cgroup) each process is capped by RLIMIT_DATA and the
/// runner's 20 ms readings, as documented, so the runner says so at INFO.
/// Every other reason (no cgroup v2, a delegation that was meant and did not
/// work) is a WARN: the operator may have expected the kernel's cap.
pub fn rlimit_is_expected(why: &str) -> bool {
    why.contains(READ_ONLY_MARK)
}

static DELEGATED: std::sync::OnceLock<Result<PathBuf, String>> = std::sync::OnceLock::new();

/// The native backend's finding, made at the first call and logged:
/// the cgroup the sandboxes' cgroups are made in, or why there is none.
pub fn delegated() -> &'static Result<PathBuf, String> {
    DELEGATED.get_or_init(|| {
        let found = if cfg!(target_os = "linux") {
            detect()
        } else {
            Err("the sandbox needs Linux".to_string())
        };
        match &found {
            Ok(dir) => tracing::info!(
                mechanism = "cgroup",
                cgroup = %dir.display(),
                "script memory: the kernel caps each sandbox at its limit (cgroup v2 memory.max, no swap)"
            ),
            // The same facts at either level; the level says whether they
            // are the design or a surprise (`rlimit_is_expected`).
            Err(why) if rlimit_is_expected(why) => tracing::info!(
                mechanism = "rlimit",
                reason = %why,
                allowance_mib = crate::memwatch::RESERVATION_ALLOWANCE_MIB,
                "{RLIMIT_MESSAGE}"
            ),
            Err(why) => tracing::warn!(
                mechanism = "rlimit",
                reason = %why,
                allowance_mib = crate::memwatch::RESERVATION_ALLOWANCE_MIB,
                "{RLIMIT_MESSAGE}"
            ),
        }
        found
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_only_cgroup_file_system_is_the_expected_rlimit_and_nothing_else_is() {
        let ro = read_only_reason(Path::new("/sys/fs/cgroup"));
        assert!(ro.contains("/sys/fs/cgroup is read-only"), "{ro}");
        assert!(ro.contains("writable-cgroups=true"), "the facts stay: {ro}");
        assert!(rlimit_is_expected(&ro));
        for other in [
            "the host has no cgroup v2 hierarchy (cgroup v1 only): the kernel cannot cap a group \
             of processes the runner can delegate",
            "no cgroup2 file system is mounted",
            "memory.max reads max after 1048576",
            "the sandbox needs Linux",
        ] {
            assert!(!rlimit_is_expected(other), "{other}");
        }
    }

    #[test]
    fn the_unified_path_is_the_0_line() {
        assert_eq!(unified_path("0::/\n"), Some("/"));
        assert_eq!(
            unified_path("12:memory:/x\n0::/system.slice/brutor.service\n"),
            Some("/system.slice/brutor.service")
        );
        assert_eq!(unified_path("12:memory:/x\n1:name=systemd:/y\n"), None);
    }

    #[test]
    fn the_cgroup2_mount_and_its_options_are_read() {
        let mi = "\
24 30 0:22 / /sys rw,nosuid shared:7 - sysfs sysfs rw
136 135 0:41 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw
";
        let m = cgroup2_mount(mi).unwrap();
        assert_eq!(m.root, "/");
        assert_eq!(m.mount_point, PathBuf::from("/sys/fs/cgroup"));
        assert!(m.read_only);
        let rw = "35 24 0:30 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:9 - cgroup2 cgroup2 rw,nsdelegate";
        assert!(!cgroup2_mount(rw).unwrap().read_only);
        // A bind mount of a sub-tree, with an escaped space.
        let sub = "40 24 0:30 /a\\040b /mnt/cg rw - cgroup2 none rw";
        let m = cgroup2_mount(sub).unwrap();
        assert_eq!(m.root, "/a b");
        assert_eq!(cgroup_dir(&m, "/a b/c"), Some(PathBuf::from("/mnt/cg/c")));
        assert_eq!(cgroup_dir(&m, "/a b"), Some(PathBuf::from("/mnt/cg")));
        assert_eq!(cgroup_dir(&m, "/a bc"), None);
        assert_eq!(cgroup_dir(&m, "/other"), None);
        assert!(cgroup2_mount("24 30 0:22 / /sys rw - sysfs sysfs rw").is_none());
    }

    #[test]
    fn the_cgroup_dir_under_a_namespace_root() {
        let m = Cgroup2Mount {
            root: "/".into(),
            mount_point: "/sys/fs/cgroup".into(),
            read_only: false,
        };
        assert_eq!(cgroup_dir(&m, "/"), Some(PathBuf::from("/sys/fs/cgroup")));
        assert_eq!(
            cgroup_dir(&m, "/system.slice/x.service"),
            Some(PathBuf::from("/sys/fs/cgroup/system.slice/x.service"))
        );
    }

    fn facts() -> Facts {
        Facts {
            pid: 7,
            uid: 10001,
            own: "/sys/fs/cgroup".into(),
            own_controllers: "cpuset cpu io memory pids".into(),
            own_procs: vec![7],
            own_writable: true,
            parent: None,
        }
    }

    fn parent(writable: bool, subtree: &str) -> ParentFacts {
        ParentFacts {
            dir: "/sys/fs/cgroup/ci".into(),
            controllers: "cpu memory pids".into(),
            subtree_control: subtree.into(),
            writable,
        }
    }

    #[test]
    fn alone_in_a_delegated_cgroup_the_runner_takes_a_leaf() {
        assert_eq!(
            plan(&facts()),
            Ok(Plan::Leaf {
                parent: "/sys/fs/cgroup".into()
            })
        );
    }

    #[test]
    fn with_other_processes_a_delegated_parent_holds_the_sandboxes() {
        let mut f = facts();
        f.own = "/sys/fs/cgroup/ci/tests".into();
        f.own_procs = vec![3, 7, 9];
        f.parent = Some(parent(true, "memory pids"));
        assert_eq!(
            plan(&f),
            Ok(Plan::Sibling {
                parent: "/sys/fs/cgroup/ci".into(),
                enable: false
            })
        );
        f.parent = Some(parent(true, "pids"));
        assert_eq!(
            plan(&f),
            Ok(Plan::Sibling {
                parent: "/sys/fs/cgroup/ci".into(),
                enable: true
            })
        );
        f.parent = Some(parent(false, "memory"));
        let why = plan(&f).unwrap_err();
        assert!(why.contains("holds 2 other process(es)"), "{why}");
        assert!(why.contains("not delegated to it either"), "{why}");
    }

    #[test]
    fn every_reason_for_no_cgroup_is_named() {
        let mut f = facts();
        f.own_writable = false;
        let why = plan(&f).unwrap_err();
        assert!(
            why.contains("not delegated to its user (uid 10001)"),
            "{why}"
        );
        assert!(why.contains("root of the hierarchy"), "{why}");
        let mut f = facts();
        f.own_controllers = "cpu pids".into();
        let why = plan(&f).unwrap_err();
        assert!(why.contains("memory controller is not available"), "{why}");
        let mut f = facts();
        f.own_writable = false;
        f.parent = Some(ParentFacts {
            controllers: "cpu".into(),
            ..parent(true, "")
        });
        let why = plan(&f).unwrap_err();
        assert!(why.contains("not available in its parent"), "{why}");
    }

    #[test]
    fn oom_kills_are_read_from_memory_events() {
        let none = "low 0\nhigh 0\nmax 12\noom 0\noom_kill 0\noom_group_kill 0\n";
        assert_eq!(oom_kills(none), 0);
        let killed = "low 0\nhigh 0\nmax 40\noom 1\noom_kill 3\noom_group_kill 1\n";
        assert_eq!(oom_kills(killed), 3);
        // A kernel before oom_group_kill.
        assert_eq!(oom_kills("oom 1\noom_kill 1\n"), 1);
        assert_eq!(oom_kills(""), 0);
    }

    #[test]
    fn the_status_names_the_mechanism_and_why() {
        let ok: Result<PathBuf, String> = Ok("/sys/fs/cgroup".into());
        let no: Result<PathBuf, String> = Err("read-only".into());
        let s = MemoryLimitStatus::of(Backend::Native, &ok);
        assert_eq!(s.mechanism, Mechanism::Cgroup);
        assert_eq!(s.detail, "/sys/fs/cgroup");
        let s = MemoryLimitStatus::of(Backend::Native, &no);
        assert_eq!(s.mechanism, Mechanism::Rlimit);
        assert_eq!(s.detail, "read-only");
        assert_eq!(
            serde_json::to_value(&s).unwrap()["mechanism"],
            serde_json::json!("rlimit")
        );
        let s = MemoryLimitStatus::of(Backend::Gvisor, &ok);
        assert_eq!(s.mechanism, Mechanism::Poll);
        assert!(s.detail.contains("gVisor"), "{}", s.detail);
        assert_eq!(
            serde_json::to_value(&s).unwrap()["mechanism"],
            serde_json::json!("poll")
        );
    }
}
