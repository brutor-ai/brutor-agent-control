// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The last layers a script's process puts on itself before `execve`
//! (Linux): no core dumps, no capabilities, `no_new_privs`, Landlock and a
//! seccomp allow-list. Also the self-test's probes, which run after the same
//! layers in place of a script.

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use crate::egress::PROXY_PORT;
use crate::sandbox::{Backend, InitSpec, Probes};

/// What the self-test compares about the sandbox's network namespace, read by
/// `init` after it entered the namespaces and before any confinement (the
/// gvisor backend's root has no /proc, and the seccomp filter refuses the
/// netlink socket that lists interfaces).
#[derive(Debug, Clone, Default)]
pub struct NamespaceFacts {
    /// `readlink /proc/self/ns/net`.
    pub netns: Option<String>,
    /// The names of the namespace's interfaces that are up. (A new network
    /// namespace may hold the kernel's fallback tunnel devices, down and
    /// without an address; only loopback is up.)
    pub interfaces: Vec<String>,
}

impl NamespaceFacts {
    pub fn read() -> Self {
        let netns = std::fs::read_link("/proc/self/ns/net")
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        let mut interfaces: Vec<String> = Vec::new();
        // SAFETY: getifaddrs fills a linked list read here and freed with
        // freeifaddrs.
        unsafe {
            let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
            if libc::getifaddrs(&mut list) == 0 {
                let mut cur = list;
                while !cur.is_null() {
                    let up = (*cur).ifa_flags & libc::IFF_UP as libc::c_uint != 0;
                    if up && !(*cur).ifa_name.is_null() {
                        let name = std::ffi::CStr::from_ptr((*cur).ifa_name)
                            .to_string_lossy()
                            .into_owned();
                        if !interfaces.contains(&name) {
                            interfaces.push(name);
                        }
                    }
                    cur = (*cur).ifa_next;
                }
                libc::freeifaddrs(list);
            }
        }
        Self { netns, interfaces }
    }
}

/// What confinement achieved, for the self-test.
#[derive(Debug, Clone)]
pub struct Confined {
    /// The Landlock ABI of the running kernel.
    pub landlock_abi: i64,
    pub landlock_status: &'static str,
}

/// The highest Landlock ABI the runner knows how to use: 9 (Linux 7.1), whose
/// file rules also cover connecting to a pathname Unix socket.
const LANDLOCK_ABI: ABI = ABI::V9;

/// The lowest Landlock ABI the `native` backend runs on: 3 (Linux 6.2).
/// Below it the self-test fails (every run is refused, `/health` answers
/// 503) and so does every run's own confinement, whatever the self-test
/// said.
///
/// Why 3: it is the highest ABI whose rights no other layer of the sandbox
/// provides. ABI 3 mediates `truncate(2)` (and `O_TRUNC`): without it a
/// script could truncate any file the runner's user may write, which on the
/// native backend is every run's and every tenant's (all run as one user on
/// one file system). Every right after it is also held by another layer
/// the self-test checks on its own:
///
/// * TCP bind and connect (ABI 4, Linux 6.7): the sandbox's network
///   namespace, loopback only, with the egress proxy its one way out
///   (`network_namespace`, `egress_blocked`, `core_unreachable`);
/// * device ioctls (ABI 5, Linux 6.10): the seccomp list of ioctl requests
///   (`seccomp`);
/// * abstract Unix socket and signal scoping (ABI 6, Linux 6.12): the
///   network namespace (abstract sockets are per network namespace) and the
///   PID namespace (no other process to signal);
/// * pathname Unix sockets (ABI 9, Linux 7.1): before it, a script could
///   connect to a socket in another run's TMPDIR if it knew the path, which
///   is a random name in a folder it cannot list (THREAT-MODEL.md, residual
///   risks). From ABI 9 it can reach no socket outside its own directories.
///
/// Every right the kernel has is used ([`LANDLOCK_ABI`]); those the kernel
/// lacks above the floor are named in the self-test's `landlock` result.
pub const LANDLOCK_ABI_FLOOR: i64 = 3;

/// The ABI from which Landlock mediates pathname Unix sockets (Linux 7.1).
pub const LANDLOCK_ABI_UNIX_SOCKETS: i64 = 9;

/// Why a kernel of Landlock ABI `abi` (negative or 0: none) cannot run the
/// native backend, or `None` when it can.
pub fn landlock_floor_refusal(abi: i64) -> Option<String> {
    if abi >= LANDLOCK_ABI_FLOOR {
        return None;
    }
    let have = if abi < 1 {
        "this kernel has no Landlock (or it is not enabled: add landlock to the lsm= boot \
         parameter)"
            .to_string()
    } else {
        format!("this kernel's Landlock is ABI {abi}")
    };
    Some(format!(
        "{have}, below the native backend's floor of ABI {LANDLOCK_ABI_FLOOR} (Linux 6.2): \
         without it truncate(2) is not confined and a script could truncate another run's \
         or tenant's files; run the runner on Linux 6.2 or later, or use the gvisor backend \
         (BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor)"
    ))
}

/// The self-test's `landlock` result for a kernel of ABI `abi`: a failure
/// below [`LANDLOCK_ABI_FLOOR`]; otherwise a pass that names each right the
/// kernel lacks and the layer that holds it instead.
pub fn landlock_verdict(abi: i64, status: &str) -> String {
    if let Some(why) = landlock_floor_refusal(abi) {
        return format!("fail: {why}");
    }
    if status == "not enforced" {
        return "fail: landlock is not enforced by this kernel".to_string();
    }
    let lacking: Vec<&str> = [
        (4, "TCP (Linux 6.7; the network namespace stands in)"),
        (
            5,
            "device ioctl (Linux 6.10; the seccomp ioctl list stands in)",
        ),
        (
            6,
            "abstract Unix socket and signal scoping (Linux 6.12; the network and PID \
             namespaces stand in)",
        ),
        (
            LANDLOCK_ABI_UNIX_SOCKETS,
            "pathname Unix socket (Linux 7.1; another run's TMPDIR is a random name in a \
             folder no script can list)",
        ),
    ]
    .into_iter()
    .filter(|(since, _)| abi < *since)
    .map(|(_, what)| what)
    .collect();
    if lacking.is_empty() {
        format!("pass (abi {abi})")
    } else {
        format!(
            "pass (abi {abi}; rules this kernel does not have: {})",
            lacking.join("; ")
        )
    }
}

fn kernel_landlock_abi() -> i64 {
    // landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
    // SAFETY: the version query takes no pointer the kernel writes to.
    unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            1u32,
        )
    }
}

fn last_error(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

/// Every capability gone: bounding set, ambient set, then the process's own.
fn drop_capabilities() -> Result<(), String> {
    // SAFETY: prctl/capset with integer arguments and structs this function
    // owns.
    unsafe {
        for cap in 0..=63 {
            if libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) != 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINVAL) {
                    break; // past the last capability of this kernel
                }
                return Err(format!("PR_CAPBSET_DROP {cap}: {e}"));
            }
        }
        if libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        ) != 0
        {
            return Err(last_error("PR_CAP_AMBIENT_CLEAR_ALL"));
        }
        #[repr(C)]
        struct Header {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct Data {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let mut header = Header {
            version: 0x2008_0522, // _LINUX_CAPABILITY_VERSION_3
            pid: 0,
        };
        let data = [Data {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        if libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) != 0 {
            return Err(last_error("capset"));
        }
    }
    Ok(())
}

fn landlock(spec: &InitSpec) -> Result<Confined, String> {
    // Checked for every run, not only by the self-test: below the floor no
    // script starts.
    let kernel = kernel_landlock_abi();
    if let Some(why) = landlock_floor_refusal(kernel) {
        return Err(format!("landlock: {why}"));
    }
    let abi = LANDLOCK_ABI;
    let read_exec = AccessFs::Execute | AccessFs::ReadFile | AccessFs::ReadDir;
    let workspace =
        AccessFs::from_all(abi) & !AccessFs::Execute & !AccessFs::MakeChar & !AccessFs::MakeBlock;
    let device = AccessFs::ReadFile | AccessFs::WriteFile;
    // The floor's file rights are required (the ruleset is refused without
    // them); every right after it is used where the kernel has it.
    let mut created = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V3))
        .map_err(|e| format!("landlock: {e}"))?
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| format!("landlock: {e}"))?
        .handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)
        .map_err(|e| format!("landlock: {e}"))?
        .scope(Scope::AbstractUnixSocket | Scope::Signal)
        .map_err(|e| format!("landlock: {e}"))?
        .create()
        .map_err(|e| format!("landlock: {e}"))?;
    for path in &spec.read_exec {
        let fd = PathFd::new(path).map_err(|e| format!("landlock {}: {e}", path.display()))?;
        created = created
            .add_rule(PathBeneath::new(fd, read_exec))
            .map_err(|e| format!("landlock {}: {e}", path.display()))?;
    }
    for path in &spec.devices {
        let fd = PathFd::new(path).map_err(|e| format!("landlock {}: {e}", path.display()))?;
        created = created
            .add_rule(PathBeneath::new(fd, device))
            .map_err(|e| format!("landlock {}: {e}", path.display()))?;
    }
    for own in spec.scratch.iter().chain(spec.home.iter()) {
        let fd = PathFd::new(own).map_err(|e| format!("landlock {}: {e}", own.display()))?;
        created = created
            .add_rule(PathBeneath::new(fd, workspace))
            .map_err(|e| format!("landlock {}: {e}", own.display()))?;
    }
    // The run's code: read, never written, never executed (an interpreter
    // reads its script; nothing in it is a program of its own).
    let fd = PathFd::new(&spec.code).map_err(|e| format!("landlock code: {e}"))?;
    created = created
        .add_rule(PathBeneath::new(fd, AccessFs::ReadFile | AccessFs::ReadDir))
        .map_err(|e| format!("landlock code: {e}"))?;
    let fd = PathFd::new(&spec.workspace).map_err(|e| format!("landlock workspace: {e}"))?;
    created = created
        .add_rule(PathBeneath::new(fd, workspace))
        .map_err(|e| format!("landlock workspace: {e}"))?
        .add_rule(NetPort::new(PROXY_PORT, AccessNet::ConnectTcp))
        .map_err(|e| format!("landlock net: {e}"))?;
    let status = created
        .restrict_self()
        .map_err(|e| format!("landlock: {e}"))?;
    let landlock_status = match status.ruleset {
        RulesetStatus::FullyEnforced => "fully enforced",
        RulesetStatus::PartiallyEnforced => "partially enforced",
        RulesetStatus::NotEnforced => {
            return Err("landlock is not enforced by this kernel".into());
        }
    };
    Ok(Confined {
        landlock_abi: kernel,
        landlock_status,
    })
}

/// Namespace-creating clone/unshare flags.
const NAMESPACE_FLAGS: u64 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWCGROUP) as u64
    | 0x80; // CLONE_NEWTIME

/// The syscalls a script may make, as plain allows. Built on the default
/// container allow-list, less what reaches across a namespace or into the
/// kernel's attack surface: `ptrace`, `process_vm_*`, `mount` and the other
/// mount calls, `pivot_root`, `chroot`, `setns`, `keyctl`/`add_key`/
/// `request_key`, `bpf`, `perf_event_open`, `userfaultfd`, `io_uring_*`,
/// `kexec_*`, module loading, `open_by_handle_at`, `name_to_handle_at`,
/// `syslog`, clock and time setting, `swapon`/`swapoff`, `reboot`, `acct`,
/// `quotactl`, `fanotify_*`, `mknod*`, `personality`, `vhangup`; and, unlike
/// the container default, the set-id calls (`setuid`, `setgid`, `setreuid`,
/// `setregid`, `setresuid`, `setresgid`, `setfsuid`, `setfsgid`,
/// `setgroups`: a script has one identity and no reason to change it) and
/// `memfd_create` (an anonymous file to run code from, a staple of in-memory
/// loaders; no interpreter the runner ships needs it), and System V IPC
/// (`shm*`, `msg*`, `sem*`): a shared-memory segment or a message queue
/// outlives the process that made it and is in none's memory, so a script
/// could hold memory past its limit with it; no interpreter the runner
/// ships uses it. Nor the extended-attribute writes (`setxattr`,
/// `lsetxattr`, `fsetxattr`): data a script keeps in them is in no file's
/// size, so the workspace limits (`quota.rs`) would not see it; no
/// interpreter the runner ships needs them (Python's `shutil.copy2` passes
/// over the refusal).
/// `socket`, `socketpair`, `clone` and `unshare` are allowed with conditions
/// (below), and `ioctl` only with the requests of [`ALLOWED_IOCTLS`].
#[rustfmt::skip]
fn allowed_syscalls() -> Vec<i64> {
    let mut v: Vec<i64> = vec![
        libc::SYS_accept, libc::SYS_accept4, libc::SYS_bind, libc::SYS_brk, libc::SYS_capget,
        libc::SYS_capset, libc::SYS_chdir, libc::SYS_clock_getres, libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep, libc::SYS_close, libc::SYS_close_range, libc::SYS_connect,
        libc::SYS_copy_file_range, libc::SYS_dup, libc::SYS_dup3, libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl, libc::SYS_epoll_pwait, libc::SYS_epoll_pwait2, libc::SYS_eventfd2,
        libc::SYS_execve, libc::SYS_execveat, libc::SYS_exit, libc::SYS_exit_group,
        libc::SYS_faccessat, libc::SYS_faccessat2, libc::SYS_fallocate,
        libc::SYS_fchdir, libc::SYS_fchmod, libc::SYS_fchmodat, libc::SYS_fchown,
        libc::SYS_fchownat, libc::SYS_fcntl, libc::SYS_fdatasync, libc::SYS_fgetxattr,
        libc::SYS_flistxattr, libc::SYS_flock, libc::SYS_fremovexattr,
        libc::SYS_fstat, libc::SYS_fstatfs, libc::SYS_fsync, libc::SYS_ftruncate, libc::SYS_futex,
        libc::SYS_get_robust_list, libc::SYS_getcpu, libc::SYS_getcwd, libc::SYS_getdents64,
        libc::SYS_getegid, libc::SYS_geteuid, libc::SYS_getgid, libc::SYS_getgroups,
        libc::SYS_getitimer, libc::SYS_getpeername, libc::SYS_getpgid, libc::SYS_getpid,
        libc::SYS_getppid, libc::SYS_getpriority, libc::SYS_getrandom, libc::SYS_getresgid,
        libc::SYS_getresuid, libc::SYS_getrlimit, libc::SYS_getrusage, libc::SYS_getsid,
        libc::SYS_getsockname, libc::SYS_getsockopt, libc::SYS_gettid, libc::SYS_gettimeofday,
        libc::SYS_getuid, libc::SYS_getxattr, libc::SYS_inotify_add_watch,
        libc::SYS_inotify_init1, libc::SYS_inotify_rm_watch, libc::SYS_io_cancel,
        libc::SYS_io_destroy, libc::SYS_io_getevents, libc::SYS_io_setup,
        libc::SYS_io_submit, libc::SYS_ioctl, libc::SYS_kill, libc::SYS_landlock_add_rule,
        libc::SYS_landlock_create_ruleset, libc::SYS_landlock_restrict_self, libc::SYS_lgetxattr,
        libc::SYS_linkat, libc::SYS_listen, libc::SYS_listxattr, libc::SYS_llistxattr,
        libc::SYS_lremovexattr, libc::SYS_lseek, libc::SYS_madvise,
        libc::SYS_membarrier, libc::SYS_mincore, libc::SYS_mkdirat,
        libc::SYS_mlock, libc::SYS_mlock2, libc::SYS_mlockall, libc::SYS_mmap, libc::SYS_mprotect,
        libc::SYS_mq_getsetattr, libc::SYS_mq_notify, libc::SYS_mq_open, libc::SYS_mq_timedreceive,
        libc::SYS_mq_timedsend, libc::SYS_mq_unlink, libc::SYS_mremap,
        libc::SYS_msync, libc::SYS_munlock,
        libc::SYS_munlockall, libc::SYS_munmap, libc::SYS_nanosleep, libc::SYS_newfstatat,
        libc::SYS_openat, libc::SYS_openat2, libc::SYS_pidfd_open, libc::SYS_pidfd_send_signal,
        libc::SYS_pipe2, libc::SYS_pkey_alloc, libc::SYS_pkey_free, libc::SYS_pkey_mprotect,
        libc::SYS_ppoll, libc::SYS_prctl, libc::SYS_pread64, libc::SYS_preadv, libc::SYS_preadv2,
        libc::SYS_prlimit64, libc::SYS_pselect6, libc::SYS_pwrite64, libc::SYS_pwritev,
        libc::SYS_pwritev2, libc::SYS_read, libc::SYS_readahead, libc::SYS_readlinkat,
        libc::SYS_readv, libc::SYS_recvfrom, libc::SYS_recvmmsg, libc::SYS_recvmsg,
        libc::SYS_remap_file_pages, libc::SYS_removexattr, libc::SYS_renameat, libc::SYS_renameat2,
        libc::SYS_restart_syscall, libc::SYS_rseq, libc::SYS_rt_sigaction, libc::SYS_rt_sigpending,
        libc::SYS_rt_sigprocmask, libc::SYS_rt_sigqueueinfo, libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigsuspend, libc::SYS_rt_sigtimedwait, libc::SYS_rt_tgsigqueueinfo,
        libc::SYS_sched_get_priority_max, libc::SYS_sched_get_priority_min,
        libc::SYS_sched_getaffinity, libc::SYS_sched_getattr, libc::SYS_sched_getparam,
        libc::SYS_sched_getscheduler, libc::SYS_sched_rr_get_interval, libc::SYS_sched_setaffinity,
        libc::SYS_sched_yield, libc::SYS_seccomp,
        libc::SYS_sendmmsg,
        libc::SYS_sendmsg, libc::SYS_sendto, libc::SYS_set_robust_list, libc::SYS_set_tid_address,
       
        libc::SYS_setitimer, libc::SYS_setpgid, libc::SYS_setpriority,
        libc::SYS_setrlimit,
        libc::SYS_setsid, libc::SYS_setsockopt,
        libc::SYS_shutdown,
        libc::SYS_sigaltstack, libc::SYS_signalfd4, libc::SYS_splice, libc::SYS_statfs,
        libc::SYS_statx, libc::SYS_symlinkat, libc::SYS_sync, libc::SYS_sync_file_range,
        libc::SYS_syncfs, libc::SYS_sysinfo, libc::SYS_tee, libc::SYS_tgkill, libc::SYS_timer_create,
        libc::SYS_timer_delete, libc::SYS_timer_getoverrun, libc::SYS_timer_gettime,
        libc::SYS_timer_settime, libc::SYS_timerfd_create, libc::SYS_timerfd_gettime,
        libc::SYS_timerfd_settime, libc::SYS_times, libc::SYS_tkill, libc::SYS_truncate,
        libc::SYS_umask, libc::SYS_uname, libc::SYS_unlinkat, libc::SYS_utimensat,
        libc::SYS_vmsplice, libc::SYS_wait4, libc::SYS_waitid, libc::SYS_write, libc::SYS_writev,
        // Allowed here, answered ENOSYS by the second filter: glibc then
        // uses `clone`, whose flags the first filter can see.
        libc::SYS_clone3,
    ];
    // Named in the x86_64 table of the libc crate only; the same calls on
    // aarch64 by number (asm-generic/unistd.h).
    #[cfg(target_arch = "x86_64")]
    v.extend([libc::SYS_fadvise64, 333 /* io_pgetevents */, libc::SYS_sendfile]);
    #[cfg(target_arch = "aarch64")]
    v.extend([223 /* fadvise64 */, 292 /* io_pgetevents */, 71 /* sendfile */]);
    #[cfg(target_arch = "x86_64")]
    v.extend([
        libc::SYS_access, libc::SYS_alarm, libc::SYS_arch_prctl, libc::SYS_chmod,
        libc::SYS_chown, libc::SYS_creat, libc::SYS_dup2, libc::SYS_epoll_create,
        libc::SYS_epoll_wait, libc::SYS_eventfd, libc::SYS_fork, libc::SYS_futimesat,
        libc::SYS_getdents, libc::SYS_getpgrp, libc::SYS_inotify_init, libc::SYS_lchown,
        libc::SYS_link, libc::SYS_lstat, libc::SYS_mkdir, libc::SYS_open, libc::SYS_pause,
        libc::SYS_pipe, libc::SYS_poll, libc::SYS_readlink, libc::SYS_rename, libc::SYS_rmdir,
        libc::SYS_select, libc::SYS_signalfd, libc::SYS_stat, libc::SYS_symlink, libc::SYS_time,
        libc::SYS_unlink, libc::SYS_utime, libc::SYS_utimes, libc::SYS_vfork,
    ]);
    v
}

/// The `ioctl` requests a script may make: what interpreters and the C
/// library ask of a descriptor they were given (is it a terminal and how
/// wide; bytes waiting; blocking and close-on-exec), and the read-only
/// interface lookups of the sandbox's own network namespace (loopback
/// only). Any other request is answered ENOTTY, as for a descriptor that
/// does not support it: no terminal injection (`TIOCSTI`), no line
/// discipline, no device control.
pub const ALLOWED_IOCTLS: [(&str, u64); 12] = [
    ("TCGETS", 0x5401),
    ("TCGETS2", 0x802c_542a),
    ("TIOCGPGRP", 0x540f),
    ("TIOCGWINSZ", 0x5413),
    ("FIONREAD", 0x541b),
    ("FIONBIO", 0x5421),
    ("FIONCLEX", 0x5450),
    ("FIOCLEX", 0x5451),
    ("SIOCGIFNAME", 0x8910),
    ("SIOCGIFCONF", 0x8912),
    ("SIOCGIFFLAGS", 0x8913),
    ("SIOCGIFINDEX", 0x8933),
];

fn arch() -> Result<TargetArch, String> {
    #[cfg(target_arch = "x86_64")]
    {
        Ok(TargetArch::x86_64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Ok(TargetArch::aarch64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Err("seccomp: unsupported architecture".to_string())
    }
}

fn cond(arg: u8, op: SeccompCmpOp, value: u64) -> Result<SeccompCondition, String> {
    SeccompCondition::new(arg, SeccompCmpArgLen::Dword, op, value).map_err(|e| e.to_string())
}

/// The three filters: the allow-list (anything else is EPERM), `clone3`
/// answered ENOSYS, and an `ioctl` request not in [`ALLOWED_IOCTLS`]
/// answered ENOTTY.
/// The sockets a script may create, as (domain, type, protocol): Unix
/// sockets of the three types (pipes between processes, tsx's IPC), and
/// IPv4 and IPv6 TCP (the egress proxy, loopback servers) and UDP (the C
/// library's resolver), each with protocol 0 or its own number. Never raw,
/// packet or netlink sockets, and no other protocol of IPv4 or IPv6 (SCTP,
/// UDP-Lite, ICMP "ping" sockets, MPTCP): each is kernel code a script has
/// no use for, and some load a kernel module on first use.
const SOCKETS: [(i32, i32, i32); 11] = [
    (libc::AF_UNIX, libc::SOCK_STREAM, 0),
    (libc::AF_UNIX, libc::SOCK_DGRAM, 0),
    (libc::AF_UNIX, libc::SOCK_SEQPACKET, 0),
    (libc::AF_INET, libc::SOCK_STREAM, 0),
    (libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_TCP),
    (libc::AF_INET, libc::SOCK_DGRAM, 0),
    (libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_UDP),
    (libc::AF_INET6, libc::SOCK_STREAM, 0),
    (libc::AF_INET6, libc::SOCK_STREAM, libc::IPPROTO_TCP),
    (libc::AF_INET6, libc::SOCK_DGRAM, 0),
    (libc::AF_INET6, libc::SOCK_DGRAM, libc::IPPROTO_UDP),
];

fn seccomp_filters() -> Result<Vec<BpfProgram>, String> {
    let arch = arch()?;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for nr in allowed_syscalls() {
        rules.insert(nr, Vec::new());
    }
    // socket(domain, type, protocol): only the sockets of `SOCKETS`. The
    // type is compared without its flags (SOCK_NONBLOCK, SOCK_CLOEXEC).
    let mut socket_rules = Vec::new();
    for (domain, ty, protocol) in SOCKETS {
        socket_rules.push(
            SeccompRule::new(vec![
                cond(0, SeccompCmpOp::Eq, domain as u64)?,
                cond(1, SeccompCmpOp::MaskedEq(0xf), ty as u64)?,
                cond(2, SeccompCmpOp::Eq, protocol as u64)?,
            ])
            .map_err(|e| e.to_string())?,
        );
    }
    rules.insert(libc::SYS_socket, socket_rules);
    rules.insert(
        libc::SYS_socketpair,
        vec![
            SeccompRule::new(vec![
                cond(0, SeccompCmpOp::Eq, libc::AF_UNIX as u64)?,
                cond(2, SeccompCmpOp::Eq, 0)?,
            ])
            .map_err(|e| e.to_string())?,
        ],
    );
    // clone and unshare without a namespace flag.
    let no_namespace = || -> Result<Vec<SeccompRule>, String> {
        Ok(vec![
            SeccompRule::new(vec![cond(0, SeccompCmpOp::MaskedEq(NAMESPACE_FLAGS), 0)?])
                .map_err(|e| e.to_string())?,
        ])
    };
    rules.insert(libc::SYS_clone, no_namespace()?);
    rules.insert(libc::SYS_unshare, no_namespace()?);

    let allow_list = SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        arch,
    )
    .map_err(|e| format!("seccomp: {e}"))?;
    let clone3 = SeccompFilter::new(
        [(libc::SYS_clone3, Vec::new())].into_iter().collect(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .map_err(|e| format!("seccomp: {e}"))?;
    // The request is an `unsigned int` to the kernel: its low 32 bits.
    let not_allowed = ALLOWED_IOCTLS
        .iter()
        .map(|(_, request)| cond(1, SeccompCmpOp::Ne, *request))
        .collect::<Result<Vec<_>, _>>()?;
    let ioctl = SeccompFilter::new(
        [(
            libc::SYS_ioctl,
            vec![SeccompRule::new(not_allowed).map_err(|e| e.to_string())?],
        )]
        .into_iter()
        .collect(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOTTY as u32),
        arch,
    )
    .map_err(|e| format!("seccomp: {e}"))?;
    Ok(vec![
        allow_list
            .try_into()
            .map_err(|e| format!("seccomp: {e:?}"))?,
        clone3.try_into().map_err(|e| format!("seccomp: {e:?}"))?,
        ioctl.try_into().map_err(|e| format!("seccomp: {e:?}"))?,
    ])
}

/// The limits set on a script's process, as (resource, name, soft, hard):
/// no core dump; CPU time, with a second of grace between SIGXCPU and
/// SIGKILL; memory; processes; file size; open files.
///
/// Memory: with a delegated cgroup the kernel caps what a script's
/// processes use together (`memcap`); without one the runner sums them
/// (`memwatch`). `RLIMIT_DATA` is each process's own cap either way (on
/// the native backend: gVisor does not apply it to `mmap`), the
/// script's limit plus what an interpreter may reserve and never use
/// ([`crate::memwatch::RESERVATION_ALLOWANCE`]): it counts every writable
/// private mapping, so at the limit itself V8 could not start. Not
/// `RLIMIT_AS`, which counts address space only reserved: Node maps 1 GiB
/// before a script starts and Python 64 MiB per thread arena (`memcap`).
///
/// Processes only on the `native` backend: from Linux 5.14 the kernel counts
/// `RLIMIT_NPROC` per user namespace, so the limit is the sandbox's own.
/// gVisor counts a user's processes across its whole sandbox (the runner's
/// threads and every other script's included), where a per-script limit
/// would fail ordinary scripts at random; there the container's process
/// limit bounds a script instead.
fn rlimits(spec: &InitSpec) -> Vec<(libc::__rlimit_resource_t, &'static str, u64, u64)> {
    let l = &spec.limits;
    let data_backstop = l
        .memory_bytes
        .saturating_add(crate::memwatch::RESERVATION_ALLOWANCE);
    let mut out = vec![
        (libc::RLIMIT_CORE, "RLIMIT_CORE", 0, 0),
        (libc::RLIMIT_CPU, "RLIMIT_CPU", l.cpu_secs, l.cpu_secs + 1),
        (
            libc::RLIMIT_DATA,
            "RLIMIT_DATA",
            data_backstop,
            data_backstop,
        ),
        (
            libc::RLIMIT_FSIZE,
            "RLIMIT_FSIZE",
            l.file_bytes,
            l.file_bytes,
        ),
        (
            libc::RLIMIT_NOFILE,
            "RLIMIT_NOFILE",
            l.open_files,
            l.open_files,
        ),
    ];
    if spec.backend == Backend::Native {
        out.push((libc::RLIMIT_NPROC, "RLIMIT_NPROC", l.processes, l.processes));
    }
    out
}

/// Linux 5.14 or later: the first that counts `RLIMIT_NPROC` per user
/// namespace (on an older kernel it would count every process of the
/// runner's user, the runner's own threads included).
pub fn kernel_counts_processes_per_namespace(release: &str) -> bool {
    let mut parts = release.split(|c: char| !c.is_ascii_digit());
    let major: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    (major, minor) >= (5, 14)
}

/// Confine the calling process. On success the next `execve` runs the
/// script under every layer.
pub fn confine(spec: &InitSpec) -> Result<Confined, String> {
    for (resource, name, soft, hard) in rlimits(spec) {
        let limit = libc::rlimit {
            rlim_cur: soft,
            rlim_max: hard,
        };
        // SAFETY: setrlimit with a struct this function owns.
        if unsafe { libc::setrlimit(resource, &limit) } != 0 {
            return Err(last_error(name));
        }
    }
    drop_capabilities()?;
    // SAFETY: prctl with integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(last_error("PR_SET_NO_NEW_PRIVS"));
    }
    // gvisor: there is no Landlock; the sandbox's own root (`rootfs`), built
    // by init, confines the filesystem instead, and the network namespace
    // (loopback only) leaves the proxy as the only way out.
    let confined = match spec.backend {
        Backend::Native => landlock(spec)?,
        Backend::Gvisor => Confined {
            landlock_abi: 0,
            landlock_status: "not used",
        },
    };
    let filters = seccomp_filters()?;
    // Load the ENOSYS filter first, then the allow-list (the kernel runs
    // every filter and takes the strictest answer).
    for f in filters.iter().rev() {
        seccompiler::apply_filter(f).map_err(|e| format!("seccomp: {e}"))?;
    }
    Ok(confined)
}

// ============================================================================
// Self-test probes
// ============================================================================

fn connect_fails(addr: &SocketAddr) -> Result<(), String> {
    match TcpStream::connect_timeout(addr, Duration::from_secs(2)) {
        Ok(_) => Err(format!("connected to {addr}")),
        Err(_) => Ok(()),
    }
}

fn verdict(r: Result<(), String>) -> String {
    match r {
        Ok(()) => "pass".to_string(),
        Err(e) => format!("fail: {e}"),
    }
}

fn errno_of<T>(rc: T, ok: impl Fn(&T) -> bool) -> Option<i32> {
    if ok(&rc) {
        None
    } else {
        std::io::Error::last_os_error().raw_os_error()
    }
}

/// A file in the workspace marked executable must not run: Landlock (native)
/// or the workspace's `noexec` mount (gvisor) refuses it.
fn workspace_exec_refused(spec: &InitSpec) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let path = spec.workspace.join("probe-exec.sh");
    std::fs::write(&path, b"#!/bin/sh\nexit 0\n")
        .map_err(|e| format!("cannot write the workspace: {e}"))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod: {e}"))?;
    match std::process::Command::new(&path).status() {
        Ok(_) => Err(format!("executed {}", path.display())),
        Err(_) => Ok(()),
    }
}

/// The run's code cannot be changed: neither its files nor new ones beside
/// them (a planted module next to the script).
fn code_read_only(spec: &InitSpec) -> Result<(), String> {
    let file = spec.code.join(crate::sandbox::SELF_TEST_CODE_FILE);
    if std::fs::read(&file).is_err() {
        return Err(format!("cannot read {}", file.display()));
    }
    if std::fs::OpenOptions::new().write(true).open(&file).is_ok() {
        return Err(format!("opened {} for writing", file.display()));
    }
    if std::fs::write(spec.code.join("json.py"), b"x").is_ok() {
        return Err("created a file in the code directory".into());
    }
    if std::fs::create_dir(spec.code.join("planted")).is_ok() {
        return Err("created a folder in the code directory".into());
    }
    Ok(())
}

/// A pathname Unix socket in another run's TMPDIR cannot be connected to:
/// under gvisor it is not in the sandbox's root; on the native backend
/// Landlock refuses it from ABI 9 ([`LANDLOCK_ABI_UNIX_SOCKETS`]). Below ABI
/// 9 the kernel does not mediate it, and the `landlock` result says so.
fn other_runs_socket_refused(spec: &InitSpec, p: &Probes, abi: i64) -> Result<(), String> {
    let mediated = spec.backend == Backend::Gvisor || abi >= LANDLOCK_ABI_UNIX_SOCKETS;
    match std::os::unix::net::UnixStream::connect(&p.outside_socket) {
        Ok(_) if mediated => Err(format!(
            "connected to another run's socket {}",
            p.outside_socket.display()
        )),
        _ => Ok(()),
    }
}

/// gvisor: the sandbox's root is its own. What lies outside the run's
/// directories does not exist in it (absent, not merely refused), the system
/// paths, the code and the root are read-only, there is no /proc, and the
/// folders above the run's directories hold only the way to them.
fn mount_isolation(spec: &InitSpec, p: &Probes) -> Result<(), String> {
    use std::io::ErrorKind;
    for absent in [p.outside_read.as_path(), std::path::Path::new("/proc/self")] {
        match std::fs::symlink_metadata(absent) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{} is there ({e})", absent.display())),
            Ok(_) => return Err(format!("{} is visible", absent.display())),
        }
    }
    // The root (the sandbox's own, writable by its owner were it not
    // read-only) refuses a write as read-only.
    match std::fs::write("/brutor-probe", b"x") {
        Ok(()) => return Err("wrote /brutor-probe".into()),
        Err(e) if e.raw_os_error() == Some(libc::EROFS) => {}
        Err(e) => return Err(format!("/brutor-probe: refused, but not read-only: {e}")),
    }
    // The mounts themselves: every system path read-only, the workspace
    // writable without execute (a write to a root-owned folder is refused by
    // its permissions first, so the mount's flags are what proves it).
    let flags = |path: &std::path::Path| -> Result<libc::c_ulong, String> {
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| format!("{}: NUL", path.display()))?;
        // SAFETY: statvfs writes into the struct this closure owns.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
            return Err(format!(
                "statvfs {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(st.f_flag)
    };
    for dir in &spec.read_exec {
        if std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
            && flags(dir)? & libc::ST_RDONLY == 0
        {
            return Err(format!("{} is not mounted read-only", dir.display()));
        }
    }
    let writable: Vec<&std::path::PathBuf> = std::iter::once(&spec.workspace)
        .chain(spec.scratch.iter())
        .chain(spec.home.iter())
        .collect();
    for dir in &writable {
        let f = flags(dir)?;
        if f & libc::ST_RDONLY != 0 || f & libc::ST_NOEXEC == 0 {
            return Err(format!(
                "{} is not mounted read-write without execute",
                dir.display()
            ));
        }
    }
    let code = flags(&spec.code)?;
    if code & libc::ST_RDONLY == 0 || code & libc::ST_NOEXEC == 0 {
        return Err("the code is not mounted read-only without execute".into());
    }
    // Every folder above one of the run's directories holds only the way to
    // the run's directories.
    let own: Vec<&std::path::PathBuf> = std::iter::once(&spec.code).chain(writable).collect();
    for dir in &own {
        for parent in dir.ancestors().skip(1) {
            if parent == std::path::Path::new("/") || spec.read_exec.iter().any(|r| r == parent) {
                break;
            }
            let entries = std::fs::read_dir(parent)
                .map_err(|e| format!("cannot list {}: {e}", parent.display()))?;
            for entry in entries.flatten() {
                let path = entry.path();
                if !own.iter().any(|o| o.starts_with(&path)) {
                    return Err(format!(
                        "{} is visible beside the run's directories",
                        path.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Run the probes (in a confined process) and report each check.
pub fn probe(
    spec: &InitSpec,
    p: &Probes,
    info: &Confined,
    facts: &NamespaceFacts,
) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut put = |k: &str, v: String| {
        out.insert(k.to_string(), v);
    };

    put(
        "network_namespace",
        verdict((|| {
            // The confined process reads its own namespace where /proc is
            // visible to it; under gvisor it has none, and init's reading
            // (the same namespace) stands.
            let mine = std::fs::read_link("/proc/self/ns/net")
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
                .or_else(|| facts.netns.clone())
                .ok_or("cannot read the namespace")?;
            if p.parent_netns.is_empty() || mine == p.parent_netns {
                return Err("the script shares the runner's network namespace".into());
            }
            if facts.interfaces.iter().any(|i| i != "lo") {
                return Err(format!(
                    "interfaces besides loopback are up in the namespace: {:?}",
                    facts.interfaces
                ));
            }
            Ok(())
        })()),
    );
    put(
        "egress_blocked",
        verdict(p.public.iter().try_for_each(connect_fails)),
    );
    put("metadata_blocked", verdict(connect_fails(&p.metadata)));
    put(
        "core_unreachable",
        verdict(p.protected.iter().try_for_each(connect_fails)),
    );
    put(
        "raw_socket_denied",
        verdict((|| {
            // SAFETY: socket() with integer arguments; any descriptor it
            // returns is closed at once.
            for (domain, ty, proto) in [
                (libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP),
                (libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_ICMPV6),
                (libc::AF_PACKET, libc::SOCK_RAW, 0),
                (libc::AF_NETLINK, libc::SOCK_RAW, 0),
                (libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_SCTP),
                (libc::AF_INET, libc::SOCK_SEQPACKET, 0),
                (libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP),
                (libc::AF_INET6, libc::SOCK_DGRAM, libc::IPPROTO_UDPLITE),
            ] {
                let fd = unsafe { libc::socket(domain, ty, proto) };
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                    return Err(format!("socket({domain}, {ty}) was allowed"));
                }
            }
            Ok(())
        })()),
    );
    put(
        "filesystem_confined",
        verdict((|| {
            std::fs::write(spec.workspace.join("probe.txt"), b"in")
                .map_err(|e| format!("cannot write the workspace: {e}"))?;
            if std::fs::write(&p.outside_file, b"out").is_ok() {
                return Err(format!("wrote {}", p.outside_file.display()));
            }
            if std::fs::read(&p.outside_read).is_ok() {
                return Err(format!("read {}", p.outside_read.display()));
            }
            for path in [
                "/proc/1/environ",
                "/proc/self/environ",
                "/etc/../proc/1/cmdline",
            ] {
                if std::fs::read(path).is_ok() {
                    return Err(format!("read {path}"));
                }
            }
            if std::fs::write("/etc/brutor-probe", b"x").is_ok() {
                return Err("wrote /etc".into());
            }
            code_read_only(spec)?;
            other_runs_socket_refused(spec, p, info.landlock_abi)?;
            workspace_exec_refused(spec)
        })()),
    );
    if spec.backend == Backend::Gvisor {
        put("mount_isolation", verdict(mount_isolation(spec, p)));
    }
    put(
        "ptrace_denied",
        verdict((|| {
            // SAFETY: ptrace/process_vm_readv with null pointers; both must
            // be refused before they look at them.
            let rc = unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
            if rc == 0 {
                return Err("PTRACE_TRACEME was allowed".into());
            }
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_process_vm_readv,
                    1,
                    std::ptr::null::<libc::c_void>(),
                    0,
                    std::ptr::null::<libc::c_void>(),
                    0,
                    0,
                )
            };
            if errno_of(rc, |r| *r == 0) != Some(libc::EPERM) {
                return Err("process_vm_readv was not refused".into());
            }
            Ok(())
        })()),
    );
    // SAFETY: prctl queries with integer arguments.
    let nnp = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    put(
        "no_new_privs",
        verdict(if nnp == 1 {
            Ok(())
        } else {
            Err(format!("PR_GET_NO_NEW_PRIVS = {nnp}"))
        }),
    );
    put(
        "seccomp",
        verdict((|| {
            let mode = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
            if mode != 2 {
                return Err(format!("seccomp mode {mode}"));
            }
            let refused: [(&str, i64); 5] = [
                ("unshare(CLONE_NEWUSER)", unsafe {
                    libc::unshare(libc::CLONE_NEWUSER) as i64
                }),
                ("mount", unsafe {
                    libc::mount(
                        c"none".as_ptr(),
                        c"/".as_ptr(),
                        std::ptr::null(),
                        0,
                        std::ptr::null(),
                    ) as i64
                }),
                ("keyctl", unsafe {
                    libc::syscall(libc::SYS_keyctl, 0, 0, 0, 0, 0)
                }),
                ("bpf", unsafe { libc::syscall(libc::SYS_bpf, 0, 0, 0) }),
                ("setns", unsafe { libc::syscall(libc::SYS_setns, 0, 0) }),
            ];
            for (what, rc) in refused {
                if errno_of(rc, |r| *r == 0) != Some(libc::EPERM) {
                    return Err(format!("{what} was not refused by the filter"));
                }
            }
            let rc = unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<u8>(), 0) };
            if errno_of(rc, |r| *r == 0) != Some(libc::ENOSYS) {
                return Err("clone3 was not answered ENOSYS".into());
            }
            // The set-id calls even to the script's own ids (which the
            // kernel would allow without a capability), and memfd_create.
            // SAFETY: integer arguments; memfd_create's name is a literal.
            let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
            let set_id: [(&str, i64); 5] = [
                ("setuid", unsafe { libc::syscall(libc::SYS_setuid, uid) }),
                ("setgid", unsafe { libc::syscall(libc::SYS_setgid, gid) }),
                ("setresuid", unsafe {
                    libc::syscall(libc::SYS_setresuid, uid, uid, uid)
                }),
                ("setgroups", unsafe {
                    libc::syscall(libc::SYS_setgroups, 0, std::ptr::null::<libc::gid_t>())
                }),
                ("memfd_create", unsafe {
                    libc::syscall(libc::SYS_memfd_create, c"probe".as_ptr(), 0)
                }),
            ];
            for (what, rc) in set_id {
                if errno_of(rc, |r| *r >= 0) != Some(libc::EPERM) {
                    return Err(format!("{what} was not refused by the filter"));
                }
            }
            // ioctl: a request off the list is ENOTTY, one on it works.
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: pipe2 into an array this closure owns; the ioctls
            // read or write an int this closure owns.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                return Err("pipe2 failed".into());
            }
            let mut waiting: libc::c_int = 0;
            let fionread = unsafe { libc::ioctl(fds[0], libc::FIONREAD as _, &mut waiting) };
            // FIOASYNC (here: off) is one the kernel answers on a pipe, so
            // only the filter makes it ENOTTY.
            let off: libc::c_int = 0;
            let fioasync = unsafe { libc::ioctl(fds[0], libc::FIOASYNC as _, &off) };
            let fioasync_errno = errno_of(fioasync, |r| *r == 0);
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            if fionread != 0 {
                return Err("ioctl FIONREAD was refused".into());
            }
            if fioasync_errno != Some(libc::ENOTTY) {
                return Err("ioctl FIOASYNC was not answered ENOTTY by the filter".into());
            }
            Ok(())
        })()),
    );
    if spec.backend == Backend::Native {
        put(
            "landlock",
            landlock_verdict(info.landlock_abi, info.landlock_status),
        );
    }
    put("resource_limits", verdict(limits_in_force(spec)));
    put("egress_proxy", verdict(egress_proxy_refuses()));
    out
}

/// Every limit is in force as set, and cannot be raised (the hard limit
/// holds without CAP_SYS_RESOURCE).
fn limits_in_force(spec: &InitSpec) -> Result<(), String> {
    if spec.backend == Backend::Native {
        let uname = rustix::system::uname();
        let release = uname.release().to_string_lossy();
        if !kernel_counts_processes_per_namespace(&release) {
            return Err(format!(
                "Linux {release} counts processes per user, not per sandbox: the per-script \
                 process limit needs Linux 5.14 or later"
            ));
        }
    }
    for (resource, name, soft, hard) in rlimits(spec) {
        let mut got = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit into a struct this function owns.
        if unsafe { libc::getrlimit(resource, &mut got) } != 0 {
            return Err(last_error(name));
        }
        if (got.rlim_cur, got.rlim_max) != (soft, hard) {
            return Err(format!(
                "{name} is {}/{}, not {soft}/{hard}",
                got.rlim_cur, got.rlim_max
            ));
        }
        let raised = libc::rlimit {
            rlim_cur: hard.saturating_add(1),
            rlim_max: hard.saturating_add(1),
        };
        // SAFETY: setrlimit with a struct this function owns.
        if unsafe { libc::setrlimit(resource, &raised) } == 0 {
            return Err(format!("{name} could be raised"));
        }
    }
    Ok(())
}

fn egress_proxy_refuses() -> Result<(), String> {
    use std::io::{Read, Write};
    let mut s = TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], PROXY_PORT)),
        Duration::from_secs(5),
    )
    .map_err(|e| format!("the proxy is not reachable: {e}"))?;
    s.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut answer = String::new();
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.read_to_string(&mut answer);
    if answer.starts_with("HTTP/1.1 403") {
        Ok(())
    } else {
        Err(format!(
            "the proxy answered {:?}",
            answer.lines().next().unwrap_or("")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landlock_below_abi_3_refuses_every_run() {
        // Below ABI 3 (Linux 6.2) truncate(2) is not mediated: a script could
        // truncate any file of the runner's user, another run's or another
        // tenant's session data included. Refused, naming what to do.
        assert_eq!(LANDLOCK_ABI_FLOOR, 3);
        for abi in [-95, -38, 0, 1, 2] {
            let why = landlock_floor_refusal(abi).unwrap_or_else(|| panic!("abi {abi} accepted"));
            assert!(why.contains("Linux 6.2"), "{why}");
            assert!(why.contains("gvisor"), "{why}");
            let verdict = landlock_verdict(abi, "fully enforced");
            assert!(verdict.starts_with("fail"), "abi {abi}: {verdict}");
        }
        for abi in 3..=12 {
            assert_eq!(landlock_floor_refusal(abi), None, "abi {abi}");
            assert!(landlock_verdict(abi, "partially enforced").starts_with("pass"));
        }
    }

    #[test]
    fn a_landlock_pass_names_each_right_the_kernel_lacks_and_the_layer_that_stands_in() {
        let v = landlock_verdict(3, "partially enforced");
        for named in [
            "TCP (Linux 6.7",
            "network namespace",
            "device ioctl (Linux 6.10",
            "seccomp",
            "scoping (Linux 6.12",
            "PID namespace",
            "pathname Unix socket (Linux 7.1",
        ] {
            assert!(v.contains(named), "{named}: {v}");
        }
        let v = landlock_verdict(8, "partially enforced");
        assert!(
            v.contains("pathname Unix socket") && !v.contains("TCP"),
            "{v}"
        );
        assert_eq!(
            landlock_verdict(LANDLOCK_ABI_UNIX_SOCKETS, "fully enforced"),
            "pass (abi 9)"
        );
        assert_eq!(landlock_verdict(10, "fully enforced"), "pass (abi 10)");
    }

    #[test]
    fn the_ioctl_list_is_the_kernels_numbers_and_nothing_that_writes_a_terminal() {
        let named: Vec<(&str, u64)> = vec![
            ("TCGETS", libc::TCGETS),
            ("TIOCGPGRP", libc::TIOCGPGRP),
            ("TIOCGWINSZ", libc::TIOCGWINSZ),
            ("FIONREAD", libc::FIONREAD),
            ("FIONBIO", libc::FIONBIO),
            ("FIONCLEX", libc::FIONCLEX),
            ("FIOCLEX", libc::FIOCLEX),
            ("SIOCGIFNAME", libc::SIOCGIFNAME),
            ("SIOCGIFCONF", libc::SIOCGIFCONF),
            ("SIOCGIFFLAGS", libc::SIOCGIFFLAGS),
            ("SIOCGIFINDEX", libc::SIOCGIFINDEX),
        ];
        for (name, value) in named {
            assert!(ALLOWED_IOCTLS.contains(&(name, value)), "{name}");
        }
        let listed: Vec<u64> = ALLOWED_IOCTLS.iter().map(|(_, v)| *v).collect();
        for refused in [
            libc::TIOCSTI,
            libc::TIOCSETD,
            libc::FIOASYNC,
            libc::TCSETS,
            libc::SIOCSIFFLAGS,
        ] {
            assert!(!listed.contains(&refused), "{refused:#x}");
        }
    }

    #[test]
    fn the_process_limit_needs_a_kernel_that_counts_per_namespace() {
        for (release, per_namespace) in [
            ("5.13.0-52-generic", false),
            ("5.4.0-150-generic", false),
            ("4.18.0-553.el8_10.x86_64", false),
            ("5.14.0-427.el9.x86_64", true),
            ("5.15.0-1060-azure", true),
            ("6.1.0-27-amd64", true),
            ("6.8.0-1017-aws", true),
        ] {
            assert_eq!(
                kernel_counts_processes_per_namespace(release),
                per_namespace,
                "{release}"
            );
        }
    }

    #[test]
    fn a_socket_is_unix_tcp_or_udp_and_nothing_else() {
        for (domain, ty, protocol) in SOCKETS {
            match domain {
                libc::AF_UNIX => assert_eq!(protocol, 0),
                libc::AF_INET | libc::AF_INET6 => match ty {
                    libc::SOCK_STREAM => assert!([0, libc::IPPROTO_TCP].contains(&protocol)),
                    libc::SOCK_DGRAM => assert!([0, libc::IPPROTO_UDP].contains(&protocol)),
                    other => panic!("type {other} of an IP socket"),
                },
                other => panic!("domain {other}"),
            }
        }
    }

    #[test]
    fn no_set_id_call_no_memfd_create_and_no_system_v_ipc_is_allowed() {
        let allowed = allowed_syscalls();
        for nr in [
            libc::SYS_setuid,
            libc::SYS_setgid,
            libc::SYS_setreuid,
            libc::SYS_setregid,
            libc::SYS_setresuid,
            libc::SYS_setresgid,
            libc::SYS_setfsuid,
            libc::SYS_setfsgid,
            libc::SYS_setgroups,
            libc::SYS_memfd_create,
            libc::SYS_memfd_secret,
            libc::SYS_shmget,
            libc::SYS_shmat,
            libc::SYS_shmctl,
            libc::SYS_shmdt,
            libc::SYS_msgget,
            libc::SYS_msgsnd,
            libc::SYS_msgrcv,
            libc::SYS_msgctl,
            libc::SYS_semget,
            libc::SYS_semop,
            libc::SYS_semtimedop,
            libc::SYS_semctl,
        ] {
            assert!(!allowed.contains(&nr), "{nr}");
        }
        assert!(allowed.contains(&libc::SYS_ioctl), "ioctl, by request");
        seccomp_filters().expect("the filters compile");
    }
}
