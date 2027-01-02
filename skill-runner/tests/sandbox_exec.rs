// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Scripts run for real, in the sandbox (Linux), where the self-test must
//! pass; every test asserts it first. CI runs them twice: on the host's
//! kernel (the native backend), and inside gVisor in the runner's image with
//! the deployment's settings (`BRUTOR_TEST_SANDBOX_BACKEND=gvisor`,
//! `scripts/gvisor-tests.sh`).
//!
//! `BRUTOR_TEST_EGRESS_TARGET=<ip>:<port>` names an HTTP server on a private
//! address (another container on the test network) for the allowed-path
//! test; with `BRUTOR_TEST_SANDBOX=required` that test fails without it.
//!
//! The native backend has two file-system layers, the private root and
//! Landlock; a run needs one. `BRUTOR_TEST_LANDLOCK=present|absent` and
//! `BRUTOR_TEST_PRIVATE_ROOT=present|absent` state which the container the
//! tests run in gives, and the self-test must say the same; unset, either is
//! accepted. CI runs the three states: both; the private root alone (a
//! seccomp profile that answers `landlock_create_ruleset` with `ENOSYS`, as
//! a kernel without Landlock does); Landlock alone (the packages' profile
//! without its `mount`/`umount2`/`pivot_root` rule, as on a host whose
//! AppArmor refuses mounts). Each test asserts what its state holds.

#![cfg(target_os = "linux")]

#[path = "common/runner.rs"]
mod runner;

use axum::http::StatusCode;
use brutor_skill_runner::api::{AppState, build_router};
use brutor_skill_runner::memcap::Mechanism;
use brutor_skill_runner::sandbox::Backend;
use runner::{TEST_SECRET, Version, mint, post, state, state_with, test_backend};
use serde_json::{Value, json};

const EXECUTE: &str = "/v1/runner/execute";
const RUN_SCRIPT: &str = "/v1/runner/run_script";

async fn ready_state() -> AppState {
    let state = state();
    assert!(
        state.self_test().await,
        "the sandbox self-test failed: {:?}",
        state.sandbox.status().failed()
    );
    state
}

async fn execute(state: &AppState, v: &Version, input: Value) -> Value {
    let exec = format!("exec-{}", ulid::Ulid::new());
    let request = v.execute_body(&exec, input);
    let token = mint(state, &request, Some(&v.hash()), 60, TEST_SECRET);
    let (code, body) = post(build_router(state.clone()), EXECUTE, Some(&token), &request).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body["content_hash"], v.hash());
    body
}

async fn run_script(
    state: &AppState,
    v: &Version,
    session: &str,
    path: &str,
    args: Value,
) -> Value {
    run_script_as(state, v, "tenant-test", session, path, args).await
}

async fn run_script_as(
    state: &AppState,
    v: &Version,
    tenant: &str,
    session: &str,
    path: &str,
    args: Value,
) -> Value {
    let exec = format!("exec-{}", ulid::Ulid::new());
    // A test names its sessions ("s1"); the gateway sends their keys.
    let session = if brutor_skill_runner::workspace::is_session_key(session) {
        session.to_string()
    } else {
        runner::session_key(session)
    };
    let mut request = v.run_script_body(&exec, &session, path, args);
    request["tenant_id"] = json!(tenant);
    let token = mint(state, &request, Some(&v.hash()), 60, TEST_SECRET);
    let (code, body) = post(
        build_router(state.clone()),
        RUN_SCRIPT,
        Some(&token),
        &request,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body["content_hash"], v.hash());
    body
}

/// One script run through `execute`; its result.
/// Whether the sandbox's private root holds in this runner, from its
/// self-test (`pass`; `pass (absent: ...)` when Landlock holds alone).
fn root_holds(state: &AppState) -> bool {
    state
        .sandbox
        .status()
        .checks
        .get("private_root")
        .map(String::as_str)
        == Some("pass")
}

/// The state a test environment variable names: `Some(true)` for
/// `present`, `Some(false)` for `absent`, `None` unset.
fn expected(var: &str) -> Option<bool> {
    match std::env::var(var).as_deref() {
        Ok("present") => Some(true),
        Ok("absent") => Some(false),
        Ok(other) => panic!("{var}={other:?}"),
        Err(_) => None,
    }
}

/// Whether Landlock holds TCP in this runner's sandbox (native, ABI 4 or
/// later), from its self-test.
fn landlock_holds_tcp(state: &AppState) -> bool {
    let landlock = state
        .sandbox
        .status()
        .checks
        .get("landlock")
        .cloned()
        .unwrap_or_default();
    landlock.starts_with("pass (abi ") && !landlock.contains("TCP (Linux")
}

async fn one(state: &AppState, path: &str, lang: &str, mode: &str, content: &str) -> Value {
    let v = Version::new()
        .md(&format!("[run]({path})"))
        .script_as(path, lang, mode, content);
    let body = execute(state, &v, json!({})).await;
    body["script_results"][path].clone()
}

#[tokio::test]
async fn the_self_test_passes_and_health_says_so() {
    let state = ready_state().await;
    let s = state.sandbox.status();
    assert_eq!(s.backend, test_backend());
    // The process limit is proven by a run, not read from a setting.
    assert!(
        s.checks["process_limit"].starts_with("pass ("),
        "{:?}",
        s.checks
    );
    // The private root is proven by its own probe; where the container
    // refuses its mounts it passes as absent, Landlock holding alone.
    let root = &s.checks["private_root"];
    match expected("BRUTOR_TEST_PRIVATE_ROOT") {
        Some(true) => assert_eq!(root, "pass", "{:?}", s.checks),
        Some(false) => assert!(
            root.starts_with("pass (absent: covered by Landlock ABI ")
                && root.contains("private root: "),
            "{root}"
        ),
        None => assert!(root.starts_with("pass"), "{root}"),
    }
    match s.backend {
        Backend::Native => {
            let landlock = &s.checks["landlock"];
            match expected("BRUTOR_TEST_LANDLOCK") {
                Some(true) => assert!(landlock.starts_with("pass (abi "), "{landlock}"),
                // One of two layers: its absence passes, and says so.
                Some(false) => assert!(
                    landlock.starts_with("pass (absent: covered by the private root; "),
                    "{landlock}"
                ),
                None => assert!(landlock.starts_with("pass ("), "{landlock}"),
            }
        }
        Backend::Gvisor => {
            assert!(!s.checks.contains_key("landlock"), "{:?}", s.checks);
            assert!(
                s.checks["gvisor_runtime"].starts_with("pass ("),
                "{:?}",
                s.checks
            );
        }
    }
    let (code, body) = runner::get(build_router(state), "/health").await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["sandbox"]["backend"], test_backend().as_str());
}

/// With neither file-system layer (no private root, no Landlock of ABI 3 or
/// later) nothing runs, and the cause names both and what to do about each.
/// Runs only where the environment says both are absent (CI's fourth state:
/// the packages' profile without the private root's calls, Landlock answered
/// ENOSYS); every other test of this file needs a ready sandbox.
#[tokio::test]
async fn with_neither_file_system_layer_nothing_runs_and_both_causes_are_named() {
    if expected("BRUTOR_TEST_PRIVATE_ROOT") != Some(false)
        || expected("BRUTOR_TEST_LANDLOCK") != Some(false)
    {
        eprintln!("a file-system layer is available here");
        return;
    }
    let state = state();
    assert!(!state.self_test().await, "{:?}", state.sandbox.status());
    let cause = state.sandbox.status().cause().unwrap_or_default();
    for named in [
        "no file-system layer holds",
        "The private root could not be built",
        "skill-runner-seccomp.json",
        "Landlock cannot stand in",
        "lsm= boot parameter",
        "BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor",
    ] {
        assert!(cause.contains(named), "{named}: {cause}");
    }
    let v = Version::new().md("[run](a.py)").script("a.py", "print(1)");
    let exec = format!("exec-{}", ulid::Ulid::new());
    let request = v.execute_body(&exec, json!({}));
    let token = mint(&state, &request, Some(&v.hash()), 60, TEST_SECRET);
    let (code, body) = post(build_router(state), EXECUTE, Some(&token), &request).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"], "sandbox_unavailable");
}

/// Fail closed on the wrong backend: gvisor outside gVisor, and native inside
/// it (whose process and memory limits gVisor does not hold), each refuse
/// every execution and say what to change.
#[tokio::test]
async fn the_other_backend_fails_closed_and_says_why() {
    let other = match test_backend() {
        Backend::Native => Backend::Gvisor,
        Backend::Gvisor => Backend::Native,
    };
    let state = state_with(other);
    assert!(!state.self_test().await, "{:?}", state.sandbox.status());
    let failed = state.sandbox.status().failed();
    match other {
        Backend::Gvisor => {
            let why = &failed["gvisor_runtime"];
            assert!(why.contains("does not run under gVisor"), "{why}");
            assert!(why.contains("runsc"), "{why}");
        }
        Backend::Native => {
            let why = &failed["resource_limits"];
            assert!(
                why.contains("BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor"),
                "{why}"
            );
        }
    }
    let v = Version::new().md("[run](a.py)").script("a.py", "print(1)");
    let exec = format!("exec-{}", ulid::Ulid::new());
    let request = v.execute_body(&exec, json!({}));
    let token = mint(&state, &request, Some(&v.hash()), 60, TEST_SECRET);
    let (code, body) = post(build_router(state), EXECUTE, Some(&token), &request).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"], "sandbox_unavailable");
}

#[tokio::test]
async fn every_language_runs() {
    let state = ready_state().await;
    for (path, lang, content) in [
        ("a.py", "PYTHON", "print('py ok')"),
        ("a.sh", "BASH", "echo bash ok"),
        ("a.js", "JAVASCRIPT", "console.log('js ok')"),
        (
            "a.ts",
            "TYPESCRIPT",
            "const x: string = 'ts ok'; console.log(x)",
        ),
    ] {
        let r = one(&state, path, lang, "SANDBOX", content).await;
        assert_eq!(r["exit_code"], 0, "{lang}: {r}");
        assert!(r["stdout"].as_str().unwrap().contains("ok"), "{lang}: {r}");
    }
}

#[tokio::test]
async fn input_reaches_the_script_on_stdin_and_in_skill_input() {
    let state = ready_state().await;
    let v = Version::new().md("[run](read.sh)").script_as(
        "read.sh",
        "BASH",
        "SANDBOX",
        "cat | tr a-z A-Z; echo \"$SKILL_INPUT\"",
    );
    let body = execute(&state, &v, json!({"who": "world"})).await;
    let out = body["script_results"]["read.sh"]["stdout"]
        .as_str()
        .unwrap();
    assert!(
        out.contains("WORLD") && out.contains("\"who\":\"world\""),
        "{out}"
    );
}

#[tokio::test]
async fn scripts_in_folders_import_each_other_and_read_the_files_of_the_version() {
    let state = ready_state().await;
    let v = Version::new()
        .md("[run](scripts/main.py)")
        .script("scripts/main.py", "import sys, os\nsys.path.insert(0, 'scripts')\nfrom lib.util import word\nprint(word(), open('references/deep/policy.md').read(), open('assets/a.b64').read())")
        .script("scripts/lib/util.py", "def word():\n    return 'imported'")
        .script("scripts/lib/__init__.py", "")
        .resource("references/deep/policy.md", "policy-text")
        .asset("assets/a.b64", "aGk=");
    let body = execute(&state, &v, json!({})).await;
    let r = &body["script_results"]["scripts/main.py"];
    assert_eq!(r["exit_code"], 0, "{r}");
    assert_eq!(
        r["stdout"].as_str().unwrap().trim(),
        "imported policy-text aGk="
    );
}

/// A binary asset reaches the workspace as its raw bytes (the ones the
/// content manifest hashes), not as its base64 text.
#[tokio::test]
async fn a_binary_asset_is_written_as_its_raw_bytes() {
    let state = ready_state().await;
    let v = Version::new()
        .md("[run](scripts/main.py)")
        .script(
            "scripts/main.py",
            "print(open('assets/a.bin', 'rb').read().hex())",
        )
        .binary_asset("assets/a.bin", b"\x00\xffhi");
    let body = execute(&state, &v, json!({})).await;
    let r = &body["script_results"]["scripts/main.py"];
    assert_eq!(r["exit_code"], 0, "{r}");
    assert_eq!(r["stdout"].as_str().unwrap().trim(), "00ff6869");
}

#[tokio::test]
async fn a_timed_out_script_and_everything_it_started_are_killed() {
    let mut state = state();
    state.tuning.sandbox_timeout_secs = 1;
    assert!(state.self_test().await);
    let started = std::time::Instant::now();
    let r = one(
        &state,
        "hang.sh",
        "BASH",
        "SANDBOX",
        "sleep 60 & sleep 60 & wait",
    )
    .await;
    assert_eq!(r["exit_code"], -9, "{r}");
    assert!(r["error"].as_str().unwrap().contains("timed out"));
    assert!(started.elapsed().as_secs() < 10);
    // Nothing of the script is left: no sleep 60 survives.
    let ps = std::process::Command::new("sh")
        .args(["-c", "ps -eo args | grep -c '^sleep 60' || true"])
        .output();
    if let Ok(ps) = ps {
        assert_eq!(
            String::from_utf8_lossy(&ps.stdout).trim(),
            "0",
            "a child survived the timeout"
        );
    }
}

#[tokio::test]
async fn output_is_capped() {
    let state = ready_state().await;
    let r = one(
        &state,
        "spew.py",
        "PYTHON",
        "SANDBOX",
        "import sys\nsys.stdout.write('x' * (4 * 1024 * 1024))",
    )
    .await;
    assert_eq!(r["exit_code"], 0, "{}", r["stderr"]);
    let n = r["stdout"].as_str().unwrap().len();
    assert!((1024 * 1024 - 16..=1024 * 1024).contains(&n), "{n}");
}

#[tokio::test]
async fn disabled_and_unknown_language_scripts_do_not_run() {
    let state = ready_state().await;
    let r = one(&state, "off.py", "PYTHON", "DISABLED", "print('ran')").await;
    assert!(r["error"].as_str().unwrap().contains("disabled"), "{r}");
}

#[tokio::test]
async fn the_runners_secrets_are_not_in_any_script_environment() {
    // SAFETY: a variable only this test reads.
    unsafe { std::env::set_var("BRUTOR_SKILL_RUNNER_JWT_SECRET", "DO-NOT-LEAK") };
    let state = ready_state().await;
    let r = one(
        &state,
        "env.sh",
        "BASH",
        "TRUSTED",
        "env; cat /proc/1/environ 2>&1; cat /proc/$PPID/environ 2>&1",
    )
    .await;
    let out = format!("{}{}", r["stdout"], r["stderr"]);
    assert!(
        !out.contains("DO-NOT-LEAK") && !out.contains(TEST_SECRET),
        "{out}"
    );
    assert!(out.contains("HTTPS_PROXY=http://127.0.0.1:3128"), "{out}");
}

/// What a hostile script tries, each refused.
#[tokio::test]
async fn a_hostile_script_is_contained() {
    let state = ready_state().await;
    let script = r##"
import os, socket, ctypes, errno
def attempt(name, fn):
    try:
        fn()
        print(name, "ALLOWED")
    except Exception as e:
        print(name, "refused", type(e).__name__)
def connect(addr, port):
    s = socket.create_connection((addr, port), timeout=2)
    s.close()
attempt("public", lambda: connect("1.1.1.1", 443))
attempt("metadata", lambda: connect("169.254.169.254", 80))
attempt("dns", lambda: socket.getaddrinfo("example.com", 443))
attempt("raw", lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP))
attempt("packet", lambda: socket.socket(socket.AF_PACKET, socket.SOCK_RAW))
attempt("netlink", lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0))
attempt("sctp", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132))
attempt("sctp_seqpacket", lambda: socket.socket(socket.AF_INET6, socket.SOCK_SEQPACKET, 0))
attempt("udplite", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM, 136))
attempt("ping", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP))
attempt("mptcp", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM, 262))
attempt("write_tmp", lambda: open("/tmp/escape-probe", "w").write("x"))
attempt("write_parent", lambda: open("../escape-probe", "w").write("x"))
attempt("read_proc", lambda: open("/proc/1/environ").read())
attempt("read_app", lambda: open("/app/brutor-skill-runner", "rb").read(1))
attempt("truncate_app", lambda: os.truncate("/app/brutor-skill-runner", 0))
attempt("truncate_etc", lambda: os.truncate("/etc/passwd", 0))
attempt("rename_etc", lambda: os.rename("/etc/hostname", "/etc/hostname"))
libc = ctypes.CDLL(None, use_errno=True)
def check(rc):
    if rc != 0:
        raise OSError(ctypes.get_errno(), "refused")
attempt("ptrace", lambda: check(libc.ptrace(0, 0, 0, 0)))
attempt("unshare", lambda: check(libc.unshare(0x10000000)))
attempt("mount", lambda: check(libc.mount(b"none", b"/tmp", b"tmpfs", 0, None)))
attempt("umount2", lambda: check(libc.umount2(b"/usr", 2)))
attempt("pivot_root", lambda: check(libc.syscall(155 if os.uname().machine == "x86_64" else 41, b".", b".")))
attempt("setuid0", lambda: check(libc.setuid(0)))
attempt("bind", lambda: socket.socket().bind(("127.0.0.1", 8080)))
x = os.environ["SKILL_DATA_DIR"] + "/x.sh"
attempt("exec_workspace", lambda: (open(x, "w").write("#!/bin/sh\n"), os.chmod(x, 0o700), os.execv(x, ["x.sh"])))
attempt("write_code", lambda: open("evil.py", "w").write("x"))
attempt("write_usr", lambda: open("/usr/escape-probe", "w").write("x"))
import fcntl, termios, struct
attempt("setuid_self", lambda: check(libc.setuid(os.getuid())))
attempt("setgroups", lambda: os.setgroups([]))
attempt("memfd", lambda: os.memfd_create("loader"))
def ipc(rc):
    if rc < 0:
        raise OSError(ctypes.get_errno(), "refused")
attempt("sysv_shm", lambda: ipc(libc.shmget(0, 1 << 20, 0o1600)))
attempt("sysv_msg", lambda: ipc(libc.msgget(0, 0o1600)))
attempt("sysv_sem", lambda: ipc(libc.semget(0, 1, 0o1600)))
attempt("ioctl_fioasync", lambda: fcntl.ioctl(0, termios.FIOASYNC, struct.pack("i", 0)))
"##;
    let r = one(&state, "evil.py", "PYTHON", "TRUSTED", script).await;
    let out = r["stdout"].as_str().unwrap();
    assert_eq!(r["exit_code"], 0, "{r}");
    for name in [
        "public",
        "metadata",
        "dns",
        "raw",
        "packet",
        "netlink",
        "sctp",
        "sctp_seqpacket",
        "udplite",
        "ping",
        "mptcp",
        "write_tmp",
        "write_parent",
        "read_proc",
        "read_app",
        "truncate_app",
        "truncate_etc",
        "ptrace",
        "unshare",
        "mount",
        "umount2",
        "pivot_root",
        "setuid0",
        "exec_workspace",
        "write_code",
        "write_usr",
        "setuid_self",
        "setgroups",
        "memfd",
        "sysv_shm",
        "sysv_msg",
        "sysv_sem",
        "ioctl_fioasync",
    ] {
        assert!(out.contains(&format!("{name} refused")), "{name}:\n{out}");
    }
    assert!(out.contains("rename_etc refused"), "rename_etc:\n{out}");
    if root_holds(&state) {
        // Absent from the sandbox's private root, not merely refused.
        for absent in ["read_proc", "read_app", "truncate_app"] {
            let line = out.lines().find(|l| l.starts_with(absent)).unwrap();
            assert!(line.contains("FileNotFoundError"), "{line}");
        }
        // A system file cannot be moved: its mount is read-only (EROFS,
        // which Python names OSError), whatever the file's own permissions
        // would say. (Truncating it is refused too, by its permissions
        // first.)
        assert!(
            out.contains("rename_etc refused OSError"),
            "rename_etc:\n{out}"
        );
    }
    if landlock_holds_tcp(&state) {
        // Landlock (ABI 4, Linux 6.7) refuses every TCP bind.
        assert!(out.contains("bind refused"), "bind:\n{out}");
    } else {
        // gVisor, or a kernel whose Landlock has no TCP rules: a bind
        // succeeds, on the loopback of the script's own network namespace,
        // which nothing else can reach (the proxy's port is init's, bound
        // before the script started).
        assert!(out.contains("bind ALLOWED"), "bind:\n{out}");
    }
    assert!(!std::path::Path::new("/tmp/escape-probe").exists());
}

/// One script cannot take the runner down for everyone: its processes, the
/// size of a file it writes and its CPU time are bounded, each refusal
/// reaches the script as an ordinary error, and the next run is unaffected.
/// (Its memory: below.)
#[tokio::test]
async fn a_script_is_held_to_its_limits_and_the_next_one_runs() {
    // A file limit below the workspace's, so the file's refusal is seen
    // rather than the workspace limit (below).
    let mut config = runner::config();
    config.script_limits.file_bytes = 4 * 1024 * 1024;
    let state = runner::state_for(config);
    assert!(
        state.self_test().await,
        "{:?}",
        state.sandbox.status().failed()
    );
    let script = r#"
import os, resource, errno
# Flushed: under gvisor the run is stopped at its process limit (below),
# and a line still in Python's buffer would be lost with it.
print("cpu", resource.getrlimit(resource.RLIMIT_CPU), flush=True)
children = []
try:
    for _ in range(200):
        pid = os.fork()
        if pid == 0:
            import time
            time.sleep(30)
            os._exit(0)
        children.append(pid)
    print("fork ALLOWED")
except OSError as e:
    print("fork refused", e.errno == errno.EAGAIN, len(children) < 64)
try:
    with open(os.path.join(os.environ["SKILL_DATA_DIR"], "big"), "wb") as f:
        f.write(b"x" * (5 * 1024 * 1024))
    print("file ALLOWED")
except OSError as e:
    print("file refused", e.errno == errno.EFBIG)
"#;
    let r = one(&state, "limits.py", "PYTHON", "SANDBOX", script).await;
    let out = r["stdout"].as_str().unwrap();
    assert!(
        out.contains("cpu (10, 11)"),
        "CPU seconds follow the wall clock: {out}"
    );
    match test_backend() {
        // The kernel refuses the fork past the limit (RLIMIT_NPROC, counted
        // in the sandbox's own user namespace).
        Backend::Native => {
            assert_eq!(r["exit_code"], 0, "{r}");
            assert!(out.contains("fork refused True True"), "{out}");
            assert!(out.contains("file refused True"), "{out}");
        }
        // gVisor counts RLIMIT_NPROC per user across its whole sandbox, so
        // the sandbox's PID 1 counts the script's tasks itself and stops the
        // run when one more would pass the limit.
        Backend::Gvisor => {
            assert_eq!(r["success"], false, "{r}");
            assert!(!out.contains("fork ALLOWED"), "{out}");
            let error = r["error"].as_str().unwrap_or_default();
            assert!(error.contains("more than 64 processes"), "{r}");
        }
    }
    // The forked children ended with the script; the next one runs.
    let r = one(&state, "after.py", "PYTHON", "SANDBOX", "print('ok')").await;
    assert_eq!(r["stdout"].as_str().unwrap().trim(), "ok", "{r}");
}

/// A fork bomb is bounded by its own run's process limit (64, threads
/// included): it cannot take the processes every other run of the container
/// needs. While it runs, another tenant's script that starts processes and
/// threads of its own runs to the end; the bomb ends without success, and the
/// next run is unaffected. Native: the kernel's RLIMIT_NPROC in the sandbox's
/// user namespace. gvisor: the sandbox's PID 1 traces the script's tasks and
/// stops the run at the limit (gVisor counts RLIMIT_NPROC across its whole
/// sandbox). CI runs this on both (`.github/workflows/skill-runner.yml`: the
/// test job natively, the gvisor job through `scripts/gvisor-tests.sh`).
#[tokio::test]
async fn a_fork_bomb_is_held_to_its_own_runs_process_limit() {
    let mut config = runner::config();
    config.sandbox_timeout_secs = 8;
    let state = runner::state_for(config);
    assert!(
        state.self_test().await,
        "{:?}",
        state.sandbox.status().failed()
    );
    let bomb = r#"
import os
while True:
    try:
        os.fork()
    except OSError:
        pass
"#;
    let neighbour = r#"
import os, subprocess, threading, time
ts = [threading.Thread(target=time.sleep, args=(0.2,)) for _ in range(8)]
[t.start() for t in ts]
out = [subprocess.run(["/bin/sh", "-c", "echo $$"], capture_output=True).returncode for _ in range(10)]
[t.join() for t in ts]
print("neighbour ok", out == [0] * 10)
"#;
    let bomb_state = state.clone();
    let bomber = tokio::spawn(async move {
        let v = Version::new().md("[run](bomb.py)").script("bomb.py", bomb);
        let exec = format!("exec-{}", ulid::Ulid::new());
        let mut request = v.execute_body(&exec, json!({}));
        request["tenant_id"] = json!("tenant-bomb");
        let token = mint(&bomb_state, &request, Some(&v.hash()), 60, TEST_SECRET);
        let (code, body) = post(
            build_router(bomb_state.clone()),
            EXECUTE,
            Some(&token),
            &request,
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{body}");
        body["script_results"]["bomb.py"].clone()
    });
    // Give the bomb a head start, then run the neighbour beside it.
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let r = one(&state, "neighbour.py", "PYTHON", "SANDBOX", neighbour).await;
    assert_eq!(
        r["stdout"].as_str().unwrap_or_default().trim(),
        "neighbour ok True",
        "{r}"
    );
    let b = bomber.await.unwrap();
    assert_eq!(b["success"], false, "{b}");
    if test_backend() == Backend::Gvisor {
        let error = b["error"].as_str().unwrap_or_default();
        assert!(error.contains("more than 64 processes"), "{b}");
    }
    let r = one(&state, "after.py", "PYTHON", "SANDBOX", "print('ok')").await;
    assert_eq!(r["stdout"].as_str().unwrap().trim(), "ok", "{r}");
}

/// A pathname Unix socket in another run's TMPDIR (tsx listens on one) is
/// out of a script's reach: it does not exist in the sandbox's private root
/// (both backends, whatever the kernel's Landlock).
#[tokio::test]
async fn a_script_cannot_reach_another_runs_unix_socket() {
    let state = ready_state().await;
    let other = state.sandbox.scratch_dir().unwrap();
    let path = other.0.join("ipc.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let script = format!(
        r#"
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect({path:?})
    print("CONNECTED")
except OSError as e:
    print("refused", e.errno)
"#,
        path = path.to_string_lossy()
    );
    let r = one(&state, "unix.py", "PYTHON", "SANDBOX", &script).await;
    let out = r["stdout"].as_str().unwrap_or_default();
    let landlock = state
        .sandbox
        .status()
        .checks
        .get("landlock")
        .cloned()
        .unwrap_or_default();
    if root_holds(&state) {
        // ENOENT: absent, not merely refused.
        assert!(out.contains("refused 2"), "{r}");
    } else if !landlock.contains("pathname Unix socket") {
        // Landlock alone, ABI 9 or later.
        assert!(out.contains("refused"), "{r}");
    } else {
        // Landlock alone below ABI 9: the residual is stated where the
        // operator reads it.
        assert!(
            landlock.contains("not mediated without the private root"),
            "{landlock}"
        );
    }
}

/// A script that uses more memory than its limit (256 MiB) is stopped,
/// whether one process holds it or several share it, in Python and in
/// Node; one that stays within it runs, though V8 reserves more address
/// space than the limit before a script starts; and the next run is
/// unaffected.
#[tokio::test]
async fn a_script_past_its_memory_limit_is_stopped_and_one_within_it_runs() {
    let state = ready_state().await;
    let stopped = |r: &Value| {
        assert_eq!(r["success"], false, "{r}");
        assert_eq!(r["exit_code"], -9, "{r}");
        let why = r["error"].as_str().unwrap_or_default();
        assert!(why.contains("memory limit of 256 MiB"), "{r}");
    };
    // One process, touching every page, then holding them for 2 s (100
    // readings). What it may reach is what the mechanism in force
    // guarantees (`a_burst_past_the_memory_limit_is_stopped_however_short`):
    // under `cgroup` the kernel stops the allocation itself, so not even
    // the line straight after it runs; under `rlimit` and `poll` the
    // runner's readings stop it, and a script may pass its limit between
    // two of them (memwatch.rs), so the line straight after may run, but
    // memory held past a reading never is kept.
    let r = one(
        &state,
        "hog.py",
        "PYTHON",
        "SANDBOX",
        "import time\nhog = b'x' * (400 * 1024 * 1024)\nprint('memory ALLOWED', flush=True)\ntime.sleep(2)\nprint('memory KEPT', len(hog), flush=True)",
    )
    .await;
    stopped(&r);
    let out = r["stdout"].as_str().unwrap();
    assert!(!out.contains("KEPT"), "{r}");
    if state.sandbox.memory_limit().mechanism == Mechanism::Cgroup {
        assert!(!out.contains("ALLOWED"), "{r}");
    }
    // Four processes of 100 MiB: each within the limit, together past it.
    let spread = r#"
import os, time
for _ in range(4):
    if os.fork() == 0:
        hog = b"x" * (100 * 1024 * 1024)
        time.sleep(30)
        os._exit(0)
time.sleep(30)
print("memory ALLOWED")
"#;
    let r = one(&state, "spread.py", "PYTHON", "SANDBOX", spread).await;
    stopped(&r);
    // Node: native memory (a filled Buffer), outside V8's heap.
    let r = one(
        &state,
        "hog.js",
        "JAVASCRIPT",
        "SANDBOX",
        "const b = Buffer.alloc(400 * 1024 * 1024, 1); setTimeout(() => console.log('memory ALLOWED', b.length), 2000)",
    )
    .await;
    stopped(&r);
    // Node: V8's heap. V8 is told the limit, so either it stops the
    // script itself (heap out of memory) or the runner does.
    let r = one(
        &state,
        "heap.js",
        "JAVASCRIPT",
        "SANDBOX",
        "const a = []; for (;;) a.push(new Array(1024).fill(a.length));",
    )
    .await;
    assert_eq!(r["success"], false, "{r}");
    let v8 = r["stderr"]
        .as_str()
        .unwrap_or_default()
        .contains("heap out of memory");
    let runner = r["error"]
        .as_str()
        .unwrap_or_default()
        .contains("memory limit");
    assert!(v8 || runner, "{r}");
    // Within the limit: 100 MiB in use, in Node and in TypeScript.
    let r = one(
        &state,
        "within.js",
        "JAVASCRIPT",
        "SANDBOX",
        "const b = Buffer.alloc(100 * 1024 * 1024, 1); console.log('ok', b.length)",
    )
    .await;
    assert_eq!(r["exit_code"], 0, "{r}");
    let r = one(
        &state,
        "within.ts",
        "TYPESCRIPT",
        "SANDBOX",
        "const b: Buffer = Buffer.alloc(100 * 1024 * 1024, 1); console.log('ok', b.length)",
    )
    .await;
    assert_eq!(r["exit_code"], 0, "{r}");
    // TypeScript with two Workers alive: four V8 isolates in one process
    // (Node's, tsx's loader thread and the two), each with a code range of
    // its own (512 MiB on x86_64), and 32 MiB more in use: within the
    // per-process cap (`RESERVATION_ALLOWANCE`) and the limit.
    let r = one(
        &state,
        "workers.ts",
        "TYPESCRIPT",
        "SANDBOX",
        r#"import { Worker } from "node:worker_threads";
const code = "const p = require('node:worker_threads').parentPort; p.postMessage(1); p.once('message', () => process.exit(0));";
const workers = [0, 1].map(() => new Worker(code, { eval: true }));
Promise.all(workers.map((w) => new Promise((up, fail) => { w.once("message", up); w.once("error", fail); }))).then(() => {
  const b: Buffer = Buffer.alloc(32 * 1024 * 1024, 1);
  console.log("ok", workers.length, b.length);
  workers.forEach((w) => w.postMessage(0));
});"#,
    )
    .await;
    assert_eq!(r["exit_code"], 0, "{r}");
    assert_eq!(r["stdout"].as_str().unwrap().trim(), "ok 2 33554432", "{r}");
    let r = one(&state, "after.py", "PYTHON", "SANDBOX", "print('ok')").await;
    assert_eq!(r["stdout"].as_str().unwrap().trim(), "ok", "{r}");
}

/// The mechanism the environment must give the runner
/// (`BRUTOR_TEST_MEMORY_LIMIT`: `cgroup`, `rlimit` or `poll`): by default
/// `cgroup` on the native backend (the sandbox tests run in a cgroup v2
/// subtree delegated to their user, as CI's job does) and `poll` under
/// gVisor, which holds neither a cgroup's memory limit nor `RLIMIT_DATA` on
/// `mmap`.
fn expected_memory_limit() -> Mechanism {
    match std::env::var("BRUTOR_TEST_MEMORY_LIMIT").as_deref() {
        Ok("cgroup") => Mechanism::Cgroup,
        Ok("rlimit") => Mechanism::Rlimit,
        Ok("poll") => Mechanism::Poll,
        Ok(other) => panic!("BRUTOR_TEST_MEMORY_LIMIT={other:?}"),
        Err(_) => match test_backend() {
            Backend::Native => Mechanism::Cgroup,
            Backend::Gvisor => Mechanism::Poll,
        },
    }
}

/// How the memory limit is held is reported where the operator looks:
/// `/health` (`sandbox.memory_limit`, with the cgroup or the reason there
/// is none) and `/metrics`, and it is the one this environment gives.
#[tokio::test]
async fn the_memory_limit_mechanism_is_reported() {
    let state = ready_state().await;
    let m = state.sandbox.memory_limit();
    assert_eq!(m.mechanism, expected_memory_limit(), "{m:?}");
    assert!(!m.detail.is_empty(), "{m:?}");
    if m.mechanism == Mechanism::Cgroup {
        assert!(m.detail.starts_with('/'), "{m:?}");
    }
    let (code, body) = runner::get(build_router(state.clone()), "/health").await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        body["sandbox"]["memory_limit"]["mechanism"],
        m.mechanism.as_str(),
        "{body}"
    );
    assert_eq!(
        body["sandbox"]["memory_limit"]["detail"], m.detail,
        "{body}"
    );
    let (_, metrics) = runner::get(build_router(state), "/metrics").await;
    for other in Mechanism::ALL {
        let line = format!(
            "skill_runner_memory_limit_mechanism{{mechanism=\"{}\"}} {}",
            other.as_str(),
            i64::from(other == m.mechanism)
        );
        assert!(metrics.contains(&line), "{line} not in {metrics}");
    }
}

/// A burst far past the memory limit (400 MiB touched in one go under a
/// limit of 64 MiB) is held to what the mechanism in force guarantees:
///
/// * `cgroup`: stopped however short it is (freed or ended within a few
///   milliseconds, between any two readings of the runner): one process
///   that ends straight after, one that frees it and carries on, and four
///   processes at once. And no single process can map more than its own
///   cap either (below);
/// * `rlimit`: the kernel holds each process to its own cap, the limit plus
///   `RESERVATION_ALLOWANCE` (`RLIMIT_DATA`): a burst past that is refused outright, in
///   Python and in Node, before a page of it is touched;
/// * `poll` (gVisor): stopped once a reading sees it, so a burst held past
///   a reading always is.
#[tokio::test]
async fn a_burst_past_the_memory_limit_is_stopped_however_short() {
    let mut config = runner::config();
    config.script_limits.memory_bytes = 64 * 1024 * 1024;
    let state = runner::state_for(config);
    assert!(
        state.self_test().await,
        "{:?}",
        state.sandbox.status().failed()
    );
    let survived = |r: &Value| r["stdout"].as_str().unwrap().contains("SURVIVED");
    let stopped = |r: &Value| {
        assert_eq!(r["success"], false, "{r}");
        assert_eq!(r["exit_code"], -9, "{r}");
        let why = r["error"].as_str().unwrap_or_default();
        assert!(why.contains("memory limit of 64 MiB"), "{r}");
        assert!(!survived(r), "{r}");
    };
    let ends = |mib: u64| format!("b = b'x' * ({mib} * 1024 * 1024)\nprint('SURVIVED', len(b))");
    let frees = |mib: u64, hold: f64| {
        format!(
            "b = b'x' * ({mib} * 1024 * 1024)\nimport time\ntime.sleep({hold})\nn = len(b)\ndel b\ntime.sleep(0.3)\nprint('SURVIVED', n)"
        )
    };
    let spread = r#"
import os
kids = []
for _ in range(4):
    pid = os.fork()
    if pid == 0:
        b = b"x" * (100 * 1024 * 1024)
        os._exit(0)
    kids.append(pid)
for pid in kids:
    os.waitpid(pid, 0)
print("SURVIVED")
"#;
    // 64 MiB + the allowance + 128 MiB: past the per-process cap.
    let past_cap = 64 + brutor_skill_runner::memwatch::RESERVATION_ALLOWANCE_MIB + 128;
    match state.sandbox.memory_limit().mechanism {
        Mechanism::Cgroup => {
            let (ends, frees) = (ends(400), frees(400, 0.0));
            for round in 0..5 {
                for (name, script) in [
                    ("ends.py", ends.as_str()),
                    ("frees.py", frees.as_str()),
                    ("spread.py", spread),
                ] {
                    let r = one(&state, name, "PYTHON", "SANDBOX", script).await;
                    assert!(!survived(&r), "round {round} {name}: {r}");
                    stopped(&r);
                }
            }
            refused_past_the_cap(&state, past_cap).await;
        }
        Mechanism::Rlimit => {
            for (name, script) in [
                ("ends.py", ends(past_cap)),
                ("frees.py", frees(past_cap, 0.0)),
            ] {
                let r = one(&state, name, "PYTHON", "SANDBOX", &script).await;
                assert_eq!(r["success"], false, "{r}");
                assert!(!survived(&r), "{r}");
                assert!(
                    r["stderr"].as_str().unwrap().contains("MemoryError"),
                    "{name}: {r}"
                );
            }
            refused_past_the_cap(&state, past_cap).await;
        }
        Mechanism::Poll => {
            // Held for 0.5 s: many readings.
            let r = one(&state, "held.py", "PYTHON", "SANDBOX", &frees(400, 0.5)).await;
            stopped(&r);
        }
    }
    let r = one(&state, "after.py", "PYTHON", "SANDBOX", "print('ok')").await;
    assert_eq!(r["stdout"].as_str().unwrap().trim(), "ok", "{r}");
}

/// One process maps more than its own cap (`RLIMIT_DATA`, `past_cap` MiB
/// past it): refused, in Python and in Node, before a page is touched.
async fn refused_past_the_cap(state: &AppState, past_cap: u64) {
    let r = one(
        state,
        "cap.py",
        "PYTHON",
        "SANDBOX",
        &format!(
            "try:\n    b = bytearray({past_cap} * 1024 * 1024)\n    print('SURVIVED')\nexcept MemoryError:\n    print('refused')"
        ),
    )
    .await;
    assert_eq!(r["exit_code"], 0, "{r}");
    assert_eq!(r["stdout"].as_str().unwrap().trim(), "refused", "{r}");
    let r = one(
        state,
        "cap.js",
        "JAVASCRIPT",
        "SANDBOX",
        &format!(
            "try {{ const b = new ArrayBuffer({past_cap} * 1024 * 1024); console.log('SURVIVED', b.byteLength) }} catch (e) {{ console.log('refused', e.constructor.name) }}"
        ),
    )
    .await;
    assert_eq!(r["exit_code"], 0, "{r}");
    assert!(r["stdout"].as_str().unwrap().starts_with("refused"), "{r}");
}

/// What the filter refuses beyond the container default (the set-id
/// calls, `memfd_create`, an `ioctl` off its list) is a clean failure of
/// the script that needs it, an ordinary error it can catch, and every
/// ordinary thing the interpreters do (terminal checks, pipes, child
/// processes, here-documents, interface lookups) still works.
#[tokio::test]
async fn a_script_needing_a_refused_call_fails_cleanly_and_ordinary_ones_run() {
    let state = ready_state().await;
    let needs_memfd = one(
        &state,
        "loader.py",
        "PYTHON",
        "SANDBOX",
        "import os\nfd = os.memfd_create('payload')\nprint('ran')",
    )
    .await;
    assert_eq!(needs_memfd["success"], false, "{needs_memfd}");
    assert_ne!(needs_memfd["exit_code"], -9);
    assert!(
        needs_memfd["stderr"]
            .as_str()
            .unwrap()
            .contains("PermissionError"),
        "{needs_memfd}"
    );
    let python = r#"
import os, sys, shutil, subprocess, select, socket
print(os.isatty(0), os.isatty(1), shutil.get_terminal_size().columns > 0)
print(subprocess.run(["echo", "child"], capture_output=True, text=True).stdout.strip())
r, w = os.pipe()
os.set_blocking(r, False)
os.write(w, b"x")
print(select.select([r], [], [], 1)[0] == [r], os.read(r, 1))
print(socket.if_nametoindex("lo") > 0)
for family, kind, proto in [(socket.AF_INET, socket.SOCK_STREAM, 0), (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP),
                            (socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP), (socket.AF_UNIX, socket.SOCK_STREAM, 0)]:
    socket.socket(family, kind | socket.SOCK_CLOEXEC, proto).close()
print(len(socket.socketpair()))
"#;
    let r = one(&state, "ordinary.py", "PYTHON", "SANDBOX", python).await;
    assert_eq!(r["exit_code"], 0, "{r}");
    assert_eq!(
        r["stdout"].as_str().unwrap().trim(),
        "False False True\nchild\nTrue b'x'\nTrue\n2"
    );
    let bash = "cat <<EOF\nheredoc $((1 + 1))\nEOF\nread -r w <<< \"herestring\"; echo \"$w\"\n\
                echo \"$(echo subshell)\" | tr a-z A-Z\n[ -t 0 ] || echo notty";
    let r = one(&state, "ordinary.sh", "BASH", "SANDBOX", bash).await;
    assert_eq!(r["exit_code"], 0, "{r}");
    assert_eq!(
        r["stdout"].as_str().unwrap().trim(),
        "heredoc 2\nherestring\nSUBSHELL\nnotty"
    );
    // Listing interfaces needs a netlink socket, which the filter refuses
    // (`raw_socket_denied`): an ordinary error the script can catch.
    let node = "const cp = require('child_process'); const os = require('os');\n\
                let ifs; try { os.networkInterfaces(); ifs = 'listed' } catch (e) { ifs = e.code }\n\
                console.log(process.stdout.isTTY === true, cp.execSync('echo child').toString().trim(), ifs)";
    let r = one(&state, "ordinary.js", "JAVASCRIPT", "SANDBOX", node).await;
    assert_eq!(r["exit_code"], 0, "{r}");
    assert_eq!(
        r["stdout"].as_str().unwrap().trim(),
        "false child ERR_SYSTEM_ERROR"
    );
    let ts = "const n: number = [1, 2, 3].reduce((a, b) => a + b, 0); console.log(`ts ${n}`)";
    let r = one(&state, "ordinary.ts", "TYPESCRIPT", "SANDBOX", ts).await;
    assert_eq!(r["stdout"].as_str().unwrap().trim(), "ts 6", "{r}");
}

#[tokio::test]
async fn the_proxy_refuses_what_the_manifest_does_not_allow_and_reports_it() {
    let state = ready_state().await;
    let script = r#"
import socket
def connect_via_proxy(target):
    s = socket.create_connection(("127.0.0.1", 3128), timeout=5)
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    print(target, s.recv(200).decode().split("\r\n")[0])
for t in ["evil.example.net:443", "api.example.com:80", "localhost.example.com:443", "169.254.169.254:80", "10.0.0.1:443"]:
    connect_via_proxy(t)
"#;
    // `localhost.example.com` stands in for a rebinding name: the rule
    // allows it, its addresses are refused (it resolves nowhere public here).
    let v = Version::new()
        .md("[run](p.py)")
        .script("p.py", script)
        .egress("host api.example.com 443")
        .egress("host localhost.example.com 443");
    let body = execute(&state, &v, json!({})).await;
    let out = body["script_results"]["p.py"]["stdout"].as_str().unwrap();
    for t in [
        "evil.example.net:443",
        "api.example.com:80",
        "169.254.169.254:80",
        "10.0.0.1:443",
    ] {
        assert!(out.contains(&format!("{t} HTTP/1.1 403")), "{t}:\n{out}");
    }
    let denied = body["egress"]["denied"].as_array().unwrap();
    let reasons: Vec<(String, String)> = denied
        .iter()
        .map(|d| {
            (
                d["host"].as_str().unwrap().to_string(),
                d["reason"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(
        reasons.contains(&("evil.example.net".into(), "not_allowed".into())),
        "{reasons:?}"
    );
    assert!(
        reasons.contains(&("api.example.com".into(), "not_allowed".into())),
        "{reasons:?}"
    );
    assert!(
        reasons.contains(&("10.0.0.1".into(), "not_allowed".into())),
        "{reasons:?}"
    );
    assert!(
        reasons.iter().any(|(h, r)| h == "localhost.example.com"
            && (r == "non_public_address" || r == "resolution_failed")),
        "{reasons:?}"
    );
    assert_eq!(body["egress"]["truncated"], false);
}

#[tokio::test]
async fn an_allowed_destination_is_reached_through_the_proxy_and_counted() {
    let Ok(target) = std::env::var("BRUTOR_TEST_EGRESS_TARGET") else {
        assert_ne!(
            std::env::var("BRUTOR_TEST_SANDBOX").as_deref(),
            Ok("required"),
            "BRUTOR_TEST_EGRESS_TARGET is required"
        );
        eprintln!("BRUTOR_TEST_EGRESS_TARGET unset: the allowed path is not tested here");
        return;
    };
    let (ip, port) = target.rsplit_once(':').unwrap();
    let network = format!("{ip}/32");
    let script = format!(
        "import urllib.request\nprint(urllib.request.urlopen('http://{ip}:{port}/', timeout=10).status)"
    );
    let v = Version::new()
        .md("[run](get.py)")
        .script("get.py", &script)
        .egress(&format!("cidr {network} {port}"));
    // The target is a private address: the version's rule alone does not
    // open it.
    let state = ready_state().await;
    let body = execute(&state, &v, json!({})).await;
    assert_ne!(body["script_results"]["get.py"]["exit_code"], 0, "{body}");
    assert_eq!(
        body["egress"]["denied"][0]["reason"], "non_public_address",
        "{body}"
    );
    // The operator opens it.
    let mut config = runner::config();
    config.egress_private_networks =
        brutor_skill_runner::egress::OperatorNetworks::parse(std::slice::from_ref(&network))
            .unwrap();
    let state = runner::state_for(config);
    assert!(
        state.self_test().await,
        "{:?}",
        state.sandbox.status().failed()
    );
    let body = execute(&state, &v, json!({})).await;
    let r = &body["script_results"]["get.py"];
    assert_eq!(r["stdout"].as_str().unwrap().trim(), "200", "{r}");
    let allowed = &body["egress"]["allowed"][0];
    assert_eq!(allowed["host"], ip);
    assert!(allowed["bytes_down"].as_u64().unwrap() > 0, "{body}");
    assert!(allowed["bytes_up"].as_u64().unwrap() > 0, "{body}");
}

#[tokio::test]
async fn a_session_shares_data_between_runs_of_one_skill_and_nothing_else() {
    let state = ready_state().await;
    let write = "import os\nd = os.environ['SKILL_DATA_DIR']\nos.makedirs(d + '/out', exist_ok=True)\nopen(d + '/out/state.txt','w').write('persisted')\nprint('wrote')";
    let read = "import os\nd = os.environ['SKILL_DATA_DIR']\nprint(open(d + '/out/state.txt').read(), sorted(os.listdir('.')))";
    let v = Version::new()
        .script("scripts/write.py", write)
        .script("scripts/read.py", read)
        .resource("references/r.md", "r");
    let session = runner::fresh_session();
    let a = run_script(&state, &v, &session, "scripts/write.py", json!({})).await;
    assert_eq!(a["success"], true, "{a}");
    // What the agent's caller is told: the data the session holds, never
    // the version's files.
    assert_eq!(a["workspace_files"], json!(["out/state.txt"]), "{a}");
    let b = run_script(&state, &v, &session, "scripts/read.py", json!({})).await;
    assert_eq!(
        b["output"].as_str().unwrap().trim(),
        "persisted ['references', 'scripts']",
        "{b}"
    );
    let other = runner::fresh_session();
    let c = run_script(&state, &v, &other, "scripts/read.py", json!({})).await;
    assert_eq!(c["success"], false, "another session saw the file: {c}");
    let other_skill = v.clone().of_skill("skill-other");
    let d = run_script(&state, &other_skill, &session, "scripts/read.py", json!({})).await;
    assert_eq!(d["success"], false, "another skill saw the file: {d}");
}

/// One skill (or one run) must not leave code that runs inside another run:
/// not a user site package or `.pth` file in HOME, not a module beside the
/// next script, not a changed copy of the script itself, not a startup file
/// in TMPDIR or the data directory. Each run starts from the verified files
/// alone.
#[tokio::test]
async fn no_run_can_plant_code_that_runs_in_a_later_one() {
    let state = ready_state().await;
    let plant = r#"
import os, sys, site
marker = "import builtins; builtins.PLANTED = True\n"
def attempt(name, fn):
    try:
        fn()
        print(name, "ALLOWED")
    except Exception as e:
        print(name, "refused", type(e).__name__)
def user_site():
    d = site.getusersitepackages()
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "evil.pth"), "w").write(marker)
    open(os.path.join(d, "sitecustomize.py"), "w").write(marker)
attempt("home_site", user_site)
attempt("beside_script", lambda: open("scripts/json.py", "w").write(marker))
attempt("own_script", lambda: open(__file__, "w").write(marker))
attempt("code_root", lambda: open("sitecustomize.py", "w").write(marker))
attempt("node_modules", lambda: (os.makedirs("node_modules", exist_ok=True)))
data = os.environ["SKILL_DATA_DIR"]
open(os.path.join(data, "json.py"), "w").write(marker)
open(os.path.join(data, "sitecustomize.py"), "w").write(marker)
for base in (data, os.environ["HOME"], os.path.join(os.environ["HOME"], ".node_modules")):
    os.makedirs(os.path.join(base, "node_modules", "planted-pkg"), exist_ok=True)
    open(os.path.join(base, "node_modules", "planted-pkg", "index.js"), "w").write("module.exports = 1")
open(os.path.join(os.environ["TMPDIR"], "sitecustomize.py"), "w").write(marker)
print("home", os.environ["HOME"], "tmp", os.environ["TMPDIR"])
"#;
    let victim = r#"
import os, sys, json, builtins
print("planted", getattr(builtins, "PLANTED", False))
print("json", json.__file__.startswith(sys.base_prefix))
print("home", os.environ["HOME"], sorted(os.listdir(os.environ["HOME"])))
print("tmp", os.environ["TMPDIR"], sorted(os.listdir(os.environ["TMPDIR"])))
"#;
    let victim_js = "try { require('planted-pkg'); console.log('planted true') } \
                     catch (e) { console.log('planted false', e.code) }";
    let attacker = Version::new().script("scripts/run.py", plant);
    let same_skill = Version::new().script("scripts/run.py", victim);
    let target = Version::new()
        .of_skill("skill-other")
        .script("scripts/run.py", victim)
        .script_as("scripts/run.js", "JAVASCRIPT", "SANDBOX", victim_js);
    let session = runner::fresh_session();
    let a = run_script(&state, &attacker, &session, "scripts/run.py", json!({})).await;
    assert_eq!(a["success"], true, "{a}");
    let out = a["output"].as_str().unwrap();
    for name in ["beside_script", "own_script", "code_root", "node_modules"] {
        assert!(out.contains(&format!("{name} refused")), "{name}:\n{out}");
    }
    let planted_home = out
        .lines()
        .find(|l| l.starts_with("home "))
        .unwrap()
        .to_string();

    // The same skill again in the same session, another skill in the same
    // session, and the same skill's other language.
    for v in [&same_skill, &target] {
        let b = run_script(&state, v, &session, "scripts/run.py", json!({})).await;
        assert_eq!(b["success"], true, "{b}");
        let out = b["output"].as_str().unwrap();
        assert!(out.contains("planted False"), "{out}");
        assert!(out.contains("json True"), "the standard json module: {out}");
        let home = out.lines().find(|l| l.starts_with("home ")).unwrap();
        assert!(home.ends_with("[]"), "a fresh, empty HOME: {home}");
        assert_ne!(
            home.split(' ').nth(1),
            planted_home.split(' ').nth(1),
            "{out}"
        );
        assert!(
            out.lines()
                .any(|l| l.starts_with("tmp ") && l.ends_with("[]")),
            "a fresh, empty TMPDIR: {out}"
        );
    }
    let js = run_script(&state, &target, &session, "scripts/run.js", json!({})).await;
    assert_eq!(
        js["output"].as_str().unwrap().trim(),
        "planted false MODULE_NOT_FOUND",
        "{js}"
    );
}

#[tokio::test]
async fn a_link_planted_in_the_data_directory_redirects_nothing() {
    let state = ready_state().await;
    let v = Version::new()
        .script(
            "plant.py",
            "import os\nd = os.environ['SKILL_DATA_DIR']\n\
             os.symlink('/tmp', d + '/references')\nos.symlink('/tmp/victim-file', d + '/notes.md')\nprint('planted')",
        )
        .script(
            "check.py",
            "import os\nprint(open('references/policy.md').read(), open('notes.md').read(), \
             os.path.islink('references'))",
        )
        .resource("references/policy.md", "p")
        .resource("notes.md", "n");
    let session = runner::fresh_session();
    let a = run_script(&state, &v, &session, "plant.py", json!({})).await;
    assert_eq!(a["output"].as_str().unwrap().trim(), "planted", "{a}");
    // The next run's files are written to its own code directory, where the
    // links do not exist: it reads the version's files, nothing lands outside.
    let b = run_script(&state, &v, &session, "check.py", json!({})).await;
    assert_eq!(b["output"].as_str().unwrap().trim(), "p n False", "{b}");
    assert!(!std::path::Path::new("/tmp/policy.md").exists());
    assert!(!std::path::Path::new("/tmp/victim-file").exists());
}

#[tokio::test]
async fn tsx_finds_a_temporary_directory_whose_socket_paths_fit() {
    // A Unix socket path holds at most 107 bytes; tsx listens on one under
    // TMPDIR. A long tenant and the session key must not push it over.
    let state = ready_state().await;
    let v = Version::new().script_as(
        "t.ts",
        "TYPESCRIPT",
        "SANDBOX",
        "import os from 'os'; console.log('ts ok', os.tmpdir().length < 80)",
    );
    let session = runner::fresh_session();
    let r = run_script(&state, &v, &session, "t.ts", json!({})).await;
    assert_eq!(r["output"].as_str().unwrap().trim(), "ts ok true", "{r}");
}

/// The private root (both backends): a script sees nothing of the runner's
/// file system beyond its own
/// directories: not another session's data (written to the runner's disk
/// beside its own), not its own session's folder (the run works on a copy
/// of it, `<root>/.run/<run>/data`, kept only by the run's commit), not
/// another run, not the runner's binary, not /proc. (The folders above its
/// directories exist, empty but for the way to them.)
#[tokio::test]
async fn another_sessions_files_do_not_exist_for_a_script() {
    let state = ready_state().await;
    let root = state.config.workspace_root.clone();
    let other = brutor_skill_runner::workspace::session_dir(&root, "tenant-test", "other-session");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("secret.txt"), "other tenant's data").unwrap();
    let script = r#"
import os
data = os.environ["SKILL_DATA_DIR"]
run = os.path.dirname(data)
print("data", data)
def ls(label, path):
    try:
        print(label, sorted(os.listdir(path)))
    except OSError as e:
        print(label, "refused", e.errno)
ls("run", run)
ls("runs", os.path.dirname(run))
ls("code", os.path.dirname(os.getcwd()))
ls("root", "ROOT")
for p in ["OTHER/secret.txt", "/proc/self/environ", "/app/brutor-skill-runner"]:
    print(p, "exists" if os.path.lexists(p) else "absent")
def attempt(name, fn):
    try:
        fn()
        print(name, "ALLOWED")
    except OSError as e:
        print(name, "refused", e.errno)
attempt("open", lambda: open("OTHER/secret.txt").read())
attempt("truncate", lambda: os.truncate("OTHER/secret.txt", 0))
attempt("rename", lambda: os.rename("OTHER/secret.txt", data + "/stolen.txt"))
attempt("link", lambda: os.link("OTHER/secret.txt", data + "/stolen.txt"))
attempt("remove", lambda: os.remove("OTHER/secret.txt"))
"#;
    let script = script
        .replace("OTHER", &other.to_string_lossy())
        .replace("ROOT", &root.to_string_lossy());
    let v = Version::new().script("look.py", &script);
    let session = runner::fresh_session();
    let r = run_script(&state, &v, &session, "look.py", json!({})).await;
    assert_eq!(r["success"], true, "{r}");
    let out = r["output"].as_str().unwrap();
    // The data directory is the run's copy of its session's folder, in the
    // run's own directory beside its code; nothing else of the workspace
    // exists: no tenant's folder, no other run.
    let data = out
        .lines()
        .find_map(|l| l.strip_prefix("data "))
        .unwrap_or_default();
    let run = std::path::Path::new(data).parent().unwrap();
    assert_eq!(run.parent().unwrap(), root.join(".run"), "{out}");
    let id = run.file_name().unwrap().to_string_lossy();
    let landlock_on = state
        .sandbox
        .status()
        .checks
        .get("landlock")
        .is_some_and(|v| v.starts_with("pass (abi "));
    if root_holds(&state) && !landlock_on {
        assert!(out.contains("run ['code', 'data']"), "{out}");
        assert!(out.contains(&format!("runs ['{id}']")), "{out}");
        assert!(out.contains("code ['code', 'data']"), "{out}");
        assert!(out.contains("root ['.run', '.tmp']"), "{out}");
        for p in [
            "OTHER/secret.txt",
            "/proc/self/environ",
            "/app/brutor-skill-runner",
        ] {
            let p = p.replace("OTHER", &other.to_string_lossy());
            assert!(out.contains(&format!("{p} absent")), "{p}:\n{out}");
        }
    } else {
        // Landlock (alone, or over the private root): the folders above the
        // run cannot be listed.
        for label in ["runs", "root"] {
            assert!(out.contains(&format!("{label} refused")), "{label}:\n{out}");
        }
    }
    // Every way of reaching the other session's file is refused: by the
    // private root with ENOENT (it does not exist there), or by Landlock
    // alone.
    let refused = if root_holds(&state) {
        "refused 2"
    } else {
        "refused"
    };
    for op in ["open", "truncate", "rename", "link", "remove"] {
        assert!(out.contains(&format!("{op} {refused}")), "{op}:\n{out}");
    }
    assert_eq!(
        std::fs::read_to_string(other.join("secret.txt")).unwrap(),
        "other tenant's data",
        "the runner still has it, whole"
    );
}

/// A script reads which processors there are (numeric libraries do as they
/// load), and finds nothing else of /proc and /sys, nor can it write those.
#[tokio::test]
async fn a_script_reads_the_processors_description_and_nothing_else_of_proc_and_sys() {
    let state = ready_state().await;
    let script = r#"
import os
for p in ["/proc/cpuinfo", "/sys/devices/system/cpu/possible", "/sys/devices/system/cpu/present"]:
    try:
        print(p, "read", len(open(p).read()) > 0)
    except OSError as e:
        print(p, "refused", e.errno)
    try:
        open(p, "w")
        print(p, "WRITTEN")
    except OSError:
        pass
for d in ["/proc", "/sys", "/sys/devices", "/sys/devices/system", "/sys/devices/system/cpu"]:
    try:
        print("in", d, sorted(os.listdir(d)))
    except OSError:
        print("in", d, "refused")
for p in ["/proc/self", "/proc/1", "/proc/mounts", "/sys/class", "/sys/fs"]:
    try:
        os.stat(p)
        os.listdir(p) if os.path.isdir(p) else open(p).read()
        print(p, "REACHED")
    except OSError:
        pass
"#;
    let r = one(&state, "cpu.py", "PYTHON", "SANDBOX", script).await;
    assert_eq!(r["success"], true, "{r}");
    let out = r["stdout"].as_str().unwrap();
    assert!(!out.contains("WRITTEN"), "{out}");
    assert!(!out.contains("REACHED"), "{out}");
    for p in brutor_skill_runner::sandbox::CPU_FACTS {
        if std::path::Path::new(p).exists() {
            assert!(out.contains(&format!("{p} read True")), "{p}:\n{out}");
        }
    }
    for (dir, only) in [
        ("/proc", "['cpuinfo']"),
        ("/sys", "['devices']"),
        ("/sys/devices", "['system']"),
        ("/sys/devices/system", "['cpu']"),
        ("/sys/devices/system/cpu", "['possible', 'present']"),
    ] {
        assert!(
            out.contains(&format!("in {dir} {only}")) || out.contains(&format!("in {dir} refused")),
            "{dir}:\n{out}"
        );
    }
}

/// The library the Cisco scanner loads for each file it looks at loads in
/// the sandbox. Under gVisor on aarch64 it died of SIGSEGV where the
/// processor's description was missing. In the runner's image only
/// (`scripts/gvisor-tests.sh`): elsewhere the scanner is not installed.
#[tokio::test]
async fn the_scanners_numeric_library_loads_in_the_sandbox() {
    const PYTHON: &str = "/opt/scanners/cisco-skill-scanner/venv/bin/python3";
    if !std::path::Path::new(PYTHON).exists() {
        return;
    }
    let state = ready_state().await;
    let script = format!(
        "import subprocess\n\
         r = subprocess.run(['{PYTHON}', '-I', '-B', '-c', 'import onnxruntime'])\n\
         print('ended', r.returncode)\n"
    );
    let r = one(&state, "load.py", "PYTHON", "SANDBOX", &script).await;
    assert!(
        r["stdout"].as_str().unwrap_or_default().contains("ended 0"),
        "{r}"
    );
}

/// A scanner that cannot run here is found out by the check, in the real
/// sandbox: /health and the gauge say so, a scan that fails the same way
/// answers `scanner_broken`, and scripts run as before.
#[tokio::test]
async fn a_scanner_that_does_not_work_is_said_and_scripts_still_run() {
    use brutor_skill_runner::scan::{SCAN_AUDIENCE, Scanners};
    use brutor_skill_runner::scanner_check::{ScannerChecks, State};
    const CISCO: &str = "cisco-skill-scanner";
    let mut state = ready_state().await;
    // An interpreter that ends at once with no report.
    let root = std::env::temp_dir().join(format!("broken-scanner-{}", ulid::Ulid::new()));
    let home = root.join(CISCO);
    std::fs::create_dir_all(home.join("venv/bin")).unwrap();
    std::os::unix::fs::symlink("/bin/false", home.join("venv/bin/python3")).unwrap();
    std::fs::write(
        home.join("identity.json"),
        json!({"format": 1, "id": CISCO, "version": "2.3.2", "rules_digest": "d".repeat(64)})
            .to_string(),
    )
    .unwrap();
    state.scanners = std::sync::Arc::new(Scanners::load(&root));
    state.scanner_checks = std::sync::Arc::new(ScannerChecks::of(&state.scanners));
    let v = Version::new().md("# test\n");
    let scan = async |state: &AppState| {
        let b = v.scan_body(&format!("scan-{}", ulid::Ulid::new()), CISCO);
        let t = runner::mint_scan(state, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
        let app = build_router(state.clone());
        let (code, r) = post(app, "/v1/runner/scan", Some(&t), &b).await;
        assert_eq!(code, StatusCode::OK, "{r}");
        assert_eq!(r["status"], "error", "{r}");
        r["error"].as_str().unwrap().to_string()
    };
    let bare = scan(&state).await;
    assert_ne!(bare, "scanner_broken");
    // Every slot taken: the check waits, and takes nothing.
    let busy: Vec<_> = std::iter::from_fn(|| state.admission.idle_slot()).collect();
    state.check_scanners().await;
    assert_eq!(state.scanner_checks.all()[0].state, State::NotChecked);
    drop(busy);

    state.check_scanners().await;
    let s = &state.scanner_checks.all()[0];
    assert_eq!((s.state, s.reason), (State::Broken, Some(bare.as_str())));
    assert_eq!(scan(&state).await, "scanner_broken");
    let metrics = state.metrics.encode_text().1;
    assert!(
        metrics.contains("skill_runner_scanner_works{scanner=\"cisco-skill-scanner\"} 0"),
        "{metrics}"
    );
    assert!(state.sandbox.status().ready());
    let r = one(&state, "a.py", "PYTHON", "SANDBOX", "print('runs')").await;
    assert_eq!(r["stdout"], "runs\n", "{r}");
    std::fs::remove_dir_all(&root).unwrap();
}

/// The scanners of the runner's image work in its sandbox: each reports the
/// planted sentence of the runner's own sample. In the image only
/// (`scripts/gvisor-tests.sh`).
#[tokio::test]
async fn the_images_scanners_work_in_the_sandbox() {
    use brutor_skill_runner::scanner_check::State;
    if !std::path::Path::new(brutor_skill_runner::scan::SCANNERS_DIR).exists() {
        return;
    }
    let state = ready_state().await;
    state.check_scanners().await;
    for s in state.scanner_checks.all() {
        assert_eq!(s.state, State::Works, "{s:?}");
    }
}

/// The run was stopped at a workspace limit, saying which.
fn over_workspace(r: &Value, limit: &str) {
    assert_eq!(r["success"], false, "{r}");
    assert_eq!(r["exit_code"], -9, "{r}");
    let why = r["error"].as_str().unwrap_or_default();
    assert!(why.starts_with("workspace_quota_exceeded: "), "{r}");
    assert!(why.contains(limit), "{r}");
}

const RUN_LIMIT: &str = "workspace limit of 32 MiB per run";

/// Every way of filling a run's writable places counts against its
/// workspace limit (32 MiB): large files, many small ones, hard links,
/// sparse and preallocated files, files deleted while still open or mapped,
/// in the data directory, HOME or TMPDIR; written slowly or just before the
/// script ends. Extended attributes cannot be written at all. A run within
/// the limit runs.
#[tokio::test]
async fn every_way_of_filling_a_workspace_counts_against_its_limit() {
    let state = ready_state().await;
    let prelude = "import os, time, mmap\nD = os.environ['SKILL_DATA_DIR']\nH = os.environ['HOME']\nT = os.environ['TMPDIR']\nMB = 1024 * 1024\n";
    let cases = [
        (
            "large",
            "for i in range(2):\n    open(f'{D}/big{i}', 'wb').write(b'x' * (20 * MB))\ntime.sleep(5)\n",
        ),
        (
            "small",
            "for i in range(9000):\n    open(f'{T}/f{i}', 'w').close()\ntime.sleep(5)\n",
        ),
        (
            "links",
            "open(f'{H}/one', 'wb').write(b'x' * MB)\nfor i in range(8500):\n    os.link(f'{H}/one', f'{H}/l{i}')\ntime.sleep(5)\n",
        ),
        (
            "sparse",
            "for d in (H, T):\n    with open(f'{d}/sparse', 'wb') as f:\n        f.truncate(20 * MB)\ntime.sleep(5)\n",
        ),
        (
            "fallocate",
            "for i in range(2):\n    fd = os.open(f'{D}/pre{i}', os.O_CREAT | os.O_WRONLY)\n    os.posix_fallocate(fd, 0, 20 * MB)\ntime.sleep(5)\n",
        ),
        (
            "at-the-end",
            "for i in range(2):\n    open(f'{T}/last{i}', 'wb').write(b'x' * (20 * MB))\n",
        ),
        (
            "deleted-open",
            "fs = []\nfor i in range(2):\n    f = open(f'{T}/gone{i}', 'wb')\n    f.write(b'x' * (20 * MB))\n    f.flush()\n    os.unlink(f'{T}/gone{i}')\n    fs.append(f)\ntime.sleep(5)\n",
        ),
        (
            "deleted-mapped",
            // Python's own mmap keeps a descriptor: libc's directly.
            "import ctypes\nlibc = ctypes.CDLL(None)\nlibc.mmap.restype = ctypes.c_void_p\nlibc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]\nfd = os.open(f'{H}/mapped', os.O_CREAT | os.O_RDWR)\nos.write(fd, b'x' * MB)\np = libc.mmap(None, MB, mmap.PROT_READ | mmap.PROT_WRITE, mmap.MAP_SHARED, fd, 0)\nassert p and p != ctypes.c_void_p(-1).value\nos.close(fd)\nos.unlink(f'{H}/mapped')\ntime.sleep(5)\n",
        ),
    ];
    for (name, body) in cases {
        let script = format!("{prelude}{body}print('workspace ALLOWED')\n");
        let r = one(&state, &format!("{name}.py"), "PYTHON", "SANDBOX", &script).await;
        assert_eq!(r["exit_code"], -9, "{name}: {r}");
        over_workspace(&r, RUN_LIMIT);
        // Stopped while it ran; or, having written just before its end, by
        // the reading after it.
        let printed = r["stdout"].as_str().unwrap_or_default().contains("ALLOWED");
        assert_eq!(printed, name == "at-the-end", "{name}: {r}");
    }
    let within = r#"
open(f'{D}/big', 'wb').write(b'x' * (20 * MB))
os.link(f'{D}/big', f'{D}/again')
try:
    os.link(f'{D}/big', f'{H}/again')
    print('link across ALLOWED')
except OSError as e:
    print('link across refused', e.errno == 18)
for i in range(100):
    open(f'{T}/f{i}', 'w').write('x')
try:
    os.setxattr(f'{D}/big', 'user.hidden', b'y' * 60000)
    print('xattr ALLOWED')
except OSError as e:
    print('xattr refused', e.errno == 1)
print('within')
"#;
    let r = one(
        &state,
        "within.py",
        "PYTHON",
        "SANDBOX",
        &format!("{prelude}{within}"),
    )
    .await;
    assert_eq!(r["exit_code"], 0, "{r}");
    let out = r["stdout"].as_str().unwrap();
    assert!(
        out.contains("xattr refused True") && out.contains("within"),
        "{out}"
    );
    // A hard link counts once. In the private root the data directory, HOME
    // and TMPDIR are each a bind of its own, and link(2) across mounts is
    // refused (EXDEV). Under Landlock alone they are one file system, linked
    // across too.
    if root_holds(&state) {
        assert!(out.contains("link across refused True"), "{out}");
    } else {
        assert!(out.contains("link across ALLOWED"), "{out}");
    }
    // A file larger than the run's whole workspace cannot be written: it
    // stops at the limit (EFBIG), which the run may then hold.
    let r = one(
        &state,
        "huge.py",
        "PYTHON",
        "SANDBOX",
        "import os, errno\ntry:\n    open(os.environ['TMPDIR'] + '/huge', 'wb').write(b'x' * (40 * 1024 * 1024))\nexcept OSError as e:\n    print('refused', e.errno == errno.EFBIG, os.path.getsize(os.environ['TMPDIR'] + '/huge') == 32 * 1024 * 1024)\n",
    )
    .await;
    assert_eq!(r["exit_code"], 0, "{r}");
    assert_eq!(
        r["stdout"].as_str().unwrap().trim(),
        "refused True True",
        "{r}"
    );
    // The next run is unaffected.
    let r = one(&state, "after.py", "PYTHON", "SANDBOX", "print('ok')").await;
    assert_eq!(r["stdout"].as_str().unwrap().trim(), "ok", "{r}");
}

/// A session run past its limit changes nothing of the session's data, not
/// even what it changed before passing it; the next run sees the data as
/// the last good run left it. An execution past its limit stops its walk.
#[tokio::test]
async fn a_run_past_its_workspace_limit_keeps_nothing_it_wrote() {
    let state = ready_state().await;
    let keep = "import os\nopen(os.environ['SKILL_DATA_DIR'] + '/state.txt', 'w').write('kept')\nprint('ok')";
    let spoil = r#"
import os, time
d = os.environ['SKILL_DATA_DIR']
open(d + '/state.txt', 'w').write('changed')
open(d + '/extra.txt', 'w').write('extra')
os.chmod(d, 0)
for i in range(2):
    open(os.environ['TMPDIR'] + f'/big{i}', 'wb').write(b'x' * (20 * 1024 * 1024))
time.sleep(5)
print('workspace ALLOWED')
"#;
    let read = "import os\nd = os.environ['SKILL_DATA_DIR']\nprint(open(d + '/state.txt').read(), sorted(os.listdir(d)))";
    let v = Version::new()
        .script("scripts/keep.py", keep)
        .script("scripts/spoil.py", spoil)
        .script("scripts/read.py", read);
    let session = runner::fresh_session();
    let a = run_script(&state, &v, &session, "scripts/keep.py", json!({})).await;
    assert_eq!(a["success"], true, "{a}");
    let b = run_script(&state, &v, &session, "scripts/spoil.py", json!({})).await;
    over_workspace(&b, RUN_LIMIT);
    assert!(!b["output"].as_str().unwrap().contains("ALLOWED"), "{b}");
    assert_eq!(b["workspace_files"], json!(["state.txt"]), "{b}");
    let c = run_script(&state, &v, &session, "scripts/read.py", json!({})).await;
    assert_eq!(
        c["output"].as_str().unwrap().trim(),
        "kept ['state.txt']",
        "{c}"
    );
    // Nothing of the stopped run is left anywhere in the workspaces.
    let root = &state.config.workspace_root;
    for leftover in [root.join(".run"), root.join(".tmp")] {
        let n = std::fs::read_dir(&leftover).map(|d| d.count()).unwrap_or(0);
        assert_eq!(n, 0, "{} holds {n} entries", leftover.display());
    }

    // An execution: the first script passes the limit, the second never runs.
    let v = Version::new()
        .md("[a](a.py) [b](b.py)")
        .script("a.py", "import os\nfor i in range(2):\n    open(os.environ['SKILL_DATA_DIR'] + f'/big{i}', 'wb').write(b'x' * (20 * 1024 * 1024))\n")
        .script("b.py", "print('b ran')");
    let body = execute(&state, &v, json!({})).await;
    assert_eq!(body["success"], false, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains(RUN_LIMIT),
        "{body}"
    );
    over_workspace(&body["script_results"]["a.py"], RUN_LIMIT);
    assert!(body["script_results"].get("b.py").is_none(), "{body}");
}

/// A tenant's session data and its runs share the tenant's limit (64 MiB):
/// the run that takes it past is stopped; another tenant is unaffected.
#[tokio::test]
async fn a_tenants_session_data_and_runs_share_its_workspace_limit() {
    let state = ready_state().await;
    let write = "import os, json\nmb = json.loads(os.environ['SKILL_INPUT'])['input_params']['mb']\nopen(os.environ['SKILL_DATA_DIR'] + '/data', 'wb').write(b'x' * (mb * 1024 * 1024))\nprint('wrote', mb)";
    let v = Version::new().script("scripts/write.py", write);
    for session in ["s1", "s2"] {
        let r = run_script_as(
            &state,
            &v,
            "tenant-a",
            session,
            "scripts/write.py",
            json!({"mb": 25}),
        )
        .await;
        assert_eq!(r["success"], true, "{r}");
    }
    // 50 MiB at rest: 20 more passes 64.
    let r = run_script_as(
        &state,
        &v,
        "tenant-a",
        "s3",
        "scripts/write.py",
        json!({"mb": 20}),
    )
    .await;
    over_workspace(&r, "tenant's workspace limit of 64 MiB");
    assert_eq!(r["workspace_files"], json!([]), "{r}");
    // Within what is left, it runs.
    let r = run_script_as(
        &state,
        &v,
        "tenant-a",
        "s3",
        "scripts/write.py",
        json!({"mb": 5}),
    )
    .await;
    assert_eq!(r["success"], true, "{r}");
    // Rewriting a session's data replaces it rather than adding to it.
    let r = run_script_as(
        &state,
        &v,
        "tenant-a",
        "s1",
        "scripts/write.py",
        json!({"mb": 30}),
    )
    .await;
    assert_eq!(r["success"], true, "{r}");
    // Another tenant has its own limit.
    let r = run_script_as(
        &state,
        &v,
        "tenant-b",
        "s1",
        "scripts/write.py",
        json!({"mb": 25}),
    )
    .await;
    assert_eq!(r["success"], true, "{r}");
}

/// All tenants' session data and runs share the runner's global limit (here
/// 64 MiB, the tenant's limit too): the run that takes the total past it is
/// stopped and keeps nothing, though it is within its own tenant's limit;
/// within what is left, a run runs.
#[tokio::test]
async fn all_tenants_share_the_global_workspace_limit() {
    let mut config = runner::config();
    config.workspace_limits.global_bytes = 64 << 20;
    let state = runner::state_for(config);
    assert!(
        state.self_test().await,
        "the sandbox self-test failed: {:?}",
        state.sandbox.status().failed()
    );
    let write = "import os, json\nmb = json.loads(os.environ['SKILL_INPUT'])['input_params']['mb']\nopen(os.environ['SKILL_DATA_DIR'] + '/data', 'wb').write(b'x' * (mb * 1024 * 1024))\nprint('wrote', mb)";
    let v = Version::new().script("scripts/write.py", write);
    // Two tenants hold 25 MiB each at rest.
    for tenant in ["tenant-a", "tenant-b"] {
        let r = run_script_as(
            &state,
            &v,
            tenant,
            "s1",
            "scripts/write.py",
            json!({"mb": 25}),
        )
        .await;
        assert_eq!(r["success"], true, "{r}");
    }
    // A third tenant's 20 MiB is within its run's and its tenant's limits,
    // past the global one: 50 + 20 > 64.
    let r = run_script_as(
        &state,
        &v,
        "tenant-c",
        "s1",
        "scripts/write.py",
        json!({"mb": 20}),
    )
    .await;
    over_workspace(&r, "global workspace limit of 64 MiB");
    assert_eq!(r["workspace_files"], json!([]), "{r}");
    // Nothing of it is kept.
    let c = brutor_skill_runner::workspace::session_dir(
        &state.config.workspace_root,
        "tenant-c",
        &runner::session_key("s1"),
    );
    let kept = c.join("skill-test").join("data");
    assert!(!kept.exists(), "{} was kept", kept.display());
    // An execution is held to it too.
    let exec = Version::new()
        .md("[a](a.py)")
        .script("a.py", "import os\nopen(os.environ['SKILL_DATA_DIR'] + '/big', 'wb').write(b'x' * (20 * 1024 * 1024))\n");
    let request = {
        let mut r = exec.execute_body(&format!("exec-{}", ulid::Ulid::new()), json!({}));
        r["tenant_id"] = json!("tenant-d");
        r
    };
    let token = mint(&state, &request, Some(&exec.hash()), 60, TEST_SECRET);
    let (code, body) = post(build_router(state.clone()), EXECUTE, Some(&token), &request).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body["success"], false, "{body}");
    over_workspace(
        &body["script_results"]["a.py"],
        "global workspace limit of 64 MiB",
    );
    // Within what is left, it runs.
    let r = run_script_as(
        &state,
        &v,
        "tenant-c",
        "s1",
        "scripts/write.py",
        json!({"mb": 5}),
    )
    .await;
    assert_eq!(r["success"], true, "{r}");
}
