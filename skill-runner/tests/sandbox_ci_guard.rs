// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The CI that proves the sandbox runs it for real, and cannot quietly stop:
//!
//! * the gvisor backend's job installs gVisor at a pinned release whose
//!   archive must match a SHA-512, registers runsc with Docker, and runs
//!   `scripts/gvisor-tests.sh`, which fails (never skips) without runsc and
//!   runs the sandbox tests with the gvisor backend required;
//! * the native job runs the sandbox tests required, with the allowed-egress
//!   destination it needs;
//! * the image job proves the self-test names the AppArmor restriction of
//!   user namespaces.
//!
//! Each check is a function over the text, shown to catch the shape it
//! forbids.

use std::fs;
use std::path::PathBuf;

// Shared with the image-name guard, which uses the rest of it.
#[allow(dead_code)]
#[path = "common/workflows.rs"]
mod workflows;

const DIRECTORY: &str = "skill-runner";
const SCRIPT: &str = "scripts/gvisor-tests.sh";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The lines of the job `name` (two-space indented under `jobs:`).
fn job(workflow: &str, name: &str) -> Option<String> {
    let head = format!("  {name}:");
    let mut lines = workflow.lines().skip_while(|l| l.trim_end() != head);
    lines.next()?;
    Some(
        lines
            .take_while(|l| l.is_empty() || l.starts_with("   ") || l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// What is wrong with the gvisor job, if anything.
fn gvisor_job_problems(workflow: &str) -> Vec<String> {
    let Some(j) = job(workflow, "gvisor") else {
        return vec!["no gvisor job".into()];
    };
    let mut out = Vec::new();
    let pinned = j.lines().any(|l| {
        l.trim()
            .strip_prefix("GVISOR_RELEASE: \"")
            .and_then(|v| v.strip_suffix('"'))
            .is_some_and(|v| {
                v.len() == 10
                    && v.as_bytes()[8] == b'.'
                    && v.replace('.', "").bytes().all(|b| b.is_ascii_digit())
            })
    });
    if !pinned {
        out.push("gVisor is not pinned to a dated release (GVISOR_RELEASE: \"YYYYMMDD.N\")".into());
    }
    let sha = j.lines().any(|l| {
        l.trim()
            .strip_prefix("GVISOR_SHA512: ")
            .is_some_and(|v| v.len() == 128 && v.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    if !sha {
        out.push("no SHA-512 of the gVisor archive (GVISOR_SHA512)".into());
    }
    for needed in [
        "sha512sum -c -",
        "runsc install",
        "grep -q '\"runsc\"'",
        SCRIPT,
    ] {
        if !j.contains(needed) {
            out.push(format!("the job does not run `{needed}`"));
        }
    }
    for forbidden in ["continue-on-error", "if: false"] {
        if j.contains(forbidden) {
            out.push(format!(
                "the job can pass without its proof (`{forbidden}`)"
            ));
        }
    }
    out
}

/// What is wrong with the gVisor suite script, if anything.
fn script_problems(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    for needed in [
        "set -eu",
        "|| fail \"the Docker daemon has no runsc runtime",
        "--runtime=runsc",
        "BRUTOR_TEST_SANDBOX=required",
        "BRUTOR_TEST_SANDBOX_BACKEND=gvisor",
        "BRUTOR_TEST_EGRESS_TARGET=",
        "--cap-drop ALL",
        "no-new-privileges:true",
        "PROFILE=$ROOT/deploy/compose/skill-runner-seccomp.json",
        "--security-opt seccomp=$PROFILE",
        "--read-only",
        "--user 10001:10001",
        "health runsc gvisor",
        "health runc gvisor",
        "health runsc native",
    ] {
        if !script.contains(needed) {
            out.push(format!("the script lacks `{needed}`"));
        }
    }
    if script.contains("exit 0") {
        out.push("the script can exit successfully early (`exit 0`)".into());
    }
    out
}

fn workflow() -> String {
    let found = workflows::find(&root(), DIRECTORY, "docker-build.yml");
    fs::read_to_string(&found.image).expect("the runner's workflow")
}

#[test]
fn the_gvisor_job_installs_a_pinned_checked_runsc_and_runs_the_suite() {
    let problems = gvisor_job_problems(&workflow());
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn the_gvisor_suite_fails_without_runsc_and_requires_the_gvisor_backend() {
    let script = fs::read_to_string(root().join(SCRIPT)).expect("the script");
    let problems = script_problems(&script);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn the_native_sandbox_tests_are_required_with_their_egress_destination() {
    let w = workflow();
    let j = job(&w, "test").expect("a test job");
    assert!(j.contains("BRUTOR_TEST_SANDBOX: required"), "{j}");
    assert!(j.contains("BRUTOR_TEST_SANDBOX_BACKEND: native"), "{j}");
    assert!(j.contains("BRUTOR_TEST_EGRESS_TARGET="), "{j}");
}

/// The native job runs the sandbox tests in a cgroup subtree delegated to
/// their user and requires the kernel's cgroup cap on memory: a runner that
/// fell back to the per-process cap would fail them, not pass quietly.
#[test]
fn the_native_sandbox_tests_require_the_cgroup_memory_cap() {
    let w = workflow();
    let j = job(&w, "test").expect("a test job");
    assert!(j.contains("BRUTOR_TEST_MEMORY_LIMIT: cgroup"), "{j}");
    assert!(j.contains("+memory"), "{j}");
    assert!(j.contains("sudo chown"), "{j}");
    assert!(j.contains("cgroup.procs"), "{j}");
}

/// The Node release the image ships (its `FROM node:<release>-` stage).
fn image_node_release() -> String {
    let dockerfile = fs::read_to_string(root().join("Dockerfile")).expect("the Dockerfile");
    dockerfile
        .lines()
        .find_map(|l| l.strip_prefix("FROM node:"))
        .and_then(|rest| rest.split('-').next())
        .expect("a node stage")
        .to_string()
}

/// What is wrong with how the native job gives its sandboxes the image's
/// script runtimes, if anything. A sandbox's PATH is fixed
/// (`/usr/local/bin:/usr/bin:/bin`, `executor.rs`), so Node and tsx must be
/// there: the image's Node release, and tsx from the image's lock.
fn native_runtime_problems(job: &str, node: &str) -> Vec<String> {
    let mut out = Vec::new();
    if !job.contains(&format!("node-version: {node}")) {
        out.push(format!("Node is not the image's release ({node})"));
    }
    for needed in [
        "tsx/package-lock.json",
        "npm ci --prefix /opt/tsx --omit=dev --ignore-scripts",
        "/usr/local/bin/node",
        "ln -sf /opt/tsx/node_modules/.bin/tsx /usr/local/bin/tsx",
        "/usr/local/bin/tsx --version",
    ] {
        if !job.contains(needed) {
            out.push(format!("the job does not run `{needed}`"));
        }
    }
    if job.contains("npm install -g tsx") || job.contains("npx tsx") {
        out.push("tsx is not installed from the image's lock".into());
    }
    out
}

/// The native job's sandboxes find Node and tsx where the runner looks for
/// them, at the releases the image ships.
#[test]
fn the_native_sandbox_tests_run_the_images_node_and_tsx() {
    let w = workflow();
    let j = job(&w, "test").expect("a test job");
    let node = image_node_release();
    let problems = native_runtime_problems(&j, &node);
    assert!(problems.is_empty(), "{problems:#?}");

    let unpinned = j.replace(&format!("node-version: {node}"), "node-version: lts/*");
    assert!(!native_runtime_problems(&unpinned, &node).is_empty());
    let unlocked = j.replace(
        "npm ci --prefix /opt/tsx --omit=dev --ignore-scripts",
        "npm install -g tsx",
    );
    assert!(!native_runtime_problems(&unlocked, &node).is_empty());
    let unlinked = j.replace(
        "ln -sf /opt/tsx/node_modules/.bin/tsx /usr/local/bin/tsx",
        "true",
    );
    assert!(!native_runtime_problems(&unlinked, &node).is_empty());
}

#[test]
fn the_image_job_proves_the_apparmor_restriction_is_named() {
    let w = workflow();
    let j = job(&w, "image").expect("an image job");
    let restricted = j
        .find("apparmor_restrict_unprivileged_userns=1")
        .expect("the restriction turned on");
    // The restriction binds a process AppArmor leaves unconfined: under
    // Docker's docker-default profile the runner's user namespaces are not
    // restricted, and its self-test passes.
    let unconfined = j
        .find("--security-opt apparmor=unconfined")
        .expect("the restricted run unconfined by AppArmor");
    let named = j
        .find("'kernel.apparmor_restrict_unprivileged_userns = 1'")
        .expect("the message checked");
    let lifted = j
        .find("apparmor_restrict_unprivileged_userns=0")
        .expect("the restriction lifted for the start");
    assert!(
        restricted < unconfined && unconfined < named && named < lifted,
        "{j}"
    );
}

#[test]
fn the_checks_see_the_shapes_they_forbid() {
    let good = workflow();
    assert!(gvisor_job_problems(&good).is_empty());
    // No checksum, an unpinned release, a skipped suite, no job at all.
    let unchecked = good.replace("sha512sum -c -", "true");
    assert!(!gvisor_job_problems(&unchecked).is_empty());
    let latest = good.replace("GVISOR_RELEASE: \"", "GVISOR_RELEASE: \"latest");
    assert!(!gvisor_job_problems(&latest).is_empty());
    let short = good.replace("GVISOR_SHA512: ", "GVISOR_SHA512: abc");
    assert!(!gvisor_job_problems(&short).is_empty());
    let skipped = good.replace(
        "    name: Sandbox under gVisor",
        "    name: Sandbox under gVisor\n    continue-on-error: true",
    );
    assert!(!gvisor_job_problems(&skipped).is_empty());
    let gone = good.replace("  gvisor:", "  gvisor-disabled:");
    assert_eq!(
        gvisor_job_problems(&gone),
        vec!["no gvisor job".to_string()]
    );

    let script = fs::read_to_string(root().join(SCRIPT)).unwrap();
    assert!(script_problems(&script).is_empty());
    let skips = script.replace(
        "|| fail \"the Docker daemon has no runsc runtime",
        "|| exit 0 # \"the Docker daemon has no runsc",
    );
    assert!(!script_problems(&skips).is_empty());
    let native = script.replace(
        "BRUTOR_TEST_SANDBOX_BACKEND=gvisor",
        "BRUTOR_TEST_SANDBOX_BACKEND=native",
    );
    assert!(!script_problems(&native).is_empty());
    // Docker's default profile refuses unshare, and gVisor holds it from
    // release 20261123.1 on: the suite runs with the packages' own.
    let default_profile = script.replace("--security-opt seccomp=$PROFILE ", "");
    assert!(!script_problems(&default_profile).is_empty());
    let privileged = script.replace("--cap-drop ALL", "--privileged");
    assert!(!script_problems(&privileged).is_empty());
}
