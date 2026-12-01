// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `Config::from_env`: every setting comes from the variable the registry
//! names, each one changes the configuration, and a malformed value is
//! refused rather than ignored.

use brutor_skill_runner::config::Config;
use brutor_skill_runner::env_registry::{Env, EnvError};
use brutor_skill_runner::env_vars::REGISTRY;
use brutor_skill_runner::sandbox::Backend;

const SECRET: &str = "0123456789abcdef0123456789abcdef";

fn env(pairs: &[(&str, &str)]) -> Result<Env, EnvError> {
    let mut all = vec![("BRUTOR_SKILL_RUNNER_JWT_SECRET", SECRET)];
    all.extend_from_slice(pairs);
    Env::from_pairs(&REGISTRY, all)
}

fn config(pairs: &[(&str, &str)]) -> Config {
    Config::from_env(&env(pairs).unwrap()).unwrap()
}

#[test]
fn defaults_apply_when_only_the_secret_is_set() {
    let c = config(&[]);
    assert_eq!(c.jwt_secret, SECRET);
    assert_eq!(c.listen_addr.to_string(), "0.0.0.0:8210");
    assert_eq!(c.sandbox_timeout_secs, 30);
    assert_eq!(c.trusted_timeout_secs, 120);
    assert!(c.workspace_root.ends_with("brutor-skill-workspaces"));
    // Scripts are confined on the host's kernel unless gVisor is chosen.
    assert_eq!(c.sandbox_backend, Backend::Native);
    // Only the default list (OTLP endpoint, OTel service name, LC_ALL, TZ)
    // can be handed on: never a proxy variable or the OTLP headers.
    for (name, _) in c.trusted_env.pairs() {
        assert!(
            [
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "OTEL_SERVICE_NAME",
                "LC_ALL",
                "TZ"
            ]
            .contains(&name.as_str()),
            "{name}"
        );
    }
}

#[test]
fn each_variable_changes_the_configuration() {
    let c = config(&[
        ("BRUTOR_SKILL_RUNNER_LISTEN_ADDR", "127.0.0.1:9"),
        ("BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS", "3"),
        ("BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS", "5"),
        ("BRUTOR_SKILL_RUNNER_WORKSPACE_ROOT", "/srv/workspaces"),
        (
            "BRUTOR_SKILL_RUNNER_TRUSTED_ENV_ALLOWLIST",
            "ENVREG_CONFIG_TEST_UNSET",
        ),
        ("BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND", "gvisor"),
        ("BRUTOR_SKILL_RUNNER_PIDS_LIMIT", "2048"),
    ]);
    assert_eq!(c.sandbox_backend, Backend::Gvisor);
    assert_eq!(c.pids_limit, Some(2048));
    assert_eq!(c.listen_addr.to_string(), "127.0.0.1:9");
    assert_eq!(c.sandbox_timeout_secs, 3);
    assert_eq!(c.trusted_timeout_secs, 5);
    assert_eq!(c.workspace_root.to_str(), Some("/srv/workspaces"));
    // The list replaces the default; a name that is not set hands nothing.
    assert!(c.trusted_env.pairs().is_empty());
}

#[test]
fn the_temporary_directory_is_where_workspaces_go_by_default() {
    let c = config(&[("TMPDIR", "/scratch")]);
    assert_eq!(
        c.workspace_root.to_str(),
        Some("/scratch/brutor-skill-workspaces")
    );
    // The explicit root wins.
    let c = config(&[
        ("TMPDIR", "/scratch"),
        ("BRUTOR_SKILL_RUNNER_WORKSPACE_ROOT", "/srv/w"),
    ]);
    assert_eq!(c.workspace_root.to_str(), Some("/srv/w"));
}

#[test]
fn the_secret_is_required_and_must_be_long_and_is_never_in_the_message() {
    let none = Env::from_pairs(&REGISTRY, [("TMPDIR", "/tmp")]).unwrap();
    let err = Config::from_env(&none).unwrap_err().to_string();
    assert!(
        err.contains("BRUTOR_SKILL_RUNNER_JWT_SECRET is required"),
        "{err}"
    );

    let short = Env::from_pairs(
        &REGISTRY,
        [("BRUTOR_SKILL_RUNNER_JWT_SECRET", "short-secret-value")],
    )
    .unwrap();
    let err = Config::from_env(&short).unwrap_err().to_string();
    assert!(err.contains("at least 32 characters"), "{err}");
    assert!(!err.contains("short-secret-value"), "{err}");
}

#[test]
fn a_malformed_or_out_of_range_value_stops_the_runner() {
    for (name, bad) in [
        ("BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS", "soon"),
        ("BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS", "-1"),
        ("BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS", ""),
        ("BRUTOR_SKILL_RUNNER_LISTEN_ADDR", "8210"),
    ] {
        let err = env(&[(name, bad)]).unwrap_err().to_string();
        assert!(err.contains(name), "{bad:?}: {err}");
    }
    // A host name passes the registry's host:port check; the runner binds an
    // IP address and says so.
    let e = env(&[("BRUTOR_SKILL_RUNNER_LISTEN_ADDR", "localhost:8210")]).unwrap();
    let err = Config::from_env(&e).unwrap_err().to_string();
    assert!(err.contains("BRUTOR_SKILL_RUNNER_LISTEN_ADDR"), "{err}");
}

#[test]
fn an_unknown_sandbox_backend_stops_the_runner_and_names_the_choices() {
    // No silent fallback to a weaker or a different confinement: a value
    // that is not exactly native or gvisor is refused at start.
    // (An empty value is unset, as for every variable: the default, native.)
    for bad in [
        "Native",
        "GVISOR",
        "runsc",
        "firecracker",
        "none",
        "off",
        "gvisor ",
    ] {
        let e = env(&[("BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND", bad)]).unwrap();
        let err = Config::from_env(&e).unwrap_err().to_string();
        assert!(
            err.contains("BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND must be one of: native, gvisor"),
            "{bad:?}: {err}"
        );
    }
}

#[test]
fn workspace_limits_are_the_operators_within_bounds() {
    let d = config(&[]).workspace_limits;
    assert_eq!((d.run_bytes, d.tenant_bytes), (32 << 20, 64 << 20));
    let c = config(&[
        ("BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB", "128"),
        ("BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB", "128"),
    ]);
    assert_eq!(
        (
            c.workspace_limits.run_bytes,
            c.workspace_limits.tenant_bytes
        ),
        (128 << 20, 128 << 20)
    );
    for (pairs, name, says) in [
        (
            vec![("BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB", "0")],
            "BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB",
            "at least 1",
        ),
        (
            vec![("BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB", "16385")],
            "BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB",
            "at most 16384",
        ),
        (
            vec![("BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB", "16")],
            "BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB",
            "must not be less than BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB",
        ),
        (
            vec![("BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB", "65537")],
            "BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB",
            "at most 65536",
        ),
        (
            vec![("BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB", "lots")],
            "BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB",
            "",
        ),
    ] {
        // A malformed value is refused by the registry already.
        let err = match env(&pairs) {
            Ok(e) => Config::from_env(&e).unwrap_err().to_string(),
            Err(e) => e.to_string(),
        };
        assert!(err.contains(name) && err.contains(says), "{pairs:?}: {err}");
    }
}

#[test]
fn script_limits_and_concurrency_are_the_operators_and_have_floors() {
    let c = config(&[]);
    assert_eq!(
        c.script_limits,
        brutor_skill_runner::sandbox::ScriptLimits::DEFAULT
    );
    assert_eq!(
        (c.max_concurrent_runs, c.max_concurrent_runs_per_tenant),
        (2, 1)
    );
    assert!(
        c.egress_private_networks.is_empty(),
        "no private network by default"
    );
    let c = config(&[
        ("BRUTOR_SKILL_RUNNER_SCRIPT_MEMORY_MB", "512"),
        ("BRUTOR_SKILL_RUNNER_SCRIPT_MAX_PROCESSES", "8"),
        ("BRUTOR_SKILL_RUNNER_SCRIPT_MAX_FILE_MB", "2"),
        ("BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS", "8"),
        ("BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS_PER_TENANT", "8"),
        (
            "BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS",
            "10.20.0.0/16,fd12::/16,*.svc.cluster.local",
        ),
    ]);
    assert_eq!(c.script_limits.memory_bytes, 512 * 1024 * 1024);
    assert_eq!(c.script_limits.processes, 8);
    assert_eq!(c.script_limits.file_bytes, 2 * 1024 * 1024);
    assert_eq!(
        (c.max_concurrent_runs, c.max_concurrent_runs_per_tenant),
        (8, 8)
    );
    assert_eq!(
        c.egress_private_networks.to_strings(),
        vec!["10.20.0.0/16", "fd12::/16", "*.svc.cluster.local"]
    );
    for (name, value) in [
        ("BRUTOR_SKILL_RUNNER_SCRIPT_MEMORY_MB", "8"),
        ("BRUTOR_SKILL_RUNNER_SCRIPT_MAX_PROCESSES", "1"),
        ("BRUTOR_SKILL_RUNNER_SCRIPT_MAX_FILE_MB", "0"),
        ("BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS", "0"),
        ("BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS_PER_TENANT", "3"),
        ("BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS", "127.0.0.0/8"),
        ("BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS", "10.0.0.1/8"),
        ("BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS", "*.localhost"),
    ] {
        let err = Config::from_env(&env(&[(name, value)]).unwrap()).unwrap_err();
        assert!(err.to_string().contains(name), "{name}={value}: {err}");
    }
}

/// The configuration on a workspace file system of `mount_mb` MiB.
fn on_mount(pairs: &[(&str, &str)], mount_mb: u64) -> anyhow::Result<Config> {
    Config::from_env_on_mount(&env(pairs).unwrap(), mount_mb << 20)
}

#[test]
fn the_global_workspace_limit_is_three_quarters_of_the_mount_by_default() {
    use brutor_skill_runner::quota::{WorkspaceLimits, workspace_mount_bytes};
    // The packages' 256 MiB /tmp: 192 MiB for all tenants together.
    let c = on_mount(&[], 256).unwrap();
    assert_eq!(c.workspace_limits.global_bytes, 192 << 20);
    // Three quarters, rounded down to whole MiB.
    let c = on_mount(&[], 101).unwrap();
    assert_eq!(c.workspace_limits.global_bytes, 75 << 20);
    assert_eq!(WorkspaceLimits::default_global_bytes(101 << 20), 75 << 20);
    // Config::from_env reads the mount of the workspace root (its nearest
    // folder that exists) at start.
    let root = std::env::temp_dir().join(format!("brutor-cfg-{}", ulid::Ulid::new()));
    let root_s = root.join("not").join("yet").to_string_lossy().into_owned();
    let c = config(&[("BRUTOR_SKILL_RUNNER_WORKSPACE_ROOT", root_s.as_str())]);
    let mount = workspace_mount_bytes(&c.workspace_root).unwrap();
    assert!(mount > 0);
    assert_eq!(
        c.workspace_limits.global_bytes,
        WorkspaceLimits::default_global_bytes(mount)
    );
    assert_eq!(
        workspace_mount_bytes(&std::env::temp_dir()).unwrap(),
        mount,
        "a missing root is measured on its nearest existing folder"
    );
}

#[test]
fn the_global_workspace_limit_is_the_operators_within_the_mount() {
    let g = "BRUTOR_SKILL_RUNNER_GLOBAL_WORKSPACE_MB";
    let c = on_mount(&[(g, "200")], 256).unwrap();
    assert_eq!(c.workspace_limits.global_bytes, 200 << 20);
    // The whole mount may be given, explicitly.
    let c = on_mount(&[(g, "256")], 256).unwrap();
    assert_eq!(c.workspace_limits.global_bytes, 256 << 20);
    for (pairs, mount, says) in [
        // Larger than the file system it is on.
        (
            vec![(g, "257")],
            256,
            "must not be more than the workspace file system's 256 MiB",
        ),
        (
            vec![(g, "0")],
            256,
            "BRUTOR_SKILL_RUNNER_GLOBAL_WORKSPACE_MB must be at least 1",
        ),
        // The tenant's and the run's limits must fit in the global one.
        (
            vec![(g, "48")],
            256,
            "BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB must not be more than the global workspace limit of 48 MiB",
        ),
        (
            vec![(g, "16")],
            256,
            "BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB must not be more than the global workspace limit of 16 MiB",
        ),
        // The default on too small a mount: 3/4 of 64 MiB is 48 MiB.
        (
            vec![],
            64,
            "BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB must not be more than the global workspace limit of 48 MiB \
             (BRUTOR_SKILL_RUNNER_GLOBAL_WORKSPACE_MB unset: 3/4 of the workspace file system's 64 MiB)",
        ),
    ] {
        let err = on_mount(&pairs, mount).unwrap_err().to_string();
        assert!(err.contains(says), "{pairs:?} on {mount} MiB: {err}");
    }
    let err = env(&[(g, "lots")]).unwrap_err().to_string();
    assert!(err.contains(g), "{err}");
}

/// There is no scan secret: the Core Gateway's scan worker signs scan
/// tokens with the runner credential (`BRUTOR_SKILL_RUNNER_JWT_SECRET`), and
/// the Control Plane never reaches the runner.
#[test]
fn there_is_no_scan_secret() {
    assert!(
        brutor_skill_runner::env_vars::REGISTRY
            .find("BRUTOR_SKILL_RUNNER_SCAN_TOKEN_SECRET")
            .is_none()
    );
}

/// Under gVisor every process of a sandbox costs the host about two of its
/// own (gVisor's systrap stubs), on top of gVisor's own threads, and gVisor
/// stops when the host refuses it one: the container's process limit must
/// hold every run at its process limit at once (the self-test is one of
/// them). The runner cannot read that limit from inside gVisor (its cgroup
/// file system is gVisor's own and reads `max`), so the operator declares it,
/// and the runner refuses to start under gVisor without it or when it is too
/// small.
#[test]
fn under_gvisor_the_declared_process_limit_must_hold_every_run_at_once() {
    use brutor_skill_runner::config::{
        GVISOR_HOST_PIDS_BASE, GVISOR_HOST_PIDS_PER_PROCESS, GVISOR_HOST_PIDS_PER_RUN,
        gvisor_host_pids_needed,
    };
    // The constants, measured (runsc 20261102.0, systrap; aarch64, 18 CPUs):
    // a runner alone ~45 host pids; each run at its 64-process limit ~130.
    assert_eq!(GVISOR_HOST_PIDS_BASE, 45);
    assert_eq!(GVISOR_HOST_PIDS_PER_PROCESS, 2);
    assert_eq!(GVISOR_HOST_PIDS_PER_RUN, 2);
    assert_eq!(gvisor_host_pids_needed(1, 64), 45 + 130);
    // The defaults: 2 runs at 64 processes each.
    assert_eq!(gvisor_host_pids_needed(2, 64), 305);
    assert_eq!(gvisor_host_pids_needed(7, 64), 45 + 7 * 130);

    let gvisor = ("BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND", "gvisor");
    // Declared and enough (the packages' gVisor overlay: 1024).
    let c = config(&[gvisor, ("BRUTOR_SKILL_RUNNER_PIDS_LIMIT", "1024")]);
    assert_eq!(c.pids_limit, Some(1024));
    // Exactly enough.
    config(&[gvisor, ("BRUTOR_SKILL_RUNNER_PIDS_LIMIT", "305")]);
    // Not declared: refused, naming the variable and what is needed.
    let err = Config::from_env(&env(&[gvisor]).unwrap())
        .unwrap_err()
        .to_string();
    assert!(err.contains("BRUTOR_SKILL_RUNNER_PIDS_LIMIT"), "{err}");
    assert!(err.contains("305"), "{err}");
    // Too small for the runs at once: refused with the formula's numbers.
    for (runs, limit) in [("2", "304"), ("2", "160"), ("7", "900")] {
        let err = Config::from_env(
            &env(&[
                gvisor,
                ("BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS", runs),
                ("BRUTOR_SKILL_RUNNER_PIDS_LIMIT", limit),
            ])
            .unwrap(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("BRUTOR_SKILL_RUNNER_PIDS_LIMIT"), "{err}");
        assert!(err.contains(limit), "{err}");
        assert!(
            err.contains("BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS"),
            "{err}"
        );
    }
    // A higher per-run process limit needs more.
    let err = Config::from_env(
        &env(&[
            gvisor,
            ("BRUTOR_SKILL_RUNNER_SCRIPT_MAX_PROCESSES", "256"),
            ("BRUTOR_SKILL_RUNNER_PIDS_LIMIT", "1024"),
        ])
        .unwrap(),
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains(&gvisor_host_pids_needed(2, 256).to_string()),
        "{err}"
    );
    // Not a number: refused, naming the variable, under either backend.
    for backend in ["gvisor", "native"] {
        let err = match env(&[
            ("BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND", backend),
            ("BRUTOR_SKILL_RUNNER_PIDS_LIMIT", "lots"),
        ]) {
            Err(e) => e.to_string(),
            Ok(e) => Config::from_env(&e).unwrap_err().to_string(),
        };
        assert!(err.contains("BRUTOR_SKILL_RUNNER_PIDS_LIMIT"), "{err}");
    }
    // The native backend counts a script's processes on the host's kernel
    // (RLIMIT_NPROC per run): the variable is not needed there.
    assert_eq!(config(&[]).pids_limit, None);
}
