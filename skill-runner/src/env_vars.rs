// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The Skill Runner's environment variables: every one it reads, defined
//! once. `.env.example`, the configuration table in `README.md` and
//! `--print-env` are generated from [`REGISTRY`]; `src/config.rs` reads
//! through it. Adding a variable here without a reader, or reading the
//! environment anywhere else, fails `tests/env_registry.rs`.

use crate::env_registry::{Edition, EnvVar, Kind, Registry};

pub static BRUTOR_SKILL_RUNNER_JWT_SECRET: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_JWT_SECRET",
    kind: Kind::String,
    default: None,
    required: true,
    secret: true,
    edition: Edition::Both,
    description: "The secret the Core Gateway signs execution tokens with (HS256). The runner \
                  only verifies tokens. Must equal the Core Gateway's \
                  BRUTOR_SKILL_RUNNER_JWT_SECRET.",
    example: "<output of: openssl rand -hex 32>",
    accepted: "at least 32 characters",
};

pub static BRUTOR_SKILL_RUNNER_LISTEN_ADDR: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_LISTEN_ADDR",
    kind: Kind::SocketAddr,
    default: Some("0.0.0.0:8210"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Address the HTTP server binds. The Core Gateway's BRUTOR_SKILL_RUNNER_URL \
                  must point at it.",
    example: "127.0.0.1:8210",
    accepted: "an IP address and a port (ip:port)",
};

pub static BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS",
    kind: Kind::Integer,
    default: Some("30"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. Wall-clock limit, in seconds, of a script in SANDBOX mode.",
    example: "60",
    accepted: "a whole number of seconds",
};

pub static BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS",
    kind: Kind::Integer,
    default: Some("120"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. Wall-clock limit, in seconds, of a script in TRUSTED mode.",
    example: "300",
    accepted: "a whole number of seconds",
};

pub static BRUTOR_SKILL_RUNNER_WORKSPACE_ROOT: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_WORKSPACE_ROOT",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. Directory under which session workspaces live (<root>/<tenant>/<session>). \
                  Unset: brutor-skill-workspaces under the temporary directory (TMPDIR).",
    example: "/var/lib/brutor/skill-workspaces",
    accepted: "a directory the runner can write to",
};

pub static BRUTOR_SKILL_RUNNER_TRUSTED_ENV_ALLOWLIST: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_TRUSTED_ENV_ALLOWLIST",
    kind: Kind::List,
    default: Some("OTEL_EXPORTER_OTLP_ENDPOINT,OTEL_SERVICE_NAME,LC_ALL,TZ"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Names of the runner's environment variables a TRUSTED script is handed, when \
                  set. Setting it replaces the default list. Proxy variables (HTTP_PROXY, \
                  HTTPS_PROXY, NO_PROXY and the lower-case forms) and OTEL_EXPORTER_OTLP_HEADERS \
                  may carry credentials and are handed on only when named here. The runner's own \
                  variables (this table) cannot be added. SANDBOX scripts see none.",
    example: "OTEL_EXPORTER_OTLP_ENDPOINT,OTEL_SERVICE_NAME,LC_ALL,TZ,HTTPS_PROXY,NO_PROXY",
    accepted: "comma-separated variable names",
};

pub static BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND",
    kind: Kind::String,
    default: Some("native"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "How each script is confined. native: user, mount, PID, IPC, UTS and network \
                  namespaces, a private root of the sandbox's own, no capability, no_new_privs, \
                  a seccomp allow-list, and Landlock where the kernel has it, on the host's \
                  kernel. gvisor: the same inside gVisor, which has no Landlock; the runner's \
                  container must run under the runsc runtime, or the self-test fails and \
                  nothing runs. Either way a \
                  script reaches the network only through the egress proxy, and only the \
                  destinations its version allows.",
    example: "gvisor",
    accepted: "native or gvisor",
};

pub static BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The private destinations skills may reach: networks that are not public \
                  (RFC 1918, shared 100.64/10, link-local, unique-local fc00::/7, ...) as CIDRs, \
                  and the names that may resolve into them (db.corp.example, or \
                  *.svc.cluster.local for every name below). Unset: none, whatever a skill's \
                  egress allow-list says. The Control Plane reads the same setting: a tenant \
                  administrator saves a rule for a private destination only inside it, and a \
                  skill still reaches only what its version's allow-list names. An address that \
                  is not public is reached only inside a declared network and, by a name, only \
                  when that name is declared too: a name alone opens nothing. A cloud metadata \
                  address (169.254.169.254, fd00:ec2::254, 100.100.100.200) opens only when \
                  named exactly (/32 or /128). Loopback, unspecified, multicast and broadcast, \
                  the runner's own and the Core Gateway's addresses stay closed. Only the \
                  operator sets this; no skill or tenant setting can.",
    example: "10.20.0.0/16,fd12:3456::/48,*.svc.cluster.local,git.corp.example",
    accepted: "comma-separated networks (<address>/<prefix>, host bits clear) and names \
               (host.domain or *.domain, at least two labels)",
};

pub static BRUTOR_SKILL_RUNNER_SCRIPT_MEMORY_MB: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_SCRIPT_MEMORY_MB",
    kind: Kind::Integer,
    default: Some("256"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Memory, in MiB, a script may use: the memory of every process of its sandbox \
                  together (address space only reserved does not count). A script past it is \
                  stopped (the run fails, saying so); Node is told it (--max-old-space-size, \
                  three quarters of it). With a cgroup v2 subtree delegated to the runner's user \
                  (native backend) the kernel caps each sandbox at it (memory.max, no swap), \
                  however short a burst; otherwise the runner sums them every 20 ms, and on \
                  the native backend each process is also capped at it plus what V8 and \
                  Python reserve and never use (RLIMIT_DATA; 2304 MiB more on x86_64, 1280 \
                  MiB on aarch64). GET /health names which (sandbox.memory_limit: cgroup, rlimit, \
                  or poll under gvisor).",
    example: "512",
    accepted: "a whole number of MiB, at least 16",
};

pub static BRUTOR_SKILL_RUNNER_SCRIPT_MAX_PROCESSES: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_SCRIPT_MAX_PROCESSES",
    kind: Kind::Integer,
    default: Some("64"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Processes and threads a script's sandbox may hold at once, the sandbox's own \
                  two included (a TypeScript script needs about 40: tsx, a second node and \
                  esbuild) (RLIMIT_NPROC in the sandbox's user namespace). A fork beyond it \
                  fails (EAGAIN). native backend only (Linux 5.14 or later); under gvisor the \
                  container's process limit bounds a script. Keep \
                  BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS times this, plus \
                  the runner's own threads (about 16), within the container's process limit \
                  (160 in the packages).",
    example: "96",
    accepted: "a whole number, at least 4",
};

pub static BRUTOR_SKILL_RUNNER_SCRIPT_MAX_FILE_MB: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_SCRIPT_MAX_FILE_MB",
    kind: Kind::Integer,
    default: Some("64"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Largest file, in MiB, a script may write (RLIMIT_FSIZE), and never more than \
                  BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB. A write beyond it fails (EFBIG).",
    example: "128",
    accepted: "a whole number of MiB, at least 1",
};

pub static BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB",
    kind: Kind::Integer,
    default: Some("32"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Disk space, in MiB, one run (an execute, or a run_script) may fill: its data \
                  directory (SKILL_DATA_DIR, for run_script the session's data for the skill, \
                  with what earlier runs left in it), HOME and TMPDIR together. Every file \
                  counts at its full size (sparse or preallocated alike), every file, folder \
                  and link at least 4 KiB, a deleted file still open too. The runner stops a run \
                  past it: the run fails with workspace_quota_exceeded and nothing it wrote is \
                  kept.",
    example: "128",
    accepted: "a whole number of MiB from 1 to 16384",
};

pub static BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB",
    kind: Kind::Integer,
    default: Some("64"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Disk space, in MiB, one tenant may fill at once: the session data of all its \
                  sessions (kept up to an hour after last use) and what all its running runs \
                  hold, together. The run that takes the tenant past it is stopped: it fails \
                  with workspace_quota_exceeded and nothing it wrote is kept. Size the \
                  workspace file system (the runner's /tmp) for the tenants that run skills at \
                  once; at most BRUTOR_SKILL_RUNNER_GLOBAL_WORKSPACE_MB.",
    example: "256",
    accepted: "a whole number of MiB from BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB to 65536",
};

pub static BRUTOR_SKILL_RUNNER_GLOBAL_WORKSPACE_MB: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_GLOBAL_WORKSPACE_MB",
    kind: Kind::Integer,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Disk space, in MiB, all tenants together may fill at once: the session data \
                  of every tenant and what every running run holds. Unset: three quarters of \
                  the workspace file system (the runner's /tmp, 256 MiB in the packages, so \
                  192), read at start. The run that takes the total past it is stopped: it \
                  fails with workspace_quota_exceeded and nothing it wrote is kept. The runner \
                  refuses to start with a value larger than the file system, or one smaller \
                  than BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB or \
                  BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB.",
    example: "512",
    accepted: "a whole number of MiB from BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB to the \
               workspace file system's size",
};

pub static BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS",
    kind: Kind::Integer,
    default: Some("2"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Requests (execute or run_script) the runner runs at once. A request waits up \
                  to 10 s for a slot, then is refused 503 runner_busy without running.",
    example: "8",
    accepted: "a whole number, at least 1",
};

pub static BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS_PER_TENANT: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS_PER_TENANT",
    kind: Kind::Integer,
    default: Some("1"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Of BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS, how many one tenant may hold, so \
                  one tenant cannot take every slot.",
    example: "4",
    accepted: "a whole number from 1 to BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS",
};

pub static BRUTOR_SKILL_RUNNER_PIDS_LIMIT: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_PIDS_LIMIT",
    kind: Kind::Integer,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The process limit of the runner's container (Compose: deploy.resources.limits.pids; \
                  Kubernetes: the nodes' podPidsLimit), the same value, declared to the runner. \
                  Required with BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor: every process of a \
                  sandbox then costs the host about two of its own and gVisor stops when the host \
                  refuses it one, and the runner cannot read the limit from inside gVisor. The \
                  runner refuses to start under gVisor without it, or when it is below 45 + \
                  BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS x (2 x \
                  BRUTOR_SKILL_RUNNER_SCRIPT_MAX_PROCESSES + 2) (305 with the defaults). The \
                  packages' gVisor overlay sets both to 1024. Not read by the native backend.",
    example: "1024",
    accepted: "a whole number, at least the runs at once need under gVisor",
};

pub static BRUTOR_LOG_JSON_ENABLED: EnvVar = EnvVar {
    name: "BRUTOR_LOG_JSON_ENABLED",
    kind: Kind::Boolean,
    default: Some("false"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Write each log line as one JSON object (time, level, target, span, fields), \
                  for a log pipeline. false: human-readable text lines with the same fields.",
    example: "true",
    accepted: "true or false (also 1/0, yes/no, on/off)",
};

pub static RUST_LOG: EnvVar = EnvVar {
    name: "RUST_LOG",
    kind: Kind::String,
    default: Some("brutor_skill_runner=info,tower_http=info"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Log filter. A filter that does not parse is replaced by the default.",
    example: "brutor_skill_runner=debug,tower_http=info",
    accepted: "tracing filter directives (target=level, comma-separated)",
};

pub static TMPDIR: EnvVar = EnvVar {
    name: "TMPDIR",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The platform's temporary directory. Only the default of \
                  BRUTOR_SKILL_RUNNER_WORKSPACE_ROOT uses it. Unset: the platform default \
                  (/tmp).",
    example: "/tmp",
    accepted: "a directory",
};

pub static REGISTRY: Registry = Registry {
    service: "skill-runner",
    title: "Brutor Agent Control, Skill Runner (both editions)",
    vars: &[
        &BRUTOR_SKILL_RUNNER_JWT_SECRET,
        &BRUTOR_SKILL_RUNNER_LISTEN_ADDR,
        &BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS,
        &BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS,
        &BRUTOR_SKILL_RUNNER_WORKSPACE_ROOT,
        &BRUTOR_SKILL_RUNNER_TRUSTED_ENV_ALLOWLIST,
        &BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND,
        &BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS,
        &BRUTOR_SKILL_RUNNER_SCRIPT_MEMORY_MB,
        &BRUTOR_SKILL_RUNNER_SCRIPT_MAX_PROCESSES,
        &BRUTOR_SKILL_RUNNER_SCRIPT_MAX_FILE_MB,
        &BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB,
        &BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB,
        &BRUTOR_SKILL_RUNNER_GLOBAL_WORKSPACE_MB,
        &BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS,
        &BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS_PER_TENANT,
        &BRUTOR_SKILL_RUNNER_PIDS_LIMIT,
        &BRUTOR_LOG_JSON_ENABLED,
        &RUST_LOG,
        &TMPDIR,
    ],
};
