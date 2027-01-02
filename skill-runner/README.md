# Brutor Agent Control — Skill Runner

The sandbox that runs Agent Skill scripts (Python, JavaScript, TypeScript, Bash) for Brutor Agent Control.

**Edition:** both (the Community package and the Enterprise trial package run the same service, `skill-runner`, port 8210, not published to the host)

## What it is

The Skill Runner is the only component that executes code a tenant wrote, so it runs as its own
container with nothing worth stealing in it: no database credentials, no encryption keys, no
provider or OAuth tokens. The Core Gateway sends it one self-contained request per run, signed
with a short-lived token that carries the skill version's content hash, and gets the captured
output back. The runner checks the content against that hash before it writes or runs anything,
runs every script in a sandbox of its own (user, mount, PID, IPC, UTS and network namespaces, a
private root, no capabilities, `no_new_privs`, Landlock where the kernel has it, a seccomp
allow-list), and lets it reach only what the
version's egress allow-list names, through its egress proxy.

- Adversary, assets, controls and residual risks: [THREAT-MODEL.md](THREAT-MODEL.md).
- How skills use it (execution modes, timeouts, session workspaces, failure responses):
  <https://docs.brutor.ai/agent-skills/sandbox/>. Documentation: <https://docs.brutor.ai>.

## Requirements

- **Rust 1.100.0** (the version the `Dockerfile` builds with; Rust edition 2024). There is no
  `rust-toolchain.toml` in this directory.
- Linux for the sandbox (user namespaces, and the private root or Landlock; see "Sandbox
  backends"). Outside Linux the
  runner logs a warning at start: its own environment is readable by the scripts it runs, so use
  a throwaway secret.
- To run scripts outside the image: `python3`, `node`, `tsx` and `bash` in `/usr/local/bin`,
  `/usr/bin` or `/bin` (a script's `PATH` is those three, whatever the runner's own is). The image's
  are Node 26.13.1 and tsx from `tsx/package-lock.json`; CI installs them so on the host.
- Docker, to build the image the packages run.

## Quick start

From a checkout to a first run: [docs/getting-started-guide.md](docs/getting-started-guide.md).

```bash
cargo build --release             # target/release/brutor-skill-runner

export BRUTOR_SKILL_RUNNER_JWT_SECRET="$(openssl rand -hex 32)"
cargo run --release               # listens on 0.0.0.0:8210

docker build -t skill-runner .    # the image the packages run
```

## Configuration

Every environment variable the runner reads is defined once, in
`src/env_vars.rs` (the registry), and read through `src/env_registry.rs`;
nothing else in `src/` reads the environment. The table below and `.env.example`
are generated (reference: <https://docs.brutor.ai/agent-skills/sandbox/>) from the registry and held to it by `tests/env_registry.rs`
(`UPDATE_ENV_DOCS=1 cargo test --test env_registry` rewrites both).

<!-- env-registry:begin (generated from src/env_vars.rs) -->

| Variable | Type | Default | Edition | Description | Accepted | Example |
|---|---|---|---|---|---|---|
| `BRUTOR_SKILL_RUNNER_JWT_SECRET` (secret) | string | **required** | both | The secret the Core Gateway signs execution tokens with (HS256). The runner only verifies tokens. Must equal the Core Gateway's BRUTOR_SKILL_RUNNER_JWT_SECRET. | at least 32 characters | `<output of: openssl rand -hex 32>` |
| `BRUTOR_SKILL_RUNNER_LISTEN_ADDR` | socket_addr | `0.0.0.0:8210` | both | Address the HTTP server binds. The Core Gateway's BRUTOR_SKILL_RUNNER_URL must point at it. | an IP address and a port (ip:port) | `127.0.0.1:8210` |
| `BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS` | integer | `30` | both | Advanced. Wall-clock limit, in seconds, of a script in SANDBOX mode. | a whole number of seconds | `60` |
| `BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS` | integer | `120` | both | Advanced. Wall-clock limit, in seconds, of a script in TRUSTED mode. | a whole number of seconds | `300` |
| `BRUTOR_SKILL_RUNNER_WORKSPACE_ROOT` | path | none | both | Advanced. Directory under which session workspaces live (&lt;root&gt;/&lt;tenant&gt;/&lt;session&gt;). Unset: brutor-skill-workspaces under the temporary directory (TMPDIR). | a directory the runner can write to | `/var/lib/brutor/skill-workspaces` |
| `BRUTOR_SKILL_RUNNER_TRUSTED_ENV_ALLOWLIST` | list | `OTEL_EXPORTER_OTLP_ENDPOINT,OTEL_SERVICE_NAME,LC_ALL,TZ` | both | Names of the runner's environment variables a TRUSTED script is handed, when set. Setting it replaces the default list. Proxy variables (HTTP_PROXY, HTTPS_PROXY, NO_PROXY and the lower-case forms) and OTEL_EXPORTER_OTLP_HEADERS may carry credentials and are handed on only when named here. The runner's own variables (this table) cannot be added. SANDBOX scripts see none. | comma-separated variable names | `OTEL_EXPORTER_OTLP_ENDPOINT,OTEL_SERVICE_NAME,LC_ALL,TZ,HTTPS_PROXY,NO_PROXY` |
| `BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND` | string | `native` | both | How each script is confined. native: user, mount, PID, IPC, UTS and network namespaces, a private root of the sandbox's own, no capability, no_new_privs, a seccomp allow-list, and Landlock where the kernel has it, on the host's kernel. gvisor: the same inside gVisor, which has no Landlock; the runner's container must run under the runsc runtime, or the self-test fails and nothing runs. Either way a script reaches the network only through the egress proxy, and only the destinations its version allows. | native or gvisor | `gvisor` |
| `BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS` | list | none | both | The private destinations skills may reach: networks that are not public (RFC 1918, shared 100.64/10, link-local, unique-local fc00::/7, ...) as CIDRs, and the names that may resolve into them (db.corp.example, or *.svc.cluster.local for every name below). Unset: none, whatever a skill's egress allow-list says. The Control Plane reads the same setting: a tenant administrator saves a rule for a private destination only inside it, and a skill still reaches only what its version's allow-list names. An address that is not public is reached only inside a declared network and, by a name, only when that name is declared too: a name alone opens nothing. A cloud metadata address (169.254.169.254, fd00:ec2::254, 100.100.100.200) opens only when named exactly (/32 or /128). Loopback, unspecified, multicast and broadcast, the runner's own and the Core Gateway's addresses stay closed. Only the operator sets this; no skill or tenant setting can. | comma-separated networks (&lt;address&gt;/&lt;prefix&gt;, host bits clear) and names (host.domain or *.domain, at least two labels) | `10.20.0.0/16,fd12:3456::/48,*.svc.cluster.local,git.corp.example` |
| `BRUTOR_SKILL_RUNNER_SCRIPT_MEMORY_MB` | integer | `256` | both | Memory, in MiB, a script may use: the memory of every process of its sandbox together (address space only reserved does not count). A script past it is stopped (the run fails, saying so); Node is told it (--max-old-space-size, three quarters of it). With a cgroup v2 subtree delegated to the runner's user (native backend) the kernel caps each sandbox at it (memory.max, no swap), however short a burst; otherwise the runner sums them every 20 ms, and on the native backend each process is also capped at it plus what V8 and Python reserve and never use (RLIMIT_DATA; 2304 MiB more on x86_64, 1280 MiB on aarch64). GET /health names which (sandbox.memory_limit: cgroup, rlimit, or poll under gvisor). | a whole number of MiB, at least 16 | `512` |
| `BRUTOR_SKILL_RUNNER_SCRIPT_MAX_PROCESSES` | integer | `64` | both | Processes and threads a script's sandbox may hold at once, the sandbox's own two included (a TypeScript script needs about 40: tsx, a second node and esbuild) (RLIMIT_NPROC in the sandbox's user namespace). A fork beyond it fails (EAGAIN). native backend only (Linux 5.14 or later); under gvisor the container's process limit bounds a script. Keep BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS times this, plus the runner's own threads (about 16), within the container's process limit (160 in the packages). | a whole number, at least 4 | `96` |
| `BRUTOR_SKILL_RUNNER_SCRIPT_MAX_FILE_MB` | integer | `64` | both | Largest file, in MiB, a script may write (RLIMIT_FSIZE), and never more than BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB. A write beyond it fails (EFBIG). | a whole number of MiB, at least 1 | `128` |
| `BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB` | integer | `32` | both | Disk space, in MiB, one run (an execute, or a run_script) may fill: its data directory (SKILL_DATA_DIR, for run_script the session's data for the skill, with what earlier runs left in it), HOME and TMPDIR together. Every file counts at its full size (sparse or preallocated alike), every file, folder and link at least 4 KiB, a deleted file still open too. The runner stops a run past it: the run fails with workspace_quota_exceeded and nothing it wrote is kept. | a whole number of MiB from 1 to 16384 | `128` |
| `BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB` | integer | `64` | both | Disk space, in MiB, one tenant may fill at once: the session data of all its sessions (kept up to an hour after last use) and what all its running runs hold, together. The run that takes the tenant past it is stopped: it fails with workspace_quota_exceeded and nothing it wrote is kept. Size the workspace file system (the runner's /tmp) for the tenants that run skills at once; at most BRUTOR_SKILL_RUNNER_GLOBAL_WORKSPACE_MB. | a whole number of MiB from BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB to 65536 | `256` |
| `BRUTOR_SKILL_RUNNER_GLOBAL_WORKSPACE_MB` | integer | none | both | Disk space, in MiB, all tenants together may fill at once: the session data of every tenant and what every running run holds. Unset: three quarters of the workspace file system (the runner's /tmp, 256 MiB in the packages, so 192), read at start. The run that takes the total past it is stopped: it fails with workspace_quota_exceeded and nothing it wrote is kept. The runner refuses to start with a value larger than the file system, or one smaller than BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB or BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB. | a whole number of MiB from BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB to the workspace file system's size | `512` |
| `BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS` | integer | `2` | both | Requests (execute or run_script) the runner runs at once. A request waits up to 10 s for a slot, then is refused 503 runner_busy without running. | a whole number, at least 1 | `8` |
| `BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS_PER_TENANT` | integer | `1` | both | Of BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS, how many one tenant may hold, so one tenant cannot take every slot. | a whole number from 1 to BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS | `4` |
| `BRUTOR_SKILL_RUNNER_PIDS_LIMIT` | integer | none | both | The process limit of the runner's container (Compose: deploy.resources.limits.pids; Kubernetes: the nodes' podPidsLimit), the same value, declared to the runner. Required with BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor: every process of a sandbox then costs the host about two of its own and gVisor stops when the host refuses it one, and the runner cannot read the limit from inside gVisor. The runner refuses to start under gVisor without it, or when it is below 45 + BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS x (2 x BRUTOR_SKILL_RUNNER_SCRIPT_MAX_PROCESSES + 2) (305 with the defaults). The packages' gVisor overlay sets both to 1024. Not read by the native backend. | a whole number, at least the runs at once need under gVisor | `1024` |
| `BRUTOR_LOG_JSON_ENABLED` | boolean | `false` | both | Write each log line as one JSON object (time, level, target, span, fields), for a log pipeline. false: human-readable text lines with the same fields. | true or false (also 1/0, yes/no, on/off) | `true` |
| `RUST_LOG` | string | `brutor_skill_runner=info,tower_http=info` | both | Log filter. A filter that does not parse is replaced by the default. | tracing filter directives (target=level, comma-separated) | `brutor_skill_runner=debug,tower_http=info` |
| `TMPDIR` | path | none | both | The platform's temporary directory. Only the default of BRUTOR_SKILL_RUNNER_WORKSPACE_ROOT uses it. Unset: the platform default (/tmp). | a directory | `/tmp` |

<!-- env-registry:end -->

At start the runner reads its environment once and refuses to start, with one
line per name and never a value, when a value is not of its type (a number
that is not digits, a boolean that is not one of `true false 1 0 yes no on
off`, an empty value for either), or when a required variable is missing. A
name that is not in the table is not read.

`brutor-skill-runner --print-env` prints the registry as JSON and exits
without reading any variable:

```text
{ "schema_version": 2, "service": "skill-runner",
  "variables": [ { "name", "type", "default" (string or null), "required",
                   "secret", "edition", "description", "example",
                   "accepted" } ] }
```

`type` is one of `string`, `integer`, `boolean`, `url`, `socket_addr`, `path`,
`list`; `edition` is `community`, `enterprise` or `both`.

The Core Gateway side: `BRUTOR_SKILL_RUNNER_URL` (default
`http://skill-runner:8210`) and the same `BRUTOR_SKILL_RUNNER_JWT_SECRET`.

Fixed in code (`src/config.rs`), not settings: the largest request body,
`MAX_REQUEST_BYTES` = 41,048,576 bytes (about 41 MB; a larger request gets
413). It is derived from the largest skill, `SKILL_MAX_BYTES` = 30,000,000
bytes of files uncompressed (the Control Plane's upload limit): the Core
Gateway sends a skill's files in one JSON request, binaries base64-encoded,
so 30,000,000 × 4/3 + 1 MiB of JSON framing. The Core Gateway derives its
own limit the same way, and `tests/request_limit.rs` checks that the two
agree. Also fixed: 30 s of clock skew on a token's expiry, and removal of a
session workspace after one hour.

A TRUSTED script sees only the variables named in
`BRUTOR_SKILL_RUNNER_TRUSTED_ENV_ALLOWLIST`. Proxy variables and
`OTEL_EXPORTER_OTLP_HEADERS` can carry credentials and are not on the default
list: name them there to hand them on.

## Development

Gates, as CI runs them (`.github/workflows/skill-runner.yml`; there are no repository hooks beyond
the licence-header insertion in `.pre-commit-config.yaml`):

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo audit                       # cargo install cargo-audit --locked
cargo deny --locked check
scripts/third-party-licenses.sh --check
```

CI also builds and starts the image and runs a script of each language, and runs the sandbox
suite and the self-test under gVisor (`scripts/gvisor-tests.sh <image>`). The tests need
`python3` and `bash`; they start no server and need no Docker. `tests/http_integration.rs`
mounts the real router in process. The sandbox tests run for real on Linux
(`BRUTOR_TEST_SANDBOX=required` makes a missing sandbox a failure, as in CI). `.coverage-floor`
holds the line-coverage floor, 82.

## Project layout

```
src/
├── main.rs       entry point: configuration, router, graceful shutdown
├── lib.rs        re-exports for the integration tests
├── api.rs        routes, state, the auth gate
├── auth.rs       token verification and the exec-claim binding
├── config.rs     Config::from_env()
├── env_vars.rs   the registry: every environment variable, defined once
├── env_registry.rs  how the registry is read, checked and printed (same file in the three worker services)
├── admission.rs  concurrent-run admission (global and per tenant)
├── executor.rs   the subprocess pipeline: environment scrubbing, timeouts, output caps
├── workspace.rs  per-session workspaces: path encoding, writing files without following links, expiry
├── manifest.rs   the content manifest, parsed byte-exactly
├── paths.rs      the normal form of a file path, and collisions
├── verify.rs     the content check: hash, manifest, every file
├── sandbox.rs    starting a script's sandbox (--sandbox-init), the self-test
├── confine.rs    no capabilities, no_new_privs, Landlock, seccomp; the self-test's probes (Linux)
├── rootfs.rs     the sandbox's private root (both backends; Linux)
├── egress.rs     the egress allow-list and the per-sandbox egress proxy
├── metrics.rs    Prometheus counters and histogram
├── scan.rs, scan_skillspector.rs  the scan route: installed scanners run in the sandbox
├── scanner_check.rs     each scanner tried once after the start, over a skill of the runner's own
├── quota.rs, diskwatch.rs, memcap.rs, memwatch.rs  workspace quotas and the script memory cap
├── logging.rs    log setup (text or JSON)
└── types.rs      wire types
tests/
├── http_integration.rs   the router, in process: auth, the content refusals, /health, the gauge
├── sandbox_exec.rs       scripts run for real in the sandbox (Linux, in the runner image's confinement)
├── config_env.rs         every variable changes the configuration; malformed values are refused
├── env_registry.rs       the registry is the only reader; generated files; --print-env
├── scan_route.rs         the scan route
├── request_limit.rs      the request limit agrees with the Core Gateway's
├── image_names_guard.rs, third_party_licenses_guard.rs, sandbox_ci_guard.rs, log_format.rs  guards
├── readable_names.rs     what a person reads names the product as it is called today, and cites no private record
└── common/private_references.rs   the scanner for those citations (the same file in every Rust repository)
docs/getting-started-guide.md
THREAT-MODEL.md
scanners/     the pinned static scanners installed in the image (hash-locked)
tsx/          the pinned TypeScript runner installed in the image
scripts/      gvisor-tests.sh, image-smoke.sh, third-party-licenses.sh
```

## What it serves

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/v1/runner/run_script` | Bearer JWT | Run one named script in a per-session workspace and return its output. |
| `POST` | `/v1/runner/execute` | Bearer JWT | Run the scripts a skill's `SKILL.md` references and return the outputs. |
| `POST` | `/v1/runner/scan` | Bearer JWT (scan audience) | Scan one verified skill version with an installed static scanner, in a sandbox with no network, and return normalised findings. Asked by the Core Gateway's scan worker only. |
| `GET` | `/health` | none | The sandbox self-test: `200 {"status":"ok","sandbox":{"backend","checks","checked_at"}}` while every check passes, `503 {"status":"unavailable","sandbox":…}` otherwise (no skill runs then). `scanners` says of each skill scanner whether it works here (`works`, `broken` with a `reason`, `not_checked`, `not_installed`); it never changes the status, because scripts run without one. Nothing else: no service name or version, which fingerprint the build. |
| `GET` | `/metrics` | none | Prometheus text: `skill_runner_executions_total`, `skill_runner_execution_duration_ms`, `skill_runner_script_executions_total`, `skill_runner_sandbox_ready{check}`, `skill_runner_scans_total`, `skill_runner_scanner_works{scanner}` (1 or 0; no value until it was tried). |

There are no other routes. The token is HS256, signed by the Core Gateway
with `BRUTOR_SKILL_RUNNER_JWT_SECRET`; its `exec` claim must equal the request's
`execution_id`, so a token cannot be replayed for another run, and its `sha`
claim is the content hash the request's manifest must hash to. The runner only
verifies tokens and holds nothing that can sign one.

It is a separate crate, not a member of the Core Gateway's workspace, so it
cannot link the gateway's code. It has no database access and keeps no state
except session workspaces under `BRUTOR_SKILL_RUNNER_WORKSPACE_ROOT`, which expire.

## How the packages run it

Both download packages, Community and Enterprise, run the image with:

- a read-only root file system and a 256 MiB `tmpfs` at `/tmp`, where the
  workspaces and each script's temporary directory live;
- `cap_drop: ALL` and `no-new-privileges`, with the seccomp profile
  `skill-runner-seccomp.json` beside the compose file: Docker's default plus
  `unshare` and `sethostname`, which the per-script sandbox needs, less the
  set-id calls and `memfd_create`, with `ioctl` only for the requests the
  runner and its scripts use (the Enterprise Helm chart sets the same profile as a
  `Localhost` profile);
- limits of 1 CPU, 1 GiB and 160 processes;
- the non-root user `runner` (uid 10001), set in the `Dockerfile`;
- membership of one network only, `skill-runner-net`, which is internal (no
  outbound route) and whose other member is the Core Gateway;
- no published port.

**No internet by default.** On `skill-runner-net` the runner, and so every
skill, reaches nothing but the Core Gateway: a skill version's egress
allow-list does nothing until the operator gives the runner an egress-only
network of its own (Compose) or opens `skillRunner.internet` (Helm, Enterprise only). The
proxy then still connects only where a version's allow-list says.

A deployment that drops any of these weakens the sandbox; read
[THREAT-MODEL.md](THREAT-MODEL.md) first.

### Sandbox backends

`BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND` chooses how scripts are confined:

- `native` (default): namespaces, no capability, `no_new_privs`, seccomp and
  two file-system layers, each used wherever it is available: the sandbox's
  **private root** (`src/rootfs.rs`: bind mounts and `pivot_root` in its own
  user and mount namespaces; only the system paths read-only, a minimal
  `/dev`, the run's own folders; nothing of other runs, other tenants or the
  runner) and **Landlock** (any ABI). A run needs one: the private root, or
  Landlock ABI 3 (Linux 6.2) or later. The private root needs `mount`,
  `umount2` and `pivot_root` in the container's seccomp profile (the
  packages' and the chart's allow them to the runner's process; scripts'
  own filter refuses them) and a container policy that lets the runner mount
  in its own namespaces (AppArmor's `docker-default` and SELinux refuse it:
  there the runner uses Landlock alone). `GET /health` reports
  `private_root` and `landlock` each as `pass` or `pass (absent: covered by
  ...; why)`; with neither the self-test fails and names both causes and
  their remedies (THREAT-MODEL.md, "File-system layers"). Needs user
  namespaces (on Ubuntu 23.10 and later,
  `kernel.apparmor_restrict_unprivileged_userns=0` on the host when AppArmor
  leaves the runner unconfined, as it does run directly on the host or in a
  container with `apparmor=unconfined`; Docker's default profile does not
  restrict them. The self-test names that setting when it is the cause).
- `gvisor`: the container runs under gVisor (`runsc`); the same private root
  confines each sandbox's file system (gVisor has no Landlock, so it is
  required there).
  Compose: `docker-compose.gvisor.yml` overlay in `deploy/compose/` (the Enterprise package has its own); on Kubernetes, a RuntimeClass of handler `runsc` (the Enterprise Helm chart: `skillRunner.sandbox.backend: gvisor`). Under any other runtime the self-test fails and nothing runs.
  Every process of a sandbox then costs the host about two of its own and
  gVisor stops when the host refuses it one, so the container's process
  limit is declared (`BRUTOR_SKILL_RUNNER_PIDS_LIMIT`, 1024 in the overlay
  and the chart) and the runner refuses to start when it is unset or below
  `45 + runs at once x (2 x processes per script + 2)` (`config.rs`,
  `gvisor_host_pids_needed`).
  The container keeps the runner's seccomp profile: from release 20261123.1 on
  gVisor holds a container's profile inside its sandbox, and Docker's default
  and `RuntimeDefault` refuse the `unshare` every sandbox starts with.
  Proof: `scripts/gvisor-tests.sh <image>`, run by CI.

Unsupported: AWS Fargate (it cannot allow the sandbox's user namespaces).
Run the runner on ECS on EC2 or on EKS.

## Editions

The Skill Runner is one service for both editions; it has no `enterprise/` directory and no
licence key. The Enterprise Edition differs only in how it is deployed (its own Compose files and
Helm chart, which run this image). A Community build works without anything Enterprise.

## Security

See SECURITY.md at the repository root. The sandbox design and its residual risks are in
[THREAT-MODEL.md](THREAT-MODEL.md).

## License

Apache License, Version 2.0 (see LICENSE at the repository root). Source files carry the
Apache-2.0 header.

### Third-party licences

[`THIRD_PARTY_LICENSES`](THIRD_PARTY_LICENSES) lists every crate the binary is built from (from
`Cargo.lock`: version, SPDX licence) and the full licence texts. `scripts/third-party-licenses.sh`
writes it with cargo-about 0.9.3 (`cargo install --locked --features cli cargo-about@0.9.3`;
configuration `about.toml` and `about.hbs`) and `--check` fails when it is not current; CI and the
image build run the check. The accepted licences are `deny.toml`'s allow-list; a crate under any other
licence fails the generation. The image carries the file at
`/usr/share/licenses/brutor/THIRD_PARTY_LICENSES` and `/app/THIRD_PARTY_LICENSES` (label
`ai.brutor.third-party-licenses`); `tests/third_party_licenses_guard.rs` holds the pieces together.
