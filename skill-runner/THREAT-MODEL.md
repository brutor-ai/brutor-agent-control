# Skill runner — threat model

The runner executes skill scripts (Python, JavaScript, TypeScript, Bash)
that tenants write. Treat every script as hostile. This document is the
attack-surface walk that `src/lib.rs` and `src/executor.rs` refer to.
The runner's isolation must not stop at the container: the network and
the cloud identity around it are part of the boundary. The controls
below marked in bold are the ones that cover that; what remains open is
under "Residual risks".

## Adversary

The author of a tenant skill, or anyone who can get a skill script
executed (a tenant admin, or a prompt that steers an agent into running a
TRUSTED skill with chosen arguments). They control the script's code and
its inputs. They do not control the runner binary, the image or the
deployment.

## Assets

| Asset | Where it lives | What an attacker does with it |
|---|---|---|
| Quota, budget and admission counters | Redis | Reset them: every usage limit and the run caps stop holding |
| Platform data | Postgres, object storage (media), the vector store (knowledge bases) | Read or alter other tenants' data |
| The Core Gateway's internal routes | `core:8100` | Call internal APIs from inside the network |
| Cloud credentials | The identity the runner's workload runs under (an instance, task or pod role), via the metadata endpoint | Whatever that role allows |
| `BRUTOR_SKILL_RUNNER_JWT_SECRET` | The runner's environment | Forge execute tokens and run code as any tenant |
| Other executions | Same container: `/tmp`, process table | Read another run's scratch files or interfere with it |

## Trust boundaries

1. **Core → runner.** Core signs an HS256 token per call, bound to one
   `execution_id`, to the exact request body, and to one runner instance
   (`aud`: an id the runner draws at random at every start), valid for 60
   seconds and good for one request. The runner only verifies; it never
   signs. Only core can reach the runner (network, below).
2. **Runner → script.** The script is untrusted. The boundary is the
   subprocess plus the container plus the network around the container.
   The runner's environment-clearing and timeouts are resource controls,
   not a security boundary on their own (see `executor.rs`, "What SANDBOX
   does and does NOT guarantee").

## Controls

| Control | Where | Stops |
|---|---|---|
| Runner holds no platform secrets: no DB, Redis, encryption or provider keys | design (`lib.rs`) | Nothing to steal in-process beyond the runner's own key |
| Subprocess environment cleared, fixed allowlist | `executor.rs` `build_subprocess_env` | Secrets in env reaching the script directly |
| **Runner process non-dumpable** (`prctl(PR_SET_DUMPABLE, 0)` at startup) | `main.rs` `deny_same_uid_inspection` | A same-UID script reading `/proc/1/environ` (the JWT secret; any cloud credential reference the platform puts there) or ptracing the runner. Startup fails if the call fails. Linux only. |
| Own process group, killed on timeout | `executor.rs` | Runaway and forked processes |
| **Per-script memory limit** (`BRUTOR_SKILL_RUNNER_SCRIPT_MEMORY_MB`). With a cgroup v2 subtree delegated to the runner's user (native backend): each sandbox runs in a cgroup of its own, joined by its first process before it runs anything, with `memory.max` the limit, `memory.swap.max` 0 and `memory.oom.group` 1; the kernel ends every process of the sandbox when they need more together, however briefly, and the run fails as below. Scripts cannot reach the cgroup file system (`/sys` is not in the private root, nor among Landlock's paths). Without one: the runner reads the memory of its own (anonymous and shared pages, resident or swapped; a page shared after a fork as a share of it) of every process of the script's sandbox from `/proc` every 20 ms and stops the script past the limit, and `RLIMIT_DATA` per process, the limit plus the address space an interpreter may only reserve (V8's code range for four isolates and 256 MiB: 2304 MiB on x86_64, 1280 MiB on aarch64), is the kernel's cap. Under gVisor the readings alone (`poll`: gVisor applies neither a cgroup's memory limit nor `RLIMIT_DATA` to `mmap`). `/health` names the mechanism in force and why (`sandbox.memory_limit`). The self-test fails if the runner cannot read its sandboxes' memory, and every run fails if its cgroup cannot be made | `memcap.rs`, `memwatch.rs`, `executor.rs`, `confine.rs` | One tenant's script exhausting the container's memory for every tenant: in one process, spread over many, or mapped shared |
| **Workspace limits** (`BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB`, default 32 MiB per run; `BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB`, default 64 MiB per tenant, its session data and running runs together; `BRUTOR_SKILL_RUNNER_GLOBAL_WORKSPACE_MB`, default three quarters of the workspace file system read at start, all tenants together, and the two others at most this one, or the runner refuses to start): the runner reads a run's data directory, HOME and TMPDIR every 20 ms and once more after its last process has ended, counting files at the larger of size and allocation in 4 KiB blocks, every name at least a block, hard links' data once, links unfollowed, deleted files still open (`/proc/<pid>/fd`) at their size and deleted files held only mapped at the largest a file may be; `RLIMIT_FSIZE` is at most the run's limit; extended-attribute writes are refused (seccomp). A run past a limit is stopped (`workspace_quota_exceeded`) and nothing it wrote is kept: a `run_script` works on a copy of the session's data, kept only within every limit | `quota.rs`, `diskwatch.rs`, `executor.rs`, `confine.rs` | One tenant filling the runner's `/tmp` (large, sparse, preallocated or many small files, hard links, deleted-but-open files, extended attributes) so every tenant's runs fail with `ENOSPC`; many tenants, each within its own limit, doing so together |
| `tsx` run directly, never `npx` | `executor.rs` | npx fetching packages from a registry |
| **A token is used once, at one runner instance**: the runner keeps each spent token's `exec` until the token expires, and refuses a token whose `aud` is not its own instance id (`421 token_wrong_instance`, before the body is parsed or the token spent; the Core Gateway mints again for the instance the refusal names, once) | `auth.rs`, `api.rs`; core `skill_runner_client.rs` | A token captured on the runner's network replayed at the same runner (spent), at another replica, or at the same runner after a restart (its record is gone, and so is the instance the token named) |
| **Content verified before anything runs**: the manifest's SHA-256 must be the token's `sha` claim, every file must match the manifest, every path must be in normal form | `verify.rs`, `manifest.rs`, `paths.rs` | A request whose content differs from the published version (a swapped body, a tampered file, a path that leaves the workspace) |
| **Per-script sandbox**: user, mount, PID, IPC, UTS and network namespaces; no capabilities; `no_new_privs`; the file-system layers below (the private root, Landlock); a seccomp allow-list (no ptrace, mount, umount, pivot_root, chroot, setns, namespaces, keyctl, bpf, perf, userfaultfd, io_uring, raw or packet sockets) | `sandbox.rs`, `confine.rs` | A script reaching another run, the runner, the network, the kernel's larger attack surface, or files outside its workspace |
| **File-system layers (native backend): the private root and Landlock, each used wherever it is available; a run needs one** (see "File-system layers" below). The private root: built by init for every run in the sandbox's own user and mount namespaces (an empty read-only root; the system paths bound read-only with every mount below them; `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`; read-only copies of `/proc/cpuinfo` and of `possible` and `present` in `/sys/devices/system/cpu`, which numeric libraries read as they load; the run's code read-only `noexec`; its data directory, TMPDIR and HOME read-write `noexec`; the old root detached), so another run's and tenant's files, the runner's files, all else of `/proc` and `/sys`, and `/tmp` do not exist for the script. Landlock: the same paths, at whatever ABI the kernel has, plus TCP connect to the proxy only, scoped signals and abstract sockets. Without the private root Landlock must be ABI 3 (Linux 6.2) or later (`truncate(2)`); with neither, the self-test fails and so does every run's own confinement, naming both causes and their remedies. The `private_root` and `landlock` results each say `pass` or `pass (absent: covered by ...; why)` | `rootfs.rs`, `confine.rs`, `sandbox.rs` | A run that reads, truncates, renames or links another run's or tenant's files, or the runner's; a deployment that silently runs with less confinement than it states |
| **Per-run process limit** (`BRUTOR_SKILL_RUNNER_SCRIPT_MAX_PROCESSES`, default 64, threads included). Native: `RLIMIT_NPROC`, counted in the sandbox's own user namespace (Linux 5.14 or later). gvisor: gVisor counts `RLIMIT_NPROC` per user across its whole sandbox, so the sandbox's PID 1 traces the script (`PTRACE_O_TRACEFORK`, `TRACEVFORK`, `TRACECLONE`), sees each new task stopped before it runs, and ends the run when one more would pass the limit. Proven by a run in the self-test (`process_limit`) | `confine.rs`, `sandbox.rs` | One tenant's fork bomb taking the processes (and the memory each costs) every other run needs |
| **Host process budget under gVisor**: every process of a gVisor sandbox costs the host about two (its systrap stub and the sentry thread), and gVisor aborts when the host refuses it one. The self-test takes a run slot of its own (`Admission::self_test_slot`), and the runner refuses to start under gvisor unless the declared container limit (`BRUTOR_SKILL_RUNNER_PIDS_LIMIT`) holds `45 + BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS x (2 x BRUTOR_SKILL_RUNNER_SCRIPT_MAX_PROCESSES + 2)` | `config.rs`, `admission.rs` | A tenant's runs at their process limit (or the self-test's probe) taking the host's last process and ending every tenant's runs |
| **Egress only through the proxy**, which applies the verified allow-list, resolves names itself, connects only to checked addresses, and refuses non-public, metadata, the runner's and the core's addresses | `egress.rs` | Data exfiltration, SSRF to internal services and the metadata endpoint, DNS rebinding |
| **gvisor backend** (`BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor`): the runner's container runs under gVisor (`runsc`), whose application kernel answers every system call of the runner and its scripts; each sandbox gets the same namespaces, capabilities, `no_new_privs`, seccomp and private root; gVisor has no Landlock, so there the private root is required | `rootfs.rs`, `sandbox.rs`, `confine.rs` | A kernel exploit reaching the host's kernel; files of other sessions and of the runner |
| **Fail-closed self-test** at start, every 10 minutes and on SIGHUP; `/health` 503 and every run refused while a check fails | `sandbox.rs`, `api.rs` | Running scripts on a host where the sandbox does not hold |
| **Each skill scanner tried once after the start** in a scan's own sandbox and limits, over a sample that every scanner has a rule for; the result on `/health` (`scanners`) and in `skill_runner_scanner_works`. A scan is tried whatever the check said, and never reads as clean when it fails | `scanner_check.rs`, `api.rs` | A scanner that crashes, or has lost its rules, on this kind of node going unnoticed while every health check is good |
| Files written relative to `O_NOFOLLOW` directory descriptors, created `O_EXCL` | `workspace.rs` | A link planted in a session redirecting a later write |
| Read-only root FS, 256 MiB `/tmp` tmpfs, all capabilities dropped, no-new-privileges, the runner's seccomp profile (the default plus `unshare` and `sethostname` for the sandbox's namespaces and `mount`, `umount2` and `pivot_root` for its private root, less the set-id calls and `memfd_create`, `ioctl` only by request), non-root UID 10001, pids 160, 1 GiB, 1 CPU | Dockerfile; the deployment (Compose service or the equivalent container settings) | Persistence, privilege escalation, resource exhaustion |
| **No way to install software at run time**: pip uninstalled, `ensurepip` (which would bootstrap pip again from its bundled wheel, unhashed) removed, no npm or npx; each asserted by the image build | Dockerfile; `deploy/tests/test_skill_runner_isolation.py` | A script installing packages it was not published with |
| **Network: only core can reach the runner, and the runner can reach only core** | the deployment. Docker Compose: a network of its own with `internal: true` whose only members are core and the runner. Elsewhere: a security group or network policy for the runner alone, inbound on the runner's port from core only | Reaching Redis, Postgres, object storage, the vector store, model servers, the host and the internet |
| **A cloud identity of its own with no permissions, and no remote exec into the container** | the deployment (cloud only) | Cloud credentials from the metadata endpoint being worth anything |

## File-system layers

Every run and every tenant is the same user (10001) on one file system
(`/tmp`), so the file-system layers are what keeps one run from another's
files. The native backend has two, independent of each other, and uses
each wherever it is available:

- **The private root** (`rootfs.rs`): needs `mount`, `umount2` and
  `pivot_root` inside the sandbox's own namespaces. Docker's default seccomp
  profile allows them only with `CAP_SYS_ADMIN`; the packages' and the
  chart's profiles allow them to the runner's process. A container policy can still refuse them: AppArmor
  (Docker's `docker-default`, containerd's `cri-containerd.apparmor.d`: every
  mount) or SELinux. Refused at its first mount, nothing the process sees
  has changed and the run goes on under Landlock alone; refused half way,
  nothing runs.
- **Landlock**: any ABI the kernel has (none: Linux before 5.13, or not in
  the `lsm=` boot parameter, as on Docker Desktop's kernel 6.10.11).

A run needs one: the private root, or Landlock of ABI 3 or later. Which
right each layer holds, in the three states a run can start in:

| Right | Both | Private root only (no Landlock) | Landlock only (ABI 3 or later) |
|---|---|---|---|
| Read another run's or tenant's files, the runner's files, `/proc` (but for the processor's description, a copy) | Absent (root); refused (Landlock) | Absent: they do not exist | Refused: not among the paths |
| Write, create, remove outside the run's folders | Read-only mounts; refused | Read-only mounts (`EROFS`) | Refused |
| `truncate(2)`, `O_TRUNC` of another's file | Absent | Absent | Refused (ABI 3) |
| `rename`/`link` across folders | Separate mounts (`EXDEV`); refused | Separate mounts (`EXDEV`), read-only mounts | Refused outside the run's folders (ABI 1 refuses all reparenting; ABI 2 `REFER`) |
| Execute from the workspace | `noexec` mount; refused | `noexec` mount | Refused (no `EXECUTE` right) |
| TCP bind and connect | Network namespace (loopback only, proxy the one way out); Landlock from ABI 4: connect to the proxy only, no bind | Network namespace | Network namespace; Landlock from ABI 4 |
| Device ioctls | Seccomp ioctl list; Landlock from ABI 5 | Seccomp ioctl list | Seccomp ioctl list; Landlock from ABI 5 |
| Abstract Unix sockets, signals | Network and PID namespaces; Landlock from ABI 6 | Network and PID namespaces | Network and PID namespaces; Landlock from ABI 6 |
| Pathname Unix socket in another run's TMPDIR | Absent | Absent | Refused from ABI 9 (Linux 7.1); below it **not mediated** (residual, below) |
| Mount, unmount, pivot_root, chroot, setns, new namespaces | Seccomp (the script's own filter) | Seccomp | Seccomp |

What remains in each state:

- **Both**: two independent layers over the same paths; a fault in one
  (a mount the root misses, a Landlock bug) is held by the other.
- **Private root only**: one layer for the file system. A fault in the
  root's construction is not caught by a second layer; the self-test's
  `private_root` probe (another run's file must answer `ENOENT` to every
  way of reaching it, the system paths `EROFS`, every mount's flags as
  stated) checks it at start and every 10 minutes. A script may bind TCP
  ports on its own namespace's loopback (nothing outside reaches them).
- **Landlock only**: one layer for the file system, and the pathname
  Unix socket residual below ABI 9. Folders above the run's are visible
  by name only where Landlock lets a path be looked up (it refuses
  listing and opening them).
- **In every state with the packages' profile**: the runner's own process
  may call `mount`, `umount2` and `pivot_root`, so a compromised runner
  (not a script: the scripts' filter refuses all three) can reach the
  kernel's mount code from a user namespace it creates, where it holds
  capabilities over nothing outside it. Before, it could already create
  user namespaces (`unshare`); the change widens the kernel code reachable
  from them to the mount paths (bugs there, such as overlayfs's in
  user namespaces, have allowed escalation). The gvisor backend puts that
  code in gVisor, not the host's kernel.

## Egress policy

None by default: a version's egress allow-list is empty unless its author
names destinations, and the proxy refuses everything else. A skill gets its
inputs inline, and anything governed (LLM, MCP, knowledge bases) goes
through core, not from the script.

A deployment whose own skills must call public APIs gives the runner a
**separate** egress network (Compose: an extra non-internal bridge
network that only the runner joins, never the network the platform's
services are on). It must not put the runner back on the platform
network.

## Residual risks

- **Egress the hosting service itself needs.** Some managed container
  services pull the image, ship logs and read secrets through the
  container's own network interface. The runner's network rule then has
  to allow that traffic, and a script can reach whatever the rule allows
  (without cloud credentials, given the control above). Narrow the rule
  to private endpoints for exactly those services.
- **Shared kernel (native backend).** Container isolation is not a VM
  boundary; a kernel exploit escapes it. The gvisor backend
  closes this: the scripts' system calls reach gVisor, not the host's
  kernel. Under it a script may bind a TCP port on the loopback of its own
  network namespace (as on the native backend without Landlock ABI 4);
  nothing outside the
  namespace can reach it, and the proxy's port is taken before the script
  starts. A Firecracker (microVM) backend is not offered.
- **Managed services without the runner's settings.** AWS Fargate gives a
  task no way to allow user namespaces (no custom seccomp profile, no
  `unshare`): the self-test fails and no skill runs. Fargate is not
  supported for the runner; run it on ECS on EC2 or on EKS (with the
  chart's settings), where it is.
- **Executions share a UID.** Each run has its own namespaces and private
  root (or Landlock domain), so it cannot see or signal another; they still share
  the `/tmp` tmpfs's size (bounded by the workspace limits). Their process
  limits are each run's own (above).
- **Another run's pathname Unix socket (native backend, Landlock alone
  below ABI 9, Linux 7.1).** Only where the private root could not be built:
  Landlock mediates `connect(2)` to a pathname Unix socket only from ABI 9;
  below it a script could connect to a socket another run keeps in its
  TMPDIR (tsx listens on one) if it knew the path. The path is
  `<workspace>/.tmp/<ULID>/...`, a random name (80 random bits) in a folder
  no script may list, so it cannot be learned from inside a sandbox. The
  self-test's `landlock` result names the residual in that state. With the
  private root (and under gVisor) there is none: another run's folder does
  not exist in a sandbox's root.
- **The runner's process can reach the kernel's mount code.** See
  "File-system layers": the packages' seccomp profile allows `mount`,
  `umount2` and `pivot_root` to the runner's process (never to a script).
- **No SNI or Host check in the egress proxy (domain fronting).** The proxy
  allows a `CONNECT` to an allow-listed name and checks the address it
  resolves, but it does not look inside the TLS stream: a script can send
  a TLS ClientHello for another name (or an HTTP `Host` header) to the
  allow-listed host. Where that host is a CDN or a shared front that
  routes by SNI or `Host`, the script reaches any site behind the same
  front. Allow-list only destinations you trust with this (an API's own
  host rather than a CDN's shared name), and keep the list short.
- **Without a delegated cgroup the memory limit is summed by reading, not
  enforced by the kernel.** With a cgroup v2 subtree delegated to the
  runner's user (`sandbox.memory_limit.mechanism` `cgroup` on `/health`)
  the kernel caps each sandbox at its limit and nothing passes it. Without
  one (`rlimit`: a container whose cgroup file system is read-only, which
  is every container unless the runtime makes it writable and the
  container's cgroup is delegated to the runner's user, Kubernetes
  included) the kernel caps each process on its own, at the limit plus
  2304 MiB on x86_64, 1280 MiB on aarch64 (`RLIMIT_DATA`), and between two readings (20 ms) a script can
  pass its limit by what it touches in that time, up to that cap per
  process and the container's own memory limit. Under gVisor (`poll`)
  neither holds: gVisor's cgroups do not enforce memory limits and its
  kernel does not apply `RLIMIT_DATA` to `mmap`, so only the readings and
  the container's memory limit bound such a burst.
  In the shipped packages (Docker Compose and the Helm chart) the runner's
  cgroup is read-only, so this is what applies: a one-process burst of about
  400 MiB lived about 30 ms between readings. It never passes the runner
  container's own memory limit (1 GB) and gives a script no privilege; gVisor
  is the strict-isolation option for the kernel, not a stricter memory limit.
- **The workspace limits are read, not enforced by the file system.** The
  runner cannot mount a size-limited file system per run (no capability;
  the container's `/tmp` is one tmpfs), so between two readings (20 ms) a
  script can write past a limit by what it writes in that time (each file
  at most the run's limit). Readings during a run are of a tree the script
  may be changing (renaming a folder back and forth can hide it from one
  reading); the reading after the run, with none of its processes left,
  is exact and decides what is kept. Data held only through a kernel object
  the runner cannot read (a deleted file in flight in a socket message
  nobody receives) is not counted. All of it lasts no longer than the run
  and is bounded by the workspace file system's size. The global limit
  (three quarters of `/tmp` by default) leaves the rest for the skills'
  code, which runs read but are not charged for, and for writes between
  two readings.
- **Limits the hosting service does not offer.** Some managed container
  services have no pids limit or custom seccomp profile; the limits in
  the Controls table hold only where the runtime applies them.
- **A platform service without authentication** (a Redis without a
  password, for example) is protected from the runner by the network
  alone. Give each one credentials of its own.

## Proving it

- Compose: `docker compose config --format json` shows the runner's
  networks are exactly `[skill-runner-net]`, that network is
  `internal: true`, and its only other member is `core`.
- Live: a BASH skill that tries `redis:6379`, `postgres:5432`,
  `minio:9000` and `1.1.1.1:443` fails on every one; a normal skill still
  returns output through core.
- Runner: a BASH skill running `cat /proc/1/environ` gets
  "Permission denied" in the container.
- Sandbox: `GET /health` lists every self-test check as `pass` (and the
  runner's `instance`);
  `tests/sandbox_exec.rs` runs hostile scripts in the image's confinement
  (network, metadata, DNS, raw sockets, writes and reads outside, another
  session's file opened, truncated, renamed, linked, removed, ptrace,
  unshare, mount, umount2, pivot_root, setuid, listening sockets, another
  run's Unix socket, a fork bomb beside another tenant's run) and every one
  is refused or bounded, in each state: both layers, the private root
  alone (a seccomp profile answering `landlock_create_ruleset` with
  `ENOSYS`), Landlock alone (the profile without the private root's
  calls); with neither, the self-test fails closed naming both causes.
- gVisor: `scripts/gvisor-tests.sh` (CI job "Sandbox under gVisor", gVisor
  pinned by checksum) runs the same tests inside the runner's image under
  runsc with the gvisor backend, checks the image's self-test there, and
  checks that each backend on the other runtime fails closed.
