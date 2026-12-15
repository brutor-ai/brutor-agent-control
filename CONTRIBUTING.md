# Contributing to Brutor Agent Control

Thank you for helping. This page says how to make a change that can be merged.

By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md). To report a
vulnerability, do not open an issue: follow [SECURITY.md](SECURITY.md).

## Before you start

- For a bug, open an issue with the steps to reproduce it. For a feature, open an issue first
  and describe the problem you want to solve, so that we can agree on the approach before you
  write code.
- This repository is the Community Edition. A feature on the Enterprise list in
  [`editions.yaml`](editions.yaml) is not accepted here. See "The edition boundary" below.
- Keep a pull request to one change. A fix and an unrelated clean-up are two pull requests.

## Sign your commits (DCO)

Every commit must be signed off under the Developer Certificate of Origin
(<https://developercertificate.org/>). The sign-off says that you wrote the change or have
the right to submit it under the project's licence. Add it with `-s`:

```bash
git commit -s -m "Describe the change"
```

This adds a line `Signed-off-by: Your Name <your address>` to the commit message. Use your
real name. The sign-off must name the commit's author: the same name and the same address as
the commit's author line (`git config user.name` and `user.email` when you commit). A pull
request with a commit that has no such sign-off fails the DCO check and cannot be brought in.
To sign off commits you have already made: `git rebase --signoff main`, then push with
`--force-with-lease`. There is no separate contributor licence agreement.

Your contribution is licensed under the Apache License, Version 2.0, like the rest of the
repository (see [`LICENSE`](LICENSE)). Every new source file starts with the two header lines
that the other files of the same language carry:

```
Copyright 2026 Brutor AI Ltd.
SPDX-License-Identifier: Apache-2.0
```

A source file without these lines gets them when it is imported (see "How a pull request gets
in"). A header that names another copyright holder cannot be imported.

## Rules for every change

1. **A defect gets a failing test first.** Write the test that shows the bug, see it fail,
   then fix the bug. If the bug is one of a kind that can come back elsewhere, add a guard
   test for the whole kind, and show that the guard fails on the shape it forbids.
2. **Never weaken a gate to get a green build.** Do not delete or loosen a test, an
   assertion, a lint, a dependency rule, a timeout or a refusal path, and do not skip hooks
   with `--no-verify`. If you think a gate is wrong, say so in the pull request, with the
   reason, and change it in the open.
3. **Caps only go down.** Lint warnings and lint suppressions are counted, and the count is
   a cap (see each component below). A change may lower a cap. It may never raise one.
4. **Fail closed.** A control that cannot decide refuses the request. Do not turn an error
   into "nothing found", zero, an empty list or a default value on a path that enforces
   something, and do not cache a result that an error produced. An unknown value means the
   most restrictive option.
5. **No default credentials.** Never write a stock password, key or token into code, tests
   or documentation.
6. **No backwards compatibility layers.** Do not add shims or aliases for an old route, name
   or import path, and do not mark things "deprecated". Remove what is replaced.
7. **Do not duplicate large pieces of code.** Extract and reuse.
8. **Report evidence.** In the pull request say what you ran and what it showed. If you
   could not run something, say that.
9. **A schema change is a migration.** The Control Plane owns the database schema. Add a
   revision under `control-plane/alembic/versions/` for every schema change. The Core
   Gateway never changes the schema.
10. **Dependencies are reviewed.** For a new or upgraded dependency, say in the pull request
    why it is needed, how well it is maintained, its licence and what it pulls in. Lock files
    are committed and builds use them.

## The edition boundary

[`editions.yaml`](editions.yaml) is the one place where the boundary between the Community
Edition and the Enterprise Edition is written down. Everything it does not list as Enterprise
is Community.

- Community code never imports Enterprise code and never names an Enterprise package.
- Community code never reads or writes an Enterprise-only table, except in the modules that
  `editions.yaml` lists under `enterprise_table_readers`, each with its reason.
- The database schema is not split: all models and all migrations live in
  `control-plane/`.
- Enterprise features attach through the extension interfaces, and a change to one of them
  is a change to a public interface: `core-gateway/src/builder.rs`,
  `control-plane/app/composition/`, and the extension the Admin Console application accepts.
- If your change adds, renames or removes something that `editions.yaml` names (a route
  prefix, a module, a table, a navigation id), update `editions.yaml` in the same pull
  request and run [`check_editions.py`](check_editions.py).

The tests that hold the boundary:

| Component | Tests |
|---|---|
| Core Gateway | `core-gateway/tests/community_source_guard.rs` |
| Control Plane | `control-plane/tests/test_edition_import_guard.py`, `test_community_import_probe.py`, `test_edition_table_guard.py`, `test_packaging.py` |
| Admin Console | `admin-console/src/app/__tests__/editionBoundary.test.ts`, the ESLint rule `community/no-enterprise-imports`, `npm run scan:bundle` |

## Critical files in the Core Gateway

A bug in the Core Gateway is usually a governance bug: a control that silently does not
apply. Changes are held to a standard that depends on what they touch.

| Class | Paths under `core-gateway/` (examples) | Needed before the change is done |
|---|---|---|
| **Critical** | `src/services/auth.rs`, `src/middleware/tenant.rs`, `src/services/guardrails/`, `src/services/usage.rs`, `src/services/cache/group_cache.rs`, `src/services/cache/usage_state.rs`, `src/services/argument_policy/`, `src/services/agent_approval.rs`, `src/services/run_*.rs`, `src/services/accepted_callers.rs`, `src/services/outbound_policy.rs`, request classification in `src/routes/mcp.rs`, everything in `crates/` (evidence) | A failing test first; a test that attacks or breaks the failure path; the full suite green |
| **High** | Concurrency and accounting (background writer, retry, stream handlers), parsers (SSE, A2A codecs, CEL), cache invalidation | Property, fuzz, concurrency or real-datastore evidence, as fits |
| **Standard** | Isolated features | The gates and targeted tests |
| **Low** | Documentation, formatting, tooling | The fast gates |

Two more rules for the Core Gateway:

- **Safe Rust.** No `unsafe` in production code.
- **Limits are admitted, never read and then decided.** A usage limit (quota, budget, run or
  session cap, rate, in-flight slot) is part of the request's one atomic admission
  (`src/services/limits.rs`): reserved for the worst case before the call and settled to the
  actual amount after it. Never compare a counter you have just read, never charge a limit
  only after the response, never fall back to a counter held in one process. Redis is
  required. `tests/limits_guard.rs` and `tests/fail_closed_guard.rs` hold these rules.
  A test with an in-memory stand-in is not evidence that a limit holds across instances:
  that needs a test against a real Redis.

## Gates

Run the gates of every component you touched. All of them must pass before a pull request
is merged; CI runs the same commands.

### Core Gateway (`core-gateway/`)

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo deny --locked check
scripts/lint-ratchet.sh
cargo bench --no-run --locked
cargo nextest run --locked --workspace --lib --tests --features db-tests
```

- The last command needs PostgreSQL and Redis. Use a throwaway PostgreSQL server only, never
  a database you keep. Start it with `-c max_locks_per_transaction=512` and prepare it once
  with `BRUTOR_TEST_DB_IS_DISPOSABLE=1 tests/schema/prepare-test-template.sh`.
- `scripts/lint-ratchet.sh` counts `#[allow(...)]` per lint and fails when a count rises or a
  new lint is suppressed. Do not add a suppression without a stated reason and the narrowest
  scope. Run `scripts/lint-ratchet.sh --update` only after removing suppressions.
- The toolchain is pinned in `rust-toolchain.toml`, and the `rust:` image tag in the
  `Dockerfile` must match it. Change either on purpose, in its own pull request.
- A test that hangs is a defect. Do not raise the time limit in `.config/nextest.toml`.
- Tests named `tests/*_guard.rs` scan the source for a kind of bug. Keep them passing and
  extend them; do not add exceptions.

### Control Plane (`control-plane/`)

```bash
pip install -e ".[dev]"
BRUTOR_TEST_EDITION=community pytest tests/
BRUTOR_TEST_EDITION=community pytest --cov=app tests/     # with the coverage floor
```

- The suite needs no network and no running services. Tests that need PostgreSQL run only
  when you point them at a throwaway server (`BRUTOR_PG_TESTS=1` and `BRUTOR_PG_TEST_URL`);
  each creates and drops its own database there.
- The gates are tests: the coverage floor in `pyproject.toml`, the recorded OpenAPI
  document, the recorded principal matrix and install seed, the edition boundary and the
  packaging check. A recording changes only on purpose; each test says how to re-record it.
- A new field of an API response goes into both the model's `to_dict()` and the Pydantic
  response model. Response models drop fields they do not declare.

### Admin Console (`admin-console/`)

```bash
npm install
npm run type-check
npm run lint
npm run test:run
npm run build
npm run scan:bundle
```

- Node: the version in `.nvmrc`.
- `npm run lint` must report zero errors. Warnings are capped by `--max-warnings` in
  `package.json`, pinned at the measured count: one new warning fails the gate. When you
  clear warnings, lower the cap and delete the rule's downgrade line at the bottom of
  `eslint.config.js`. Never raise the cap. `npm run lint:report` groups the violations by
  rule.
- Values from `JSON.parse`, a caught error or a `postMessage` payload are `unknown`, not
  `any`. Read them through `src/lib/narrow.ts` (`errorMessage`, `getString`, `getNumber`,
  `getRecord`). `catch (e: any)` is not allowed.
- `npm run scan:bundle` checks that the build contains no Enterprise route or navigation id.

### Skill Runner (`skill-runner/`)

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo audit
```

### The images and the package (`package/`, `deploy/compose/`)

`package/docker-bake.hcl` is the one place the image names are written. A new image, or a
change to how one is built, goes there; every workflow builds through it.

If you change a Dockerfile, the Compose file or the start scripts, start the package from
nothing, built from your clone, and check that every service becomes healthy:

```bash
cd deploy/compose
docker compose -f docker-compose.yml -f docker-compose.build.yml down -v
COMPOSE_FILE=docker-compose.yml:docker-compose.build.yml ./docker-start.sh
```

The workflow `.github/workflows/compose.yml` does the same on every pull request.

### Every CI job, on your machine (`scripts/ci-local.sh`)

`scripts/ci-local.sh` runs the jobs of `.github/workflows/` on your machine, so that you see
the result of CI before you push. It reads the jobs from the workflow files (every matrix
expanded into its cells) and needs Docker, [`act`](https://github.com/nektos/act)
(`brew install act`), git and Python 3. It installs its one dependency, PyYAML, by hash
(`scripts/ci-local-constraints.hashes.txt`) into an environment of its own.

```bash
scripts/ci-local.sh --list                        # every job and cell, and how it runs here
scripts/ci-local.sh                               # every job a pull request to main runs
scripts/ci-local.sh sdk-python                    # one workflow
scripts/ci-local.sh sdk-python/lint repository    # a job and a workflow
scripts/ci-local.sh 'sdk-dotnet/test[macos-15]'   # one matrix cell
scripts/ci-local.sh --event push --ref refs/tags/v1.2.3 release   # another event
scripts/ci-local.sh --fresh                       # run every cell, reusing no recorded PASS
```

Each job, or each cell of a matrix, runs one of five ways (the `CLASS` column of `--list`):

| Class | How it runs |
|---|---|
| `act` | A Linux job, in `act` with the runner image `scripts/ci_local.py` pins by digest (`RUNNER_IMAGE`), on the machine's own architecture. On an arm64 machine an `ubuntu-24.04` job runs on arm64: what it builds is the same, and the job sets up its own toolchain, as on GitHub. |
| `emulated-amd64` | A Linux x86-64 job whose steps fetch or test x86-64 binaries (a `linux_x64` download, a `runner.arch == 'X64'` condition): `act` runs it with `--container-architecture linux/amd64`, emulated and several times slower. `--amd64` runs every x86-64 job this way. A run that has such a job probes what emulates (Docker Desktop's Rosetta, or QEMU) and names it in the summary; `--list` reports Docker Desktop's Rosetta setting. Some x86-64 binaries crash under emulation (Go's `fatal error: lfstack.push`, seen under Rosetta too; the .NET runtime's `PAL_SEHException` under Rosetta); the summary says so, and such a cell is checked on GitHub's x86-64 runner only. |
| `native-macos` | A job on a macOS arm64 runner: its steps run directly on your Mac, in a copy of the tree of their own, with the job's environment; `HOME`, the tool cache and the temporary directory are under the state directory. As on a GitHub-hosted macOS runner, `rustup` and its proxies (`cargo`, `rustc`, ...) are on the `PATH` with `CARGO_HOME` and `RUSTUP_HOME` set: they are your Mac's `rustup` (Homebrew's, or `~/.cargo/bin/rustup`), and the toolchains a job installs go to the tool cache, not to `~/.rustup`. As there, the job has a default keychain, unlocked: a throwaway keychain in the job's `HOME`, made the default and the search list of that `HOME` only, so your own default keychain and search list are never read or changed. `actions/checkout`, `setup-dotnet`, `setup-node`, `setup-python` (a Python of that version must be installed), `rust-toolchain`, `upload-artifact` and `download-artifact` have native stand-ins; a step that uses any other action is skipped and named. |
| `gh-token` | A job that reads private repositories of the organisation with a secret `--gh-token` stands in for (`BRUTOR_LICENSE_TOKEN`): it runs, as `act`, `emulated-amd64` or `native-macos`, only with `--gh-token`. |
| `not-local` | Not run, with the reason: a Windows or Intel macOS runner, a job that needs a secret only GitHub holds, a job whose every working step needs GitHub, or a job that needs the runner's own kernel (it sets AppArmor's restriction of user namespaces, and Docker's Linux kernel here has no AppArmor: probed once). |

A step that needs what only GitHub has is skipped, by name, and every other step of its job
runs: the GitHub OIDC token (attestations, keyless signing, federated cloud logins, trusted
publishing), a push to a registry or a release, the GitHub API (it runs with `--gh-token`), and
the workflow runs of this commit (`gh api .../actions/runs`, `gh run list`), which exist only on
GitHub whatever the token, and what administers the runner's own machine (its swap, the SDKs a
job deletes from its disk: here `/opt/hostedtoolcache` is `act`'s tool cache, which every job
shares). In a job that installs Playwright's Chromium, a step that only lifts AppArmor's
restriction of user namespaces, so that Chrome can use its sandbox on a GitHub-hosted Ubuntu
24.04 runner (`user-portal`'s Lighthouse budgets), is skipped too and the job runs: the job
container runs as root, where the job starts Chrome with `--no-sandbox`. A buildx cache in GitHub's cache service (`type=gha`) is left out of a build: it needs
that service's token, and only makes the build faster. A step that reads the output of a skipped step is skipped with it, and
a `dorny/paths-filter` step whose outputs only skipped steps read is not work of its own (so
`ci-gate`, which waits for this commit's runs, is `not-local`). The pull request of a run is made
up and GitHub does not know it: `dorny/paths-filter` runs with `token: ''`, and reads the
changed files from git (the pull request's base to `HEAD`), not from the API.

- **The event.** `--event pull_request` (the default) gives the jobs a pull request from your
  branch to `main`, so `if:` conditions and branch filters behave as on a pull request. Every
  workflow the event triggers runs; `--paths` also applies the workflows' `paths:` filters to
  the files changed since the base (`--base`, default `origin/main`).
- **The tree.** The jobs run on a clone of your repository at `HEAD` with your uncommitted
  changes on top, staged or not, and your untracked files (git-ignored files left out), so a
  job sees the tree as it is now. The changes are read as one git tree through an index of the
  run's own (your index, your staged changes and your working tree are left as they are; never
  a stash), and in the clone they are uncommitted and unstaged. Its
  branches are the ones a `fetch-depth: 0` checkout has on GitHub: the repository's, as your
  clone last fetched them (`origin/*`), and this one; a local branch you never pushed is not in
  a job's history (`gitleaks git`, `git log --all` read only what GitHub would). Each cell
  works in a copy of its own (a copy-on-write clone on APFS), which `act` copies into the job
  container. A job that hands the Docker daemon paths of its tree (a step, or a script a step
  runs, that bind-mounts with `docker run -v` or starts Compose; `--list` names it) gets its
  copy bound at the same path instead, and a temporary directory (`TMPDIR`, `RUNNER_TEMP` and
  `${{ runner.temp }}`) that is a Docker volume mounted at its own path on the Docker host, so
  that such a path means the same files to the daemon (a volume, not a folder of the Mac, whose
  shared file system cannot hold a file that is open but deleted, as a temporary file is). A
  script counts by what it runs too: a script that runs a Python program whose `docker run`
  mounts a directory (`scripts/tls-test-fixture.sh`) binds its job, and so does a pytest run
  whose named files or directories hold a test that does (`pytest -q deploy/tests`, whose
  Compose test mounts a file of its `tmp_path`). `--bind` and `--no-bind` choose for every job. The copies are removed when the cell ends (`--keep-tree` keeps them).
- **Order.** Jobs run in the order their `needs:` give; the results and outputs of the jobs a
  job needs are passed to it, and the artifacts they upload can be downloaded (one artifact
  service serves the run). Selecting a job also runs the jobs it needs (`--no-needs` does not).
  A job a called workflow (`uses: ./.github/workflows/...`) holds runs under its caller.
  A matrix written as an expression is expanded when its needs have run. Every cell of a
  matrix runs even when another fails (`fail-fast` does not stop the others here).
- **At once.** `--parallel` jobs (default: Docker's memory / 4 GB), of which at most
  `--heavy-parallel` Rust builds, image builds and Compose runs (default: Docker's memory /
  16 GB). Each job container has a GitHub-hosted runner's 4 CPUs, 16 GB and /dev/shm of half of that
  (`--cpus 4 --memory 16g --shm-size 8g`), so that a build sizes its parallelism as on the
  runner, and a browser does not crash in Docker's 64 MB /dev/shm. A job of an x86-64 runner
  that runs on arm64 here links its Rust with rustc's own LLD
  (`scripts/ci_local_link_lld.sh` as `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER`), as
  rustc does by default on x86-64 Linux; arm64 Linux's default, GNU ld, takes about three
  times the memory per link, and the Enterprise suite's links went past the 16 GB. Two jobs that publish the same host port (a service's, or a step's: `docker run -p`,
  a fixture's `--port`) never run together, nor two jobs that start a Compose stack (the
  packages' stacks share one project name, network and ports). A job starts a Compose stack
  when a step, or a script a step runs, runs `docker compose ... up` (`run`, `start`,
  `create`) or a package's start script by its name (a script of `deploy/compose/` that
  starts Compose itself, `docker-start.sh` of each edition), wherever it runs it from: a
  copy of the package after a `cd` counts (`deploy/e2e/cli-e2e.sh`). A job that starts a
  Compose stack also holds every host port the packages' Compose files (`deploy/compose/`,
  each edition, each override) publish, so it never starts while a job's service holds one
  (the stack's database and Core Gateway's test Postgres both publish 5432). No heavy job
  starts with less than `--min-free-gb` (80) free on the disk.
- **Secrets.** None are passed. `GITHUB_TOKEN` is empty, as for a pull request from a fork
  (an invalid placeholder would make `act` and the setup actions fail where an anonymous
  request works). `--gh-token` gives the jobs that read the GitHub API the token of
  `gh auth token`, from the environment, never printed; a step that writes to GitHub never runs.
  The same flag stands in for `BRUTOR_LICENSE_TOKEN`, as the workflows use it, in two ways
  only: an `actions/checkout` of another repository that reads it as its `token` (run with
  `persist-credentials: false`, so the token is not written into the clone), and a Linux step
  that reads it from its `env:` (a git credential in the job container's own `~/.gitconfig`, a
  Docker build secret), which lives in the throwaway job container only. A step that writes
  it into its script or an action input, or a macOS job's step (its `~/.gitconfig` is on the
  Mac), leaves its job `not-local`; a step that pushes to a registry or GitHub is skipped as
  always. The token reaches `act` through its environment, never a command line, a file or
  the event; every log line and the summary are masked. After each job, and at the end of the
  run, any file on the Mac that holds the token (the job's tree, its temporary directory, the
  run's artifacts) is deleted and fails the job.
- **Logs.** Each cell's log is `.scratch/ci-local/<run>/<workflow>/<job>.log`; the run ends with
  one table of every cell (`PASS`, `REUSED`, `FAIL`, `SKIPPED`, `NOT-LOCAL`) in `summary.txt` and
  `summary.json` beside them, and exits 1 when any cell failed.
- **Going on after an outage or Ctrl-C.** A cell that passes is recorded, at once, under
  `.scratch/ci-local/results/<fingerprint>.json`. Its fingerprint is the sha256 of everything
  that decides its outcome: the tree as the run sees it (tracked files and untracked ones, not
  git-ignored ones), `HEAD`, the base, the branches a job's clone carries, the event and its
  ref; the cell itself (workflow, job, matrix values, class, runner, how its tree reaches it,
  its skipped and stood-in steps, its inputs) and the results and outputs of the jobs it needs;
  `--amd64`, `--bind`/`--no-bind`, whether `--gh-token` is given (never its value) and
  `--no-needs`; ci-local's own files (`scripts/ci_local*.py`, `ci_local_link_lld.sh`,
  `ci-local.sh`, the constraints); the runner image, `act --version` and the Docker engine;
  the `ACT_*`, `DOCKER_*`, `BUILDX_*`, `COMPOSE_*` and `CI_LOCAL_*` environment; for an
  `emulated-amd64` cell the emulator, and for a `native-macos` cell this Mac's tools (macOS,
  Xcode and clang, git, bash, rustup, each Python `setup-python` can pick). `--parallel`,
  `--heavy-parallel`, `--paths`, `--keep-tree` and `--min-free-gb` are not in it: they
  choose which cells run and when, not whether one passes. Nor is what a job fetches from the
  network while it runs, as on GitHub. The next run reuses a recorded `PASS` of an equal
  fingerprint and runs every other cell (one that failed, one that never ran, one whose
  fingerprint differs), in the order `needs:` gives: a reused cell hands the cells that need
  it its outputs and the artifacts it uploaded (copied from its run's folder; when they are
  gone, it runs again). Each is named, with the run it passed in:
  `REUSED    core-gateway/clippy (PASS in 20261204-070200)`, and the summary counts them
  apart (`reused N`). `--fresh` reuses nothing. A pass that ends after Ctrl-C is not kept, nor
  any pass of a run in which the `--gh-token` value was found on the disk. A record is written
  to a temporary file beside it and renamed into place, so two runs at once never leave half of
  one. A run's start removes the records unused for 14 days, then the least recently used
  beyond 5,000, and the temporary files a killed writer left: only those files, by their
  names. A failed cell whose log shows a name that did not resolve (`lookup <nil>: no such
  host`, `NameResolutionError`, `Temporary failure in name resolution`, `Could not resolve
  host`, ...) is marked `FAIL (network?)`, and the summary says: "these look like an outage:
  once the network is back, rerun the same command; the passes are kept". It is only a label:
  the cell failed, and nothing is retried. A run that did not pass ends with the command that
  goes on from there. A `--state-dir` inside the repository must be git-ignored, as the default
  is: else its logs are part of the tree, and no pass can be reused (the run warns).
- **Clean-up and caches.** A job reaches the Docker daemon only through a socket of its own
  (`scripts/ci_local_docker_proxy.py`, at `/var/run/docker.sock` in its container, or
  `DOCKER_HOST` for a macOS job), which labels every container, network and volume the job
  creates, by a step's `docker run`, Compose, a buildx builder or a test; a host port a create
  leaves to Docker (`-p 127.0.0.1::5050`) it chooses itself, in the Docker host's network, where
  the job runs (Docker Desktop's own choice is reachable from the Mac, not from there). When the job ends,
  pass or fail, they are removed, with the named volumes its containers made; act's own
  objects too, and the Compose projects a job started, when the run ends.
- **The run's own objects, and an interrupted run.** Every container, network and volume of
  a run carries its id (six hexadecimal digits, printed on the run's first line): ci-local's
  own by the label `brutor.ci-local.run=<id>` and the name `cilocal-<id>-...`, act's job
  containers and service containers by that label too, act's networks and volumes by the
  name `act-cilocal-<id>-...`. Ctrl-C, SIGTERM or SIGHUP starts no further cell and gives
  the running jobs 30 seconds to end, then stops them (Ctrl-C again stops them at once);
  whatever ends the run, it then removes everything that carries its id, says what, names
  anything still left (`LEFT on the Docker daemon by this run: ...`, which the next run
  removes), keeps the passes so far and exits 1. The `docker` commands of that clean-up run in
  a session of their own, so a further Ctrl-C reaches ci-local and never cuts one short, and a
  line the terminal can no longer take (it was closed) does not stop it. While its process lives, a run holds
  a lock on `~/.cache/brutor-ci-local/runs/<id>.lock` (one folder for every checkout, as
  they share one Docker daemon; `CI_LOCAL_RUNS_DIR` moves it), which the system releases
  when the process ends, even when it is killed outright. At its start a run removes what
  each earlier run that is over left, and says so; it leaves what a run that is still running
  holds, and names it; and it leaves what a run with no lock file left (a run of a ci-local
  from before the lock), because nothing says whether that run still runs: when it does not,
  `scripts/ci-local.sh --remove-run <id>` removes it (refused while that run holds its lock).
  Nothing else is ever touched: an object that carries neither the label nor the name is
  never removed. A macOS job's Docker socket ends with the ci-local that started it.
  A cell that needs a host port a container holds that no running job of the run owns
  (another program's, or one left over) does not wait: it fails at once and names the
  container. What
  is kept between runs: the runner image, `act`'s tool cache volume (`act-toolcache`), and,
  under `.scratch/ci-local/`, the fetched actions, the action cache, the macOS tool cache, the
  recorded passes (`results/`) and the virtual environment. Delete `.scratch/ci-local/` to
  start from nothing.
- **Names under `.localhost`.** A GitHub-hosted runner's resolver (systemd-resolved) answers
  every name under `.localhost` with the loopback address (a special-use name reserved for loopback); a container's does not.
  The run starts a resolver of its own (`scripts/ci_local_dns.py`, on a loopback address of
  the Docker host's network) that answers them so and asks the Docker host's resolver for every
  other name, and each Linux job container uses it (`--dns`). A job container also has an init
  (`--init`), as a runner has one, which reaps the processes a test kills.
- **Service containers.** `act` leaves `job.services.<id>.id` empty: a job that reads it gets a
  first step that finds each service's container (by its service name on the job's network),
  and the expressions read that.
- **Where it differs from GitHub.** A Linux x86-64 job classed `act` runs on arm64 on an arm64
  machine. A job's `concurrency`, `environment` protection and `fail-fast` are GitHub's and do
  not apply; `vars.*` are empty; a sparse checkout gets the whole tree. A macOS job's
  `setup-python` uses an installed Python of that version, in an environment of its own.
- **The runner image** is catthehacker's `act-24.04` image, a dated tag pinned by its digest
  (both architectures under one index): Ubuntu 24.04 with what the actions of a GitHub-hosted
  runner expect (Node, git, the Docker CLI, Python), not the multi-gigabyte full runner image. A GitHub-hosted runner also has rustup, which the image lacks: a job that runs `rustup`,
  `cargo` or `rustc` gets a first step that installs it in its job container (a pinned
  `rustup-init`, `RUSTUP_VERSION` in `scripts/ci_local.py`, checked against its sha256).
  `act` keeps the tool cache (`/opt/hostedtoolcache`) in one volume for every job, so what a job
  installs into the Python `setup-python` put there would stay for the others; after each
  `setup-python` step a job gets a Python environment of its own, made from that interpreter
  with nothing installed but pip, as a new runner's Python has.
  To move to a newer one, change `RUNNER_IMAGE` in `scripts/ci_local.py` to a dated tag at
  least two weeks old and its index digest (`docker buildx imagetools inspect <tag>`).

## Flaky tests

A test is flaky when it fails on a commit and passes when the same commit runs again. A red
build must always mean something, so a flaky test is a defect, in the test or in the code it
tests, and it is fixed like one.

- **Nothing is quarantined.** A flaky test is not skipped, ignored, marked as expected to fail,
  retried until it passes (nextest runs CI with `retries = 0`), or given a longer sleep or time
  limit. Each of those hides the defect and the next one like it.
- **The budget: fixed within 7 days** of the first failure that shows it. Whoever sees one
  opens an issue that names the test and links the failed run, and the owner of the component
  is told the same day. A fix that is not ready within the budget is still owed; the weekly
  report shows it as over budget.
- **The weekly report.** `python3 scripts/flaky_tests.py` reads `main`'s CI history (the last
  30 days, read only, with the `gh` command line) and lists every test that failed and then
  passed on the same commit, with the failed runs, its age and whether it is over budget. It
  exits 1 when it lists one, so the weekly CI job that runs it fails and notifies the owner.
  `--branch`, `--days`, `--budget-days`, `--json` and `--markdown` change what it reads and
  writes; `--self-test` checks its parsing.
- **How to fix one.** Find what the test assumes about time: a wall-clock bound on how long
  something takes, an expiry a little in the future, a fixed sleep before a check, an order two
  tasks happen to run in. Replace it with a controlled clock (an injected one, a database time
  set well in the past or the future, a Redis expiry set by the test) or with explicit
  synchronisation (wait for the event itself, not for time to pass). Never with a longer
  sleep, a longer time limit or a retry.
- **Evidence.** Show the test failing under induced load before the fix (for example a second
  test run in parallel, or more test threads than the machine has cores) and passing at least
  50 runs under the same load after it. Put both in the pull request.

## How a pull request gets in

This repository is published from the maintainers' repository, which holds the Enterprise
Edition beside the Community code. Every file here comes from there, so a pull request is not
merged here: the next publication would overwrite it. Instead:

1. **You open the pull request here.** The label `contribution` and a comment that explains
   these steps are added to it. The workflow `Contribution` checks the DCO sign-off of every
   commit and the paths the import takes (below); `Repository` and the workflow of each
   component you touched run their checks. Fix what fails by pushing to your branch.
2. **A maintainer reviews it here and imports it.** The import brings your commits into the
   maintainers' repository as they are: each keeps you as its author, with its date and its
   message, and gets one line more, `Public-PR: brutor-ai/brutor-agent-control#N`, the link
   back to your pull request. The full test suite of both editions runs there, and the review
   there is the review of record. If the import is refused, the maintainer says why in your pull
   request.
3. **The next sync carries it out.** The maintainers publish their repository to `main` here
   through a sync pull request, whose description names every pull request it carries
   (`Closes #N`). When it merges, your pull request is closed with the label `merged-upstream`
   and a comment that names the sync. A pull request stays open until a sync carries it: a sync
   that changes a file your pull request changes lists it, so that nothing is passed over.

The import refuses:

- a commit without a `Signed-off-by:` line that names its author, and a merge commit: keep the
  pull request a series of commits on top of `main` (`git rebase main`);
- a commit message with a line `Public-PR:`: the import adds that line itself;
- a new top-level path, a path into an `enterprise` directory or into a path that is not
  published, a symbolic link or a submodule, an env file;
- a change that conflicts with a change the maintainers made to the same lines since `main` was
  last published. A change to other lines of the same file is merged.

Some files are written by a tool, never by hand: the recorded API documents, the generated API
types, the recorded test fixtures, the third-party licence lists, the `.env.example` files and
the root `package.json` and `package-lock.json`.
[`.github/contribution.json`](.github/contribution.json) lists them, each with the command that
writes it. If your change needs one written again, run its command and keep the result in the
pull request, so that the checks pass here; the workflow notes it. The maintainers import the
change without that file and write it again on their side with the same command (the import
names each such file in the commit's message), so a hand edit of a generated file never gets in.

You can run the same check as the workflow on your branch:

```bash
python3 .github/scripts/contribution.py check --base origin/main --head HEAD
```

## Pull requests

- Describe what changes and why, and how you tested it.
- Fill in the checklist of the pull request template.
- A maintainer reviews the change. Changes to the Critical files above get a closer review
  and may take longer.
