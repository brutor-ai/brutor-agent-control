# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash

# The preflight of docker-start.sh, its wait for the stack and the summary it
# ends with: the same file in both packages (scripts/preflight.sh). Sourced,
# never run.
#
# preflight_run checks what this machine gives Docker against what the
# package needs and prints ONE list: each blocker (the start stops before
# anything is started) and each warning (the start goes on), with what to do.
#
#   Docker        installed, running; Docker Engine 23.0.0 or later; the
#                 Compose v2 plugin (`docker compose`) 2.24.0 or later.
#   Resources     the CPUs and the memory Docker has, against the limits of
#                 the package's services (read from `docker compose config`);
#                 the free disk Docker writes to.
#   Ports         each port the package publishes, free on this machine.
#   Skill sandbox the skill runner's own sandbox self-test, run once in a
#                 throwaway container with the options Compose gives the
#                 service (`docker compose run skill-runner`), read from its
#                 /health: 200 is ok (a file-system layer the runner does
#                 without, Landlock or its private root, is an info line with
#                 the runner's reason); 503 is a warning with the runner's own
#                 cause, which names what to do: everything starts, and Agent
#                 Skill scripts are refused until it is fixed.
#
# Where the minimum versions come from (Docker's own release notes):
#   Engine 23.0.0: "Add support for DefaultErrnoRet in seccomp profiles" and
#     "Refactor seccomp types to reuse runtime-spec, and add support for
#     ErrnoRet" (https://docs.docker.com/engine/release-notes/23.0/). The
#     skill runner's seccomp profile (skill-runner-seccomp.json) answers
#     clone3 with ENOSYS (errnoRet 38) so that glibc falls back to clone; an
#     older engine ignores errnoRet and every thread start in the runner fails.
#   Compose 2.24.0: "add support for start_interval" (docker/compose#10939,
#     first released in 2.24.0): every health check of the package probes
#     every second until its first success, so a service that waits for
#     another starts a second after it is ready, not up to an `interval`
#     later (an engine older than 25.0 ignores it and probes at `interval`:
#     slower, never wrong). Older: "add support of environment secret during
#     build step" (2.7.0, docker/compose#9615), which the build files use;
#     the package's own other features are older still: secrets from an environment variable and
#     deploy.resources.limits.pids (2.6.1, #9553 and #9552), build secrets
#     (2.5.0, #9386), `config --images` (2.2.0, #8955), `up --wait` (2.1.1,
#     #8777), the service `runtime` (2.1.0, #8783)
#     (https://github.com/docker/compose/releases).
#
# The caller sets, before preflight_run:
#   PREFLIGHT_COMPOSE      array: the flags of every `docker compose` call
#                          (files, profiles); empty for the plain package
#   PREFLIGHT_DISK_GB_MIN  free GB below which nothing starts (the images)
#   PREFLIGHT_DISK_GB_WANT free GB below which it warns (images, data, media)

PREFLIGHT_ENGINE_MIN=23.0.0
PREFLIGHT_COMPOSE_MIN=2.24.0
# How long the throwaway skill runner may take to answer its /health.
PREFLIGHT_SANDBOX_SECONDS=120

PREFLIGHT_BLOCKERS=()
PREFLIGHT_WARNINGS=()
PREFLIGHT_PASSED=()
PREFLIGHT_INFO=()

preflight_blocker() { PREFLIGHT_BLOCKERS+=("$1"); }
preflight_warning() { PREFLIGHT_WARNINGS+=("$1"); }
preflight_ok() { PREFLIGHT_PASSED+=("$1"); }
preflight_info() { PREFLIGHT_INFO+=("$1"); }

pf_compose() { docker compose ${PREFLIGHT_COMPOSE[@]+"${PREFLIGHT_COMPOSE[@]}"} "$@"; }

# The `docker compose ...` a person types to reach everything this start
# started: its files (those of COMPOSE_FILE too, which a new terminal does not
# have) and its profiles. Compose stops only what it is told about.
pf_typed_compose() {
  local flags="${PREFLIGHT_COMPOSE[*]-}"
  case " $flags " in
    *" -f "*) ;;
    *) [ -z "${COMPOSE_FILE:-}" ] || flags="-f ${COMPOSE_FILE//:/ -f }${flags:+ $flags}" ;;
  esac
  if [ "${WITH_SPIRE:-0}" = 1 ]; then
    case " $flags " in
      *" --profile spire "*) ;;
      *) flags="${flags:+$flags }--profile spire" ;;
    esac
  fi
  echo "docker compose${flags:+ $flags}"
}

# version_at_least <have> <need>: dotted numbers, compared part by part
# (a suffix such as -desktop.1 or -ce is ignored).
version_at_least() {
  awk -v have="$1" -v need="$2" 'BEGIN {
    sub(/^v/, "", have); sub(/^v/, "", need)
    split(have, h, "."); split(need, n, ".")
    for (i = 1; i <= 3; i++) {
      a = h[i] + 0; b = n[i] + 0
      if (a > b) exit 0
      if (a < b) exit 1
    }
    exit 0
  }'
}

# GiB with one decimal, from bytes.
pf_gib() { awk -v b="$1" 'BEGIN { printf "%.1f", b / 1073741824 }'; }

# --- Docker ------------------------------------------------------------------

# Returns 1 when Docker cannot be asked anything (the rest is not checked).
preflight_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    preflight_blocker "Docker is not installed. Install Docker Desktop (macOS, Windows) or Docker Engine with the Compose plugin (Linux): https://docs.docker.com/get-docker/"
    return 1
  fi
  if ! docker info >/dev/null 2>&1; then
    preflight_blocker "Docker is installed but not running. Start Docker Desktop (or the docker service) and run this again."
    return 1
  fi
  local engine compose
  engine=$(docker version --format '{{.Server.Version}}' 2>/dev/null || true)
  if [ -z "$engine" ]; then
    preflight_blocker "Docker Engine did not say its version (docker version). Update Docker Desktop or Docker Engine to ${PREFLIGHT_ENGINE_MIN} or later."
  elif version_at_least "$engine" "$PREFLIGHT_ENGINE_MIN"; then
    preflight_ok "Docker Engine $engine (${PREFLIGHT_ENGINE_MIN} or later)"
  else
    preflight_blocker "Docker Engine $engine is older than ${PREFLIGHT_ENGINE_MIN}, the first that honours the skill runner's seccomp profile. Update Docker Desktop or Docker Engine."
  fi
  compose=$(docker compose version 2>/dev/null | sed -n 's/.*[Vv]ersion v\{0,1\}\([0-9][0-9.]*\).*/\1/p' | head -n 1 || true)
  if [ -z "$compose" ]; then
    preflight_blocker "Docker Compose v2 (the 'docker compose' command) is missing. Docker Desktop has it; on Linux install the docker-compose-plugin package: https://docs.docker.com/compose/install/"
    return 1
  elif version_at_least "$compose" "$PREFLIGHT_COMPOSE_MIN"; then
    preflight_ok "Docker Compose $compose (${PREFLIGHT_COMPOSE_MIN} or later)"
  else
    preflight_blocker "Docker Compose $compose is older than ${PREFLIGHT_COMPOSE_MIN}. Update Docker Desktop, or the docker-compose-plugin package on Linux."
    return 1
  fi
  return 0
}

# --- Resources ---------------------------------------------------------------

# The services' limits, from `docker compose config`: prints
# "<largest cpus> <sum of memory bytes> <largest memory bytes>".
preflight_needs() {
  { pf_compose config 2>/dev/null || true; } | awk '
    /^  [A-Za-z0-9_.-]+:$/ { inlimits = 0 }
    /^        limits:$/ { inlimits = 1; next }
    inlimits && /^          cpus:/ {
      v = $2; gsub(/"/, "", v); v += 0; if (v > maxcpu) maxcpu = v; next
    }
    inlimits && /^          memory:/ {
      v = $2; gsub(/"/, "", v); v += 0; sum += v; if (v > maxmem) maxmem = v; next
    }
    inlimits && !/^           / { inlimits = 0 }
    END { printf "%s %.0f %.0f\n", maxcpu + 0, sum + 0, maxmem + 0 }'
}

preflight_resources() {
  local cpus mem needs need_cpu need_mem max_mem
  echo "  checking the CPUs and memory Docker has..."
  cpus=$(docker info --format '{{.NCPU}}' 2>/dev/null || echo 0)
  mem=$(docker info --format '{{.MemTotal}}' 2>/dev/null || echo 0)
  needs=$(preflight_needs)
  need_cpu=${needs%% *}
  need_mem=$(echo "$needs" | awk '{print $2}')
  max_mem=$(echo "$needs" | awk '{print $3}')
  if awk -v have="$cpus" -v need="$need_cpu" 'BEGIN { exit !(have + 0 >= need + 0) }'; then
    preflight_ok "CPUs: Docker has $cpus (a service is limited to $need_cpu at most)"
  else
    preflight_blocker "CPUs: Docker has $cpus, and a service of the package is limited to $need_cpu: Docker refuses to start it. Give Docker more CPUs (Docker Desktop: Settings > Resources)."
  fi
  if awk -v have="$mem" -v need="$max_mem" 'BEGIN { exit !(have + 0 >= need + 0) }'; then
    if awk -v have="$mem" -v need="$need_mem" 'BEGIN { exit !(have + 0 >= need + 0) }'; then
      preflight_ok "Memory: Docker has $(pf_gib "$mem") GiB (the services' limits add up to $(pf_gib "$need_mem") GiB)"
    else
      preflight_warning "Memory: Docker has $(pf_gib "$mem") GiB and the services' limits add up to $(pf_gib "$need_mem") GiB: under load a service can be stopped for want of memory. Give Docker more memory (Docker Desktop: Settings > Resources)."
    fi
  else
    preflight_blocker "Memory: Docker has $(pf_gib "$mem") GiB, less than one service's limit ($(pf_gib "$max_mem") GiB). Give Docker more memory (Docker Desktop: Settings > Resources)."
  fi
}

# The free disk where Docker keeps images and volumes, seen from a container
# (on Docker Desktop that is the virtual machine's disk, not this Mac's or
# PC's). $1: the free KiB, given by the caller (the sandbox check's runner).
preflight_disk() {
  local free_kb=$1 gb
  if [ -z "$free_kb" ]; then
    preflight_warning "Disk: the free space Docker has could not be read. The package needs ${PREFLIGHT_DISK_GB_MIN} GB for its images and should have ${PREFLIGHT_DISK_GB_WANT} GB."
    return
  fi
  gb=$((free_kb / 1048576))
  if [ "$gb" -lt "$PREFLIGHT_DISK_GB_MIN" ]; then
    preflight_blocker "Disk: Docker has ${gb} GB free; the package's images alone take about ${PREFLIGHT_DISK_GB_MIN} GB. Free space, or give Docker a larger disk (Docker Desktop: Settings > Resources)."
  elif [ "$gb" -lt "$PREFLIGHT_DISK_GB_WANT" ]; then
    preflight_warning "Disk: Docker has ${gb} GB free; ${PREFLIGHT_DISK_GB_WANT} GB leaves room for the database, logs and uploaded media (10 GB by default, BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES)."
  else
    preflight_ok "Disk: Docker has ${gb} GB free (${PREFLIGHT_DISK_GB_WANT} GB wanted)"
  fi
}

# --- Ports -------------------------------------------------------------------

# "<host address> <port>" for each port the package publishes.
preflight_published() {
  { pf_compose config 2>/dev/null || true; } | awk '
    /host_ip:/ { ip = $2; gsub(/"/, "", ip) }
    /published:/ { p = $2; gsub(/"/, "", p); print (ip == "" ? "0.0.0.0" : ip), p; ip = "" }'
}

# Whether something listens on port $2 of address $1 (bash's /dev/tcp).
pf_listening() {
  local ip=$1
  case "$ip" in 0.0.0.0 | "" | "::") ip=127.0.0.1 ;; esac
  (exec 3<>"/dev/tcp/$ip/$2") 2>/dev/null
}

preflight_ports() {
  echo "  checking the ports the package publishes..."
  if [ -n "$(pf_compose ps -q 2>/dev/null)" ]; then
    preflight_ok "Ports: this installation is running, and its ports are its own"
    return
  fi
  local ip port busy=0
  while read -r ip port; do
    [ -n "$port" ] || continue
    if pf_listening "$ip" "$port"; then
      busy=1
      preflight_blocker "Port $port ($ip) is in use by another program. Stop it, or move the package's port in .env (BRUTOR_ADMIN_CONSOLE_PORT, BRUTOR_CONTROL_PLANE_PORT, BRUTOR_GATEWAY_PORT, DB_PORT, WITNESS_PORT and the other *_PORT lines)."
    fi
  done < <(preflight_published)
  [ "$busy" -eq 1 ] || preflight_ok "Ports: every port the package publishes is free"
}

# --- The skill sandbox ---------------------------------------------------------

# Run in the runner's container: its /health, as lines. The first line is
# `ready` (200), `unavailable` (503) or `http <code>` (exit 0), nothing while
# it does not listen yet (exit 2). Then `backend <name>`. Then `info <check>:
# <text>` for each layer the runner does without (a verdict `pass (absent:
# ...)`: its reason, and with the private root's, the remedy), and `cause
# <text>` for each reason the self-test fails: once for every check when they
# all fail for one reason, else each reason with the checks it fails. The text
# is the runner's own, remedy included; Python is in the runner's image (its
# scanners).
PREFLIGHT_HEALTH_PY='
import json, sys, urllib.error, urllib.request
try:
    r = urllib.request.urlopen("http://127.0.0.1:8210/health", timeout=5)
    code, body = r.status, r.read()
except urllib.error.HTTPError as e:
    code, body = e.code, e.read()
except Exception:
    sys.exit(2)
try:
    v = json.loads(body)
except ValueError:
    v = {}
sb = (v.get("sandbox") if isinstance(v, dict) else None) or {}
checks = sb.get("checks") or {}
print({200: "ready", 503: "unavailable"}.get(code, "http %d" % code))
print("backend", sb.get("backend", "unknown"))
groups = {}
for check, verdict in sorted(checks.items()):
    verdict = str(verdict)
    if verdict.startswith("pass (absent: ") and verdict.endswith(")"):
        print("info %s: %s" % (check, verdict[len("pass ("):-1]))
    elif not verdict.startswith("pass"):
        groups.setdefault(verdict.replace("fail: ", "", 1), []).append(check)
if len(groups) == 1 and len(checks) > 1 and len(next(iter(groups.values()))) == len(checks):
    print("cause every check failed for one reason: " + next(iter(groups)))
else:
    for why, names in groups.items():
        print("cause " + ", ".join(names) + ": " + why)
'

# Where to read more about a sandbox that does not work: the runner's cause
# names what to do; its log and the docs say the rest.
PREFLIGHT_SANDBOX_MORE="docker compose logs skill-runner, and https://docs.brutor.ai/agent-skills/sandbox/"

# What to do when the throwaway runner could not be started at all ($1: what
# Docker said): there is no answer of the runner's to read.
preflight_sandbox_start_remedy() {
  case "$1" in
    *runsc*)
      echo "The gVisor overlay needs the runsc runtime in Docker (https://gvisor.dev/docs/user_guide/install/); without it, start without docker-compose.gvisor.yml." ;;
    *)
      echo "What Docker said above; more: $PREFLIGHT_SANDBOX_MORE." ;;
  esac
}

# The lines of a /health answer ($1) that start with `$2 `, without it.
pf_health_lines() { echo "$1" | sed -n "s/^$2 //p"; }

# Standard input's lines as one, joined by "; ".
pf_join() { awk 'NR > 1 { printf "; " } { printf "%s", $0 }'; }

# Read the runner's /health in container $1 until it answers (bounded).
# Prints the answer's lines; returns 1 when it never answered.
preflight_read_health() {
  local container=$1 i out
  for ((i = 0; i < PREFLIGHT_SANDBOX_SECONDS; i++)); do
    if out=$(docker exec "$container" python3 -c "$PREFLIGHT_HEALTH_PY" 2>/dev/null) && [ -n "$out" ]; then
      echo "$out"
      return 0
    fi
    [ "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" = "true" ] || return 1
    sleep 1
  done
  return 1
}

# The verdict of a /health answer ($1) as a list entry.
preflight_sandbox_verdict() {
  local answer=$1 state backend line
  state=$(echo "$answer" | sed -n '1p')
  backend=$(pf_health_lines "$answer" backend)
  case "$state" in
    ready)
      preflight_ok "Skill sandbox: every check of the skill runner's self-test passes ($backend backend)"
      while IFS= read -r line; do
        [ -z "$line" ] || preflight_info "Skill sandbox: $line"
      done < <(pf_health_lines "$answer" info) ;;
    unavailable)
      preflight_warning "Skill sandbox: the skill runner's self-test fails on this Docker, so Agent Skill scripts will be refused (sandbox_unavailable); everything else (LLM, MCP, A2A) runs. Cause ($backend backend): $(pf_health_lines "$answer" cause | pf_join)
           More: $PREFLIGHT_SANDBOX_MORE" ;;
    *)
      preflight_warning "Skill sandbox: the skill runner's /health answered ${state#http } instead of 200 or 503, so Agent Skill scripts may be refused. More: $PREFLIGHT_SANDBOX_MORE" ;;
  esac
}

# The run made the runner's network when the stack had none: each network
# that is here now and was not in $1 (`docker network ls -q` before) goes.
preflight_remove_new_networks() {
  local after net
  after=$(docker network ls -q 2>/dev/null | sort || true)
  for net in $(comm -13 <(echo "$1") <(echo "$after")); do
    docker network rm "$net" >/dev/null 2>&1 || true
  done
}

# The skill runner's image, when it is not on this machine yet: pulled here,
# with Docker's own progress on the terminal, because the throwaway container's
# start says nothing while it waits for it. A pull that fails is told there.
# (An image that is built from source is not pulled.)
preflight_pull_runner() {
  local image
  image=$(pf_compose config --images skill-runner 2>/dev/null | head -n 1 || true)
  [ -n "$image" ] || return 0
  ! docker image inspect "$image" >/dev/null 2>&1 || return 0
  echo "  pulling the skill runner's image, the largest one (a few minutes on a slow line)..."
  pf_compose pull --ignore-buildable skill-runner || true
}

# The skill runner's self-test, in a throwaway container with the service's
# options (seccomp profile, read-only root, tmpfs, no capabilities, limits,
# runtime), removed after. Also reads the free disk from inside it. A runner
# of this installation that is running already is asked instead.
preflight_sandbox() {
  local running name answer networks_before free_kb
  running=$(pf_compose ps -q skill-runner 2>/dev/null | head -n 1 || true)
  if [ -n "$running" ]; then
    if answer=$(preflight_read_health "$running"); then
      preflight_sandbox_verdict "$answer"
    else
      preflight_warning "Skill sandbox: the running skill runner did not answer its /health. docker compose logs skill-runner says why."
    fi
    free_kb=$(docker exec "$running" df -Pk / 2>/dev/null | awk 'NR == 2 { print $4 }' || true)
    preflight_disk "$free_kb"
    return
  fi
  name="brutor-sandbox-check-$$"
  networks_before=$(docker network ls -q 2>/dev/null | sort || true)
  echo "  checking the skill sandbox (pulls the skill runner's image the first time)..."
  preflight_pull_runner
  if ! pf_compose run -d --rm --no-deps --name "$name" skill-runner >/dev/null 2>"${TMPDIR:-/tmp}/$name.err"; then
    local why
    why=$(tail -n 3 "${TMPDIR:-/tmp}/$name.err" | tr '\n' ' ')
    rm -f "${TMPDIR:-/tmp}/$name.err"
    preflight_warning "Skill sandbox: the skill runner could not be started to check it ($why). Agent Skill scripts may be refused.
           What to do: $(preflight_sandbox_start_remedy "$why")"
    docker rm -f "$name" >/dev/null 2>&1 || true
    preflight_remove_new_networks "$networks_before"
    preflight_disk ""
    return
  fi
  rm -f "${TMPDIR:-/tmp}/$name.err"
  if answer=$(preflight_read_health "$name"); then
    preflight_sandbox_verdict "$answer"
  else
    preflight_warning "Skill sandbox: the skill runner did not answer within ${PREFLIGHT_SANDBOX_SECONDS} seconds: $(docker logs --tail 3 "$name" 2>&1 | tr '\n' ' ')"
  fi
  free_kb=$(docker exec "$name" df -Pk / 2>/dev/null | awk 'NR == 2 { print $4 }' || true)
  docker rm -f "$name" >/dev/null 2>&1 || true
  preflight_remove_new_networks "$networks_before"
  preflight_disk "$free_kb"
}

# --- The list ------------------------------------------------------------------

# Prints the one list; returns 1 when anything blocks the start.
preflight_report() {
  local item
  echo ""
  echo "Preflight"
  for item in ${PREFLIGHT_PASSED[@]+"${PREFLIGHT_PASSED[@]}"}; do
    echo "  ok       $item"
  done
  for item in ${PREFLIGHT_INFO[@]+"${PREFLIGHT_INFO[@]}"}; do
    echo "  info     $item"
  done
  for item in ${PREFLIGHT_WARNINGS[@]+"${PREFLIGHT_WARNINGS[@]}"}; do
    echo "  WARNING  $item"
  done
  for item in ${PREFLIGHT_BLOCKERS[@]+"${PREFLIGHT_BLOCKERS[@]}"}; do
    echo "  MISSING  $item"
  done
  echo ""
  if [ "${#PREFLIGHT_BLOCKERS[@]}" -gt 0 ]; then
    echo "Nothing was started: fix each MISSING line above and run ${PREFLIGHT_SCRIPT:-./docker-start.sh} again." >&2
    return 1
  fi
  if [ "${#PREFLIGHT_WARNINGS[@]}" -gt 0 ]; then
    echo "Starting despite the warnings above."
  fi
  return 0
}

# Docker, then (when Docker answers) resources, ports and the skill sandbox,
# then the list. Returns 1 on a blocker.
preflight_run() {
  if preflight_docker; then
    preflight_resources
    preflight_ports
    preflight_sandbox
  fi
  preflight_report
}

# --- After the start -----------------------------------------------------------

# The state of service $1's container: healthy, done (a one-shot that ended
# well), running (no health check), starting, failed, or missing.
pf_service_state() {
  local id state
  id=$(pf_compose ps -a -q "$1" 2>/dev/null | head -n 1 || true)
  [ -n "$id" ] || { echo missing; return; }
  state=$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' "$id" 2>/dev/null || true)
  case "$state" in
    "running "*" healthy") echo healthy ;;
    "running "*" unhealthy") echo failed ;;
    "running "*" starting") echo starting ;;
    "running "*) echo running ;;
    "exited 0"*) echo "done" ;;
    "exited "* | "dead "*) echo failed ;;
    *) echo starting ;;
  esac
}

# stack_wait <seconds> <service>...: until each service is healthy, running
# without a health check, or (a one-shot) done; 1 when one failed or the time
# is up, after naming it. The skill runner is never waited for: see
# stack_skill_runner.
stack_wait() {
  local seconds=$1 i service state pending
  shift
  printf 'Waiting for the services'
  for ((i = 0; i < seconds; i++)); do
    pending=""
    for service in "$@"; do
      [ "$service" = "skill-runner" ] && continue
      state=$(pf_service_state "$service")
      case "$state" in
        healthy | running | done) ;;
        failed)
          echo ""
          echo "ERROR: the service '$service' stopped or is unhealthy. What it says:" >&2
          echo "  docker compose ps $service" >&2
          echo "  docker compose logs $service" >&2
          return 1 ;;
        *) pending="$pending $service" ;;
      esac
    done
    if [ -z "$pending" ]; then
      echo " ready."
      return 0
    fi
    printf '.'
    sleep 1
  done
  echo ""
  echo "ERROR: not ready after ${seconds} seconds:${pending}. What they say: docker compose logs${pending}" >&2
  return 1
}

# Whether the running Control Plane serves the skill runner's state
# (GET /v1/admin/agent-skills/runner-status, which the Admin Console's card
# and banner read): the module that answers it is in its image.
pf_console_shows_runner() {
  pf_compose exec -T control-plane python -c 'import importlib.util, sys; sys.exit(0 if importlib.util.find_spec("app.services.skill_runner_status") else 1)' >/dev/null 2>&1
}

# The skill runner's state once the stack is up: ready (with each layer it
# does without, and why), or why Agent Skill scripts are refused, in the
# runner's own words, which name what to do (the rest of the stack runs
# either way).
stack_skill_runner() {
  local id answer state line
  id=$(pf_compose ps -q skill-runner 2>/dev/null | head -n 1 || true)
  if [ -z "$id" ]; then
    echo "Skill runner: not running. Agent Skill scripts fail until it runs: docker compose logs skill-runner"
    return 0
  fi
  if ! answer=$(preflight_read_health "$id"); then
    echo "Skill runner: no answer from its /health. Agent Skill scripts fail until it answers: docker compose logs skill-runner"
    return 0
  fi
  state=$(echo "$answer" | sed -n '1p')
  case "$state" in
    ready)
      echo "Skill runner: ready (Agent Skill scripts run)."
      while IFS= read -r line; do
        [ -z "$line" ] || echo "  $line"
      done < <(pf_health_lines "$answer" info)
      return 0 ;;
    unavailable) ;;
    *)
      echo "Skill runner: its /health answered ${state#http } instead of 200 or 503. Agent Skill scripts may be refused: docker compose logs skill-runner"
      return 0 ;;
  esac
  echo ""
  echo "WARNING: the skill runner's sandbox self-test fails, so Agent Skill scripts are refused"
  echo "(sandbox_unavailable). LLM, MCP and A2A traffic is governed as usual."
  while IFS= read -r line; do
    [ -z "$line" ] || echo "  Cause: $line"
  done < <(pf_health_lines "$answer" cause)
  echo "  More: $PREFLIGHT_SANDBOX_MORE"
  if pf_console_shows_runner; then
    echo "  The Admin Console shows it too: System Operations > Overview, and Agent Skills."
  fi
}

# --- The summary ---------------------------------------------------------------

# The end of a start, the same in both packages: the ready banner, the
# containers (`docker compose ps`), the access points, the edition's own
# sections, the first sign-in, the useful commands, SPIRE's commands when it
# runs, and last the skill runner's state. The caller sets:
#   SUMMARY_TITLE     the product as it is running ("Brutor Agent Control
#                     Community Edition")
#   SUMMARY_ACCESS    array: "<label>|<address>" for each access point
#   SUMMARY_SIGN_IN   array: the accounts, one line each (printed as given)
#   SUMMARY_SECTIONS  the name of a function that prints the edition's own
#                     sections before the first sign-in, or empty
#   SUMMARY_DB_USER, SUMMARY_DB_NAME   the database, for the backup command
stack_summary() {
  local row line rule="======================================================================"
  echo ""
  echo "$rule"
  echo "${SUMMARY_TITLE} is ready!"
  echo "$rule"
  echo ""
  pf_compose ps
  echo ""
  echo "Access Points:"
  for row in ${SUMMARY_ACCESS[@]+"${SUMMARY_ACCESS[@]}"}; do
    printf '  %-19s %s\n' "${row%%|*}:" "${row#*|}"
  done
  echo ""
  if [ -n "${SUMMARY_SECTIONS:-}" ]; then
    "$SUMMARY_SECTIONS"
  fi
  echo "First sign-in:"
  echo "  Each password is the value of the named variable in the .env file in"
  echo "  this folder. It was generated for this installation; there is no stock"
  echo "  password."
  for line in ${SUMMARY_SIGN_IN[@]+"${SUMMARY_SIGN_IN[@]}"}; do
    echo "$line"
  done
  echo ""
  echo "Useful Commands:"
  echo "  View all logs:       docker compose logs -f"
  echo "  Core Gateway logs:   docker compose logs -f core"
  echo "  Control Plane logs:  docker compose logs -f control-plane"
  echo "  Skill runner logs:   docker compose logs -f skill-runner"
  echo "  Stop services:       $(pf_typed_compose) down"
  echo "  Restart:             docker compose restart"
  echo "  Database backup:     docker compose exec -T postgres pg_dump -U ${SUMMARY_DB_USER:-brutor} ${SUMMARY_DB_NAME:-brutor} > backup.sql"
  echo "  Remove everything:   ./docker-cleanup.sh  (asks first; the containers, all data, the networks and the package's images)"
  if declare -F spire_summary >/dev/null; then
    spire_summary
  fi
  echo ""
  stack_skill_runner
}
