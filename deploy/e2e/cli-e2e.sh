#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# The Brutor CLI, end to end, on the Community package with a stub model: no
# provider and no provider key. The package's own start script brings it up,
# as a person does; the CLI is installed from a release's files through the
# installer, which verifies them; then the CLI does the rest, as a platform
# team and its pipeline do:
#
#   1. the package, started by ./docker-start.sh in a folder of its own; the stub
#      model (stub_model.py) on its network, as stub-model:8080;
#   2. the CLI installed by the release's install.sh from BRUTOR_E2E_CLI_RELEASE
#      (signature, checksum, archive; nothing unverified is installed), into
#      a folder of the run, with a HOME of the run (no keychain, no profile of
#      the person running it is read or written);
#   3. `brutor login --password-stdin`; `brutor apply` of the Community sample
#      (cli-stack/stack.yaml: the Brutor Demo System's organisation, its two AI
#      Systems, the stub model, a guardrail and the affordability skill);
#   4. an agent call through the gateway: a key of the AI System (`brutor keys
#      create`), a run (`brutor runs open`), a chat completion answered by the
#      stub with the provider key the apply stored, the run ended (`brutor runs
#      end`);
#   5. `brutor assurance gate` (a GateResult, passed or not: exit 0 or 9);
#   6. `brutor systems documentation` (sealed as evidence), `brutor evidence
#      bundle` of the AI System, `brutor evidence keys`, and `brutor evidence
#      verify --offline` against those keys;
#   7. `brutor skills install` of the stack's skill into the run's Claude Code
#      skills directory, over the gateway;
#   8. `brutor setup --dry-run`: the diff, and nothing written;
#   9. `brutor apply` again: an empty plan; then `brutor apply --prune` of the
#      smaller stack (cli-stack/stack-smaller.yaml): the fraud screener deleted,
#      the rest kept;
#  10. the docs' GitHub Actions recipe (The release gate in GitHub Actions),
#      its "Release gate" and "Evidence bundle" steps as written, with a
#      service account's token in BRUTOR_TOKEN;
#  11. with BRUTOR_E2E_AGENT_SESSION=1, the CLI's live tests (cli/crates/brutor-cli
#      tests/live.rs: the agent session and the contract of every bound
#      command) against this installation, with the installed binary.
#
# Inputs (environment):
#   BRUTOR_E2E_CLI_RELEASE   a folder with a release's files: install.sh,
#                            SHA256SUMS, the archive for this machine and the
#                            Sigstore bundle of each (required)
#   BRUTOR_E2E_INSTALL_ARGS  more arguments for install.sh (a run that signs its
#                            own files passes --cosign with the verifier it
#                            signed for; see the CI job)
#   COMPOSE_FILE             the package's compose files (CI:
#                            docker-compose.yml:docker-compose.build.yml builds
#                            every Brutor image from this checkout); a relative
#                            path is a file of deploy/compose, its own paths
#                            resolved there (package-compose-files.sh)
#   COMPOSE_PROJECT_NAME     the Compose project (default the package's own)
#   BRUTOR_E2E_NETWORK       the package's network (default brutor-network)
#   BRUTOR_E2E_STUB_NAME     the stub model's container (default brutor-e2e-stub-model)
#   BRUTOR_E2E_KEEP=1        keep the installation and the run's folder at the end
#   BRUTOR_E2E_CAPTURE_DIR   copy every command's output there
#   BRUTOR_CONTROL_PLANE_PORT, BRUTOR_GATEWAY_PORT, BRUTOR_ADMIN_CONSOLE_PORT,
#   WITNESS_PORT             the published ports, as the package reads them
#                            (Postgres is not published unless an overlay does)
#
# It removes everything it started, volumes included, at the end unless
# BRUTOR_E2E_KEEP=1. Linux or macOS with Docker, bash, python3, curl and jq.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
STACK_SRC="$HERE/cli-stack"

: "${BRUTOR_E2E_CLI_RELEASE:?set BRUTOR_E2E_CLI_RELEASE to a folder with the release files}"
RELEASE=$(cd "$BRUTOR_E2E_CLI_RELEASE" && pwd)
NETWORK=${BRUTOR_E2E_NETWORK:-brutor-network}
STUB=${BRUTOR_E2E_STUB_NAME:-brutor-e2e-stub-model}
CP="http://127.0.0.1:${BRUTOR_CONTROL_PLANE_PORT:-5050}"
GW="http://127.0.0.1:${BRUTOR_GATEWAY_PORT:-8100}"
SYSTEM=loan-screening-agent
STACK=brutor-demo

WORK=$(mktemp -d "${TMPDIR:-/tmp}/brutor-cli-e2e.XXXXXXXX")
PACKAGE="$WORK/package"
OUT="$WORK/out"
mkdir -p "$OUT" "$WORK/home" "$WORK/bin"

step() { printf '\n== %s\n' "$*"; }
pass() { printf '   ok: %s\n' "$*"; }
fail() { printf '\nFAILED: %s\n' "$*" >&2; exit 1; }

STUB_MODEL_KEY=$(python3 -c 'import secrets; print("stub-" + secrets.token_hex(24))')
export STUB_MODEL_KEY
# Kept with the run (BRUTOR_E2E_KEEP=1) for an apply after it, never printed.
( umask 077; printf '%s\n' "$STUB_MODEL_KEY" >"$WORK/stub-model-key" )
export BRUTOR_OUTBOUND_ALLOW_HOSTS="witness,stub-model"

finish() {
  local status=$?
  if [ "$status" -ne 0 ] && [ -d "$PACKAGE" ]; then
    echo "--- state and logs, for the failure above"
    (cd "$PACKAGE" && docker compose ps --all && docker compose logs --no-color --tail 120 core control-plane) || true
    docker logs --tail 40 "$STUB" 2>&1 || true
  fi
  if [ -n "${BRUTOR_E2E_CAPTURE_DIR:-}" ]; then
    mkdir -p "$BRUTOR_E2E_CAPTURE_DIR"
    cp -R "$OUT/." "$BRUTOR_E2E_CAPTURE_DIR/" || true
  fi
  if [ "${BRUTOR_E2E_KEEP:-0}" != "1" ]; then
    docker rm -f "$STUB" >/dev/null 2>&1 || true
    docker rm -f "$STUB-recipe" >/dev/null 2>&1 || true
    [ -d "$PACKAGE" ] && (cd "$PACKAGE" && docker compose down -v --remove-orphans >/dev/null 2>&1) || true
    rm -rf "$WORK"
  else
    echo "kept: $WORK (BRUTOR_E2E_KEEP=1)"
  fi
  exit "$status"
}
trap finish EXIT

# -- the CLI, as the run uses it ------------------------------------------------
# A HOME of the run: the profile and the credential (a file, not the person's
# keychain) live there, and so does the Claude Code directory the skill goes to.
# Docker and the Rust toolchain keep reading the runner's own configuration.
export DOCKER_CONFIG="${DOCKER_CONFIG:-$HOME/.docker}" CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" \
  RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export HOME="$WORK/home" XDG_CONFIG_HOME="$WORK/home/.config" XDG_CACHE_HOME="$WORK/home/.cache" \
  XDG_STATE_HOME="$WORK/home/.local/state"
unset BRUTOR_PROFILE BRUTOR_CONTROL_PLANE_URL BRUTOR_GATEWAY_URL BRUTOR_TENANT BRUTOR_TOKEN BRUTOR_API_KEY \
  BRUTOR_OUTPUT BRUTOR_CONFIG_PROVIDERS
export BRUTOR_NO_INPUT=1
BRUTOR="$WORK/bin/brutor"

# brutor_json <name> <expected exit codes, comma separated> <args...>: runs
# `brutor --json <args>` with stdin closed, keeps stdout and stderr under the
# name, checks the exit code and (on stdout) one document of ai.brutor/cli/v1.
brutor_json() {
  local name=$1 codes=$2 rc=0
  shift 2
  "$BRUTOR" --json "$@" </dev/null >"$OUT/$name.json" 2>"$OUT/$name.err" || rc=$?
  case ",$codes," in
    *",$rc,"*) ;;
    *) echo "brutor $* exited $rc (expected $codes)"; cat "$OUT/$name.err" >&2; cat "$OUT/$name.json" >&2
       fail "brutor $1 $2" ;;
  esac
  if [ -s "$OUT/$name.json" ]; then
    jq -e '.apiVersion == "ai.brutor/cli/v1"' "$OUT/$name.json" >/dev/null || fail "$name: not a CLI document"
  fi
  return 0
}
field() { jq -r "$2" "$OUT/$1.json"; }

# -- 1. the package -------------------------------------------------------------
step "The Community package, started by its start script"
cp -R "$ROOT/deploy/compose" "$PACKAGE"
# The compose files, absolute: the package runs from its own folder, and a
# file of the checkout (docker-compose.build.yml) keeps the meaning of its
# paths there (package-compose-files.sh).
COMPOSE_FILE=$("$HERE/package-compose-files.sh" "$PACKAGE" "$WORK/compose-files") \
  || fail "the package's compose files"
export COMPOSE_FILE
(cd "$PACKAGE" && ./docker-start.sh --no-cloud-ranges) >"$WORK/start.log" 2>&1 \
  || { tail -40 "$WORK/start.log" >&2; fail "./docker-start.sh"; }
ADMIN_PASSWORD_FILE="$WORK/admin-password"
( umask 077; sed -n 's/^BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD=//p' "$PACKAGE/.env" | head -n 1 >"$ADMIN_PASSWORD_FILE" )
[ -s "$ADMIN_PASSWORD_FILE" ] || fail "the start script wrote no administrator password"
pass "every service healthy"

step "The stub model on $NETWORK as stub-model"
python_image=$(sed -n 's/^FROM \(python:[^ ]*\)$/\1/p' "$ROOT/deploy/compose/spire/sample-agent/Dockerfile")
docker rm -f "$STUB" >/dev/null 2>&1 || true
docker run -d --name "$STUB" --network "$NETWORK" --network-alias stub-model --read-only --cap-drop ALL \
  --memory 256m --cpus 0.5 --security-opt no-new-privileges:true --user 65534:65534 -e STUB_MODEL_KEY \
  -v "$HERE/stub_model.py:/stub/stub_model.py:ro" "$python_image" python -I /stub/stub_model.py >/dev/null
for _ in $(seq 1 24); do
  (cd "$PACKAGE" && docker compose exec -T core curl -fsS http://stub-model:8080/health) >/dev/null 2>&1 && break
  sleep 5
done
(cd "$PACKAGE" && docker compose exec -T core curl -fsS http://stub-model:8080/health) >/dev/null 2>&1 \
  || fail "the gateway cannot reach the stub model within 120 s"
pass "the gateway reaches the stub model"

# -- 2. the CLI from the release -------------------------------------------------
step "The CLI, installed by the release's installer"
# shellcheck disable=SC2086 # BRUTOR_E2E_INSTALL_ARGS: one argument per word
bash "$RELEASE/install.sh" --from "$RELEASE" --dir "$WORK/bin" ${BRUTOR_E2E_INSTALL_ARGS:-} \
  >"$OUT/install.log" 2>&1 || { cat "$OUT/install.log" >&2; fail "install.sh"; }
grep -q '^OK  signature: ' "$OUT/install.log" || fail "the installer did not verify the signature"
grep -q '^OK  checksum: ' "$OUT/install.log" || fail "the installer did not verify the checksum"
version=$("$BRUTOR" --version)
pass "$version, signature and checksum verified"

# -- 3. sign in and apply ---------------------------------------------------------
step "brutor login --password-stdin, then apply the Community sample"
# The administrator of a new installation has a second factor: the run sets up
# an authenticator app as a person does in the console (person.py).
AUTHENTICATOR="$WORK/admin-authenticator"
python3 "$HERE/person.py" sign-in --base "$CP" --username admin --keep "$AUTHENTICATOR" <"$ADMIN_PASSWORD_FILE" >/dev/null \
  || fail "setting up the administrator's authenticator app"
{ head -n 1 "$ADMIN_PASSWORD_FILE"; python3 "$HERE/person.py" code --keep "$AUTHENTICATOR"; } |
  "$BRUTOR" --json login "$CP" --gateway "$GW" --password-stdin --otp-stdin --username admin --insecure-file-storage \
  >"$OUT/login.json" 2>"$OUT/login.err" || { cat "$OUT/login.err" >&2; fail "login"; }
jq -e '.kind == "Login"' "$OUT/login.json" >/dev/null || fail "login wrote no Login document"
brutor_json whoami 0 whoami
pass "signed in as $(field whoami '.user.username // .username // "admin"')"

# The MCP Skills extension, off by default per tenant, so that `brutor skills
# install` can fetch the skill: the tenant setting, through the API with the
# profile's admin credential (no CLI command switches tenant settings).
"$BRUTOR" auth admin-token | {
  read -r token
  curl -fsS -o /dev/null -X PATCH "$CP/v1/admin/tenants/current" -H "Authorization: Bearer $token" \
    -H "Content-Type: application/json" -d '{"skills_mcp_extension": true}'
} || fail "switching on the MCP Skills extension"
# The skill admission policy: by default a skill uploaded as a zip (as an apply
# does) needs a publisher who is none of its authors, and this installation
# has one administrator. The run lifts separation of duties for zip, through
# the API (no CLI command changes the policy), keeping the default otherwise.
"$BRUTOR" auth admin-token | {
  read -r token
  curl -fsS -o /dev/null -X PUT "$CP/v1/admin/skill-admission/policy" -H "Authorization: Bearer $token" \
    -H "Content-Type: application/json" -d '{"expected_version": 0, "reason": "the end-to-end run has one administrator",
      "policy": {"origins": {
        "manual": {"required_scanners": [], "separation_of_duties": false},
        "zip": {"required_scanners": ["cisco-skill-scanner"], "separation_of_duties": false},
        "git": {"required_scanners": ["cisco-skill-scanner"], "separation_of_duties": true}},
      "trusted_origins": ["git", "manual", "zip"], "block_severity": "high",
      "max_evidence_age_days": 30, "max_exception_days": 90}}'
} || fail "the skill admission policy for one administrator"
cp -R "$STACK_SRC" "$WORK/stack"
cd "$WORK/stack"
brutor_json validate 0 validate -f stack.yaml --offline
brutor_json diff-first 0 diff -f stack.yaml
brutor_json apply-first 0 apply -f stack.yaml --yes --wait --wait-timeout 300
jq -e '(.committed | length > 0) and .summary.create > 0' "$OUT/apply-first.json" >/dev/null \
  || fail "the first apply created nothing: $(cat "$OUT/apply-first.json")"
brutor_json get-system 0 get AISystem "$SYSTEM"
brutor_json systems 0 systems list
SYSTEM_ID=$(jq -r --arg n "$SYSTEM" '[.items[] | select(.name == $n) | .id][0] // empty' "$OUT/systems.json")
[ -n "$SYSTEM_ID" ] || fail "the AI System $SYSTEM is not in brutor systems list"
pass "applied: the AI System $SYSTEM is $SYSTEM_ID"

# -- 4. an agent call through the gateway ---------------------------------------
step "An agent call through the gateway, in a run"
brutor_json key 0 keys create --group "$SYSTEM" --name "end-to-end agent"
API_KEY_FILE="$WORK/api-key"
( umask 077; jq -r '.key // .secret // .key_value' "$OUT/key.json" >"$API_KEY_FILE" )
[ -s "$API_KEY_FILE" ] && [ "$(cat "$API_KEY_FILE")" != null ] || fail "keys create returned no key"
# The key's secret stays out of what the run keeps.
jq '(.key, .secret, .key_value) |= (if . == null then . else "<redacted>" end)' "$OUT/key.json" >"$OUT/key.redacted.json"
rm -f "$OUT/key.json"
BRUTOR_API_KEY=$(cat "$API_KEY_FILE") brutor_json run-open 0 runs open
RUN=$(field run-open '.handle // .run_handle // .run // .run_id // .root_task_id')
[ -n "$RUN" ] && [ "$RUN" != null ] || fail "runs open named no run"
answer=$(curl -fsS "$GW/v1/proxy/llm/chat/completions" -H "Authorization: Bearer $(cat "$API_KEY_FILE")" \
  -H "Content-Type: application/json" -H "x-brutor-run-id: $RUN" \
  -d '{"model": "brutor-e2e-stub", "messages": [{"role": "user", "content": "Pre-screen application 1042."}]}')
[ "$(jq -r '.choices[0].message.content' <<<"$answer")" = ready ] || fail "the gateway's answer was not the stub's: $answer"
BRUTOR_API_KEY=$(cat "$API_KEY_FILE") brutor_json run-end 0 runs end "$RUN" --outcome referred
completions=$(cd "$PACKAGE" && docker compose exec -T core curl -fsS http://stub-model:8080/stats | jq -r .completions)
[ "${completions:-0}" -ge 1 ] || fail "the stub model served no completion"
pass "run $RUN: one completion answered by the stub with the stored provider key, the run ended"

# -- 5. the release gate ----------------------------------------------------------
step "brutor assurance gate"
brutor_json gate 0,9 assurance gate "$SYSTEM_ID" --require conditionally_assured --period 1d
jq -e '.kind == "GateResult"' "$OUT/gate.json" >/dev/null || fail "the gate wrote no GateResult"
pass "GateResult: passed=$(field gate '.passed')"

# -- 6. evidence --------------------------------------------------------------------
step "brutor evidence bundle, keys, verify --offline"
# The AI System's EU AI Act documentation, sealed as an evidence record of it.
brutor_json documentation 0 systems documentation "$SYSTEM_ID" --framework eu-ai-act
from=$(python3 -c 'import datetime as d; print((d.datetime.now(d.timezone.utc) - d.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))')
to=$(python3 -c 'import datetime as d; print((d.datetime.now(d.timezone.utc) + d.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"))')
brutor_json bundle 0 evidence bundle --system "$SYSTEM_ID" --from "$from" --to "$to" -o "$WORK/evidence-bundle.json"
[ -s "$WORK/evidence-bundle.json" ] || fail "no bundle was written"
brutor_json keys 0 evidence keys -o "$WORK/evidence-keys.json"
brutor_json verify 0 evidence verify "$WORK/evidence-bundle.json" --offline --keys "$WORK/evidence-keys.json"
pass "the bundle verifies offline against the keys the server published"

# -- 7. a skill into Claude Code --------------------------------------------------
step "brutor skills install into the run's Claude Code directory"
mkdir -p "$HOME/.claude"
# The gateway serves a version published a moment ago once its caches follow
# the publication (seconds): exit 5 until then, within 120 s.
for _ in $(seq 1 24); do
  BRUTOR_API_KEY=$(cat "$API_KEY_FILE") brutor_json skill-install 0,5 skills install affordability-check --tool claude-code
  [ -s "$OUT/skill-install.json" ] && break
  sleep 5
done
jq -e '.kind == "SkillInstall"' "$OUT/skill-install.json" >/dev/null 2>&1 \
  || { cat "$OUT/skill-install.err" >&2; fail "the gateway did not serve the published skill within 120 s"; }
[ -f "$HOME/.claude/skills/affordability-check/SKILL.md" ] || fail "no SKILL.md in ~/.claude/skills/affordability-check"
# The files as published: the script byte for byte; SKILL.md with the same
# front matter values (the server stores it in its canonical form, quoted)
# and the same body.
cmp -s "$HOME/.claude/skills/affordability-check/scripts/affordability.py" \
  "$STACK_SRC/skills/affordability-check/scripts/affordability.py" || fail "the installed script is not the published one"
python3 - "$HOME/.claude/skills/affordability-check/SKILL.md" "$STACK_SRC/skills/affordability-check/SKILL.md" <<'PY' \
  || fail "the installed SKILL.md is not the one the stack published"
import sys
def parts(path):
    text = open(path, encoding="utf-8").read()
    _, front, body = text.split("---\n", 2)
    values = {}
    for line in front.splitlines():
        key, _, value = line.partition(":")
        values[key.strip()] = value.strip().strip('"')
    return values, body.strip()
sys.exit(0 if parts(sys.argv[1]) == parts(sys.argv[2]) else 1)
PY
pass "~/.claude/skills/affordability-check is the published skill"

# -- 8. setup --dry-run --------------------------------------------------------------
step "brutor setup --dry-run"
before=$(cd "$HOME" && find . -type f -not -path './.cache/*' | LC_ALL=C sort | xargs shasum -a 256)
BRUTOR_API_KEY=$(cat "$API_KEY_FILE") brutor_json setup-dry-run 0 setup --tool claude-code --dry-run
after=$(cd "$HOME" && find . -type f -not -path './.cache/*' | LC_ALL=C sort | xargs shasum -a 256)
[ "$before" = "$after" ] || fail "setup --dry-run wrote a file"
pass "a diff, and nothing written"

# -- 9. apply again, then prune ------------------------------------------------------
step "brutor apply again (an empty plan), then apply --prune of the smaller stack"
brutor_json apply-again 0 apply -f stack.yaml --yes
jq -e '.summary | .create == 0 and .update == 0 and .delete == 0 and .adopt == 0' "$OUT/apply-again.json" \
  >/dev/null || fail "the second apply was not empty: $(cat "$OUT/apply-again.json")"
brutor_json apply-prune 0 apply -f stack-smaller.yaml --prune --yes
jq -e '.summary.delete == 1' "$OUT/apply-prune.json" >/dev/null || fail "the prune deleted not one: $(cat "$OUT/apply-prune.json")"
brutor_json gone 5 get AISystem fraud-screener-agent
brutor_json kept 0 get AISystem "$SYSTEM"
pass "the fraud screener pruned, the rest kept"

# -- 10. the docs' GitHub Actions recipe --------------------------------------------
step "The GitHub Actions recipe of the docs, as written"
brutor_json sa 0 service-accounts create e2e-release-gate --permission resourcegroup:read \
  --permission resourcegroup:update --permission evidence:read
brutor_json sa-token 0 service-accounts token issue e2e-release-gate --name ci
TOKEN_FILE="$WORK/ci-token"
( umask 077; jq -r '.token' "$OUT/sa-token.json" >"$TOKEN_FILE" )
rm -f "$OUT/sa-token.json"
# The steps' `run:` blocks, word for word (docs: cli/ci-github-actions), with
# the job's env. GNU date (`date -d`) as on the runner: on a machine without it
# the steps run in a Linux container on the package's network.
read -r -d '' RELEASE_GATE <<'STEP' || true
brutor assurance gate "$SYSTEM" --require assured_with_exceptions --period 7d \
  --max-open-drift 0 --require-current-contract \
  --snapshot --certificate assurance-certificate.json --json > gate.json \
|| { jq -r '.failures[] | "::error title=\(.condition)::\(.detail)"' gate.json; exit 1; }
STEP
read -r -d '' EVIDENCE_BUNDLE <<'STEP' || true
brutor evidence bundle --system "$SYSTEM" \
  --from "$(date -u -d '7 days ago' +%Y-%m-%dT%H:%M:%SZ)" --to "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o evidence-bundle.json --json > bundle.json
brutor evidence verify evidence-bundle.json
STEP
mkdir -p "$WORK/recipe"
recipe_step() {  # recipe_step <name> <script>: rc in $OUT/recipe-<name>.rc
  local rc=0
  if date -u -d '7 days ago' +%s >/dev/null 2>&1; then
    (cd "$WORK/recipe" && BRUTOR_CONTROL_PLANE_URL="$CP" BRUTOR_TOKEN="$(cat "$TOKEN_FILE")" SYSTEM="$SYSTEM_ID" \
      PATH="$WORK/bin:$PATH" bash -eo pipefail -c "$2") >"$OUT/recipe-$1.log" 2>&1 || rc=$?
  else
    : "${BRUTOR_E2E_LINUX_BRUTOR:?no GNU date here: set BRUTOR_E2E_LINUX_BRUTOR to a Linux brutor for the container of the recipe}"
    # The agent call is over: the recipe's container takes the stub's place
    # beside the package (one extra container at a time).
    docker rm -f "$STUB" >/dev/null 2>&1 || true
    docker run --rm --name "$STUB-recipe" --network "$NETWORK" --memory 512m --cpus 1 \
      -e BRUTOR_CONTROL_PLANE_URL=http://control-plane:5050 -e BRUTOR_TOKEN="$(cat "$TOKEN_FILE")" -e SYSTEM="$SYSTEM_ID" \
      -v "$BRUTOR_E2E_LINUX_BRUTOR:/usr/local/bin/brutor:ro" -v "$WORK/recipe:/work" -w /work \
      "${BRUTOR_E2E_RECIPE_IMAGE:?set BRUTOR_E2E_RECIPE_IMAGE to an image with bash, GNU date and jq}" \
      bash -eo pipefail -c "$2" >"$OUT/recipe-$1.log" 2>&1 || rc=$?
  fi
  echo "$rc" >"$OUT/recipe-$1.rc"
}
recipe_step release-gate "$RELEASE_GATE"
recipe_step evidence-bundle "$EVIDENCE_BUNDLE"
gate_rc=$(cat "$OUT/recipe-release-gate.rc")
case "$gate_rc" in
  0) pass "Release gate: passed" ;;
  1) grep -q '^::error title=' "$OUT/recipe-release-gate.log" || fail "the failed gate wrote no annotation"
     pass "Release gate: failed with annotations, as the job would ($(grep -c '^::error' "$OUT/recipe-release-gate.log"))" ;;
  *) cat "$OUT/recipe-release-gate.log" >&2; fail "the Release gate step exited $gate_rc" ;;
esac
jq -e '.kind == "GateResult"' "$WORK/recipe/gate.json" >/dev/null || fail "the recipe's gate.json is no GateResult"
[ -s "$WORK/recipe/assurance-certificate.json" ] || fail "the recipe wrote no assurance-certificate.json"
[ "$(cat "$OUT/recipe-evidence-bundle.rc")" = 0 ] || { cat "$OUT/recipe-evidence-bundle.log" >&2; fail "the Evidence bundle step"; }
[ -s "$WORK/recipe/evidence-bundle.json" ] || fail "the recipe wrote no evidence-bundle.json"
cp "$WORK/recipe/gate.json" "$OUT/recipe-gate.json"
pass "the recipe's three artifacts: gate.json, assurance-certificate.json, evidence-bundle.json"

# -- 11. the agent session and the contract, live ---------------------------------------
if [ "${BRUTOR_E2E_AGENT_SESSION:-0}" = "1" ]; then
  step "The CLI's live tests: the agent session and the contract of every bound command"
  live="$WORK/live.json"
  ( umask 077; python3 - "$live" <<PY
import json, sys
json.dump({"control_plane": "$CP", "gateway": "$GW", "username": "admin",
           "password_file": "$ADMIN_PASSWORD_FILE", "authenticator_file": "$AUTHENTICATOR", "edition": "community", "binary": "$BRUTOR",
           "stack_dir": "$WORK/stack", "stub_model_key_file": None}, open(sys.argv[1], "w"))
PY
  )
  (cd "$ROOT/cli" && BRUTOR_TEST_LIVE="$live" cargo test --locked -p brutor-cli --test live -- --test-threads 1) \
    >"$OUT/live-tests.log" 2>&1 || { tail -60 "$OUT/live-tests.log" >&2; fail "the live tests"; }
  pass "$(grep -E '^test result' "$OUT/live-tests.log" | tail -1)"
fi

step "Done"
echo "Every step passed."
