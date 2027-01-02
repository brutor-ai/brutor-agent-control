# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash

# Workload identity with SPIRE (the spire profile) and the gateway's mTLS
# listener (docker-compose.mtls.yml), for the start script of a package
# (sourced, not run). The Community and the Enterprise package carry this
# same file, but for its licence lines: each download is one folder. It works
# from the package folder; its caller sets
#   SPIRE_SCRIPT         how a reader runs the start script, as its usage says
#   SPIRE_COMPOSE_FLAGS  (an array, may stay empty) the -f flags the start
#                        script gives Compose; empty: COMPOSE_FILE, else
#                        docker-compose.yml
# and reads WITH_SPIRE, WITH_MTLS and PRINT_BUNDLE (0 or 1) once
# spire_option has taken the switches.
#
# Each step is one the spire profile cannot do on its own; every one is safe
# to run again. The join token is handed over in a file, for the agent's first
# start alone, and never printed.

WITH_SPIRE=0
WITH_MTLS=0
PRINT_BUNDLE=0
SPIRE_MTLS_OVERRIDE=docker-compose.mtls.yml
SPIRE_COMPOSE_FLAGS=()
# What the start of the stack adds with the mTLS override (spire_stack):
# the profile, and every service of it but the sample agent.
SPIRE_STACK_PROFILE=""
SPIRE_STACK_SERVICES=""

SPIRE_NODE=spiffe://brutor.local/node/package
SPIRE_WORKLOAD=spiffe://brutor.local/sample-agent
SPIRE_WORKLOAD_UID=10201
# The gateway's own identity (the mTLS override): its server certificate.
SPIRE_CORE=spiffe://brutor.local/brutor-core
SPIRE_CORE_UID=10202
# The SPIRE Agent's join token (docker-compose.yml, spire-join-token).
SPIRE_TOKEN_FILE=spire/runtime/join-token

spire_fail() { echo "ERROR: $*" >&2; exit 1; }

# spire_option <the script's remaining arguments>: takes $1 when it is one of
# the switches below; SPIRE_TAKEN is how many arguments that used (0: $1 is
# not one of them).
spire_option() {
  SPIRE_TAKEN=1
  case "$1" in
    --with-spire) WITH_SPIRE=1 ;;
    --with-mtls) WITH_MTLS=1 ;;
    --print-bundle) PRINT_BUNDLE=1 ;;
    *) SPIRE_TAKEN=0 ;;
  esac
}

spire_usage() {
  cat <<'USAGE'
  --with-spire           And workload identity with SPIRE (the spire
                         profile): README.md, Workload identity with SPIRE.
  --with-mtls            With --with-spire: and the gateway's mTLS listener
                         on 8443 (docker-compose.mtls.yml).
  --print-bundle         With --with-spire: print SPIRE's current trust
                         bundle (PEM, for curl) and start nothing.
USAGE
}

# Refuses a combination that cannot be meant, before anything starts. The
# mTLS override, named by --with-mtls or already in COMPOSE_FILE, needs the
# SPIRE Agent: without the spire profile Compose refuses it, so this refuses
# it first, with the reason.
spire_check() {
  case ":${COMPOSE_FILE:-}:" in
    *":$SPIRE_MTLS_OVERRIDE:"*) WITH_MTLS=1 ;;
  esac
  if [ "$WITH_MTLS" -eq 1 ] && [ "$WITH_SPIRE" -eq 0 ]; then
    spire_fail "the mTLS listener ($SPIRE_MTLS_OVERRIDE) needs SPIRE: run $SPIRE_SCRIPT --with-spire --with-mtls"
  fi
  if [ "$PRINT_BUNDLE" -eq 1 ] && [ "$WITH_SPIRE" -eq 0 ]; then
    spire_fail "--print-bundle prints the bundle of the spire profile: run $SPIRE_SCRIPT --with-spire --print-bundle"
  fi
  if [ "${CLOUD_RANGES_REFRESH_ONLY:-0}" -eq 1 ] && [ "$WITH_SPIRE" -eq 1 ]; then
    spire_fail "--refresh-cloud-ranges and --with-spire cannot be combined: the refresh starts nothing"
  fi
}

# With the mTLS override: Compose reads it after the files the start script
# gives it (SPIRE_COMPOSE_FLAGS), or after those of COMPOSE_FILE when it
# gives none (a build override there is kept).
spire_use_override() {
  [ "$WITH_MTLS" -eq 1 ] || return 0
  if [ "${#SPIRE_COMPOSE_FLAGS[@]}" -gt 0 ]; then
    SPIRE_COMPOSE_FLAGS+=("-f" "$SPIRE_MTLS_OVERRIDE")
    return 0
  fi
  case ":${COMPOSE_FILE:-}:" in
    *":$SPIRE_MTLS_OVERRIDE:"*) ;;
    *) export COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.yml}:$SPIRE_MTLS_OVERRIDE" ;;
  esac
}

# docker compose with the start script's files.
spire_compose() {
  docker compose ${SPIRE_COMPOSE_FLAGS[@]+"${SPIRE_COMPOSE_FLAGS[@]}"} "$@"
}

# --print-bundle: the trust domain's current X.509 authorities, on stdout and
# nothing else there, from the running SPIRE Server. For curl against the
# mTLS listener; valid until SPIRE's next CA rotation (SPIRE publishes the
# next CA in the bundle before it signs with it: print it again then).
spire_print_bundle() {
  [ "$PRINT_BUNDLE" -eq 1 ] || return 0
  if ! spire_compose --profile spire exec -T spire-server /opt/spire/bin/spire-server bundle show -format pem; then
    spire_fail "the SPIRE Server is not running: start it with $SPIRE_SCRIPT --with-spire"
  fi
  exit 0
}

spire_server() {
  spire_compose --profile spire exec -T spire-server /opt/spire/bin/spire-server "$@"
}
# An entry only when none exists for the SPIFFE ID: entry_once <SPIFFE ID> <uid> [entry create flags]
entry_once() {
  local id=$1 uid=$2 entries
  shift 2
  entries=$(spire_server entry show -spiffeID "$id")
  if ! grep -qF -- "Entry ID" <<<"$entries"; then
    spire_server entry create -parentID "$SPIRE_NODE" -spiffeID "$id" -selector "unix:uid:$uid" "$@" >/dev/null
    echo "  registration entry: $id for uid $uid"
  fi
}
# A SPIRE Agent whose identity expired starts afresh: its container and its
# data volume (its old SVID and the bundle it trusted, which a new SPIRE CA
# no longer matches) go; it attests again with the new join token and the
# bundle written above. Nothing else is kept there.
reset_spire_agent() {
  local server project volume
  server=$(spire_compose --profile spire ps -q spire-server)
  [ -n "$server" ] || return 0
  project=$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.project" }}' "$server")
  spire_compose --profile spire rm -sf spire-agent >/dev/null 2>&1 || true
  volume=$(docker volume ls -q --filter "label=com.docker.compose.project=$project" \
    --filter "label=com.docker.compose.volume=spire-agent-data")
  if [ -n "$volume" ]; then
    docker volume rm "$volume" >/dev/null
    echo "  the SPIRE Agent's identity had expired: it attests again"
  fi
}
# spire_join_token <word>: into the file the SPIRE Agent reads at its start,
# which must not be empty. Written in place: a running container has it mounted.
spire_join_token() {
  (umask 077; printf '%s\n' "$1" > "$SPIRE_TOKEN_FILE")
}
# The gateway's certificate is renewed by spire-tls-helper, which stops with
# the SPIRE Agent's container. Started here, before the gateway: a gateway
# whose health check found the certificate not renewed is given the time to
# find it renewed, and is no failed start.
start_spire_tls_helper() {
  local id i
  id=$(spire_compose --profile spire ps -a -q spire-tls-helper)
  if [ -n "$id" ] && [ "$(docker inspect -f '{{.State.Running}}' "$id")" = false ]; then
    echo "  spire-tls-helper had stopped, so nobody renewed the gateway's certificate: it starts again"
  fi
  spire_compose --profile spire up -d --wait spire-tls-helper || spire_fail "spire-tls-helper did not become healthy, so the gateway has no certificate. See: docker compose --profile spire logs spire-tls-helper"
  id=$(spire_compose --profile spire ps -q core)
  [ -n "$id" ] || return 0
  for ((i = 0; i < 90; i++)); do
    [ "$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$id")" = unhealthy ] || return 0
    [ "$i" -gt 0 ] || echo "  waiting for the gateway to find its certificate renewed"
    sleep 1
  done
}
start_spire_identity() {
  local token="" agents expired generated failed=0
  # https only, under the installation's CA (docker-compose.yml, install-ca).
  echo "Starting SPIRE (trust domain brutor.local, issuer https://spire-oidc:8443, bundle https://spire-server:8444)"
  mkdir -p spire/runtime
  # The agent's first connection needs the bundle file to exist; it is
  # written from the server once the server is up.
  [ -f spire/runtime/bundle.pem ] || : > spire/runtime/bundle.pem
  [ -s "$SPIRE_TOKEN_FILE" ] || spire_join_token used
  spire_compose --profile spire up -d --wait spire-server spire-oidc
  spire_server bundle show > spire/runtime/bundle.pem.new
  mv spire/runtime/bundle.pem.new spire/runtime/bundle.pem
  # A join token only when no agent holds an identity that is still valid:
  # the first start, or a stack stopped for longer than the agent's identity
  # lives (server.conf, agent_ttl). Otherwise the agent renews its own.
  agents=$(spire_server agent list | grep -c "SPIFFE ID" || true)
  expired=$(spire_server agent list -expiresBefore "$(date -u '+%Y-%m-%d %H:%M:%S +0000 +00')" | grep -c "SPIFFE ID" || true)
  if [ "$agents" -le "$expired" ]; then
    reset_spire_agent
    generated=$(spire_server token generate -spiffeID "$SPIRE_NODE" -ttl 600)
    token=$(printf '%s\n' "$generated" | sed -n 's/^Token: *//p')
    [ -n "$token" ] || spire_fail "the SPIRE Server generated no join token."
  fi
  entry_once "$SPIRE_WORKLOAD" "$SPIRE_WORKLOAD_UID"
  if [ "$WITH_MTLS" -eq 1 ]; then
    # The names agents reach the gateway by (no IP address: SPIRE issues
    # none), an hour's life, renewed at half of it.
    entry_once "$SPIRE_CORE" "$SPIRE_CORE_UID" -dns core -dns localhost -x509SVIDTTL 3600
  fi
  [ -z "$token" ] || spire_join_token "$token"
  spire_compose --profile spire up -d --wait spire-agent || failed=1
  spire_join_token used
  [ "$failed" -eq 0 ] || spire_fail "the SPIRE Agent did not become healthy. See: docker compose --profile spire logs spire-agent"
  [ "$WITH_MTLS" -eq 0 ] || start_spire_tls_helper
}
# The sample agent's exit 3 (sample_agent.py): the gateway accepted its
# JWT-SVID, exchanged it, and lists no model for it. The state of every first
# start, whose seeded models have no API key (register.sh assigns none
# without one): the identity is proven, and the next step is a model's key.
spire_no_model_yet() {
  local again="$SPIRE_SCRIPT --with-spire"
  [ "$WITH_MTLS" -eq 0 ] || again="$again --with-mtls"
  echo "The identity works: the gateway accepted the sample agent's JWT-SVID, and no model has its API key yet (as on a first start)."
  echo "Next step: give a model its API key in the Admin Console (Resources > AI Models > Configuration, Edit),"
  echo "then run $again again: it assigns the model to the AI System \"Sample workload agent\" and the sample agent calls it."
  echo "How: https://docs.brutor.ai/getting-started/first-llm-call/#1-add-your-provider-api-key"
}
start_spire() {
  local run_output run_id mtls_run_id ran=0
  echo "Registering the issuer, its trust bundle source, the AI System and the agent identity with the control plane"
  # The profile in every call: with the mTLS override the gateway depends on
  # spire-tls-helper, and a call without the profile is an invalid project.
  spire_compose --profile spire cp spire/register.sh control-plane:/tmp/register.sh
  spire_compose --profile spire exec -T control-plane sh /tmp/register.sh register
  echo "Running the sample agent (it builds once)"
  # --no-deps: what it needs runs and is healthy (above). With its dependencies
  # the run would reconcile the stack and recreate a service whose image its
  # --build made anew, the control plane among them, mid-start.
  run_output=$(spire_compose --profile spire run --rm --no-deps --build spire-sample-agent) || ran=$?
  printf '%s\n' "$run_output"
  if [ "$ran" -eq 3 ]; then
    spire_no_model_yet
    return 0
  fi
  [ "$ran" -eq 0 ] || spire_fail "the sample agent's call did not succeed (above). The rest of the stack is running."
  run_id=$(printf '%s\n' "$run_output" | sed -n 's/^run: *//p' | tail -n 1)
  [ -n "$run_id" ] || spire_fail "the sample agent named no run."
  spire_compose --profile spire exec -T control-plane sh /tmp/register.sh level "$run_id"
  if [ "$WITH_MTLS" -eq 1 ]; then
    mtls_run_id=$(printf '%s\n' "$run_output" | sed -n 's/^mtls run: *//p' | tail -n 1)
    [ -n "$mtls_run_id" ] || spire_fail "the sample agent named no run for its mTLS call."
    spire_compose --profile spire exec -T control-plane sh /tmp/register.sh level "$mtls_run_id"
  fi
}

# Before the stack starts. With the mTLS override the gateway waits for its
# server certificate, which SPIRE issues: SPIRE first.
spire_before_stack() {
  [ "$WITH_MTLS" -eq 1 ] || return 0
  start_spire_identity
}
# spire_stack [the start script's --profile flags]: with the mTLS override the
# stack starts with the profile, every service of it but the sample agent (it
# runs once, in spire_after_stack): SPIRE_STACK_PROFILE before the command,
# SPIRE_STACK_SERVICES after it, each empty without the override.
spire_stack() {
  SPIRE_STACK_PROFILE=""
  SPIRE_STACK_SERVICES=""
  [ "$WITH_MTLS" -eq 1 ] || return 0
  SPIRE_STACK_PROFILE="--profile spire"
  SPIRE_STACK_SERVICES=$(spire_compose "$@" --profile spire config --services | grep -vx spire-sample-agent | tr '\n' ' ')
  [ -n "$SPIRE_STACK_SERVICES" ] || spire_fail "docker compose could not read the files (above)."
}
# Once the stack is healthy: SPIRE (unless it started first), the
# registration with the control plane and the sample agent's run.
spire_after_stack() {
  [ "$WITH_SPIRE" -eq 1 ] || return 0
  [ "$WITH_MTLS" -eq 1 ] || start_spire_identity
  start_spire
}

# What the start script prints last: how to use what started.
spire_summary() {
  local compose
  [ "$WITH_SPIRE" -eq 1 ] || return 0
  compose=$(pf_typed_compose) # scripts/preflight.sh
  cat <<SPIRE

SPIRE runs too (profile spire). The sample agent again:
  $compose run --rm spire-sample-agent
Stop it with the rest:  $compose down
SPIRE
  [ "$WITH_MTLS" -eq 1 ] || return 0
  cat <<MTLS

The mTLS listener's certificate is the gateway's X.509-SVID, renewed by
SPIRE. SPIRE's trust bundle, to verify it with curl:
  $SPIRE_SCRIPT --with-spire --print-bundle > bundle.pem
Every other docker compose command that is to reach SPIRE starts the same way:
  $compose ...
MTLS
}
