#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# Proof of possession, end to end, on the Community package with the spire
# profile and the mTLS override (docker-compose.mtls.yml), with a stub model:
# no provider and no provider key. The package's own start script brings it
# up (./docker-start.sh --with-spire --with-mtls), as a person does; the CI-only
# overrides under deploy/compose/spire/ shorten SPIRE's lifetimes (a CA of 30
# minutes, SVIDs of 5), switch the bundle endpoint to https_spiffe, and put
# Envoy in front of the gateway's proxy listener.
#
#   1. JWT-SVID -> workload; X.509-SVID over mTLS -> workload_pop (an x509:
#      reference in the audit row); bearer on mTLS -> workload_pop;
#   2. a certificate of an unknown trust domain -> 401
#      certificate_trust_domain_unknown; a certificate naming brutor.local
#      signed by another trust domain's CA -> 401 certificate_chain_untrusted;
#   3. DPoP through the SDK -> 200; the proof replayed -> 401 dpop_replayed;
#      the bound token as a Bearer -> 401 dpop_bound_token_as_bearer;
#   4. the AI System high-risk and active: the JWT-SVID refused (403,
#      Brutor-Credential-Required: workload_pop), the X.509-SVID and DPoP
#      served;
#   5. rotation over 40 minutes: the gateway's server certificate changes
#      with no restart and no failed request, and SPIRE's CA rotates with the
#      X.509-SVIDs of the new CA accepted (the source's sequence rose);
#   6. grace and distrust: spire-server stopped -> grace, a critical Inbox
#      item, readiness 200, certificates served; grace 60 s -> stale: the
#      agent's SVID fails the handshake (unknown CA), a certificate of the
#      trust domain anchored elsewhere 503 TRUST_BUNDLE_UNAVAILABLE;
#      spire-server back -> ok; distrust -> 401
#      certificate_trust_domain_distrusted on an open connection and on a new
#      one anchored elsewhere, the agent's new handshake refused; re-trust ->
#      awaiting_fetch, then ok;
#   9. the deny list: the sample agent's current SVID denied -> its next
#      request on an open connection is 401 certificate_denied and its next
#      handshake fails; its next SVID works with no other change;
#   7. https_spiffe: the source becomes the bundle endpoint authenticated by
#      the SPIRE Server's SVID, bootstrapped with the current bundle; it keeps
#      fetching past the bootstrap CA's expiry (verified_with latest), and a
#      restarted gateway resumes from its snapshot (snapshot_at, and it
#      verifies the endpoint with it: verified_with snapshot, then latest);
#   8. Envoy on the proxy listener: the self-test passes, an X.509-SVID
#      through Envoy -> workload_pop; Envoy reconfigured to pass a client's
#      header through -> the self-test fails, /ready 503
#      forwarded_certificate_canary_intact, a forged header refused 503.
#
# Steps run in the order 1-6, 9, 7, 8: each needs what the one before left.
# Run it from a clone, with python3 the Python 3.14 the SDK's release build
# runs on and its build tools installed (python3 -m pip install
# --require-hashes -r sdk/python/brutor-agent-auth/build-requirements.txt).
# COMPOSE_FILE chooses the images (CI:
# docker-compose.yml:docker-compose.build.yml builds every Brutor image from
# this checkout). It writes the package's .env, uses the network
# brutor-network and the package's ports, and removes everything it started,
# volumes included, at the end (BRUTOR_E2E_KEEP=1 keeps it). About 100
# minutes, most of it waiting for SPIRE to rotate.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
cd "$ROOT/deploy/compose"

STUB=brutor-e2e-stub-model
STUB_URL="http://$STUB:8080/v1"
WHEELS=spire/sample-agent/wheels
NETWORK=brutor-network
MTLS=https://core:8443
PLAIN=http://core:8100
ENVOY=https://envoy:10443
ROTATION_SECONDS=${BRUTOR_E2E_ROTATION_SECONDS:-2400}

BASE_FILES="${COMPOSE_FILE:-docker-compose.yml}:docker-compose.mtls.yml:spire/docker-compose.rotation-ci.yml"
export COMPOSE_FILE="$BASE_FILES"
WORK=$(mktemp -d)
chmod 0777 "$WORK"
# Every directory the agent side writes into is made here, by this uid: the
# sample agent's container runs as uid 10201 (its SVIDs are issued to that
# uid), and a directory that uid made under /work keeps its files from this
# uid, so the cleanup's rm -rf "$WORK" could not empty it. Files in a
# directory this uid owns, it can remove whoever wrote them.
mkdir "$WORK/foreign"
chmod 0777 "$WORK/foreign"

step() { printf '\n== %s\n' "$*"; }
pass() { printf '   ok: %s\n' "$*"; }
fail() { printf '\nFAILED: %s\n' "$*" >&2; exit 1; }
# A command's output is searched with a here-string, never by piping printf
# into a grep that stops at its first match (-q): under pipefail, that grep
# leaves at its first match and printf, still writing
# a long output (the start's, with every image's build log), dies of SIGPIPE,
# which fails the pipeline although it matched.

STUB_MODEL_KEY=$(python3 -c 'import secrets; print("stub-" + secrets.token_hex(24))')
export STUB_MODEL_KEY
export BRUTOR_OUTBOUND_ALLOW_HOSTS="witness,$STUB"
export SPIRE_SAMPLE_MODEL=
# Envoy's address, known once Envoy runs (step 8); until then an address no
# one has (TEST-NET-1), never read: the Envoy override is not in use before.
export BRUTOR_E2E_ENVOY_ADDRESS=192.0.2.1/32

built_wheel=""
finish() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- state and logs, for the failure above"
    docker compose --profile spire ps --all || true
    docker compose --profile spire logs --no-color --tail 150 \
      core control-plane install-ca spire-server spire-agent spire-tls-helper envoy 2>/dev/null || true
    docker logs --tail 50 "$STUB" 2>&1 || true
  fi
  [ -z "$built_wheel" ] || rm -f "$built_wheel"
  if [ "${BRUTOR_E2E_KEEP:-0}" != "1" ]; then
    docker rm -f "$STUB" >/dev/null 2>&1 || true
    COMPOSE_FILE="$BASE_FILES:spire/docker-compose.envoy-ci.yml" \
      docker compose --profile spire down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
  exit "$status"
}
trap finish EXIT

# -- helpers -----------------------------------------------------------------

control() {  # the e2e control helper, inside the control-plane container
  docker compose exec -T control-plane python -I /tmp/e2e_control_plane.py "$@"
}
level_of() {  # the credential level the control plane recorded for a run
  # The word after the run id: the line goes on with "(attribution: ...)".
  docker compose exec -T control-plane sh /tmp/register.sh level "$1" \
    | sed -n 's/^ *credential level of run [^ ]*: \([a-z_]*\)\( (.*\)\{0,1\}$/\1/p'
}
pop() {  # the agent side: deploy/e2e/pop_client.py in the sample agent's image (its uid, its SVIDs)
  # --progress quiet: the image's build (pull_policy: build) stays off stdout, the client's output.
  docker compose --progress quiet --profile spire run --rm --no-deps -T \
    -v "$HERE/pop_client.py:/e2e/pop_client.py:ro" -v "$WORK:/work" \
    --entrypoint python spire-sample-agent -I /e2e/pop_client.py "$@"
}
field() {  # field <json lines> <step> <call> <key>: the key of the line with that step and call
  python3 -c '
import json, sys
for line in sys.argv[1].splitlines():
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if row.get("step") == sys.argv[2] and row.get("call", sys.argv[3]) == sys.argv[3]:
        value = row.get(sys.argv[4])
        print("" if value is None else value)
        break
' "$1" "$2" "$3" "$4"
}
status_json() { control status; }
status_field() {  # status_field <python expression over s>
  python3 -c 'import json, sys; s = json.loads(sys.argv[1]); print(eval(sys.argv[2]))' "$(status_json)" "$1"
}
wait_for() {  # wait_for <seconds> <what> <command...>: the command succeeds within the time
  local seconds=$1 what=$2 deadline
  shift 2
  deadline=$(( $(date +%s) + seconds ))
  until "$@" >/dev/null 2>&1; do
    [ "$(date +%s)" -lt "$deadline" ] || fail "$what: not within $seconds s"
    sleep 5
  done
}
state_is() { [ "$(status_field 's["state"]')" = "$1" ]; }
unexpired_authorities() {  # unexpired_authorities <pem in> <pem out>: the certificates valid for a minute more
  python3 -c '
import re, subprocess, sys
pems = re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", open(sys.argv[1]).read(), re.S)
valid = [p for p in pems
         if subprocess.run(["openssl", "x509", "-noout", "-checkend", "60"], input=p, capture_output=True, text=True).returncode == 0]
if not valid:
    sys.exit("no authority of " + sys.argv[1] + " is valid for a minute more")
open(sys.argv[2], "w").write("\n".join(valid) + "\n")
' "$1" "$2"
}
resumed_from_snapshot() {  # the restarted gateway's https_spiffe source runs on its restored snapshot
  python3 -c '
import json, sys
s = json.loads(sys.argv[1])
x = [x for x in s["sources"] if x.get("kind") == "https_spiffe"]
sys.exit(0 if x and x[0].get("state") == "ok" and x[0].get("snapshot_at")
         and x[0].get("verified_with") in ("snapshot", "latest") else 1)
' "$(status_json)"
}
refresh_due_soon() {  # the gateway's next refresh of the SPIRE bundle endpoint is due within 30 s
  python3 -c '
import json, sys
from datetime import datetime, timedelta, timezone
s = json.loads(sys.argv[1])
now = datetime.now(timezone.utc)
due = [datetime.fromisoformat(x["last_attempt_at"]) + timedelta(seconds=x["refresh_hint_s"]) - now
       for x in s["sources"]
       if x.get("kind") == "https_web" and x.get("state") == "ok" and x.get("last_attempt_at") and x.get("refresh_hint_s")]
sys.exit(0 if due and timedelta(0) < min(due) <= timedelta(seconds=30) else 1)
' "$(status_json)"
}
ready_json() { docker compose exec -T core curl -s -w '\n%{http_code}' http://localhost:8100/ready; }
core_ready() {
  local core
  core=$(docker compose ps -q core)
  for _ in $(seq 1 90); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$core")" = healthy ] && return 0
    sleep 2
  done
  fail "the core did not become healthy again"
}
expect_call() {  # expect_call <output> <step> <call> <status> [reason]
  local got reason
  got=$(field "$1" "$2" "$3" status)
  [ "$got" = "$4" ] || fail "$2/$3 answered ${got:-nothing}, not $4: $1"
  if [ -n "${5:-}" ]; then
    reason=$(field "$1" "$2" "$3" reason)
    code=$(field "$1" "$2" "$3" code)
    [ "$reason" = "$5" ] || [ "$code" = "$5" ] || fail "$2/$3: not $5 (code ${code:-none}, reason ${reason:-none})"
  fi
}

# -- the stack ----------------------------------------------------------------

# The image installs the SDK only by the sha256 spire/sample-agent/sdk.txt
# pins: the wheel of the SDK's release build (reproducible), which any other
# build of it is not. Checked here, so a stale pin fails with its reason.
step "The SDK's wheel for the sample agent, by the SDK's release build of this checkout"
python3 spire/sample-agent/wheels/build.py >/dev/null
built_wheel=$(ls "$WHEELS"/brutor_agent_auth-*.whl)
built_sha256=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$built_wheel")
grep -q -- "--hash=sha256:$built_sha256" spire/sample-agent/sdk.txt \
  || fail "the release build's wheel has the sha256 $built_sha256; spire/sample-agent/sdk.txt pins another (after a change to the SDK, pin the one the build prints)"
pass "$(basename "$built_wheel")"

step "The stack, SPIRE and the mTLS listener, by the package's start script"
set +e
start_output=$(./docker-start.sh --with-spire --with-mtls 2>&1)
start_status=$?
set -e
printf '%s\n' "$start_output" | sed 's/^/   | /'
# The first start has no model with its credential (the seeded models have
# no key, and register.sh assigns none of them): the sample agent's call
# stops at the model list (exit 3), after the JWT-SVID, the exchange and the
# registration, and the start ends with the next step and exits 0.
[ "$start_status" -eq 0 ] || fail "./docker-start.sh --with-spire --with-mtls exited $start_status"
grep -qF "registration entry: spiffe://brutor.local/brutor-core for uid 10202" <<<"$start_output" \
  || fail "the start script did not register the gateway's identity"
grep -qF "trust bundle source https://spire-server:8444: added (https_web" <<<"$start_output" \
  || fail "register.sh did not add the bundle endpoint as the issuer's source"
grep -qF "no enabled chat model with its credential yet" <<<"$start_output" \
  || fail "register.sh assigned a model on the first start, which has none with its credential"
grep -q "lists no model" <<<"$start_output" \
  || fail "./docker-start.sh --with-spire --with-mtls exited $start_status, and not at the empty model list"
pass "every service healthy; the gateway's server certificate is its X.509-SVID"
# From here every compose call has the profile: with the mTLS override the
# core depends on spire-tls-helper, a service of the spire profile, and
# without it the project is invalid ("depends on undefined service").
export COMPOSE_PROFILES=spire

step "The stub model on $NETWORK"
python_image=$(sed -n 's/^FROM \(python:[^ ]*\)$/\1/p' spire/sample-agent/Dockerfile)
docker rm -f "$STUB" >/dev/null 2>&1 || true
docker run -d --name "$STUB" --network "$NETWORK" --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --user 65534:65534 -e STUB_MODEL_KEY \
  -v "$HERE/stub_model.py:/stub/stub_model.py:ro" "$python_image" python -I /stub/stub_model.py >/dev/null
wait_for 60 "the stub model" docker compose exec -T core curl -fsS "http://$STUB:8080/health"
docker compose cp "$HERE/person.py" control-plane:/tmp/e2e_person.py
docker compose cp "$HERE/control_plane.py" control-plane:/tmp/e2e_control_plane.py
# The key by name from this environment, never on a command line.
docker compose exec -T -e STUB_MODEL_KEY control-plane python -I /tmp/e2e_control_plane.py model "$STUB_URL"
registered=$(docker compose exec -T control-plane sh /tmp/register.sh register)
printf '%s\n' "$registered" | sed 's/^/   | /'
# The stub is the one model with its credential: it alone is assigned, and
# no run of this test depends on a provider's key.
grep -qx "  models assigned to the AI System: brutor-e2e-stub" <<<"$registered" \
  || fail "register.sh did not assign the stub model, and it alone"
pass "registered and assigned to the AI System, alone"

# -- 1 ----------------------------------------------------------------------

step "1. JWT-SVID -> workload; X.509-SVID over mTLS -> workload_pop; bearer on mTLS -> workload_pop"
set +e
sample_output=$(docker compose --profile spire run --rm --no-deps spire-sample-agent 2>&1)
sample_status=$?
set -e
printf '%s\n' "$sample_output" | sed 's/^/   | /'
[ "$sample_status" -eq 0 ] || fail "the sample agent exited $sample_status"
run_jwt=$(printf '%s\n' "$sample_output" | sed -n 's/^run: *//p' | tail -n 1)
run_mtls=$(printf '%s\n' "$sample_output" | sed -n 's/^mtls run: *//p' | tail -n 1)
[ "$(level_of "$run_jwt")" = workload ] || fail "the JWT-SVID's run is not at workload"
[ "$(level_of "$run_mtls")" = workload_pop ] || fail "the X.509-SVID's run is not at workload_pop"
grep -qF "the gateway's certificate verified against the Workload API's trust bundle" <<<"$sample_output" \
  || fail "the sample agent did not verify the gateway through the Workload API"
ref=$(docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -c "SELECT credential_ref FROM proxy_logs WHERE credential_ref LIKE '"'"'x509:%'"'"' ORDER BY created_at DESC LIMIT 1"')
grep -Eq '^x509:spiffe://brutor\.local/sample-agent#[0-9a-f]{16}$' <<<"$ref" \
  || fail "no x509: reference in the audit rows (got '${ref}')"
out=$(pop call "$MTLS" --bearer)
printf '%s\n' "$out" | sed 's/^/   | /'
expect_call "$out" call end 200
[ "$(level_of "$(field "$out" call end run)")" = workload_pop ] || fail "bearer on mTLS is not at workload_pop"
pass "workload, workload_pop ($ref), bearer on mTLS workload_pop"

# -- 2 ----------------------------------------------------------------------

step "2. Another trust domain, and the union confusion"
pop mint-foreign /work/foreign >/dev/null
docker compose cp "$WORK/foreign/ca.pem" control-plane:/tmp/e2e-foreign-ca.pem
control foreign-idp /tmp/e2e-foreign-ca.pem
sleep 35   # every replica loads it on the change notification, at the latest at its 30 s poll
out=$(pop call "$MTLS" --cert /work/foreign/unknown.pem --key /work/foreign/unknown.key || true)
printf '%s\n' "$out" | sed 's/^/   | /'
expect_call "$out" call models 401 certificate_trust_domain_unknown
out=$(pop call "$MTLS" --cert /work/foreign/confused.pem --key /work/foreign/confused.key || true)
printf '%s\n' "$out" | sed 's/^/   | /'
expect_call "$out" call models 401 certificate_chain_untrusted
pass "certificate_trust_domain_unknown; certificate_chain_untrusted"

# -- 3 ----------------------------------------------------------------------

step "3. DPoP through the SDK; a replayed proof; the bound token as a Bearer"
out=$(pop dpop "$PLAIN" || true)
printf '%s\n' "$out" | sed 's/^/   | /'
expect_call "$out" dpop models 200
expect_call "$out" dpop replayed 401 dpop_replayed
expect_call "$out" dpop bearer 401 dpop_bound_token_as_bearer
pass "DPoP served; replay and Bearer refused"

# -- 4 ----------------------------------------------------------------------

step "4. A high-risk active AI System: workload_pop only"
control high-risk
sleep 5
out=$(pop jwt "$PLAIN" || true)
printf '%s\n' "$out" | sed 's/^/   | /'
expect_call "$out" jwt models 403
[ "$(field "$out" jwt models credential_required)" = workload_pop ] || fail "no Brutor-Credential-Required: workload_pop"
out=$(pop call "$MTLS")
expect_call "$out" call end 200
out=$(pop dpop "$PLAIN" || true)
expect_call "$out" dpop models 200
pass "the JWT-SVID refused 403 (workload_pop required); the X.509-SVID and DPoP served"

# -- 5 ----------------------------------------------------------------------

step "5. Rotation: the server certificate and SPIRE's CA, over $ROTATION_SECONDS s"
sequence_before=$(status_field 'max(x.get("sequence") or 0 for x in s["sources"])')
cas_before=$(status_field '",".join(sorted(a["sha256"] for a in s["authorities"]))')
core_started=$(docker inspect -f '{{.State.StartedAt}}' "$(docker compose ps -q core)")
watched=$(pop watch-server "$MTLS" "$ROTATION_SECONDS") || {
  # Every call that failed (not only the last lines: one can be early in the rotation), then the last.
  printf '%s\n' "$watched" | grep '"step": "watch"' | grep -v '"status": 200' | head -20
  printf '%s\n' "$watched" | tail -5
  fail "a request failed during the rotation"
}
# The watch lines alone: docker compose run also prints the image's build on stdout.
servers=$(printf '%s\n' "$watched" | python3 -c '
import json, sys
seen = set()
for line in sys.stdin:
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if isinstance(row, dict) and row.get("step") == "watch" and row.get("server_sha256"):
        seen.add(row["server_sha256"])
print(len(seen))
')
[ "$servers" -ge 2 ] || fail "the gateway's server certificate did not change ($servers seen)"
[ "$(docker inspect -f '{{.State.StartedAt}}' "$(docker compose ps -q core)")" = "$core_started" ] \
  || fail "the core was restarted during the rotation"
sequence_after=$(status_field 'max(x.get("sequence") or 0 for x in s["sources"])')
cas_after=$(status_field '",".join(sorted(a["sha256"] for a in s["authorities"]))')
[ "$sequence_after" -gt "$sequence_before" ] || fail "the bundle's sequence did not rise ($sequence_before -> $sequence_after)"
[ "$cas_after" != "$cas_before" ] || fail "SPIRE's CA did not rotate"
out=$(pop call "$MTLS")
expect_call "$out" call end 200
pass "$servers server certificates, no restart, no failed request; sequence $sequence_before -> $sequence_after, new CA accepted"

# -- 6 ----------------------------------------------------------------------

step "6. Grace and distrust"
# The gateway sees the outage at its next refresh of the bundle endpoint
# (spiffe_refresh_hint), and the SPIRE Agent's own identity (agent_ttl 5
# minutes here) is renewed only by a running server: the server stops just
# before that refresh, so grace and stale are seen, and the server is back,
# well within what the agent's identity has left.
wait_for 360 "the gateway's next refresh of the bundle endpoint" refresh_due_soon
docker compose --profile spire stop spire-server >/dev/null
wait_for 90 "the issuer's state grace" state_is grace
ready=$(ready_json)
[ "$(printf '%s\n' "$ready" | tail -n 1)" = 200 ] || fail "readiness is not 200 in grace"
printf '%s\n' "$ready" | head -n 1 | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["trust_bundles"]["grace"] == 1, r' \
  || fail "readiness does not count the grace"
idp=$(control ids | python3 -c 'import json,sys; print(json.load(sys.stdin)["idp_id"])')
control inbox "identity:trust_bundle_refresh_failed:$idp" | python3 -c 'import json,sys; i=json.load(sys.stdin); assert i and i[0]["severity"] == "critical", i' \
  || fail "no critical Inbox item for the failed refresh"
out=$(pop call "$MTLS")
expect_call "$out" call end 200
control grace 60
wait_for 180 "the issuer's state stale" state_is stale
# A stale bundle serves nothing: its authorities leave the handshake's union
# anchors, and the sample agent's own SVID fails the handshake.
out=$(pop call "$MTLS" || true)
expect_call "$out" call handshake "" handshake_failed
[ "$(field "$out" call handshake reason)" = TLSV1_ALERT_UNKNOWN_CA ] || fail "the stale trust domain's SVID was not refused as an unknown CA: $out"
# A certificate of the same trust domain that passes the handshake on another
# serving bundle (step 2's throwaway CA, fresh leaves) meets rule 9: 503.
pop mint-foreign /work/foreign >/dev/null
out=$(pop call "$MTLS" --cert /work/foreign/confused.pem --key /work/foreign/confused.key || true)
expect_call "$out" call models 503 TRUST_BUNDLE_UNAVAILABLE
docker compose --profile spire start spire-server >/dev/null
wait_for 400 "the issuer's state ok again" state_is ok
control grace 14400
out=$(pop call "$MTLS")
expect_call "$out" call end 200
pass "grace (readiness 200, critical Inbox item, served), stale (the handshake refused; 503 past it), ok again"
: > "$WORK/go"; rm -f "$WORK/go" "$WORK/leaf.pem"
# The two outputs stay apart: Compose writes its own lines to stderr, which once
# fell into the middle of an answer.
pop hold "$MTLS" /work > "$WORK/hold.out" 2> "$WORK/hold.err" &
holder=$!
wait_for 120 "the holding connection" test -s "$WORK/leaf.pem"
control distrust
sleep 5
: > "$WORK/go"
# The holder now asks on its open connection and on a new one, then waits
# for its next SVID; distrusted, that call fails too: it is not waited for.
for _ in $(seq 1 60); do grep -q '"new-handshake"' "$WORK/hold.out" && break; sleep 1; done
kill "$holder" 2>/dev/null || true
wait "$holder" 2>/dev/null || true
held=$(cat "$WORK/hold.out")
printf '%s\n' "$held" | sed 's/^/   | /'
expect_call "$held" open-connection open-connection 401 certificate_trust_domain_distrusted
# Distrusted, the bundle's authorities leave the handshake's union anchors:
# the agent's new handshake is refused; a certificate of the trust domain
# anchored on another serving bundle meets rule 8 on its new connection.
expect_call "$held" new-handshake new-handshake "" handshake_failed
[ "$(field "$held" new-handshake new-handshake reason)" = TLSV1_ALERT_UNKNOWN_CA ] || fail "the distrusted SVID's new handshake was not refused as an unknown CA: $held"
out=$(pop call "$MTLS" --cert /work/foreign/confused.pem --key /work/foreign/confused.key || true)
expect_call "$out" call models 401 certificate_trust_domain_distrusted
control retrust
state=$(status_field 's["state"]')
[ "$state" = awaiting_fetch ] || [ "$state" = ok ] || fail "after the re-trust the state is $state"
wait_for 120 "the issuer's state ok after the re-trust" state_is ok
out=$(pop call "$MTLS")
expect_call "$out" call end 200
pass "distrusted on an open connection and a new one (the agent's handshake refused); re-trusted: awaiting_fetch, then ok"

# -- 9 ----------------------------------------------------------------------

step "9. The deny list"
rm -f "$WORK/go" "$WORK/leaf.pem"
pop hold "$MTLS" /work > "$WORK/hold.out" 2> "$WORK/hold.err" &
holder=$!
wait_for 120 "the holding connection" test -s "$WORK/leaf.pem"
docker compose cp "$WORK/leaf.pem" control-plane:/tmp/e2e-leaf.pem
control deny /tmp/e2e-leaf.pem
: > "$WORK/go"
wait "$holder" || { cat "$WORK/hold.out" "$WORK/hold.err"; fail "the sample agent's next SVID was not served"; }
held=$(cat "$WORK/hold.out")
printf '%s\n' "$held" | sed 's/^/   | /'
expect_call "$held" open-connection open-connection 401 certificate_denied
nh=$(field "$held" new-handshake new-handshake code)
[ "$nh" = handshake_failed ] || [ "$nh" = certificate_denied ] || fail "the denied SVID's new connection was served ($nh)"
expect_call "$held" after-rotation end 200
pass "certificate_denied on the open connection, the next handshake refused, the next SVID served"

# -- 7 ----------------------------------------------------------------------

step "7. https_spiffe: authenticated by the SPIRE Server's SVID, past the bootstrap CA's expiry"
# --force-recreate: compose does not count a change of a configs file as the
# service's, and the server would go on with its https_web configuration.
COMPOSE_FILE="$BASE_FILES:spire/docker-compose.https-spiffe-ci.yml" \
  docker compose --profile spire up -d --wait --no-deps --force-recreate spire-server
docker compose --profile spire exec -T spire-server /opt/spire/bin/spire-server bundle show -format pem > "$WORK/bundle.pem"
# SPIRE keeps a CA in its bundle for a while past its notAfter (the rotation
# steps make one), and a bootstrap PEM with an expired authority is refused
# (pem_expired): the bootstrap is the authorities still valid.
unexpired_authorities "$WORK/bundle.pem" "$WORK/bootstrap.pem" || fail "the SPIRE Server's bundle has no authority still valid"
docker compose cp "$WORK/bootstrap.pem" control-plane:/tmp/e2e-bootstrap.pem
control source-spiffe /tmp/e2e-bootstrap.pem
wait_for 120 "the https_spiffe source ok" state_is ok
bootstrap_expiry=$(python3 -c '
import re, subprocess, sys
pems = re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", open(sys.argv[1]).read(), re.S)
ends = []
for pem in pems:
    out = subprocess.run(["openssl", "x509", "-noout", "-enddate", "-dateopt", "iso_8601"], input=pem, capture_output=True, text=True).stdout
    ends.append(out.strip().split("=", 1)[1])
print(max(ends))
' "$WORK/bootstrap.pem")
echo "   the bootstrap bundle's last CA expires $bootstrap_expiry"
expiry_epoch=$(python3 -c 'import datetime,sys; print(int(datetime.datetime.fromisoformat(sys.argv[1].replace("Z","+00:00")).timestamp()))' "$bootstrap_expiry")
while [ "$(date +%s)" -le $(( expiry_epoch + 60 )) ]; do
  out=$(pop call "$MTLS") || fail "a call failed before the bootstrap CA's expiry"
  sleep 60
done
[ "$(status_field '[x for x in s["sources"] if x["kind"] == "https_spiffe"][0]["verified_with"]')" = latest ] \
  || fail "the https_spiffe source is not verified with the latest bundle"
out=$(pop call "$MTLS")
expect_call "$out" call end 200
docker compose restart core >/dev/null
core_ready
# The restored snapshot is loaded (verified_with snapshot, snapshot_at) and
# fetched at once with its authorities (verified_with latest); past the
# bootstrap CA's expiry nothing else could verify the endpoint.
resumed_from_snapshot || fail "the restarted gateway did not resume from the snapshot: $(status_json)"
out=$(pop call "$MTLS")
expect_call "$out" call end 200
pass "fetching past the bootstrap CA's expiry (latest); after a restart, from the snapshot"

# -- 8 ----------------------------------------------------------------------

step "8. Envoy on the proxy listener: the forwarded-certificate self-test"
export COMPOSE_FILE="$BASE_FILES:spire/docker-compose.https-spiffe-ci.yml:spire/docker-compose.envoy-ci.yml"
docker compose run --rm --no-deps -v "$HERE/proxy_certs.py:/e2e/proxy_certs.py:ro" -e PYTHONPATH=/app \
  --entrypoint python install-ca /e2e/proxy_certs.py
docker compose --profile spire up -d --no-deps envoy
envoy_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NETWORK\").IPAddress}}" "$(docker compose --profile spire ps -q envoy)")
export BRUTOR_E2E_ENVOY_ADDRESS="$envoy_ip/32"
docker compose --profile spire up -d --wait --no-deps core
self_test() { ready_json | head -n 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["forwarded_certificate_self_test"]["state"])'; }
self_test_is() { [ "$(self_test)" = "$1" ]; }
wait_for 120 "the self-test passed" self_test_is passed
out=$(pop call "$ENVOY" --ca /run/brutor/ca/ca.crt)
printf '%s\n' "$out" | sed 's/^/   | /'
expect_call "$out" call end 200
[ "$(level_of "$(field "$out" call end run)")" = workload_pop ] || fail "a certificate through Envoy is not at workload_pop"
pass "passed; an X.509-SVID through Envoy at workload_pop"
BRUTOR_E2E_ENVOY_CONFIG=envoy.forward-only.yaml docker compose --profile spire up -d --no-deps --force-recreate envoy
wait_for 360 "the self-test failed" self_test_is failed
ready=$(ready_json)
[ "$(printf '%s\n' "$ready" | tail -n 1)" = 503 ] || fail "readiness is not 503 with the canary intact"
grep -q forwarded_certificate_canary_intact <<<"$ready" || fail "readiness does not name the intact canary"
pop svid-pem > "$WORK/victim.pem"
out=$(BRUTOR_E2E_ENVOY_CONFIG=envoy.forward-only.yaml pop call "$ENVOY" --ca /run/brutor/ca/ca.crt --xfcc /work/victim.pem || true)
printf '%s\n' "$out" | sed 's/^/   | /'
expect_call "$out" call models 503 FORWARDED_CERTIFICATE_UNAVAILABLE
pass "a proxy that passes the header through: self-test failed, not ready, a forged header refused 503"

step "Passed"
