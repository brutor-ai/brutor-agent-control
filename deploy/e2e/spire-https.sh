#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# The spire profile of the Community package, end to end, with a stub model:
# no provider and no provider key. It runs the package's own start script as
# a person does (deploy/compose/docker-start.sh), so what it proves is what a
# download does:
#
#   1. the stack starts; a stub model (deploy/e2e/stub_model.py) joins its
#      network and is registered as the tenant's one model with its
#      credential (the seeded models have no key), the one register.sh
#      assigns;
#   2. the Control Plane refuses a SPIFFE issuer over plain http, and an https
#      issuer whose keys are on plain http (422 idp_preset_invalid);
#   3. ./docker-start.sh --with-spire: the SPIRE Server with its bundle endpoint on
#      https://spire-server:8444 and the OIDC Discovery Provider on
#      https://spire-oidc:8443, both under the installation's CA, the SPIRE
#      Agent, the registration of the https issuer with the bundle endpoint
#      as its trust bundle source, the AI System and the identity; the sample
#      agent exchanges its JWT-SVID at /v1/auth/token (verified against the
#      bundle's JWT keys), makes a governed call to the stub model with the
#      Brutor token, ends its run, and the run reports the credential level
#      `workload`;
#   4. the bundle and the discovery document are served over TLS only, and
#      verify against the installation's CA and nothing else;
#   5. the bundle endpoint's certificate replaced by one of an unknown CA: the
#      core's next fetch of the bundle fails on it (the source's last error;
#      the issuer in grace, still serving its last bundle); the install-ca job
#      then signs a good one again by itself, the core fetches again and the
#      issuer is ok.
#
# Run it from a clone, with python3 the Python 3.14 the SDK's release build
# runs on and its build tools installed (python3 -m pip install
# --require-hashes -r sdk/python/brutor-agent-auth/build-requirements.txt).
# COMPOSE_FILE in the environment chooses the images:
# with docker-compose.yml:docker-compose.build.yml (CI) every Brutor image is
# built from this checkout. It writes the package's .env (the start script
# fills the empty secrets), so run it in a checkout you do not start the
# package from, and on a machine with no other Brutor stack: it uses the
# network brutor-network and the package's ports. Everything it started,
# with the volumes, is removed at the end (BRUTOR_E2E_KEEP=1 keeps it).
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
cd "$ROOT/deploy/compose"

ISSUER=https://spire-oidc:8443
STUB=brutor-e2e-stub-model
STUB_URL="http://$STUB:8080/v1"
WHEELS=spire/sample-agent/wheels
NETWORK=brutor-network

step() { printf '\n== %s\n' "$*"; }
pass() { printf '   ok: %s\n' "$*"; }
fail() { printf '\nFAILED: %s\n' "$*" >&2; exit 1; }

# The stub model's key: the gateway stores it as the model's provider key,
# and the stub answers no one else. Passed by name, never on a command line.
STUB_MODEL_KEY=$(python3 -c 'import secrets; print("stub-" + secrets.token_hex(24))')
export STUB_MODEL_KEY
# The core and the control plane may reach the stub (a private address).
export BRUTOR_OUTBOUND_ALLOW_HOSTS="witness,$STUB"
# The sample agent takes the first model the gateway lists for its Brutor
# token: no model is named, so the run proves the agent's model list.
export SPIRE_SAMPLE_MODEL=

# A command that would wait for ever (a stuck build, a container that never
# answers) fails here, with the stack's state and logs (finish, below), instead
# of running into the CI job's timeout, which cancels the job and leaves no
# word of where it stood: bounded <seconds> <command...>. GNU timeout ends the
# command's whole process group; where there is none (macOS without
# coreutils), the command runs unbounded.
TIMEOUT_BIN=$(command -v timeout || command -v gtimeout || true)
bounded() {
  local limit=$1 status=0
  shift
  if [ -z "$TIMEOUT_BIN" ]; then
    "$@"
    return
  fi
  "$TIMEOUT_BIN" --kill-after=30 "$limit" "$@" || status=$?
  if [ "$status" -eq 124 ] || [ "$status" -eq 137 ]; then
    fail "did not finish within ${limit}s: $*"
  fi
  return "$status"
}

# The administrator's authenticator app (person.py) lives in the control plane's
# container, and a container that is made again has an empty /tmp: the account
# then asks for a code nobody can give any more. So the run keeps the file
# itself, readable by its owner alone, and gives it back to the new container.
AUTHENTICATOR=/tmp/e2e_control_plane.authenticator
kept_authenticator=""
keep_authenticator() {
  kept_authenticator=$(mktemp)
  docker compose exec -T control-plane cat "$AUTHENTICATOR" >"$kept_authenticator"
  [ -s "$kept_authenticator" ] || fail "the control plane's container holds no authenticator to keep"
}
give_back_authenticator() {
  docker compose exec -T control-plane sh -c "umask 077; cat >$AUTHENTICATOR" <"$kept_authenticator"
}

built_wheel=""
spire_log=""
finish() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- state and logs, for the failure above"
    docker compose --profile spire ps --all || true
    docker compose --profile spire logs --no-color --tail 120 \
      core control-plane install-ca spire-server spire-oidc spire-agent || true
    docker logs --tail 50 "$STUB" 2>&1 || true
  fi
  [ -z "$built_wheel" ] || rm -f "$built_wheel"
  [ -z "$spire_log" ] || rm -f "$spire_log"
  [ -z "$kept_authenticator" ] || rm -f "$kept_authenticator"
  if [ "${BRUTOR_E2E_KEEP:-0}" != "1" ]; then
    docker rm -f "$STUB" >/dev/null 2>&1 || true
    docker compose --profile spire down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  exit "$status"
}
trap finish EXIT

sample_agent() {  # the sample agent's output; its status in $sample_status
  # --no-deps: everything it needs runs already, and starting its
  # dependencies would run the install-ca job, which replaces a certificate of
  # another CA by itself (the steps below plant one, then check that).
  set +e
  sample_output=$(bounded 300 docker compose --profile spire run --rm --no-deps spire-sample-agent 2>&1)
  sample_status=$?
  set -e
  printf '%s\n' "$sample_output" | sed 's/^/   | /'
}

# The image installs the SDK only by the sha256 spire/sample-agent/sdk.txt
# pins: the wheel of the SDK's release build (reproducible), which any other
# build of it is not. Checked here, so a stale pin fails with its reason.
step "The SDK's wheel for the sample agent, by the SDK's release build of this checkout"
python3 spire/sample-agent/wheels/build.py >/dev/null
built_wheel=$(ls "$WHEELS"/brutor_agent_auth-*.whl)
built_sha256=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$built_wheel")
grep -q -- "--hash=sha256:$built_sha256" spire/sample-agent/sdk.txt \
  || fail "the release build's wheel has the sha256 $built_sha256; spire/sample-agent/sdk.txt pins another (after a change to the SDK, pin the one the build prints)"
pass "$(basename "$built_wheel"), sha256 $built_sha256: the one sdk.txt pins"

step "The stack, by the package's start script"
# Its output (every image's build) stays in the log: a start that stalls is
# seen where it stalled. An hour bounds it (a cold build from source takes
# about 40 minutes on a hosted runner).
bounded 3600 ./docker-start.sh
pass "every service healthy"

step "The stub model on $NETWORK"
python_image=$(sed -n 's/^FROM \(python:[^ ]*\)$/\1/p' spire/sample-agent/Dockerfile)
[ -n "$python_image" ] || fail "no pinned python image in spire/sample-agent/Dockerfile"
docker rm -f "$STUB" >/dev/null 2>&1 || true
docker run -d --name "$STUB" --network "$NETWORK" --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --user 65534:65534 -e STUB_MODEL_KEY \
  -v "$HERE/stub_model.py:/stub/stub_model.py:ro" "$python_image" python -I /stub/stub_model.py >/dev/null
for _ in $(seq 1 30); do
  docker compose exec -T core curl -fsS "http://$STUB:8080/health" >/dev/null 2>&1 && break
  sleep 1
done
docker compose exec -T core curl -fsS "http://$STUB:8080/health" >/dev/null || fail "the stub model does not answer"
docker compose cp "$HERE/person.py" control-plane:/tmp/e2e_person.py
docker compose cp "$HERE/control_plane.py" control-plane:/tmp/e2e_control_plane.py
docker compose exec -T -e STUB_MODEL_KEY control-plane python -I /tmp/e2e_control_plane.py model "$STUB_URL"
pass "registered"

step "A SPIFFE issuer over plain http is refused"
docker compose exec -T control-plane python -I /tmp/e2e_control_plane.py refuse-http

step "./docker-start.sh --with-spire"
# Compose makes the control plane's container again when its image is another
# one, which a second build gives on some machines and not on others. Here it is
# always made again, so the run is the same everywhere.
keep_authenticator
docker compose rm --stop --force control-plane >/dev/null
set +e
# Shown as it runs, and kept for the checks below.
spire_log=$(mktemp)
bounded 1200 ./docker-start.sh --with-spire 2>&1 | tee "$spire_log" | sed 's/^/   | /'
spire_status=${PIPESTATUS[0]}
set -e
spire_output=$(cat "$spire_log")
[ "$spire_status" -eq 0 ] || fail "./docker-start.sh --with-spire exited $spire_status"
for expected in \
  "Starting SPIRE (trust domain brutor.local, issuer $ISSUER, bundle https://spire-server:8444)" \
  "issuer $ISSUER: registered" \
  "trust bundle source https://spire-server:8444: added (https_web" \
  "workload identity: spiffe://brutor.local/sample-agent" \
  "exchanged at /v1/auth/token for a Brutor token" \
  "model: brutor-e2e-stub, HTTP 200"; do
  grep -qF -- "$expected" <<<"$spire_output" || fail "not in the output: $expected"
done
grep -qxF -- "  models assigned to the AI System: brutor-e2e-stub" <<<"$spire_output" \
  || fail "register.sh did not assign the stub model, and it alone"
grep -qE -- "credential level of run [^ ]+: workload( |$)" <<<"$spire_output" \
  || fail "the run did not report the credential level workload"
grep -q -- "http://spire-oidc" <<<"$spire_output" && fail "an http issuer was named"
stats=$(docker compose exec -T core curl -fsS "http://$STUB:8080/stats")
python3 -c 'import json,sys; s=json.loads(sys.argv[1]); assert s["completions"] >= 1 and s["refused"] == 0, s' "$stats" \
  || fail "the stub model's count: $stats (a refusal means the gateway forwarded another credential)"
pass "registered over https, exchanged, called the stub model ($stats), level workload"

step "The discovery document: TLS only, under the installation's CA"
discovery=$(docker compose exec -T core curl -fsS --cacert /run/brutor/ca/ca.crt "$ISSUER/.well-known/openid-configuration")
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
assert d["issuer"] == sys.argv[2] and d["jwks_uri"] == sys.argv[2] + "/keys", d
' "$discovery" "$ISSUER" || fail "the discovery document names another issuer: $discovery"
pass "issuer $ISSUER, keys $ISSUER/keys, verified against /run/brutor/ca/ca.crt"
bundle=$(docker compose exec -T core curl -fsS --cacert /run/brutor/ca/ca.crt https://spire-server:8444)
python3 -c '
import json, sys
b = json.loads(sys.argv[1])
kinds = {k.get("use") for k in b["keys"]}
assert {"x509-svid", "jwt-svid"} <= kinds, kinds
' "$bundle" || fail "the bundle endpoint does not serve the X.509 and JWT authorities: $bundle"
set +e
docker compose exec -T core curl -sS -o /dev/null https://spire-server:8444 2>/dev/null
bundle_roots=$?
set -e
[ "$bundle_roots" -eq 60 ] || fail "the system's roots alone did not refuse the bundle endpoint (curl exit $bundle_roots)"
pass "the bundle at https://spire-server:8444: X.509 and JWT authorities, under the installation's CA only"
set +e
docker compose exec -T core curl -sS -o /dev/null "$ISSUER/keys" 2>/dev/null
system_roots=$?
docker compose exec -T core curl -sS -o /dev/null "http://spire-oidc:8008/keys" 2>/dev/null
plain_old=$?
plain_status=$(docker compose exec -T core curl -sS -o /dev/null -w '%{http_code}' "http://spire-oidc:8443/keys" 2>/dev/null)
set -e
[ "$system_roots" -eq 60 ] || fail "the system's roots alone did not refuse the certificate (curl exit $system_roots)"
[ "$plain_old" -ne 0 ] || fail "spire-oidc answers plain http on 8008"
[ "$plain_status" = "400" ] || fail "spire-oidc answered plain http on 8443 with $plain_status"
pass "refused without the CA (curl exit 60); no plain http on 8008; plain http on 8443 is 400"

step "A certificate of an unknown CA on the bundle endpoint is refused"
docker compose cp "$HERE/person.py" control-plane:/tmp/e2e_person.py
docker compose cp "$HERE/control_plane.py" control-plane:/tmp/e2e_control_plane.py
give_back_authenticator
source_error() {
  docker compose exec -T control-plane python -I /tmp/e2e_control_plane.py status \
    | python3 -c 'import json,sys; s=json.load(sys.stdin); print(s["state"], s["sources"][0].get("last_error") or "-")'
}
bounded 300 docker compose run --rm --no-deps --entrypoint python install-ca -c '
import os
from cryptography.hazmat.primitives import serialization
from app.services import install_ca as tls

ca_key, ca = tls.make_ca("An unknown CA")
key, cert = tls.make_server(ca_key, ca, ["spire-server"])
pem_key = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
for name, data, mode in (("server.key", pem_key, 0o400), ("server.crt", cert.public_bytes(serialization.Encoding.PEM), 0o444)):
    path = "/tls/servers/spire-server/" + name
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    os.write(fd, data)
    os.close(fd)
    os.chown(path + ".tmp", 1000, 1000)
    os.replace(path + ".tmp", path)
print("   spire-server now serves a certificate of an unknown CA")
'
bounded 300 docker compose --profile spire restart spire-server >/dev/null
seen=""
for _ in $(seq 1 80); do   # the next refresh: the endpoint's hint, five minutes
  seen=$(source_error)
  case "$seen" in grace\ *) [ "${seen#grace }" != "-" ] && break ;; esac
  sleep 5
done
printf '   | %s\n' "$seen"
case "$seen" in grace\ -|"") fail "the core did not report the failed fetch (state and last error: $seen)" ;; grace\ *) ;; *) fail "the issuer is not in grace: $seen" ;; esac
sample_agent
[ "$sample_status" -eq 0 ] || fail "the last good bundle was not kept within the grace period"
pass "the fetch refused ($seen); the last bundle still served within the grace period"

step "The install-ca job signs a good certificate again"
renewed=$(bounded 300 docker compose run --rm install-ca)
printf '%s\n' "$renewed" | sed 's/^/   | /'
grep -q -- "install-ca: spire-server" <<<"$renewed" || fail "install-ca did not replace the certificate"
bounded 300 docker compose --profile spire restart spire-server >/dev/null
for _ in $(seq 1 80); do
  seen=$(source_error)
  [ "${seen%% *}" = ok ] && break
  sleep 5
done
[ "${seen%% *}" = ok ] || fail "the issuer is not ok again: $seen"
sample_agent
[ "$sample_status" -eq 0 ] || fail "the sample agent failed after the certificate was signed again"
pass "the bundle fetched again, the issuer ok, the call succeeds"

step "Passed"
