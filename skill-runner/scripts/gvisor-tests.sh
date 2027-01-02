#!/bin/sh
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# =============================================================================
# The skill runner's sandbox under gVisor: the proof of the gvisor backend.
#
#   scripts/gvisor-tests.sh <image>
#
# <image>  the runner's image (built from skill-runner/Dockerfile)
#
# Needs a Docker daemon with the runsc runtime registered (`runsc install`).
# Without it the script fails: there is no skip.
#
# 1. The sandbox tests (tests/sandbox_exec.rs) are built in the image's own
#    build stage (the Dockerfile's Rust image, so the binaries match the
#    image's C library), then run INSIDE the runner's image under runsc with
#    the deployment's settings: user 10001, every capability dropped,
#    no-new-privileges, the packages' seccomp profile, read-only root, a tmpfs /tmp, and
#    BRUTOR_TEST_SANDBOX_BACKEND=gvisor, BRUTOR_TEST_SANDBOX=required. The
#    allowed-egress test reaches an HTTP server in another container on a
#    private network.
# 2. The image itself under runsc with BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor:
#    /health must answer 200, backend gvisor, every check passed.
# 3. Fail closed: the gvisor backend under runc, and the native backend under
#    runsc (whose process and memory limits gVisor does not hold), must each
#    answer 503 naming the check that failed and why.
#
# The working tree is mounted read-only into the containers at its own path
# (ROOT, default: the repository root), so ROOT must be a path the Docker
# daemon sees.
# =============================================================================
set -eu

IMAGE=${1:?usage: gvisor-tests.sh <image>}
HERE=$(cd "$(dirname "$0")/.." && pwd)
ROOT=${ROOT:-$(cd "$HERE/.." && pwd)}
RUNNER=$ROOT/skill-runner
TARGET=$RUNNER/target/gvisor
SECRET=$(od -An -N32 -tx1 /dev/urandom | tr -d " \n")
NET=brutor-gvisor-suite-$$
# The Dockerfile's Rust image; RUST_IMAGE may name the same image through a
# registry mirror (same digest).
RUST_IMAGE=${RUST_IMAGE:-$(sed -n 's/^FROM \(rust:[^ ]*\) AS chef$/\1/p' "$RUNNER/Dockerfile")}

fail() { echo "gvisor-tests: $*" >&2; exit 1; }

[ -n "$RUST_IMAGE" ] || fail "no Rust image in the Dockerfile"
docker info --format '{{json .Runtimes}}' | grep -q '"runsc"' \
  || fail "the Docker daemon has no runsc runtime (install gVisor and run: runsc install)"
docker run --rm --runtime=runsc "$IMAGE" --print-env > /dev/null \
  || fail "the image does not start under runsc"

cleanup() {
  docker rm -f "$NET-web" "$NET-runner" > /dev/null 2>&1 || true
  docker network rm "$NET" > /dev/null 2>&1 || true
}
trap cleanup EXIT

echo "== build the sandbox tests ($RUST_IMAGE)"
mkdir -p "$TARGET/cargo-registry"
docker run --rm -v "$ROOT:$ROOT" -v "$TARGET/cargo-registry:/usr/local/cargo/registry" \
  -w "$RUNNER" -e CARGO_TARGET_DIR="$TARGET" "$RUST_IMAGE" \
  sh -c 'cargo test --locked --no-run --test sandbox_exec --message-format=json > "$CARGO_TARGET_DIR/build.json"'
BIN=$(sed -n 's/.*"executable":"\([^"]*sandbox_exec-[^"]*\)".*/\1/p' "$TARGET/build.json" | tail -1)
[ -n "$BIN" ] && [ -x "$BIN" ] || fail "no sandbox_exec test binary"

echo "== an HTTP server on a private network (the allowed destination)"
docker network create "$NET" > /dev/null
docker run -d --name "$NET-web" --network "$NET" --entrypoint python3 "$IMAGE" \
  -m http.server 8080 --bind 0.0.0.0 > /dev/null
WEB=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$NET-web")
[ -n "$WEB" ] || fail "no address for the HTTP server"

# With the packages' seccomp profile, as the packages run it: gVisor holds a
# container's profile from release 20261123.1 on, and Docker's default refuses
# the sandbox's unshare there.
PROFILE=$ROOT/deploy/compose/skill-runner-seccomp.json
[ -f "$PROFILE" ] || fail "no seccomp profile at $PROFILE"
hardened="--cap-drop ALL --security-opt no-new-privileges:true --security-opt seccomp=$PROFILE --read-only --user 10001:10001"

echo "== the sandbox tests inside gVisor"
# shellcheck disable=SC2086
docker run --rm --runtime=runsc --network "$NET" $hardened \
  --tmpfs /tmp:size=512m,mode=1777 \
  -v "$ROOT:$ROOT:ro" -w "$RUNNER" \
  -e BRUTOR_TEST_SANDBOX=required -e BRUTOR_TEST_SANDBOX_BACKEND=gvisor \
  -e BRUTOR_TEST_EGRESS_TARGET="$WEB:8080" \
  --entrypoint "$BIN" "$IMAGE" --test-threads 4

# /health of the image started with `runtime` and `backend`: "<code> <body>".
# The process limit is the packages' gVisor overlay's, declared to the runner
# as there (it refuses to start under gvisor without it).
health() {
  runtime=$1 backend=$2
  docker rm -f "$NET-runner" > /dev/null 2>&1 || true
  # shellcheck disable=SC2086
  docker run -d --name "$NET-runner" --runtime="$runtime" --network "$NET" $hardened \
    --tmpfs /tmp:size=256m,mode=1777 --pids-limit 1024 \
    -e BRUTOR_SKILL_RUNNER_JWT_SECRET="$SECRET" \
    -e BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND="$backend" \
    -e BRUTOR_SKILL_RUNNER_PIDS_LIMIT=1024 \
    "$IMAGE" > /dev/null
  for _ in $(seq 1 30); do
    body=$(docker exec "$NET-runner" wget -q --content-on-error -O- http://127.0.0.1:8210/health 2>/dev/null || true)
    case $body in *'"checked_at":"'*) break ;; esac
    sleep 1
  done
  if docker exec "$NET-runner" wget -q -O /dev/null http://127.0.0.1:8210/health 2>/dev/null; then
    echo "200 $body"
  else
    echo "503 $body"
  fi
  docker logs "$NET-runner" > "$TARGET/runner-$runtime-$backend.log" 2>&1 || true
  docker rm -f "$NET-runner" > /dev/null
}

echo "== the image under runsc, gvisor backend: ready"
got=$(health runsc gvisor)
echo "$got"
case $got in 200\ *'"backend":"gvisor"'*) ;; *) fail "the gvisor backend under runsc is not ready" ;; esac
case $got in *'"fail'*) fail "a check failed" ;; esac

echo "== the image under runc, gvisor backend: fails closed"
got=$(health runc gvisor)
echo "$got"
case $got in 503\ *'"gvisor_runtime":"fail: '*'does not run under gVisor'*) ;; *) fail "the gvisor backend ran outside gVisor" ;; esac

echo "== the image under runsc, native backend: fails closed"
got=$(health runsc native)
echo "$got"
case $got in 503\ *'"resource_limits":"fail'*'BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor'*) ;; *) fail "the native backend did not name the gvisor backend under gVisor" ;; esac

echo "gvisor-tests: passed"
