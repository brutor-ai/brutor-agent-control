#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# The keyring's provider backends against their emulators, in both
# languages, and the cross-language test: a root the core's backend wraps is
# unwrapped by the Control Plane's, and the other way, for every backend.
#
#   LocalStack (AWS KMS), a Vault dev server (Transit) and Lowkey Vault
#   (Azure Key Vault) in containers on loopback; SoftHSM (PKCS#11) in the
#   bench container (interop/Dockerfile), where its module is.
#
# Passes: the core's tests (they write rust-<backend>.json), the Control
# Plane's (they unwrap those and write python-<backend>.json), the core's
# again (they unwrap those). Every emulator and every vector is required.
#
# Usage, from the repository root:
#   core-gateway/crates/brutor-keyring/interop/run.sh [--keep]
# Environment: PYTHON (the Control Plane's interpreter, default
# control-plane/.venv/bin/python), PORT_BASE (default 25690; the five ports
# from it), PREFIX (container names, default brutor-keyring-interop).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../../../.." && pwd)
CRATE=$ROOT/core-gateway/crates/brutor-keyring
PYTHON=${PYTHON:-$ROOT/control-plane/.venv/bin/python}
BASE=${PORT_BASE:-25690}
PREFIX=${PREFIX:-brutor-keyring-interop}
KEEP=${1:-}
OUT=$(mktemp -d)
ROOT_TOKEN=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
PIN=$(od -An -N4 -tu4 /dev/urandom | tr -d ' \n')

cleanup() {
  if [ "$KEEP" != "--keep" ]; then
    docker rm -f "$PREFIX-localstack" "$PREFIX-vault" "$PREFIX-lowkey" "$PREFIX-softhsm" >/dev/null 2>&1 || true
  fi
  rm -rf "$OUT"
}
trap cleanup EXIT

echo "== emulators"
docker run -d --name "$PREFIX-localstack" -e SERVICES=kms -p "127.0.0.1:$BASE:4566" localstack/localstack:4.4 >/dev/null
docker run -d --name "$PREFIX-vault" --cap-add IPC_LOCK -e "VAULT_DEV_ROOT_TOKEN_ID=$ROOT_TOKEN" \
  -p "127.0.0.1:$((BASE + 1)):8200" hashicorp/vault:1.18.3 >/dev/null
docker run -d --name "$PREFIX-lowkey" -e "LOWKEY_ARGS=--server.port=8443 --LOWKEY_VAULT_NAMES=-" \
  -p "127.0.0.1:$((BASE + 2)):8443" -p "127.0.0.1:$((BASE + 3)):8080" nagyesta/lowkey-vault:2.7.1 >/dev/null
docker build -q -t "$PREFIX-softhsm:bench" -f "$CRATE/interop/Dockerfile" "$CRATE/interop" >/dev/null
docker run -d --name "$PREFIX-softhsm" -v "$ROOT:/w" -v "$OUT:/out" -v "$PREFIX-target:/target" \
  -e CARGO_TARGET_DIR=/target "$PREFIX-softhsm:bench" sleep infinity >/dev/null

for _ in $(seq 1 90); do
  curl -sf "http://127.0.0.1:$BASE/_localstack/health" >/dev/null \
    && curl -sf "http://127.0.0.1:$((BASE + 1))/v1/sys/health" >/dev/null \
    && curl -sk -o /dev/null "https://localhost:$((BASE + 2))/ping" && break
  sleep 2
done
curl -sk -X POST "https://localhost:$((BASE + 2))/management/vault" -H 'content-type: application/json' \
  -d "{\"baseUri\":\"https://localhost:$((BASE + 2))\",\"recoveryLevel\":\"Recoverable+Purgeable\",\"recoverableDays\":90}" >/dev/null
echo | openssl s_client -connect "localhost:$((BASE + 2))" -servername localhost 2>/dev/null \
  | sed -n '/BEGIN CERT/,/END CERT/p' > "$OUT/lowkey-ca.pem"
docker exec "$PREFIX-softhsm" sh -c "mkdir -p /var/lib/softhsm/tokens && /w/core-gateway/crates/brutor-keyring/interop/softhsm-setup.sh /usr/lib/softhsm/libsofthsm2.so brutor-test $PIN"

export BRUTOR_TEST_KEYRING_BACKENDS=required
export BRUTOR_TEST_KEYRING_AWS_ENDPOINT=http://127.0.0.1:$BASE
export BRUTOR_TEST_KEYRING_VAULT_ADDR=http://127.0.0.1:$((BASE + 1))
export BRUTOR_TEST_KEYRING_VAULT_ROOT_TOKEN=$ROOT_TOKEN
export BRUTOR_TEST_KEYRING_AZURE_VAULT=https://localhost:$((BASE + 2))
export BRUTOR_TEST_KEYRING_AZURE_IDENTITY_ENDPOINT=http://localhost:$((BASE + 3))/metadata/identity/oauth2/token
export BRUTOR_TEST_KEYRING_AZURE_CA=$OUT/lowkey-ca.pem
export BRUTOR_TEST_KEYRING_INTEROP_DIR=$OUT/vectors
PK="-e BRUTOR_TEST_KEYRING_BACKENDS=required -e BRUTOR_TEST_KEYRING_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so \
    -e BRUTOR_TEST_KEYRING_PKCS11_TOKEN=brutor-test -e BRUTOR_TEST_KEYRING_PKCS11_PIN=$PIN \
    -e BRUTOR_TEST_KEYRING_INTEROP_DIR=/out/vectors"

rust_pass() {
  (cd "$ROOT/core-gateway" && cargo test --locked -p brutor-keyring --features providers,cose \
     --test providers_emulated --test providers_contract -- --test-threads 1 \
     --skip pkcs11_refuses_a_wrong_pin --skip pkcs11_on_softhsm)
  # shellcheck disable=SC2086
  docker exec $PK -e "BRUTOR_TEST_KEYRING_INTEROP=$1" -w /w/core-gateway "$PREFIX-softhsm" sh -c \
    'for t in pkcs11_on_softhsm pkcs11_refuses_a_wrong_pin; do cargo test --locked -q -p brutor-keyring --no-default-features --features pkcs11,cose --test providers_emulated $t -- --exact || exit 1; done'
}

echo "== the core, first pass (writes its vectors)"
BRUTOR_TEST_KEYRING_INTEROP=optional rust_pass optional
echo "== the Control Plane (unwraps the core's, writes its own)"
(cd "$ROOT/control-plane" && BRUTOR_TEST_KEYRING_INTEROP=required "$PYTHON" -m pytest -q -p no:cacheprovider \
   tests/test_keyring_providers.py tests/test_keyring_providers_emulated.py -k "not pkcs11")
# shellcheck disable=SC2086
docker exec $PK -e BRUTOR_TEST_KEYRING_INTEROP=required -w /w/control-plane "$PREFIX-softhsm" sh -c \
  '[ -x /venv/bin/python ] || { python3 -m venv /venv && /venv/bin/pip install -q pytest httpx pycryptodome cryptography python-pkcs11==0.10.1; }; /venv/bin/python -m pytest --noconftest -p no:cacheprovider -q tests/test_keyring_providers_emulated.py -k pkcs11'
echo "== the core, second pass (unwraps the Control Plane's)"
BRUTOR_TEST_KEYRING_INTEROP=required rust_pass required
echo "== vectors exchanged:"
ls "$OUT/vectors"
