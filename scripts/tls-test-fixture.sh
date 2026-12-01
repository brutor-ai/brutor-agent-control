#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# The TLS-only Valkey and its CA for one test run (scripts/tls_test_fixture.py),
# with the Python library it needs installed by hash:
#
#   scripts/tls-test-fixture.sh up --dir DIR --port PORT [--name NAME] [--env-file FILE]
#   scripts/tls-test-fixture.sh down [--name NAME]
#
# `up` makes a virtual environment of its own in a temporary directory, installs
# cryptography (and cffi, pycparser) at the versions and hashes the Control
# Plane pins (control-plane/constraints.hashes.txt: the library its install-ca
# job runs with), wheels only, and runs the fixture there; the environment is
# removed afterwards. `down` needs no library. PYTHON names the interpreter
# (default python3).
#
# CI: `up --env-file "$GITHUB_ENV"`, with BRUTOR_TEST_TLS=required set on the
# job, so a test that finds no fixture fails.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fixture="$root/scripts/tls_test_fixture.py"
python="${PYTHON:-python3}"

if [ "${1:-}" != "up" ]; then
  exec "$python" "$fixture" "$@"
fi

venv="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/brutor-tls-fixture-venv.XXXXXX")"
trap 'rm -rf "$venv"' EXIT
requirements="$venv/requirements.txt"
"$python" -m venv "$venv/env"
grep -E '^(cffi|cryptography|pycparser)==' "$root/control-plane/constraints.hashes.txt" > "$requirements"
[ "$(wc -l < "$requirements")" -eq 3 ] || {
  echo "tls-test-fixture: control-plane/constraints.hashes.txt does not pin cffi, cryptography and pycparser" >&2
  exit 1
}
"$venv/env/bin/python" -m pip install --quiet --disable-pip-version-check --require-hashes \
  --only-binary :all: -r "$requirements"
"$venv/env/bin/python" "$fixture" "$@"
