#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Run the GitHub CI jobs of this repository on this machine, before a push:
#
#   scripts/ci-local.sh --list                       # every job and matrix cell, classified
#   scripts/ci-local.sh                              # every job a pull request to main runs
#   scripts/ci-local.sh sdk-python                   # one workflow
#   scripts/ci-local.sh sdk-python/lint repository   # a job and a workflow
#   scripts/ci-local.sh 'sdk-dotnet/test[macos-15]'  # one matrix cell
#   scripts/ci-local.sh --help                       # every option
#
# Linux jobs run in `act` (brew install act) with the runner image pinned in
# scripts/ci_local.py; macOS jobs run natively on a Mac; the logs and the
# summary go to .scratch/ci-local/<run>/. It exits 1 when any job failed. A cell that
# passed is recorded (.scratch/ci-local/results/): run the same command again after an
# outage or Ctrl-C and only the other cells run (REUSED names the rest); --fresh runs all.
#
# The runner itself is scripts/ci_local.py. Its one dependency, PyYAML, is
# installed here by hash (scripts/ci-local-constraints.hashes.txt) into a
# virtual environment under the state directory, made once and reused.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
state="${CI_LOCAL_STATE_DIR:-$root/.scratch/ci-local}"
lock="$root/scripts/ci-local-constraints.hashes.txt"
venv="$state/venv"
python="${PYTHON:-python3}"

stamp="$venv/.lock-sha256"
want=$("$python" -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$lock")
if [ ! -x "$venv/bin/python" ] || [ "$(cat "$stamp" 2>/dev/null)" != "$want" ]; then
  rm -rf "$venv"
  mkdir -p "$state"
  "$python" -m venv "$venv"
  "$venv/bin/python" -m pip install --quiet --disable-pip-version-check --no-deps --require-hashes -r "$lock"
  echo "$want" > "$stamp"
fi

if [ -n "${CI_LOCAL_STATE_DIR:-}" ]; then
  set -- --state-dir "$CI_LOCAL_STATE_DIR" "$@"
fi
exec "$venv/bin/python" "$root/scripts/ci_local.py" "$@"
