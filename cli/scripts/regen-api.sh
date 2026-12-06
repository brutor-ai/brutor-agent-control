#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# =============================================================================
# The end-to-end regeneration after an API change, in the one order that
# works: the servers' recorded documents first, then the CLI's client.
#
#   1. control plane: the Community document
#      (control-plane/tests/fixtures/openapi_snapshot_community.json) and,
#      where this tree has the Enterprise package, the Enterprise document
#      and its export;
#   2. core gateway: its document (core-gateway/tests/fixtures/openapi_snapshot.json)
#      and its export (core-gateway/openapi/proxy-openapi.json);
#   3. the CLI: `cargo xtask codegen` writes crates/brutor-api/src/generated/
#      from the documents and cli/api-coverage.yaml. It refuses, and names
#      what to do, when an operation is not classified in the ledger or a
#      refusal recorded there no longer holds (or a new one is not recorded):
#      edit the ledger and run this script again with --codegen-only;
#   4. the CLI's reference docs: `cargo xtask docs` writes cli/docs/generated/
#      (the API operations each command calls come from the ledger and the
#      documents).
#
# Review the diff of the documents, the ledger and the client together and
# commit them in one change: `cargo xtask codegen --check` (cli.yml) fails a
# pull request whose client lags its documents.
#
#   cli/scripts/regen-api.sh                  all four steps
#   cli/scripts/regen-api.sh --codegen-only   steps 3 and 4 alone
#   cli/scripts/regen-api.sh --dry-run        print the steps, run nothing
#   cli/scripts/regen-api.sh --scratch DIR    record the Community documents
#                                             into DIR (same relative paths) and
#                                             run the generator against them,
#                                             writing the client to DIR/generated:
#                                             no committed file is touched. Proves
#                                             what a change would bind before the
#                                             recorded documents are regenerated.
#
# PYTHON names the interpreter with the control plane installed
# (`pip install -e "control-plane[dev]"`, and `-e control-plane/enterprise`
# for the Enterprise document); default: control-plane/.venv/bin/python,
# else python3. No database or other service is needed.
# =============================================================================
set -euo pipefail

CLI="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$CLI/.." && pwd)"
CODEGEN_ONLY=0
DRY_RUN=0
SCRATCH=""
usage() { echo "usage: $0 [--codegen-only] [--dry-run] | --scratch DIR" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --codegen-only) CODEGEN_ONLY=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --scratch) [ $# -ge 2 ] || usage; SCRATCH="$2"; shift ;;
    *) usage ;;
  esac
  shift
done

PYTHON="${PYTHON:-}"
if [ -z "$PYTHON" ]; then
  if [ -x "$ROOT/control-plane/.venv/bin/python" ]; then PYTHON="$ROOT/control-plane/.venv/bin/python"; else PYTHON=python3; fi
fi

# step DIR ENV... -- COMMAND...: prints the step, runs it unless --dry-run.
step() {
  local dir="$1"; shift
  local envs=()
  while [ "$1" != "--" ]; do envs+=("$1"); shift; done
  shift
  echo "==> (cd ${dir#"$ROOT"/} && ${envs[*]:+${envs[*]} }$*)"
  [ "$DRY_RUN" = 1 ] && return 0
  (cd "$dir" && env ${envs[@]+"${envs[@]}"} "$@")
}

if [ -n "$SCRATCH" ]; then
  [ "$CODEGEN_ONLY" = 0 ] && [ "$DRY_RUN" = 0 ] || usage
  mkdir -p "$SCRATCH"
  SCRATCH="$(cd "$SCRATCH" && pwd)"
  case "$SCRATCH/" in "$ROOT"/*) echo "--scratch DIR must be outside the repository" >&2; exit 2 ;; esac
  CP_DOC="$SCRATCH/control-plane/tests/fixtures/openapi_snapshot_community.json"
  CORE_DOC="$SCRATCH/core-gateway/tests/fixtures/openapi_snapshot.json"
  rm -f "$CP_DOC" "$CORE_DOC"
  mkdir -p "$(dirname "$CP_DOC")"
  echo "==> (cd control-plane && $PYTHON) record the Community document into $CP_DOC"
  (cd "$ROOT/control-plane" && "$PYTHON" -c '
import sys
import tests.conftest  # the environment the application reads
from tests.app_factory import create_community_app
from tests.openapi_documents import canonicalize
open(sys.argv[1], "w", encoding="utf-8").write(canonicalize(create_community_app().openapi()))
' "$CP_DOC")
  echo "==> (cd core-gateway && BRUTOR_OPENAPI_SNAPSHOT_TO=$CORE_DOC cargo test --locked --test openapi_snapshot_tests openapi_surface_snapshot)"
  # The test records the document and then fails, as a regeneration does:
  # the recording is what counts.
  (cd "$ROOT/core-gateway" && BRUTOR_OPENAPI_SNAPSHOT_TO="$CORE_DOC" \
    cargo test --locked --test openapi_snapshot_tests openapi_surface_snapshot >"$SCRATCH/core-record.log" 2>&1) || true
  [ -s "$CORE_DOC" ] || { echo "the core document was not recorded: see $SCRATCH/core-record.log" >&2; exit 1; }
  echo "==> (cd cli && cargo xtask codegen --documents $SCRATCH --out $SCRATCH/generated)"
  (cd "$CLI" && cargo xtask codegen --documents "$SCRATCH" --out "$SCRATCH/generated")
  exit 0
fi

if [ "$CODEGEN_ONLY" = 0 ]; then
  step "$ROOT/control-plane" BRUTOR_UPDATE_COMMUNITY_OPENAPI_SNAPSHOT=1 -- \
    "$PYTHON" -m pytest -q tests/test_community_openapi_snapshot.py
  if [ -d "$ROOT/control-plane/enterprise/tests" ]; then
    step "$ROOT/control-plane" BRUTOR_UPDATE_OPENAPI_SNAPSHOT=1 BRUTOR_EXPORT_OPENAPI=1 -- \
      "$PYTHON" -m pytest -q enterprise/tests/test_openapi_snapshot.py
  fi
  # The core test records the document and its export, then fails on
  # purpose (a recording run is never a passing run): its failure is not the
  # script's. The run after it, without the switches, is the check that the
  # recording holds.
  step "$ROOT/core-gateway" BRUTOR_UPDATE_OPENAPI_SNAPSHOT=1 BRUTOR_EXPORT_OPENAPI=1 -- \
    cargo test --locked --test openapi_snapshot_tests || true
  step "$ROOT/core-gateway" -- cargo test --locked --test openapi_snapshot_tests
fi
step "$CLI" -- cargo xtask codegen
step "$CLI" -- cargo xtask docs

[ "$DRY_RUN" = 1 ] && exit 0
echo "==> changed:"
git -C "$ROOT" status --short -- \
  control-plane/tests/fixtures/openapi_snapshot_community.json \
  control-plane/enterprise/tests/fixtures control-plane/enterprise/openapi \
  core-gateway/tests/fixtures/openapi_snapshot.json core-gateway/openapi \
  cli/api-coverage.yaml cli/crates/brutor-api/src/generated cli/docs/generated
