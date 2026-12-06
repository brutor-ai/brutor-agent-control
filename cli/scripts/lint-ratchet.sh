#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# =============================================================================
# Lint-suppression ratchet of the CLI (the Core Gateway's model,
# core-gateway/scripts/lint-ratchet.sh).
#
# Counts `#[allow(...)]`, `#[expect(...)]`, their inner `#![...]` forms and
# `#[cfg_attr(..., allow|expect(...))]` per lint name in every Rust file of
# the CLI (the Community workspace and, where this tree carries it, the
# Enterprise one under enterprise/), and compares with the committed
# baseline. FAILS when a lint's count rises or a new lint appears; reports
# when one falls. Counts only ever go down. The CLI started at zero: the
# baseline is empty, and every suppression is new.
#
# A lint allowed in a manifest's `[lints]` table is a suppression too, and
# fails the check outright.
#
#   scripts/lint-ratchet.sh           check (CI: cli.yml)
#   scripts/lint-ratchet.sh --update  rewrite the baseline, ONLY after
#                                     removing suppressions, never to add one
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
BASELINE=scripts/lint-ratchet.baseline

# The Enterprise workspace: BRUTOR_ENTERPRISE_ROOT when given (and then it
# must hold Rust source: counting nothing is not a pass), else enterprise/
# when it is here. Without it the tree is the Community one alone, counted
# against the same baseline (there the check can only report).
ENTERPRISE_ROOT="${BRUTOR_ENTERPRISE_ROOT:-enterprise}"
if [ -n "${BRUTOR_ENTERPRISE_ROOT:-}" ] && [ -z "$(find "$ENTERPRISE_ROOT" -name '*.rs' -not -path '*/target/*' -print -quit 2>/dev/null)" ]; then
  echo "BRUTOR_ENTERPRISE_ROOT=$ENTERPRISE_ROOT holds no Rust source: the Enterprise workspace is not there"
  exit 1
fi
ALONE=1
[ -d "$ENTERPRISE_ROOT" ] && ALONE=0

ROOTS=(.)
[ "$ALONE" = 0 ] && [ "$ENTERPRISE_ROOT" != enterprise ] && ROOTS+=("$ENTERPRISE_ROOT")

while IFS= read -r manifest; do
  if awk '/^\[/{inl=($0 ~ /^\[(workspace\.)?lints(\.|\])/)} inl && /^[A-Za-z_:-]+ *= *(\{.*level *= *)?"(allow|expect)"/{found=1} END{exit !found}' "$manifest"; then
    echo "$manifest allows a lint in a [lints] table: a suppression, refused"
    exit 1
  fi
done < <(find "${ROOTS[@]}" -name Cargo.toml -not -path '*/target/*' | sort)

current() {
  find "${ROOTS[@]}" -name '*.rs' -not -path '*/target/*' -print0 \
    | xargs -0 grep -hoE '#!?\[(cfg_attr\([^]]*, *)?(allow|expect)\([^]]*\)' 2>/dev/null \
    | sed -E 's/.*(allow|expect)\(//; s/\).*//' \
    | tr ',' '\n' | sed -E 's/^ +| +$//g' | grep -v '^$' \
    | sort | uniq -c | awk '{print $2"\t"$1}' | sort || true
}

if [ "${1:-}" = "--update" ]; then
  if [ "$ALONE" = 1 ] && [ -s "$BASELINE" ]; then
    echo "the Enterprise workspace is not here: the baseline counts both, and is not rewritten from a Community tree alone"
    exit 1
  fi
  current > "$BASELINE"
  echo "baseline rewritten: $(awk -F'\t' '{s+=$2} END {print s+0}' "$BASELINE") suppressions"
  exit 0
fi

[ -f "$BASELINE" ] || { echo "missing $BASELINE"; exit 1; }

fail=0
while IFS=$'\t' read -r lint n; do
  [ -n "$lint" ] || continue
  base=$(awk -F'\t' -v l="$lint" '$1==l {print $2}' "$BASELINE")
  if [ -z "$base" ]; then
    echo "NEW suppression: $lint ($n): remove it"
    fail=1
  elif [ "$n" -gt "$base" ]; then
    echo "MORE suppressions of $lint: $base -> $n"
    fail=1
  elif [ "$n" -lt "$base" ] && [ "$ALONE" = 0 ]; then
    echo "fewer suppressions of $lint: $base -> $n (lower the baseline: --update)"
  fi
done < <(current)

total=$(current | awk -F'\t' '{s+=$2} END {print s+0}')
echo "lint suppressions: $total (baseline $(awk -F'\t' '{s+=$2} END {print s+0}' "$BASELINE"))"
exit $fail
