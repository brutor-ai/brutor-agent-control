#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# The ratchet's own test: on a copy of the CLI tree it passes clean, and
# fails on each planted suppression (an outer, an inner and a cfg_attr
# allow, an expect, a manifest [lints] allow, one in the Enterprise
# workspace, and BRUTOR_ENTERPRISE_ROOT naming a directory with no source).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fresh() {
  rm -rf "$work/cli"
  mkdir -p "$work/cli"
  (cd "$here" && tar --exclude=./target -cf - .) | (cd "$work/cli" && tar -xf -)
}

must_pass() {
  if ! out=$("$work/cli/scripts/lint-ratchet.sh" 2>&1); then
    echo "FAIL: the clean tree failed the ratchet: $out"; exit 1
  fi
}

must_fail() { # name, expected text
  if out=$("$work/cli/scripts/lint-ratchet.sh" 2>&1); then
    echo "FAIL: plant '$1' passed the ratchet: $out"; exit 1
  fi
  case $out in *"$2"*) echo "ok: plant '$1' fails ($2)";; *) echo "FAIL: plant '$1' failed for another reason: $out"; exit 1;; esac
}

lib="crates/brutor-cli/src/lib.rs"

fresh; must_pass; echo "ok: the clean tree passes"
fresh; printf '\n#[allow(dead_code)]\nfn planted() {}\n' >> "$work/cli/$lib"; must_fail "outer allow" "NEW suppression: dead_code"
fresh; sed -i.bak '1s/^/#![allow(clippy::unwrap_used)]\n/' "$work/cli/$lib"; must_fail "inner allow" "NEW suppression: clippy::unwrap_used"
fresh; printf '\n#[cfg_attr(test, allow(unused))]\nfn planted() {}\n' >> "$work/cli/$lib"; must_fail "cfg_attr allow" "NEW suppression: unused"
fresh; printf '\n#[expect(dead_code)]\nfn planted() {}\n' >> "$work/cli/$lib"; must_fail "expect" "NEW suppression: dead_code"
fresh; printf '\n[lints.rust]\nunused = "allow"\n' >> "$work/cli/crates/brutor-cli/Cargo.toml"; sed -i.bak '/^\[lints\]$/,/^workspace = true$/d' "$work/cli/crates/brutor-cli/Cargo.toml"; must_fail "manifest lints allow" "allows a lint in a [lints] table"
fresh; sed -i.bak 's/^\[workspace\.lints\.rust\]$/[workspace.lints.rust]\nmissing_docs = { level = "allow", priority = 1 }/' "$work/cli/Cargo.toml"; grep -q '^missing_docs = { level = "allow"' "$work/cli/Cargo.toml"; must_fail "workspace lints allow" "allows a lint in a [lints] table"
fresh; mkdir -p "$work/cli/enterprise/src"; printf '#[allow(dead_code)]\nfn planted() {}\n' > "$work/cli/enterprise/src/lib.rs"; must_fail "Enterprise allow" "NEW suppression: dead_code"
fresh; mkdir -p "$work/empty"; if out=$(BRUTOR_ENTERPRISE_ROOT="$work/empty" "$work/cli/scripts/lint-ratchet.sh" 2>&1); then echo "FAIL: an empty Enterprise root passed: $out"; exit 1; fi; echo "ok: an empty BRUTOR_ENTERPRISE_ROOT fails"
echo "lint ratchet: every plant fails, the clean tree passes"
