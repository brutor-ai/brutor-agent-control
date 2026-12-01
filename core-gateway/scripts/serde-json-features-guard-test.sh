#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Tests of scripts/serde-json-features-guard.sh. Each case runs the guard on
# a scratch copy of the gateway layout with a stand-in `cargo` that prints the
# serde_json feature tree the case gives for each workspace, and checks the
# guard's verdict.
#
#   scripts/serde-json-features-guard-test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
guard="$here/serde-json-features-guard.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/bin"
cat >"$work/bin/cargo" <<'EOF'
#!/usr/bin/env bash
# Stand-in for `cargo tree -i serde_json`: the features listed in
# ./.features of the current workspace, in cargo tree's own form.
for f in $(cat .features); do
  echo "├── serde_json feature \"$f\""
done
EOF
chmod +x "$work/bin/cargo"

pass=0
fail=0

# case <name> <expect: ok|fail> <community features> <enterprise features|-> [allowed file text]
case_() {
  local name=$1 expect=$2 community=$3 enterprise=$4 allowed=${5-}
  local root="$work/$name"
  mkdir -p "$root/scripts"
  cp "$guard" "$root/scripts/"
  if [ -n "$allowed" ]; then
    printf '%s\n' "$allowed" >"$root/scripts/serde_json_features.allowed"
  else
    cp "$here/serde_json_features.allowed" "$root/scripts/"
  fi
  touch "$root/Cargo.toml"
  echo "$community" >"$root/.features"
  if [ "$enterprise" != "-" ]; then
    mkdir -p "$root/enterprise"
    touch "$root/enterprise/Cargo.toml"
    echo "$enterprise" >"$root/enterprise/.features"
  fi
  local got=ok out
  out=$(PATH="$work/bin:$PATH" "$root/scripts/serde-json-features-guard.sh" 2>&1) || got=fail
  if [ "$got" = "$expect" ]; then
    pass=$((pass + 1))
  else
    fail=$((fail + 1))
    echo "FAIL $name: expected $expect, got $got" >&2
    echo "$out" | sed 's/^/    /' >&2
  fi
}

base="default float_roundtrip raw_value std"

# The recorded sets, as they are today.
case_ recorded-sets ok "$base" "alloc $base"
case_ community-alone ok "$base" -
# The Enterprise-only feature is not allowed in the Community binary.
case_ enterprise-feature-in-community fail "alloc $base" "alloc $base"
# Nor may it go missing from the Enterprise binary unnoticed: the set is exact.
case_ enterprise-feature-missing fail "$base" "$base"
# A feature nobody recorded fails in either workspace.
case_ unrecorded-feature-community fail "preserve_order $base" "alloc $base"
case_ unrecorded-feature-enterprise fail "$base" "arbitrary_precision alloc $base"
# std stays on in both binaries: alloc alone would build serde_json without
# the standard library.
case_ enterprise-without-std fail "$base" "alloc default float_roundtrip raw_value"
case_ community-without-std fail "default float_roundtrip raw_value" "alloc $base"
# Even an allowed file that dropped std is refused: std is required by the
# guard itself, not only by the list.
case_ allowed-file-without-std fail "default raw_value" "alloc default raw_value" \
  "$(printf 'default\nraw_value\nalloc enterprise\n')"
# A scope other than community or enterprise is a typo, not a third binary.
case_ unknown-scope fail "$base" "alloc $base" \
  "$(printf 'default\nfloat_roundtrip\nraw_value\nstd\nalloc enterprize\n')"

echo "serde-json-features-guard-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
