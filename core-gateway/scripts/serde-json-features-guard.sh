#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# The serde_json features of each gateway binary are the allowed ones,
# exactly: in the Community workspace and, when it is there, in enterprise/.
# A dependency that turns on another feature (preserve_order,
# arbitrary_precision, ...) would change how every crate in that binary
# reads, orders or prints JSON; it is isolated or replaced, never allowed
# here without a recorded decision.
#
# A line of the allowed file is a feature, optionally followed by the one
# binary it is allowed in (community or enterprise); without one it is
# allowed, and required, in both. Whatever the file says, serde_json's std
# feature stays on in both binaries.
#
#   scripts/serde-json-features-guard.sh           # check
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
allowed_file="$root/scripts/serde_json_features.allowed"

# allowed_for <community|enterprise>: the features the allowed file gives
# that binary, one per line.
allowed_for() {
  grep -vE '^\s*(#|$)' "$allowed_file" | while read -r feature scope rest; do
    if [ -n "${rest:-}" ] || { [ -n "${scope:-}" ] && [ "$scope" != community ] && [ "$scope" != enterprise ]; }; then
      echo "serde-json-features-guard: $allowed_file: bad line: $feature ${scope:-} ${rest:-}" >&2
      echo "!invalid"
      continue
    fi
    if [ -z "${scope:-}" ] || [ "$scope" = "$1" ]; then echo "$feature"; fi
  done | sort -u
}

features_of() {
  # Normal and build edges only: a dev-dependency never reaches the binary.
  (cd "$1" && cargo tree --locked -e features,no-dev -i serde_json) \
    | grep -oE 'serde_json feature "[a-z_]+"' | sed -E 's/.*"([a-z_]+)"/\1/' | sort -u
}

status=0
for workspace in "$root" "$root/enterprise"; do
  [ -f "$workspace/Cargo.toml" ] || continue
  name=${workspace#"$root"}; name=${name:-/}
  if [ "$workspace" = "$root" ]; then binary=community; else binary=enterprise; fi
  allowed=$(allowed_for "$binary")
  got=$(features_of "$workspace")
  if echo "$allowed" | grep -qx '!invalid'; then
    status=1
  elif ! echo "$got" | grep -qx std; then
    echo "serde-json-features-guard: $name: serde_json is built without its std feature" >&2
    status=1
  elif [ "$got" != "$allowed" ]; then
    echo "serde-json-features-guard: $name: serde_json features differ from $allowed_file" >&2
    diff <(echo "$allowed") <(echo "$got") | sed -n 's/^> /  added:   /p; s/^< /  missing: /p' >&2
    status=1
  else
    echo "serde-json-features-guard: $name: $(echo $got)"
  fi
done
exit $status
