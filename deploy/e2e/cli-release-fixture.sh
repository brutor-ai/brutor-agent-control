#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# A release of the Brutor CLI for the end-to-end run (cli-e2e.sh), from
# binaries built from this checkout: the files the release workflow writes
# (cli/packaging/package.py: the archives, the two installers, SHA256SUMS),
# each signed with the installers' Sigstore stand-in
# (cli/packaging/tests/fake_sigstore.py) as the release workflow's identity at
# the tag of this version, and the stand-in's cosign beside them. So the run
# installs through the installer's whole verify path (the signature of
# SHA256SUMS and of the archive against that one identity, the checksum, the
# archive's members, the binary's version) without the release workflow's
# keyless signature, which only the publishing workflow can make.
#
#   cli-release-fixture.sh OUT TARGET=BINARY [TARGET=BINARY ...]
#
# TARGET is a package.py target (linux-x64, linux-arm64, darwin-universal).
# Writes OUT/release (pass it as BRUTOR_E2E_CLI_RELEASE) and OUT/cosign (pass
# "--cosign OUT/cosign" in BRUTOR_E2E_INSTALL_ARGS). python3 on PATH.
set -euo pipefail

[ $# -ge 2 ] || { echo "usage: $0 OUT TARGET=BINARY..." >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
PACKAGING="$ROOT/cli/packaging"
OUT=$1
shift
VERSION=$(tr -d '[:space:]' <"$ROOT/VERSION")
IDENTITY="https://github.com/brutor-ai/brutor-agent-control/.github/workflows/cli-publish.yml@refs/tags/v$VERSION"

rm -rf "$OUT/release"
mkdir -p "$OUT"
bins=()
for b in "$@"; do bins+=(--bin "$b"); done
SOURCE_DATE_EPOCH=$(git -C "$ROOT" log -1 --format=%ct) python3 "$PACKAGING/package.py" build --partial \
  --packagers "" --version "$VERSION" --out "$OUT/release" "${bins[@]}"
python3 - "$PACKAGING/tests" "$OUT/release" "$IDENTITY" <<'PY'
import os, sys
sys.path.insert(0, sys.argv[1])
import fake_sigstore
for name in sorted(os.listdir(sys.argv[2])):
    fake_sigstore.sign(os.path.join(sys.argv[2], name), sys.argv[3])
PY
LOG="$OUT/sigstore.log"
: >"$LOG"
cat >"$OUT/cosign" <<SH
#!/bin/sh
FAKE_SIGSTORE_LOG="$LOG" exec python3 "$PACKAGING/tests/fake_sigstore.py" cosign "\$@"
SH
chmod 755 "$OUT/cosign"
echo "release $VERSION in $OUT/release, signed as $IDENTITY by the stand-in; verifier $OUT/cosign"
