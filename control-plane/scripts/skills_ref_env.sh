#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# The upstream reference validator `skills-ref`, pinned, in an isolated place.
#
#   scripts/skills_ref_env.sh <new directory>
#
# Fetches agentskills/agentskills at the commit the product conforms to into
# <new directory>/agentskills (read-only data: nothing in it is built or
# installed), and makes <new directory>/venv with skills-ref's dependencies
# only, from tests/agent_skills_upstream/skills-ref-requirements.txt (hashes
# required, wheels only). Prints the two variables the conformance test
# reads; `tests/test_skill_format_upstream.py` runs the validator with
# `python -I`, the source on its path, from a launcher outside the checkout.
set -euo pipefail

SHA=83021e2be457a9b6679148719c1f6074f0ad975e
REPO=https://github.com/agentskills/agentskills.git
DEST=${1:?usage: scripts/skills_ref_env.sh <new directory>}
HERE=$(cd "$(dirname "$0")/.." && pwd)
PYTHON=${PYTHON:-python3}

if [ -e "$DEST" ]; then
    echo "skills_ref_env: $DEST exists; give a new directory" >&2
    exit 2
fi
mkdir -p "$DEST"
DEST=$(cd "$DEST" && pwd)

git init -q "$DEST/agentskills"
git -C "$DEST/agentskills" remote add origin "$REPO"
git -C "$DEST/agentskills" fetch -q --depth 1 origin "$SHA"
git -C "$DEST/agentskills" -c advice.detachedHead=false checkout -q FETCH_HEAD
GOT=$(git -C "$DEST/agentskills" rev-parse HEAD)
if [ "$GOT" != "$SHA" ]; then
    echo "skills_ref_env: fetched $GOT, not $SHA" >&2
    exit 1
fi
chmod -R a-w "$DEST/agentskills/skills-ref/src"

"$PYTHON" -m venv "$DEST/venv"
"$DEST/venv/bin/python" -I -m pip install -q --disable-pip-version-check --require-hashes --no-deps \
    --only-binary=:all: -r "$HERE/tests/agent_skills_upstream/skills-ref-requirements.txt"

echo "export BRUTOR_SKILLS_REF_PYTHON=$DEST/venv/bin/python"
echo "export BRUTOR_SKILLS_REF_SRC=$DEST/agentskills/skills-ref/src"
