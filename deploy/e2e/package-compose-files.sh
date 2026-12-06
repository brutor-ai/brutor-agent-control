#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# The COMPOSE_FILE for a copy of the Community package in a folder outside the
# checkout, as deploy/e2e/cli-e2e.sh runs ./docker-start.sh in a folder of its
# own:
#
#   package-compose-files.sh <the package's copy> <a folder for rendered files>
#
# prints the COMPOSE_FILE to start the copy with. COMPOSE_FILE in the
# environment (default docker-compose.yml) names the files, ':' between them:
#
#   - an absolute path is used as it is;
#   - docker-compose.yml is the copy's own;
#   - any other relative path is a file of the checkout's deploy/compose
#     (docker-compose.build.yml, which builds every Brutor image from it).
#
# Compose resolves the relative paths of every file it is given against the
# folder of the first, the copy: docker-compose.build.yml given as it is would
# build <copy>/../../control-plane, a folder outside both the copy and the
# checkout, not the checkout's control-plane/. So each file of the checkout is
# rendered by Compose where it lives, its paths resolved against its own folder
# and nothing else changed (variables and env files are left to the run, every
# profile's services kept), into the folder given, and the rendered file is
# the one COMPOSE_FILE names.
set -euo pipefail

[ "$#" -eq 2 ] || { echo "usage: $0 <package copy> <folder for rendered files>" >&2; exit 2; }
PACKAGE=$1
RENDERED=$2
SOURCE=$(cd "$(dirname "$0")/../compose" && pwd)
mkdir -p "$RENDERED"

files=()
n=0
IFS=: read -r -a given <<<"${COMPOSE_FILE:-docker-compose.yml}"
for f in "${given[@]}"; do
  case "$f" in
    /*) files+=("$f") ;;
    docker-compose.yml) files+=("$PACKAGE/docker-compose.yml") ;;
    *)
      [ -f "$SOURCE/$f" ] || { echo "$0: no such file of deploy/compose: $f" >&2; exit 1; }
      n=$((n + 1))
      out="$RENDERED/$n-$(basename "$f")"
      docker compose --project-directory "$SOURCE" -f "$SOURCE/$f" --env-file /dev/null --profile '*' \
        config --no-interpolate --no-env-resolution --no-normalize -o "$out" >/dev/null
      files+=("$out") ;;
  esac
done
(IFS=:; echo "${files[*]}")
