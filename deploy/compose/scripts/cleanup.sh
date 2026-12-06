# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash

# The removal of an installation, for docker-cleanup.sh: the same file in both
# packages (scripts/cleanup.sh). Sourced, never run.
#
# It removes what this package made on this machine and nothing else, and
# lists all of it before it asks:
#
#   containers  every container of this Compose project (label
#               com.docker.compose.project), every profile's and overlay's;
#   volumes     every volume the package's Compose files name, and every one
#               of the project (THE DATA: the database, the keys, the media);
#   networks    every network the package's Compose files name, and every one
#               of the project;
#   images      every image the package's Compose files reference, the base
#               file with each overlay and every profile, resolved with this
#               folder's .env (registry, BRUTOR_VERSION): by its exact
#               name:tag (and name@digest when the file pins one), never by a
#               pattern, and never an image of anything else.
#
# It never runs `docker system prune`, `docker volume prune` or any other
# prune. An image another container still uses is not removed: the report
# says so, and the rest goes on.
#
# The caller sets CLEANUP_SCRIPT (its own name, for the messages) and may set
# CLEANUP_EXTRA_FILTERS: more filters (`docker ps`, `docker volume ls`,
# `docker network ls`) whose containers, volumes and networks are this
# installation's too (the Enterprise package's MCP deployments).

CLEANUP_FORCE=0
CLEANUP_EXTRA_FILTERS=(${CLEANUP_EXTRA_FILTERS[@]+"${CLEANUP_EXTRA_FILTERS[@]}"})

cleanup_usage() {
  echo "Usage: ${CLEANUP_SCRIPT:-./docker-cleanup.sh} [--force]"
  echo ""
  echo "Removes this installation: its containers, its volumes (all its data), its"
  echo "networks and the images its Compose files name. Lists them, then asks."
  echo "  --force   do not ask (scripts, CI). Without a terminal and without"
  echo "            --force nothing is removed."
}

cleanup_options() {
  local arg
  for arg in "$@"; do
    case "$arg" in
      --force) CLEANUP_FORCE=1 ;;
      -h | --help) cleanup_usage; exit 0 ;;
      *) echo "${CLEANUP_SCRIPT:-./docker-cleanup.sh}: unknown option: $arg" >&2
         cleanup_usage >&2
         exit 2 ;;
    esac
  done
}

# The files the installation was started with: COMPOSE_FILE's (an overlay
# such as docker-compose.gvisor.yml), else docker-compose.yml.
cleanup_base_files() {
  if [ -n "${COMPOSE_FILE:-}" ]; then
    echo "${COMPOSE_FILE//:/ }"
  else
    echo "docker-compose.yml"
  fi
}

# The package's Compose files: the base files alone, then with each overlay
# beside them (the source-build file is not an overlay of the package's own:
# it names the same images, built here).
cleanup_file_sets() {
  local base f
  base=$(cleanup_base_files)
  echo "$base"
  for f in docker-compose.*.yml; do
    [ -f "$f" ] || continue
    case "$f" in docker-compose.build.yml) continue ;; esac
    case " $base " in *" $f "*) continue ;; esac
    echo "$base $f"
  done
}

# Every profile a Compose file of the package names.
cleanup_profiles() {
  awk '
    /^[ ]+profiles:[ ]*\[/ {
      line = $0; sub(/.*\[/, "", line); sub(/\].*/, "", line)
      n = split(line, p, ",")
      for (i = 1; i <= n; i++) { v = p[i]; gsub(/[ "\x27]/, "", v); if (v != "") print v }
      next
    }
    /^[ ]+profiles:[ ]*$/ { inlist = 1; next }
    # A comment or a blank line inside the list does not end it.
    inlist && /^[ ]*(#.*)?$/ { next }
    inlist && /^[ ]+-[ ]/ { v = $0; sub(/^[ ]+-[ ]+/, "", v); gsub(/[ "\x27]/, "", v); print v; next }
    { inlist = 0 }' docker-compose*.yml | sort -u
}

# `docker compose` with the files of set $1 and every profile, for reading the
# configuration. A required secret still empty in .env would stop Compose
# before it says anything: each one gets a stand-in for this read alone (it
# names no image, volume or network).
cleanup_compose_read() {
  local files=$1 flags=() f p var
  shift
  for f in $files; do flags+=(-f "$f"); done
  for p in $(cleanup_profiles); do flags+=(--profile "$p"); done
  (
    # shellcheck disable=SC2016 # the literal ${NAME:? of a Compose file
    while read -r var; do
      if [ -z "${!var:-}" ] && ! grep -Eq "^${var}=.+" .env 2>/dev/null; then
        export "$var=cleanup-read-only"
      fi
    done < <(grep -ho '\${[A-Z0-9_]*:?' docker-compose*.yml 2>/dev/null | sed 's/^\${//; s/:?$//' | sort -u)
    docker compose "${flags[@]}" "$@"
  )
}

# The names of the top-level section $1 (volumes, networks) of a configuration
# read from standard input: each entry's `name:`.
cleanup_section_names() {
  awk -v section="$1" '
    /^[A-Za-z_]+:/ { insection = ($0 ~ "^" section ":") ; next }
    insection && /^    name:/ { v = $2; gsub(/"/, "", v); print v }'
}

cleanup_inventory() {
  local set config
  CLEANUP_PROJECT=$(cleanup_compose_read "$(cleanup_base_files)" config 2>/dev/null | sed -n 's/^name: *//p' | head -n 1)
  CLEANUP_PROJECT=${CLEANUP_PROJECT:-${COMPOSE_PROJECT_NAME:-}}
  if [ -z "$CLEANUP_PROJECT" ]; then
    echo "ERROR: the Compose project of this folder could not be read (docker compose config). Run this from the package folder." >&2
    exit 1
  fi
  local images="" volumes="" networks="" f
  while read -r set; do
    config=$(cleanup_compose_read "$set" config 2>/dev/null) || continue
    images="$images
$(cleanup_compose_read "$set" config --images 2>/dev/null)"
    volumes="$volumes
$(echo "$config" | cleanup_section_names volumes)"
    networks="$networks
$(echo "$config" | cleanup_section_names networks)"
  done < <(cleanup_file_sets)
  volumes="$volumes
$(docker volume ls -q --filter "label=com.docker.compose.project=$CLEANUP_PROJECT" 2>/dev/null)"
  networks="$networks
$(docker network ls --format '{{.Name}}' --filter "label=com.docker.compose.project=$CLEANUP_PROJECT" 2>/dev/null)"
  CLEANUP_CONTAINERS=$(docker ps -a --format '{{.Names}}' --filter "label=com.docker.compose.project=$CLEANUP_PROJECT" 2>/dev/null)
  for f in ${CLEANUP_EXTRA_FILTERS[@]+"${CLEANUP_EXTRA_FILTERS[@]}"}; do
    CLEANUP_CONTAINERS="$CLEANUP_CONTAINERS
$(docker ps -a --format '{{.Names}}' --filter "$f" 2>/dev/null)"
    volumes="$volumes
$(docker volume ls -q --filter "$f" 2>/dev/null)"
    networks="$networks
$(docker network ls --format '{{.Name}}' --filter "$f" 2>/dev/null)"
  done
  CLEANUP_CONTAINERS=$(echo "$CLEANUP_CONTAINERS" | sed '/^$/d' | sort -u)
  # Only what is on this machine.
  CLEANUP_VOLUMES=$(echo "$volumes" | cleanup_present volume)
  CLEANUP_NETWORKS=$(echo "$networks" | cleanup_present network)
  CLEANUP_IMAGES=$(echo "$images" | cleanup_image_refs | sort -u)
}

# The names on standard input of the <kind> (volume, network) that are on
# this machine, each once. (Never `inspect && echo` as a loop's last word:
# under `set -e` a name that is not there would end the script.)
cleanup_present() {
  local name
  sed '/^$/d' | sort -u | while read -r name; do
    if docker "$1" inspect "$name" >/dev/null 2>&1; then echo "$name"; fi
  done
}

# The references of the images named on standard input that are on this
# machine: name:tag, and name@digest too when the reference pins one.
# (A function: bash 3.2, macOS's, cannot read a `case` inside `$( )`.)
cleanup_image_refs() {
  local i r named repo
  while read -r i; do
    [ -n "$i" ] || continue
    case "$i" in
      *@*)
        named=${i%@*}
        # The tag is after the last colon, unless that colon is a
        # registry's port (a slash follows it).
        repo=${named%:*}
        case "${named##*:}" in */*) repo=$named ;; esac
        for r in "$named" "$repo@${i#*@}"; do
          if docker image inspect "$r" >/dev/null 2>&1; then echo "$r"; fi
        done ;;
      *) if docker image inspect "$i" >/dev/null 2>&1; then echo "$i"; fi ;;
    esac
  done
}

# The installation is this folder's: containers of the project that another
# folder started are another package's installation on the same volumes.
cleanup_guard_other_folder() {
  local other
  other=$(docker ps -a --filter "label=com.docker.compose.project=$CLEANUP_PROJECT" \
    --format '{{.Label "com.docker.compose.project.working_dir"}}' 2>/dev/null | sort -u | grep -vxF "$(pwd -P)" | grep -vxF "$(pwd)" | head -n 1 || true)
  if [ -n "$other" ]; then
    echo "The installation on this machine runs from ${other}: its data is that package's."
    echo "Nothing was removed. Remove it there (${CLEANUP_SCRIPT:-./docker-cleanup.sh} in that folder)."
    exit 1
  fi
}

cleanup_list() {
  local what
  echo "This removes, from this machine:"
  for what in CONTAINERS VOLUMES NETWORKS IMAGES; do
    local items label
    case "$what" in
      CONTAINERS) items=$CLEANUP_CONTAINERS; label="Containers" ;;
      VOLUMES) items=$CLEANUP_VOLUMES; label="Volumes (all the installation's data)" ;;
      NETWORKS) items=$CLEANUP_NETWORKS; label="Networks" ;;
      IMAGES) items=$CLEANUP_IMAGES; label="Images" ;;
    esac
    echo "  $label:"
    if [ -z "$items" ]; then
      echo "    (none)"
    else
      printf '%s\n' "$items" | while read -r item; do echo "    $item"; done
    fi
  done
  echo ""
}

# Returns 0 on yes. Without a terminal and without --force: no.
cleanup_confirm() {
  [ "$CLEANUP_FORCE" -eq 1 ] && return 0
  local reply=""
  if [ -t 0 ]; then
    read -p "Are you sure? This cannot be undone. (y/N) " -n 1 -r reply || reply=""
    echo ""
  else
    printf '%s ' "Are you sure? This cannot be undone. (y/N)"
    if ! IFS= read -r reply; then
      echo ""
      echo "No answer on standard input. Nothing was removed."
      echo "Run ${CLEANUP_SCRIPT:-./docker-cleanup.sh} --force to remove all of it without being asked."
      exit 1
    fi
    echo "$reply"
  fi
  case "$reply" in [Yy]*) return 0 ;; esac
  echo "Cancelled. Nothing was removed."
  exit 0
}

CLEANUP_REMOVED=()
CLEANUP_KEPT=()

# cleanup_remove <kind> <name> <command...>: run it, and record the outcome.
# Whether the <kind> <name> is still on this machine: `docker compose down`
# removes the containers and networks it started, and removing an image's
# name:tag can take its name@digest with it.
cleanup_exists() {
  case "$1" in
    container) docker container inspect "$2" >/dev/null 2>&1 ;;
    volume) docker volume inspect "$2" >/dev/null 2>&1 ;;
    network) docker network inspect "$2" >/dev/null 2>&1 ;;
    image) docker image inspect "$2" >/dev/null 2>&1 ;;
  esac
}

# cleanup_remove <kind> <name> <command...>: run it, and record the outcome;
# what is already gone is removed. The reason kept is Docker's own line.
cleanup_remove() {
  local kind=$1 name=$2 out
  shift 2
  if ! cleanup_exists "$kind" "$name"; then
    CLEANUP_REMOVED+=("$kind $name")
    return
  fi
  if out=$("$@" 2>&1); then
    CLEANUP_REMOVED+=("$kind $name")
  else
    CLEANUP_KEPT+=("$kind $name: $(echo "$out" | grep -v '^exit status' | tail -n 1)")
  fi
}

cleanup_main() {
  cleanup_options "$@"
  command -v docker >/dev/null 2>&1 || { echo "Docker is not installed: there is nothing to remove." >&2; exit 1; }
  docker info >/dev/null 2>&1 || { echo "Docker is not running. Start it and run this again." >&2; exit 1; }
  [ -f docker-compose.yml ] || { echo "Run this from the package folder (no docker-compose.yml here)." >&2; exit 1; }
  cleanup_inventory
  cleanup_guard_other_folder
  if [ -z "$CLEANUP_CONTAINERS$CLEANUP_VOLUMES$CLEANUP_NETWORKS$CLEANUP_IMAGES" ]; then
    echo "Nothing of this installation is on this machine. Nothing was removed."
    exit 0
  fi
  cleanup_list
  cleanup_confirm
  echo "Stopping the installation..."
  local c v n i
  cleanup_compose_read "$(cleanup_base_files)" down --remove-orphans >/dev/null 2>&1 || true
  for c in $CLEANUP_CONTAINERS; do
    cleanup_remove container "$c" docker rm -f "$c"
  done
  for v in $CLEANUP_VOLUMES; do
    cleanup_remove volume "$v" docker volume rm "$v"
  done
  for n in $CLEANUP_NETWORKS; do
    cleanup_remove network "$n" docker network rm "$n"
  done
  for i in $CLEANUP_IMAGES; do
    cleanup_remove image "$i" docker image rm "$i"
  done
  echo ""
  echo "Removed:"
  if [ "${#CLEANUP_REMOVED[@]}" -eq 0 ]; then echo "  (nothing)"; fi
  for i in ${CLEANUP_REMOVED[@]+"${CLEANUP_REMOVED[@]}"}; do echo "  $i"; done
  if [ "${#CLEANUP_KEPT[@]}" -gt 0 ]; then
    echo ""
    echo "Not removed (the rest went on):"
    for i in "${CLEANUP_KEPT[@]}"; do echo "  $i"; done
  fi
  echo ""
  echo "Cleanup complete."
}
