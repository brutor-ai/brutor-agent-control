# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash

# =============================================================================
# Which installation the data on this machine is, for docker-start.sh (which
# sources this file; docker-start.ps1 has its twin, scripts/installation.ps1).
# The same file in the Enterprise package.
#
# Every Docker volume of the package carries four labels from .env
# (docker-compose.yml, x-installation-labels): the installation's id
# (BRUTOR_DEPLOYMENT_ID), the edition and release it was first started with
# (INSTALLATION_EDITION, INSTALLATION_VERSION) and a fingerprint of the two
# secrets its data cannot be opened without (INSTALLATION_SECRETS_FINGERPRINT,
# the SHA-256 of DB_PASSWORD and ENCRYPTION_KEY, from which neither can be
# recovered). The volume names are fixed, so a volume left by another
# installation (an earlier download, the other edition) would be mounted as
# it is, and its database does not open with this .env's secrets.
#
#   installation_fill      fills in the three INSTALLATION_ lines of .env
#   installation_check     before anything starts: every volume of the
#                          package on this machine is this installation's,
#                          or nothing starts and the choices are printed
#   installation_upgrade_* ./docker-start.sh --upgrade-from <old folder>: the
#                          same edition's installation, upgraded to this
#                          release with its data (checks, backup in the old
#                          folder, its .env carried here, start)
#   installation_restore   ./docker-start.sh --restore-from <backup>: the way
#                          back from such an upgrade
#
# The sourcing script sets ENV_FILE, INSTALLATION_SCRIPT (./docker-start.sh),
# INSTALLATION_THIS_EDITION (community or enterprise) and calls mint (which
# records each generated name in INSTALLATION_GENERATED) before
# installation_upgrade_carry. No value of a secret is ever printed.
# =============================================================================

INSTALLATION_GENERATED=()
# Settings the installation's data depends on: carried by an upgrade with the
# generated values when the old .env sets them. The database's user and
# names, the signing keys retired or trusted besides the current ones, the
# witness key the control plane pinned, and the installation's edition and
# first release.
INSTALLATION_DATA_SETTINGS=(
  DB_USER DB_NAME WITNESS_DB_NAME
  BRUTOR_AUDIT_TRUSTED_KEYS BRUTOR_EVIDENCE_RETIRED_KEYS BRUTOR_LOCAL_WITNESS_PINNED_KEY
  INSTALLATION_EDITION INSTALLATION_VERSION
)
INSTALLATION_LABEL_PREFIX=ai.brutor
# The release that first labelled its volumes: data from an earlier one has
# no labels.
INSTALLATION_FIRST_LABELLED=0.11.36
UPGRADE_FROM_VERSION=""
UPGRADE_BACKUP=""
UPGRADE_RELABEL=()

installation_say() { echo "$*"; }
installation_fail() {  # installation_fail <first line> [more lines...]
  echo "ERROR: $1" >&2
  shift
  local line
  for line in "$@"; do echo "  $line" >&2; done
  exit 1
}

# installation_value <file> <KEY>: the active line's value, quotes removed.
installation_value() {
  sed -n "s/^$2=//p" "$1" 2>/dev/null | head -n 1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

# installation_set <file> <KEY> <value>: the first active line of KEY, or a
# new line at the end. The value goes through the environment, never awk -v
# (which would read its backslashes).
installation_set() {
  local tmp
  tmp=$(mktemp)
  if grep -Eq "^$2=" "$1"; then
    INSTALLATION_KEY=$2 INSTALLATION_NEW=$3 awk '
      index($0, ENVIRON["INSTALLATION_KEY"] "=") == 1 && !done { print ENVIRON["INSTALLATION_KEY"] "=" ENVIRON["INSTALLATION_NEW"]; done = 1; next }
      { print }
    ' "$1" > "$tmp"
  else
    cat "$1" > "$tmp"
    printf '%s=%s\n' "$2" "$3" >> "$tmp"
  fi
  cat "$tmp" > "$1"
  rm -f "$tmp"
}

installation_sha256() {  # standard input -> 64 lowercase hex characters
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | cut -c1-64
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 | cut -c1-64
  else
    openssl dgst -sha256 -r | cut -c1-64
  fi
}

# The fingerprint of an .env's secrets: SHA-256 over a fixed text with the
# two values. The download service computes the same (app/community.py,
# installation_fingerprint), and docker-start.ps1 too.
installation_fingerprint() {  # installation_fingerprint <env file>
  printf 'brutor-installation-secrets-v1\nDB_PASSWORD=%s\nENCRYPTION_KEY=%s\n' \
    "$(installation_value "$1" DB_PASSWORD)" "$(installation_value "$1" ENCRYPTION_KEY)" | installation_sha256
}

# The release of the package in a folder: BRUTOR_VERSION of its .env, else
# the default its docker-compose.yml names.
installation_version_of() {  # installation_version_of <folder> [compose file]
  local v compose=${2:-docker-compose.yml}
  v=$(installation_value "$1/.env" BRUTOR_VERSION)
  # shellcheck disable=SC2016 # the literal ${BRUTOR_VERSION:- of a Compose file
  [ -n "$v" ] || v=$(sed -n 's/.*\${BRUTOR_VERSION:-\([0-9][0-9A-Za-z.+-]*\)}.*/\1/p' "$1/$compose" 2>/dev/null | head -n 1)
  echo "$v"
}

# The edition of the package in a folder: enterprise when its compose file
# runs the Enterprise Edition's images, community when it is the Community
# Edition's.
installation_edition_of() {  # installation_edition_of <folder> [compose file]
  local compose="$1/${2:-docker-compose.yml}"
  if grep -q 'brutor-agent-control-enterprise-' "$compose" 2>/dev/null; then
    echo enterprise
  elif grep -q 'Community Edition' "$compose" 2>/dev/null; then
    echo community
  fi
}

installation_edition_name() {  # community -> Community Edition
  case "$1" in
    community) echo "Community Edition" ;;
    enterprise) echo "Enterprise Edition" ;;
    *) echo "edition unknown" ;;
  esac
}

# installation_version_cmp <a> <b>: -1, 0 or 1, comparing the dotted numbers
# (0.11.33 < 0.11.34 < 0.12.0); what follows a number (-rc1) is ignored.
installation_version_cmp() {
  local a=$1 b=$2 x y
  while [ -n "$a" ] || [ -n "$b" ]; do
    x=${a%%.*}; y=${b%%.*}
    x=${x%%[!0-9]*}; y=${y%%[!0-9]*}
    x=${x:-0}; y=${y:-0}
    if [ "$((10#$x))" -lt "$((10#$y))" ]; then echo -1; return; fi
    if [ "$((10#$x))" -gt "$((10#$y))" ]; then echo 1; return; fi
    case "$a" in *.*) a=${a#*.} ;; *) a="" ;; esac
    case "$b" in *.*) b=${b#*.} ;; *) b="" ;; esac
  done
  echo 0
}

# The Compose configuration of this folder, every profile included, with the
# fingerprint of the secrets now in .env (the line may still be empty, or name
# secrets that were changed: the check below says so).
installation_config() {
  local f files=()
  for f in docker-compose.yml docker-compose.mtls.yml; do
    [ ! -f "$f" ] || files+=(-f "$f")
  done
  INSTALLATION_SECRETS_FINGERPRINT=$(installation_fingerprint "$ENV_FILE") docker compose "${files[@]}" --profile "*" config 2>/dev/null
}

# After the check: the fingerprint line follows the secrets in .env, so that
# `docker compose up` labels a new volume as the check expects.
installation_record() {
  local fingerprint
  fingerprint=$(installation_fingerprint "$ENV_FILE")
  if [ "$(installation_value "$ENV_FILE" INSTALLATION_SECRETS_FINGERPRINT)" != "$fingerprint" ]; then
    installation_set "$ENV_FILE" INSTALLATION_SECRETS_FINGERPRINT "$fingerprint"
    installation_say "  generated INSTALLATION_SECRETS_FINGERPRINT"
  fi
}

installation_project() {
  sed -n 's/^name: *//p' docker-compose.yml 2>/dev/null | head -n 1
}

# The volumes of this package, one per line: <key> <name>. Read from the
# package's Compose files themselves (every volume they declare, of every
# profile and override): a volume's name there is literal, and one without a
# name is <project>_<key>.
installation_volumes() {
  local f files=()
  for f in docker-compose.yml docker-compose.mtls.yml; do
    [ ! -f "$f" ] || files+=("$f")
  done
  # No Compose file: no volume (and awk must not read standard input).
  [ "${#files[@]}" -gt 0 ] || return 0
  awk -v project="$(installation_project)" '
    function done_key() { if (key != "") print key, (name != "" ? name : project "_" key); key = ""; name = "" }
    FNR == 1 { done_key(); insection = 0 }
    /^[A-Za-z_][A-Za-z0-9_-]*:/ { done_key(); insection = ($0 ~ /^volumes:/); next }
    insection && /^  [^ #][^:]*:/ { done_key(); key = $1; sub(/:$/, "", key); next }
    insection && key != "" && /^    name:/ { name = $2; gsub(/["\047]/, "", name); next }
    END { done_key() }' "${files[@]}" | awk '!seen[$2]++'
}

# installation_labels <volume>: id|edition|version|fingerprint|created date,
# or nothing when the volume is not on this machine.
installation_labels() {
  docker volume inspect -f "{{with .Labels}}{{index . \"$INSTALLATION_LABEL_PREFIX.installation\"}}|{{index . \"$INSTALLATION_LABEL_PREFIX.edition\"}}|{{index . \"$INSTALLATION_LABEL_PREFIX.version\"}}|{{index . \"$INSTALLATION_LABEL_PREFIX.secrets-fingerprint\"}}{{else}}|||{{end}}|{{.CreatedAt}}" "$1" 2>/dev/null
}

# --- .env ---------------------------------------------------------------------

# The edition and the release, when still empty (a download has them). The
# fingerprint is written once the check has passed (installation_record).
installation_fill() {
  local edition version
  edition=$(installation_value "$ENV_FILE" INSTALLATION_EDITION)
  if [ -z "$edition" ]; then
    installation_set "$ENV_FILE" INSTALLATION_EDITION "$INSTALLATION_THIS_EDITION"
    installation_say "  generated INSTALLATION_EDITION"
  fi
  version=$(installation_value "$ENV_FILE" INSTALLATION_VERSION)
  if [ -z "$version" ]; then
    version=$(installation_version_of .)
    [ -n "$version" ] || installation_fail "The release of this package could not be read (BRUTOR_VERSION)."
    installation_set "$ENV_FILE" INSTALLATION_VERSION "$version"
    installation_say "  generated INSTALLATION_VERSION"
  fi
  edition=$(installation_value "$ENV_FILE" INSTALLATION_EDITION)
  case "$edition" in
    community | enterprise) ;;
    *) installation_fail "INSTALLATION_EDITION in $ENV_FILE is '$edition': it must be community or enterprise." ;;
  esac
  if [ "$INSTALLATION_THIS_EDITION" = community ] && [ "$edition" = enterprise ]; then
    installation_fail "This .env is an Enterprise Edition installation's (INSTALLATION_EDITION=enterprise)." \
      "The Community Edition does not run the Enterprise Edition's data. Use this .env with the" \
      "Enterprise Edition's package, or this package with its own .env. Nothing was started."
  fi
}

# --- where the other installation's folder may be ----------------------------

# Folders that may hold the installation of the data found: the folder its
# containers were started from, and the package folders beside this one whose
# .env is that installation's (labelled data: the same id and fingerprint;
# unlabelled data: an .env from before the labels).
installation_folders_of() {  # installation_folders_of <id> <fingerprint>
  local id=$1 fp=$2 project here d env
  project=$(installation_project)
  here=$(pwd -P)
  {
    docker ps -a --filter "label=com.docker.compose.project=$project" \
      --format '{{.Label "com.docker.compose.project.working_dir"}}' 2>/dev/null || true
    for d in ../*/; do
      d=$(cd "$d" 2>/dev/null && pwd -P) || continue
      env="$d/.env"
      [ -f "$d/docker-compose.yml" ] && [ -f "$env" ] || continue
      if [ -n "$id" ]; then
        [ "$(installation_value "$env" BRUTOR_DEPLOYMENT_ID)" = "$id" ] || continue
        [ "$(installation_fingerprint "$env")" = "$fp" ] || continue
      else
        [ -z "$(installation_value "$env" INSTALLATION_SECRETS_FINGERPRINT)" ] || continue
        [ -n "$(installation_value "$env" DB_PASSWORD)" ] || continue
      fi
      echo "$d"
    done
  } | sed '/^$/d' | awk -v here="$here" '$0 != here && !seen[$0]++' | head -n 3
}

# --- the check before the start -------------------------------------------------

installation_check() {
  local id fp edition version key name info vid ved vver vfp vcreated
  local foreign="" unlabelled="" rekeyed="" relabel="" found_id="" found_fp="" found_ed="" found_ver="" found_date=""
  local enterprise_data="" unlabelled_date=""
  id=$(installation_value "$ENV_FILE" BRUTOR_DEPLOYMENT_ID)
  fp=$(installation_fingerprint "$ENV_FILE")
  edition=$(installation_value "$ENV_FILE" INSTALLATION_EDITION)
  version=$(installation_value "$ENV_FILE" INSTALLATION_VERSION)
  while read -r key name; do
    [ -n "$name" ] || continue
    info=$(installation_labels "$name") || continue
    [ -n "$info" ] || continue
    IFS='|' read -r vid ved vver vfp vcreated <<<"$info"
    vcreated=${vcreated%%T*}
    if [ -z "$vid" ]; then
      unlabelled="$unlabelled $name"
      if [ -z "$unlabelled_date" ] || [[ "$vcreated" < "$unlabelled_date" ]]; then unlabelled_date=$vcreated; fi
    elif [ "$vid" != "$id" ]; then
      foreign="$foreign $name"
      if [ -z "$found_id" ]; then
        found_id=$vid; found_fp=$vfp; found_ed=$ved; found_ver=$vver; found_date=$vcreated
      elif [[ "$vcreated" < "$found_date" ]]; then
        found_date=$vcreated
      fi
    elif [ "$vfp" != "$fp" ]; then
      rekeyed="$rekeyed $name"
      found_date=$vcreated
    elif [ "$ved" != "$edition" ] || [ "$vver" != "$version" ]; then
      relabel="$relabel $name"
      found_ed=$ved; found_ver=$vver
    fi
    if [ "$INSTALLATION_THIS_EDITION" = community ] && [ "$ved" = enterprise ] && [ "$vid" = "$id" ]; then
      enterprise_data="$enterprise_data $name"
    fi
  done < <(installation_volumes)

  if [ -z "$foreign$unlabelled$rekeyed$relabel$enterprise_data" ]; then
    return 0
  fi
  echo "" >&2
  if [ -n "$enterprise_data" ]; then
    installation_fail "The data on this machine is an Enterprise Edition installation's:" \
      "${enterprise_data# }" \
      "The Community Edition does not run it. Start it with the Enterprise Edition's package." \
      "Nothing was started."
  fi
  if [ -n "$rekeyed" ]; then
    installation_fail "The data on this machine is this installation's ($id, created $found_date)," \
      "but DB_PASSWORD or ENCRYPTION_KEY in $ENV_FILE is not the one it was written with:" \
      "its database would not open. Volumes:${rekeyed}" \
      "" \
      "Nothing was started and $ENV_FILE was not changed. Choose one:" \
      "  - keep the data: put back the .env this installation was started with (or the two" \
      "    values; an upgrade's backup has a copy, upgrade-backups/<time>/old.env), then run" \
      "    $INSTALLATION_SCRIPT again;" \
      "  - start fresh: ./docker-cleanup.sh DELETES this data for good (the database, the keys," \
      "    the media), then run $INSTALLATION_SCRIPT again."
  fi
  if [ -n "$relabel" ]; then
    installation_fail "INSTALLATION_EDITION or INSTALLATION_VERSION in $ENV_FILE is not what this installation's" \
      "volumes say (INSTALLATION_EDITION=$found_ed, INSTALLATION_VERSION=$found_ver: the edition and release it" \
      "was first started with, which never change). Put those two lines back and run $INSTALLATION_SCRIPT again." \
      "Volumes:${relabel}" "Nothing was started."
  fi

  local folders="" lines=()
  if [ -n "$foreign" ]; then
    folders=$(installation_folders_of "$found_id" "$found_fp")
    lines+=("The Docker volumes this package uses hold the data of another installation:")
    lines+=("  $(installation_edition_name "$found_ed") ${found_ver:-?}, installation $found_id, created $found_date")
    lines+=("  volumes:${foreign}")
  fi
  if [ -n "$unlabelled" ]; then
    [ -n "$folders" ] || folders=$(installation_folders_of "" "")
    if [ -n "$foreign" ]; then lines+=(""); lines+=("and data no installation is named on:"); else
      lines+=("The Docker volumes this package uses hold data no installation is named on, created $unlabelled_date:")
    fi
    lines+=("  volumes:${unlabelled}")
    lines+=("  A release before $INSTALLATION_FIRST_LABELLED made them (or they were made by hand): they are")
    lines+=("  taken for another installation's, and this .env's secrets do not open them.")
  fi
  lines+=("")
  lines+=("This folder's .env is installation $id. Nothing was started; the data was not touched.")
  lines+=("Choose one:")
  if [ "$INSTALLATION_THIS_EDITION" = enterprise ] && [ "$found_ed" = community ]; then
    lines+=("  1. Keep that data and move that Community installation to this Enterprise Edition (the")
    lines+=("     same release only; checks and a backup first; README, Community Edition to Enterprise Edition):")
  else
    lines+=("  1. Keep that data and upgrade it to this release (a backup of it is made first):")
  fi
  if [ -n "$folders" ]; then
    local f
    while read -r f; do lines+=("       $INSTALLATION_SCRIPT --upgrade-from $f"); done <<<"$folders"
    lines+=("     (the folder of the package that installation was started from: found on this machine,")
    lines+=("     and checked again by the upgrade before it changes anything)")
  else
    lines+=("       $INSTALLATION_SCRIPT --upgrade-from <the folder of the package it was started from>")
    lines+=("     That folder's .env holds the secrets the data was written with.")
  fi
  lines+=("  2. Start fresh, DELETING that data for good (its database, keys and media):")
  lines+=("       ./docker-cleanup.sh        then $INSTALLATION_SCRIPT again")
  lines+=("  Or leave it as it is: start that installation from its own folder, not this one.")
  installation_fail "${lines[@]}"
}

# --- the upgrade: ./docker-start.sh --upgrade-from <old folder> ----------------

installation_step() { echo ""; echo "Upgrade: $*"; }
installation_ok() { echo "  ok: $*"; }

# The volume a compose configuration names for key $1 (postgres_data, ...).
installation_volume_of() {
  installation_volumes | awk -v k="$1" '$1 == k { print $2 }' | head -n 1
}

installation_utility_image() {  # <folder>: the PostgreSQL image of its compose file
  sed -n 's/^    image: \(postgres:[^ ]*\)$/\1/p' "$1/docker-compose.yml" | head -n 1
}

# Each volume's labels, one key=value per line (all of them, Compose's own
# too): what the way back recreates it with.
installation_label_lines() {
  docker volume inspect -f '{{range $k, $v := .Labels}}{{$k}}={{$v}}{{println}}{{end}}' "$1"
}

# A digest of a volume's tree: every path with its type, mode and owner (a
# link with its target), and the content of every file. Equal digests: the
# same tree. (Not a directory's size: the file system's, which a directory
# made again need not have.)
INSTALLATION_DIGEST='cd /v && { find . -print0 | sort -z | xargs -0 stat -c "%N %F %a %u %g"; find . -type f -print0 | sort -z | xargs -0 -r sha256sum; } | sha256sum | cut -c1-64'

installation_digest() {  # installation_digest <volume> <image>
  docker run --rm --network none -v "$1:/v:ro" "$2" sh -c "$INSTALLATION_DIGEST"
}

# installation_pg <container> <psql|pg_dump> <args...>: as the old .env's
# database user, with its password, to the container's own address on its
# network. Not to localhost: the PostgreSQL image trusts every connection from
# loopback, so only a connection from an address of the network makes the
# database ask for the password, and refuse a wrong one. The password goes
# through the environment of docker exec, never its arguments.
installation_pg() {
  local c=$1 address
  shift
  address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$c")
  PGPASSWORD=$UPGRADE_DB_PASSWORD docker exec -e PGPASSWORD "$c" "$@" -h "$address" -U "$UPGRADE_DB_USER"
}

# The throwaway database of the upgrade's checks and backup, and its network.
installation_db_stop() {
  docker rm -f "$1" >/dev/null 2>&1 || true
  docker network rm "$1" >/dev/null 2>&1 || true
}

installation_upgrade_prepare() {
  local from=$1 old_env old_edition new_version cmp old_id old_fp name key info vid ved vver vfp vcreated
  local pg_volume util backup size free value c dbs db labelled=0 unlabelled=0
  [ -d "$from" ] || installation_fail "--upgrade-from: $from is not a folder."
  UPGRADE_FROM=$(cd "$from" && pwd -P)
  [ "$UPGRADE_FROM" != "$(pwd -P)" ] || installation_fail "--upgrade-from names this folder: name the folder of the package the installation was started from."
  old_env="$UPGRADE_FROM/.env"
  if [ ! -f "$UPGRADE_FROM/docker-compose.yml" ]; then
    installation_fail "$UPGRADE_FROM has no docker-compose.yml: it is not a package's folder." \
      "A folder upgraded before has docker-compose.yml.upgraded (UPGRADED.txt there says to where)."
  fi
  [ -f "$old_env" ] || installation_fail "$old_env is missing: the installation's secrets are in it. Nothing was changed."

  installation_step "checks"
  old_edition=$(installation_edition_of "$UPGRADE_FROM")
  if [ "$old_edition" != "$INSTALLATION_THIS_EDITION" ]; then
    installation_fail "$UPGRADE_FROM is the $(installation_edition_name "$old_edition")'s package; this one is the $(installation_edition_name "$INSTALLATION_THIS_EDITION")'s." \
      "An upgrade keeps the edition. $( [ "$INSTALLATION_THIS_EDITION" = community ] \
        && echo "The Enterprise Edition's data does not move to the Community Edition." \
        || echo "A Community installation moves here with --upgrade-from from the Enterprise package of its own release.")" \
      "Nothing was changed."
  fi
  UPGRADE_FROM_VERSION=$(installation_version_of "$UPGRADE_FROM")
  new_version=$(installation_version_of .)
  [ -n "$UPGRADE_FROM_VERSION" ] && [ -n "$new_version" ] \
    || installation_fail "The release of $UPGRADE_FROM or of this package could not be read (BRUTOR_VERSION)."
  cmp=$(installation_version_cmp "$UPGRADE_FROM_VERSION" "$new_version")
  if [ "$cmp" = 1 ]; then
    installation_fail "The installation in $UPGRADE_FROM runs $UPGRADE_FROM_VERSION, a newer release than this package ($new_version)." \
      "A release does not run data a newer one has written, so this is refused. Upgrade it with a" \
      "package of $UPGRADE_FROM_VERSION or newer. Nothing was changed."
  fi
  installation_ok "$(installation_edition_name "$old_edition") $UPGRADE_FROM_VERSION -> $new_version"
  for name in DB_PASSWORD ENCRYPTION_KEY BRUTOR_DEPLOYMENT_ID; do
    [ -n "$(installation_value "$old_env" "$name")" ] \
      || installation_fail "$name is empty in $old_env: it is a value the installation's data needs. Nothing was changed."
  done
  old_id=$(installation_value "$old_env" BRUTOR_DEPLOYMENT_ID)
  old_fp=$(installation_fingerprint "$old_env")

  # The data on this machine must be that installation's: labelled with its
  # id and fingerprint, or, from before the labels, a database its .env opens
  # (checked below, as the backup is made).
  INSTALLATION_UPGRADE_VOLUMES=()
  UPGRADE_RELABEL=()
  while read -r key name; do
    [ -n "$name" ] || continue
    info=$(installation_labels "$name") || continue
    [ -n "$info" ] || continue
    IFS='|' read -r vid ved vver vfp vcreated <<<"$info"
    INSTALLATION_UPGRADE_VOLUMES+=("$name")
    if [ -z "$vid" ]; then
      unlabelled=$((unlabelled + 1))
      UPGRADE_RELABEL+=("$key")
    elif [ "$vid" != "$old_id" ] || [ "$vfp" != "$old_fp" ]; then
      installation_fail "The volume $name is not the data of the installation in $UPGRADE_FROM:" \
        "it is $(installation_edition_name "$ved") ${vver:-?}, installation $vid, created ${vcreated%%T*}$( [ "$vid" = "$old_id" ] && echo ", with other secrets")." \
        "Name the folder of the package that installation was started from, or start fresh with" \
        "./docker-cleanup.sh (it DELETES that data). Nothing was changed."
    else
      labelled=$((labelled + 1))
    fi
  done < <(installation_volumes)
  pg_volume=$(installation_volume_of postgres_data)
  docker volume inspect "$pg_volume" >/dev/null 2>&1 \
    || installation_fail "No database is on this machine (the volume $pg_volume): there is nothing to upgrade." \
       "Run $INSTALLATION_SCRIPT without --upgrade-from to start a new installation."
  if [ "$unlabelled" -gt 0 ] && [ -n "$(installation_value "$old_env" INSTALLATION_SECRETS_FINGERPRINT)" ] && [ "$labelled" -eq 0 ]; then
    installation_fail "The data on this machine carries no installation labels, but $UPGRADE_FROM is a release" \
      "that labels its volumes: it is not that installation's data. Nothing was changed."
  fi
  installation_ok "the data on this machine: ${#INSTALLATION_UPGRADE_VOLUMES[@]} volumes ($labelled labelled as that installation's, $unlabelled from before the labels)"

  # Nothing may run on the data while it is backed up: the old installation is
  # stopped (its containers removed, its volumes kept).
  local project running other
  project=$(installation_project)
  running=$(docker ps -a --filter "label=com.docker.compose.project=$project" \
    --format '{{.Label "com.docker.compose.project.working_dir"}}' 2>/dev/null | sort -u | sed '/^$/d' || true)
  other=$(echo "$running" | grep -vxF "$UPGRADE_FROM" | grep -vxF "$(pwd -P)" | head -n 1 || true)
  [ -z "$other" ] || installation_fail "Containers of this installation were started from $other, not $UPGRADE_FROM." \
    "Stop them there (docker compose down, without -v) or name that folder. Nothing was changed."
  if echo "$running" | grep -qxF "$UPGRADE_FROM"; then
    # -t: a release before 0.11.37 gives its gateway 10 seconds, too few to
    # finish the calls in progress and write the audit rows in memory.
    if [ -f "$UPGRADE_FROM/spire/runtime/bundle.pem" ]; then
      (cd "$UPGRADE_FROM" && env -u COMPOSE_FILE -u COMPOSE_PROFILES -u COMPOSE_PROJECT_NAME docker compose --profile spire down --remove-orphans -t 120 >/dev/null 2>&1) || true
    else
      (cd "$UPGRADE_FROM" && env -u COMPOSE_FILE -u COMPOSE_PROFILES -u COMPOSE_PROJECT_NAME docker compose down --remove-orphans -t 120 >/dev/null 2>&1) || true
    fi
    installation_ok "the installation in $UPGRADE_FROM is stopped (its data stays)"
  fi
  if echo "$running" | grep -qxF "$(pwd -P)"; then
    docker compose --profile "*" down --remove-orphans >/dev/null 2>&1 || true
  fi
  for name in "${INSTALLATION_UPGRADE_VOLUMES[@]}"; do
    c=$(docker ps -q --filter "volume=$name" | head -n 1)
    [ -z "$c" ] || installation_fail "The volume $name is in use by the container $(docker inspect -f '{{.Name}}' "$c" | sed 's,^/,,')." \
      "Stop it, then run this again. Nothing was changed."
  done

  # The backup, in the old folder.
  util=$(installation_utility_image "$UPGRADE_FROM")
  [ -n "$util" ] || util=$(installation_utility_image .)
  backup="$UPGRADE_FROM/upgrade-backups/$(date -u +%Y%m%dT%H%M%SZ)"
  UPGRADE_BACKUP=$backup
  (umask 077 && mkdir -p "$backup")
  size=0
  for name in "${INSTALLATION_UPGRADE_VOLUMES[@]}"; do
    value=$(docker run --rm --network none -v "$name:/v:ro" "$util" du -sk /v | cut -f1)
    size=$((size + value))
  done
  free=$(df -Pk "$backup" | awk 'NR == 2 { print $4 }')
  if [ "$free" -le $((size * 2 + 1048576)) ]; then
    rmdir "$backup" 2>/dev/null || true
    installation_fail "The backup needs about $((size * 2 / 1024 + 1024)) MB in $UPGRADE_FROM/upgrade-backups; $((free / 1024)) MB are free." \
      "Free space there, then run this again. Nothing was changed."
  fi

  installation_step "the database opens with $old_env, and its backup ($backup)"
  UPGRADE_DB_USER=$(installation_value "$old_env" DB_USER); UPGRADE_DB_USER=${UPGRADE_DB_USER:-brutor}
  UPGRADE_DB_PASSWORD=$(installation_value "$old_env" DB_PASSWORD)
  # On a network of its own with nothing else on it (internal: no route out),
  # so that the checks below connect to it from an address that is not
  # loopback.
  c="$(installation_project)-upgrade-$$"
  docker network create --internal "$c" >/dev/null \
    || installation_fail "A network for the backup's database could not be made. Nothing was changed."
  docker run -d --name "$c" --network "$c" -v "$pg_volume:/var/lib/postgresql/data" "$util" >/dev/null \
    || { installation_db_stop "$c"; installation_fail "The database could not be started for the backup (docker run $util). Nothing was changed."; }
  local tries=0
  until docker exec "$c" pg_isready -q -h 127.0.0.1 >/dev/null 2>&1; do
    tries=$((tries + 1))
    if [ "$tries" -gt 60 ]; then
      installation_db_stop "$c"
      installation_fail "The database did not start in 60 seconds for the backup. Nothing was changed."
    fi
    sleep 1
  done
  if ! value=$(installation_pg "$c" psql -d postgres -Atc 'select 1' 2>/dev/null) || [ "$value" != 1 ]; then
    installation_db_stop "$c"
    rmdir "$backup" 2>/dev/null || true
    installation_fail "The database on this machine does not open with DB_USER and DB_PASSWORD of $old_env:" \
      "it is not the data of the installation in $UPGRADE_FROM. Name the folder of the package it" \
      "was started from, or start fresh with ./docker-cleanup.sh (it DELETES that data). Nothing was changed."
  fi
  installation_ok "the database opens with that installation's secrets"
  dbs=$(installation_pg "$c" psql -d postgres -Atc "select datname from pg_database where datallowconn and not datistemplate and datname <> 'postgres' order by 1")
  for db in $dbs; do
    if ! installation_pg "$c" pg_dump -Fc -d "$db" > "$backup/postgres-$db.dump"; then
      installation_db_stop "$c"
      installation_fail "pg_dump of the database $db failed. Nothing was changed (the backup so far: $backup)."
    fi
  done
  docker stop "$c" >/dev/null 2>&1 || true
  installation_db_stop "$c"
  installation_ok "pg_dump of $(echo "$dbs" | paste -sd, - | sed 's/,/, /g')"
  for name in "${INSTALLATION_UPGRADE_VOLUMES[@]}"; do
    # As root, to read every file of the volume; the archive then belongs to
    # the user running this script.
    docker run --rm --network none -v "$name:/v:ro" -v "$backup:/backup" "$util" sh -c \
      "tar czf /backup/volume-$name.tar.gz -C /v . && chown $(id -u):$(id -g) /backup/volume-$name.tar.gz && chmod 600 /backup/volume-$name.tar.gz" \
      || installation_fail "The archive of the volume $name failed. Nothing was changed (the backup so far: $backup)."
    installation_label_lines "$name" > "$backup/labels-$name.txt"
    installation_digest "$name" "$util" > "$backup/digest-$name.txt"
  done
  (umask 077 && cp "$old_env" "$backup/old.env" && cp "$ENV_FILE" "$backup/new.env")
  {
    echo "kind=upgrade"
    echo "edition=$INSTALLATION_THIS_EDITION"
    echo "from_folder=$UPGRADE_FROM"
    echo "from_version=$UPGRADE_FROM_VERSION"
    echo "to_folder=$(pwd -P)"
    echo "to_version=$new_version"
    echo "image=$util"
    echo "volumes=${INSTALLATION_UPGRADE_VOLUMES[*]}"
  } > "$backup/manifest.txt"
  (cd "$backup" && { if command -v sha256sum >/dev/null; then sha256sum ./*; else shasum -a 256 ./*; fi; } \
    > ../.SHA256SUMS.$$ && mv ../.SHA256SUMS.$$ SHA256SUMS)
  chmod -R go-rwx "$backup"
  installation_ok "every volume, both .env files and the database dumps (SHA256SUMS)"
}

# After mint: the old .env's generated values and the settings its data
# depends on replace this .env's. Everything else stays this package's.
installation_upgrade_carry() {
  local old_env="$UPGRADE_FROM/.env" name value carried=0 skipped=() line
  installation_step "the installation's .env carried here"
  for name in ${INSTALLATION_GENERATED[@]+"${INSTALLATION_GENERATED[@]}"} "${INSTALLATION_DATA_SETTINGS[@]}" BRUTOR_DEPLOYMENT_ID; do
    value=$(installation_value "$old_env" "$name")
    [ -n "$value" ] || continue
    installation_set "$ENV_FILE" "$name" "$value"
    carried=$((carried + 1))
  done
  # From before the labels: the edition and release the old folder ran.
  [ -n "$(installation_value "$old_env" INSTALLATION_EDITION)" ] || installation_set "$ENV_FILE" INSTALLATION_EDITION "$INSTALLATION_THIS_EDITION"
  [ -n "$(installation_value "$old_env" INSTALLATION_VERSION)" ] || installation_set "$ENV_FILE" INSTALLATION_VERSION "$UPGRADE_FROM_VERSION"
  installation_set "$ENV_FILE" INSTALLATION_SECRETS_FINGERPRINT "$(installation_fingerprint "$ENV_FILE")"
  installation_ok "$carried values (this .env before: $UPGRADE_BACKUP/new.env)"
  # The old folder's other settings are not carried: the new release's own
  # are used. Named, so that a change made there can be made here again.
  while IFS= read -r line; do
    name=${line%%=*}
    case " ${INSTALLATION_GENERATED[*]-} ${INSTALLATION_DATA_SETTINGS[*]} BRUTOR_DEPLOYMENT_ID BRUTOR_VERSION INSTALLATION_SECRETS_FINGERPRINT " in
      *" $name "*) continue ;;
    esac
    [ "$(installation_value "$old_env" "$name")" = "$(installation_value "$ENV_FILE" "$name")" ] || skipped+=("$name")
  done < <(grep -E '^[A-Z][A-Z0-9_]*=' "$old_env")
  if [ "${#skipped[@]}" -gt 0 ]; then
    echo "  Not carried, as the old .env sets them otherwise (this package's values are used; set"
    echo "  them again here if you changed them there): ${skipped[*]}"
  fi
}

# The volumes from before the labels get them: each is made again by Compose
# (a throwaway service of this project mounting them, so that Compose labels
# it as it labels every volume of docker-compose.yml) and filled from its
# archive, which must give the same digest. Their data is in the backup.
installation_upgrade_relabel() {
  [ "${#UPGRADE_RELABEL[@]}" -gt 0 ] || return 0
  local tmp file key name config util project
  installation_step "the installation's labels on its volumes"
  util=$(sed -n 's/^image=//p' "$UPGRADE_BACKUP/manifest.txt")
  project=$(installation_project)
  config=$(installation_config)
  tmp=$(mktemp -d)
  file="$tmp/relabel.yml"
  {
    echo "name: $project"
    echo "services:"
    echo "  relabel:"
    echo "    image: $util"
    echo "    network_mode: none"
    echo "    volumes:"
    echo "      - type: bind"
    echo "        source: $UPGRADE_BACKUP"
    echo "        target: /backup"
    echo "        read_only: true"
    for key in "${UPGRADE_RELABEL[@]}"; do
      echo "      - $key:/relabel/$key"
    done
    echo "$config" | awk '/^volumes:/ { p = 1; print; next } /^[A-Za-z_]+:/ { p = 0 } p'
  } > "$file"
  local script=""
  for key in "${UPGRADE_RELABEL[@]}"; do
    name=$(installation_volume_of "$key")
    docker volume rm "$name" >/dev/null \
      || installation_fail "The volume $name could not be removed to be made again with its labels." \
         "Nothing was lost: its data is in $UPGRADE_BACKUP. Run this again."
    script="$script tar xzf /backup/volume-$name.tar.gz -C /relabel/$key || exit 1;"
  done
  if ! docker compose -f "$file" --project-directory "$tmp" run --rm --no-deps -T --entrypoint sh relabel -c "$script" >/dev/null; then
    rm -rf "$tmp"
    installation_fail "The volumes could not be filled again from the backup." \
      "Put the installation back as it was: $INSTALLATION_SCRIPT --restore-from $UPGRADE_BACKUP"
  fi
  rm -rf "$tmp"
  for key in "${UPGRADE_RELABEL[@]}"; do
    name=$(installation_volume_of "$key")
    if [ "$(installation_digest "$name" "$util")" != "$(cat "$UPGRADE_BACKUP/digest-$name.txt")" ]; then
      installation_fail "The volume $name is not what its archive holds after it was made again." \
        "Put the installation back as it was: $INSTALLATION_SCRIPT --restore-from $UPGRADE_BACKUP"
    fi
  done
  installation_ok "${#UPGRADE_RELABEL[@]} volumes labelled, each the same as before (compared file by file)"
}

# A start that fails after the upgrade began says where the way back is.
installation_upgrade_on_exit() {
  local status=$?
  if [ "$status" -ne 0 ] && [ -n "$UPGRADE_BACKUP" ]; then
    echo "" >&2
    echo "The upgrade did not finish. The installation as it was before it is in $UPGRADE_BACKUP:" >&2
    echo "  $INSTALLATION_SCRIPT --restore-from $UPGRADE_BACKUP" >&2
    echo "puts it back (its volumes, this .env, the old folder), then start it in $UPGRADE_FROM." >&2
  fi
}

installation_upgrade_finish() {
  trap - EXIT
  mv "$UPGRADE_FROM/docker-compose.yml" "$UPGRADE_FROM/docker-compose.yml.upgraded"
  cat > "$UPGRADE_FROM/UPGRADED.txt" <<UPGRADED
This installation was upgraded from $UPGRADE_FROM_VERSION to $(installation_version_of .) on $(date -u +%Y-%m-%dT%H:%M:%SZ).
It now runs from $(pwd -P), on the same Docker volumes: a Compose command in this
folder would act on its data, so docker-compose.yml is renamed docker-compose.yml.upgraded.

The backup made before the upgrade, and the way back:
  $UPGRADE_BACKUP
  (cd $(pwd -P) && $INSTALLATION_SCRIPT --restore-from $UPGRADE_BACKUP)
UPGRADED
  echo ""
  echo "Upgraded: $(installation_edition_name "$INSTALLATION_THIS_EDITION") $UPGRADE_FROM_VERSION -> $(installation_version_of .)"
  echo "  The backup made before it: $UPGRADE_BACKUP"
  echo "    (pg_dump of each database, an archive of every volume, both .env files)"
  echo "  The way back:              $INSTALLATION_SCRIPT --restore-from $UPGRADE_BACKUP"
  echo "  The old folder is retired: $UPGRADE_FROM/UPGRADED.txt"
}

# --- the way back: ./docker-start.sh --restore-from <backup> -------------------

# installation_restore_volume <backup> <volume> <image>: the volume made again
# with the labels it had and filled from its archive; its digest must match.
installation_restore_volume() {
  local backup=$1 name=$2 util=$3 args=() line
  if [ -f "$backup/labels-$name.txt" ]; then
    while IFS= read -r line; do
      [ -n "$line" ] && args+=(--label "$line")
    done < "$backup/labels-$name.txt"
  fi
  if docker volume inspect "$name" >/dev/null 2>&1; then
    docker volume rm "$name" >/dev/null || installation_fail "The volume $name could not be removed (in use?): it is not restored."
  fi
  docker volume create ${args[@]+"${args[@]}"} "$name" >/dev/null
  docker run --rm --network none -v "$name:/v" -v "$backup:/backup:ro" "$util" sh -c \
    "tar xzf /backup/volume-$name.tar.gz -C /v" || installation_fail "The volume $name was not restored."
  if [ -f "$backup/digest-$name.txt" ] && [ "$(installation_digest "$name" "$util")" != "$(cat "$backup/digest-$name.txt")" ]; then
    installation_fail "The volume $name is not what its archive holds after the restore."
  fi
}

installation_restore() {
  local backup=$1 util name from to
  [ -f "$backup/manifest.txt" ] || installation_fail "$backup is not a backup of an upgrade (no manifest.txt)."
  backup=$(cd "$backup" && pwd -P)
  (cd "$backup" && { sha256sum -c SHA256SUMS >/dev/null 2>&1 || shasum -a 256 -c SHA256SUMS >/dev/null 2>&1; }) \
    || installation_fail "The backup in $backup does not match its SHA256SUMS: it is not restored."
  from=$(sed -n 's/^from_folder=//p' "$backup/manifest.txt")
  to=$(sed -n 's/^to_folder=//p' "$backup/manifest.txt")
  util=$(sed -n 's/^image=//p' "$backup/manifest.txt")
  [ "$to" = "$(pwd -P)" ] || installation_fail "The upgrade of $backup was to $to: run this there."
  installation_step "back to the installation of $from, as it was before the upgrade ($backup)"
  docker compose --profile "*" down --remove-orphans >/dev/null 2>&1 || docker compose down --remove-orphans >/dev/null 2>&1 || true
  # shellcheck disable=SC2013 # volume names: one word each
  for name in $(sed -n 's/^volumes=//p' "$backup/manifest.txt"); do
    installation_restore_volume "$backup" "$name" "$util"
  done
  installation_ok "every volume is as it was before the upgrade (compared file by file)"
  cp "$backup/new.env" "$ENV_FILE"
  installation_ok "this .env is as it was before the upgrade"
  if [ -f "$from/docker-compose.yml.upgraded" ]; then
    mv "$from/docker-compose.yml.upgraded" "$from/docker-compose.yml"
    rm -f "$from/UPGRADED.txt"
  fi
  installation_ok "the old folder is in use again: $from"
  echo ""
  echo "Start the installation there:  (cd $from && docker compose up -d)"
}
