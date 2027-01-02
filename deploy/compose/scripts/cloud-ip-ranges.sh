# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash

# The cloud IP ranges, for the start script of a package (sourced, not run).
# The Community and the Enterprise package carry this same file, but for its
# licence lines: each download is one folder. It works from the package
# folder; its caller sets
#   CLOUD_RANGES_SCRIPT        how a reader runs the start script (./docker-start.sh)
#   CLOUD_RANGES_BINARY        the gateway's binary in its image
#   CLOUD_RANGES_INVOKED_FROM  where a relative --azure-file is read from
#
# The gateway labels a client address "cloud" when it is inside a range a
# cloud provider publishes (identity findings only; never used to allow or
# refuse a call). No range file is shipped: each is downloaded here, on this
# machine, under its provider's terms, by the gateway's own fetch (the
# cloud-ip-ranges service of docker-compose.yml). It writes the files and
# PROVENANCE.json into cloud-ip-ranges/ as the folder's owner, and keeps a
# file already there when its new one cannot be fetched or does not check.
#
# The service has a read-only root, and Compose gives a read-only service no
# secret but a file of the host. So the egress proxy's credentials, when
# there are any, reach the download as a file of their own: made for the one
# run (readable by the folder's owner only), mounted read-only where the
# gateway reads them, and removed when the run ends. A run that fails leaves
# the project as it found it: the one-shot containers, volumes and networks
# it created are removed.

CLOUD_RANGES=1
CLOUD_RANGES_REFRESH_ONLY=0
CLOUD_RANGES_AZURE_FILE=""
CLOUD_RANGES_DIR=cloud-ip-ranges
CLOUD_RANGES_IN_CONTAINER=/etc/brutor/cloud-ip-ranges
CLOUD_RANGES_AZURE_IN_CONTAINER=/run/brutor/azure-service-tags.json
# Where the gateway reads the proxy's credentials (BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE
# of the service in docker-compose.yml).
CLOUD_RANGES_CREDENTIALS_IN_CONTAINER=/run/secrets/brutor-proxy-credentials
CLOUD_RANGES_CREDENTIALS_FILE=""

cloud_ranges_fail() { echo "ERROR: $*" >&2; exit 1; }

# cloud_ranges_option <the script's remaining arguments>: takes $1 when it is
# one of the options below; CLOUD_RANGES_TAKEN is how many arguments that
# used (0: $1 is not one of them).
cloud_ranges_option() {
  CLOUD_RANGES_TAKEN=1
  case "$1" in
    --no-cloud-ranges) CLOUD_RANGES=0 ;;
    --refresh-cloud-ranges) CLOUD_RANGES_REFRESH_ONLY=1 ;;
    --azure-file)
      { [ $# -ge 2 ] && [ -n "$2" ]; } || cloud_ranges_fail "--azure-file needs the path of the Azure Service Tags file you downloaded"
      CLOUD_RANGES_AZURE_FILE=$2
      CLOUD_RANGES_TAKEN=2 ;;
    *) CLOUD_RANGES_TAKEN=0 ;;
  esac
}

cloud_ranges_usage() {
  cat <<'USAGE'
  --no-cloud-ranges      Start without downloading the cloud IP ranges.
  --azure-file PATH      And the Azure Service Tags file you downloaded
                         from Microsoft.
  --refresh-cloud-ranges Only download the cloud IP ranges again (the
                         running gateway reads them within ten minutes);
                         start nothing.
USAGE
}

# Refuses a combination that cannot be meant, and finds the Azure file.
cloud_ranges_check() {
  if [ "$CLOUD_RANGES" -eq 0 ] && [ "$CLOUD_RANGES_REFRESH_ONLY" -eq 1 ]; then
    cloud_ranges_fail "--no-cloud-ranges and --refresh-cloud-ranges cannot be combined"
  fi
  if [ "$CLOUD_RANGES" -eq 0 ] && [ -n "$CLOUD_RANGES_AZURE_FILE" ]; then
    cloud_ranges_fail "--no-cloud-ranges and --azure-file cannot be combined: the Azure file is read by the download"
  fi
  [ -n "$CLOUD_RANGES_AZURE_FILE" ] || return 0
  case "$CLOUD_RANGES_AZURE_FILE" in
    /*) ;;
    *) CLOUD_RANGES_AZURE_FILE="$CLOUD_RANGES_INVOKED_FROM/$CLOUD_RANGES_AZURE_FILE" ;;
  esac
  [ -f "$CLOUD_RANGES_AZURE_FILE" ] || cloud_ranges_fail "--azure-file: $CLOUD_RANGES_AZURE_FILE is not a file"
  CLOUD_RANGES_AZURE_FILE="$(cd "$(dirname "$CLOUD_RANGES_AZURE_FILE")" && pwd -P)/$(basename "$CLOUD_RANGES_AZURE_FILE")"
  case "$CLOUD_RANGES_AZURE_FILE" in
    *:*) cloud_ranges_fail "--azure-file: Docker cannot mount a path with a colon in it ($CLOUD_RANGES_AZURE_FILE): move or rename the file" ;;
  esac
}

cloud_ranges_announce() {
  local azure="only a Service Tags file you downloaded yourself (--azure-file <path>)"
  [ -z "$CLOUD_RANGES_AZURE_FILE" ] || azure="the Service Tags file you gave: $CLOUD_RANGES_AZURE_FILE"
  cat <<SOURCES
Cloud IP ranges: downloading the IP ranges the cloud providers publish into
$CLOUD_RANGES_DIR/, so that the gateway can label a client address "cloud" (identity
findings only; never used to allow or refuse a call):
  AWS     https://ip-ranges.amazonaws.com/ip-ranges.json
  Google  https://www.gstatic.com/ipranges/cloud.json
  Azure   $azure
Each file is published by its provider under the provider's own terms, which
apply to this download. $CLOUD_RANGES_SCRIPT --no-cloud-ranges starts without it.
SOURCES
}

# docker compose for the steps below. With the mTLS override in COMPOSE_FILE
# the project is whole only with the spire profile (the gateway depends on a
# service of it): without it Compose refuses every command.
cloud_ranges_compose() {
  case ":${COMPOSE_FILE:-}:" in
    *":docker-compose.mtls.yml:"*) docker compose --profile spire "$@" ;;
    *) docker compose "$@" ;;
  esac
}

# The egress proxy's credentials as a file for the run, when there are any.
# The value is the one Compose substitutes (the shell's variable, else the
# line in .env), read from Compose itself and never printed. The file is in
# the package folder, which Docker can always mount (the stack mounts
# cloud-ip-ranges/ from it), and goes when the run ends, however it ends.
cloud_ranges_credentials() {
  local environment value folder
  if ! environment=$(cloud_ranges_compose config --environment); then
    echo "ERROR: Docker Compose could not say whether the egress proxy has credentials (above)." >&2
    return 1
  fi
  value=$(printf '%s\n' "$environment" | sed -n 's/^BRUTOR_OUTBOUND_PROXY_CREDENTIALS=//p' | head -n 1)
  [ -n "$value" ] || return 0
  folder=$(pwd -P)
  case "$folder" in
    *:*) echo "ERROR: Docker cannot mount a path with a colon in it ($folder): move the package folder to give the download the proxy's credentials" >&2
         return 1 ;;
  esac
  CLOUD_RANGES_CREDENTIALS_FILE=$(umask 077 && mktemp "$folder/.cloud-ip-ranges-proxy-credentials.XXXXXX") || return 1
  trap cloud_ranges_forget_credentials EXIT
  trap 'cloud_ranges_forget_credentials; exit 130' INT
  trap 'cloud_ranges_forget_credentials; exit 143' TERM
  printf '%s' "$value" > "$CLOUD_RANGES_CREDENTIALS_FILE"
}

cloud_ranges_forget_credentials() {
  [ -z "$CLOUD_RANGES_CREDENTIALS_FILE" ] || rm -f -- "$CLOUD_RANGES_CREDENTIALS_FILE"
  CLOUD_RANGES_CREDENTIALS_FILE=""
  trap - EXIT INT TERM
}

# What the project has: "container <id>", "volume <name>" and "network <name>"
# lines. Fails when Docker cannot say, and then nothing is removed.
cloud_ranges_project_state() {
  local project containers volumes networks
  project=$(cloud_ranges_compose config --no-interpolate | sed -n 's/^name: //p' | head -n 1) || return 1
  [ -n "$project" ] || return 1
  containers=$(cloud_ranges_compose --profile cloud-ip-ranges ps -a -q) || return 1
  volumes=$(docker volume ls -q --filter "label=com.docker.compose.project=$project") || return 1
  networks=$(docker network ls --format '{{.Name}}' --filter "label=com.docker.compose.project=$project") || return 1
  printf '%s\n' "$containers" | sed -n 's/^./container &/p'
  printf '%s\n' "$volumes" | sed -n 's/^./volume &/p'
  printf '%s\n' "$networks" | sed -n 's/^./network &/p'
}

# After a failed run: removes what it created, the lines of the state after
# it that were not in the state before ($1).
cloud_ranges_remove_leftovers() {
  local before=$1 after leftovers kind name removed=0
  after=$(cloud_ranges_project_state) || return 0
  leftovers=$(printf '%s\n' "$after" | grep -vxF -f <(printf '%s\n' "$before") || true)
  for kind in container volume network; do
    while IFS= read -r name; do
      [ -n "$name" ] || continue
      case "$kind" in
        container) docker rm -f "$name" >/dev/null ;;
        volume) docker volume rm "$name" >/dev/null ;;
        network) docker network rm "$name" >/dev/null ;;
      esac && removed=$((removed + 1))
    done < <(printf '%s\n' "$leftovers" | sed -n "s/^$kind //p")
  done
  [ "$removed" -eq 0 ] || echo "  removed what the failed download had created ($removed containers, volumes and networks)" >&2
}

cloud_ranges_fetch() {
  local mount=() command=() before="" known=0 status=0
  mkdir -p "$CLOUD_RANGES_DIR"
  if [ -n "$CLOUD_RANGES_AZURE_FILE" ]; then
    mount=(-v "$CLOUD_RANGES_AZURE_FILE:$CLOUD_RANGES_AZURE_IN_CONTAINER:ro")
    command=("$CLOUD_RANGES_BINARY" --fetch-cloud-ip-ranges "$CLOUD_RANGES_IN_CONTAINER" --azure-file "$CLOUD_RANGES_AZURE_IN_CONTAINER")
  fi
  cloud_ranges_credentials || return 1
  if [ -n "$CLOUD_RANGES_CREDENTIALS_FILE" ]; then
    mount+=(-v "$CLOUD_RANGES_CREDENTIALS_FILE:$CLOUD_RANGES_CREDENTIALS_IN_CONTAINER:ro")
  fi
  if before=$(cloud_ranges_project_state); then known=1; fi
  cloud_ranges_compose --profile cloud-ip-ranges run --rm --user "$(id -u):$(id -g)" \
    ${mount[@]+"${mount[@]}"} cloud-ip-ranges ${command[@]+"${command[@]}"} || status=$?
  cloud_ranges_forget_credentials
  if [ "$status" -ne 0 ] && [ "$known" -eq 1 ]; then
    cloud_ranges_remove_leftovers "$before"
  fi
  return "$status"
}

# The gateway reports ranges older than 30 days as stale; so does this.
cloud_ranges_warn_if_stale() {
  local provenance="$CLOUD_RANGES_DIR/PROVENANCE.json"
  [ -f "$provenance" ] || return 0
  if [ -n "$(find "$provenance" -mtime +30 2>/dev/null)" ]; then
    echo "WARNING: the cloud IP ranges are more than 30 days old ($provenance)." >&2
    echo "         Download them again: $CLOUD_RANGES_SCRIPT --refresh-cloud-ranges" >&2
  fi
}

# The step, before the stack starts. With --refresh-cloud-ranges it is the
# whole run: it ends the script, with 1 when the download failed.
cloud_ranges_step() {
  if [ "$CLOUD_RANGES" -eq 1 ]; then
    cloud_ranges_announce
    if cloud_ranges_fetch; then
      echo "  the cloud IP ranges are in $CLOUD_RANGES_DIR/"
    elif [ "$CLOUD_RANGES_REFRESH_ONLY" -eq 1 ]; then
      cloud_ranges_warn_if_stale
      cloud_ranges_fail "the cloud IP ranges were not downloaded (above); the files already in $CLOUD_RANGES_DIR/ stay as they were."
    else
      echo "WARNING: the cloud IP ranges were not downloaded (above). The gateway starts with the" >&2
      echo "         files already in $CLOUD_RANGES_DIR/, or without the cloud label when there are none." >&2
      echo "         Try again once it is running: $CLOUD_RANGES_SCRIPT --refresh-cloud-ranges" >&2
    fi
  else
    echo "Cloud IP ranges: not downloaded (--no-cloud-ranges); no address is labelled cloud unless"
    echo "$CLOUD_RANGES_DIR/ holds the files of an earlier download."
  fi
  cloud_ranges_warn_if_stale
  if [ "$CLOUD_RANGES_REFRESH_ONLY" -eq 1 ]; then
    echo "Done. The running gateway reads the new files within ten minutes; nothing else was started."
    exit 0
  fi
}
