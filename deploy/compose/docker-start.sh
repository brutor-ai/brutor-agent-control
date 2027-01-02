#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# Brutor Agent Control Community Edition - start.
#
# Fills in any generated value that is still empty in .env (so a clone of the
# source repository works too), checks this machine (one list of what is
# missing or must be upgraded: Docker, Compose, CPUs, memory, disk, ports and
# the skill sandbox, scripts/preflight.sh), downloads the IP ranges the cloud
# providers publish (after naming them), starts the stack and waits until it
# is healthy. It asks no questions. `docker compose up -d` is the manual way
# to start a downloaded package, without the checks.
#
#   ./docker-start.sh                     the seven services, after downloading
#                                         the cloud IP ranges into cloud-ip-ranges/
#   ./docker-start.sh --no-cloud-ranges   the same without the download
#   ./docker-start.sh --azure-file <path> and the Azure Service Tags file you
#                                         downloaded from Microsoft
#   ./docker-start.sh --refresh-cloud-ranges
#                                         only the download (the running gateway
#                                         reads the new files within ten minutes)
#   ./docker-start.sh --with-spire        and workload identity with SPIRE
#                                         (the spire profile): see README.md
#   ./docker-start.sh --with-spire --with-mtls
#                                         and the gateway's mTLS listener on
#                                         8443 (docker-compose.mtls.yml)
#   ./docker-start.sh --with-spire --print-bundle
#                                         prints SPIRE's current trust bundle
#                                         (PEM, for curl) and starts nothing
#   ./docker-start.sh --upgrade-from <folder>
#                                         upgrades the installation started from
#                                         that package's folder to this release,
#                                         with its data: checks, a backup in that
#                                         folder, its .env's secrets carried here
#   ./docker-start.sh --restore-from <backup>
#                                         the way back from such an upgrade: the
#                                         data and .env as they were; starts nothing
# Before it starts anything it checks that the data on this machine is this
# installation's (scripts/installation.sh): data another installation left
# stops it, with the choices.
# README.md says more about each. ./docker-cleanup.sh removes the installation.
set -euo pipefail
# Where a relative --azure-file is read from: the folder the script was started in.
INVOKED_FROM=$(pwd -P)
cd "$(dirname "$0")"

ENV_FILE=.env

fail() { echo "ERROR: $*" >&2; exit 1; }
usage() {
  awk 'NR >= 5 { if (!/^#/) exit; sub(/^# ?/, ""); print }' "$0"
}

# The cloud IP ranges: the same file in the Enterprise package.
CLOUD_RANGES_SCRIPT=./docker-start.sh
CLOUD_RANGES_BINARY=/app/brutor-gateway-core
CLOUD_RANGES_INVOKED_FROM=$INVOKED_FROM
# shellcheck source=scripts/cloud-ip-ranges.sh
. scripts/cloud-ip-ranges.sh
# Workload identity with SPIRE and the mTLS listener: the same file in the
# Enterprise package.
SPIRE_SCRIPT=./docker-start.sh
# shellcheck source=scripts/spire.sh
. scripts/spire.sh
# The preflight and the wait for the stack: the same file in the Enterprise
# package. The free disk the package needs: its images (3.8 GB, measured for
# 0.11.33), and with the database, logs and the media store's default limit of
# 10 GB (BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES), 20 GB.
PREFLIGHT_SCRIPT=./docker-start.sh
PREFLIGHT_DISK_GB_MIN=5
PREFLIGHT_DISK_GB_WANT=20
# shellcheck source=scripts/preflight.sh
. scripts/preflight.sh
# Which installation the data on this machine is, the upgrade and the way
# back: the same file in the Enterprise package.
INSTALLATION_SCRIPT=./docker-start.sh
INSTALLATION_THIS_EDITION=community
# shellcheck source=scripts/installation.sh
. scripts/installation.sh
UPGRADE_FROM=""
RESTORE_FROM=""

while [ $# -gt 0 ]; do
  cloud_ranges_option "$@"
  if [ "$CLOUD_RANGES_TAKEN" -gt 0 ]; then
    shift "$CLOUD_RANGES_TAKEN"
    continue
  fi
  spire_option "$@"
  if [ "$SPIRE_TAKEN" -gt 0 ]; then
    shift "$SPIRE_TAKEN"
    continue
  fi
  case "$1" in
    --upgrade-from)
      [ $# -ge 2 ] || fail "--upgrade-from needs the folder of the package the installation was started from"
      UPGRADE_FROM=$2
      shift 2 ;;
    --restore-from)
      [ $# -ge 2 ] || fail "--restore-from needs a backup folder (<old folder>/upgrade-backups/<time>)"
      RESTORE_FROM=$2
      shift 2 ;;
    -h | --help)
      usage
      exit 0 ;;
    *) fail "unknown option '$1': the options are --no-cloud-ranges, --azure-file <path>, --refresh-cloud-ranges, --with-spire, --with-mtls, --print-bundle, --upgrade-from <folder> and --restore-from <backup> (./docker-start.sh --help)" ;;
  esac
done
if [ -n "$UPGRADE_FROM" ] && [ -n "$RESTORE_FROM" ]; then
  fail "--upgrade-from and --restore-from exclude each other"
fi
if [ "$CLOUD_RANGES_REFRESH_ONLY" -eq 1 ] && [ -n "$UPGRADE_FROM$RESTORE_FROM" ]; then
  fail "--refresh-cloud-ranges cannot be combined with --upgrade-from or --restore-from: the refresh starts nothing"
fi
if [ -n "$RESTORE_FROM" ] && [ "$WITH_SPIRE" -eq 1 ]; then
  fail "--restore-from and --with-spire cannot be combined: the way back starts nothing"
fi
cloud_ranges_check
# The mTLS override needs SPIRE (scripts/spire.sh); with it, Compose reads it
# after COMPOSE_FILE's files.
spire_check
spire_use_override

[ -f "$ENV_FILE" ] || fail "$ENV_FILE is missing. Run this from the package folder."
# Docker itself first: nothing below works without it. The rest of the
# preflight (versions, resources, ports, the skill sandbox) runs once .env is
# filled in, before anything is started.
if ! preflight_docker; then
  preflight_report || true
  exit 1
fi

# --print-bundle prints the running SPIRE Server's bundle and starts nothing.
spire_print_bundle

# --restore-from puts back the installation an upgrade started from and
# starts nothing.
if [ -n "$RESTORE_FROM" ]; then
  installation_restore "$RESTORE_FROM"
  exit 0
fi

rand_hex() {  # rand_hex <bytes>
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$1"
  else
    LC_ALL=C od -An -N "$1" -tx1 /dev/urandom | tr -d ' \n'
  fi
}

# Fill in KEY=<value> when the line is `KEY=` with nothing after it. A value
# that is already there is never touched.
mint() {  # mint <KEY> <value>
  local key=$1 value=$2 tmp
  INSTALLATION_GENERATED+=("$key")
  grep -Eq "^${key}=[[:space:]]*$" "$ENV_FILE" || return 0
  tmp=$(mktemp)
  awk -v k="$key" -v v="$value" '
    $0 ~ "^" k "=[ \t]*$" && !done { print k "=" v; done = 1; next }
    { print }
  ' "$ENV_FILE" > "$tmp"
  cat "$tmp" > "$ENV_FILE"
  rm -f "$tmp"
  echo "  generated $key"
}

echo "Checking $ENV_FILE"
mint DB_PASSWORD                    "$(rand_hex 24)"
mint ENCRYPTION_KEY                 "$(rand_hex 32)"
mint BRUTOR_GATEWAY_SERVICE_API_KEY "sk_brutor_api_$(rand_hex 24)"
mint BRUTOR_SKILL_RUNNER_JWT_SECRET "$(rand_hex 32)"
mint BRUTOR_EVIDENCE_SIGNING_KEY    "$(rand_hex 32)"
mint BRUTOR_AUDIT_SIGNING_KEY       "$(rand_hex 32)"
mint BRUTOR_WITNESS_SIGNING_KEY     "$(rand_hex 32)"
mint BRUTOR_DEPLOYMENT_ID           "brutor-$(rand_hex 8)"
mint BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD  "$(rand_hex 12)"
mint REDIS_CORE_PASSWORD            "$(rand_hex 24)"
mint REDIS_CONTROL_PLANE_PASSWORD   "$(rand_hex 24)"
installation_fill

# --upgrade-from: the installation in that folder, checked and backed up
# there, and its .env's generated values and data settings carried into this
# one (scripts/installation.sh). A start that fails from here on names the
# way back.
if [ -n "$UPGRADE_FROM" ]; then
  installation_upgrade_prepare "$UPGRADE_FROM"
  trap installation_upgrade_on_exit EXIT
  installation_upgrade_carry
fi

value_of() { sed -n "s/^$1=//p" "$ENV_FILE" | head -n 1; }

# A value that is there is never replaced, so one that a component would
# refuse has to stop the start here, with its name: the compose file only
# notices an empty line, and the component's own message comes later and from
# inside a container. The value itself is not printed.
BAD_VALUES=0
check() {  # check <KEY> <pattern for the whole value> <the rule in words>
  if ! value_of "$1" | grep -Eq "^($2)\$"; then
    echo "ERROR: $1 in $ENV_FILE is not usable: it must be $3." >&2
    BAD_VALUES=$((BAD_VALUES + 1))
  fi
}
no_placeholder() {  # the core and the control plane refuse these, in any case
  if value_of "$1" | grep -Eiq 'your-|change-this|changeme|example'; then
    echo "ERROR: $1 in $ENV_FILE is not usable: it contains your-, change-this, changeme or example," >&2
    echo "       which the services take for the value of an example file." >&2
    BAD_VALUES=$((BAD_VALUES + 1))
  fi
}
check DB_PASSWORD                    '[A-Za-z0-9._~-]{8,}' "at least 8 letters, digits, ., _, ~ or - (it is written into a database URL)"
check ENCRYPTION_KEY                 '.{32,}' "at least 32 characters"
check BRUTOR_GATEWAY_SERVICE_API_KEY 'sk_brutor_api_[A-Za-z0-9_-]{32,}' "sk_brutor_api_ followed by at least 32 letters, digits, - or _"
check BRUTOR_SKILL_RUNNER_JWT_SECRET '.{32,}' "at least 32 characters"
check BRUTOR_EVIDENCE_SIGNING_KEY    '[0-9a-fA-F]{64}' "exactly 64 hex characters"
check BRUTOR_AUDIT_SIGNING_KEY       '[0-9a-fA-F]{64}' "exactly 64 hex characters"
check BRUTOR_WITNESS_SIGNING_KEY     '[0-9a-fA-F]{64}' "exactly 64 hex characters"
check BRUTOR_DEPLOYMENT_ID           '.+' "not empty"
check BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD  '.{8,}' "at least 8 characters"
check REDIS_CORE_PASSWORD            '[0-9a-fA-F]{32,}' "at least 32 hex characters (it is written into a URL)"
check REDIS_CONTROL_PLANE_PASSWORD   '[0-9a-fA-F]{32,}' "at least 32 hex characters (it is written into a URL)"
no_placeholder ENCRYPTION_KEY
if [ "$BAD_VALUES" -gt 0 ]; then
  cat >&2 <<'HELP'

Nothing was started and .env was not changed. For each line named above:
  - before the first start, empty it (NAME= with nothing after the equals
    sign) and run this script again to have a value generated, or set a
    value that fits the rule;
  - on an installation that has already run, put back the value it was
    started with: a new secret does not open data stored under the old one.
HELP
  exit 1
fi
# The data on this machine must be this installation's (an upgrade first
# gives the volumes from before the labels theirs); then the fingerprint line
# follows the secrets in .env. Not for --refresh-cloud-ranges, which starts
# nothing.
if [ -n "$UPGRADE_FROM" ]; then
  installation_upgrade_relabel
fi
if [ "$CLOUD_RANGES_REFRESH_ONLY" -eq 0 ]; then
  installation_check
  installation_record
fi
# What Compose substitutes for ${NAME:-default} in docker-compose.yml: the
# shell's variable when it is set, else the line in .env, else the compose
# file's default. The addresses printed below are the ones Compose publishes.
setting_of() {  # setting_of <NAME> <the compose file's default>
  local name=$1 fallback=$2 value
  value=${!name:-}
  if [ -z "$value" ]; then
    value=$(value_of "$name" | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/")
  fi
  echo "${value:-$fallback}"
}
ADMIN_CONSOLE_PORT=$(setting_of BRUTOR_ADMIN_CONSOLE_PORT 3002)
CONTROL_PLANE_PORT=$(setting_of BRUTOR_CONTROL_PLANE_PORT 5050)
GATEWAY_PORT=$(setting_of BRUTOR_GATEWAY_PORT 8100)
MTLS_PORT=$(setting_of BRUTOR_GATEWAY_MTLS_PORT 8443)
ADMIN_USER=$(setting_of BRUTOR_DEFAULT_TENANT_ADMIN_USERNAME admin)
DB_USER_NAME=$(setting_of DB_USER brutor)
DB_DATABASE=$(setting_of DB_NAME brutor)
# The three user-facing ports listen on BIND_ADDRESS (loopback by default);
# 0.0.0.0 or :: is every address of this machine, localhost among them.
PUBLIC_HOST=$(setting_of BIND_ADDRESS 127.0.0.1)
case "$PUBLIC_HOST" in
  127.0.0.1 | 0.0.0.0 | :: | "[::]" | localhost) PUBLIC_HOST=localhost ;;
  *:*) PUBLIC_HOST="[$PUBLIC_HOST]" ;;
esac

# --- Preflight (scripts/preflight.sh) ---
# One list of what is missing or must be upgraded; a blocker stops here, before
# anything is started (not for --refresh-cloud-ranges, which starts nothing).
# The files and profiles of the start's Compose calls: the mTLS override's
# COMPOSE_FILE and the spire profile, without which Compose refuses it.
if [ "$CLOUD_RANGES_REFRESH_ONLY" -eq 0 ]; then
  PREFLIGHT_COMPOSE=()
  [ "$WITH_MTLS" -eq 0 ] || PREFLIGHT_COMPOSE=(--profile spire)
  preflight_resources
  preflight_ports
  preflight_sandbox
  preflight_report || exit 1
fi

# --- Cloud IP ranges (scripts/cloud-ip-ranges.sh) ---
# Downloaded before the stack starts, after naming the sources; with
# --refresh-cloud-ranges this is the whole run.
cloud_ranges_step

echo "Starting (the first start pulls the images and sets up the database; allow a few minutes)"
# --- Workload identity with SPIRE (--with-spire, scripts/spire.sh) ---
# With the mTLS override SPIRE starts first and the stack with the profile,
# every service but the sample agent; the rest of SPIRE, the registration and
# the sample agent's run once the stack is healthy.
spire_before_stack
# shellcheck disable=SC2119 # no Compose file of its own: the plain package
spire_stack
# No `--wait`: it waits for the skill runner too, which stays unhealthy where
# its sandbox cannot work (and the rest of the stack serves all the same).
# shellcheck disable=SC2086 # empty without the override; one service name per word
docker compose $SPIRE_STACK_PROFILE up -d $SPIRE_STACK_SERVICES
# shellcheck disable=SC2086 # the services started: those named, or every one
STACK_SERVICES=${SPIRE_STACK_SERVICES:-$(docker compose $SPIRE_STACK_PROFILE config --services)}
PREFLIGHT_COMPOSE=()
[ -z "$SPIRE_STACK_PROFILE" ] || PREFLIGHT_COMPOSE=(--profile spire)
# shellcheck disable=SC2086 # one service name per word
stack_wait 300 $STACK_SERVICES || exit 1
spire_after_stack

# --- The summary (scripts/preflight.sh, the same in the Enterprise package) ---
CONTROL_PLANE_URL="http://${PUBLIC_HOST}:${CONTROL_PLANE_PORT}"
SUMMARY_TITLE="Brutor Agent Control Community Edition"
SUMMARY_ACCESS=(
  "Admin Console|http://${PUBLIC_HOST}:${ADMIN_CONSOLE_PORT}"
  "Core Gateway|http://${PUBLIC_HOST}:${GATEWAY_PORT}"
  "Control Plane|${CONTROL_PLANE_URL}"
  "API docs|${CONTROL_PLANE_URL}/docs"
)
if [ "$WITH_MTLS" -eq 1 ]; then
  SUMMARY_ACCESS+=("mTLS listener|https://localhost:${MTLS_PORT}  (agents present their X.509-SVID)")
fi
SUMMARY_SIGN_IN=(
  ""
  "  Admin Console, tenant administrator:"
  "    User name: ${ADMIN_USER}"
  "    Password:  BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD in .env"
  "    The first sign-in sets up a second factor: a passkey, or an authenticator app"
)
SUMMARY_SECTIONS=""
SUMMARY_DB_USER=$DB_USER_NAME
SUMMARY_DB_NAME=$DB_DATABASE
# --upgrade-from: the old folder retired, and what was done.
if [ -n "$UPGRADE_FROM" ]; then
  installation_upgrade_finish
fi
stack_summary
