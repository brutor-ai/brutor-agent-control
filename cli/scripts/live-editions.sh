#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# The edition rules of the CLI against live control planes: both builds
# (Community `brutor`, Enterprise `brutor` from cli/enterprise) against both
# editions, as the docs' Enterprise page states them.
#
#   Community build, Community server   every Community command; no notice
#   Community build, Enterprise server  every Community command; one notice
#                                       line on stderr, once a day per
#                                       profile, none with --quiet
#   Enterprise build, Community server  the Enterprise groups hidden from
#                                       help; invoked, exit 12 naming the
#                                       edition; the server is not asked
#   Enterprise build, Enterprise server the groups shown and run; no notice;
#                                       a feature the licence does not grant
#                                       hidden, and exit 12 naming the licence
#
#   live-editions.sh community-ed.json enterprise-ed.json
#
# Each file describes one control plane as cli/crates/brutor-cli/tests/live.rs
# reads BRUTOR_TEST_LIVE ({"control_plane", "username", "password_file"}),
# plus, for the Enterprise one, "unlicensed": a feature id its licence does
# not grant and "unlicensed_command": a command of that feature's group
# (optional). BRUTOR_COMMUNITY_BIN and BRUTOR_ENTERPRISE_BIN are the two
# builds. Each run has a HOME of its own (no keychain, no person's profile).
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: $0 community.json enterprise.json" >&2; exit 2; }
: "${BRUTOR_COMMUNITY_BIN:?the Community build}" "${BRUTOR_ENTERPRISE_BIN:?the Enterprise build}"
COM=$1
ENT=$2
WORK=$(mktemp -d "${TMPDIR:-/tmp}/brutor-editions.XXXXXXXX")
trap 'rm -rf "$WORK"' EXIT
FAILED=0
ok() { echo "ok: $*"; }
bad() { echo "FAIL: $*" >&2; FAILED=$((FAILED + 1)); }
get() { python3 -c 'import json,sys; v=json.load(open(sys.argv[1])).get(sys.argv[2]); print("" if v is None else v)' "$1" "$2"; }

# session <name> <binary> <server.json>: a signed-in HOME; prints its path.
session() {
  local home="$WORK/$1"
  mkdir -p "$home"
  HOME="$home" XDG_CONFIG_HOME="$home/.config" XDG_CACHE_HOME="$home/.cache" XDG_STATE_HOME="$home/.local/state" \
    BRUTOR_NO_INPUT=1 "$2" --json login "$(get "$3" control_plane)" --password-stdin --username "$(get "$3" username)" \
    --insecure-file-storage <"$(get "$3" password_file)" >"$home/login.json" 2>"$home/login.err" \
    || { cat "$home/login.err" >&2; bad "$1: login"; }
  echo "$home"
}
# in <home> <binary> <args...>: runs; stdout in $home/out, stderr in $home/err, rc in $RC.
in_() {
  local home=$1 bin=$2
  shift 2
  RC=0
  HOME="$home" XDG_CONFIG_HOME="$home/.config" XDG_CACHE_HOME="$home/.cache" XDG_STATE_HOME="$home/.local/state" \
    BRUTOR_NO_INPUT=1 "$bin" "$@" </dev/null >"$home/out" 2>"$home/err" || RC=$?
}
NOTICE="Enterprise build"
ENTERPRISE_GROUPS=(tenants system discovery kb deployments portal registry bundles)

# -- Community build, Community server -------------------------------------
h=$(session cc "$BRUTOR_COMMUNITY_BIN" "$COM")
in_ "$h" "$BRUTOR_COMMUNITY_BIN" whoami
[ "$RC" = 0 ] && ok "community/community: whoami" || bad "community/community: whoami exit $RC"
grep -q "$NOTICE" "$h/err" && bad "community/community: an Enterprise notice: $(cat "$h/err")" || ok "community/community: no notice"
in_ "$h" "$BRUTOR_COMMUNITY_BIN" --json version
grep -q '"edition": "community"' "$h/out" && ok "community/community: version names the Community server" \
  || bad "community/community: version $(cat "$h/out")"

# -- Community build, Enterprise server -------------------------------------
h=$(session ce "$BRUTOR_COMMUNITY_BIN" "$ENT")
in_ "$h" "$BRUTOR_COMMUNITY_BIN" --quiet whoami
grep -q "$NOTICE" "$h/err" && bad "community/enterprise: a notice despite --quiet" || ok "community/enterprise: --quiet, no notice"
in_ "$h" "$BRUTOR_COMMUNITY_BIN" whoami
[ "$RC" = 0 ] || bad "community/enterprise: whoami exit $RC"
[ "$(grep -c "$NOTICE" "$h/err")" = 1 ] && ok "community/enterprise: one notice line" \
  || bad "community/enterprise: the notice: $(cat "$h/err")"
in_ "$h" "$BRUTOR_COMMUNITY_BIN" whoami
grep -q "$NOTICE" "$h/err" && bad "community/enterprise: the notice twice in a day" || ok "community/enterprise: once a day"
in_ "$h" "$BRUTOR_COMMUNITY_BIN" --json systems list
[ "$RC" = 0 ] && ok "community/enterprise: a Community command runs" || bad "community/enterprise: systems list exit $RC"

# -- Enterprise build, Community server ---------------------------------------
h=$(session ec "$BRUTOR_ENTERPRISE_BIN" "$COM")
in_ "$h" "$BRUTOR_ENTERPRISE_BIN" --help
for g in "${ENTERPRISE_GROUPS[@]}"; do
  grep -Eq "^  $g " "$h/out" && bad "enterprise/community: $g shown" || true
done
ok "enterprise/community: ${ENTERPRISE_GROUPS[*]} hidden from help"
in_ "$h" "$BRUTOR_ENTERPRISE_BIN" --json system licence
[ "$RC" = 12 ] && grep -q "which this server's edition does not have" "$h/err" \
  && ok "enterprise/community: system licence exit 12, the edition named" \
  || bad "enterprise/community: system licence exit $RC: $(cat "$h/err")"
in_ "$h" "$BRUTOR_ENTERPRISE_BIN" --json systems list
[ "$RC" = 0 ] && ok "enterprise/community: a Community command runs" || bad "enterprise/community: systems list exit $RC"

# -- Enterprise build, Enterprise server ----------------------------------------
h=$(session ee "$BRUTOR_ENTERPRISE_BIN" "$ENT")
in_ "$h" "$BRUTOR_ENTERPRISE_BIN" --help
grep -Eq "^  tenants " "$h/out" && ok "enterprise/enterprise: tenants shown" || bad "enterprise/enterprise: tenants hidden"
in_ "$h" "$BRUTOR_ENTERPRISE_BIN" --json system licence
[ "$RC" = 0 ] && grep -q '"kind": "Licence"' "$h/out" && ok "enterprise/enterprise: system licence" \
  || bad "enterprise/enterprise: system licence exit $RC: $(cat "$h/err")"
grep -q "$NOTICE" "$h/err" && bad "enterprise/enterprise: a Community notice" || ok "enterprise/enterprise: no notice"
in_ "$h" "$BRUTOR_ENTERPRISE_BIN" --json bundles list
[ "$RC" = 0 ] && ok "enterprise/enterprise: bundles list (a tenant administrator's Enterprise group)" \
  || bad "enterprise/enterprise: bundles list exit $RC: $(cat "$h/err")"
unlicensed=$(get "$ENT" unlicensed)
if [ -n "$unlicensed" ]; then
  read -r -a cmd <<<"$(get "$ENT" unlicensed_command)"
  in_ "$h" "$BRUTOR_ENTERPRISE_BIN" --help
  grep -Eq "^  ${cmd[0]} " "$h/out" && bad "enterprise/enterprise: ${cmd[0]} shown without $unlicensed" \
    || ok "enterprise/enterprise: ${cmd[0]} hidden ($unlicensed not licensed)"
  in_ "$h" "$BRUTOR_ENTERPRISE_BIN" --json "${cmd[@]}"
  [ "$RC" = 12 ] && grep -q "not licensed on this server" "$h/err" \
    && ok "enterprise/enterprise: ${cmd[*]} exit 12, the licence named" \
    || bad "enterprise/enterprise: ${cmd[*]} exit $RC: $(cat "$h/err")"
fi

[ "$FAILED" = 0 ] && echo "every edition rule holds" || { echo "$FAILED rule(s) broken" >&2; exit 1; }
