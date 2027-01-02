#!/bin/sh
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# =============================================================================
# Brutor Agent Control Admin Console: container entrypoint
#
# 1. Writes the console's configuration from the container's environment.
# 2. Writes the security headers (the Content-Security-Policy and the rest)
#    from nginx-security-headers.conf and the container's environment.
# 3. Writes nginx's logging: text, or JSON lines with BRUTOR_LOG_JSON_ENABLED.
# 4. Starts nginx.
#
# The variables are defined in src/envRegistry.json; this script is shell and
# cannot read it, so src/__tests__/runtimeConfigEntrypoint.test.ts and
# src/__tests__/logJsonEntrypoint.test.ts hold the names and the defaults
# below to the registry. No other name is read.
# =============================================================================

set -e

# Where the generated nginx logging goes (writable by the nginx user).
NGINX_CONF_DIR=/etc/nginx/conf.d
# The pipe nginx writes its error log to in JSON mode, and its reader.
ERROR_LOG_PIPE=/tmp/brutor-nginx-error.pipe
ERROR_LOG_AWK=/usr/local/lib/brutor/nginx-error-log.awk

# BRUTOR_LOG_JSON_ENABLED, read as every Brutor component reads a switch:
# true, false, 1, 0, yes, no, on, off (any case); unset or empty is false.
case "$(printf '%s' "${BRUTOR_LOG_JSON_ENABLED:-false}" | tr '[:upper:]' '[:lower:]')" in
    true|1|yes|on) LOG_JSON=true ;;
    false|0|no|off|"") LOG_JSON=false ;;
    *)
        echo "BRUTOR_LOG_JSON_ENABLED must be one of true, false, 1, 0, yes, no, on, off" >&2
        exit 1
        ;;
esac

# One line of this script's own output, as text or as a JSON line.
say() {
    if [ "$LOG_JSON" = true ]; then
        printf '{"timestamp":"%s","level":"INFO","logger":"admin-console.entrypoint","message":"%s"}\n' \
            "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g')"
    else
        echo "$1"
    fi
}

# -----------------------------------------------------------------------------
# 1. The console's configuration
#
# env-config.js is loaded by index.html before the application. It sets
# window._env_, which src/env.ts reads under the variables' own names.
# -----------------------------------------------------------------------------

say "Brutor Agent Control Admin Console: writing the configuration"

cat > /usr/share/nginx/html/env-config.js << CONFIG
// The container's configuration, written at start from its environment.
// Do not edit: the next start writes it again.
window._env_ = {
  BRUTOR_CONTROL_PLANE_PUBLIC_URL: "${BRUTOR_CONTROL_PLANE_PUBLIC_URL:-http://localhost:5050}",
  BRUTOR_GATEWAY_PUBLIC_URL: "${BRUTOR_GATEWAY_PUBLIC_URL:-http://localhost:8100}",
  BRUTOR_DEBUG_ENABLED: "${BRUTOR_DEBUG_ENABLED:-false}"
};
CONFIG

# The two addresses are not secrets: the browser is sent them.
say "  Control Plane: ${BRUTOR_CONTROL_PLANE_PUBLIC_URL:-http://localhost:5050}"
say "  Core Gateway:  ${BRUTOR_GATEWAY_PUBLIC_URL:-http://localhost:8100}"

if [ -z "${BRUTOR_CONTROL_PLANE_PUBLIC_URL}" ]; then
    say "  BRUTOR_CONTROL_PLANE_PUBLIC_URL is not set: the console calls the default address"
fi
if [ -z "${BRUTOR_GATEWAY_PUBLIC_URL}" ]; then
    say "  BRUTOR_GATEWAY_PUBLIC_URL is not set: the console shows the default address"
fi

# -----------------------------------------------------------------------------
# 2. The security headers
#
# The template's placeholders, as scripts/content-security-policy.mjs fills
# them for the development server (src/__tests__/securityHeaders.test.ts
# holds the two to each other). The nonce is nginx's $request_id, which the
# html location also writes into the page in place of the build's placeholder.
# -----------------------------------------------------------------------------

NGINX_DIR=/etc/nginx

# A switch of the registry: true, false, 1, 0, yes, no, on, off (any case).
switch() {
    case "$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')" in
        ''|false|0|no|off) echo false ;;
        true|1|yes|on) echo true ;;
        *) echo "  $1 is not valid: it must be one of true, false, 1, 0, yes, no, on, off" >&2; exit 1 ;;
    esac
}

# The origin of an http(s) URL, as a browser writes it: scheme and host in
# lower case, the default port left out.
origin() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed -E \
        -e 's|^(https?://[^/?#]*).*$|\1|' \
        -e 's|^(https://[^/]*):443$|\1|' \
        -e 's|^(http://[^/]*):80$|\1|'
}

CONTROL_PLANE_URL="${BRUTOR_CONTROL_PLANE_PUBLIC_URL:-http://localhost:5050}"
case "$(printf '%s' "$CONTROL_PLANE_URL" | tr '[:upper:]' '[:lower:]')" in
    http://?*|https://?*|/) ;;
    *) echo "  BRUTOR_CONTROL_PLANE_PUBLIC_URL is not valid: it must be an http:// or https:// URL, or /" >&2; exit 1 ;;
esac
REPORT_ONLY=$(switch BRUTOR_CSP_REPORT_ONLY_ENABLED "${BRUTOR_CSP_REPORT_ONLY_ENABLED:-false}")
HSTS_PRELOAD=$(switch BRUTOR_HSTS_PRELOAD_ENABLED "${BRUTOR_HSTS_PRELOAD_ENABLED:-false}")

CONTROL_PLANE_ORIGIN=$(origin "$CONTROL_PLANE_URL")
CONTROL_PLANE_WS_ORIGIN=$(printf '%s' "$CONTROL_PLANE_ORIGIN" | sed -E 's#^http#ws#')
REPORT_URI="$CONTROL_PLANE_ORIGIN/v1/csp-reports"
if [ "$CONTROL_PLANE_URL" = / ]; then
    # The console's own address, whichever that is for this visitor.
    CONTROL_PLANE_ORIGIN="'self'"
    CONTROL_PLANE_WS_ORIGIN="'self'"
    REPORT_URI=/v1/csp-reports
fi
CSP_HEADER=Content-Security-Policy
[ "$REPORT_ONLY" = true ] && CSP_HEADER=Content-Security-Policy-Report-Only
PRELOAD=
[ "$HSTS_PRELOAD" = true ] && PRELOAD='; preload'

sed \
    -e "s|@CSP_HEADER@|$CSP_HEADER|g" \
    -e 's|@NONCE@|$request_id|g' \
    -e "s|@CONTROL_PLANE_ORIGIN@|$CONTROL_PLANE_ORIGIN|g" \
    -e "s|@CONTROL_PLANE_WS_ORIGIN@|$CONTROL_PLANE_WS_ORIGIN|g" \
    -e "s|@REPORT_URI@|$REPORT_URI|g" \
    -e "s|@HSTS_PRELOAD@|$PRELOAD|g" \
    "$NGINX_DIR/security-headers.conf.template" > "$NGINX_DIR/conf.d/security-headers.conf"

say "  Content-Security-Policy: $([ "$REPORT_ONLY" = true ] && echo 'report-only (BRUTOR_CSP_REPORT_ONLY_ENABLED)' || echo enforced), reports to $REPORT_URI"

# -----------------------------------------------------------------------------
# 3. nginx's logging
#
# nginx.conf includes two files written here: logging-main.conf (the error
# log, main context) and logging-http.conf (the access log, http context).
# JSON: the access log is one object per request on stdout (escape=json); the
# error log, which nginx writes only as text, goes to a pipe that
# nginx-error-log.awk turns into JSON lines on stderr.
# -----------------------------------------------------------------------------

if [ "$LOG_JSON" = true ]; then
    rm -f "$ERROR_LOG_PIPE"
    mkfifo "$ERROR_LOG_PIPE"
    # The reader runs beside nginx; when the shell becomes nginx below, nginx
    # (PID 1) is its parent and reaps it.
    awk -f "$ERROR_LOG_AWK" < "$ERROR_LOG_PIPE" &
    cat > "$NGINX_CONF_DIR/logging-main.conf" << 'NGINX'
error_log stderr warn;
NGINX
    # The path without its query (a query can carry an authorization code or
    # a sign-in token), as the client asked for it (not after the single-page
    # fallback).
    cat > "$NGINX_CONF_DIR/logging-http.conf" << 'NGINX'
map $request_uri $brutor_path {
    ~^(?<path>[^?]*) $path;
}
log_format brutor_json escape=json '{"timestamp":"$time_iso8601","level":"INFO","logger":"admin-console.access",'
    '"message":"$request_method $brutor_path $status","remote_addr":"$remote_addr","method":"$request_method",'
    '"path":"$brutor_path","protocol":"$server_protocol","status":$status,"body_bytes_sent":$body_bytes_sent,'
    '"request_time":$request_time,"referer":"$http_referer","user_agent":"$http_user_agent",'
    '"x_forwarded_for":"$http_x_forwarded_for","request_id":"$request_id"}';
access_log /dev/stdout brutor_json;
NGINX
    say "  Log: JSON lines"
    # Everything nginx writes to stderr (its error log, and what it says
    # before the configuration is read) goes through the reader.
    exec nginx -e stderr -g "daemon off;" 2> "$ERROR_LOG_PIPE"
fi

cat > "$NGINX_CONF_DIR/logging-main.conf" << 'NGINX'
error_log /var/log/nginx/error.log warn;
NGINX
cat > "$NGINX_CONF_DIR/logging-http.conf" << 'NGINX'
log_format main '$remote_addr - $remote_user [$time_local] "$request" '
                '$status $body_bytes_sent "$http_referer" '
                '"$http_user_agent" "$http_x_forwarded_for"';
access_log /var/log/nginx/access.log main;
NGINX

# -----------------------------------------------------------------------------
# 4. nginx
# -----------------------------------------------------------------------------

exec nginx -g "daemon off;"
