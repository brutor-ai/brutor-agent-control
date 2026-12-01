#!/bin/sh
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# Registers the spire profile with the Control Plane, as the tenant
# administrator. The start script copies it INTO the control-plane container
# and runs it there (`docker compose cp spire/register.sh
# control-plane:/tmp/register.sh`, then `docker compose exec -T control-plane
# sh /tmp/register.sh <command>`),
# where the Control Plane answers on localhost:5050 and the administrator's
# first sign-in is already in the environment: no credential leaves the
# container and none is printed.
#
#   register         the workload issuer, the AI System and the agent identity
#                    (again on every run: what exists is kept)
#   level <run id>   the credential level the run reports
#
# What `register` makes, by name, in the tenant `default`:
#   * the identity provider "SPIRE (brutor.local)": OIDC, workload kind
#     spiffe, trust domain brutor.local, audience brutor, issuer
#     https://spire-oidc:8443 (the `iss` of the JWT-SVIDs), no JWKS URI, and
#     one trust bundle source: the SPIRE Server's bundle endpoint
#     https://spire-server:8444 (kind https_web, verified under the
#     installation's CA). JWT-SVIDs and X.509-SVIDs both verify against that
#     bundle, which the gateway refreshes as SPIRE rotates its CA: no static
#     PEM anywhere. https only: the Control Plane refuses a SPIFFE issuer over
#     plain http;
#   * the AI System "Sample workload agent", in the lifecycle stage proposed,
#     with the tenant's enabled chat models that have their credential
#     assigned to it (credential_configured of GET /v1/admin/llms: the key,
#     the cloud credential or none needed). A model without one, as the seed
#     leaves a provider's models until somebody gives the key, is never
#     assigned: the sample agent calls the first model it is given, and that
#     call would fail. Give the key and run this again to assign it;
#   * the agent identity "Sample workload agent", subject
#     spiffe://brutor.local/sample-agent at that issuer, a member of the AI
#     System, allowed to call models.
set -eu

command=${1:-}
argument=${2:-}
case "$command" in
  register)
    [ "$#" -le 1 ] || { echo "register.sh register takes no argument: the issuer is https://spire-oidc:8443" >&2; exit 2; } ;;
  level)
    [ -n "$argument" ] || { echo "register.sh level: name the run id" >&2; exit 2; } ;;
  *) echo "usage: register.sh register | level <run id>" >&2; exit 2 ;;
esac

PROGRAM=$(cat <<'PYTHON'
import json
import os
import sys
import urllib.error
import urllib.request

BASE = os.environ.get("CONTROL_PLANE_URL", "http://localhost:5050").rstrip("/")
TENANT = "default"
TRUST_DOMAIN = "brutor.local"
BUNDLE_ENDPOINT = "https://spire-server:8444"
BUNDLE_LABEL = "SPIRE bundle endpoint"
AUDIENCE = "brutor"
SUBJECT = "spiffe://brutor.local/sample-agent"
IDP_NAME = "SPIRE (brutor.local)"
SYSTEM_NAME = "sample-workload-agent"
SYSTEM_DISPLAY = "Sample workload agent"
IDENTITY_NAME = "Sample workload agent"


class Refused(Exception):
    pass


def call(method, path, body=None, token=None, tolerate=()):
    headers = {"Accept": "application/json", "X-Tenant-ID": TENANT}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            status, raw = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    except OSError as error:
        raise Refused(f"{method} {path}: the Control Plane cannot be reached ({error})")
    try:
        parsed = json.loads(raw) if raw else None
    except ValueError:
        parsed = raw.decode(errors="replace")[:300]
    if status >= 400 and status not in tolerate:
        raise Refused(f"{method} {path}: HTTP {status}: {json.dumps(parsed)[:400]}")
    return status, parsed


def rows(body, *keys):
    if isinstance(body, list):
        return [r for r in body if isinstance(r, dict)]
    if isinstance(body, dict):
        for key in keys:
            value = body.get(key)
            if isinstance(value, list):
                return [r for r in value if isinstance(r, dict)]
            if isinstance(value, dict):
                return [r for r in value.values() if isinstance(r, dict)]
    return []


def ident(body, *keys):
    if isinstance(body, dict):
        if body.get("id"):
            return body["id"]
        for key in keys:
            inner = body.get(key)
            if isinstance(inner, dict) and inner.get("id"):
                return inner["id"]
    return None


def find(found, **match):
    for row in found:
        if all(row.get(k) == v for k, v in match.items()):
            return row
    return None


def login():
    password = os.environ.get("BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD", "")
    if not password:
        raise Refused("BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD is not set in the control-plane container")
    status, body = call("POST", "/v1/admin/users/tenant/login", {
        "username": os.environ.get("BRUTOR_DEFAULT_TENANT_ADMIN_USERNAME", "admin"),
        "password": password,
        "tenant_id": TENANT,
    }, tolerate=(401, 403))
    token = body.get("access_token") if isinstance(body, dict) else None
    if status != 200 or not token:
        raise Refused(
            f"the administrator's sign-in was refused (HTTP {status}). It uses the first password, "
            "BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD in .env: if it was changed in the Admin Console, "
            "register the issuer, the AI System and the identity there instead (README, Workload identity)"
        )
    return token


def issuer_idp(token):
    issuer = "https://spire-oidc:8443"
    # No JWKS URI and no discovery document: the keys come from the trust
    # bundle source added below, the one key authority of the issuer.
    want = {
        "workload_kind": "spiffe",
        "spiffe_trust_domain": TRUST_DOMAIN,
        "workload_audiences": [AUDIENCE],
        "jwks_uri": None,
        "well_known_url": None,
        "enabled": True,
    }
    _, body = call("GET", "/v1/admin/idps", token=token)
    existing = find(rows(body, "idps"), issuer=issuer)
    if existing is None:
        _, body = call("POST", "/v1/admin/idps", {
            "name": IDP_NAME, "issuer": issuer, "protocol": "oidc", "type": "spiffe",
            "description": "The spire profile of this package: JWT-SVIDs and X.509-SVIDs of the trust "
                           "domain brutor.local, issued by its SPIRE Server after workload attestation, "
                           "verified against the bundle of its bundle endpoint.",
            "supports_pkce": False, "supports_refresh_tokens": False,
            "grant_types_supported": [], "response_types_supported": [],
            **want,
        }, token=token)
        idp_id = ident(body, "idp")
        print(f"  issuer {issuer}: registered ({idp_id})")
    else:
        idp_id = existing["id"]
        _, detail = call("GET", f"/v1/admin/idps/{idp_id}", token=token)
        current = detail.get("idp") if isinstance(detail, dict) and isinstance(detail.get("idp"), dict) else existing
        delta = {k: v for k, v in want.items() if current.get(k) != v}
        if delta:
            _, body = call("PATCH", f"/v1/admin/idps/{idp_id}", delta, token=token)
            print(f"  issuer {issuer}: updated {sorted(delta)} ({idp_id})")
        else:
            body = detail
            print(f"  issuer {issuer}: already registered ({idp_id})")
    kept = body.get("idp") if isinstance(body, dict) and isinstance(body.get("idp"), dict) else body
    if not isinstance(kept, dict) or (kept.get("workload_kind"), kept.get("spiffe_trust_domain")) != ("spiffe", TRUST_DOMAIN):
        raise Refused("the Control Plane did not keep workload kind spiffe and trust domain brutor.local on the issuer")
    if not idp_id:
        raise Refused("the Control Plane returned no id for the issuer")
    return idp_id


def bundle_source(token, idp_id):
    """The issuer's trust bundle source: the SPIRE Server's bundle endpoint."""
    _, body = call("GET", f"/v1/admin/idps/{idp_id}/trust-bundle-sources", token=token)
    existing = find(rows(body, "items"), url=BUNDLE_ENDPOINT)
    if existing is not None and existing.get("kind") == "https_web":
        print(f"  trust bundle source {BUNDLE_ENDPOINT}: already there ({existing.get('id')})")
        return existing.get("id")
    if existing is not None:
        raise Refused(
            f"the issuer has a trust bundle source at {BUNDLE_ENDPOINT} of kind {existing.get('kind')}, not "
            "https_web: remove it in the Admin Console (Identity providers) and run this again"
        )
    _, body = call("POST", f"/v1/admin/idps/{idp_id}/trust-bundle-sources", {
        "kind": "https_web", "label": BUNDLE_LABEL, "url": BUNDLE_ENDPOINT,
    }, token=token)
    source_id = ident(body, "source")
    if not source_id:
        raise Refused("the Control Plane returned no id for the trust bundle source")
    print(f"  trust bundle source {BUNDLE_ENDPOINT}: added (https_web, {source_id})")
    return source_id


def ai_system(token):
    _, body = call("GET", "/v1/admin/resource-groups", token=token)
    existing = find(rows(body, "groups"), name=SYSTEM_NAME)
    if existing is not None:
        print(f"  AI System \"{SYSTEM_DISPLAY}\": already there ({existing['id']})")
        return existing["id"]
    _, body = call("POST", "/v1/admin/resource-groups", {
        "name": SYSTEM_NAME, "display_name": SYSTEM_DISPLAY,
        "description": "The sample agent of the spire profile: authenticates with its JWT-SVID, holds no API key.",
        "group_type": "ai_system", "system_kind": "agent", "lifecycle_stage": "proposed",
        "owner": "Package administrator",
        "intended_use": "Shows a workload authenticating to the gateway with its SPIFFE identity.",
    }, token=token)
    system_id = ident(body, "group")
    if not system_id:
        raise Refused("the Control Plane returned no id for the AI System")
    print(f"  AI System \"{SYSTEM_DISPLAY}\": created in the stage proposed ({system_id})")
    return system_id


# What the sample agent calls: chat completions.
CHAT_MODES = ("chat", "responses")


def models(token, system_id):
    """Assigns the enabled chat models that have their credential. Only
    `credential_configured` true counts: a model the Control Plane does not
    say it of is never assigned."""
    _, body = call("GET", "/v1/admin/llms", token=token)
    chat = [r for r in rows(body, "models")
            if r.get("id") and r.get("enabled") is True and r.get("mode") in CHAT_MODES]
    usable = [r for r in chat if r.get("credential_configured") is True]
    keyless = [r for r in chat if r.get("credential_configured") is not True]
    name = lambda r: str(r.get("model_name") or r["id"])
    for row in usable:
        call("POST", f"/v1/admin/resource-groups/{system_id}/llm-models",
             {"llm_model_id": row["id"]}, token=token, tolerate=(400, 409))
    if usable:
        print(f"  models assigned to the AI System: {', '.join(name(r) for r in usable)}")
    else:
        print("  no enabled chat model with its credential yet: give a model its API key in the Admin "
              "Console (AI Models), then run this again (or assign it to the AI System there)")
    if keyless:
        print(f"  not assigned, no credential: {', '.join(name(r) for r in keyless)}")


def identity(token, idp_id, system_id):
    _, body = call("GET", "/v1/admin/agent-identities", token=token)
    existing = find(rows(body, "agents"), name=IDENTITY_NAME)
    want = {"idp_server_id": idp_id, "idp_subject": SUBJECT}
    if existing is None:
        _, body = call("POST", "/v1/admin/agent-identities", {
            "name": IDENTITY_NAME, "source": "idp",
            "description": "The spire profile's sample agent, by its SPIFFE ID.",
            "owner_label": "Package administrator",
            "default_deny": True, "enforcement_mode": "enforce",
            **want,
        }, token=token)
        agent_id = ident(body, "agent")
        if not agent_id:
            raise Refused("the Control Plane returned no id for the agent identity")
        print(f"  agent identity {SUBJECT}: created ({agent_id})")
    else:
        agent_id = existing["id"]
        _, current = call("GET", f"/v1/admin/agent-identities/{agent_id}", token=token)
        current = current if isinstance(current, dict) else {}
        delta = {k: v for k, v in want.items() if current.get(k) != v}
        if delta:
            call("PATCH", f"/v1/admin/agent-identities/{agent_id}", delta, token=token)
        print(f"  agent identity {SUBJECT}: already there ({agent_id})")
    call("POST", f"/v1/admin/agent-identities/{agent_id}/memberships",
         {"group_id": system_id, "role": "member"}, token=token, tolerate=(400, 409))
    _, body = call("GET", f"/v1/admin/agent-identities/{agent_id}/grants", token=token)
    if not find(rows(body, "grants"), action_type="llm_call", target="*", effect="allow"):
        call("POST", f"/v1/admin/agent-identities/{agent_id}/grants",
             {"action_type": "llm_call", "target": "*", "effect": "allow"}, token=token, tolerate=(409,))
    print("  the identity is a member of the AI System and may call its models")


def level(token, run_id):
    _, body = call("GET", f"/v1/admin/runs/{run_id}", token=token)
    run = body.get("run") if isinstance(body, dict) and isinstance(body.get("run"), dict) else body
    run = run if isinstance(run, dict) else {}
    found = run.get("credential_assurance_min")
    attribution = run.get("credential_attribution")
    print(f"  credential level of run {run_id}: {found or 'not reported'}"
          + (f" (attribution: {attribution})" if attribution else ""))
    return 0 if found else 1


def main(command, argument):
    token = login()
    if command == "level":
        return level(token, argument)
    idp_id = issuer_idp(token)
    bundle_source(token, idp_id)
    system_id = ai_system(token)
    models(token, system_id)
    identity(token, idp_id, system_id)
    return 0


try:
    sys.exit(main(sys.argv[1], sys.argv[2]))
except Refused as refused:
    print(f"register.sh: {refused}", file=sys.stderr)
    sys.exit(1)
PYTHON
)

exec python3 -I -c "$PROGRAM" "$command" "$argument"
