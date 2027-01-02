# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The end-to-end run's calls to the Control Plane, made inside the
control-plane container as the administrator of the first sign-in (the
password is in that container's environment and never leaves it; nothing
secret is printed). The runs copy person.py beside it (PERSON): the
administrator has an authenticator app.

    model <api url>     register the stub model (STUB_MODEL_KEY is its key)
                        and enable it; again on every run
    refuse-http         a SPIFFE issuer over plain http, and an https issuer
                        whose keys are on plain http, are both refused (422,
                        idp_preset_invalid, naming the field); nothing is kept

The proof-of-possession run (spire-pop.sh) adds, for the issuer of the trust
domain brutor.local that register.sh made and the sample agent:

    ids                 {idp_id, agent_id, system_id, sources} as JSON
    status              the issuer's trust bundle status, as one gateway
                        replica serves it (JSON)
    source-spiffe <pem file>
                        its source becomes the bundle endpoint on the
                        https_spiffe profile, bootstrapped with that bundle
    grace <seconds>     its trust bundle grace period
    distrust | retrust  distrust the trust domain now; re-trust it
    deny <pem file>     deny that certificate of the sample agent
    foreign-idp <ca pem file>
                        a second SPIFFE issuer, trust domain other.e2e, whose
                        one source is that CA (its leaves then pass the
                        gateway's handshake)
    high-risk           the sample agent's AI System becomes high-risk and
                        active (a contract minted, approved and promoted, an
                        impact assessment attached, liveness opted out, the
                        agent bound to pop for the gate and then as it was;
                        the gate's unmet requirements printed if it refuses)
    inbox <fingerprint> the open Assurance Inbox items with that fingerprint

One session serves every invocation: the token is kept in the container
(SESSION, readable by its user alone) and signed in again only when the
Control Plane no longer accepts it. A sign-in per invocation would pass the
sign-in limit (20 per address in 5 minutes, then one per 15 s) in the runs'
status polls, which answer 429 rate_limited.

Standard library only. Exit 0 when every expectation held.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import urllib.error
import urllib.request

BASE = "http://localhost:5050"
SESSION = "/tmp/e2e_control_plane.session"
PERSON = "/tmp/e2e_person.py"
AUTHENTICATOR = "/tmp/e2e_control_plane.authenticator"
TENANT = "default"
MODEL = "brutor-e2e-stub"


class Failed(Exception):
    pass


def call(method, path, body=None, token=None):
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
    try:
        return status, (json.loads(raw) if raw else None)
    except ValueError:
        return status, raw.decode(errors="replace")[:300]


def login():
    """As the person the run plays: with an authenticator app (person.py)."""
    spec = importlib.util.spec_from_file_location("e2e_person", PERSON)
    person = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(person)
    try:
        return person.sign_in(BASE, os.environ.get("BRUTOR_DEFAULT_TENANT_ADMIN_USERNAME", "admin"),
                              os.environ["BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD"], AUTHENTICATOR, tenant_id=TENANT)
    except person.Refused as refused:
        raise Failed(str(refused)) from None


def rows(body, key):
    """The rows of a list answer: a list, or a dict by id (GET /v1/admin/idps,
    GET /v1/admin/llms), as register.sh reads them."""
    if isinstance(body, list):
        return body
    value = body.get(key) if isinstance(body, dict) else None
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [r for r in value.values() if isinstance(r, dict)]
    return []


def model(token, api_url):
    key = os.environ["STUB_MODEL_KEY"]
    _, body = call("GET", "/v1/admin/llms", token=token)
    existing = [r for r in rows(body, "models") if r.get("model_name") == MODEL]
    if existing:
        model_id = existing[0]["id"]
        status, body = call("PATCH", f"/v1/admin/llms/{model_id}",
                            {"api_url": api_url, "api_key": key, "enabled": True}, token=token)
    else:
        status, body = call("POST", "/v1/admin/llms", {
            "name": "End-to-end stub model", "provider": "openai", "model_name": MODEL, "mode": "chat",
            "api_url": api_url, "api_key": key, "enabled": True,
            "description": "A stub OpenAI-compatible endpoint of the end-to-end run: no provider is called.",
        }, token=token)
    if status not in (200, 201):
        raise Failed(f"the stub model was not registered: HTTP {status} {json.dumps(body)[:400]}")
    print(f"  stub model {MODEL} at {api_url}: registered and enabled")


def refuse_http(token):
    base = {
        "protocol": "oidc", "type": "spiffe", "workload_kind": "spiffe", "workload_audiences": ["brutor"],
        "supports_pkce": False, "supports_refresh_tokens": False,
        "grant_types_supported": [], "response_types_supported": [], "enabled": True,
    }
    cases = [
        ("an http issuer", "issuer", {
            "name": "e2e http issuer", "spiffe_trust_domain": "http-issuer.e2e",
            "issuer": "http://spire-oidc:8008", "jwks_uri": "http://spire-oidc:8008/keys"}),
        ("an https issuer with its keys on http", "jwks_uri", {
            "name": "e2e http keys", "spiffe_trust_domain": "http-keys.e2e",
            "issuer": "https://spire-oidc:8443", "jwks_uri": "http://spire-oidc:8008/keys"}),
    ]
    for what, field, fields in cases:
        status, body = call("POST", "/v1/admin/idps", {**base, **fields}, token=token)
        text = json.dumps(body)
        if status != 422 or "idp_preset_invalid" not in text or f'"{field}"' not in text:
            raise Failed(f"{what} was not refused with 422 idp_preset_invalid on {field}: HTTP {status} {text[:400]}")
        print(f"  {what}: refused, HTTP 422 idp_preset_invalid ({field}: must be an https URL)")
    _, body = call("GET", "/v1/admin/idps", token=token)
    kept = [r for r in rows(body, "idps") if str(r.get("issuer", "")).startswith("http://")]
    if kept:
        raise Failed(f"an http issuer was kept: {[r.get('issuer') for r in kept]}")


ISSUER = "https://spire-oidc:8443"
AGENT = "Sample workload agent"
SYSTEM = "sample-workload-agent"
BUNDLE_ENDPOINT = "https://spire-server:8444"
SERVER_ID = "spiffe://brutor.local/spire/server"


def expect(status, body, *ok):
    if status not in ok:
        raise Failed(f"HTTP {status}: {json.dumps(body)[:600]}")
    return body


def ids(token):
    _, body = call("GET", "/v1/admin/idps", token=token)
    idp = next((r for r in rows(body, "idps") if r.get("issuer") == ISSUER), None)
    _, body = call("GET", "/v1/admin/agent-identities", token=token)
    agent = next((r for r in rows(body, "agents") if r.get("name") == AGENT), None)
    _, body = call("GET", "/v1/admin/resource-groups", token=token)
    system = next((r for r in rows(body, "groups") if r.get("name") == SYSTEM), None)
    if not (idp and agent and system):
        raise Failed("register.sh has not registered the issuer, the agent and the AI System")
    _, body = call("GET", f"/v1/admin/idps/{idp['id']}/trust-bundle-sources", token=token)
    return {"idp_id": idp["id"], "agent_id": agent["id"], "system_id": system["id"],
            "sources": rows(body, "items")}


def status_of(token):
    found = ids(token)
    status, body = call("GET", f"/v1/admin/idps/{found['idp_id']}/trust-bundle-status", token=token)
    return expect(status, body, 200)


def source_spiffe(token, pem_file):
    found = ids(token)
    idp = found["idp_id"]
    for source in found["sources"]:
        status, body = call("DELETE", f"/v1/admin/idps/{idp}/trust-bundle-sources/{source['id']}", token=token)
        expect(status, body, 204)
    status, body = call("POST", f"/v1/admin/idps/{idp}/trust-bundle-sources", {
        "kind": "https_spiffe", "label": "SPIRE bundle endpoint (https_spiffe)", "url": BUNDLE_ENDPOINT,
        "endpoint_spiffe_id": SERVER_ID, "bootstrap_pem": open(pem_file).read(),
    }, token=token)
    body = expect(status, body, 201)
    print(f"  source {body.get('id')}: https_spiffe {BUNDLE_ENDPOINT} as {SERVER_ID}, bootstrapped")


def grace(token, seconds):
    found = ids(token)
    status, body = call("PATCH", f"/v1/admin/idps/{found['idp_id']}", {"trust_bundle_grace_s": int(seconds)}, token=token)
    expect(status, body, 200)
    print(f"  trust_bundle_grace_s = {seconds}")


def distrust(token):
    found = ids(token)
    status, body = call("POST", f"/v1/admin/idps/{found['idp_id']}/trust-bundle/distrust",
                        {"reason": "end-to-end run: distrust now"}, token=token)
    expect(status, body, 200)
    print("  brutor.local distrusted")


def retrust(token):
    found = ids(token)
    status, body = call("POST", f"/v1/admin/idps/{found['idp_id']}/trust-bundle/retrust",
                        {"confirm_trust_domain": "brutor.local", "sources": []}, token=token)
    expect(status, body, 200)
    print("  brutor.local re-trusted")


def deny(token, pem_file):
    found = ids(token)
    status, body = call("POST", f"/v1/admin/agent-identities/{found['agent_id']}/certificate-denials",
                        {"certificate_pem": open(pem_file).read(), "reason": "end-to-end run: a denied SVID"},
                        token=token)
    body = expect(status, body, 201)
    print(f"  denial {body.get('id')} of the sample agent's current X.509-SVID")


def foreign_idp(token, ca_file):
    status, body = call("POST", "/v1/admin/idps", {
        "name": "e2e other trust domain", "issuer": "spiffe://other.e2e", "protocol": "oidc", "type": "spiffe",
        "workload_kind": "spiffe", "spiffe_trust_domain": "other.e2e", "workload_audiences": [],
        "supports_pkce": False, "supports_refresh_tokens": False, "grant_types_supported": [],
        "response_types_supported": [], "enabled": True,
    }, token=token)
    idp = (expect(status, body, 200, 201).get("idp") or body)["id"]
    status, body = call("POST", f"/v1/admin/idps/{idp}/trust-bundle-sources",
                        {"kind": "pem", "label": "e2e throwaway CA", "pem": open(ca_file).read()}, token=token)
    expect(status, body, 201)
    print(f"  issuer spiffe://other.e2e ({idp}) with the throwaway CA as its bundle")


def release_token(token):
    """A service account's token for minting, as a release pipeline mints:
    the person who mints a draft may not approve it, and a draft automation
    minted is approved by any person holding ai_system_contract:approve."""
    status, body = call("GET", "/v1/admin/service-accounts", token=token)
    accounts = rows(expect(status, body, 200), "service_accounts")
    account = next((a for a in accounts if a.get("name") == "e2e-release"), None)
    if account is None:
        status, body = call("POST", "/v1/admin/service-accounts", {
            "name": "e2e-release", "description": "End-to-end run: mints the contract",
            "permissions": ["resourcegroup:read", "resourcegroup:update"],
        }, token=token)
        account = expect(status, body, 200, 201)
    status, body = call("POST", f"/v1/admin/service-accounts/{account['id']}/tokens",
                        {"name": "e2e-run", "expires_in_days": 1}, token=token)
    return expect(status, body, 200, 201)["token"]


def high_risk(token):
    system = ids(token)["system_id"]
    status, body = call("PATCH", f"/v1/admin/resource-groups/{system}", {"eu_ai_act_risk_tier": "high"}, token=token)
    expect(status, body, 200)
    status, body = call("POST", f"/v1/admin/ai-systems/{system}/contracts", {}, token=release_token(token))
    body = expect(status, body, 200, 201, 409)
    contract = body.get("contract") if isinstance(body, dict) and isinstance(body.get("contract"), dict) else body
    contract_id = (contract or {}).get("id")
    if not contract_id:
        raise Failed(f"no contract was minted: {json.dumps(body)[:400]}")
    if contract.get("status") not in ("approved", "promoted", "active"):
        expect(*call("POST", f"/v1/admin/contracts/{contract_id}/approve", {"note": "end-to-end run"}, token=token),
               200, 201)
    status, body = call("POST", f"/v1/admin/contracts/{contract_id}/promote", {}, token=token)
    expect(status, body, 200, 201, 409)
    # A high-risk AI System is approved only with an unexpired impact
    # assessment on file (the lifecycle gate's floor): attached as evidence,
    # as an operator does, the document staying in its own system.
    status, body = call("GET", f"/v1/admin/ai-systems/{system}/evidence?kind=impact_assessment", token=token)
    if not rows(expect(status, body, 200), "evidence"):
        status, body = call("POST", f"/v1/admin/ai-systems/{system}/evidence", {
            "kind": "impact_assessment", "title": "End-to-end run impact assessment",
            "assessor": "End-to-end run", "notes": "The spire-pop job's own record; no document behind it.",
        }, token=token)
        expect(status, body, 201)
    # Going active needs a decision on liveness: this run opts out explicitly
    # (a disabled expectation), as nothing watches the system for silence.
    expect(*call("PUT", f"/v1/admin/ai-systems/{system}/liveness", {"enabled": False}, token=token), 200)
    # And no live credential below workload_pop in the last 7 days: the
    # sample agent's JWT-SVID calls of steps 1 and 3 stop counting once its
    # binding is pop, the operator's way to say it now proves possession.
    agent = ids(token)["agent_id"]
    status, body = call("GET", f"/v1/admin/agent-identities/{agent}", token=token)
    body = expect(status, body, 200)
    binding = ((body.get("agent") if isinstance(body.get("agent"), dict) else body) or {}).get("credential_binding")
    if not binding:
        raise Failed(f"the agent identity has no credential_binding: {json.dumps(body)[:400]}")
    expect(*call("PATCH", f"/v1/admin/agent-identities/{agent}", {"credential_binding": "pop"}, token=token), 200)
    for stage in ("approved", "active"):
        status, body = call("POST", f"/v1/admin/ai-systems/{system}/lifecycle",
                            {"to_stage": stage, "approved_by": "End-to-end run"}, token=token)
        if status == 409:
            detail = body.get("detail") if isinstance(body, dict) else {}
            unmet = ((detail or {}).get("decision") or {}).get("unmet") if isinstance(detail, dict) else None
            raise Failed(f"the lifecycle gate refused {stage}: "
                         + json.dumps(unmet or detail)[:4000])
        expect(status, body, 200, 201)
    # The binding as it was: the JWT-SVID then reaches the identity policy of
    # the high-risk active system, which refuses it on its own (step 4).
    expect(*call("PATCH", f"/v1/admin/agent-identities/{agent}", {"credential_binding": binding}, token=token), 200)
    print("  the sample agent's AI System is high-risk and active")


def inbox(token, fingerprint):
    status, body = call("GET", "/v1/admin/assurance-inbox?category=identity&limit=200", token=token)
    body = expect(status, body, 200)
    found = [r for r in rows(body, "items") if r.get("fingerprint") == fingerprint]
    print(json.dumps([{k: r.get(k) for k in ("fingerprint", "severity", "state")} for r in found]))


def session():
    """The kept session while the Control Plane accepts it; a new one otherwise."""
    try:
        with open(SESSION) as kept:
            token = kept.read().strip()
    except OSError:
        token = ""
    if token and call("GET", "/v1/admin/idps", token=token)[0] == 200:
        return token
    token = login()
    fd = os.open(SESSION + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fresh:
        fresh.write(token)
    os.replace(SESSION + ".tmp", SESSION)
    return token


def main(argv):
    token = session()
    one = {"status": lambda: print(json.dumps(status_of(token))), "ids": lambda: print(json.dumps(ids(token))),
           "distrust": lambda: distrust(token), "retrust": lambda: retrust(token),
           "high-risk": lambda: high_risk(token), "refuse-http": lambda: refuse_http(token)}
    two = {"model": model, "source-spiffe": source_spiffe, "grace": grace, "deny": deny,
           "foreign-idp": foreign_idp, "inbox": inbox}
    if len(argv) == 1 and argv[0] in one:
        one[argv[0]]()
    elif len(argv) == 2 and argv[0] in two:
        two[argv[0]](token, argv[1])
    else:
        raise Failed("usage: control_plane.py model <api url> | refuse-http | ids | status | source-spiffe <pem> | "
                     "grace <s> | distrust | retrust | deny <pem> | foreign-idp <pem> | high-risk | inbox <fp>")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Failed as failed:
        print(f"control_plane.py: {failed}", file=sys.stderr)
        sys.exit(1)
