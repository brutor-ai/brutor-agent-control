# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The sample agent of the spire profile.

It holds no API key. It asks the SPIRE Agent's Workload API for a JWT-SVID
(audience `brutor`) through the brutor-agent-auth SDK, exchanges it at the
Core Gateway's token exchange (`POST /v1/auth/token`, RFC 8693) for a
short-lived Brutor token, makes one LLM call through the gateway with that
token, ends the run it started and prints the run's id. The gateway verified
the JWT-SVID against the trust bundle of the trust domain brutor.local (the
SPIRE Server's bundle endpoint). The start script then reads the credential
level of that run from the Control Plane (`workload`): an agent cannot read
it with its own credential.

With the mTLS override (docker-compose.mtls.yml, BRUTOR_GATEWAY_MTLS_URL
set) it then makes a second call, over mutual TLS to the gateway's mTLS
listener, with its X.509-SVID as the credential and no token at all. It
verifies the gateway's server certificate against the trust bundle its own
Workload API gives it (no CA file: a CA rotation needs nothing here) and its
SPIFFE ID, ends that run too and prints its id; its level is `workload_pop`.

Settings (environment):
  SPIFFE_ENDPOINT_SOCKET    the Workload API socket (read by the SDK)
  BRUTOR_GATEWAY_URL        the Core Gateway, http://core:8100 in the package
  BRUTOR_TENANT_ID          sent as X-Tenant-ID (read by the SDK)
  SPIRE_SAMPLE_MODEL        the model to call; empty: the first one the
                            gateway lists for this agent
  SPIRE_SAMPLE_IDENTITY_WITHIN  seconds the first JWT-SVID is asked for (30)
  BRUTOR_GATEWAY_MTLS_URL   the gateway's mTLS listener, https://core:8443
                            with the override; unset: no mTLS call
  BRUTOR_GATEWAY_SPIFFE_ID  the SPIFFE ID the gateway's certificate must name
                            (read by the SDK on the mTLS call)

A new registration entry reaches the SPIRE Agent at its next sync with the
server, within some seconds: until then the Workload API gives this program no
identity, and it asks again for up to half a minute.

Exit status: 0 every call succeeded; 2 no JWT-SVID, or the exchange refused
it; 3 no model to call; 4 the gateway refused a call; 5 no mutual TLS with
the gateway (no X.509-SVID, or the gateway's certificate did not verify). No
token and no key is printed.
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from typing import Any

from brutor.auth import WorkloadAuth, WorkloadTokenError

AUDIENCE = "brutor"
TIMEOUT = 60.0
# The gateway records a call's step just after it answers: a run ended at once
# can still have none (404), so ending it is tried again for this long.
END_WITHIN = 10.0
END_EVERY = 0.5
# How long the first JWT-SVID is asked for (the SPIRE Agent syncs every 5 s).
IDENTITY_WITHIN = float(os.environ.get("SPIRE_SAMPLE_IDENTITY_WITHIN", "30"))
IDENTITY_EVERY = 1.0
PROMPT = "Reply with one word: ready."


class Unreachable(Exception):
    """The gateway gave no answer."""


def _subject(token: str) -> str:
    """The `sub` of a JWT, read without verifying it (the gateway verifies)."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        return "an unreadable token"
    sub = claims.get("sub") if isinstance(claims, dict) else None
    return sub if isinstance(sub, str) else "a token without a subject"


class NoMutualTls(Exception):
    """No mutual TLS with the gateway."""


def _gateway() -> str:
    return os.environ.get("BRUTOR_GATEWAY_URL", "http://core:8100").rstrip("/")


def _call(
    auth: WorkloadAuth, method: str, path: str, body: Any = None, base: str | None = None,
    context: ssl.SSLContext | None = None,
) -> tuple[int, dict[str, str], Any]:
    gateway = base or _gateway()
    data = None if body is None else json.dumps(body).encode()
    headers = {"Accept": "application/json", **auth.headers()}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(gateway + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT, context=context) as response:  # noqa: S310 (a fixed http(s) URL)
            status, answer, raw = response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        status, answer, raw = error.code, error.headers, error.read()
    except ssl.SSLCertVerificationError as error:
        raise NoMutualTls(f"the gateway's certificate did not verify: {error.verify_message or error}") from None
    except urllib.error.URLError as error:
        if isinstance(error.reason, ssl.SSLCertVerificationError):
            reason = error.reason
            raise NoMutualTls(f"the gateway's certificate did not verify: {reason.verify_message or reason}") from None
        if isinstance(error.reason, ssl.SSLError) and context is not None:
            raise NoMutualTls(f"the TLS handshake with {gateway} failed: {error.reason}") from None
        raise Unreachable(f"{method} {gateway}{path}: {error.reason}") from None
    except OSError as error:  # no answer at all
        raise Unreachable(f"{method} {gateway}{path}: {getattr(error, 'reason', error)}") from None
    try:
        parsed = json.loads(raw) if raw else None
    except ValueError:
        parsed = raw.decode(errors="replace")[:300]
    return status, {k.lower(): v for k, v in answer.items()}, parsed


def _reason(status: int, body: Any) -> str:
    if isinstance(body, dict):
        error = body.get("error")
        if isinstance(error, dict):
            error = error.get("message") or error.get("code")
        detail = error or body.get("detail") or body.get("message")
        if detail:
            return f"HTTP {status}: {detail}"
    return f"HTTP {status}"


def _refused(what: str, status: int, body: Any, auth: WorkloadAuth) -> int:
    print(f"The gateway refused {what}: {_reason(status, body)}", file=sys.stderr)
    if status == 401:
        auth.invalidate()
        if auth.mtls:
            _explain_certificate_refusal()
        else:
            _explain_refusal()
    return 4


def _explain_refusal() -> None:
    print(
        "The JWT-SVID was not accepted: is the issuer https://spire-oidc:8443 registered with workload "
        "kind spiffe, trust domain brutor.local, audience brutor and the trust bundle source "
        "https://spire-server:8444, and the identity spiffe://brutor.local/sample-agent (the start "
        "script's --with-spire registers them)? Does the gateway trust the certificate of spire-server "
        "(BRUTOR_EXTRA_CA_FILE)?",
        file=sys.stderr,
    )


def _explain_certificate_refusal() -> None:
    print(
        "The X.509-SVID was not accepted: does the issuer of trust domain brutor.local have the trust bundle "
        "source https://spire-server:8444 (the start script's --with-spire registers it), and does the "
        "gateway trust the certificate of spire-server (BRUTOR_EXTRA_CA_FILE)?",
        file=sys.stderr,
    )


def _model(auth: WorkloadAuth, base: str | None = None, context: ssl.SSLContext | None = None) -> tuple[str | None, int]:
    chosen = os.environ.get("SPIRE_SAMPLE_MODEL", "").strip()
    if chosen:
        return chosen, 0
    status, _, body = _call(auth, "GET", "/v1/proxy/llm/models", base=base, context=context)
    if status != 200:
        return None, _refused("the model list", status, body, auth)
    rows = body.get("data") if isinstance(body, dict) else None
    names = [row["id"] for row in rows or [] if isinstance(row, dict) and isinstance(row.get("id"), str)]
    if not names:
        print(
            "The gateway accepted the JWT-SVID, and lists no model for this agent. Add a model in the "
            "Admin Console (AI Models), assign it to the AI System \"Sample workload agent\", then run "
            "the sample agent again: docker compose --profile spire run --rm spire-sample-agent",
            file=sys.stderr,
        )
        return None, 3
    return names[0], 0


def main() -> int:
    try:
        failed = _run()
        if failed or not os.environ.get("BRUTOR_GATEWAY_MTLS_URL", "").strip():
            return failed
        return _run_mtls(os.environ["BRUTOR_GATEWAY_MTLS_URL"].strip().rstrip("/"))
    except Unreachable as error:
        print(f"The gateway cannot be reached: {error}", file=sys.stderr)
        return 4
    except NoMutualTls as error:
        print(f"No mutual TLS with the gateway: {error}", file=sys.stderr)
        return 5


def _one_call(auth: WorkloadAuth, label: str, base: str | None = None, context: ssl.SSLContext | None = None) -> int:
    """One LLM call, then the end of the run it started: `<label>: <run id>` printed."""
    model, failed = _model(auth, base, context)
    if model is None:
        return failed
    status, headers, body = _call(auth, "POST", "/v1/proxy/llm/chat/completions", {
        "model": model,
        "messages": [{"role": "user", "content": PROMPT}],
        "max_tokens": 16,
    }, base=base, context=context)
    if status != 200:
        return _refused(f"the call to {model}", status, body, auth)
    print(f"model: {model}, HTTP {status}")

    root = headers.get("x-brutor-run-id")
    if not root:
        print("The gateway named no run for the call (no x-brutor-run-id).", file=sys.stderr)
        return 4
    deadline = time.monotonic() + END_WITHIN
    while True:
        status, _, ended = _call(auth, "POST", f"/v1/runs/{root}/end", {}, base=base, context=context)
        if status != 404 or time.monotonic() >= deadline:
            break
        time.sleep(END_EVERY)
    if status != 200 or not isinstance(ended, dict) or not ended.get("run_id"):
        return _refused("ending the run", status, ended, auth)
    print(f"{label}: {ended['run_id']}")
    return 0


def _run_mtls(base: str) -> int:
    """The second call: mutual TLS with the X.509-SVID, no token."""
    try:
        auth = WorkloadAuth(source="spiffe", mtls=True, gateway_url=base)
        context = auth.ssl_context()
    except WorkloadTokenError as error:
        raise NoMutualTls(f"no X.509-SVID from the SPIRE Agent ({error})") from None
    with auth:
        pinned = auth.gateway_spiffe_id or "any SPIFFE ID of the trust bundle"
        print(f"mutual TLS to {base} with the X.509-SVID; the gateway must prove {pinned}")
        failed = _one_call(auth, "mtls run", base, context)
        if not failed:
            print("the gateway's certificate verified against the Workload API's trust bundle")
        return failed


def _run() -> int:
    svid = WorkloadAuth(audience=AUDIENCE, source="spiffe")
    deadline, waiting = time.monotonic() + IDENTITY_WITHIN, False
    while True:
        try:
            token = svid.token()
            break
        except WorkloadTokenError as error:
            if time.monotonic() >= deadline:
                print(
                    f"No JWT-SVID from the SPIRE Agent within {IDENTITY_WITHIN:g} s: {error}. Does the SPIRE Server have "
                    "the entry spiffe://brutor.local/sample-agent for this user id (the start script's --with-spire "
                    "makes it), and does spire-agent run?",
                    file=sys.stderr,
                )
                return 2
            if not waiting:
                print("waiting for the SPIRE Agent to have this workload's registration entry", flush=True)
                waiting = True
            time.sleep(IDENTITY_EVERY)
    left = max(0, int(svid.expires_at - time.time()))
    print(f"workload identity: {_subject(token)} (a JWT-SVID, valid for {left} s more)")
    # Every call carries the Brutor token the exchange issues for the SVID;
    # the SDK exchanges again before it expires.
    auth = WorkloadAuth(audience=AUDIENCE, source="spiffe", exchange=True)
    try:
        auth.token()
    except WorkloadTokenError as error:
        print(f"The token exchange refused the JWT-SVID: {error}", file=sys.stderr)
        _explain_refusal()
        return 2
    left = max(0, int(auth.expires_at - time.time()))
    print(f"exchanged at /v1/auth/token for a Brutor token (valid for {left} s more)")
    return _one_call(auth, "run")


if __name__ == "__main__":
    sys.exit(main())
