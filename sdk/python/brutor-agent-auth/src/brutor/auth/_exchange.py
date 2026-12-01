# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The gateway's token exchange (RFC 8693): a workload credential in, a short-lived Brutor token out."""

from __future__ import annotations

import json
import ssl
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

from brutor.auth import _http, _jwt
from brutor.auth._errors import WorkloadTokenError

if TYPE_CHECKING:
    from brutor.auth._dpop import DpopKey, Prover

PATH = "/v1/auth/token"
GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
CONTENT_TYPE = "application/x-www-form-urlencoded"
JWT = "urn:ietf:params:oauth:token-type:jwt"
# Token type URNs, not credentials.
ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token"  # noqa: S105
ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105
AWS_SIGNED_REQUEST = "urn:brutor:aws-sts-signed-request"

SUBJECT_TOKEN_TYPES = {
    "spiffe": JWT,
    "file": JWT,
    "github_actions": JWT,
    "gcp": ID_TOKEN,
    "entra": ACCESS_TOKEN,
    "aws": AWS_SIGNED_REQUEST,
}


def form(subject_token: str, subject_token_type: str) -> tuple[str, list[tuple[str, str]]]:
    """The content type and the ordered parameters of the exchange request."""
    return CONTENT_TYPE, [
        ("grant_type", GRANT_TYPE),
        ("subject_token", subject_token),
        ("subject_token_type", subject_token_type),
    ]


def exchange(
    *,
    gateway_url: str,
    subject_token: str,
    subject_token_type: str,
    tenant_id: str | None,
    resource_group: str | None,
    timeout: float,
    context: ssl.SSLContext | None = None,
    prover: Prover | None = None,
    key: DpopKey | None = None,
) -> str:
    """The issued access token. A refusal raises with the gateway's ``brutor_code``.

    With a ``prover`` and its ``key``, the request carries a DPoP proof (RFC 9449
    section 5) with the token nonce held for the gateway. A ``use_dpop_nonce``
    answer is retried once, with that answer's nonce and a new proof; a second
    one raises. The issued token must be bound to the key (``token_type``
    ``DPoP``, ``cnf.jkt`` its thumbprint).
    """
    content_type, params = form(subject_token, subject_token_type)
    headers = {"Content-Type": content_type, "Accept": "application/json"}
    if tenant_id:
        headers["X-Tenant-ID"] = tenant_id
    if resource_group:
        headers["X-Resource-Group"] = resource_group
    url = gateway_url + PATH
    body = urlencode(params).encode("ascii")
    secrets = [subject_token]
    nonce: str | None = None
    for attempt in (1, 2):
        if prover is not None:
            proof = prover.proof("POST", url, access_token=None, key=key, nonce=nonce)
            secrets.append(proof)
            headers["DPoP"] = proof
        resp = _http.request(
            "POST", url, what="token exchange", timeout=timeout, headers=headers, body=body, context=context
        )
        if prover is None:
            break
        reason = prover.observe(url, resp.status, resp.headers, resp.body)
        nonce = prover.fresh_nonce(resp.headers)
        if reason is None or attempt == 2 or nonce is None:
            break
    parsed = _json(resp.body)
    if resp.status != 200:
        raise _refusal(resp.status, parsed, secrets)
    token = parsed.get("access_token") if parsed is not None else None
    if not isinstance(token, str) or not token:
        raise WorkloadTokenError("the token exchange answered without an access_token", status=resp.status)
    if prover is not None and key is not None:
        _check_bound(parsed or {}, token, key.jkt, resp.status)
    return token


def _check_bound(body: dict[str, Any], token: str, jkt: str, status: int) -> None:
    """A DPoP exchange must issue a token bound to the proof's key (RFC 9449 section 5)."""
    token_type = body.get("token_type")
    if not isinstance(token_type, str) or token_type.lower() != "dpop":
        raise WorkloadTokenError(
            "the token exchange issued a token that is not bound to the DPoP key (token_type is not DPoP)",
            status=status,
        )
    cnf = _jwt.claims(token, "issued token").get("cnf")
    if not isinstance(cnf, dict) or cnf.get("jkt") != jkt:
        raise WorkloadTokenError(
            "the token exchange issued a token whose cnf.jkt is not this key's thumbprint", status=status
        )


def _json(data: bytes) -> dict[str, Any] | None:
    try:
        body = json.loads(data)
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def _refusal(status: int, body: dict[str, Any] | None, secrets: list[str]) -> WorkloadTokenError:
    code = body.get("brutor_code") if body else None
    error = body.get("error") if body else None
    if not isinstance(code, str) or not isinstance(error, str):
        return WorkloadTokenError(f"the token exchange failed: HTTP {status}", status=status)
    message = f"the token exchange refused the request: HTTP {status} {error}, {code}"
    description = body.get("error_description") if body else None
    if (
        isinstance(description, str)
        and description.startswith(f"{code}: ")
        and len(description) <= 300
        and not any(secret in description for secret in secrets)
    ):
        message += f" ({description[len(code) + 2 :]})"
    return WorkloadTokenError(message, brutor_code=code, error=error, status=status)
