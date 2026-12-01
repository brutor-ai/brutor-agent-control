# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Where a workload token comes from.

Each function returns the platform's own credential for the configured
audience: a JWT, or for AWS a signed ``sts:GetCallerIdentity`` request encoded
as the exchange's subject token.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode

from brutor.auth import _aws, _env, _http
from brutor.auth._errors import WorkloadTokenError

SOURCES = ("spiffe", "file", "github_actions", "gcp", "entra", "aws")
# Credentials that authenticate only at the token exchange.
EXCHANGE_ONLY = ("entra", "aws")

GCP_IDENTITY_URL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"
ENTRA_IMDS_URL = "http://169.254.169.254/metadata/identity/oauth2/token"


@dataclass(frozen=True)
class Settings:
    source: str
    audience: str
    timeout: float
    token_file: str | None = None
    spiffe_socket: str | None = None
    entra_resource: str | None = None
    aws_server_id: str | None = None
    aws_region: str | None = None
    aws_sts_fips: bool = False


def detect() -> str:
    """The source the environment names. Never probes the network: cloud sources are chosen explicitly."""
    if _env.read("SPIFFE_ENDPOINT_SOCKET"):
        return "spiffe"
    if _env.read("BRUTOR_WORKLOAD_TOKEN_FILE"):
        return "file"
    if _env.read("ACTIONS_ID_TOKEN_REQUEST_URL") and _env.read("ACTIONS_ID_TOKEN_REQUEST_TOKEN"):
        return "github_actions"
    raise WorkloadTokenError("no workload identity source found; set source=…")


def fetch(s: Settings) -> str:
    fetchers = {
        "spiffe": _spiffe,
        "file": _file,
        "github_actions": _github_actions,
        "gcp": _gcp,
        "entra": _entra,
        "aws": _aws_request,
    }
    return fetchers[s.source](s)


def _spiffe(s: Settings) -> str:
    try:
        from spiffe import WorkloadApiClient  # noqa: PLC0415 (the optional spiffe extra)
    except ImportError:
        raise WorkloadTokenError("the spiffe source needs py-spiffe: pip install 'brutor-agent-auth[spiffe]'") from None
    try:
        with WorkloadApiClient(socket_path=s.spiffe_socket) as client:
            svid = client.fetch_jwt_svid(audience={s.audience}, timeout=s.timeout)
            token = svid.token
    except Exception as e:
        raise WorkloadTokenError(f"the SPIFFE Workload API gave no JWT-SVID ({type(e).__name__})") from None
    if not isinstance(token, str) or not token:
        raise WorkloadTokenError("the SPIFFE Workload API gave no JWT-SVID")
    return token


def _file(s: Settings) -> str:
    assert s.token_file is not None  # noqa: S101 (resolved at construction)
    try:
        with open(s.token_file, encoding="utf-8") as fh:
            token = fh.read().strip()
    except OSError as e:
        raise WorkloadTokenError(f"the token file cannot be read ({type(e).__name__})") from None
    if not token:
        raise WorkloadTokenError("the token file is empty")
    return token


def _github_actions(s: Settings) -> str:
    url = _env.read("ACTIONS_ID_TOKEN_REQUEST_URL")
    bearer = _env.read("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not url or not bearer:
        raise WorkloadTokenError(
            "the github_actions source needs ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN "
            "(the job needs permissions: id-token: write)"
        )
    sep = "&" if "?" in url else "?"
    resp = _http.request(
        "GET",
        f"{url}{sep}{urlencode({'audience': s.audience}, quote_via=quote)}",
        what="GitHub Actions token endpoint",
        timeout=s.timeout,
        headers={"Authorization": f"bearer {bearer}", "Accept": "application/json"},
    )
    return _json_member(resp, "value", "GitHub Actions token endpoint")


def _gcp(s: Settings) -> str:
    query = urlencode({"audience": s.audience, "format": "full"}, quote_via=quote)
    resp = _http.request(
        "GET",
        f"{GCP_IDENTITY_URL}?{query}",
        what="GCP metadata server",
        timeout=s.timeout,
        headers={"Metadata-Flavor": "Google"},
        direct=True,
    )
    _ok(resp, "GCP metadata server")
    token = resp.body.decode("utf-8", errors="replace").strip()
    if not token:
        raise WorkloadTokenError("the GCP metadata server gave no identity token")
    return token


def _entra(s: Settings) -> str:
    assert s.entra_resource is not None  # noqa: S101 (resolved at construction)
    endpoint, header = _env.read("IDENTITY_ENDPOINT"), _env.read("IDENTITY_HEADER")
    if endpoint and header:
        what = "managed identity endpoint"
        query = urlencode({"resource": s.entra_resource, "api-version": "2019-08-01"}, quote_via=quote)
        resp = _http.request(
            "GET", f"{endpoint}?{query}", what=what, timeout=s.timeout, headers={"X-IDENTITY-HEADER": header}
        )
    else:
        what = "Azure instance metadata service"
        query = urlencode({"api-version": "2018-02-01", "resource": s.entra_resource}, quote_via=quote)
        resp = _http.request(
            "GET", f"{ENTRA_IMDS_URL}?{query}", what=what, timeout=s.timeout, headers={"Metadata": "true"}, direct=True
        )
    return _json_member(resp, "access_token", what)


def _aws_request(s: Settings) -> str:
    assert s.aws_server_id is not None  # noqa: S101 (resolved at construction)
    request = _aws.signed_get_caller_identity(server_id=s.aws_server_id, region=s.aws_region, fips=s.aws_sts_fips)
    return _aws.encode_subject_token(request)


def _ok(resp: _http.Response, what: str) -> None:
    if resp.status != 200:
        raise WorkloadTokenError(f"the {what} answered HTTP {resp.status}", status=resp.status)


def _json_member(resp: _http.Response, member: str, what: str) -> str:
    _ok(resp, what)
    try:
        body: Any = json.loads(resp.body)
    except ValueError:
        raise WorkloadTokenError(f"the {what}'s answer is not JSON") from None
    value = body.get(member) if isinstance(body, dict) else None
    if not isinstance(value, str) or not value:
        raise WorkloadTokenError(f"the {what}'s answer has no {member}")
    return value
