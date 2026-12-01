# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Client for the core's internal identity routes (`/v1/internal/identity/…`),
including the network classification status
(`GET /v1/internal/identity/network-classification`: which cloud IP
range files and operator databases the core has loaded, and how old they
are; never a path).

The control plane verifies nothing itself: the core runs the verifier its
authentication runs, without side effects, and says check by check what
passed. This module only transports, with the platform service key
(`BRUTOR_GATEWAY_SERVICE_API_KEY`) and `X-Tenant-ID`, to
`BRUTOR_GATEWAY_INTERNAL_URL`, the pattern of
`app/services/assurance_checks/core_client.py`:

* `verify_token` — `POST /v1/internal/identity/verify-token`;
* `verify_certificate` — `POST /v1/internal/identity/verify-certificate`;
* `trust_bundle_status` — `GET /v1/internal/identity/trust-bundles/{idp_server_id}`,
  the trust bundle state of a SPIFFE identity provider as the answering
  replica serves it;
* `pop_capabilities` — `GET /v1/internal/identity/pop-capabilities`, what the
  gateway offers of proof of possession (DPoP, its mutual-TLS listener,
  forwarded client certificates and their self-test). Kept per process for
  30 seconds per tenant, answer or failure alike: the lifecycle gate and the
  credential forms ask it on every evaluation, and a gateway that is down
  must not cost every one of them the timeout.

A token or a certificate is sent in the request body and nowhere else; this
module never logs one, never puts one in an exception message and never
keeps one. An unreachable core, or an answer that cannot be read, is
`CoreUnavailable`, never an assumption.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Dict, Optional, Tuple, Union
from urllib.parse import quote

import httpx
from app.services.first_party_http import first_party_client

from app.constants.proxy import gateway_service_api_key, proxy_internal_url

VERIFY_TOKEN_PATH = "/v1/internal/identity/verify-token"
NETWORK_CLASSIFICATION_PATH = "/v1/internal/identity/network-classification"
VERIFY_CERTIFICATE_PATH = "/v1/internal/identity/verify-certificate"
TRUST_BUNDLES_PATH = "/v1/internal/identity/trust-bundles"
POP_CAPABILITIES_PATH = "/v1/internal/identity/pop-capabilities"
TIMEOUT_S = 10.0
#: How long one tenant's capability answer (or the failure to get one) is kept.
POP_CAPABILITIES_TTL_S = 30.0

#: Tests replace the transport with a stub of the core.
_TRANSPORT: Optional[httpx.BaseTransport] = None


class CoreUnavailable(Exception):
    """The core could not answer: unreachable, or no readable answer. The
    message names what happened and never the credential."""


def _headers(tenant_id: str) -> Dict[str, str]:
    headers = {"Content-Type": "application/json", "X-Tenant-ID": tenant_id}
    key = gateway_service_api_key()
    if key:
        headers["Authorization"] = f"Bearer {key}"
    return headers


def _call(tenant_id: str, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> httpx.Response:
    try:
        base = proxy_internal_url()
    except Exception:  # noqa: BLE001 - not configured: nothing to reach
        raise CoreUnavailable("BRUTOR_GATEWAY_INTERNAL_URL is not set") from None
    try:
        with first_party_client("core-gateway", transport=_TRANSPORT, timeout=TIMEOUT_S, follow_redirects=False) as client:
            return client.request(method, f"{base}{path}", json=body, headers=_headers(tenant_id))
    except httpx.HTTPError as exc:
        raise CoreUnavailable(f"the core could not be reached ({exc.__class__.__name__})") from None


def _object(response: httpx.Response) -> Dict[str, Any]:
    if response.status_code != 200:
        raise CoreUnavailable(f"the core answered {response.status_code}")
    try:
        body = response.json()
    except ValueError:
        raise CoreUnavailable("the core's answer is not JSON") from None
    if not isinstance(body, dict):
        raise CoreUnavailable("the core's answer is not an object")
    return body


def verify_token(
    tenant_id: str, idp_server_id: str, token: str, resource_group_id: Optional[str] = None
) -> Dict[str, Any]:
    """The core's verdict on `token` as a credential of `idp_server_id`
    (the response body, unchanged). Raises `CoreUnavailable`."""
    return _object(
        _call(
            tenant_id,
            "POST",
            VERIFY_TOKEN_PATH,
            {"idp_server_id": idp_server_id, "token": token, "resource_group_id": resource_group_id},
        )
    )


def verify_certificate(
    tenant_id: str, idp_server_id: str, certificate_pem: str, resource_group_id: Optional[str] = None
) -> Dict[str, Any]:
    """The core's verdict on a certificate chain (PEM, leaf first) as a
    credential of `idp_server_id`, without side effects (the response body,
    unchanged). Raises `CoreUnavailable`."""
    return _object(
        _call(
            tenant_id,
            "POST",
            VERIFY_CERTIFICATE_PATH,
            {"idp_server_id": idp_server_id, "certificate_pem": certificate_pem, "resource_group_id": resource_group_id},
        )
    )


class TrustBundleUnknown(Exception):
    """The core holds no trust bundle state for the identity provider (it
    answered 404: not a SPIFFE issuer of the tenant it knows)."""


def trust_bundle_status(tenant_id: str, idp_server_id: str) -> Dict[str, Any]:
    """The trust bundle state of `idp_server_id` as the answering replica
    serves it. Raises `TrustBundleUnknown` on a 404, `CoreUnavailable`
    otherwise."""
    response = _call(tenant_id, "GET", f"{TRUST_BUNDLES_PATH}/{quote(idp_server_id, safe='')}")
    if response.status_code == 404:
        raise TrustBundleUnknown(idp_server_id)
    return _object(response)


_capabilities_lock = threading.Lock()
#: tenant -> (monotonic time it was asked, the answer or the failure)
_capabilities: Dict[str, Tuple[float, Union[Dict[str, Any], CoreUnavailable]]] = {}

#: What a capability answer holds, and the type of each member.
_CAPABILITY_MEMBERS = {
    "dpop": bool,
    "mtls_listener": bool,
    "proxy_listener": bool,
    "forwarded_client_cert": str,
    "forwarded_self_test": str,
    "certificate_forms_available": bool,
}


def _capability_answer(body: Dict[str, Any]) -> Dict[str, Any]:
    """The answer as the control plane reads it; `CoreUnavailable` when a
    member is missing or of another type (an answer that cannot be read is
    not an offer)."""
    out: Dict[str, Any] = {}
    for member, kind in _CAPABILITY_MEMBERS.items():
        value = body.get(member)
        if not isinstance(value, kind):
            raise CoreUnavailable(f"the core's capability answer has no readable {member}")
        out[member] = value
    url = body.get("mtls_public_url")
    out["mtls_public_url"] = url if isinstance(url, str) else None
    replica = body.get("replica_id")
    out["replica_id"] = replica if isinstance(replica, str) else None
    return out


def pop_capabilities(tenant_id: str) -> Dict[str, Any]:
    """The gateway's proof-of-possession capabilities for the tenant: `dpop`,
    `mtls_listener`, `mtls_public_url`, `proxy_listener`,
    `forwarded_client_cert`, `forwarded_self_test`,
    `certificate_forms_available`, `replica_id`. Kept 30 seconds per tenant;
    raises `CoreUnavailable` (also kept 30 seconds)."""
    now = time.monotonic()
    with _capabilities_lock:
        cached = _capabilities.get(tenant_id)
    if cached is not None and now - cached[0] < POP_CAPABILITIES_TTL_S:
        answer = cached[1]
        if isinstance(answer, CoreUnavailable):
            raise answer
        return dict(answer)
    result: Union[Dict[str, Any], CoreUnavailable]
    try:
        result = _capability_answer(_object(_call(tenant_id, "GET", POP_CAPABILITIES_PATH)))
    except CoreUnavailable as unavailable:
        result = unavailable
    with _capabilities_lock:
        _capabilities[tenant_id] = (now, result)
    if isinstance(result, CoreUnavailable):
        raise result
    return dict(result)


def forget_pop_capabilities() -> None:
    """Drop every kept capability answer (the next call asks the core)."""
    with _capabilities_lock:
        _capabilities.clear()


def network_classification(tenant_id: str) -> Dict[str, Any]:
    """The core's classification status (the response body, unchanged).
    Raises `CoreUnavailable`."""
    try:
        base = proxy_internal_url()
    except Exception:  # noqa: BLE001 - not configured: nothing to reach
        raise CoreUnavailable("BRUTOR_GATEWAY_INTERNAL_URL is not set") from None
    try:
        with first_party_client("core-gateway", transport=_TRANSPORT, timeout=TIMEOUT_S, follow_redirects=False) as client:
            response = client.get(f"{base}{NETWORK_CLASSIFICATION_PATH}", headers=_headers(tenant_id))
    except httpx.HTTPError as exc:
        raise CoreUnavailable(f"the core could not be reached ({exc.__class__.__name__})") from None
    if response.status_code != 200:
        raise CoreUnavailable(f"the core answered {response.status_code}")
    try:
        body = response.json()
    except ValueError:
        raise CoreUnavailable("the core's answer is not JSON") from None
    if not isinstance(body, dict) or not isinstance(body.get("cloud_ranges"), dict):
        raise CoreUnavailable("the core's answer is not a classification status")
    return body
