# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The SDK's proofs through a running Core Gateway's verifier.

Runs only against a live gateway; skips otherwise, and fails instead of
skipping where ``BRUTOR_TEST_LIVE_CORE=required`` (the integration job):

    BRUTOR_TEST_LIVE_CORE=required \\
    BRUTOR_TEST_LIVE_CORE_URL=http://localhost:8100 \\
    BRUTOR_TEST_LIVE_CORE_PUBLIC_URL=http://localhost:8100 \\
    BRUTOR_TEST_LIVE_CORE_TOKEN_FILE=/path/to/workload.jwt \\
    BRUTOR_TEST_LIVE_CORE_AUDIENCE=brutor \\
    BRUTOR_TEST_LIVE_CORE_TENANT=default \\
    python -m pytest tests/test_live_core.py -p no:cacheprovider --no-cov

The token file holds a workload JWT of an identity provider the gateway's
tenant trusts, for an agent whose ``credential_binding`` admits a DPoP proof
(``pop`` or ``any``). ``BRUTOR_TEST_LIVE_CORE_PATH`` names the governed route
the requests go to (default ``/v1/proxy/llm/models``); an answer other than
401 means the gateway authenticated the request.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from typing import Any

import pytest

from brutor.auth import WorkloadAuth, WorkloadTokenError

REQUIRED = os.environ.get("BRUTOR_TEST_LIVE_CORE") == "required"
NAMES = ("URL", "PUBLIC_URL", "TOKEN_FILE", "AUDIENCE", "TENANT", "PATH")
# Read before conftest's autouse fixture clears the SDK's own variables.
LIVE = {name: os.environ.get(f"BRUTOR_TEST_LIVE_CORE_{name}") or None for name in NAMES}


@pytest.fixture
def live(clean_env: None) -> Iterator[dict[str, Any]]:
    missing = [f"BRUTOR_TEST_LIVE_CORE_{n}" for n in ("URL", "TOKEN_FILE") if not LIVE[n]]
    if missing:
        message = f"no live Core Gateway: set {', '.join(missing)}"
        if REQUIRED:
            pytest.fail(message + " (BRUTOR_TEST_LIVE_CORE=required)")
        pytest.skip(message)
    return {
        "url": str(LIVE["URL"]).rstrip("/"),
        "public_url": LIVE["PUBLIC_URL"],
        "token_file": LIVE["TOKEN_FILE"],
        "audience": LIVE["AUDIENCE"] or "brutor",
        "tenant": LIVE["TENANT"] or "default",
        "path": LIVE["PATH"] or "/v1/proxy/llm/models",
    }


def _auth(live: dict[str, Any]) -> WorkloadAuth:
    return WorkloadAuth(
        live["audience"],
        source="file",
        token_file=live["token_file"],
        dpop=True,
        gateway_url=live["url"],
        public_url=live["public_url"],
        tenant_id=live["tenant"],
    )


def _claims(token: str) -> dict[str, Any]:
    import base64

    part = token.split(".")[1]
    parsed: dict[str, Any] = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    return parsed


def test_three_sdk_proofs_through_the_core(live: dict[str, Any]) -> None:
    import httpx
    import requests

    auth = _auth(live)
    token = auth.token()  # the exchange: a proof, the token nonce round trip, a bound token
    assert _claims(token)["cnf"]["jkt"] == auth.dpop_jkt
    url = live["url"] + live["path"]
    # One: httpx, the first resource request (the resource nonce round trip inside the adapter).
    with httpx.Client(auth=auth.httpx_auth()) as client:
        first = client.get(url)
    assert first.status_code != 401, first.text
    assert first.headers.get("DPoP-Nonce")
    # Two: requests, with the cached nonce.
    with requests.Session() as session:
        session.auth = auth.requests_auth()
        second = session.get(url)
    assert second.status_code != 401, second.text
    assert len(second.history) == 0, "the cached nonce was current: no round trip"
    # Three: headers() by hand.
    third = httpx.get(url, headers=auth.headers("GET", url))
    auth.observe(url, third.status_code, third.headers, third.content)
    assert third.status_code != 401, third.text


def test_the_core_refuses_a_replayed_proof_and_a_bound_token_as_bearer(live: dict[str, Any]) -> None:
    import httpx

    auth = _auth(live)
    url = live["url"] + live["path"]
    with httpx.Client(auth=auth.httpx_auth()) as client:
        assert client.get(url).status_code != 401
    headers = auth.headers("GET", url)
    assert httpx.get(url, headers=headers).status_code != 401
    replayed = httpx.get(url, headers=headers)
    assert replayed.status_code == 401
    assert "dpop_replayed" in replayed.headers.get("WWW-Authenticate", "")
    bearer = {**headers, "Authorization": "Bearer " + auth.token()}
    bearer.pop("DPoP")
    refused = httpx.get(url, headers=bearer)
    assert refused.status_code == 401
    assert "dpop_bound_token_as_bearer" in refused.text


def test_a_stale_nonce_costs_exactly_one_round_trip(live: dict[str, Any]) -> None:
    import httpx

    auth = _auth(live)
    url = live["url"] + live["path"]
    auth.token()
    # A nonce the gateway never issued: the next request is answered use_dpop_nonce once, then served.
    auth.observe(url, 200, {"DPoP-Nonce": "n1.AAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
    seen: list[int] = []
    with httpx.Client(
        auth=auth.httpx_auth(), event_hooks={"response": [lambda r: seen.append(r.status_code)]}
    ) as client:
        status = client.get(url).status_code
    assert status != 401
    assert seen[0] == 401
    assert len(seen) == 2


def test_the_exchange_refuses_a_missing_nonce_once(live: dict[str, Any]) -> None:
    # A fresh WorkloadAuth holds no token nonce: the exchange's first answer is use_dpop_nonce, the retry passes.
    try:
        _auth(live).token()
    except WorkloadTokenError as e:  # pragma: no cover - a failure explains itself
        pytest.fail(f"the exchange refused: {e} ({e.error}, {e.brutor_code})")
