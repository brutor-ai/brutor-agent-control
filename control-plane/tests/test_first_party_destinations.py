# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A client that skips the outbound destination policy reaches the
installation's own services and nothing else.

**What was true.** The clients the Control Plane made without the policy
(`first_party_http`) took any URL. Some of them were handed URLs that are
not the installation's: the public A2A registry, GitHub (a repository an
administrator names, and the download URLs GitHub answers with), Docker Hub
and Hugging Face (a namespace or model an administrator names), the email
provider, and a traffic import's endpoint, which an administrator enters. A
redirect, or an administrator's address, could reach the cloud metadata
address or a service of the internal network.

**What holds.**

* A first-party client is bound to one named service of the installation
  (its address an environment variable) and refuses, before any connection,
  a request or a redirect to any other origin
  (`FirstPartyDestinationRefused`).
* The callers of public services and administrators' addresses use
  `outbound_http`: the policy refuses the metadata address and, unless
  allowed, private ones, on every hop.
* `tests/test_tls_clients.py` holds every first-party call to a named
  service written as a literal.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

from app.services import first_party_http
from app.services.first_party_http import (
    FirstPartyDestinationRefused,
    first_party_async_client,
    first_party_client,
    first_party_request,
)
from app.services.outbound_http import is_refusal

METADATA = "http://169.254.169.254/latest/meta-data/"


@pytest.fixture
def gateway(monkeypatch):
    monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", "http://core-gateway.internal:8100")


def _never(request: httpx.Request) -> httpx.Response:
    raise AssertionError(f"a request reached the network: {request.url}")


@pytest.mark.parametrize("url", [
    METADATA,
    "http://core-gateway.internal:8101/v1/x",   # another port
    "https://core-gateway.internal:8100/v1/x",  # another scheme
    "http://10.0.0.5:8100/v1/x",
    "https://a2aregistry.org/api/agents",
])
def test_a_first_party_client_refuses_any_origin_but_its_service(gateway, url):
    with first_party_client("core-gateway", transport=httpx.MockTransport(_never)) as client:
        with pytest.raises(FirstPartyDestinationRefused, match="core-gateway"):
            client.get(url)
    with pytest.raises(FirstPartyDestinationRefused):
        first_party_request("core-gateway", "GET", url)


def test_a_first_party_client_sends_to_its_service(gateway):
    seen = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json={"ok": True})

    with first_party_client("core-gateway", transport=httpx.MockTransport(answer)) as client:
        assert client.get("http://core-gateway.internal:8100/v1/audit/chains").json() == {"ok": True}
    assert seen == ["http://core-gateway.internal:8100/v1/audit/chains"]


@pytest.mark.parametrize("make", ["sync", "async"])
def test_a_redirect_off_the_service_is_refused(gateway, make):
    hops = []

    def answer(request: httpx.Request) -> httpx.Response:
        hops.append(str(request.url))
        return httpx.Response(302, headers={"location": METADATA})

    start = "http://core-gateway.internal:8100/v1/x"
    if make == "sync":
        with first_party_client("core-gateway", transport=httpx.MockTransport(answer),
                                follow_redirects=True) as client:
            with pytest.raises(FirstPartyDestinationRefused, match="169.254.169.254"):
                client.get(start)
    else:
        async def go():
            async with first_party_async_client("core-gateway", transport=httpx.MockTransport(answer),
                                                follow_redirects=True) as client:
                await client.get(start)

        with pytest.raises(FirstPartyDestinationRefused, match="169.254.169.254"):
            asyncio.run(go())
    assert hops == [start], "the redirect's target was never asked"


def test_an_unconfigured_or_unknown_service_sends_nothing(monkeypatch):
    monkeypatch.delenv("BRUTOR_LOCAL_WITNESS_URL", raising=False)
    with pytest.raises(FirstPartyDestinationRefused, match="no configured address"):
        first_party_request("local-witness", "GET", "http://witness:8080/anchor")
    with pytest.raises(KeyError, match="no first-party service is called 'a2a-registry'"):
        first_party_client("a2a-registry")


def test_a_first_party_client_takes_no_event_hooks(gateway):
    with pytest.raises(TypeError, match="takes no `event_hooks`"):
        first_party_client("core-gateway", event_hooks={"request": []})


def test_the_community_services_are_the_installations_own():
    assert {"core-gateway", "local-witness"} <= set(first_party_http.services())


# --- the callers of destinations that are not the installation's ------------------------


def test_the_a2a_registry_fetch_goes_through_the_outbound_policy(monkeypatch):
    from fastapi import HTTPException

    from app.api.v1.endpoints.admin import agent_cards

    monkeypatch.setattr(agent_cards, "_REGISTRY_URL", METADATA)
    monkeypatch.setattr(agent_cards, "_REGISTRY_CACHE", {})
    with pytest.raises(HTTPException) as refused:
        asyncio.run(agent_cards._fetch_registry_catalog(timeout_secs=2, force_refresh=True))
    assert refused.value.status_code == 502 and "169.254.169.254" in str(refused.value.detail)


def test_a_github_repository_check_goes_through_the_outbound_policy(monkeypatch):
    from app.services.skill_source_sync import credentials

    monkeypatch.setattr(credentials, "GITHUB_API_BASE", "http://169.254.169.254", raising=False)
    monkeypatch.setattr(credentials, "_repo_url", lambda owner, repo: f"{METADATA}{owner}/{repo}")
    with pytest.raises(credentials.GithubError) as refused:
        credentials.check_repo_access("acme", "skills", None)
    assert is_refusal(refused.value)
