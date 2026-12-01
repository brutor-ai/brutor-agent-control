# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
HTTP clients for the services of the installation itself: the ones whose
address is the installation's configuration, never an administrator's input.

Two classes of client, by where a URL comes from:

* **the installation's configuration** (an environment variable the operator
  set): the Core Gateway's internal address (`BRUTOR_GATEWAY_INTERNAL_URL`),
  the local witness (`BRUTOR_LOCAL_WITNESS_URL`) and, in the Enterprise
  Edition, Qdrant's REST API and the installation's own MCP Registry. Those
  clients are made here, one per service;
* **everything else**: what an administrator entered (a model's address, an
  MCP server, a webhook, a traffic import's endpoint, a repository), a public
  service the product calls (the A2A registry, Docker Hub, Hugging Face,
  GitHub, the email provider) and an address read from another server's
  answer. Those are `outbound_http`'s, where the outbound destination policy
  judges every address and every redirect.

A client of this module is bound to one named service (`first_party_client(
"core-gateway")`). Every request it sends, a redirect included, must go to
that service's configured origin (scheme, host and port): any other is
refused before a connection is made (`FirstPartyDestinationRefused`). So an
administrator's URL cannot reach a client that skips the outbound policy,
whatever the code that holds it does. `tests/test_tls_clients.py` holds every
call to a named service, as a literal.

A service is registered with the function that reads its configured URL
(`register_service`); the Enterprise package registers its own two. A
service that is reached at several configured addresses (a key backend of
the keyring: its KMS, its token service, its metadata server, each from the
installation's configuration) registers a function that returns all of
them, and a request may go to any of those origins and no other.

Each client verifies a server against `extra_ca.trust_context()`: the
system's roots and BRUTOR_EXTRA_CA_FILE's. Each connects to its service
directly: never through the egress proxy of administrator destinations
(BRUTOR_OUTBOUND_PROXY), and never through a proxy of the environment
(`trust_env=False`). A client takes what `httpx.Client` takes but `verify`,
`event_hooks`, `proxy`, `mounts` and `trust_env` (and a `transport` but a
test's `httpx.MockTransport`).
"""

from __future__ import annotations

from typing import Any, Callable, Dict, FrozenSet, Iterable, Optional, Tuple, Union

import httpx

from app.services.extra_ca import trust_context


class FirstPartyDestinationRefused(httpx.ConnectError):
    """A first-party client was asked for a URL outside its service's
    configured origin. Names the service and the host, never a credential."""

    def __init__(self, service: str, host: str, reason: str) -> None:
        super().__init__(f"{service}: {host} is not the configured address of the service ({reason})")
        self.service = service
        self.host = host


# service name -> the function that reads its configured base URL, or every
# configured URL of a service reached at several (None or empty: not configured)
_SERVICES: Dict[str, Callable[[], Union[None, str, Iterable[str]]]] = {}


def register_service(name: str, configured_url: Callable[[], Union[None, str, Iterable[str]]]) -> None:
    """Make `name` a first-party service whose address `configured_url()`
    reads from the installation's configuration (or whose addresses: an
    iterable of URLs)."""
    _SERVICES[name] = configured_url


def services() -> Tuple[str, ...]:
    return tuple(sorted(_SERVICES))


def _origin(url: httpx.URL) -> Tuple[str, str, int]:
    default = {"http": 80, "https": 443}.get(url.scheme, -1)
    return url.scheme, (url.host or "").lower(), url.port or default


def configured_origins(service: str) -> FrozenSet[Tuple[str, str, int]]:
    """The configured origins of `service`. `KeyError` for a service nobody
    registered; `FirstPartyDestinationRefused` when it is not configured."""
    read = _SERVICES[service]()
    bases = [read] if read is None or isinstance(read, str) else list(read)
    origins = frozenset(_origin(httpx.URL(b.strip())) for b in bases if b and b.strip())
    if not origins:
        raise FirstPartyDestinationRefused(service, "-", "the service has no configured address")
    return origins


def check_destination(service: str, url: httpx.URL) -> None:
    """Refuse `url` unless it is on one of `service`'s configured origins."""
    if _origin(url) not in configured_origins(service):
        raise FirstPartyDestinationRefused(service, url.host or str(url), "another origin")


def _client_args(service: str, kwargs: dict, hook) -> dict:
    if service not in _SERVICES:
        raise KeyError(f"no first-party service is called {service!r}: one of {', '.join(services())}")
    for forbidden in ("verify", "event_hooks"):
        if forbidden in kwargs:
            raise TypeError(f"a first-party client takes no `{forbidden}`: it verifies against "
                            "trust_context() and checks every request's destination")
    for forbidden in ("proxy", "proxies", "mounts", "trust_env"):
        if forbidden in kwargs:
            raise TypeError(f"a first-party client takes no `{forbidden}`: it connects to its service "
                            "directly, never through a proxy")
    # A test's stand-in for the service is the one transport a caller may give.
    if kwargs.get("transport") is not None and not isinstance(kwargs["transport"], httpx.MockTransport):
        raise TypeError("a first-party client takes no `transport` but a test's httpx.MockTransport: it connects "
                        "to its service directly, never through a proxy")
    kwargs["verify"] = trust_context()
    kwargs["event_hooks"] = {"request": [hook]}
    # The installation's own services are connected directly: never through a
    # proxy of the environment (HTTP(S)_PROXY, ALL_PROXY), nor the egress proxy.
    kwargs["trust_env"] = False
    return kwargs


def first_party_client(service: str, **kwargs: Any) -> httpx.Client:
    """An `httpx.Client` for the installation's service `service`."""

    def check(request: httpx.Request) -> None:
        check_destination(service, request.url)

    return httpx.Client(**_client_args(service, kwargs, check))


def first_party_async_client(service: str, **kwargs: Any) -> httpx.AsyncClient:
    """An `httpx.AsyncClient` for the installation's service `service`."""

    async def check(request: httpx.Request) -> None:
        check_destination(service, request.url)

    return httpx.AsyncClient(**_client_args(service, kwargs, check))


def first_party_request(
    service: str,
    method: str,
    url: str,
    *,
    timeout: Any = httpx.Timeout(5.0),
    follow_redirects: bool = False,
    **kwargs: Any,
) -> httpx.Response:
    """One request to `service` on a client of its own, as `httpx.request`
    makes it (the same defaults). `kwargs` are the request's: `json`,
    `headers`, `params`, `content`, ..."""
    with first_party_client(service, timeout=timeout, follow_redirects=follow_redirects) as client:
        return client.request(method, url, **kwargs)


def _gateway_url() -> Optional[str]:
    from app.env_vars import BRUTOR_GATEWAY_INTERNAL_URL

    return BRUTOR_GATEWAY_INTERNAL_URL.string()


def _local_witness_url() -> Optional[str]:
    from app.env_vars import BRUTOR_LOCAL_WITNESS_URL

    return BRUTOR_LOCAL_WITNESS_URL.string()


register_service("core-gateway", _gateway_url)
register_service("local-witness", _local_witness_url)
