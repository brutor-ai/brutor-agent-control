# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
HTTP clients for destinations an administrator entered: the fetch-time half
of the outbound policy (`app/services/outbound_policy.py`).

The check happens where the connection is made: the host of every request,
every redirect hop and every retry is resolved here, its addresses are
judged by the policy, and the connection goes to an address the policy
permits (never re-resolved in between, so rebinding a name to a private
address after the check does not help). TLS still verifies the host name.

A refused destination raises `OutboundRefused`, an `httpx.ConnectError`, so
code that already handles a destination that cannot be reached handles this
one too; its message names the host and `BRUTOR_OUTBOUND_ALLOW_HOSTS`.
Where the request ran inside a task group (the MCP SDK's transport), the
refusal comes out wrapped in an `ExceptionGroup` whose own message says
nothing ("unhandled errors in a TaskGroup"): `error_text` is what an answer
or a log line says of such an error, the refusal where there is one.

**The egress proxy.** When BRUTOR_OUTBOUND_PROXY is set
(`egress_proxy`), each request is routed on its own (a redirect hop is a
request of its own): an `http://` destination, and a host in
BRUTOR_OUTBOUND_NO_PROXY, take the direct path above, unchanged; every other
`https://` destination is judged first (`judge_proxied_host`: an IP literal
by the policy, a name on EVERY address it resolves to, because the proxy
picks the address; `OutboundRefused` before the proxy is contacted), then
sent through the proxy: `CONNECT host:port` by name, with
`Proxy-Authorization` when credentials are configured, TLS to an `https://`
proxy and TLS end to end to the destination, both verified by
`trust_context()`. The proxied pool connects to the configured proxy and
nowhere else. A tunnel the proxy refuses is an `httpx.ProxyError` naming the
proxy and its status, never a credential. The environment's proxy variables
are never read (`trust_env=False`).

The clients of the installation's own services, whose address is the
installation's configuration (the Core Gateway's internal URL, the local
witness, Qdrant, the installation's MCP Registry), are `first_party_http`'s,
and each refuses any other origin. Every other destination is this
module's: what an administrator entered, a public service the product calls
(the A2A registry, GitHub, Docker Hub, Hugging Face, the email provider)
and an address read from another server's answer. The Core Gateway draws
the same line.
"""

from __future__ import annotations

import ipaddress
from typing import Any, List, Optional

import anyio
import httpcore

import httpx

from app.services import egress_proxy
from app.services import outbound_policy as policy
from app.services.egress_proxy import EgressProxy
from app.services.extra_ca import trust_context


class OutboundRefused(httpx.ConnectError):
    """The outbound policy refused the destination."""

    def __init__(self, host: str, reason: str) -> None:
        self.host = host
        self.reason = reason
        message = f"outbound destination '{host}' refused by policy: {reason}."
        if any(always in reason for always in policy.ALWAYS_DENIED_REASONS):
            message += f" This range is never allowed, whatever {policy.ALLOW_SETTING} says."
        else:
            message += (
                f" To allow an internal destination, an operator adds it to {policy.ALLOW_SETTING} "
                "(a host name, *.domain, IP address or CIDR range)."
            )
        super().__init__(message)


def find_refusal(error: Optional[BaseException]) -> Optional[OutboundRefused]:
    """The outbound policy's refusal inside `error`: itself, what caused it,
    or one of an exception group's (the MCP SDK runs its transport in a task
    group), however deeply nested."""
    seen = set()
    stack = [error]
    while stack:
        current = stack.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, OutboundRefused):
            return current
        stack.extend(getattr(current, "exceptions", ()) or ())
        stack.extend((current.__cause__, current.__context__))
    return None


def _leaves(error: BaseException) -> List[BaseException]:
    members = getattr(error, "exceptions", None) if isinstance(error, BaseExceptionGroup) else None
    if not members:
        return [error]
    return [leaf for member in members for leaf in _leaves(member)]


def error_text(error: BaseException, url: Optional[str] = None, what: str = "Destination") -> str:
    """What to say of `error` to an administrator or in a log line: the
    policy's refusal where one is inside it (with `url`, worded as
    `refusal_message` words it), else the messages of an exception group's
    members instead of the group's own, else the error's message."""
    refused = find_refusal(error)
    if refused is not None:
        return policy.refusal_message(url, what, refused.reason) if url else str(refused)
    said: List[str] = []
    for leaf in _leaves(error):
        text = str(leaf) or type(leaf).__name__
        if text not in said:
            said.append(text)
    return "; ".join(said)


def permitted_addresses(host: str) -> List[str]:
    """The addresses `host` may be connected to, in resolution order: those
    the policy permits. Raises `OutboundRefused` when there is none."""
    bare = host.strip("[]")
    try:
        literal = ipaddress.ip_address(bare)
    except ValueError:
        literal = None
    if literal is not None:
        reason = policy.check_ip(literal)
        if reason:
            raise OutboundRefused(host, reason)
        return [bare]
    by_name = policy.host_allowed(host)
    addresses = policy.resolve(host)
    if not addresses:
        raise OutboundRefused(host, "the name does not resolve")
    permitted, first_reason = [], None
    for address in addresses:
        reason = policy._always_denied(address) if by_name else policy.check_ip(address)
        if reason is None:
            if str(address) not in permitted:
                permitted.append(str(address))
        else:
            first_reason = first_reason or reason
    if not permitted:
        raise OutboundRefused(host, f"{host} resolves to a {first_reason}")
    return permitted


def _host(host: Any) -> str:
    return host.decode("ascii") if isinstance(host, bytes) else str(host)


class _AsyncPolicyBackend(httpcore.AsyncNetworkBackend):
    def __init__(self) -> None:
        self._inner = httpcore.AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        addresses = await anyio.to_thread.run_sync(permitted_addresses, _host(host))
        for index, address in enumerate(addresses):
            try:
                return await self._inner.connect_tcp(address, port, timeout, local_address, socket_options)
            except httpcore.ConnectError:
                if index == len(addresses) - 1:
                    raise

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise OutboundRefused(str(path), "a Unix socket is not an outbound destination")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _SyncPolicyBackend(httpcore.NetworkBackend):
    def __init__(self) -> None:
        self._inner = httpcore.SyncBackend()

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        addresses = permitted_addresses(_host(host))
        for index, address in enumerate(addresses):
            try:
                return self._inner.connect_tcp(address, port, timeout, local_address, socket_options)
            except httpcore.ConnectError:
                if index == len(addresses) - 1:
                    raise

    def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise OutboundRefused(str(path), "a Unix socket is not an outbound destination")

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


_TRANSPORT_ARGS = ("cert", "http1", "http2", "limits", "retries", "trust_env")
# Routing is the builder's: a caller's proxy, mounts or transport would decide instead.
_ROUTING_ARGS = ("proxy", "proxies", "mounts", "transport")


def _split(kwargs: dict) -> tuple[dict, dict]:
    if "verify" in kwargs:
        # What a server is verified against is the installation's trust, never the caller's.
        raise TypeError("an outbound client takes no `verify`: it verifies against trust_context()")
    routing = [name for name in _ROUTING_ARGS if name in kwargs]
    if routing:
        raise TypeError(
            f"an outbound client takes no `{routing[0]}`: the outbound policy and BRUTOR_OUTBOUND_PROXY route it"
        )
    transport = {k: kwargs.pop(k) for k in _TRANSPORT_ARGS if k in kwargs}
    # httpx's own default is certifi's bundle, not the system's roots.
    transport["verify"] = trust_context()
    # The policy and BRUTOR_OUTBOUND_PROXY decide where a request goes; a
    # proxy from the environment would make that decision instead.
    transport["trust_env"] = False
    kwargs["trust_env"] = False
    return transport, kwargs


def _pool_settings(pool: Any) -> dict:
    return dict(
        ssl_context=pool._ssl_context,
        max_connections=pool._max_connections,
        max_keepalive_connections=pool._max_keepalive_connections,
        keepalive_expiry=pool._keepalive_expiry,
        http1=pool._http1,
        http2=pool._http2,
        retries=pool._retries,
    )


class AsyncPolicyTransport(httpx.AsyncHTTPTransport):
    """The direct path: every address judged, the connection pinned to a
    permitted one."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._pool = httpcore.AsyncConnectionPool(**_pool_settings(self._pool), network_backend=_AsyncPolicyBackend())


class PolicyTransport(httpx.HTTPTransport):
    """The synchronous `AsyncPolicyTransport`."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._pool = httpcore.ConnectionPool(**_pool_settings(self._pool), network_backend=_SyncPolicyBackend())


# --- the egress proxy ---------------------------------------------------------------------


def judge_proxied_host(host: str) -> None:
    """Step 1 of a request through the egress proxy, before the proxy is
    contacted: an IP literal judged by the policy; a name resolved here and
    EVERY address it resolves to permitted (for a name on
    BRUTOR_OUTBOUND_ALLOW_HOSTS: none in an always-refused range), because
    the proxy, not this process, picks the address. A name that does not
    resolve is refused. Raises `OutboundRefused`."""
    bare = host.strip("[]")
    try:
        literal = ipaddress.ip_address(bare)
    except ValueError:
        literal = None
    if literal is not None:
        reason = policy.check_ip(literal)
        if reason:
            raise OutboundRefused(host, reason)
        return
    by_name = policy.host_allowed(host)
    addresses = policy.resolve(host)
    if not addresses:
        raise OutboundRefused(host, "the name does not resolve")
    for address in addresses:
        reason = policy._always_denied(address) if by_name else policy.check_ip(address)
        if reason:
            raise OutboundRefused(
                host, f"{host} resolves to a {reason} (through the egress proxy every address must be permitted)"
            )


class ProxyRoutingError(RuntimeError):
    """The proxied pool was asked to connect somewhere else than the
    configured proxy: a bug, refused."""


def _proxy_endpoint(proxy: EgressProxy, host: Any, port: int) -> None:
    if (_host(host).strip("[]").lower(), port) != (proxy.host, proxy.port):
        raise ProxyRoutingError("the egress proxy's pool connects to the configured proxy only")


class _AsyncProxyOnlyBackend(httpcore.AsyncNetworkBackend):
    """Connects to the configured proxy and nowhere else."""

    def __init__(self, proxy: EgressProxy) -> None:
        self._proxy = proxy
        self._inner = httpcore.AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        _proxy_endpoint(self._proxy, host, port)
        return await self._inner.connect_tcp(host, port, timeout, local_address, socket_options)

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise ProxyRoutingError("the egress proxy's pool connects to the configured proxy only")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _SyncProxyOnlyBackend(httpcore.NetworkBackend):
    def __init__(self, proxy: EgressProxy) -> None:
        self._proxy = proxy
        self._inner = httpcore.SyncBackend()

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        _proxy_endpoint(self._proxy, host, port)
        return self._inner.connect_tcp(host, port, timeout, local_address, socket_options)

    def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise ProxyRoutingError("the egress proxy's pool connects to the configured proxy only")

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


def _proxy_settings(pool: Any, proxy: EgressProxy) -> dict:
    """What httpcore's proxy pool takes: CONNECT for an https destination,
    TLS to the destination through the tunnel with the installation's trust,
    TLS to an https proxy with the same trust, and the credentials as
    `Proxy-Authorization` on the CONNECT only."""
    credentials = proxy.credentials
    return dict(
        _pool_settings(pool),
        proxy_url=proxy.url,
        proxy_auth=(credentials.username, credentials.password) if credentials else None,
        proxy_ssl_context=trust_context() if proxy.scheme == "https" else None,
    )


def _tunnel_refused(proxy: EgressProxy, request: httpx.Request, error: httpx.ProxyError) -> httpx.ProxyError:
    # httpcore's message is the proxy's status line ("407 Proxy Authentication Required").
    return httpx.ProxyError(
        f"the egress proxy {proxy.address} refused the tunnel to {request.url.host}: {error}", request=request
    )


class _AsyncProxiedTransport(httpx.AsyncHTTPTransport):
    def __init__(self, proxy: EgressProxy, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._pool = httpcore.AsyncHTTPProxy(
            **_proxy_settings(self._pool, proxy), network_backend=_AsyncProxyOnlyBackend(proxy)
        )


class _ProxiedTransport(httpx.HTTPTransport):
    def __init__(self, proxy: EgressProxy, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._pool = httpcore.HTTPProxy(**_proxy_settings(self._pool, proxy), network_backend=_SyncProxyOnlyBackend(proxy))


class AsyncEgressTransport(httpx.AsyncBaseTransport):
    """Routes each request (each redirect hop is one): an https destination
    not in BRUTOR_OUTBOUND_NO_PROXY is judged (`judge_proxied_host`) and then
    sent through the proxy; anything else takes the direct path."""

    def __init__(self, proxy: EgressProxy, **kwargs: Any) -> None:
        self.proxy = proxy
        self._direct = AsyncPolicyTransport(**kwargs)
        self._proxied = _AsyncProxiedTransport(proxy, **kwargs)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if not self.proxy.applies_to(request.url.scheme, request.url.host):
            return await self._direct.handle_async_request(request)
        await anyio.to_thread.run_sync(judge_proxied_host, request.url.host)
        try:
            return await self._proxied.handle_async_request(request)
        except httpx.ProxyError as error:
            raise _tunnel_refused(self.proxy, request, error) from error

    async def aclose(self) -> None:
        try:
            await self._proxied.aclose()
        finally:
            await self._direct.aclose()


class EgressTransport(httpx.BaseTransport):
    """The synchronous `AsyncEgressTransport`."""

    def __init__(self, proxy: EgressProxy, **kwargs: Any) -> None:
        self.proxy = proxy
        self._direct = PolicyTransport(**kwargs)
        self._proxied = _ProxiedTransport(proxy, **kwargs)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if not self.proxy.applies_to(request.url.scheme, request.url.host):
            return self._direct.handle_request(request)
        judge_proxied_host(request.url.host)
        try:
            return self._proxied.handle_request(request)
        except httpx.ProxyError as error:
            raise _tunnel_refused(self.proxy, request, error) from error

    def close(self) -> None:
        try:
            self._proxied.close()
        finally:
            self._direct.close()


def outbound_async_client(**kwargs: Any) -> httpx.AsyncClient:
    """An `httpx.AsyncClient` for administrator destinations. Takes what
    `httpx.AsyncClient` takes but `verify`, `transport`, `mounts` and
    `proxy`: the policy judges every request, and BRUTOR_OUTBOUND_PROXY, when
    set, carries the https ones."""
    transport_args, client_args = _split(kwargs)
    proxy = egress_proxy.configured()
    transport = AsyncEgressTransport(proxy, **transport_args) if proxy else AsyncPolicyTransport(**transport_args)
    return httpx.AsyncClient(transport=transport, **client_args)


def outbound_client(**kwargs: Any) -> httpx.Client:
    """The synchronous `outbound_async_client`."""
    transport_args, client_args = _split(kwargs)
    proxy = egress_proxy.configured()
    transport = EgressTransport(proxy, **transport_args) if proxy else PolicyTransport(**transport_args)
    return httpx.Client(transport=transport, **client_args)


def is_refusal(error: Optional[BaseException]) -> bool:
    """Whether `error` (or what caused it) is the policy's refusal."""
    while error is not None:
        if isinstance(error, OutboundRefused):
            return True
        error = error.__cause__ or error.__context__
    return False
