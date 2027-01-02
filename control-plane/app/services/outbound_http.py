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

**Private networks of a tenant** (`tenant_networks`). Each request, and each
redirect, is first held against the tenant's rules, before a proxy, a list or DNS.
An address that a rule covers is connected to through its network
(`_AsyncBridgeBackend`) or refused (`NetworkRefused`, an `OutboundRefused` whose
reason has the contract's code); the connections of a network are kept apart, by
tenant, rules, purpose and network, and only they believe the network's own
certificate authorities. A client says what it is for (`purpose`), and whether a
server's answer named the address (`answer_of`), or it belongs to another thing
(`beside`); one that says nothing enters no network. Where a connection is made
without that, a bound name is refused once more (`permitted_addresses`).

**One reading of a URL** (`url_reading`): the clients below give httpx each URL,
and each redirect, in a spelling that it reads as the policy does.

The clients of the installation's own services, whose address is the
installation's configuration (the Core Gateway's internal URL, the local
witness, Qdrant, the installation's MCP Registry), are `first_party_http`'s,
and each refuses any other origin. Every other destination is this
module's: what an administrator entered, a public service the product calls
(the A2A registry, GitHub, Docker Hub, Hugging Face, the email provider, AWS STS)
and an address read from another server's answer. The Core Gateway draws
the same line.
"""

from __future__ import annotations

import contextlib
import ipaddress
import ssl
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

import anyio
import httpcore

import httpx

from app.services import egress_proxy, tenant_networks, url_reading
from app.services import outbound_policy as policy
from app.services.egress_proxy import EgressProxy
from app.services.extra_ca import trust_context, trust_context_with
from app.services.tenant_networks import Asked, Networks, Reason, Stop, Through


class OutboundRefused(httpx.ConnectError):
    """The outbound policy refused the destination."""

    def __init__(self, host: str, reason: str) -> None:
        self.host = host
        self.reason = reason
        message = f"outbound destination '{host}' refused by policy: {reason}."
        way_out = policy.way_out(reason)
        if way_out or policy.tenants_have_their_own():
            message += way_out
        else:
            message += f" {policy.how_to_allow()}"
        super().__init__(message)


class NetworkRefused(OutboundRefused):
    """The rules of the tenant's private networks refused the destination, or
    its network could not be entered. `reason` is a `Reason`, with the code."""

    def __init__(self, host: str, reason: Reason) -> None:
        self.host = host if reason.typed else ""
        self.reason = reason
        httpx.ConnectError.__init__(self, f"{reason.code}: {reason}")


class UnreadableUrl(OutboundRefused):
    """The URL has no normal form, so nobody can say where it leads."""

    def __init__(self, reason: str) -> None:
        self.host = ""
        self.reason = reason
        httpx.ConnectError.__init__(self, f"outbound destination refused: {reason}.")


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


def _refuse_a_bound(host: str, port: Optional[int]) -> Optional[Networks]:
    """Nobody asks our DNS for a host of a private network, or connects to one
    from here: whoever comes with one has gone past the rules. What the
    installation calls for itself is not asked (`as_ourselves`)."""
    if policy.is_ours(host, port):
        return None
    networks = tenant_networks.of_this_work()
    if networks is not None and networks.covers(host.strip("[]")):
        raise NetworkRefused("", networks.explain(tenant_networks.NOT_FOR_THIS_CALL))
    return networks


def _refuse_led_to_a_bound(networks: Optional[Networks], address: Any) -> None:
    """A name that leads to an address of a private network is no way round it."""
    if networks is not None and networks.covers(str(address)):
        raise NetworkRefused("", networks.explain(tenant_networks.NOT_FOR_THIS_CALL))


def permitted_addresses(host: str, port: Optional[int] = None) -> List[str]:
    """The addresses `host` may be connected to, in resolution order: those
    the policy permits. Raises `OutboundRefused` when there is none."""
    networks = _refuse_a_bound(host, port)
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
    addresses = policy.resolve(host)
    if not addresses:
        raise OutboundRefused(host, "the name does not resolve")
    permitted, first_reason = [], None
    for address in addresses:
        _refuse_led_to_a_bound(networks, address)
        reason = policy.check_resolved(host, address)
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
        addresses = await anyio.to_thread.run_sync(permitted_addresses, _host(host), port)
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
        addresses = permitted_addresses(_host(host), port)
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
    permitted one. An address is judged where a connection is made, so when
    what is allowed has changed, the connections made before are not used for
    another request: they are closed with the client."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._settings = _pool_settings(self._pool)
        self._made_under, self._left = policy.state(), []  # type: ignore[var-annotated]
        self._pool = self._new_pool()

    def _new_pool(self) -> httpcore.AsyncConnectionPool:
        return httpcore.AsyncConnectionPool(**self._settings, network_backend=_AsyncPolicyBackend())

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        now = policy.state()
        if now != self._made_under:
            self._left.append(self._pool)
            self._pool, self._made_under = self._new_pool(), now
        return await super().handle_async_request(request)

    async def aclose(self) -> None:
        for pool in self._left:
            await pool.aclose()
        await super().aclose()


class PolicyTransport(httpx.HTTPTransport):
    """The synchronous `AsyncPolicyTransport`."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._settings = _pool_settings(self._pool)
        self._made_under, self._left = policy.state(), []  # type: ignore[var-annotated]
        self._pool = self._new_pool()

    def _new_pool(self) -> httpcore.ConnectionPool:
        return httpcore.ConnectionPool(**self._settings, network_backend=_SyncPolicyBackend())

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        now = policy.state()
        if now != self._made_under:
            self._left.append(self._pool)
            self._pool, self._made_under = self._new_pool(), now
        return super().handle_request(request)

    def close(self) -> None:
        for pool in self._left:
            pool.close()
        super().close()


# --- the egress proxy ---------------------------------------------------------------------


def judge_proxied_host(host: str, port: Optional[int] = None) -> None:
    """Step 1 of a request through the egress proxy, before the proxy is
    contacted: an IP literal judged by the policy; a name resolved here and
    EVERY address it resolves to permitted (for a name on
    BRUTOR_OUTBOUND_ALLOW_HOSTS: none in an always-refused range), because
    the proxy, not this process, picks the address. A name that does not
    resolve is refused. Raises `OutboundRefused`."""
    networks = _refuse_a_bound(host, port)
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
    addresses = policy.resolve(host)
    if not addresses:
        raise OutboundRefused(host, "the name does not resolve")
    for address in addresses:
        _refuse_led_to_a_bound(networks, address)
        reason = policy.check_resolved(host, address)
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
        await anyio.to_thread.run_sync(judge_proxied_host, request.url.host, request.url.port or 443)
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
        judge_proxied_host(request.url.host, request.url.port or 443)
        try:
            return self._proxied.handle_request(request)
        except httpx.ProxyError as error:
            raise _tunnel_refused(self.proxy, request, error) from error

    def close(self) -> None:
        try:
            self._proxied.close()
        finally:
            self._direct.close()


# --- the private networks of a tenant ----------------------------------------------------

#: Who sent a request here, on the request that follows a redirect.
_REDIRECTED_BY = "brutor.redirected_by"
#: A redirect that has no normal form leads here, where nothing is.
_NOWHERE = "https://redirect-that-cannot-be-read.invalid/"
#: What a connection through a network may take, at least: its reason is known
#: after ten seconds at the latest.
_CONNECT = 10.0


def _in_one_reading(url: Any) -> Any:
    """`url` as a caller gave it, in a spelling that httpx reads as the policy
    does. A relative one is left to the client's `base_url`."""
    text = str(url)
    if "://" not in text and not text.lower().lstrip().startswith(("http:", "https:")):
        return url
    try:
        found = url_reading.one_reading(text)
    except url_reading.Unreadable as unreadable:
        raise UnreadableUrl(policy.why_unreadable(text, unreadable)) from None
    return url if found == text else found


def _reading_once(client: Any) -> Any:
    """`client`, which every URL reaches in the policy's reading. What gets past
    this is refused by the transport (`_hold_to_one_reading`)."""
    build = getattr(client, "build_request", None)
    if build is not None:
        client.build_request = lambda method, url, **kwargs: build(method, _in_one_reading(url), **kwargs)
    return client


def _hold_to_one_reading(url: httpx.URL) -> None:
    """The last lock: a request whose URL httpx reads otherwise is not sent."""
    text = str(url)
    try:
        same = url_reading.one_reading(text) == text
    except url_reading.Unreadable as unreadable:
        raise UnreadableUrl(policy.why_unreadable(text, unreadable)) from None
    if not same:
        raise UnreadableUrl("not a valid URL")


def _mark_redirect(request: httpx.Request, response: httpx.Response) -> None:
    """Before httpx reads where a redirect leads: in the policy's reading, and
    with who sent it (httpx copies the extensions to the next request)."""
    if not response.has_redirect_location:
        return
    here = str(request.url)
    request.extensions[_REDIRECTED_BY] = here
    location = response.headers["location"]
    try:
        followed = url_reading.as_followed(here, location)
    except url_reading.Unreadable:
        followed = _NOWHERE
    if followed != location:
        response.headers["location"] = followed


def _refused(networks: Networks, code: str, host: str, port: int, network: Optional[str], typed: bool) -> NetworkRefused:
    shown = (host, port) if typed else (None, None)
    return NetworkRefused(host, networks.explain(code, *shown, network=network))


class Route:
    """Where one request goes, by the rules of the tenant of this work. Raises
    `NetworkRefused` where it goes nowhere."""

    def __init__(self, asked: Asked, url: str, redirected_by: Optional[str] = None) -> None:
        self.networks = tenant_networks.of_this_work()
        self.through: Optional[Tuple[str, bool]] = None
        #: What connections are kept for; a change of it takes new ones.
        self.key: Any = None
        self.public_only = False
        if self.networks is None:
            return
        self.key = (self.networks.identity, self.networks.changes())
        way, by = tenant_networks.way_of(self.networks, url, asked, redirected_by)
        typed = by == tenant_networks.ADMINISTRATOR and asked.answer_of is None
        if isinstance(way, Stop):
            host, port = url_reading.read_url(url)
            raise _refused(self.networks, way.code, host, port, None, typed)
        if isinstance(way, Through):
            self.through = (way.network, typed)
        self.public_only = by.network is not None

    @classmethod
    def of(cls, asked: Asked, request: httpx.Request) -> "Route":
        _hold_to_one_reading(request.url)
        return cls(asked, str(request.url), request.extensions.get(_REDIRECTED_BY))

    def judge(self) -> contextlib.AbstractContextManager[None]:
        """The policy for a call that goes to the internet."""
        return policy.public_only() if self.public_only else contextlib.nullcontext()


def is_a_certificates(error: Optional[BaseException]) -> bool:
    """Whether a connection failed because the server's certificate was not taken."""
    while error is not None:
        if isinstance(error, ssl.SSLCertVerificationError):
            return True
        error = error.__cause__ or error.__context__
    return False


@contextlib.contextmanager
def _saying(networks: Networks, network: str, host: str, port: int, typed: bool) -> Iterator[None]:
    """What went wrong on the way into a network, with its code."""
    try:
        yield
    except tenant_networks.NotConnected as error:
        raise _refused(networks, error.code, host, port, network, typed) from None


class _Said:
    """What a stream into a network and its errors have in common."""

    def __init__(self, inner: Any, say: Callable[[str], NetworkRefused], done: Callable[[], None]) -> None:
        self._inner, self._say, self._done = inner, say, done

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)

    def _lost(self, error: Exception) -> Exception:
        return type(error)(f"{tenant_networks.CONNECTION_LOST}: {self._say(tenant_networks.CONNECTION_LOST).reason}")

    def _refuse_a_certificate(self, error: BaseException) -> None:
        if is_a_certificates(error):
            raise self._say(tenant_networks.TARGET_CERTIFICATE) from error


class _AsyncStream(_Said, httpcore.AsyncNetworkStream):
    async def read(self, max_bytes: int, timeout: Optional[float] = None) -> bytes:
        try:
            return await self._inner.read(max_bytes, timeout)
        except httpcore.ReadError as error:
            raise self._lost(error) from error

    async def write(self, buffer: bytes, timeout: Optional[float] = None) -> None:
        try:
            await self._inner.write(buffer, timeout)
        except httpcore.WriteError as error:
            raise self._lost(error) from error

    async def aclose(self) -> None:
        self._done()
        await self._inner.aclose()

    async def start_tls(self, ssl_context: Any, server_hostname: Optional[str] = None, timeout: Optional[float] = None) -> Any:
        try:
            return _AsyncStream(await self._inner.start_tls(ssl_context, server_hostname, timeout), self._say, self._done)
        except BaseException as error:
            self._done()
            self._refuse_a_certificate(error)
            raise


class _Stream(_Said, httpcore.NetworkStream):
    def read(self, max_bytes: int, timeout: Optional[float] = None) -> bytes:
        try:
            return self._inner.read(max_bytes, timeout)
        except httpcore.ReadError as error:
            raise self._lost(error) from error

    def write(self, buffer: bytes, timeout: Optional[float] = None) -> None:
        try:
            self._inner.write(buffer, timeout)
        except httpcore.WriteError as error:
            raise self._lost(error) from error

    def close(self) -> None:
        self._done()
        self._inner.close()

    def start_tls(self, ssl_context: Any, server_hostname: Optional[str] = None, timeout: Optional[float] = None) -> Any:
        try:
            return _Stream(self._inner.start_tls(ssl_context, server_hostname, timeout), self._say, self._done)
        except BaseException as error:
            self._done()
            self._refuse_a_certificate(error)
            raise


class Into:
    """The connections into one network for one client."""

    def __init__(self, networks: Networks, network: str, asked: Asked, typed: bool) -> None:
        self.networks, self.network, self.typed = networks, network, typed
        self.purpose = asked.purpose or ""

    def context(self) -> ssl.SSLContext:
        authorities = self.networks.authorities(self.network)
        return trust_context_with(authorities) if authorities else trust_context()

    def say(self, host: str, port: int) -> Callable[[str], NetworkRefused]:
        return lambda code: _refused(self.networks, code, host, port, self.network, self.typed)

    def saying(self, host: str, port: int) -> contextlib.AbstractContextManager[None]:
        return _saying(self.networks, self.network, host, port, self.typed)


class _AsyncBridgeBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, into: Into) -> None:
        self._into = into

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        into, name = self._into, _host(host).strip("[]")
        with into.saying(name, port):
            made = await into.networks.aconnect(into.network, name, port, into.purpose, max(timeout or 0, _CONNECT))
        return _AsyncStream(made.stream, into.say(name, port), made.done)

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise OutboundRefused(str(path), "a Unix socket is not an outbound destination")

    async def sleep(self, seconds: float) -> None:
        await anyio.sleep(seconds)


class _SyncBridgeBackend(httpcore.NetworkBackend):
    def __init__(self, into: Into) -> None:
        self._into = into

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        into, name = self._into, _host(host).strip("[]")
        with into.saying(name, port):
            made = into.networks.connect(into.network, name, port, into.purpose, max(timeout or 0, _CONNECT))
        return _Stream(made.stream, into.say(name, port), made.done)

    def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise OutboundRefused(str(path), "a Unix socket is not an outbound destination")


class _AsyncBridgeTransport(httpx.AsyncHTTPTransport):
    def __init__(self, into: Into, **kwargs: Any) -> None:
        super().__init__(**{**kwargs, "verify": into.context()})
        self._pool = httpcore.AsyncConnectionPool(**_pool_settings(self._pool), network_backend=_AsyncBridgeBackend(into))


class _BridgeTransport(httpx.HTTPTransport):
    def __init__(self, into: Into, **kwargs: Any) -> None:
        super().__init__(**{**kwargs, "verify": into.context()})
        self._pool = httpcore.ConnectionPool(**_pool_settings(self._pool), network_backend=_SyncBridgeBackend(into))


_UNSET = object()


class _Ways:
    """The transports of one client: one for the internet and one for each
    network that it enters, for one tenant and its rules of now. When those
    change, all are made anew, and the old ones are closed with the client."""

    def __init__(self, asked: Asked, internet: Callable[[], Any], bridge: Callable[..., Any], **kwargs: Any) -> None:
        self.asked, self._make, self._bridge, self._kwargs = asked, internet, bridge, kwargs
        self.internet = internet()
        self._key: Any = _UNSET
        self._into: Dict[Tuple[str, bool], Any] = {}
        self._left: List[Any] = []

    def of(self, route: Route) -> Any:
        if route.key != self._key:
            if self._key is not _UNSET:
                self._left += [self.internet, *self._into.values()]
                self.internet, self._into = self._make(), {}
            self._key = route.key
        if route.through is None or route.networks is None:
            return self.internet
        if route.through not in self._into:
            network, typed = route.through
            into = Into(route.networks, network, self.asked, typed)
            self._into[route.through] = self._bridge(into, **self._kwargs)
        return self._into[route.through]

    def all(self) -> List[Any]:
        return [*self._left, *self._into.values(), self.internet]


class AsyncNetworksTransport(httpx.AsyncBaseTransport):
    """Asks where each request leads before anything else, and then takes the
    way there: the direct or proxied one of `outbound`, or a network's."""

    def __init__(self, asked: Asked, outbound: Callable[[], httpx.AsyncBaseTransport], **kwargs: Any) -> None:
        self.ways = _Ways(asked, outbound, _AsyncBridgeTransport, **kwargs)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if tenant_networks.asked_for():
            # The rules may have to be read.
            route = await anyio.to_thread.run_sync(Route.of, self.ways.asked, request)
        else:
            route = Route.of(self.ways.asked, request)
        with route.judge():
            response = await self.ways.of(route).handle_async_request(request)
        _mark_redirect(request, response)
        return response

    async def aclose(self) -> None:
        for transport in self.ways.all():
            await transport.aclose()


class NetworksTransport(httpx.BaseTransport):
    """The synchronous `AsyncNetworksTransport`."""

    def __init__(self, asked: Asked, outbound: Callable[[], httpx.BaseTransport], **kwargs: Any) -> None:
        self.ways = _Ways(asked, outbound, _BridgeTransport, **kwargs)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        route = Route.of(self.ways.asked, request)
        with route.judge():
            response = self.ways.of(route).handle_request(request)
        _mark_redirect(request, response)
        return response

    def close(self) -> None:
        for transport in self.ways.all():
            transport.close()


def outbound_async_client(
    *, purpose: Optional[str] = None, answer_of: Optional[str] = None, beside: Optional[str] = None,
    by_a_stranger: bool = False, **kwargs: Any,
) -> httpx.AsyncClient:
    """An `httpx.AsyncClient` for administrator destinations. Takes what
    `httpx.AsyncClient` takes but `verify`, `transport`, `mounts` and
    `proxy`: the policy judges every request, and BRUTOR_OUTBOUND_PROXY, when
    set, carries the https ones. `purpose` and the other three: what it is for,
    and who named the addresses (`tenant_networks.Asked`). Without a purpose it
    enters no private network."""
    asked = Asked(purpose, answer_of, beside, by_a_stranger)
    transport_args, client_args = _split(kwargs)
    proxy = egress_proxy.configured()

    def outbound() -> httpx.AsyncBaseTransport:
        return AsyncEgressTransport(proxy, **transport_args) if proxy else AsyncPolicyTransport(**transport_args)

    return _reading_once(httpx.AsyncClient(transport=AsyncNetworksTransport(asked, outbound, **transport_args), **client_args))


def outbound_client(
    *, purpose: Optional[str] = None, answer_of: Optional[str] = None, beside: Optional[str] = None,
    by_a_stranger: bool = False, **kwargs: Any,
) -> httpx.Client:
    """The synchronous `outbound_async_client`."""
    asked = Asked(purpose, answer_of, beside, by_a_stranger)
    transport_args, client_args = _split(kwargs)
    proxy = egress_proxy.configured()

    def outbound() -> httpx.BaseTransport:
        return EgressTransport(proxy, **transport_args) if proxy else PolicyTransport(**transport_args)

    return _reading_once(httpx.Client(transport=NetworksTransport(asked, outbound, **transport_args), **client_args))


def is_refusal(error: Optional[BaseException]) -> bool:
    """Whether `error` (or what caused it) is the policy's refusal."""
    while error is not None:
        if isinstance(error, OutboundRefused):
            return True
        error = error.__cause__ or error.__context__
    return False
