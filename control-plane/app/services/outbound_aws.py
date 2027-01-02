# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The AWS SDK clients of administrator destinations: the S3 audit export (an
administrator's endpoint and region), the Bedrock guardrail probe and the
Enterprise ECS driver. Every AWS client of the Control Plane is made by
`aws_client` (`tests/test_tls_clients.py` holds the code to it).

What the builder gives every client:

* **trust**: `verify=trust_bundle()`, the system's roots and
  BRUTOR_EXTRA_CA_FILE's as one file (botocore takes a path, not a context);
* **the outbound policy**, at botocore's `before-send` (after signing, inside
  its retry loop, for every request, every retry and every redirect S3
  answers with): the request's host is judged on every address it resolves
  to, the stricter rule, because botocore resolves the name again when it
  connects (an IP literal is judged directly). A refused host raises
  `AwsDestinationRefused`, a `BotoCoreError` whose cause is the policy's
  `OutboundRefused`, before any connection;
* **the private networks of a tenant** (`tenant_networks`), asked before all of
  this for each request: an address that a rule covers is connected to through its
  network, or refused;
* **the egress proxy** (BRUTOR_OUTBOUND_PROXY): botocore decides a proxy by
  the request's scheme only and, given no `proxies`, reads the environment's
  HTTPS_PROXY / NO_PROXY itself. So the route is decided here, once per client,
  for the client's endpoint (`client.meta.endpoint_url`): an https endpoint
  not in BRUTOR_OUTBOUND_NO_PROXY gets `proxies={"https": <the proxy>}` and
  `proxy_ca_bundle=trust_bundle()`; anything else an explicit empty set, so
  that the environment is never read. A request whose own host would be
  routed otherwise than its client (an S3 bucket addressed by a host of its
  own, `bucket.s3.amazonaws.com`, when only the endpoint is in
  BRUTOR_OUTBOUND_NO_PROXY) is refused rather than mis-routed.

The proxy's credentials are never put in a URL: the proxy URL botocore holds
(`client.meta.config.proxies`, what an error masks or a debug line may show)
names the proxy only, and the client's proxy configuration adds
`Proxy-Authorization` for the CONNECT from the credentials themselves
(botocore's own would send none for an empty password).
"""

from __future__ import annotations

import weakref
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import urlsplit

from app.services import egress_proxy, outbound_policy, tenant_networks, url_reading
from app.services.extra_ca import trust_bundle
from app.services.outbound_http import (
    Into, NetworkRefused, OutboundRefused, Route, is_a_certificates, judge_proxied_host, permitted_addresses,
)
from app.services.tenant_networks import Asked

try:  # botocore is a dependency of the Community package; imported here so the error class exists.
    from botocore.exceptions import BotoCoreError
except ImportError:  # pragma: no cover - the package always ships it
    BotoCoreError = RuntimeError  # type: ignore[misc,assignment]


class AwsDestinationRefused(BotoCoreError):
    """The outbound policy refused an AWS request's host, or its route
    disagrees with its client's. Its cause is the policy's `OutboundRefused`
    where the policy refused it."""

    fmt = "{message}"

    def __init__(self, message: str) -> None:
        super().__init__(message=message)


def _route_proxied(proxy: Optional[egress_proxy.EgressProxy], url: str) -> bool:
    parts = urlsplit(url)
    return proxy is not None and proxy.applies_to(parts.scheme, parts.hostname or "")


class _Client:
    """What one client is for, and where each of its requests leads now."""

    def __init__(self, asked: Asked, endpoint: str) -> None:
        self.asked, self.endpoint = asked, endpoint
        self.key: Any = None
        #: {(host, port): the network}, as the request before the connection was judged.
        self.into: Dict[Tuple[str, int], Into] = {}

    def route(self, url: str) -> Route:
        """Raises `OutboundRefused`."""
        host, _ = _read(url)
        ours, _ = _read(self.endpoint)
        # A bucket's own host is below its endpoint's. Another host was named by the answer of a server.
        by = None if host == ours or host.endswith(f".{ours}") else self.endpoint
        return Route(self.asked, url, by)

    def is_bound(self) -> bool:
        host, port = _read(self.endpoint)
        networks = tenant_networks.of_this_work()
        return networks is not None and networks.covers(host) and not outbound_policy.is_ours(host, port)


def _read(url: str) -> Tuple[str, int]:
    """Host and port, in the one reading that botocore has too, or refused."""
    try:
        found = url_reading.read(url)
    except url_reading.Unreadable:
        raise AwsDestinationRefused("outbound destination refused: not a valid URL") from None
    parts = urlsplit(url)
    if (parts.hostname, parts.port) != (found.host, found.port):
        raise AwsDestinationRefused("outbound destination refused: not a valid URL")
    return found.host, found.effective_port


def _judge(proxied: bool, proxy: Optional[egress_proxy.EgressProxy], mine: _Client, http_session: Any):
    def before_send(request: Any, **_: Any) -> None:
        url = request.url
        host, port = _read(url)
        try:
            route = mine.route(url)
            if route.key != mine.key:
                # Another tenant's, or by other rules: those connections are not used again.
                http_session.close()
                mine.key, mine.into = route.key, {}
            if route.through is not None and route.networks is not None:
                if proxied:
                    raise NetworkRefused("", route.networks.explain(tenant_networks.NOT_FOR_THIS_CALL))
                network, typed = route.through
                mine.into[(host, port)] = Into(route.networks, network, mine.asked, typed)
                return None
        except OutboundRefused as refused:
            raise AwsDestinationRefused(str(refused)) from refused
        mine.into.pop((host, port), None)
        if _route_proxied(proxy, url) != proxied:
            raise AwsDestinationRefused(
                f"outbound destination '{host}' refused: its route ({'through' if not proxied else 'around'} the "
                f"egress proxy, by BRUTOR_OUTBOUND_NO_PROXY) differs from its client's endpoint's; list both hosts, "
                f"or neither, in BRUTOR_OUTBOUND_NO_PROXY"
            )
        try:
            with route.judge():
                judge_proxied_host(host, port)
        except OutboundRefused as refused:
            raise AwsDestinationRefused(str(refused)) from refused
        return None

    return before_send


def _proxy_configuration(proxy: egress_proxy.EgressProxy, settings: dict):
    from botocore.httpsession import ProxyConfiguration

    credentials = proxy.credentials

    class _EgressProxyConfiguration(ProxyConfiguration):
        """botocore's, with `Proxy-Authorization` from the credentials (never
        from a URL), sent for an empty password too."""

        def proxy_headers_for(self, proxy_url: str) -> dict:
            return {"Proxy-Authorization": credentials.authorization()} if credentials else {}

    return _EgressProxyConfiguration(proxies={"https": proxy.url}, proxies_settings=settings)


def _pin(client: Any, mine: _Client) -> None:
    """Connect to the address that was judged: `_judge` looks a host up before
    a request is sent, and botocore would look it up again to connect. A name
    that has moved between the two is refused here, where the connection is
    made. An address of a private network is connected to through it, and believed
    by that network's authorities too. (Through the egress proxy the proxy connects, not this process.)"""
    from botocore.httpsession import NewConnectionError, URLLib3ConnectTimeoutError

    no_connection = (NewConnectionError, URLLib3ConnectTimeoutError)
    http_session = client._endpoint.http_session
    pools = getattr(http_session, "_pool_classes_by_scheme", None)
    if not pools:
        raise RuntimeError("botocore's HTTP session names no connection pools: its connections cannot be judged")

    def pinned(connection: Any) -> Any:
        class _Pinned(connection):  # type: ignore[misc]
            _into: Optional[Into] = None
            _done: Callable[[], None] = staticmethod(lambda: None)

            def connect(self) -> None:
                try:
                    super().connect()
                except BaseException as error:
                    self._done()
                    if self._into is not None and is_a_certificates(error):
                        refused = self._into.say(self.host, self.port)(tenant_networks.TARGET_CERTIFICATE)
                        raise AwsDestinationRefused(str(refused)) from error
                    raise

            def close(self) -> None:
                self._done()
                super().close()

            def _through(self, into: Into) -> Any:
                host = self._dns_host.strip("[]")
                with into.saying(host, self.port):
                    made = into.networks.connect(into.network, host, self.port, into.purpose, 10.0)
                self._done = made.done
                # A client that nobody closes gives its place back all the same.
                weakref.finalize(self, made.done)
                sock = made.stream.get_extra_info("socket")
                sock.settimeout(self.timeout if isinstance(self.timeout, (int, float)) else None)
                return sock

            def _new_conn(self) -> Any:
                self._into = mine.into.get((self._dns_host.strip("[]"), self.port))
                if self._into is not None:
                    self.ssl_context = self._into.context()
                    return self._through(self._into)
                named = self._dns_host
                addresses = permitted_addresses(named, self.port)
                try:
                    for address in addresses[:-1]:
                        self._dns_host = address
                        try:
                            return super()._new_conn()
                        except no_connection:
                            continue  # as any client does: the host's next address
                    self._dns_host = addresses[-1]
                    return super()._new_conn()
                finally:
                    # TLS verifies the name, not the address.
                    self._dns_host = named

        return _Pinned

    http_session._manager.pool_classes_by_scheme = {
        scheme: type(f"Pinned{pool.__name__}", (pool,), {"ConnectionCls": pinned(pool.ConnectionCls)})
        for scheme, pool in pools.items()
    }


def tenant_aws_client(
    service: str, *, aws_access_key_id: Optional[str], aws_secret_access_key: Optional[str],
    purpose: Optional[str] = None, **kwargs: Any,
) -> Any:
    """`aws_client` for a call that a tenant's setting causes. With the
    tenant's own keys or not at all: boto3 without keys looks for the machine's
    identity, and the call would be made as us. `purpose`: what it is for
    (`tenant_networks.PURPOSES`); without one it enters no private network."""
    if not (aws_access_key_id and aws_access_key_id.strip() and aws_secret_access_key and aws_secret_access_key.strip()):
        raise AwsDestinationRefused("an AWS call for a tenant needs the tenant's own access key and secret key")
    return aws_client(service, purpose=purpose, aws_access_key_id=aws_access_key_id, aws_secret_access_key=aws_secret_access_key, **kwargs)


def aws_client(service: str, session: Any = None, purpose: Optional[str] = None, **kwargs: Any) -> Any:
    """`session.client(service, **kwargs)` (a new `boto3.session.Session()`
    without `session`), verified by the installation's trust, under the
    outbound policy and routed by BRUTOR_OUTBOUND_PROXY. Takes what
    `Session.client` takes but `verify` and a `config` with proxies."""
    if "verify" in kwargs:
        raise TypeError("an AWS client takes no `verify`: it verifies against trust_bundle()")
    import boto3
    from botocore.config import Config

    config = kwargs.pop("config", None) or Config()
    if config.proxies is not None or config.proxies_config is not None:
        raise TypeError("an AWS client takes no proxies of its own: BRUTOR_OUTBOUND_PROXY routes it")
    if kwargs.get("endpoint_url"):
        try:
            kwargs["endpoint_url"] = url_reading.one_reading(kwargs["endpoint_url"])
        except url_reading.Unreadable:
            raise AwsDestinationRefused("outbound destination refused: the endpoint is not a valid URL") from None
    proxy = egress_proxy.configured()
    session = session if session is not None else boto3.session.Session()
    # An explicit empty set: botocore reads the environment's proxies where it is given none.
    client = session.client(
        service, verify=trust_bundle(), config=config.merge(Config(proxies={})), **kwargs
    )
    mine = _Client(Asked(purpose), client.meta.endpoint_url)
    # A proxy of the installation's is not the way into a tenant's network.
    proxied = _route_proxied(proxy, client.meta.endpoint_url) and not mine.is_bound()
    if proxied:
        settings = {"proxy_ca_bundle": trust_bundle()}
        client = session.client(
            service, verify=trust_bundle(),
            config=config.merge(Config(proxies={"https": proxy.url}, proxies_config=settings)), **kwargs,
        )
        http_session = client._endpoint.http_session
        if not hasattr(http_session, "_proxy_config"):
            raise RuntimeError("botocore's HTTP session holds no proxy configuration: the egress proxy cannot be set")
        http_session._proxy_config = _proxy_configuration(proxy, settings)
    if not proxied:
        _pin(client, mine)
    client.meta.events.register_first("before-send", _judge(proxied, proxy, mine, client._endpoint.http_session),
                                       unique_id="brutor-outbound-policy")
    return client
