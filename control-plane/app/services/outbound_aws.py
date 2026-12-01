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

from typing import Any, Optional
from urllib.parse import urlsplit

from app.services import egress_proxy
from app.services.extra_ca import trust_bundle
from app.services.outbound_http import OutboundRefused, judge_proxied_host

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


def _judge(proxied: bool, proxy: Optional[egress_proxy.EgressProxy]):
    def before_send(request: Any, **_: Any) -> None:
        url = request.url
        host = urlsplit(url).hostname or ""
        if _route_proxied(proxy, url) != proxied:
            raise AwsDestinationRefused(
                f"outbound destination '{host}' refused: its route ({'through' if not proxied else 'around'} the "
                f"egress proxy, by BRUTOR_OUTBOUND_NO_PROXY) differs from its client's endpoint's; list both hosts, "
                f"or neither, in BRUTOR_OUTBOUND_NO_PROXY"
            )
        try:
            judge_proxied_host(host)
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


def aws_client(service: str, session: Any = None, **kwargs: Any) -> Any:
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
    proxy = egress_proxy.configured()
    session = session if session is not None else boto3.session.Session()
    # An explicit empty set: botocore reads the environment's proxies where it is given none.
    client = session.client(
        service, verify=trust_bundle(), config=config.merge(Config(proxies={})), **kwargs
    )
    proxied = _route_proxied(proxy, client.meta.endpoint_url)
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
    client.meta.events.register_first("before-send", _judge(proxied, proxy), unique_id="brutor-outbound-policy")
    return client
