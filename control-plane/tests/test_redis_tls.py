# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`REDIS_URL` accepts `rediss://` (the registry says so), and the Control
Plane's two Redis clients honour it: the cache-invalidation publisher and
the System console's Redis probe both build their client with
`redis.asyncio.from_url`, which gives a `rediss://` URL a TLS connection
that verifies the server's certificate and host name, and a `redis://` URL
a plain one. The Core Gateway must use the same Redis, so the two agree on
the scheme.

Held on the clients the two build; nothing connects.
"""

import ssl

import redis.asyncio as redis_async
from redis.asyncio.connection import Connection, SSLConnection

from app.services import cache_invalidation as ci
from app.services.system_ops import overview


def _verifies(pool) -> bool:
    kwargs = pool.connection_kwargs
    return kwargs.get("ssl_cert_reqs", "required") in ("required", ssl.CERT_REQUIRED) and kwargs.get(
        "ssl_check_hostname", True
    )


async def test_the_publisher_uses_tls_for_rediss_and_verifies_the_certificate():
    client = ci.create_invalidation_publisher("rediss://cache.example:6380/0")
    try:
        assert client.connection_pool.connection_class is SSLConnection
        assert _verifies(client.connection_pool)
    finally:
        await client.aclose()


async def test_the_publisher_stays_plain_for_redis():
    client = ci.create_invalidation_publisher("redis://cache.example:6379/0")
    try:
        assert client.connection_pool.connection_class is Connection
    finally:
        await client.aclose()


async def test_the_system_consoles_probe_uses_tls_for_rediss(monkeypatch):
    built = []
    real_from_url = redis_async.from_url

    def from_url(url, **kwargs):
        client = real_from_url(url, **kwargs)

        async def ping():
            raise ConnectionError("not connected in this test")

        client.ping = ping
        built.append(client)
        return client

    monkeypatch.setattr(redis_async, "from_url", from_url)
    monkeypatch.setenv("REDIS_URL", "rediss://cache.example:6380/0")
    card = await overview._probe_redis()
    assert card is not None and card["status"] != "healthy"
    [client] = built
    assert client.connection_pool.connection_class is SSLConnection
    assert _verifies(client.connection_pool)
