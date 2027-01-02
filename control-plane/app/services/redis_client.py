# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every Redis client of the Control Plane, asynchronous or not: the client of
REDIS_URL, trusting BRUTOR_EXTRA_CA_FILE's certificate authorities besides
the system's roots.

The packages and the Helm chart run their own Valkey with a certificate of
the CA they make per installation, which no system store holds. redis-py
builds its context from the system's roots and adds `ssl_ca_certs` to them.
It takes these options for a rediss:// URL only: with another one every command
would fail, so a Valkey without TLS is asked without them.
"""

from __future__ import annotations

from typing import Any


def _with_extra_roots(url: str, options: dict) -> dict:
    from app.services.extra_ca import ca_file as extra_ca_file

    ca_file = extra_ca_file() if url.startswith("rediss://") else None
    if ca_file:
        options["ssl_ca_certs"] = ca_file
        options["ssl_cert_reqs"] = "required"
    return options


def from_url(url: str, **options: Any):
    """`redis.asyncio.from_url` with the installation's extra roots."""
    import redis.asyncio as redis_async

    return redis_async.from_url(url, **_with_extra_roots(url, options))


def sync_from_url(url: str, **options: Any):
    """`redis.Redis.from_url` with the installation's extra roots, for code
    that runs on a request's own thread (the rate limiter)."""
    import redis

    return redis.Redis.from_url(url, **_with_extra_roots(url, options))
