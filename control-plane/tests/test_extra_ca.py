# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Control Plane trusts the installation's CA besides the system's roots.

**What was true.** A rediss:// REDIS_URL, and every administrator-entered
https destination, were verified against the system's root certificates
only. The packages and the chart now run their services (Valkey; the SPIRE
OIDC Discovery Provider) with certificates of a CA they make per
installation, which no system store holds.

**What holds.** `BRUTOR_EXTRA_CA_FILE` names that CA (PEM). Every Redis
client of the Control Plane is made by `app.services.redis_client.from_url`
and every outbound HTTP client by `app.services.outbound_http`: both add it
to the system's roots. The variable is refused with a file that holds no
certificate.

The live tests check every case of `tests/tls_fixture.py`'s `CASES` against
the product's own clients: the installation's CA is trusted, the system's
roots alone do not trust it, an unknown CA is refused, and the extra CA is
added to the system's roots rather than replacing them. The Redis ones run
against the TLS-only Valkey of the run's fixture (`scripts/tls-test-fixture.sh
up`): skipped without it, failed where the run requires it
(`BRUTOR_TEST_TLS=required`). The HTTPS ones serve their own server, with a
CA and a certificate `install_ca` makes for the test, and run in every run.
"""

from __future__ import annotations

import ast
import asyncio
from pathlib import Path

import pytest

from types import SimpleNamespace
from unittest.mock import MagicMock

from app.services import redis_client
from tests import tls_fixture
from tests.tls_fixture import CASES

APP = Path(__file__).resolve().parents[1] / "app"


# What makes a client; the retry, backoff and exception modules make none.
CLIENT_MODULES = {"redis", "redis.asyncio", "redis.client", "redis.asyncio.client"}


def clients_made_outside_the_helper(root: Path) -> list:
    """`<file>:<line>` of each import that makes a client, ordered by file
    and line: the same report whatever order the file system walks in."""
    found = []
    for path in root.rglob("*.py"):
        if path.name == "redis_client.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import) and any(a.name in CLIENT_MODULES for a in node.names):
                found.append((path.relative_to(root.parent).as_posix(), node.lineno))
            if isinstance(node, ast.ImportFrom) and (node.module or "") in CLIENT_MODULES:
                found.append((path.relative_to(root.parent).as_posix(), node.lineno))
    return [f"{file}:{line}" for file, line in sorted(found)]


def test_every_redis_client_is_made_by_the_one_helper():
    """A `redis.asyncio.from_url` anywhere else would ignore the CA."""
    assert clients_made_outside_the_helper(APP) == []


def test_the_guard_notices_a_planted_client(tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    (root / "a.py").write_text("import redis.asyncio as r\n")
    (root / "b.py").write_text("from redis.asyncio import from_url\n")
    (root / "c.py").write_text("from redis.backoff import NoBackoff\n")
    assert clients_made_outside_the_helper(root) == ["app/a.py:1", "app/b.py:1"]


def test_the_guard_reports_in_the_same_order_whatever_order_the_tree_is_walked(tmp_path, monkeypatch):
    """The file system decides the walk's order (Linux and macOS differ):
    the report is ordered by file and line, not by the walk."""
    root = tmp_path / "app"
    (root / "sub").mkdir(parents=True)
    (root / "b.py").write_text("x = 1\nimport redis\n")
    (root / "a.py").write_text("import redis.asyncio as r\n\n\n\n\n\n\n\n\nfrom redis import Redis\n")
    (root / "sub" / "c.py").write_text("from redis.client import Redis\n")
    expected = ["app/a.py:1", "app/a.py:10", "app/b.py:2", "app/sub/c.py:1"]
    walk = Path.rglob
    for order in (sorted, lambda paths: sorted(paths, reverse=True)):
        monkeypatch.setattr(Path, "rglob", lambda self, pattern, order=order: iter(order(walk(self, pattern))))
        assert clients_made_outside_the_helper(root) == expected


@pytest.mark.parametrize("content, word", [
    (b"value-that-must-never-be-printed", "certificate"),
    (None, "readable"),
])
def test_a_file_without_a_certificate_refuses_the_start(monkeypatch, tmp_path, content, word):
    from app.composition import startup
    from app.services.extra_ca import ExtraCaError

    path = tmp_path / "ca.pem"
    if content is not None:
        path.write_bytes(content)
    monkeypatch.setenv("BRUTOR_EXTRA_CA_FILE", str(path))
    with pytest.raises(ExtraCaError) as refused:
        startup._check_extra_ca(SimpleNamespace(logger=MagicMock()))
    assert word in str(refused.value) and "BRUTOR_EXTRA_CA_FILE" in str(refused.value)
    assert "value-that-must" not in str(refused.value)
    assert [step.name for step in startup.STARTUP][0] == "extra_ca"


def test_a_file_with_a_certificate_is_accepted(monkeypatch, tmp_path):
    from app.services.extra_ca import ca_file

    path = tmp_path / "ca.pem"
    path.write_bytes(b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    monkeypatch.setenv("BRUTOR_EXTRA_CA_FILE", str(path))
    assert ca_file() == str(path)


@pytest.mark.parametrize("make", ["async", "rate_limiter"])
def test_every_client_of_a_tls_redis_carries_the_installation_ca(monkeypatch, tmp_path, make):
    # Building a client connects nowhere: the CA is in its connection options.
    path = tmp_path / "ca.pem"
    path.write_bytes(b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    monkeypatch.setenv("BRUTOR_EXTRA_CA_FILE", str(path))
    url = "rediss://valkey.invalid:6379/0"
    if make == "async":
        client = redis_client.from_url(url)
    else:
        from app.middleware.rate_limit import RateLimiter

        client = RateLimiter.from_url(url).redis
    options = client.connection_pool.connection_kwargs
    assert options.get("ssl_ca_certs") == str(path) and options.get("ssl_cert_reqs") == "required"


async def _ping(url: str) -> bool:
    client = redis_client.from_url(url, socket_connect_timeout=5, socket_timeout=5)
    try:
        return bool(await client.ping())
    finally:
        await client.aclose()


@pytest.mark.parametrize("url", ["redis://127.0.0.1:1/0", "unix:///no/such/socket"])
def test_a_redis_without_tls_is_asked_as_without_the_ca(monkeypatch, tmp_path, url):
    """redis-py takes certificates for rediss:// only: with any other URL each
    command failed with a TypeError, and the Control Plane ran on with its
    rate limits per process and its caches never told."""
    from redis.exceptions import ConnectionError as RedisConnectionError

    path = tmp_path / "ca.pem"
    path.write_bytes(b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    monkeypatch.setenv("BRUTOR_EXTRA_CA_FILE", str(path))
    with pytest.raises(RedisConnectionError):
        redis_client.sync_from_url(url).ping()
    with pytest.raises(RedisConnectionError):
        asyncio.run(redis_client.from_url(url).ping())


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_the_redis_client_trusts_the_tls_valkey_by_the_installation_ca_only(monkeypatch, case):
    tls = tls_fixture.fixture()
    monkeypatch.setenv("REDIS_URL", tls.redis_url)
    tls_fixture.apply_case(monkeypatch, case, tls.ca, tls.other_ca)
    import redis.exceptions

    if case.trusted:
        assert asyncio.run(_ping(tls.redis_url)) is True, case.why
    else:
        # Refused at the certificate, not for any other reason.
        with pytest.raises(redis.exceptions.ConnectionError, match="CERTIFICATE_VERIFY_FAILED"):
            asyncio.run(_ping(tls.redis_url))


@pytest.fixture
def https_server(tmp_path):
    """(the installation's CA, another CA, the URL of an HTTPS server whose
    certificate the first signed)."""
    ca, other, cert, key = tls_fixture.https_material(tmp_path)
    with tls_fixture.https_server(cert, key) as url:
        yield ca, other, url


async def _get_async(url: str) -> int:
    from app.services.outbound_http import outbound_async_client

    async with outbound_async_client(timeout=5) as client:
        return (await client.get(url)).status_code


def _get(url: str, make: str) -> int:
    from app.services.outbound_http import outbound_client

    if make == "async":
        return asyncio.run(_get_async(url))
    with outbound_client(timeout=5) as client:
        return client.get(url).status_code


@pytest.mark.parametrize("make", ["sync", "async"])
@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_an_outbound_client_trusts_the_installation_ca_besides_the_system_roots(
    monkeypatch, https_server, case, make
):
    import httpx

    ca, other, url = https_server
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "localhost,127.0.0.1")
    tls_fixture.apply_case(monkeypatch, case, ca, other)
    if case.trusted:
        assert _get(url, make) == 200, case.why
    else:
        with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
            _get(url, make)


def test_the_system_roots_stay_trusted_with_the_extra_ca(monkeypatch, tmp_path):
    """The context loads the system's roots and adds the file's: never the
    file alone."""
    from app.services import install_ca
    from app.services.extra_ca import trust_context

    install_ca.ensure(tmp_path, {"x": ["x"]})
    monkeypatch.setenv("BRUTOR_EXTRA_CA_FILE", str(tmp_path / "trust/ca.crt"))
    context = trust_context()
    import ssl

    default = ssl.create_default_context()
    assert len(context.get_ca_certs()) == len(default.get_ca_certs()) + 1
