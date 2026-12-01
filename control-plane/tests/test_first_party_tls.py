# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Control Plane's clients of the services the operator configured verify
a server against the system's roots and BRUTOR_EXTRA_CA_FILE's, like its
outbound clients (`tests/test_extra_ca.py`).

**What was true.** They were bare httpx clients: certifi's bundle alone. A
Core Gateway, witness, Qdrant or MCP Registry behind TLS with a certificate
of the installation's CA (or of an operator's own CA, which the chart and
the packages add to the same file) was refused.

**What holds.** Every case of `tests/tls_fixture.py`'s `CASES` (the
installation's CA trusted; the system's roots alone do not trust it; an
unknown CA refused; the system's roots read; the extra CA added to them)
against an HTTPS server with a certificate `install_ca` makes for the test:
for the first-party builders, two of their callers (the witness's key
fetch, the evidence client of the core), Qdrant's REST client, the MCP
Registry search (an outbound client) and the AWS SDK builder. `tests/test_tls_clients.py`
holds every other client to the builders.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

from app.services.extra_ca import trust_context
from app.services.first_party_http import first_party_async_client, first_party_client
from tests import tls_fixture
from tests.tls_fixture import CASES

KEY = "ab" * 32


@pytest.fixture
def served(tmp_path, request, monkeypatch):
    """(the installation's CA, another CA, the URL of an HTTPS server whose
    certificate the first signed, answering every request with `body`).
    The server is the installation's Core Gateway and local witness for the
    test: a first-party client sends only to a service's configured origin."""
    body = getattr(request, "param", b"{}")
    ca, other, cert, key = tls_fixture.https_material(tmp_path)
    with tls_fixture.https_server(cert, key, body) as url:
        monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", url.rstrip("/"))
        monkeypatch.setenv("BRUTOR_LOCAL_WITNESS_URL", url.rstrip("/"))
        yield ca, other, url.rstrip("/")


def _expect(case, trusted_value, attempt):
    """`attempt()` returns `trusted_value` where the case trusts the server,
    and is refused at the certificate where it does not."""
    if case.trusted:
        assert attempt() == trusted_value, case.why
    else:
        with pytest.raises(Exception, match="CERTIFICATE_VERIFY_FAILED|certificate verify failed"):
            attempt()


@pytest.mark.parametrize("make", ["sync", "async"])
@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_a_first_party_client_trusts_the_installation_ca_besides_the_system_roots(monkeypatch, served, case, make):
    ca, other, url = served
    tls_fixture.apply_case(monkeypatch, case, ca, other)

    def attempt():
        if make == "sync":
            with first_party_client("core-gateway", timeout=5) as client:
                return client.get(url).status_code

        async def get():
            async with first_party_async_client("core-gateway", timeout=5) as client:
                return (await client.get(url)).status_code

        return asyncio.run(get())

    _expect(case, 200, attempt)


@pytest.mark.parametrize("served", [b'{"pubkey_hex": "' + KEY.encode() + b'"}'], indirect=True, ids=["key"])
@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_the_witness_key_is_fetched_over_tls_by_the_installation_ca(monkeypatch, served, case):
    from app.database.seed_local_witness import fetch_pinned_key

    ca, other, url = served
    tls_fixture.apply_case(monkeypatch, case, ca, other)
    # The fetch answers None for any failure: a refused certificate is the only one here.
    assert fetch_pinned_key(url) == (KEY if case.trusted else None), case.why


@pytest.mark.parametrize("served", [b'{"ok": true}'], indirect=True, ids=["ok"])
@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_the_evidence_client_reaches_a_core_behind_the_installation_ca(monkeypatch, served, case):
    from app.services.evidence import core_client

    ca, other, url = served
    tls_fixture.apply_case(monkeypatch, case, ca, other)
    answer = core_client._call("GET", "/v1/internal/anything")
    if case.trusted:
        assert answer == {"ok": True}, (case.why, answer)
    else:
        assert answer.get("error") == core_client.ERROR_CORE_UNREACHABLE, answer
        assert "CERTIFICATE_VERIFY_FAILED" in str(answer), answer


@pytest.mark.parametrize("served", [b'{"result": {"collections": []}, "status": "ok", "time": 0}'], indirect=True,
                         ids=["collections"])
@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_qdrant_rest_client_verifies_against_the_trust_builder(monkeypatch, served, case):
    qdrant_client = pytest.importorskip("qdrant_client", reason="qdrant-client is an Enterprise dependency")

    ca, other, url = served
    tls_fixture.apply_case(monkeypatch, case, ca, other)

    def attempt():
        # No version check: it runs on a thread of its own, against the same server.
        client = qdrant_client.QdrantClient(url=url, verify=trust_context(), timeout=5, check_compatibility=False)
        try:
            return client.get_collections().collections
        finally:
            client.close()

    _expect(case, [], attempt)


@pytest.mark.parametrize("served", [b'{"servers": [], "metadata": {"count": 0}}'], indirect=True, ids=["servers"])
@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_the_mcp_registry_search_verifies_by_the_trust_builder(monkeypatch, served, case):
    """The Enterprise MCP Registry manager's request (an administrator's
    registry), made by `outbound_async_client`, as every administrator
    destination's: no aiohttp session of its own (`tests/test_tls_clients.py`)."""
    pytest.importorskip("brutor_enterprise", reason="the MCP Registry is an Enterprise feature")
    from types import SimpleNamespace

    from app.core.logging_system import BrutorLogger
    from brutor_enterprise.mcp_registry.services.registry.mcp_registry_manager import MCPRegistryManager

    ca, other, url = served
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "localhost,127.0.0.1")
    tls_fixture.apply_case(monkeypatch, case, ca, other)
    registry = SimpleNamespace(id="reg-1", name="corp", url=url, timeout=5, auth_type="none", auth_token=None)

    def attempt():
        try:
            return asyncio.run(MCPRegistryManager(BrutorLogger("test-tls")).make_request(registry, "servers"))
        except Exception as refused:  # the manager answers an HTTPException naming the failure
            raise AssertionError(getattr(refused, "detail", str(refused))) from refused

    _expect(case, {"servers": [], "metadata": {"count": 0}}, attempt)


@pytest.mark.parametrize("build", [first_party_client, first_party_async_client])
def test_a_first_party_client_takes_no_verify(build):
    for verify in (False, True, "/etc/ssl/cert.pem"):
        with pytest.raises(TypeError, match="takes no `verify`"):
            build("core-gateway", verify=verify)


def test_an_outbound_client_takes_no_verify():
    from app.services.outbound_http import outbound_async_client, outbound_client

    for build in (outbound_client, outbound_async_client):
        with pytest.raises(TypeError, match="takes no `verify`"):
            build(verify=False)


def test_the_builders_default_is_not_httpx_certifi(monkeypatch, tmp_path):
    """Without the extra CA a first-party client verifies against the
    system's roots: the store `ssl.create_default_context()` loads."""
    import ssl

    monkeypatch.delenv("BRUTOR_EXTRA_CA_FILE", raising=False)
    monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", "http://core:8100")
    with first_party_client("core-gateway") as client:
        context = client._transport._pool._ssl_context
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert len(context.get_ca_certs()) == len(ssl.create_default_context().get_ca_certs())
    assert isinstance(client, httpx.Client)


@pytest.mark.parametrize("served", [b"<ListAllMyBucketsResult><Buckets/></ListAllMyBucketsResult>"], indirect=True,
                         ids=["buckets"])
@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_an_aws_sdk_client_verifies_against_the_trust_bundle(monkeypatch, served, case):
    """The audit export's S3 backend, the Bedrock probe and the ECS driver
    make their clients with `outbound_aws.aws_client`, which gives boto3
    `verify=trust_bundle()`: an S3-compatible endpoint under the
    installation's CA is reached, and refused without it."""
    pytest.importorskip("boto3", reason="boto3 is not installed")
    from botocore.config import Config
    from botocore.exceptions import SSLError

    from app.services.outbound_aws import aws_client

    ca, other, url = served
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "127.0.0.1")
    tls_fixture.apply_case(monkeypatch, case, ca, other)
    client = aws_client(
        "s3", endpoint_url=url, region_name="us-east-1",
        aws_access_key_id="test", aws_secret_access_key="test-only",
        config=Config(retries={"max_attempts": 0}, connect_timeout=5, read_timeout=5),
    )
    if case.trusted:
        assert client.list_buckets()["Buckets"] == [], case.why
    else:
        with pytest.raises(SSLError, match="CERTIFICATE_VERIFY_FAILED"):
            client.list_buckets()


def test_the_trust_bundle_holds_the_system_roots_and_the_extra_ca(monkeypatch, tmp_path):
    import ssl

    from app.services import install_ca
    from app.services.extra_ca import trust_bundle

    monkeypatch.delenv("BRUTOR_EXTRA_CA_FILE", raising=False)
    system = open(trust_bundle()).read()
    install_ca.ensure(tmp_path, {})
    monkeypatch.setenv("BRUTOR_EXTRA_CA_FILE", str(tmp_path / "trust/ca.crt"))
    with_extra = open(trust_bundle()).read()
    assert with_extra.startswith(system) and with_extra.count("BEGIN CERTIFICATE") == system.count("BEGIN CERTIFICATE") + 1
    loaded = ssl.create_default_context(cafile=trust_bundle()).get_ca_certs()
    assert any(dict(c["subject"][0]).get("commonName") == "Brutor Agent Control installation CA"
               for c in loaded if c.get("subject"))
