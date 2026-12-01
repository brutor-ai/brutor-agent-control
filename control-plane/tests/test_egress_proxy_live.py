# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Administrator destinations through the egress proxy (BRUTOR_OUTBOUND_PROXY),
live: a CONNECT proxy and a destination served by the test on loopback
(`tests/egress_proxy_stub.py`), the destination's certificate the TLS
fixture's (`tests/tls_fixture.py`; `BRUTOR_TEST_TLS=required` fails instead of
skipping), for both httpx builders of `outbound_http`, the AWS SDK builder
(`outbound_aws`) and the Enterprise MCP Registry manager.

**What was true.** Every client of an administrator destination connected
directly (`trust_env=False`, no proxy): a deployment behind a mandatory proxy
reached none of them. The AWS SDK clients (the S3 audit export, the Bedrock
probe, the ECS driver) were not under the outbound policy at all: an
administrator's endpoint at 169.254.169.254 or on loopback was fetched. The
MCP Registry manager's aiohttp session judged a redirect hop only where it
resolved a name: a redirect to an IP literal was followed without a check.

**What holds**, each a test below:

a. an https destination is reached through the proxy, which saw `CONNECT
   localhost:<port>` (by name);
b. TLS runs end to end: under the installation's CA the request succeeds;
   under an unrelated CA it fails at the certificate though the tunnel was
   made; the bytes the proxy relayed start with a TLS record and hold neither
   the path nor a marker header;
c. a private or metadata destination, a name resolving to loopback under a
   policy that does not allow it, and a name of which one address is
   private, are refused by the policy before the proxy is contacted;
d. a BRUTOR_OUTBOUND_NO_PROXY host is connected directly;
e. the credentials are sent as `Proxy-Authorization: Basic ...` and never
   logged (debug level, across a request and a refused tunnel);
f. a redirect to a refused host is refused, and the proxy saw only the first
   CONNECT;
g. an https proxy is verified by the installation's trust;
h. an http destination is connected directly;
i. a 407 is an error naming the proxy and the status, never the credentials.
"""

from __future__ import annotations

import asyncio
import base64
import logging
from types import SimpleNamespace

import httpx
import pytest

from app.services import outbound_policy
from tests import tls_fixture
from tests.egress_proxy_stub import connect_proxy, destination

USER = "proxy-user"
PASSWORD = "s3cret-PASSWORD-marker"
BASIC = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
B64 = BASIC.split(" ", 1)[1]
MAKES = ["sync", "async"]
AMBIENT = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy",
           "no_proxy")


@pytest.fixture
def tls(monkeypatch):
    """The TLS fixture, the installation's CA trusted, and the loopback
    policy the destination needs."""
    found = tls_fixture.fixture()
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    monkeypatch.setenv("BRUTOR_EXTRA_CA_FILE", str(found.ca))
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "localhost,127.0.0.0/8,::1")
    for name in AMBIENT + ("BRUTOR_OUTBOUND_PROXY", "BRUTOR_OUTBOUND_NO_PROXY",
                           "BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE"):
        monkeypatch.delenv(name, raising=False)
    return found


@pytest.fixture
def credentials(tmp_path, monkeypatch):
    path = tmp_path / "proxy-credentials"
    path.write_text(f"{USER}:{PASSWORD}\n")
    monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE", str(path))
    return path


def _material(tls):
    return (tls.server_cert, tls.server_key)


def _use(monkeypatch, proxy) -> None:
    monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY", proxy.url)


def _get(make: str, url: str, **headers):
    """(status, text) of a GET with the outbound builder `make`."""
    from app.services.outbound_http import outbound_async_client, outbound_client

    if make == "sync":
        with outbound_client(timeout=5, follow_redirects=True) as client:
            response = client.get(url, headers=headers)
            return response.status_code, response.text

    async def get():
        async with outbound_async_client(timeout=5, follow_redirects=True) as client:
            response = await client.get(url, headers=headers)
            return response.status_code, response.text

    return asyncio.run(get())


def _resolving(monkeypatch, names):
    """The policy's resolver answers `names` (name -> addresses) itself; any
    other name as before."""
    import ipaddress

    real = outbound_policy.resolve

    def resolve(host):
        if host in names:
            return [ipaddress.ip_address(a) for a in names[host]]
        return real(host)

    monkeypatch.setattr(outbound_policy, "resolve", resolve)


# --- a ---------------------------------------------------------------------------------


@pytest.mark.parametrize("make", MAKES)
def test_a_the_destination_is_reached_through_the_proxy(monkeypatch, tls, make):
    with destination(_material(tls)) as dest, connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        assert _get(make, f"{dest.url}/") == (200, '{"from": "destination"}')
    assert proxy.connects == [f"CONNECT localhost:{dest.port} HTTP/1.1"]
    assert len(dest.requests) == 1


# --- b ---------------------------------------------------------------------------------


@pytest.mark.parametrize("make", MAKES)
def test_b_tls_runs_end_to_end_and_the_proxy_sees_no_plaintext(monkeypatch, tls, make):
    with destination(_material(tls)) as dest, connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        assert _get(make, f"{dest.url}/secret-path-marker", **{"X-Marker": "plaintext-header-marker"})[0] == 200
        relayed = bytes(proxy.client_bytes)
        assert relayed[:2] == b"\x16\x03", relayed[:16]
        assert b"secret-path-marker" not in relayed and b"plaintext-header-marker" not in relayed
        assert dest.requests[0][1] == "/secret-path-marker"

        monkeypatch.setenv("BRUTOR_EXTRA_CA_FILE", str(tls.other_ca))
        with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
            _get(make, f"{dest.url}/again")
    # The tunnel was made both times: the destination's certificate was what failed.
    assert proxy.connects == [f"CONNECT localhost:{dest.port} HTTP/1.1"] * 2
    assert [r[1] for r in dest.requests] == ["/secret-path-marker"]


# --- c ---------------------------------------------------------------------------------


@pytest.mark.parametrize("make", MAKES)
@pytest.mark.parametrize("url, allow", [
    ("https://169.254.169.254/latest/meta-data/", "localhost,127.0.0.0/8,::1"),
    ("https://10.0.0.1/", "localhost,127.0.0.0/8,::1"),
    ("https://[fd00:ec2::254]/", "localhost,127.0.0.0/8,::1"),
    ("https://localhost:9/", None),
    ("https://mixed.test/", None),
    ("https://unresolvable.test/", None),
], ids=["metadata", "rfc1918", "metadata-v6", "name-to-loopback", "one-private-address", "no-address"])
def test_c_a_refused_destination_never_reaches_the_proxy(monkeypatch, tls, make, url, allow):
    from app.services.outbound_http import OutboundRefused

    # mixed.test: a public address and a private one. The direct path would connect to the
    # public one; the proxy picks the address itself, so every address must be permitted.
    _resolving(monkeypatch, {"mixed.test": ["93.184.216.34", "10.0.0.5"], "unresolvable.test": []})
    if allow is None:
        monkeypatch.delenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", raising=False)
    else:
        monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", allow)
    with connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        with pytest.raises(OutboundRefused) as refused:
            _get(make, url)
    assert "refused by policy" in str(refused.value)
    assert proxy.accepted == 0


# --- d ---------------------------------------------------------------------------------


@pytest.mark.parametrize("make", MAKES)
@pytest.mark.parametrize("entry", ["localhost", "LOCALHOST.", "*.localhost"])
def test_d_a_no_proxy_host_is_connected_directly(monkeypatch, tls, make, entry):
    with destination(_material(tls)) as dest, connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        monkeypatch.setenv("BRUTOR_OUTBOUND_NO_PROXY", entry)
        assert _get(make, f"{dest.url}/")[0] == 200
    assert proxy.accepted == 0 and len(dest.requests) == 1


@pytest.mark.parametrize("make", MAKES)
def test_d_an_address_no_proxy_entry_matches_an_ip_literal_only(monkeypatch, tls, make):
    with destination(_material(tls)) as dest, connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        monkeypatch.setenv("BRUTOR_OUTBOUND_NO_PROXY", "127.0.0.0/8")
        assert _get(make, f"https://127.0.0.1:{dest.port}/")[0] == 200
        assert proxy.accepted == 0
        # `localhost` resolves to 127.0.0.1, but names are not resolved for the match.
        assert _get(make, f"{dest.url}/")[0] == 200
    assert proxy.connects == [f"CONNECT localhost:{dest.port} HTTP/1.1"]


# --- e ---------------------------------------------------------------------------------


@pytest.mark.parametrize("make", MAKES)
def test_e_credentials_are_sent_to_the_proxy_and_never_logged(monkeypatch, tls, credentials, make, caplog):
    caplog.set_level(logging.DEBUG)
    for name in ("httpx", "httpcore", "hpack", "app", "brutor"):
        logging.getLogger(name).setLevel(logging.DEBUG)
    with destination(_material(tls)) as dest, connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        assert _get(make, f"{dest.url}/")[0] == 200
    assert proxy.authorizations == [BASIC]
    # The destination never sees the proxy's credentials.
    assert "proxy-authorization" not in dest.requests[0][2]
    with connect_proxy(status=407) as refusing:
        _use(monkeypatch, refusing)
        with pytest.raises(httpx.HTTPError) as refused:
            _get(make, f"{dest.url}/")
    assert refusing.authorizations == [BASIC]
    assert "httpcore" in caplog.text, "debug logging was not captured"
    for secret in (PASSWORD, B64):
        assert secret not in caplog.text
        assert secret not in str(refused.value) and secret not in repr(refused.value)


def test_e_the_configuration_never_shows_the_credentials(monkeypatch, tls, credentials):
    from app.services import egress_proxy

    monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY", "http://proxy.corp.example:3128")
    proxy = egress_proxy.configured()
    for shown in (repr(proxy), str(proxy), repr(proxy.credentials), str(proxy.credentials), proxy.url):
        assert PASSWORD not in shown and USER not in shown and B64 not in shown
    assert proxy.credentials.authorization() == BASIC


# --- f ---------------------------------------------------------------------------------


@pytest.mark.parametrize("make", MAKES)
@pytest.mark.parametrize("location", ["https://169.254.169.254/latest/meta-data/", "https://private.test/x"])
def test_f_a_redirect_to_a_refused_host_is_refused(monkeypatch, tls, make, location):
    from app.services.outbound_http import OutboundRefused

    _resolving(monkeypatch, {"private.test": ["10.0.0.5"]})
    with destination(_material(tls), {"/hop": (302, {"location": location}, b"")}) as dest, \
            connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        with pytest.raises(OutboundRefused):
            _get(make, f"{dest.url}/hop")
    assert proxy.connects == [f"CONNECT localhost:{dest.port} HTTP/1.1"]
    assert proxy.accepted == 1


@pytest.mark.parametrize("make", MAKES)
def test_f_a_redirect_to_an_allowed_host_goes_through_the_proxy_again(monkeypatch, tls, make):
    with destination(_material(tls)) as target, connect_proxy() as proxy:
        with destination(_material(tls), {"/hop": (302, {"location": f"{target.url}/landed"}, b"")}) as first:
            _use(monkeypatch, proxy)
            assert _get(make, f"{first.url}/hop")[0] == 200
    assert proxy.connects == [f"CONNECT localhost:{first.port} HTTP/1.1", f"CONNECT localhost:{target.port} HTTP/1.1"]
    assert [r[1] for r in target.requests] == ["/landed"]


# --- g ---------------------------------------------------------------------------------


@pytest.mark.parametrize("make", MAKES)
def test_g_an_https_proxy_is_verified_by_the_installation_trust(monkeypatch, tls, credentials, make):
    with destination(_material(tls)) as dest, connect_proxy(tls=_material(tls)) as proxy:
        _use(monkeypatch, proxy)
        assert proxy.url.startswith("https://")
        assert _get(make, f"{dest.url}/") == (200, '{"from": "destination"}')
        assert proxy.connects == [f"CONNECT localhost:{dest.port} HTTP/1.1"]
        assert proxy.authorizations == [BASIC]

        monkeypatch.setenv("BRUTOR_EXTRA_CA_FILE", str(tls.other_ca))
        with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
            _get(make, f"{dest.url}/")
    # Refused at the proxy's certificate: no CONNECT was sent on that connection.
    assert proxy.accepted == 2 and len(proxy.connects) == 1 and proxy.handshake_failures == 1


# --- h ---------------------------------------------------------------------------------


@pytest.mark.parametrize("make", MAKES)
def test_h_an_http_destination_is_connected_directly(monkeypatch, tls, make):
    from app.services.outbound_http import OutboundRefused

    with destination(None) as dest, connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        assert _get(make, f"{dest.url}/") == (200, '{"from": "destination"}')
        # Directly, under the policy as without a proxy.
        monkeypatch.delenv("BRUTOR_OUTBOUND_ALLOW_HOSTS")
        with pytest.raises(OutboundRefused):
            _get(make, f"{dest.url}/")
    assert proxy.accepted == 0


# --- i ---------------------------------------------------------------------------------


@pytest.mark.parametrize("make", MAKES)
@pytest.mark.parametrize("status", [407, 403])
def test_i_a_refused_tunnel_names_the_proxy_and_the_status(monkeypatch, tls, credentials, make, status):
    with destination(_material(tls)) as dest, connect_proxy(status=status) as proxy:
        _use(monkeypatch, proxy)
        with pytest.raises(httpx.ProxyError) as refused:
            _get(make, f"{dest.url}/")
    message = str(refused.value)
    assert f"localhost:{proxy.port}" in message and str(status) in message, message
    for secret in (USER, PASSWORD, B64):
        assert secret not in message
    assert dest.requests == []


# --- the AWS SDK -----------------------------------------------------------------------

BUCKETS = b"<ListAllMyBucketsResult><Buckets/></ListAllMyBucketsResult>"


def _s3(endpoint: str, **config):
    from botocore.config import Config

    from app.services.outbound_aws import aws_client

    return aws_client(
        "s3", endpoint_url=endpoint, region_name="us-east-1",
        aws_access_key_id="AKIDEXAMPLE", aws_secret_access_key="aws-secret-marker",
        config=Config(retries={"max_attempts": 0}, connect_timeout=5, read_timeout=5, **config),
    )


def _s3_routes():
    return {"/": (200, {"content-type": "application/xml"}, BUCKETS)}


def test_aws_an_admin_endpoint_on_a_private_address_is_refused_without_a_proxy(monkeypatch, tls):
    """The S3 audit export's endpoint is an administrator's: on loopback
    (not allowed here) or at the metadata address, it is refused before any
    connection. The endpoints are https: an http one is refused earlier, by
    the plain-http rule of the audit export, and the outbound policy would
    not be reached."""
    from app.services.audit_export import backends

    monkeypatch.delenv("BRUTOR_OUTBOUND_ALLOW_HOSTS")
    with destination(_material(tls), _s3_routes()) as dest:
        for endpoint in (f"https://127.0.0.1:{dest.port}", "https://169.254.169.254", f"https://localhost:{dest.port}"):
            ok, error = backends.send_s3(b"x", "k", bucket="audit", region="us-east-1", access_key_id="AKIDEXAMPLE",
                                         secret_access_key="aws-secret-marker", endpoint_url=endpoint)
            assert ok is False and "refused by" in (error or ""), (endpoint, error)
            assert "aws-secret-marker" not in error
        assert dest.requests == []


def test_aws_a_through_the_proxy(monkeypatch, tls):
    with destination(_material(tls), _s3_routes()) as dest, connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        assert _s3(dest.url).list_buckets()["Buckets"] == []
    assert proxy.connects == [f"CONNECT localhost:{dest.port} HTTP/1.1"]
    assert len(dest.requests) == 1


def test_aws_the_audit_export_goes_through_the_proxy(monkeypatch, tls):
    from app.services.audit_export import backends

    with destination(_material(tls), {"/audit/k": (200, {}, b"")}) as dest, connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        # An IP-literal endpoint: path-style addressing, so the request's host is the endpoint's.
        ok, error = backends.send_s3(b"payload", "k", bucket="audit", region="us-east-1",
                                     access_key_id="AKIDEXAMPLE", secret_access_key="aws-secret-marker",
                                     endpoint_url=f"https://127.0.0.1:{dest.port}")
        assert (ok, error) == (True, None)
    assert proxy.connects == [f"CONNECT 127.0.0.1:{dest.port} HTTP/1.1"]
    assert [r[:2] for r in dest.requests] == [("PUT", "/audit/k")]


@pytest.mark.parametrize("endpoint", ["https://169.254.169.254", "https://10.0.0.1", "https://localhost:9"])
def test_aws_c_a_refused_endpoint_never_reaches_the_proxy(monkeypatch, tls, endpoint):
    from app.services.outbound_aws import AwsDestinationRefused
    from app.services.outbound_http import find_refusal

    if "localhost" in endpoint:
        monkeypatch.delenv("BRUTOR_OUTBOUND_ALLOW_HOSTS")
    with connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        with pytest.raises(AwsDestinationRefused) as refused:
            _s3(endpoint).list_buckets()
    assert find_refusal(refused.value) is not None
    assert proxy.accepted == 0


def test_aws_d_a_no_proxy_endpoint_is_connected_directly(monkeypatch, tls):
    with destination(_material(tls), _s3_routes()) as dest, connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        monkeypatch.setenv("BRUTOR_OUTBOUND_NO_PROXY", "localhost")
        assert _s3(dest.url).list_buckets()["Buckets"] == []
    assert proxy.accepted == 0 and len(dest.requests) == 1


def test_aws_d_an_http_endpoint_is_connected_directly(monkeypatch, tls):
    with destination(None, _s3_routes()) as dest, connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        assert _s3(dest.url).list_buckets()["Buckets"] == []
    assert proxy.accepted == 0 and len(dest.requests) == 1


def test_aws_e_credentials_are_sent_and_never_logged(monkeypatch, tls, credentials, caplog):
    caplog.set_level(logging.DEBUG)
    for name in ("botocore", "boto3", "urllib3", "app"):
        logging.getLogger(name).setLevel(logging.DEBUG)
    with destination(_material(tls), _s3_routes()) as dest, connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        client = _s3(dest.url)
        assert client.list_buckets()["Buckets"] == []
    assert proxy.authorizations == [BASIC]
    assert "proxy-authorization" not in dest.requests[0][2]
    from botocore.exceptions import BotoCoreError

    with connect_proxy(status=407) as refusing:
        _use(monkeypatch, refusing)
        with pytest.raises(BotoCoreError) as refused:
            _s3(dest.url).list_buckets()
    assert refusing.authorizations == [BASIC]
    assert "botocore" in caplog.text, "debug logging was not captured"
    for secret in (PASSWORD, B64):
        assert secret not in caplog.text
        assert secret not in str(refused.value)
        assert secret not in repr(client.meta.config.proxies)


def test_aws_e_an_https_proxy_is_verified_and_an_empty_password_is_sent(monkeypatch, tls, tmp_path):
    path = tmp_path / "creds"
    path.write_text(f"{USER}:\r\n")
    monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE", str(path))
    from botocore.exceptions import BotoCoreError

    with destination(_material(tls), _s3_routes()) as dest, connect_proxy(tls=_material(tls)) as proxy:
        _use(monkeypatch, proxy)
        assert _s3(dest.url).list_buckets()["Buckets"] == []
        assert proxy.authorizations == ["Basic " + base64.b64encode(f"{USER}:".encode()).decode()]
        monkeypatch.setenv("BRUTOR_EXTRA_CA_FILE", str(tls.other_ca))
        with pytest.raises(BotoCoreError, match="proxy") as refused:
            _s3(dest.url).list_buckets()
    # Refused at the proxy's certificate.
    assert "CERTIFICATE_VERIFY_FAILED" in str(refused.value.kwargs.get("error"))
    assert len(proxy.connects) == 1 and proxy.handshake_failures == 1


def test_aws_f_a_request_whose_host_disagrees_with_the_clients_route_is_refused(monkeypatch, tls):
    """S3 addresses a bucket by a host of its own (`audit.localhost`): the
    client's route was decided for `localhost` (in BRUTOR_OUTBOUND_NO_PROXY,
    direct), the bucket's host is not in it. Refused, never mis-routed."""
    from app.services.outbound_aws import AwsDestinationRefused

    with destination(_material(tls), _s3_routes()) as dest, connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        monkeypatch.setenv("BRUTOR_OUTBOUND_NO_PROXY", "localhost")
        client = _s3(dest.url, s3={"addressing_style": "virtual"})
        with pytest.raises(AwsDestinationRefused, match="audit.localhost"):
            client.put_object(Bucket="audit", Key="k", Body=b"x")
    assert proxy.accepted == 0 and dest.requests == []


# --- the MCP Registry manager (Enterprise) ---------------------------------------------


def _enterprise_package():
    from tests import siblings

    try:
        import brutor_enterprise  # noqa: F401
    except ImportError:
        siblings.absent("the Enterprise package (brutor_enterprise) is not installed")


def _registry(url: str):
    return SimpleNamespace(id="reg-1", name="corp", url=url, timeout=5, auth_type="none", auth_token=None,
                           registry_type="official")


def _manager():
    from app.core.logging_system import BrutorLogger
    from brutor_enterprise.mcp_registry.services.registry.mcp_registry_manager import MCPRegistryManager

    return MCPRegistryManager(BrutorLogger("test-egress-proxy"))


def test_the_mcp_registry_manager_requests_through_the_proxy(monkeypatch, tls):
    _enterprise_package()
    answer = b'{"servers": [], "metadata": {"count": 0}}'
    with destination(_material(tls), {"/v0/servers": (200, {}, answer)}) as dest, connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        result = asyncio.run(_manager().make_request(_registry(dest.url), "servers", {"limit": 1}))
    assert result == {"servers": [], "metadata": {"count": 0}}
    assert proxy.connects == [f"CONNECT localhost:{dest.port} HTTP/1.1"]
    assert dest.requests[0][1] == "/v0/servers?limit=1"


def test_the_mcp_registry_manager_judges_a_redirect_to_an_ip_literal(monkeypatch, tls):
    """No proxy: the registry (allowed by name) redirects to 127.0.0.1,
    which the policy does not allow. aiohttp resolved names only, so the
    hop was followed unjudged."""
    _enterprise_package()
    from fastapi import HTTPException

    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "localhost")
    with destination(None) as target:
        hop = {"/v0/servers": (302, {"location": f"http://127.0.0.1:{target.port}/v0/servers"}, b"")}
        with destination(None, hop) as registry:
            with pytest.raises(HTTPException) as refused:
                asyncio.run(_manager().make_request(_registry(registry.url), "servers"))
    assert refused.value.status_code == 400, refused.value.detail
    assert "BRUTOR_OUTBOUND_ALLOW_HOSTS" in refused.value.detail
    assert target.requests == []


@pytest.mark.parametrize("status, expected", [(404, 404), (500, 500)])
def test_the_mcp_registry_manager_maps_an_answer_as_before(monkeypatch, tls, status, expected):
    _enterprise_package()
    from fastapi import HTTPException

    with destination(_material(tls), {"/v0/servers": (status, {}, b'{"error": "x"}')}) as dest:
        with pytest.raises(HTTPException) as refused:
            asyncio.run(_manager().make_request(_registry(dest.url), "servers"))
    assert refused.value.status_code == expected
    if status == 404:
        assert refused.value.detail == "Resource not found in registry"
    else:
        assert refused.value.detail == 'Registry error: {"error": "x"}'


def test_the_mcp_registry_manager_maps_a_connection_failure_to_503(monkeypatch, tls):
    _enterprise_package()
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as refused:
        asyncio.run(_manager().make_request(_registry("https://localhost:9"), "servers"))
    assert refused.value.status_code == 503
    assert refused.value.detail.startswith("Unable to connect to registry corp: ")


# --- the installation's own services never use a proxy ------------------------------------


@pytest.mark.parametrize("make", MAKES)
@pytest.mark.parametrize("ambient", ["HTTP_PROXY", "http_proxy", "ALL_PROXY"])
def test_a_first_party_client_ignores_the_environment_proxy(monkeypatch, tls, make, ambient):
    """The Core Gateway's internal address is the installation's: its client
    connects directly whatever the environment's proxy variables say (and
    BRUTOR_OUTBOUND_PROXY is for administrator destinations only)."""
    from app.services.first_party_http import first_party_async_client, first_party_client

    with destination(None) as dest, connect_proxy() as proxy, connect_proxy() as ours:
        monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", dest.url)
        monkeypatch.setenv(ambient, proxy.url)
        monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY", ours.url)
        if make == "sync":
            with first_party_client("core-gateway", timeout=5) as client:
                status = client.get(f"{dest.url}/v1/health").status_code
        else:
            async def get():
                async with first_party_async_client("core-gateway", timeout=5) as client:
                    return (await client.get(f"{dest.url}/v1/health")).status_code

            status = asyncio.run(get())
    assert status == 200
    assert proxy.accepted == 0 and ours.accepted == 0
    assert [r[1] for r in dest.requests] == ["/v1/health"]


@pytest.mark.parametrize("kwarg", ["proxy", "mounts", "transport", "trust_env"])
def test_a_first_party_client_takes_no_routing_of_its_own(monkeypatch, kwarg):
    from app.services.first_party_http import first_party_async_client, first_party_client

    monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", "http://core:8100")
    for build in (first_party_client, first_party_async_client):
        with pytest.raises(TypeError, match=kwarg):
            value = {"trust_env": True, "transport": httpx.HTTPTransport()}.get(kwarg)
            build("core-gateway", **{kwarg: value})


# --- the AWS SDK's callers --------------------------------------------------------------------


def _aws_resolves_publicly(monkeypatch):
    _resolving(monkeypatch, {"bedrock.eu-west-1.amazonaws.com": ["52.94.0.1"]})


def test_the_bedrock_probe_goes_through_the_proxy(monkeypatch, tls, credentials):
    """AWS's own endpoint (`bedrock.<region>.amazonaws.com`), through the
    proxy, by name; the proxy refuses the tunnel here (the suite reaches no
    network), which the probe reports without the credentials."""
    from app.services.guardrails import provider_probe

    _aws_resolves_publicly(monkeypatch)

    async def inline(function, *args, **kwargs):
        # On the test's own thread: the suite's network wall lets this test's code reach the
        # proxy it serves (tests/hermetic.py), and only code on its stack.
        return function(*args, **kwargs)

    monkeypatch.setattr(provider_probe.asyncio, "to_thread", inline)
    config = {"guardrail_id": "gr-1", "region": "eu-west-1", "aws_access_key_id": "AKIDEXAMPLE",
              "aws_secret_access_key": "aws-secret-marker"}
    with connect_proxy(status=407) as proxy:
        _use(monkeypatch, proxy)
        result = asyncio.run(provider_probe.probe_provider("bedrock", None, None, config))
    assert proxy.connects == ["CONNECT bedrock.eu-west-1.amazonaws.com:443 HTTP/1.1"]
    assert proxy.authorizations == [BASIC]
    assert result.status != "healthy" and "proxy" in (result.error or ""), result.error
    for secret in (PASSWORD, B64, "aws-secret-marker"):
        assert secret not in (result.error or "")


def test_the_ecs_driver_refuses_a_private_endpoint(monkeypatch, tls):
    _enterprise_package()
    import boto3

    from app.services.outbound_aws import AwsDestinationRefused
    from brutor_enterprise.deployment.services.mcp_deploy.ecs import aws

    session = boto3.session.Session(aws_access_key_id="AKIDEXAMPLE", aws_secret_access_key="aws-secret-marker",
                                    region_name="eu-west-1")
    clients = aws.AwsClients(region="eu-west-1", endpoint_urls={"ecs": "https://169.254.169.254"},
                             session_factory=lambda: session)
    with connect_proxy() as proxy:
        _use(monkeypatch, proxy)
        with pytest.raises(AwsDestinationRefused, match="never allowed"):
            clients.call("ecs", "DescribeClusters", clusters=["c"])
    assert proxy.accepted == 0
