# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""mTLS with the SPIRE X.509-SVID: the private files, rotation, server verification, real handshakes.

py-spiffe's X509Source is replaced at its import boundary by a fake the test
drives (a new SVID, a new bundle set); every handshake is real, against a TLS
server on loopback with test-minted certificates.
"""

from __future__ import annotations

import asyncio
import gc
import json
import os
import pickle
import socket
import ssl
import stat
import subprocess
import sys
import textwrap
import types
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pytest
import requests

from brutor.auth import WorkloadAuth, WorkloadTokenError
from certs import CA, Issued
from tls_server import tls_server

from conftest import Clock, make_jwt

AGENT_ID = "spiffe://example.org/agents/screener"
GATEWAY_ID = "spiffe://example.org/brutor/core"
SOCKET = "unix:///run/spire/agent.sock"


class FakeSvid:
    def __init__(self, issued: Issued) -> None:
        self.cert_chain = [issued.cert, *issued.chain]
        self.leaf = issued.cert
        self.private_key = issued.key
        self.spiffe_id = issued.spiffe_id


class FakeBundle:
    def __init__(self, trust_domain: str, cas: list[CA]) -> None:
        self.trust_domain = trust_domain
        self.x509_authorities = {ca.cert for ca in cas}


class FakeBundleSet:
    def __init__(self, bundles: list[FakeBundle]) -> None:
        self.bundles = set(bundles)


class FakeContext:
    def __init__(self, svid: FakeSvid, bundles: list[FakeBundle]) -> None:
        self.default_svid = svid
        self.x509_svids = [svid]
        self.x509_bundle_set = FakeBundleSet(bundles)


class FakeX509Source:
    """py-spiffe's X509Source: the current context, its subscribers, close()."""

    instances: ClassVar[list[FakeX509Source]] = []
    initial: ClassVar[FakeContext | None] = None
    fail: ClassVar[Exception | None] = None

    def __init__(
        self, workload_api_client: Any = None, socket_path: str | None = None, timeout_in_seconds: float | None = None
    ) -> None:
        if FakeX509Source.fail is not None:
            raise FakeX509Source.fail
        assert FakeX509Source.initial is not None
        self.socket_path = socket_path
        self.timeout = timeout_in_seconds
        self.context = FakeX509Source.initial
        self.subscribers: list[Callable[[], None]] = []
        self.closed = False
        FakeX509Source.instances.append(self)

    def get_x509_context(self) -> FakeContext:
        if self.closed:
            raise RuntimeError("source is closed")
        return self.context

    def subscribe_for_updates(self, callback: Callable[[], None]) -> None:
        self.subscribers.append(callback)

    def unsubscribe_for_updates(self, callback: Callable[[], None]) -> None:
        self.subscribers.remove(callback)

    def close(self) -> None:
        self.closed = True

    def update(self, svid: Issued | None = None, bundles: list[FakeBundle] | None = None) -> None:
        current = self.context
        self.context = FakeContext(
            FakeSvid(svid) if svid else current.default_svid,
            bundles if bundles is not None else list(current.x509_bundle_set.bundles),
        )
        for cb in list(self.subscribers):
            cb()


class World:
    """The trust domain's authority, a federated one, and the identities they issue."""

    def __init__(self) -> None:
        self.ca = CA("example.org SPIRE")
        self.federated = CA("partner.example SPIRE")
        self.agent = self.ca.svid(AGENT_ID)
        self.gateway = self.ca.issue(uris=(GATEWAY_ID,), dns=("localhost",), ips=("127.0.0.1",), server=True)

    def bundles(self) -> list[FakeBundle]:
        return [FakeBundle("example.org", [self.ca]), FakeBundle("partner.example", [self.federated])]


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
def fake_source(monkeypatch: pytest.MonkeyPatch, world: World) -> type[FakeX509Source]:
    module = types.ModuleType("spiffe")
    module.X509Source = FakeX509Source  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "spiffe", module)
    FakeX509Source.instances = []
    FakeX509Source.fail = None
    FakeX509Source.initial = FakeContext(FakeSvid(world.agent), world.bundles())
    return FakeX509Source


@pytest.fixture
def auth_factory(fake_source: type[FakeX509Source]) -> Iterator[Callable[..., WorkloadAuth]]:
    made: list[WorkloadAuth] = []

    def make(**kwargs: Any) -> WorkloadAuth:
        kwargs.setdefault("source", "spiffe")
        kwargs.setdefault("spiffe_socket", SOCKET)
        a = WorkloadAuth(mtls=True, **kwargs)
        made.append(a)
        return a

    yield make
    for a in made:
        a.close()


def _get(ctx: ssl.SSLContext, url: str) -> dict[str, Any]:
    with urllib.request.urlopen(url, context=ctx, timeout=5) as resp:
        body: dict[str, Any] = json.loads(resp.read())
        return body


def _source() -> FakeX509Source:
    return FakeX509Source.instances[-1]


# --- the private files -------------------------------------------------------------------------


def test_the_svid_is_written_to_a_private_directory(auth_factory: Callable[..., WorkloadAuth], world: World) -> None:
    auth = auth_factory()
    auth.ssl_context()
    directory = auth._mtls_material_dir()
    assert directory is not None
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    names = sorted(p.name for p in directory.iterdir())
    assert names == ["bundle.pem", "svid.key", "svid.pem"]
    for p in directory.iterdir():
        assert stat.S_IMODE(p.stat().st_mode) == 0o600, p.name
    # The key at rest is encrypted under a key that lives only in memory.
    key_text = (directory / "svid.key").read_text()
    assert "ENCRYPTED PRIVATE KEY" in key_text
    assert world.agent.key_pem().decode() not in key_text
    assert (directory / "svid.pem").read_bytes() == world.agent.chain_pem()
    bundle = (directory / "bundle.pem").read_bytes()
    assert world.ca.pem() in bundle
    assert world.federated.pem() in bundle


def test_close_removes_the_directory_and_stops_the_source(auth_factory: Callable[..., WorkloadAuth]) -> None:
    auth = auth_factory()
    auth.ssl_context()
    directory = auth._mtls_material_dir()
    assert directory is not None
    assert directory.exists()
    auth.close()
    assert not directory.exists()
    assert _source().closed
    assert _source().subscribers == []
    with pytest.raises(WorkloadTokenError, match="closed"):
        auth.ssl_context()
    auth.close()  # twice is harmless


def test_the_directory_goes_with_the_object(auth_factory: Callable[..., WorkloadAuth]) -> None:
    auth = WorkloadAuth(mtls=True, source="spiffe", spiffe_socket=SOCKET)
    auth.ssl_context()
    directory = auth._mtls_material_dir()
    assert directory is not None
    assert directory.exists()
    del auth
    gc.collect()
    assert not directory.exists()


def test_the_directory_is_removed_at_exit(tmp_path: Path) -> None:
    script = tmp_path / "child.py"
    tests = Path(__file__).resolve().parent
    script.write_text(
        textwrap.dedent(
            f"""
            import sys, types
            sys.path.insert(0, {str(tests)!r})
            from test_mtls import FakeX509Source, FakeContext, FakeSvid, World
            w = World()
            m = types.ModuleType("spiffe"); m.X509Source = FakeX509Source; sys.modules["spiffe"] = m
            FakeX509Source.initial = FakeContext(FakeSvid(w.agent), w.bundles())
            from brutor.auth import WorkloadAuth
            auth = WorkloadAuth(mtls=True, source="spiffe", spiffe_socket="unix:///x")
            auth.ssl_context()
            print(auth._mtls_material_dir())
            keep = auth  # never closed: the interpreter's exit removes it
            """
        )
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("COV")}
    out = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, check=True, env=env)  # noqa: S603
    directory = Path(out.stdout.strip())
    assert directory.name.startswith("brutor-mtls-")
    assert not directory.exists()


def test_the_context_requires_tls_1_3_and_verification(auth_factory: Callable[..., WorkloadAuth]) -> None:
    ctx = auth_factory().ssl_context()
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_the_context_cannot_be_weakened(auth_factory: Callable[..., WorkloadAuth]) -> None:
    ctx = auth_factory().ssl_context()
    with pytest.raises(ValueError, match="managed"):
        ctx.verify_mode = ssl.CERT_NONE
    with pytest.raises(ValueError, match="managed"):
        ctx.check_hostname = False
    with pytest.raises(ValueError, match="managed"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    for call in (
        lambda: ctx.load_verify_locations(cadata="x"),
        lambda: ctx.load_cert_chain("a", "b"),
        ctx.load_default_certs,
        ctx.set_default_verify_paths,
    ):
        with pytest.raises(TypeError, match="managed"):
            call()
    # Setting what is already set is accepted (urllib3 does it).
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True


# --- handshakes --------------------------------------------------------------------------------


def test_a_handshake_presents_the_svid_and_verifies_the_server_against_the_bundles(
    auth_factory: Callable[..., WorkloadAuth], world: World
) -> None:
    auth = auth_factory()
    with tls_server(world.gateway, [world.ca]) as srv:
        assert _get(auth.ssl_context(), srv.url + "/v1/x") == {"authorization": None}
        assert srv.client_ids() == [AGENT_ID]


def test_a_server_of_a_federated_trust_domain_is_trusted(
    auth_factory: Callable[..., WorkloadAuth], world: World
) -> None:
    server = world.federated.issue(uris=("spiffe://partner.example/gw",), ips=("127.0.0.1",), server=True)
    with tls_server(server, [world.ca]) as srv:
        _get(auth_factory().ssl_context(), srv.url + "/")


def test_a_server_outside_the_bundles_is_refused(auth_factory: Callable[..., WorkloadAuth], world: World) -> None:
    stranger = CA("stranger").issue(ips=("127.0.0.1",), server=True)
    with tls_server(stranger, [world.ca]) as srv:
        with pytest.raises(urllib.error.URLError) as err:
            _get(auth_factory().ssl_context(), srv.url + "/")
        assert isinstance(err.value.reason, ssl.SSLCertVerificationError)
        assert srv.requests == []


def test_the_hostname_is_checked(auth_factory: Callable[..., WorkloadAuth], world: World) -> None:
    wrong_name = world.ca.issue(uris=(GATEWAY_ID,), dns=("gateway.example.org",), server=True)
    with tls_server(wrong_name, [world.ca]) as srv:
        with pytest.raises(urllib.error.URLError):
            _get(auth_factory().ssl_context(), srv.url + "/")
        assert srv.requests == []


def test_tls_below_1_3_is_refused(auth_factory: Callable[..., WorkloadAuth], world: World) -> None:
    with tls_server(world.gateway, [world.ca], max_version=ssl.TLSVersion.TLSv1_2) as srv:
        with pytest.raises(urllib.error.URLError):
            _get(auth_factory().ssl_context(), srv.url + "/")
        assert srv.requests == []


def test_a_gateway_ca_file_replaces_the_bundles(
    auth_factory: Callable[..., WorkloadAuth], world: World, tmp_path: Path
) -> None:
    other = CA("gateway CA")
    ca_file = tmp_path / "gateway-ca.pem"
    ca_file.write_bytes(other.pem())
    auth = auth_factory(gateway_ca_file=str(ca_file))
    with tls_server(other.issue(ips=("127.0.0.1",), server=True), [world.ca]) as srv:
        _get(auth.ssl_context(), srv.url + "/")
    # The bundles are not trusted for the server when a CA file is set.
    with tls_server(world.gateway, [world.ca]) as srv, pytest.raises(urllib.error.URLError):
        _get(auth.ssl_context(), srv.url + "/")
    directory = auth._mtls_material_dir()
    assert directory is not None
    assert sorted(p.name for p in directory.iterdir()) == ["svid.key", "svid.pem"]


def test_the_ca_file_variable(
    monkeypatch: pytest.MonkeyPatch, auth_factory: Callable[..., WorkloadAuth], world: World, tmp_path: Path
) -> None:
    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(world.ca.pem())
    monkeypatch.setenv("BRUTOR_GATEWAY_CA_FILE", str(ca_file))
    monkeypatch.setenv("BRUTOR_GATEWAY_SPIFFE_ID", GATEWAY_ID)
    auth = auth_factory()
    assert auth.gateway_ca_file == str(ca_file)
    assert auth.gateway_spiffe_id == GATEWAY_ID


def test_an_unreadable_ca_file_is_an_error(auth_factory: Callable[..., WorkloadAuth], tmp_path: Path) -> None:
    auth = auth_factory(gateway_ca_file=str(tmp_path / "missing.pem"))
    with pytest.raises(WorkloadTokenError, match="gateway CA file"):
        auth.ssl_context()


# --- the gateway's SPIFFE ID -------------------------------------------------------------------


def test_the_gateway_spiffe_id_matches(auth_factory: Callable[..., WorkloadAuth], world: World) -> None:
    auth = auth_factory(gateway_spiffe_id=GATEWAY_ID)
    with tls_server(world.gateway, [world.ca]) as srv:
        _get(auth.ssl_context(), srv.url + "/")
        with httpx.Client(verify=auth.ssl_context()) as client:
            assert client.get(srv.url + "/").status_code == 200
        assert len(srv.requests) == 2


def _impostor(world: World) -> Issued:
    # A certificate the same authority issued to another workload, for the same host.
    return world.ca.issue(uris=("spiffe://example.org/agents/impostor",), ips=("127.0.0.1",), server=True)


def test_another_spiffe_id_is_refused_on_a_real_handshake(
    auth_factory: Callable[..., WorkloadAuth], world: World
) -> None:
    auth = auth_factory(gateway_spiffe_id=GATEWAY_ID)
    with tls_server(_impostor(world), [world.ca]) as srv:
        with pytest.raises(urllib.error.URLError) as err:
            _get(auth.ssl_context(), srv.url + "/")
        assert isinstance(err.value.reason, ssl.SSLCertVerificationError)
        assert "spiffe://example.org/agents/impostor" in str(err.value.reason)
        with pytest.raises(httpx.ConnectError), httpx.Client(verify=auth.ssl_context()) as client:
            client.get(srv.url + "/")
        with requests.Session() as session:
            session.mount("https://", auth.requests_adapter())
            with pytest.raises(requests.exceptions.SSLError):
                session.get(srv.url + "/")
        # Nothing was ever sent over a refused connection.
        assert srv.requests == []


def test_another_spiffe_id_is_refused_by_asyncio(auth_factory: Callable[..., WorkloadAuth], world: World) -> None:
    auth = auth_factory(gateway_spiffe_id=GATEWAY_ID)

    async def connect(port: int) -> None:
        _reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=auth.ssl_context())
        writer.close()
        await writer.wait_closed()

    with tls_server(_impostor(world), [world.ca]) as srv:
        with pytest.raises(ssl.SSLCertVerificationError):
            asyncio.run(connect(srv.port))
        assert srv.requests == []
    with tls_server(world.gateway, [world.ca]) as srv:
        asyncio.run(connect(srv.port))
        with httpx.Client(verify=auth.ssl_context()) as client:
            assert client.get(srv.url + "/").status_code == 200


def test_async_httpx_checks_the_spiffe_id(auth_factory: Callable[..., WorkloadAuth], world: World) -> None:
    auth = auth_factory(gateway_spiffe_id=GATEWAY_ID)

    async def get(url: str) -> int:
        async with httpx.AsyncClient(verify=auth.ssl_context()) as client:
            return (await client.get(url)).status_code

    with tls_server(world.gateway, [world.ca]) as srv:
        assert asyncio.run(get(srv.url + "/")) == 200
    with tls_server(_impostor(world), [world.ca]) as srv:
        with pytest.raises(httpx.ConnectError):
            asyncio.run(get(srv.url + "/"))
        assert srv.requests == []


def test_a_second_uri_san_is_refused(auth_factory: Callable[..., WorkloadAuth], world: World) -> None:
    two = world.ca.issue(uris=(GATEWAY_ID, "spiffe://example.org/other"), ips=("127.0.0.1",), server=True)
    with tls_server(two, [world.ca]) as srv:
        with pytest.raises(urllib.error.URLError):
            _get(auth_factory(gateway_spiffe_id=GATEWAY_ID).ssl_context(), srv.url + "/")
        assert srv.requests == []


def test_a_server_without_a_uri_san_is_refused(auth_factory: Callable[..., WorkloadAuth], world: World) -> None:
    plain = world.ca.issue(ips=("127.0.0.1",), server=True)
    with tls_server(plain, [world.ca]) as srv, pytest.raises(urllib.error.URLError):
        _get(auth_factory(gateway_spiffe_id=GATEWAY_ID).ssl_context(), srv.url + "/")


def test_a_deferred_handshake_is_still_checked(auth_factory: Callable[..., WorkloadAuth], world: World) -> None:
    ctx = auth_factory(gateway_spiffe_id=GATEWAY_ID).ssl_context()
    with tls_server(_impostor(world), [world.ca]) as srv:
        raw = socket.create_connection(("127.0.0.1", srv.port))
        with pytest.raises(ssl.SSLCertVerificationError):
            # A caller asking to handshake later gets the check when the handshake happens.
            ctx.wrap_socket(raw, server_hostname="127.0.0.1", do_handshake_on_connect=False).sendall(
                b"GET / HTTP/1.0\r\n\r\n"
            )
        raw.close()
        assert srv.requests == []


@pytest.mark.parametrize("bad", ["https://example.org/x", "spiffe://", "example.org/x", "spiffe://Example.org/x"])
def test_a_malformed_gateway_spiffe_id_is_refused(bad: str, fake_source: type[FakeX509Source]) -> None:
    with pytest.raises(ValueError, match="gateway_spiffe_id"):
        WorkloadAuth(mtls=True, source="spiffe", spiffe_socket=SOCKET, gateway_spiffe_id=bad)


# --- rotation ----------------------------------------------------------------------------------


def test_a_rotated_svid_is_presented_on_the_next_handshake(
    auth_factory: Callable[..., WorkloadAuth], world: World
) -> None:
    auth = auth_factory()
    ctx = auth.ssl_context()
    directory = auth._mtls_material_dir()
    assert directory is not None
    before = (directory / "svid.pem").read_bytes()
    with tls_server(world.gateway, [world.ca]) as srv:
        _get(ctx, srv.url + "/")
        rotated = world.ca.svid(AGENT_ID)
        _source().update(svid=rotated)
        assert (directory / "svid.pem").read_bytes() == rotated.chain_pem() != before
        for p in directory.iterdir():
            assert stat.S_IMODE(p.stat().st_mode) == 0o600
        # The same context object: clients that hold it pick up the new SVID.
        _get(ctx, srv.url + "/")
        assert auth.ssl_context() is ctx
        assert [leaf.serial_number for leaf in srv.client_leaves] == [
            world.agent.cert.serial_number,
            rotated.cert.serial_number,
        ]
    assert not list(directory.glob("*.tmp"))


def test_a_rotated_bundle_is_trusted_and_a_removed_authority_is_not(
    auth_factory: Callable[..., WorkloadAuth], world: World
) -> None:
    auth = auth_factory()
    ctx = auth.ssl_context()
    new_ca = CA("example.org SPIRE, next")
    new_server = new_ca.issue(uris=(GATEWAY_ID,), ips=("127.0.0.1",), server=True)
    with tls_server(new_server, [world.ca]) as srv:
        with pytest.raises(urllib.error.URLError):
            _get(ctx, srv.url + "/")
        _source().update(bundles=[FakeBundle("example.org", [world.ca, new_ca])])
        _get(ctx, srv.url + "/")
    # The old authority leaves the bundle: a server it issued is refused from then on.
    _source().update(bundles=[FakeBundle("example.org", [new_ca])])
    with tls_server(world.gateway, [world.ca]) as srv, pytest.raises(urllib.error.URLError):
        _get(ctx, srv.url + "/")
    directory = auth._mtls_material_dir()
    assert directory is not None
    assert (directory / "bundle.pem").read_bytes() == new_ca.pem()


def test_a_failed_rotation_keeps_the_last_good_material(
    auth_factory: Callable[..., WorkloadAuth], world: World, caplog: pytest.LogCaptureFixture
) -> None:
    auth = auth_factory()
    ctx = auth.ssl_context()
    _source().update(bundles=[])  # an empty bundle set cannot verify anything: refused, logged
    assert "bundle" in caplog.text
    with tls_server(world.gateway, [world.ca]) as srv:
        _get(ctx, srv.url + "/")


def test_requests_adapter_follows_rotation(auth_factory: Callable[..., WorkloadAuth], world: World) -> None:
    auth = auth_factory()
    with tls_server(world.gateway, [world.ca]) as srv, requests.Session() as session:
        session.mount("https://", auth.requests_adapter())
        assert session.get(srv.url + "/").status_code == 200
        rotated = world.ca.svid(AGENT_ID)
        _source().update(svid=rotated)
        session.close()  # a new connection after rotation (pooled ones keep their handshake)
        session.mount("https://", auth.requests_adapter())
        assert session.get(srv.url + "/").status_code == 200
        assert srv.client_leaves[-1].serial_number == rotated.cert.serial_number


# --- what goes on the wire ---------------------------------------------------------------------


def test_mtls_alone_sends_no_authorization(auth_factory: Callable[..., WorkloadAuth], world: World) -> None:
    auth = auth_factory(tenant_id="default")
    assert auth.headers() == {"X-Tenant-ID": "default"}
    assert auth.headers("GET", "https://127.0.0.1/v1/x") == {"X-Tenant-ID": "default"}
    with tls_server(world.gateway, [world.ca]) as srv:
        with httpx.Client(verify=auth.ssl_context(), auth=auth.httpx_auth()) as client:
            assert client.get(srv.url + "/v1/x").json() == {"authorization": None}
        with requests.Session() as session:
            session.mount("https://", auth.requests_adapter())
            session.auth = auth.requests_auth()
            assert session.get(srv.url + "/v1/x").json() == {"authorization": None}


def test_the_exchange_runs_over_mtls(
    auth_factory: Callable[..., WorkloadAuth], world: World, tmp_path: Path, clock: Clock
) -> None:
    f = tmp_path / "token"
    f.write_text(make_jwt({"sub": "w", "exp": int(clock.now) + 600}))
    issued = make_jwt({"sub": "agent-1", "exp": int(clock.now) + 900})
    with tls_server(world.gateway, [world.ca]) as srv:
        srv.handler = lambda _h, _b: (
            200,
            {"Content-Type": "application/json"},
            json.dumps({"access_token": issued, "token_type": "Bearer", "expires_in": 900}).encode(),
        )
        auth = auth_factory(source="file", token_file=str(f), exchange=True, gateway_url=srv.url)
        assert auth.headers() == {"Authorization": f"Bearer {issued}"}
        assert srv.client_ids() == [AGENT_ID]
        assert srv.requests == [("POST", "/v1/auth/token")]


# --- configuration -----------------------------------------------------------------------------


def test_mtls_needs_the_workload_api_socket(fake_source: type[FakeX509Source], tmp_path: Path, clock: Clock) -> None:
    f = tmp_path / "t"
    f.write_text(make_jwt({"exp": int(clock.now) + 60}))
    with pytest.raises(WorkloadTokenError, match="SPIFFE_ENDPOINT_SOCKET"):
        WorkloadAuth(mtls=True, source="file", token_file=str(f))


def test_mtls_options_without_mtls_are_value_errors(tmp_path: Path, clock: Clock) -> None:
    f = tmp_path / "t"
    f.write_text(make_jwt({"exp": int(clock.now) + 60}))
    for kwargs in ({"gateway_ca_file": "/x"}, {"gateway_spiffe_id": GATEWAY_ID}):
        with pytest.raises(ValueError, match="mtls"):
            WorkloadAuth(source="file", token_file=str(f), **kwargs)
    with pytest.raises(ValueError, match="mtls"):
        WorkloadAuth(source="file", token_file=str(f)).ssl_context()
    with pytest.raises(ValueError, match="mtls"):
        WorkloadAuth(source="file", token_file=str(f)).requests_adapter()


def test_mtls_variables_are_read_only_with_mtls(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, clock: Clock) -> None:
    f = tmp_path / "t"
    f.write_text(make_jwt({"exp": int(clock.now) + 60}))
    monkeypatch.setenv("BRUTOR_GATEWAY_CA_FILE", "/x")
    monkeypatch.setenv("BRUTOR_GATEWAY_SPIFFE_ID", GATEWAY_ID)
    auth = WorkloadAuth(source="file", token_file=str(f))
    assert auth.gateway_ca_file is None
    assert auth.gateway_spiffe_id is None


def test_mtls_needs_an_https_gateway(fake_source: type[FakeX509Source]) -> None:
    with pytest.raises(ValueError, match="https"):
        WorkloadAuth(mtls=True, source="spiffe", spiffe_socket=SOCKET, gateway_url="http://core:8100")


def test_mtls_without_py_spiffe_says_how_to_install_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "spiffe", None)
    auth = WorkloadAuth(mtls=True, source="spiffe", spiffe_socket=SOCKET)
    with pytest.raises(WorkloadTokenError, match=r"brutor-agent-auth\[spiffe\]"):
        auth.ssl_context()


def test_a_workload_api_failure_is_an_error(fake_source: type[FakeX509Source]) -> None:
    fake_source.fail = RuntimeError("socket refused: secret-detail")
    auth = WorkloadAuth(mtls=True, source="spiffe", spiffe_socket=SOCKET, timeout=2.0)
    with pytest.raises(WorkloadTokenError, match=r"X\.509-SVID") as err:
        auth.ssl_context()
    assert "secret-detail" not in str(err.value)
    auth.close()


def test_the_source_gets_the_socket_and_the_timeout(auth_factory: Callable[..., WorkloadAuth]) -> None:
    auth_factory(timeout=4.0).ssl_context()
    assert (_source().socket_path, _source().timeout) == (SOCKET, 4.0)


def test_the_context_manager_closes(fake_source: type[FakeX509Source]) -> None:
    with WorkloadAuth(mtls=True, source="spiffe", spiffe_socket=SOCKET) as auth:
        auth.ssl_context()
        directory = auth._mtls_material_dir()
    assert directory is not None
    assert not directory.exists()


def test_repr_names_no_key_or_path(auth_factory: Callable[..., WorkloadAuth], world: World) -> None:
    auth = auth_factory(gateway_spiffe_id=GATEWAY_ID)
    ctx = auth.ssl_context()
    text = repr(auth) + repr(ctx)
    assert world.agent.key_pem().decode() not in text
    assert "svid.key" not in text
    assert "mtls=True" in repr(auth)


def test_a_context_used_after_close_makes_no_connection(
    auth_factory: Callable[..., WorkloadAuth], world: World
) -> None:
    auth = auth_factory()
    ctx = auth.ssl_context()
    auth.close()
    with tls_server(world.gateway, [world.ca]) as srv:
        with pytest.raises(urllib.error.URLError):
            _get(ctx, srv.url + "/")
        assert srv.requests == []
    _source().update(svid=world.ca.svid(AGENT_ID))  # an update after close changes nothing


def test_the_context_is_a_clients(auth_factory: Callable[..., WorkloadAuth]) -> None:
    ctx = auth_factory().ssl_context()
    with socket.socket() as sock, pytest.raises(ValueError, match="client"):
        ctx.wrap_socket(sock, server_side=True)
    with pytest.raises(ValueError, match="client"):
        ctx.wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO(), server_side=True)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    with pytest.raises(TypeError, match="serialised"):
        pickle.dumps(ctx)


def test_no_byte_is_written_before_the_handshake(auth_factory: Callable[..., WorkloadAuth]) -> None:
    ctx = auth_factory(gateway_spiffe_id=GATEWAY_ID).ssl_context()
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(incoming, outgoing, server_hostname="localhost")
    # A write before the handshake drives the handshake first: it waits for the server, sends no data.
    with pytest.raises(ssl.SSLWantReadError):
        obj.write(b"GET / HTTP/1.1\r\n\r\n")
    with pytest.raises(ssl.SSLWantReadError):
        obj.read()
    hello = outgoing.read()
    assert hello[:1] == b"\x16", "only a TLS handshake record (ClientHello)"
    assert b"GET /" not in hello


def test_asyncio_without_a_pinned_spiffe_id(auth_factory: Callable[..., WorkloadAuth], world: World) -> None:
    ctx = auth_factory().ssl_context()

    async def connect(port: int) -> None:
        _reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=ctx)
        writer.close()
        await writer.wait_closed()

    with tls_server(world.gateway, [world.ca]) as srv:
        asyncio.run(connect(srv.port))
        assert srv.client_ids() == [AGENT_ID]


def test_an_unchanged_update_rebuilds_nothing(auth_factory: Callable[..., WorkloadAuth]) -> None:
    auth = auth_factory()
    auth.ssl_context()
    assert auth._mtls is not None
    inner = auth._mtls.inner()
    _source().update()
    assert auth._mtls.inner() is inner


def test_spiffe_ids_of_a_peer_certificate(world: World) -> None:
    from cryptography.hazmat.primitives import serialization

    from brutor.auth import _mtls

    no_san = world.ca.issue(server=True)
    assert _mtls._peer_spiffe_ids(None) == []
    assert _mtls._peer_spiffe_ids(no_san.cert.public_bytes(serialization.Encoding.DER)) == []
    der = world.gateway.cert.public_bytes(serialization.Encoding.DER)
    assert _mtls._peer_spiffe_ids(der) == [GATEWAY_ID]
