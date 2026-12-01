# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The live TLS tests' fixture: a TLS-only Valkey whose certificate a CA made
for the run signed, the trust each case runs under, and an HTTPS server a
test serves itself.

`scripts/tls-test-fixture.sh up` (at the repository's root) makes the CA
with the product's own `install_ca`, starts the Valkey and writes the
variables read here:

* `BRUTOR_TEST_TLS_REDIS_URL`: the Valkey, `rediss://localhost:<port>/0`;
* `BRUTOR_TEST_TLS_CA`: the installation's CA, which signed its certificate;
* `BRUTOR_TEST_TLS_OTHER_CA`: a CA nobody configured;
* `BRUTOR_TEST_TLS_SERVER_CERT`, `BRUTOR_TEST_TLS_SERVER_KEY`: the server's
  certificate and key.

Without them a test that needs the Valkey is skipped and says so, unless the
run says TLS is there (`BRUTOR_TEST_TLS=required`, the CI): then it fails
(`fixture()`), and so does any other skip for want of the fixture
(`tests/conftest.py`). Every test reads the fixture through this module and
nowhere else (`tests/test_tls_fixture.py`), so none can skip in a run that
promised it.

An HTTPS server needs no Valkey: `https_material(directory)` makes a CA and
a server certificate with `install_ca` on the spot, so the HTTPS tests run in
every run.

Each case of `CASES` sets the trust of the process for the test
(`apply_case`): `BRUTOR_EXTRA_CA_FILE`, and `SSL_CERT_FILE` for the system's
roots, which OpenSSL reads each time a client builds its context.
"""

from __future__ import annotations

import os
import ssl
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterator, Optional, Tuple

import pytest

REQUIRED_ENV = "BRUTOR_TEST_TLS"
NAMES = (
    "BRUTOR_TEST_TLS_REDIS_URL",
    "BRUTOR_TEST_TLS_CA",
    "BRUTOR_TEST_TLS_OTHER_CA",
    "BRUTOR_TEST_TLS_SERVER_CERT",
    "BRUTOR_TEST_TLS_SERVER_KEY",
)
# What a skip for want of the fixture says; conftest fails such a skip where
# the run requires TLS.
SKIP_MARK = "no TLS fixture"


@dataclass(frozen=True)
class Fixture:
    redis_url: str
    ca: Path
    other_ca: Path
    server_cert: Path
    server_key: Path


def required(environ=None) -> bool:
    """True where the run says the fixture is there (`BRUTOR_TEST_TLS=required`).
    Unset or `optional`, a missing fixture is a skip; any other value is an error."""
    environ = os.environ if environ is None else environ
    value = environ.get(REQUIRED_ENV, "").strip()
    if value not in ("", "optional", "required"):
        raise ValueError(f"{REQUIRED_ENV}={value} is neither optional nor required")
    return value == "required"


def fixture_from(environ) -> Tuple[Optional[Fixture], Optional[str]]:
    """(the fixture, None), or (None, why it is not there). Raises
    `ValueError` for a fixture that names a file that does not exist."""
    values = {name: environ.get(name, "").strip() for name in NAMES}
    missing = [name for name, value in values.items() if not value]
    if missing:
        return None, f"{', '.join(missing)} not set"
    found = Fixture(
        redis_url=values["BRUTOR_TEST_TLS_REDIS_URL"],
        ca=Path(values["BRUTOR_TEST_TLS_CA"]),
        other_ca=Path(values["BRUTOR_TEST_TLS_OTHER_CA"]),
        server_cert=Path(values["BRUTOR_TEST_TLS_SERVER_CERT"]),
        server_key=Path(values["BRUTOR_TEST_TLS_SERVER_KEY"]),
    )
    for path in (found.ca, found.other_ca, found.server_cert, found.server_key):
        if not path.is_file():
            raise ValueError(f"the TLS fixture names {path} and there is no such file")
    return found, None


def fixture() -> Fixture:
    """The fixture of this run. Not there: the test is skipped and says so,
    or, where the run requires it, fails."""
    found, why = fixture_from(os.environ)
    if found is not None:
        return found
    reason = (f"{SKIP_MARK} ({why}; scripts/tls-test-fixture.sh up makes one, and "
              f"{REQUIRED_ENV}=required fails instead)")
    if required():
        pytest.fail(f"{REQUIRED_ENV}=required and {why}: start the fixture (scripts/tls-test-fixture.sh up) "
                    "and export what it writes", pytrace=False)
    pytest.skip(reason)


@dataclass(frozen=True)
class Case:
    name: str
    # SSL_CERT_FILE: the process's system roots ("installation" or "other");
    # None: the platform's own.
    system_roots: Optional[str]
    # BRUTOR_EXTRA_CA_FILE; None: unset.
    extra_ca: Optional[str]
    trusted: bool
    why: str


CASES = (
    Case("the_installation_ca_is_trusted", None, "installation", True,
         "BRUTOR_EXTRA_CA_FILE holds the CA that signed the server's certificate"),
    Case("the_system_roots_alone_do_not_trust_it", None, None, False,
         "no system store holds a CA made per installation"),
    Case("an_unknown_ca_is_refused", None, "other", False,
         "BRUTOR_EXTRA_CA_FILE holds a CA that did not sign the server's certificate"),
    Case("the_system_roots_are_used_without_the_extra_ca", "installation", None, True,
         "the system's roots hold the CA here (SSL_CERT_FILE): the client reads the system's roots"),
    Case("the_extra_ca_adds_to_the_system_roots", "installation", "other", True,
         "an extra CA is added to the system's roots: with another one configured, the CA the system "
         "holds still verifies the server"),
)


def apply_case(monkeypatch, case: Case, installation_ca: Path, other_ca: Path) -> None:
    """The process's trust for `case`, undone after the test."""
    files = {"installation": str(installation_ca), "other": str(other_ca)}
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    if case.system_roots is None:
        monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    else:
        monkeypatch.setenv("SSL_CERT_FILE", files[case.system_roots])
    if case.extra_ca is None:
        monkeypatch.delenv("BRUTOR_EXTRA_CA_FILE", raising=False)
    else:
        monkeypatch.setenv("BRUTOR_EXTRA_CA_FILE", files[case.extra_ca])


def https_material(directory: Path) -> Tuple[Path, Path, Path, Path]:
    """(the installation's CA, another CA, a server certificate for localhost
    the first signed, its key), made by the product's `install_ca`."""
    from app.services import install_ca

    install_ca.ensure(directory / "installation", {"https": ["localhost", "127.0.0.1"]})
    install_ca.ensure(directory / "other", {}, name="A CA no installation trusts")
    server = directory / "installation" / "servers" / "https"
    return (directory / "installation" / "trust" / "ca.crt", directory / "other" / "trust" / "ca.crt",
            server / "server.crt", server / "server.key")


class _Ok(BaseHTTPRequestHandler):
    """Answers every GET and POST 200 with the server's `body` (JSON)."""

    def _answer(self) -> None:
        length = int(self.headers.get("content-length") or 0)
        if length:
            self.rfile.read(length)
        body = self.server.body
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _answer  # noqa: N815 — the handler's names
    do_POST = _answer  # noqa: N815

    def log_message(self, *_args) -> None:
        pass


class _TlsServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, context: ssl.SSLContext, body: bytes) -> None:
        super().__init__(("127.0.0.1", 0), _Ok)
        self._context = context
        self.body = body

    def get_request(self):
        raw, address = super().get_request()
        # The handshake on the request's own thread, so a refused one ends
        # that request only.
        return self._context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False), address

    def handle_error(self, request, client_address) -> None:
        pass


@contextmanager
def https_server(cert: Path, key: Path, body: bytes = b"{}") -> Iterator[str]:
    """An HTTPS server on a loopback port that answers every `GET` and
    `POST` 200 with `body`; yields its URL, `https://127.0.0.1:<port>/`, and
    stops after."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server = _TlsServer(context, body)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # The address, not `localhost`: a client that tries ::1 first would reach a port
        # nothing listens on. The certificate names 127.0.0.1 too, so the name is verified.
        yield f"https://127.0.0.1:{server.server_address[1]}/"
    finally:
        server.shutdown()
        server.server_close()
