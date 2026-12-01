# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Fakes for the SDK's tests: a local HTTP server, JWT builders, an injected clock.

Nothing here talks to a real network service: every endpoint the SDK calls is
a route on the local server, and the clock is a value the test moves.
"""

from __future__ import annotations

import base64
import json
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import pytest

import brutor.auth._auth as auth_module

# The shared cases live with the gateway, which ships beside the SDK in every
# checkout of this repository. A missing file is a failure, never a skip.
FIXTURES = Path(__file__).resolve().parents[4] / "core-gateway" / "tests" / "fixtures"
FIXTURE = FIXTURES / "token_exchange_cases.json"
DPOP_FIXTURE = FIXTURES / "dpop_proof_cases.json"

# Every environment variable the SDK or botocore could read; each test starts
# from none of them.
ENV_NAMES = (
    "SPIFFE_ENDPOINT_SOCKET",
    "BRUTOR_WORKLOAD_TOKEN_FILE",
    "BRUTOR_WORKLOAD_SOURCE",
    "BRUTOR_WORKLOAD_TIMEOUT_SECS",
    "BRUTOR_GATEWAY_URL",
    "BRUTOR_GATEWAY_PUBLIC_URL",
    "BRUTOR_GATEWAY_CA_FILE",
    "BRUTOR_GATEWAY_SPIFFE_ID",
    "BRUTOR_TENANT_ID",
    "BRUTOR_RESOURCE_GROUP",
    "BRUTOR_ENTRA_RESOURCE",
    "BRUTOR_AWS_SERVER_ID",
    "BRUTOR_AWS_STS_FIPS_ENABLED",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "IDENTITY_ENDPOINT",
    "IDENTITY_HEADER",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
)


def load_cases() -> dict[str, Any]:
    if not FIXTURE.is_file():
        pytest.fail(f"the shared token exchange cases are missing: {FIXTURE}")
    data: dict[str, Any] = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return data


def load_dpop_cases() -> dict[str, Any]:
    if not DPOP_FIXTURE.is_file():
        pytest.fail(f"the shared DPoP proof cases are missing: {DPOP_FIXTURE}")
    data: dict[str, Any] = json.loads(DPOP_FIXTURE.read_text(encoding="utf-8"))
    return data


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def make_jwt(claims: dict[str, Any], header: dict[str, Any] | None = None) -> str:
    """A compact JWT with a fake signature: the SDK is a client and never verifies one."""
    head = header if header is not None else {"alg": "ES256", "typ": "JWT", "kid": "k1"}
    return ".".join(
        (
            b64url(json.dumps(head, separators=(",", ":")).encode()),
            b64url(json.dumps(claims, separators=(",", ":")).encode()),
            b64url(b"fake-signature"),
        )
    )


class Clock:
    """The SDK's wall clock, moved by the test."""

    def __init__(self, now: float = 1_795_003_200.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(auth_module, "_now", c)
    return c


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    # botocore must never read the developer's own files.
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-aws-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-aws-credentials"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("NO_PROXY", "*")
    auth_module._reset_shared()


@dataclass
class Recorded:
    method: str
    path: str
    query: dict[str, str]
    headers: Message  # case-insensitive, as HTTP header names are
    body: bytes
    target: str = ""  # the request target as sent, query included

    def form(self) -> list[tuple[str, str]]:
        return parse_qsl(self.body.decode("utf-8"), keep_blank_values=True)


Reply = tuple[int, dict[str, str], bytes]
Route = Callable[[Recorded], Reply]


@dataclass
class FakeServer:
    """One local HTTP server; each test adds the routes it plays."""

    url: str = ""
    routes: dict[tuple[str, str], Route] = field(default_factory=dict)
    requests: list[Recorded] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def route(self, method: str, path: str, reply: Route) -> None:
        self.routes[(method, path)] = reply

    def json(self, method: str, path: str, status: int, body: Any) -> None:
        payload = json.dumps(body).encode()
        self.route(method, path, lambda _r: (status, {"Content-Type": "application/json"}, payload))

    def text(self, method: str, path: str, status: int, body: str) -> None:
        payload = body.encode()
        self.route(method, path, lambda _r: (status, {"Content-Type": "text/plain"}, payload))

    def to(self, path: str) -> list[Recorded]:
        return [r for r in self.requests if r.path == path]


@pytest.fixture
def server() -> Iterator[FakeServer]:
    fake = FakeServer()

    class Handler(BaseHTTPRequestHandler):
        def _serve(self) -> None:
            split = urlsplit(self.path)
            rec = Recorded(
                method=self.command,
                path=split.path,
                query=dict(parse_qsl(split.query, keep_blank_values=True)),
                headers=self.headers,
                body=self._body(),
                target=self.path,
            )
            with fake.lock:
                fake.requests.append(rec)
            reply = fake.routes.get((self.command, split.path))
            status, headers, body = reply(rec) if reply else (404, {}, b"no route")
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> bytes:
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                chunks = []
                while True:
                    size = int(self.rfile.readline().split(b";")[0].strip(), 16)
                    if size == 0:
                        while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                            pass
                        return b"".join(chunks)
                    chunks.append(self.rfile.read(size))
                    self.rfile.readline()
            length = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(length) if length else b""

        do_GET = _serve
        do_POST = _serve
        do_PUT = _serve
        do_PATCH = _serve
        do_DELETE = _serve

        def log_message(self, format: str, *args: Any) -> None:
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    fake.url = f"http://127.0.0.1:{httpd.server_address[1]}"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield fake
    finally:
        httpd.shutdown()
        httpd.server_close()


def exchange_reply(access_token: str, expires_in: int = 900) -> Route:
    body = json.dumps(
        {
            "access_token": access_token,
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": "Bearer",
            "expires_in": expires_in,
        }
    ).encode()
    return lambda _r: (200, {"Content-Type": "application/json", "Cache-Control": "no-store"}, body)
