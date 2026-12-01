# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What the egress-proxy tests talk to: a forward proxy that speaks CONNECT
and a destination server, both on loopback, both started and stopped by the
test.

`ConnectProxy` records every connection it accepts, the request line and
the `Proxy-Authorization` header of every request, and the bytes it relayed
from the client to the destination (what a proxy could read). It answers
CONNECT with 200 and relays bytes both ways, or answers every request with
another status (`status=407`). With `tls=(cert, key)` it serves TLS itself,
as an `https://` proxy.

`Destination` is an HTTP(S) server whose paths answer what the test says
(`routes`: path -> (status, headers, body)); any other path answers 200 with
`{"from": "destination"}`. It records each request's path and headers.

A CONNECT to `localhost` is relayed to 127.0.0.1, where the destination
listens.
"""

from __future__ import annotations

import select
import socket
import ssl
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

DEFAULT_BODY = b'{"from": "destination"}'
_REASONS = {200: "Connection established", 403: "Forbidden", 407: "Proxy Authentication Required",
            502: "Bad Gateway"}
_LOCAL_NAMES = ("localhost", "localhost.")


class ConnectProxy:
    def __init__(self, tls: Optional[Tuple[Path, Path]] = None, status: int = 200) -> None:
        self.status = status
        self.accepted = 0
        self.request_lines: List[str] = []
        self.authorizations: List[Optional[str]] = []
        self.client_bytes = bytearray()
        self.handshake_failures = 0
        self._context: Optional[ssl.SSLContext] = None
        if tls is not None:
            self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self._context.load_cert_chain(str(tls[0]), str(tls[1]))
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(32)
        self.port = self._listener.getsockname()[1]
        self._stopped = threading.Event()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    @property
    def scheme(self) -> str:
        return "https" if self._context is not None else "http"

    @property
    def url(self) -> str:
        return f"{self.scheme}://localhost:{self.port}"

    @property
    def connects(self) -> List[str]:
        """The CONNECT request lines received, in order."""
        return [line for line in self.request_lines if line.startswith("CONNECT ")]

    def start(self) -> "ConnectProxy":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stopped.set()
        try:
            self._listener.close()
        except OSError:
            pass

    def _serve(self) -> None:
        while not self._stopped.is_set():
            try:
                client, _ = self._listener.accept()
            except OSError:
                return
            with self._lock:
                self.accepted += 1
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client: socket.socket) -> None:
        client.settimeout(10)
        try:
            if self._context is not None:
                try:
                    client = self._context.wrap_socket(client, server_side=True)
                except (ssl.SSLError, OSError):
                    with self._lock:
                        self.handshake_failures += 1
                    return
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = client.recv(4096)
                if not chunk:
                    return
                head += chunk
                if len(head) > 65536:
                    return
            text = head.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            lines = text.split("\r\n")
            headers = {}
            for line in lines[1:]:
                name, _, value = line.partition(":")
                headers[name.strip().lower()] = value.strip()
            with self._lock:
                self.request_lines.append(lines[0])
                self.authorizations.append(headers.get("proxy-authorization"))
            method, _, rest = lines[0].partition(" ")
            if self.status != 200 or method != "CONNECT":
                status = self.status if self.status != 200 else 405
                client.sendall(
                    f"HTTP/1.1 {status} {_REASONS.get(status, 'Refused')}\r\n"
                    'Proxy-Authenticate: Basic realm="stub"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
                    .encode("ascii")
                )
                return
            target = rest.split(" ", 1)[0]
            host, _, port = target.rpartition(":")
            host = host.strip("[]")
            upstream = socket.create_connection(("127.0.0.1" if host in _LOCAL_NAMES else host, int(port)), timeout=10)
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            self._relay(client, upstream)
        except OSError:
            return
        finally:
            try:
                client.close()
            except OSError:
                pass

    def _relay(self, client: socket.socket, upstream: socket.socket) -> None:
        try:
            while not self._stopped.is_set():
                ready = []
                if isinstance(client, ssl.SSLSocket) and client.pending():
                    ready.append(client)
                if not ready:
                    ready, _, _ = select.select([client, upstream], [], [], 10)
                    if not ready:
                        return
                for source in ready:
                    try:
                        data = source.recv(65536)
                    except ssl.SSLWantReadError:
                        continue
                    if not data:
                        return
                    if source is client:
                        with self._lock:
                            self.client_bytes += data
                        upstream.sendall(data)
                    else:
                        client.sendall(data)
        except OSError:
            return
        finally:
            upstream.close()


@contextmanager
def connect_proxy(tls: Optional[Tuple[Path, Path]] = None, status: int = 200) -> Iterator[ConnectProxy]:
    proxy = ConnectProxy(tls, status).start()
    try:
        yield proxy
    finally:
        proxy.stop()


Route = Tuple[int, Dict[str, str], bytes]


class _Handler(BaseHTTPRequestHandler):
    def _answer(self) -> None:
        length = int(self.headers.get("content-length") or 0)
        if length:
            self.rfile.read(length)
        self.server.requests.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}))
        status, headers, body = self.server.routes.get(self.path.split("?", 1)[0], (200, {}, DEFAULT_BODY))
        self.send_response(status)
        headers = {"content-type": "application/json", **headers}
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _answer  # noqa: N815 — the handler's names
    do_POST = _answer  # noqa: N815
    do_PUT = _answer  # noqa: N815

    def log_message(self, *_args) -> None:
        pass


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, context: Optional[ssl.SSLContext], routes: Dict[str, Route]) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self._context = context
        self.routes = routes
        self.requests: List[Tuple[str, str, Dict[str, str]]] = []

    def get_request(self):
        raw, address = super().get_request()
        if self._context is None:
            return raw, address
        return self._context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False), address

    def handle_error(self, request, client_address) -> None:
        pass


class Destination:
    def __init__(self, server: _Server, scheme: str) -> None:
        self._server = server
        self.port = server.server_address[1]
        self.scheme = scheme
        self.routes = server.routes
        self.requests = server.requests

    @property
    def url(self) -> str:
        return f"{self.scheme}://localhost:{self.port}"


@contextmanager
def destination(tls: Optional[Tuple[Path, Path]], routes: Optional[Dict[str, Route]] = None) -> Iterator[Destination]:
    """An HTTPS server (`tls=(cert, key)`) or a plain HTTP one (`tls=None`)
    on 127.0.0.1; its URL names `localhost`."""
    context = None
    if tls is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(tls[0]), str(tls[1]))
    server = _Server(context, dict(routes or {}))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield Destination(server, "https" if tls is not None else "http")
    finally:
        server.shutdown()
        server.server_close()
