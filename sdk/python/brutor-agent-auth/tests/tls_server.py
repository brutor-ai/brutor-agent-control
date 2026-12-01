# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A real TLS server on loopback, requiring a client certificate, for the mTLS tests.

It records the client leaf of every completed handshake and every request it
served, so a test can tell "refused during the handshake" from "served".
"""

from __future__ import annotations

import json
import ssl
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cryptography import x509

from certs import CA, Issued


@dataclass
class TlsServer:
    url: str = ""
    port: int = 0
    client_leaves: list[x509.Certificate] = field(default_factory=list)
    requests: list[tuple[str, str]] = field(default_factory=list)
    handler: Callable[[BaseHTTPRequestHandler, bytes], tuple[int, dict[str, str], bytes]] | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)

    def client_ids(self) -> list[str]:
        out = []
        for leaf in self.client_leaves:
            sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            out.append(str(sans.get_values_for_type(x509.UniformResourceIdentifier)[0]))
        return out


@contextmanager
def tls_server(
    server_cert: Issued,
    client_cas: list[CA],
    *,
    max_version: ssl.TLSVersion | None = None,
) -> Iterator[TlsServer]:
    state = TlsServer()
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "chain.pem").write_bytes(server_cert.chain_pem())
        (d / "key.pem").write_bytes(server_cert.key_pem())
        (d / "clients.pem").write_bytes(b"".join(ca.pem() for ca in client_cas))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(d / "chain.pem", d / "key.pem")
        ctx.load_verify_locations(d / "clients.pem")
        ctx.verify_mode = ssl.CERT_REQUIRED
        if max_version is not None:
            ctx.maximum_version = max_version

        class Handler(BaseHTTPRequestHandler):
            def _serve(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                with state.lock:
                    state.requests.append((self.command, self.path))
                if state.handler is not None:
                    status, headers, payload = state.handler(self, body)
                else:
                    status, headers = 200, {"Content-Type": "application/json"}
                    payload = json.dumps({"authorization": self.headers.get("Authorization")}).encode()
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = _serve
            do_POST = _serve

            def log_message(self, format: str, *args: Any) -> None:
                return

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def get_request(self) -> tuple[Any, Any]:
                sock, addr = self.socket.accept()
                return sock, addr

            def finish_request(self, request: Any, client_address: Any) -> None:
                try:
                    tls = ctx.wrap_socket(request, server_side=True)
                except (ssl.SSLError, OSError):
                    request.close()
                    return
                der = tls.getpeercert(binary_form=True)
                if der:
                    with state.lock:
                        state.client_leaves.append(x509.load_der_x509_certificate(der))
                try:
                    Handler(tls, client_address, self)
                except (ssl.SSLError, OSError):
                    pass
                finally:
                    with suppress(OSError):
                        tls.close()

        httpd = Server(("127.0.0.1", 0), Handler)
        state.port = httpd.server_address[1]
        state.url = f"https://127.0.0.1:{state.port}"
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            yield state
        finally:
            httpd.shutdown()
            httpd.server_close()
