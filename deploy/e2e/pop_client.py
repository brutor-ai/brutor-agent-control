# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The agent side of the spire-pop job (deploy/e2e/spire-pop.sh), CI only.

Runs in the sample agent's image (py-spiffe, cryptography and the
brutor-agent-auth SDK are there), as uid 10201 in the SPIRE Agent's process
namespace, so the Workload API hands it the sample agent's SVIDs. Every
command prints one JSON object per request on stdout (`status`, `code`,
`reason`, `run`, ...) and nothing secret: no token, no key, no proof.

    svid-pem                       the current X.509-SVID's leaf, PEM (public)
    call URL [--ca FILE] [--cert PEM --key PEM] [--bearer] [--xfcc PEM]
                                   one governed call (GET models, then a chat
                                   completion, then the run's end) over mTLS
                                   with the Workload API's X.509-SVID (or the
                                   given certificate), verifying the server
                                   against the Workload API's bundle (or
                                   --ca); --bearer adds the exchanged Brutor
                                   token (bearer on mTLS); --xfcc sends a forged
                                   X-Forwarded-Client-Cert carrying that PEM
    dpop URL                       DPoP through the SDK: a call, the same proof
                                   replayed, the bound token as a Bearer
    jwt URL                        the JWT-SVID exchanged, a call without DPoP
    mint-foreign DIR               a throwaway CA and two leaves under it, into
                                   DIR: one in the unknown trust domain
                                   unknown.e2e, one naming the sample agent
                                   (spiffe://brutor.local/sample-agent);
                                   DIR exists (the host makes it, to remove it)
    hold URL DIR                   one connection: a request; the leaf it
                                   presented written to DIR/leaf.pem; waits
                                   for DIR/go; a request on the same
                                   connection; a new handshake; then waits
                                   for the next SVID and calls with it
    watch-server URL SECONDS       the SHA-256 of the server certificate seen
                                   by a new connection every 10 s, with each
                                   call's status, for SECONDS
"""

from __future__ import annotations

import datetime as dt
import hashlib
import http.client
import json
import os
import re
import ssl
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any

TENANT = "default"
PROMPT = "Reply with one word: ready."
SOCKET = os.environ.get("SPIFFE_ENDPOINT_SOCKET", "unix:///tmp/spire-agent/public/api.sock")


def _refusal_reason(error: BaseException) -> str:
    """A failed handshake's reason: the TLS alert when there is one (TLSV1_ALERT_UNKNOWN_CA), else the error's type."""
    return getattr(error, "reason", None) or type(error).__name__


def emit(**fields: Any) -> None:
    print(json.dumps(fields, sort_keys=True), flush=True)


#: A refusal code: snake_case (invalid_client_certificate) or upper case (TRUST_BUNDLE_UNAVAILABLE).
_TOKEN = re.compile(r"[a-z][a-z0-9_]*|[A-Z][A-Z0-9_]*")


def _reason(body: Any) -> tuple[str | None, str | None]:
    """A refusal's code and reason: the coded envelope's fields, or, on the OpenAI-compatible
    routes and the Anthropic and Gemini envelopes, the message `<code>: <reason>: <sentence>`
    (docs.brutor.ai, build-demo-system-agent/identity/errors)."""
    if not isinstance(body, dict):
        return None, None
    error = body.get("error")
    nested = error if isinstance(error, dict) else {}
    code = body.get("code") or nested.get("code") or (error if isinstance(error, str) else None)
    reason = body.get("reason") or nested.get("reason")
    code = code if isinstance(code, str) and _TOKEN.fullmatch(code) else None
    message = nested.get("message")
    if isinstance(message, str):
        words = [w.strip() for w in message.split(":", 2)]
        if code is None and _TOKEN.fullmatch(words[0]) and len(words) > 1:
            code = words[0]
        if reason is None and code == words[0] and len(words) > 2 and _TOKEN.fullmatch(words[1]):
            reason = words[1]
    return code, (str(reason) if reason else None)


class Material:
    """The Workload API's X.509-SVID and bundle as files, and an SSL context presenting them."""

    def __init__(self) -> None:
        from spiffe import X509Source

        self.source = X509Source(socket_path=SOCKET, timeout_in_seconds=30)
        self.dir = Path(tempfile.mkdtemp(prefix="pop-client-"))

    def leaf_der(self) -> bytes:
        from cryptography.hazmat.primitives import serialization

        return self.source.svid.leaf.public_bytes(serialization.Encoding.DER)

    def held(self, name: str) -> tuple[str, str, Any]:
        """The current X.509-SVID as files of its own (`name`.pem, its chain; `name`_key.pem), and its
        leaf: presented again later, it is this SVID whatever the Workload API hands out meanwhile."""
        from cryptography.hazmat.primitives import serialization

        svid = self.source.svid
        chain = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in svid.cert_chain)
        keyfile = svid.private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption())
        cert, key = str(self.dir / f"{name}.pem"), str(self.dir / f"{name}_key.pem")
        for path, data in ((cert, chain), (key, keyfile)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as out:
                out.write(data)
        return cert, key, svid.leaf

    def context(self, ca: str | None = None, cert: str | None = None, key: str | None = None) -> ssl.SSLContext:
        from cryptography.hazmat.primitives import serialization

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if cert is None:
            cert, key, _ = self.held("svid")
        ctx.load_cert_chain(cert, key)
        if ca:
            ctx.load_verify_locations(cafile=ca)
        else:
            bundle = b"".join(
                a.public_bytes(serialization.Encoding.PEM)
                for b in self.source.bundles for a in b.x509_authorities
            )
            (self.dir / "bundle.pem").write_bytes(bundle)
            ctx.load_verify_locations(cafile=str(self.dir / "bundle.pem"))
        return ctx


def connect(url: str, ctx: ssl.SSLContext) -> http.client.HTTPSConnection:
    parts = urllib.parse.urlsplit(url)
    conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, context=ctx, timeout=60)
    conn.connect()
    return conn


def request(conn: http.client.HTTPSConnection, method: str, path: str, body: Any = None,
            headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], Any]:
    data = None if body is None else json.dumps(body).encode()
    sent = {"Accept": "application/json", "X-Tenant-ID": TENANT, **(headers or {})}
    if data is not None:
        sent["Content-Type"] = "application/json"
    conn.request(method, path, body=data, headers=sent)
    response = conn.getresponse()
    raw = response.read()
    try:
        parsed = json.loads(raw) if raw else None
    except ValueError:
        parsed = None
    return response.status, {k.lower(): v for k, v in response.getheaders()}, parsed


def governed(conn, label: str, headers: dict[str, str] | None = None) -> bool:
    """GET models, a chat completion, the run's end; one JSON line per answer. True when all three are 200."""
    status, _, body = request(conn, "GET", "/v1/proxy/llm/models", headers=headers)
    code, reason = _reason(body)
    emit(step=label, call="models", status=status, code=code, reason=reason)
    if status != 200:
        return False
    names = [r["id"] for r in (body.get("data") or []) if isinstance(r, dict) and r.get("id")]
    if not names:
        emit(step=label, call="chat", status=None, code="no_model", reason=None)
        return False
    status, answer, body = request(conn, "POST", "/v1/proxy/llm/chat/completions",
                                   {"model": names[0], "messages": [{"role": "user", "content": PROMPT}],
                                    "max_tokens": 16}, headers=headers)
    code, reason = _reason(body)
    emit(step=label, call="chat", status=status, code=code, reason=reason)
    if status != 200 or not answer.get("x-brutor-run-id"):
        return False
    root = answer["x-brutor-run-id"]
    for _ in range(20):
        status, _, ended = request(conn, "POST", f"/v1/runs/{root}/end", {}, headers=headers)
        if status != 404:
            break
        time.sleep(0.5)
    emit(step=label, call="end", status=status, run=(ended or {}).get("run_id") if isinstance(ended, dict) else None)
    return status == 200


def _xfcc(pem: str) -> str:
    cert = urllib.parse.quote(Path(pem).read_text(), safe="")
    return f'Hash={hashlib.sha256(cert.encode()).hexdigest()};Cert="{cert}";URI=spiffe://brutor.local/sample-agent'


def cmd_call(args: list[str]) -> int:
    url, options = args[0], args[1:]
    opts: dict[str, str | bool] = {}
    while options:
        flag = options.pop(0)
        if flag == "--bearer":
            opts["bearer"] = True
        else:
            opts[flag.lstrip("-")] = options.pop(0)
    material = Material()
    headers: dict[str, str] = {}
    if opts.get("bearer"):
        from brutor.auth import WorkloadAuth

        auth = WorkloadAuth(audience="brutor", source="spiffe", exchange=True, gateway_url="http://core:8100")
        headers["Authorization"] = auth.headers()["Authorization"]
    if opts.get("xfcc"):
        headers["X-Forwarded-Client-Cert"] = _xfcc(str(opts["xfcc"]))
    try:
        ctx = material.context(ca=opts.get("ca"), cert=opts.get("cert"), key=opts.get("key"))  # type: ignore[arg-type]
        conn = connect(url, ctx)
    except (ssl.SSLError, OSError) as error:
        emit(step="call", call="handshake", status=None, code="handshake_failed", reason=type(error).__name__)
        return 1
    try:
        return 0 if governed(conn, "call", headers) else 1
    except ssl.SSLError as error:
        # TLS 1.3: a client certificate the gateway refuses fails at the
        # client's first read, with the gateway's alert.
        emit(step="call", call="handshake", status=None, code="handshake_failed", reason=_refusal_reason(error))
        return 1


def cmd_dpop(args: list[str]) -> int:
    import urllib.request

    from brutor.auth import WorkloadAuth

    url = args[0].rstrip("/")
    # The gateway's public URL (BRUTOR_GATEWAY_PUBLIC_URL of the package) is the base of each proof's htu.
    public = os.environ.get("POP_CLIENT_PUBLIC_URL", "http://localhost:8100")
    auth = WorkloadAuth(audience="brutor", source="spiffe", dpop=True, gateway_url=url, public_url=public)
    models = url + "/v1/proxy/llm/models"

    def send(headers: dict[str, str]) -> tuple[int, Any, Any]:
        req = urllib.request.Request(models, headers={"Accept": "application/json", **headers})
        try:
            with urllib.request.urlopen(req, timeout=60) as response:  # noqa: S310 (the job's own URL)
                return response.status, response.headers, json.loads(response.read() or b"null")
        except urllib.error.HTTPError as error:
            raw = error.read()
            return error.code, error.headers, (json.loads(raw) if raw else None)

    status = 0
    for _ in range(2):  # the first answer may ask for a nonce
        headers = auth.headers("GET", models)
        status, answer, body = send(headers)
        if auth.observe(models, status, answer, None):
            continue
        break
    code, reason = _reason(body)
    emit(step="dpop", call="models", status=status, code=code, reason=reason)
    ok = status == 200
    replay, _, body = send(headers)  # the very same proof again
    code, reason = _reason(body)
    emit(step="dpop", call="replayed", status=replay, code=code, reason=reason)
    ok = ok and replay == 401
    token = headers["Authorization"].split(" ", 1)[1]
    as_bearer, _, body = send({"Authorization": "Bearer " + token, "X-Tenant-ID": TENANT})
    code, reason = _reason(body)
    emit(step="dpop", call="bearer", status=as_bearer, code=code, reason=reason)
    return 0 if ok and as_bearer == 401 else 1


def cmd_jwt(args: list[str]) -> int:
    import urllib.request

    from brutor.auth import WorkloadAuth

    url = args[0].rstrip("/")
    auth = WorkloadAuth(audience="brutor", source="spiffe", exchange=True, gateway_url=url)
    req = urllib.request.Request(url + "/v1/proxy/llm/models", headers={"Accept": "application/json", **auth.headers()})
    try:
        with urllib.request.urlopen(req, timeout=60) as response:  # noqa: S310 (the job's own URL)
            status, body, answer = response.status, json.loads(response.read() or b"null"), response.headers
    except urllib.error.HTTPError as error:
        raw = error.read()
        status, body, answer = error.code, (json.loads(raw) if raw else None), error.headers
    code, reason = _reason(body)
    emit(step="jwt", call="models", status=status, code=code, reason=reason,
         credential_required=answer.get("Brutor-Credential-Required"))
    return 0 if status == 200 else 1


def cmd_mint_foreign(args: list[str]) -> int:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    out = Path(args[0])
    if not out.is_dir():
        # The host makes DIR (spire-pop.sh): a directory this uid made under
        # the host's /work would keep its files from the host's cleanup.
        print(f"mint-foreign: {out} is not a directory; the host makes it, so that it can remove "
              "what is written in it", file=sys.stderr)
        return 2
    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "e2e throwaway CA")])
    ca_key_path = out / "ca.key"
    if ca_key_path.exists():
        # The CA of an earlier run, which the control plane already trusts:
        # fresh leaves under it (a leaf lives under an hour).
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
        ca = x509.load_pem_x509_certificate((out / "ca.pem").read_bytes())
    else:
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key())
              .serial_number(x509.random_serial_number())
              .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(hours=6))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
              .sign(ca_key, hashes.SHA256()))
        fd = os.open(ca_key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as key_out:
            key_out.write(ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        (out / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    for label, spiffe_id in (("unknown", "spiffe://unknown.e2e/agent"), ("confused", "spiffe://brutor.local/sample-agent")):
        key = ec.generate_private_key(ec.SECP256R1())
        leaf = (x509.CertificateBuilder().subject_name(x509.Name([]))
                .issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(now + dt.timedelta(minutes=50))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)]), critical=True)
                .sign(ca_key, hashes.SHA256()))
        (out / f"{label}.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        key_path = out / f"{label}.key"
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        key_path.chmod(0o600)
    emit(step="mint-foreign", ca=hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest())
    return 0


def cmd_svid_pem(_: list[str]) -> int:
    from cryptography.hazmat.primitives import serialization

    material = Material()
    sys.stdout.write(material.source.svid.leaf.public_bytes(serialization.Encoding.PEM).decode())
    return 0


def cmd_hold(args: list[str]) -> int:
    from cryptography.hazmat.primitives import serialization

    url, out = args[0], Path(args[1])
    material = Material()
    # One SVID: held on the open connection, written for the deny list, and presented again by the
    # new handshake. The Workload API hands out the next one meanwhile (every few minutes), which
    # nobody denied.
    cert, key, leaf = material.held("held")
    first = leaf.public_bytes(serialization.Encoding.DER)
    conn = connect(url, material.context(cert=cert, key=key))
    ok = governed(conn, "before")
    (out / "leaf.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    emit(step="hold", leaf_sha256=hashlib.sha256(first).hexdigest())
    deadline = time.monotonic() + 600
    while not (out / "go").exists():
        if time.monotonic() > deadline:
            emit(step="hold", error="no go within 600 s")
            return 1
        time.sleep(1)
    time.sleep(float(os.environ.get("POP_CLIENT_SETTLE_SECONDS", "3")))
    try:
        status, _, body = request(conn, "GET", "/v1/proxy/llm/models")
        code, reason = _reason(body)
        emit(step="open-connection", status=status, code=code, reason=reason)
    except (OSError, http.client.HTTPException) as error:
        emit(step="open-connection", status=None, code="closed", reason=type(error).__name__)
    try:
        again = connect(url, material.context(cert=cert, key=key))
        status, _, body = request(again, "GET", "/v1/proxy/llm/models")
        code, reason = _reason(body)
        emit(step="new-handshake", status=status, code=code, reason=reason)
    except (ssl.SSLError, OSError, http.client.HTTPException) as error:
        emit(step="new-handshake", status=None, code="handshake_failed", reason=_refusal_reason(error))
    deadline = time.monotonic() + 900
    while material.leaf_der() == first:
        if time.monotonic() > deadline:
            emit(step="rotated", error="no new SVID within 900 s")
            return 1
        time.sleep(5)
    emit(step="rotated", leaf_sha256=hashlib.sha256(material.leaf_der()).hexdigest())
    ok = governed(connect(url, material.context()), "after-rotation") and ok
    return 0 if ok else 1


def cmd_watch_server(args: list[str]) -> int:
    url, seconds = args[0], float(args[1])
    material = Material()
    deadline = time.monotonic() + seconds
    failed = 0
    while time.monotonic() < deadline:
        try:
            conn = connect(url, material.context())
            der = conn.sock.getpeercert(binary_form=True)
            status, _, _ = request(conn, "GET", "/v1/proxy/llm/models")
            conn.close()
            emit(step="watch", server_sha256=hashlib.sha256(der).hexdigest(), status=status)
            failed += status != 200
        except (ssl.SSLError, OSError, http.client.HTTPException) as error:
            emit(step="watch", server_sha256=None, status=None, reason=type(error).__name__)
            failed += 1
        time.sleep(10)
    return 0 if not failed else 1


COMMANDS = {
    "svid-pem": cmd_svid_pem, "call": cmd_call, "dpop": cmd_dpop, "jwt": cmd_jwt,
    "mint-foreign": cmd_mint_foreign, "hold": cmd_hold, "watch-server": cmd_watch_server,
}


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in COMMANDS:
        print(__doc__, file=sys.stderr)
        return 2
    return COMMANDS[argv[0]](argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
