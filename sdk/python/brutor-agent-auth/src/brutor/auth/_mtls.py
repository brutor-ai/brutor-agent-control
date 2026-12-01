# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Mutual TLS with the X.509-SVID of the SPIFFE Workload API (py-spiffe's ``X509Source``).

``ssl`` loads a client certificate only from files, so the SVID chain and its
key are written to a private directory (``tempfile.mkdtemp``: 0700, files
0600), the key encrypted under a random password that lives only in memory.
The files are replaced atomically when the SVID or the trust bundles rotate
and removed on ``close()``, when the object is collected, and at exit.

The context handed to callers is one long-lived ``ssl.SSLContext`` whose every
connection is made by the current inner context: a rotation builds a new inner
context, so a client that keeps the context (an ``httpx.Client``, a
``requests`` adapter, an asyncio connection) presents the new SVID and trusts
the new bundle set on its next connection, and an authority removed from the
bundles is no longer trusted. The context's trust and certificate cannot be
changed or weakened by a caller.

The server is verified against ``gateway_ca_file`` when one is set, otherwise
against every trust bundle the Workload API returns (the agent's own trust
domain and the federated ones), with standard hostname checking. With
``gateway_spiffe_id``, the server leaf's URI SAN must be exactly that SPIFFE
ID: the check runs when the handshake completes, before any byte of the
request, and a mismatch closes the connection.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import secrets
import shutil
import ssl
import tempfile
import threading
import weakref
from collections.abc import Callable
from pathlib import Path
from typing import Any, NoReturn

from brutor.auth._errors import WorkloadTokenError

log = logging.getLogger("brutor.auth")

SVID_FILE = "svid.pem"
KEY_FILE = "svid.key"
BUNDLE_FILE = "bundle.pem"
# The SPIFFE ID grammar: a lower-case trust domain, then path segments of the allowed characters.
SPIFFE_ID = re.compile(r"spiffe://[a-z0-9._-]+(?:/[A-Za-z0-9._-]+)*")


def check_spiffe_id(value: str) -> str:
    if not SPIFFE_ID.fullmatch(value):
        raise ValueError(f"gateway_spiffe_id must be a SPIFFE ID (spiffe://<trust domain>/<path>), not {value!r}")
    return value


# --- the server's SPIFFE ID, checked when the handshake completes ----------------------------------


def _peer_spiffe_ids(der: bytes | None) -> list[str]:
    from cryptography import x509  # noqa: PLC0415 (installed with py-spiffe)

    if not der:
        return []
    cert = x509.load_der_x509_certificate(der)
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return [str(v) for v in sans.get_values_for_type(x509.UniformResourceIdentifier)]


def _refusal(found: list[str], expected: str) -> ssl.SSLCertVerificationError:
    names = ", ".join(found) if found else "no SPIFFE ID"
    err = ssl.SSLCertVerificationError(
        1, f"the gateway's certificate names {names}, not the expected SPIFFE ID {expected}"
    )
    err.verify_message = "SPIFFE ID mismatch"
    err.verify_code = 0
    return err


class _CheckedSSLSocket(ssl.SSLSocket):
    """An ``SSLSocket`` that refuses a server leaf whose URI SAN is not the expected SPIFFE ID."""

    def do_handshake(self, block: bool = False) -> None:
        super().do_handshake(block)
        expected = getattr(self.context, "expected_spiffe_id", None)
        if expected is None:
            return
        found = _peer_spiffe_ids(self.getpeercert(binary_form=True))
        if found != [expected]:
            self.close()
            raise _refusal(found, expected)


class _CheckedSSLObject(ssl.SSLObject):
    """The same check for memory-BIO connections (asyncio, anyio): no read or write before it passed."""

    def do_handshake(self) -> None:
        super().do_handshake()
        expected = getattr(self.context, "expected_spiffe_id", None)
        if expected is not None:
            found = _peer_spiffe_ids(self.getpeercert(binary_form=True))
            if found != [expected]:
                raise _refusal(found, expected)
        self._brutor_verified = True

    def _ensure_verified(self) -> None:
        if not getattr(self, "_brutor_verified", False):
            self.do_handshake()

    def read(self, len: int = 1024, buffer: Any = None) -> Any:
        self._ensure_verified()
        return super().read(len, buffer)

    def write(self, data: Any) -> int:
        self._ensure_verified()
        return super().write(data)


class _InnerContext(ssl.SSLContext):
    """The context of one SVID and one bundle set."""

    sslsocket_class = _CheckedSSLSocket
    sslobject_class = _CheckedSSLObject
    expected_spiffe_id: str | None = None


def _managed(what: str) -> NoReturn:
    raise TypeError(f"{what}: this context's certificate and trust are managed by WorkloadAuth")


class RotatingContext(ssl.SSLContext):
    """The context callers hold: TLS 1.3, the current SVID, the current trust; it cannot be weakened."""

    _material: Material

    def __new__(cls, material: Material) -> RotatingContext:
        self = super().__new__(cls, ssl.PROTOCOL_TLS_CLIENT)
        return self

    def __init__(self, material: Material) -> None:
        self._material = material
        ssl.SSLContext.minimum_version.__set__(self, ssl.TLSVersion.TLSv1_3)  # type: ignore[attr-defined]

    # Every connection is made by the current inner context.

    def wrap_socket(  # noqa: PLR0917 (the signature of SSLContext.wrap_socket)
        self,
        sock: Any,
        server_side: bool = False,
        do_handshake_on_connect: bool = True,
        suppress_ragged_eofs: bool = True,
        server_hostname: str | bytes | None = None,
        session: ssl.SSLSession | None = None,
    ) -> ssl.SSLSocket:
        if server_side:
            raise ValueError("this context is a client's")
        # The handshake (and so the server's verification) always happens before the socket is returned.
        return self._material.inner().wrap_socket(
            sock,
            server_side=False,
            do_handshake_on_connect=True,
            suppress_ragged_eofs=suppress_ragged_eofs,
            server_hostname=server_hostname,
        )

    def wrap_bio(
        self,
        incoming: ssl.MemoryBIO,
        outgoing: ssl.MemoryBIO,
        server_side: bool = False,
        server_hostname: str | bytes | None = None,
        session: ssl.SSLSession | None = None,
    ) -> ssl.SSLObject:
        if server_side:
            raise ValueError("this context is a client's")
        return self._material.inner().wrap_bio(incoming, outgoing, server_side=False, server_hostname=server_hostname)

    def set_alpn_protocols(self, alpn_protocols: Any) -> None:
        protocols = list(alpn_protocols)
        super().set_alpn_protocols(protocols)
        self._material.set_alpn(protocols)

    # Trust, certificate and policy are WorkloadAuth's.

    def load_verify_locations(self, *args: Any, **kwargs: Any) -> None:
        _managed("load_verify_locations")

    def load_cert_chain(self, *args: Any, **kwargs: Any) -> None:
        _managed("load_cert_chain")

    def load_default_certs(self, *args: Any, **kwargs: Any) -> None:
        _managed("load_default_certs")

    def set_default_verify_paths(self) -> None:
        _managed("set_default_verify_paths")

    # typeshed types these properties int on _SSLContext and as enums on SSLContext: no override fits both.
    @property  # type: ignore[override]
    def verify_mode(self) -> ssl.VerifyMode:
        return ssl.SSLContext.verify_mode.__get__(self)  # type: ignore[attr-defined,no-any-return]

    @verify_mode.setter
    def verify_mode(self, value: ssl.VerifyMode) -> None:
        if value != ssl.CERT_REQUIRED:
            raise ValueError("verify_mode is managed by WorkloadAuth: the server is always verified")

    @property
    def check_hostname(self) -> bool:
        return ssl.SSLContext.check_hostname.__get__(self)  # type: ignore[attr-defined,no-any-return]

    @check_hostname.setter
    def check_hostname(self, value: bool) -> None:
        if not value:
            raise ValueError("check_hostname is managed by WorkloadAuth: the gateway's host is always checked")

    @property  # type: ignore[override]
    def minimum_version(self) -> ssl.TLSVersion:
        return ssl.SSLContext.minimum_version.__get__(self)  # type: ignore[attr-defined,no-any-return]

    @minimum_version.setter
    def minimum_version(self, value: ssl.TLSVersion) -> None:
        if value != ssl.TLSVersion.TLSv1_3:
            raise ValueError("minimum_version is managed by WorkloadAuth: TLS 1.3 at least")

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("an SSL context is not serialised")


# --- the material -----------------------------------------------------------------------------------


def _write_private(path: Path, data: bytes) -> None:
    """``path`` replaced atomically by a new file of mode 0600."""
    tmp = path.with_name(path.name + ".tmp")
    with contextlib.suppress(FileNotFoundError):
        tmp.unlink()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _cleanup(source: Any, callback: Callable[[], None], directory: str) -> None:
    """Remove the private directory and stop the source; runs once (close, collection or exit)."""
    # Best effort: the source may already be closed.
    with contextlib.suppress(Exception):
        unsubscribe = getattr(source, "unsubscribe_for_updates", None)
        if unsubscribe is not None:
            unsubscribe(callback)
    with contextlib.suppress(Exception):
        source.close()
    shutil.rmtree(directory, ignore_errors=True)


class Material:
    """The SVID and trust of one ``WorkloadAuth``, from the Workload API, kept current."""

    def __init__(self, *, socket_path: str | None, timeout: float, ca_file: str | None, spiffe_id: str | None) -> None:
        self._socket_path = socket_path
        self._timeout = timeout
        self._ca_file = ca_file
        self._spiffe_id = spiffe_id
        self._lock = threading.RLock()
        self._closed = False
        self._source: Any = None
        self._dir: Path | None = None
        self._finalizer: weakref.finalize[Any, Any] | None = None
        self._outer: RotatingContext | None = None
        self._inner: _InnerContext | None = None
        self._svid_pem: bytes | None = None
        self._bundle_pem: bytes | None = None
        self._alpn: list[str] | None = None

    @property
    def directory(self) -> Path | None:
        return self._dir

    def context(self) -> RotatingContext:
        with self._lock:
            if self._closed:
                raise WorkloadTokenError("this WorkloadAuth is closed: its mTLS material was removed")
            if self._outer is None:
                self._start()
            assert self._outer is not None  # noqa: S101 (set by _start)
            return self._outer

    def inner(self) -> _InnerContext:
        with self._lock:
            if self._closed or self._inner is None:
                raise ssl.SSLError("the mTLS material of this WorkloadAuth was removed (closed)")
            return self._inner

    def set_alpn(self, protocols: list[str]) -> None:
        with self._lock:
            self._alpn = protocols
            if self._inner is not None:
                self._inner.set_alpn_protocols(protocols)

    def _start(self) -> None:
        try:
            from spiffe import X509Source  # noqa: PLC0415 (the optional spiffe extra)
        except ImportError:
            raise WorkloadTokenError("mtls needs py-spiffe: pip install 'brutor-agent-auth[spiffe]'") from None
        try:
            source = X509Source(socket_path=self._socket_path, timeout_in_seconds=self._timeout)
        except Exception as e:
            raise WorkloadTokenError(f"the SPIFFE Workload API gave no X.509-SVID ({type(e).__name__})") from None
        directory = Path(tempfile.mkdtemp(prefix="brutor-mtls-"))
        os.chmod(directory, 0o700)
        ref = weakref.WeakMethod(self._on_update)

        def callback() -> None:
            method = ref()
            if method is not None:
                method()

        self._source, self._dir = source, directory
        self._finalizer = weakref.finalize(self, _cleanup, source, callback, str(directory))
        try:
            self._apply(source.get_x509_context())
        except BaseException:
            self._finalizer()
            self._source = self._dir = None
            raise
        self._outer = RotatingContext(self)
        source.subscribe_for_updates(callback)

    def _on_update(self) -> None:
        with self._lock:
            if self._closed or self._source is None:
                return
            try:
                self._apply(self._source.get_x509_context())
            except Exception as e:
                why = str(e) if isinstance(e, WorkloadTokenError) else type(e).__name__
                log.warning(
                    "brutor.auth: an X.509-SVID or trust bundle update was not applied (%s); "
                    "the last good material stays in use",
                    why,
                )

    def _apply(self, x509_context: Any) -> None:
        """Write and load a new SVID or bundle set; the last good material stays until the new one loads."""
        from cryptography.hazmat.primitives import serialization  # noqa: PLC0415

        assert self._dir is not None  # noqa: S101 (set before the first apply)
        svid = x509_context.default_svid
        chain = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in svid.cert_chain)
        bundle: bytes | None = None
        if self._ca_file is None:
            authorities = {
                a.public_bytes(serialization.Encoding.DER): a
                for b in x509_context.x509_bundle_set.bundles
                for a in b.x509_authorities
            }
            if not authorities:
                raise WorkloadTokenError("the SPIFFE Workload API returned no trust bundle to verify the gateway")
            bundle = b"".join(authorities[der].public_bytes(serialization.Encoding.PEM) for der in sorted(authorities))
        if chain == self._svid_pem and bundle == self._bundle_pem:
            return
        password = secrets.token_bytes(32)
        key = svid.private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password),
        )
        staged = {SVID_FILE: chain, KEY_FILE: key}
        if bundle is not None:
            staged[BUNDLE_FILE] = bundle
        stage = self._dir / ".stage"
        stage.mkdir(mode=0o700, exist_ok=True)
        try:
            for name, data in staged.items():
                _write_private(stage / name, data)
            inner = self._build(stage, password)
            for name in staged:
                os.replace(stage / name, self._dir / name)
        finally:
            shutil.rmtree(stage, ignore_errors=True)
        self._inner, self._svid_pem, self._bundle_pem = inner, chain, bundle
        log.debug("brutor.auth: mTLS material loaded for %s", svid.spiffe_id)

    def _build(self, files: Path, password: bytes) -> _InnerContext:
        ctx = _InnerContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        ctx.load_cert_chain(files / SVID_FILE, files / KEY_FILE, password=password)
        if self._ca_file is not None:
            try:
                ctx.load_verify_locations(cafile=self._ca_file)
            except (OSError, ssl.SSLError) as e:
                raise WorkloadTokenError(f"the gateway CA file cannot be read ({type(e).__name__})") from None
        else:
            ctx.load_verify_locations(cafile=files / BUNDLE_FILE)
        ctx.expected_spiffe_id = self._spiffe_id
        if self._alpn is not None:
            ctx.set_alpn_protocols(self._alpn)
        return ctx

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._inner = None
            if self._finalizer is not None:
                self._finalizer()
            self._source = None
