# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The installation's extra trust roots (BRUTOR_EXTRA_CA_FILE): certificate
authorities trusted in addition to the system's roots by every TLS
connection the Control Plane makes.

`trust_context()` is the one trust builder: the system's root certificates
(OpenSSL's default store) and the file's besides them. Every HTTP client
takes it: the outbound clients of administrator-entered destinations
(`outbound_http`), the clients of the services the operator configured
(`first_party_http`: the Core Gateway's internal address, the local
witness, Qdrant's REST API, the installation's MCP Registry), TLS to the
egress proxy (BRUTOR_OUTBOUND_PROXY) and Qdrant's client. The AWS SDK takes
a bundle path, not a context: `trust_bundle()` writes the same roots to one
file for it (`outbound_aws`), for the endpoint and for an https proxy. The Redis client (`redis_client`) gives
redis-py the same two: its default context and `ssl_ca_certs`.
`tests/test_tls_clients.py` fails on a TLS client built any other way.

Not covered, by what they are: the database (its TLS is DATABASE_URL's
`sslmode` and `sslrootcert`), the Docker and Kubernetes API clients of the
Enterprise deployment adapters (their own TLS material, from the daemon's
or the kubeconfig's configuration).

`ca_file()` is the one reader: the configured file, after checking that it
can be read and holds a certificate. The start runs it first
(`composition/startup.py`), so a file that would trust nothing refuses the
start instead of a connection failing later.
"""

from __future__ import annotations

import hashlib
import os
import re
import ssl
import tempfile
from pathlib import Path
from typing import List, Optional


class ExtraCaError(RuntimeError):
    """BRUTOR_EXTRA_CA_FILE names a file that cannot be read or holds no
    certificate. Names the variable, never the file's content."""


def ca_file() -> Optional[str]:
    from app.env_vars import BRUTOR_EXTRA_CA_FILE

    path = BRUTOR_EXTRA_CA_FILE.string()
    if not path:
        return None
    try:
        with open(path, "rb") as pem:
            content = pem.read()
    except OSError:
        raise ExtraCaError("BRUTOR_EXTRA_CA_FILE is not a readable PEM file") from None
    if b"-----BEGIN CERTIFICATE-----" not in content:
        raise ExtraCaError("BRUTOR_EXTRA_CA_FILE holds no certificate")
    return path


def trust_context() -> ssl.SSLContext:
    """What every TLS client verifies a server against: the system's root
    certificates and, when BRUTOR_EXTRA_CA_FILE is set, its certificate
    authorities besides them. Setting the variable adds to the roots; it
    never changes which others are trusted. Verification (chain and host
    name) is always on."""
    context = ssl.create_default_context()
    extra = ca_file()
    if extra:
        context.load_verify_locations(cafile=extra)
    return context


def trust_context_with(authorities: str) -> ssl.SSLContext:
    """`trust_context()` and the certificate authorities (PEM) of one private
    network of a tenant: for connections into that network and no others."""
    context = trust_context()
    context.load_verify_locations(cadata=authorities)
    return context


_PEM_CERTIFICATE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----\s*", re.S)


def _certificates_in(path: Path) -> List[bytes]:
    try:
        return _PEM_CERTIFICATE.findall(path.read_bytes())
    except OSError:
        return []


def _system_roots_pem() -> List[bytes]:
    """The certificates of OpenSSL's default store: its file and its
    directory, as `ssl.create_default_context()` loads them."""
    paths = ssl.get_default_verify_paths()
    found: List[bytes] = []
    if paths.cafile:
        found += _certificates_in(Path(paths.cafile))
    if paths.capath and Path(paths.capath).is_dir():
        for entry in sorted(Path(paths.capath).iterdir()):
            if entry.is_file():
                found += _certificates_in(entry)
    return found


def trust_bundle() -> str:
    """`trust_context()`'s roots as one PEM file, for a client that takes a
    CA bundle's path instead of a context (the AWS SDK's `verify=`): the
    system's roots, then BRUTOR_EXTRA_CA_FILE's. Written once per content to
    a directory of this user's, and its path returned."""
    roots = list(dict.fromkeys(_system_roots_pem()))
    extra = ca_file()
    if extra:
        roots += [cert for cert in _certificates_in(Path(extra)) if cert not in roots]
    content = b"".join(cert.rstrip() + b"\n" for cert in roots)
    directory = Path(tempfile.gettempdir()) / f"brutor-trust-{os.getuid()}"
    directory.mkdir(mode=0o700, exist_ok=True)
    status = directory.lstat()
    if not directory.is_dir() or directory.is_symlink() or status.st_uid != os.getuid() or status.st_mode & 0o077:
        # Someone else's, or open to others: what it holds cannot be trusted.
        directory = Path(tempfile.mkdtemp(prefix="brutor-trust-"))
    path = directory / f"{hashlib.sha256(content).hexdigest()}.pem"
    if not path.exists() or path.read_bytes() != content:
        partial = directory / f".{path.name}.{os.getpid()}.tmp"
        partial.write_bytes(content)
        os.replace(partial, path)
    return str(path)
