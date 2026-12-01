# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The installation's certificate authority, and the server certificates it
signs for the services a package runs inside the installation: its Valkey
and the SPIRE OIDC Discovery Provider of the spire profile (one CA for
every such service, so that one file of trust roots, BRUTOR_EXTRA_CA_FILE,
verifies them all).

Run at every start of a Compose package, as the one-shot job `install-ca`
(the Control Plane's image: `python -m app.services.install_ca`). It is
idempotent:

* the CA (`<dir>/ca/ca.key`, `ca.crt`) is made once, an EC P-256 key with a
  ten-year certificate, and kept;
* each server's certificate (`<dir>/servers/<name>/server.crt`,
  `server.key`), valid for 825 days, for the names that server is reached
  by, is made when it is missing, expires within 30 days, names other
  hosts, or was not signed by the CA;
* the CA certificate is written to `<dir>/trust/ca.crt`, the only part the
  clients mount (`BRUTOR_EXTRA_CA_FILE`), followed by the operator's own
  certificate authorities, when `--extra-trust <directory>` names a
  directory of them: every `*.crt` and `*.pem` file there, by name. Each
  must hold certificates only, each one a certificate authority that has
  not expired; anything else refuses the run by the file's name and leaves
  the trust file as it was. A file taken out of the directory is no longer
  trusted after the next run.

`--server valkey:999=redis,brutor-redis` names a server, the uid that reads
its key and its host names; `spire-oidc:1000=spire-oidc` gets a certificate
of the same CA.

`--existing-ca` signs with the CA that is there and never makes one: for a
service outside the package (the Brutor Demo System's OIDC Discovery
Provider) whose certificate the installation's CA signs. Without a CA the
run stops and makes nothing. The CA's key never leaves its directory.

The certificates are strict X.509 (basic constraints, key usage, subject and
authority key identifiers): Python's default verification (strict since 3.13) refuses one
without them. Keys are written mode 0400, owned by the uid that reads them.
Nothing is printed of a key.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_DAYS = 3650
SERVER_DAYS = 825
RENEW_WITHIN = dt.timedelta(days=30)


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _write(path: Path, data: bytes, mode: int, owner: Optional[int] = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as out:
        out.write(data)
    os.chmod(tmp, mode)
    if owner is not None:
        os.chown(tmp, owner, owner)
    os.replace(tmp, path)


def _key_pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def make_ca(name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=CA_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _san(hosts: Sequence[str]) -> x509.SubjectAlternativeName:
    names: List[x509.GeneralName] = []
    for host in hosts:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            names.append(x509.DNSName(host))
    return x509.SubjectAlternativeName(names)


def make_server(ca_key, ca_cert, hosts: Sequence[str]):
    key = ec.generate_private_key(ec.SECP256R1())
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hosts[0])]))
        .issuer_name(ca_cert.subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=SERVER_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(_san(hosts), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def _server_is_good(path: Path, ca_cert, hosts: Sequence[str]) -> bool:
    try:
        cert = x509.load_pem_x509_certificate(path.read_bytes())
        cert.verify_directly_issued_by(ca_cert)
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        listed = {str(n.value) for n in names}
    except Exception:  # noqa: BLE001 — anything wrong with it means a new one
        return False
    return cert.not_valid_after_utc - _now() > RENEW_WITHIN and listed == set(hosts)


class InstallCaError(RuntimeError):
    """The run cannot do what it was asked: no CA to sign with, or an extra
    trust file that is not a certificate authority. Names files, never
    their content."""


_PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----\s*", re.S)


def _subject(cert: x509.Certificate) -> str:
    """A certificate named for a person reading the log: its common name, or
    its serial number when it has none."""
    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return f"CN={names[0].value}" if names else f"serial {cert.serial_number:x}"


def extra_trust_roots(directory: Optional[Path]) -> List[Tuple[str, x509.Certificate]]:
    """The certificate authorities of `directory` (`*.crt`, `*.pem`, by
    name) as (file name, certificate); none when it is absent or empty.
    Refuses (`InstallCaError`) a file with anything but certificates in it,
    a certificate that is not a CA, or one that has expired."""
    if directory is None or not directory.is_dir():
        return []
    roots: List[Tuple[str, x509.Certificate]] = []
    files = sorted(p for p in directory.iterdir() if p.is_file() and p.suffix in (".crt", ".pem"))
    for path in files:
        content = path.read_bytes()
        blocks = list(_PEM_BLOCK.finditer(content))
        if not blocks:
            raise InstallCaError(f"{path.name} in the extra trust directory holds no certificate")
        if any(block.group(1) != b"CERTIFICATE" for block in blocks):
            raise InstallCaError(f"{path.name} in the extra trust directory holds something other than "
                                 "certificates (only CA certificates belong there, never a key)")
        for block in blocks:
            try:
                cert = x509.load_pem_x509_certificate(block.group(0))
            except ValueError:
                raise InstallCaError(f"{path.name} in the extra trust directory holds a certificate "
                                     "that cannot be read") from None
            subject = _subject(cert)
            try:
                is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            except x509.ExtensionNotFound:
                is_ca = False
            if not is_ca:
                raise InstallCaError(f"{path.name} in the extra trust directory: {subject} is not a "
                                     "certificate authority (trust the CA that signed it instead)")
            if cert.not_valid_after_utc <= _now():
                raise InstallCaError(f"{path.name} in the extra trust directory: {subject} has expired")
            roots.append((path.name, cert))
    return roots


def ensure(root: Path, servers: Dict[str, Sequence[str]], *, owners: Optional[Dict[str, int]] = None,
           name: str = "Brutor Agent Control installation CA", existing_ca: bool = False,
           extra_trust: Optional[Path] = None) -> List[str]:
    """Make what is missing or due under `root`; the names of what was made
    (`ca`, and each server's name). `existing_ca`: never make the CA.
    `extra_trust`: a directory of further CAs for the trust file."""
    owners = owners or {}
    made: List[str] = []
    # Read before anything is written: a bad file changes nothing.
    extra = extra_trust_roots(extra_trust)
    ca_key_path, ca_cert_path = root / "ca" / "ca.key", root / "ca" / "ca.crt"
    if ca_key_path.exists() and ca_cert_path.exists():
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    elif existing_ca:
        raise InstallCaError(f"no installation CA in {root / 'ca'}: start Brutor Agent Control first, "
                             "its install-ca job makes it")
    else:
        ca_key, ca_cert = make_ca(name)
        _write(ca_key_path, _key_pem(ca_key), 0o400)
        _write(ca_cert_path, ca_cert.public_bytes(serialization.Encoding.PEM), 0o444)
        made.append("ca")
    for server, hosts in servers.items():
        directory = root / "servers" / server
        cert_path, key_path = directory / "server.crt", directory / "server.key"
        if "ca" in made or not key_path.exists() or not _server_is_good(cert_path, ca_cert, hosts):
            key, cert = make_server(ca_key, ca_cert, hosts)
            owner = owners.get(server)
            _write(key_path, _key_pem(key), 0o400, owner)
            _write(cert_path, cert.public_bytes(serialization.Encoding.PEM), 0o444, owner)
            made.append(server)
    trusted = ca_cert_path.read_bytes()
    seen = {ca_cert.fingerprint(hashes.SHA256())}
    for _file, cert in extra:
        if cert.fingerprint(hashes.SHA256()) not in seen:
            seen.add(cert.fingerprint(hashes.SHA256()))
            trusted += cert.public_bytes(serialization.Encoding.PEM)
    _write(root / "trust" / "ca.crt", trusted, 0o444)
    return made


def parse_server(text: str) -> Tuple[str, Optional[int], List[str]]:
    """`name[:uid]=host,host` -> (name, uid, hosts)."""
    head, _, hosts = text.partition("=")
    name, _, uid = head.partition(":")
    names = [h.strip() for h in hosts.split(",") if h.strip()]
    if not name or not names or not re.fullmatch(r"[a-z0-9-]+", name):
        raise argparse.ArgumentTypeError(f"--server {text!r}: name[:uid]=host[,host...]")
    return name, int(uid) if uid else None, names


def main(argv: Optional[Sequence[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="The installation's CA and its servers' certificates")
    parser.add_argument("root", type=Path)
    parser.add_argument("--server", action="append", required=True, type=parse_server,
                        help="name[:uid]=host[,host...]: a server, the uid that reads its key, its names")
    parser.add_argument("--existing-ca", action="store_true",
                        help="sign with the CA that is there; never make one")
    parser.add_argument("--extra-trust", type=Path, default=None,
                        help="a directory of further CA certificates (*.crt, *.pem) for the trust file")
    args = parser.parse_args(argv)
    servers = {name: hosts for name, _uid, hosts in args.server}
    owners = {name: uid for name, uid, _hosts in args.server if uid is not None}
    try:
        made = ensure(args.root, servers, owners=owners, existing_ca=args.existing_ca,
                      extra_trust=args.extra_trust)
        extra = extra_trust_roots(args.extra_trust)
    except InstallCaError as refused:
        raise SystemExit(f"install-ca: {refused}") from None
    print(f"install-ca: {', '.join(made) if made else 'nothing to do'}")
    if extra:
        names = ", ".join(f"{_subject(cert)} ({file})" for file, cert in extra)
        print(f"install-ca: trusted besides it: {names}")


if __name__ == "__main__":
    main()
