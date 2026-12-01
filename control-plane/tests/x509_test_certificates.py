# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
X.509 certificates minted at test time: a trust domain's authorities and its
workloads' X.509-SVIDs (an ECDSA P-256 key each, generated per run, never
written anywhere). Public material only leaves this module: the PEM of each
certificate.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


@dataclass
class Minted:
    certificate: x509.Certificate
    key: ec.EllipticCurvePrivateKey

    @property
    def pem(self) -> str:
        return self.certificate.public_bytes(Encoding.PEM).decode("ascii")

    @property
    def der(self) -> bytes:
        return self.certificate.public_bytes(Encoding.DER)


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def authority(
    common_name: str = "test root",
    *,
    issuer: Optional[Minted] = None,
    not_before: Optional[datetime] = None,
    not_after: Optional[datetime] = None,
    ca: Optional[bool] = True,
) -> Minted:
    """A CA certificate (self-signed, or signed by `issuer`). `ca=False`
    makes basicConstraints say it is not one; `ca=None` leaves the
    extension out."""
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(common_name))
        .issuer_name(issuer.certificate.subject if issuer else _name(common_name))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - timedelta(days=1))
        .not_valid_after(not_after or now + timedelta(days=365))
    )
    if ca is not None:
        builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        if ca:
            builder = builder.add_extension(
                x509.KeyUsage(
                    digital_signature=False, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
    signer = issuer.key if issuer else key
    return Minted(builder.sign(signer, hashes.SHA256()), key)


def svid(
    spiffe_id: Optional[str],
    issuer: Minted,
    *,
    uris: Optional[List[str]] = None,
    lifetime: timedelta = timedelta(hours=1),
) -> Minted:
    """An X.509-SVID: a leaf with one URI SAN (`uris` replaces it), signed by
    `issuer`."""
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    names = uris if uris is not None else ([spiffe_id] if spiffe_id else [])
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name("workload"))
        .issuer_name(issuer.certificate.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(seconds=10))
        .not_valid_after(now - timedelta(seconds=10) + lifetime)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=True, data_encipherment=False,
                key_agreement=True, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    )
    if names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(u) for u in names]), critical=False
        )
    return Minted(builder.sign(issuer.key, hashes.SHA256()), key)


def bundle(*authorities: Minted) -> str:
    return "".join(a.pem for a in authorities)
