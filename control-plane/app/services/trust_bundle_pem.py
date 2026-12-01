# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# PEM documents of X.509 certificates: trust bundle authorities and leaves

A SPIFFE identity provider's trust domain gets its X.509 authorities from
its trust bundle sources (`app/database/models/idp_trust_bundle_source.py`).
A `pem` source holds them as a PEM document, and an `https_spiffe` source a
bootstrap PEM that verifies its endpoint until its first bundle. The control
plane validates both before they are stored, with the rules the core loads
them by, so a document the console accepts is one the gateway can use.

`authorities(text, now=...)` reads a document of authorities and raises
`PemInvalid` with the first problem, checked in this order:

1. `pem_private_key`: the text names a private key anywhere (it is refused
   before anything else is read: a key pasted by mistake is never parsed,
   kept or echoed);
2. `pem_unreadable`: the text is not one or more `CERTIFICATE` blocks with
   nothing but whitespace (CRLF included) around them, or a block's body is
   not base64 of one DER certificate, or the text is longer than 262144
   characters;
3. `pem_too_many`: more than 50 certificates;
4. `pem_not_ca`: a certificate is not an authority (`basicConstraints` absent,
   or `cA` false);
5. `pem_expired`: an authority's `notAfter` is not later than `now`.

`summary(text)` is what an answer shows of a stored document: each
authority's subject, the SHA-256 of its DER and its `notAfter`, never the
PEM itself. `leaf(text)` reads one leaf certificate (an agent's X.509-SVID an
administrator denies) and computes its RFC 8705 `x5t#S256` thumbprint.

Nothing here logs, stores or echoes the text it reads.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

#: The longest document accepted, in characters (the stored column's CHECK).
MAX_PEM_CHARS = 262144
#: The most certificates a document of authorities holds.
MAX_AUTHORITIES = 50
#: The longest leaf document a denial reads, in bytes.
MAX_LEAF_PEM_BYTES = 64 * 1024

PEM_PRIVATE_KEY = "pem_private_key"
PEM_UNREADABLE = "pem_unreadable"
PEM_TOO_MANY = "pem_too_many"
PEM_NOT_CA = "pem_not_ca"
PEM_EXPIRED = "pem_expired"
#: The problems of a document of authorities, in the order they are checked.
AUTHORITY_PROBLEMS = (PEM_PRIVATE_KEY, PEM_UNREADABLE, PEM_TOO_MANY, PEM_NOT_CA, PEM_EXPIRED)

#: The problems of a leaf.
PEM_NOT_LEAF = "pem_not_leaf"

_BEGIN = "-----BEGIN CERTIFICATE-----"
_END = "-----END CERTIFICATE-----"
_WHITESPACE = " \t\r\n"
_BASE64_BODY = re.compile(r"[A-Za-z0-9+/=\s]*")

_SENTENCES = {
    PEM_PRIVATE_KEY: "holds a private key; paste only the certificates of the authorities, never a key",
    PEM_UNREADABLE: (
        "is not readable: it must be one or more CERTIFICATE blocks (base64 DER) with nothing but "
        f"whitespace around them, at most {MAX_PEM_CHARS} characters"
    ),
    PEM_TOO_MANY: f"holds more than {MAX_AUTHORITIES} certificates",
    PEM_NOT_CA: "holds a certificate that is not an authority (basicConstraints cA = true)",
    PEM_EXPIRED: "holds an authority whose notAfter has passed",
    PEM_NOT_LEAF: "is not one leaf certificate: a CA certificate, or more than one certificate",
}


class PemInvalid(ValueError):
    """A PEM document that is refused; `problem` is the first rule it
    breaks. The message never quotes the document."""

    def __init__(self, problem: str) -> None:
        super().__init__(_SENTENCES.get(problem, problem))
        self.problem = problem


@dataclass(frozen=True)
class Authority:
    subject: str
    #: Lower-case hex SHA-256 of the certificate's DER.
    sha256: str
    not_after: datetime

    def view(self) -> Dict[str, Any]:
        return {"subject": self.subject, "sha256": self.sha256, "not_after": self.not_after.isoformat()}


@dataclass(frozen=True)
class Leaf:
    #: RFC 8705 `x5t#S256`: base64url, without padding, of the SHA-256 of the DER.
    x5t_s256: str
    #: The certificate's one URI SAN when it is a `spiffe://` URI, else None.
    spiffe_id: Optional[str]
    not_after: datetime


def _blocks(text: str) -> List[bytes]:
    """The DER of each CERTIFICATE block of `text`, in order; `PemInvalid`
    (`pem_unreadable`) for anything else."""
    if not isinstance(text, str) or len(text) > MAX_PEM_CHARS:
        raise PemInvalid(PEM_UNREADABLE)
    ders: List[bytes] = []
    i, n = 0, len(text)
    while True:
        while i < n and text[i] in _WHITESPACE:
            i += 1
        if i == n:
            break
        if not text.startswith(_BEGIN, i):
            raise PemInvalid(PEM_UNREADABLE)
        start = i + len(_BEGIN)
        end = text.find(_END, start)
        if end < 0:
            raise PemInvalid(PEM_UNREADABLE)
        body = text[start:end]
        # A block holds base64 lines only: no PEM header lines, no other block.
        if not _BASE64_BODY.fullmatch(body) or "-" in body:
            raise PemInvalid(PEM_UNREADABLE)
        compact = "".join(body.split())
        try:
            der = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError):
            raise PemInvalid(PEM_UNREADABLE) from None
        if not der or base64.b64encode(der).decode("ascii") != compact:
            # Not canonical base64 (stray padding, unused bits set).
            raise PemInvalid(PEM_UNREADABLE)
        ders.append(der)
        i = end + len(_END)
    if not ders:
        raise PemInvalid(PEM_UNREADABLE)
    return ders


def _certificate(der: bytes) -> x509.Certificate:
    try:
        certificate = x509.load_der_x509_certificate(der)
        # Strict DER: the encoding read back is the encoding given.
        from cryptography.hazmat.primitives.serialization import Encoding

        if certificate.public_bytes(Encoding.DER) != der:
            raise ValueError("not DER")
        if certificate.version != x509.Version.v3:
            raise ValueError("not X.509 v3")
    except ValueError:
        raise PemInvalid(PEM_UNREADABLE) from None
    return certificate


def _is_ca(certificate: x509.Certificate) -> bool:
    try:
        constraints = certificate.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
    except x509.ExtensionNotFound:
        return False
    return bool(constraints.ca)


def _not_after(certificate: x509.Certificate) -> datetime:
    return certificate.not_valid_after_utc


def _subject(certificate: x509.Certificate) -> str:
    try:
        return certificate.subject.rfc4514_string()
    except ValueError:
        return ""


def _now(now: Optional[datetime]) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    return now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)


def _private_key(text: Any) -> bool:
    return isinstance(text, str) and "PRIVATE KEY" in text


def authorities(text: str, *, now: Optional[datetime] = None) -> List[Authority]:
    """The authorities of a PEM document, in document order, de-duplicated
    by DER; `PemInvalid` with the first problem (the module's order)."""
    if _private_key(text):
        raise PemInvalid(PEM_PRIVATE_KEY)
    ders = _blocks(text)
    certificates = [_certificate(der) for der in ders]
    unique: Dict[bytes, x509.Certificate] = {}
    for der, certificate in zip(ders, certificates):
        unique.setdefault(der, certificate)
    if len(unique) > MAX_AUTHORITIES:
        raise PemInvalid(PEM_TOO_MANY)
    if not all(_is_ca(c) for c in unique.values()):
        raise PemInvalid(PEM_NOT_CA)
    at = _now(now)
    if any(_not_after(c) <= at for c in unique.values()):
        raise PemInvalid(PEM_EXPIRED)
    return [
        Authority(subject=_subject(c), sha256=hashlib.sha256(der).hexdigest(), not_after=_not_after(c))
        for der, c in unique.items()
    ]


def summary(text: Optional[str]) -> Optional[Dict[str, Any]]:
    """What an answer shows of a stored document: `{"authorities":
    [{"subject", "sha256", "not_after"}]}`, read without the expiry rule (a
    stored authority may have expired since it was saved); None for no
    document. A document that no longer reads shows no authority."""
    if text is None:
        return None
    try:
        ders = _blocks(text) if not _private_key(text) else []
        listed = []
        seen = set()
        for der in ders:
            if der in seen:
                continue
            seen.add(der)
            c = _certificate(der)
            listed.append(
                Authority(subject=_subject(c), sha256=hashlib.sha256(der).hexdigest(), not_after=_not_after(c)).view()
            )
    except PemInvalid:
        listed = []
    return {"authorities": listed}


def x5t_s256(der: bytes) -> str:
    """RFC 8705 `x5t#S256` of a certificate's DER."""
    return base64.urlsafe_b64encode(hashlib.sha256(der).digest()).decode("ascii").rstrip("=")


def leaf(text: str) -> Leaf:
    """The one leaf certificate of `text`: `PemInvalid` with `pem_unreadable`
    (not a readable CERTIFICATE block, a private key, longer than 64 KiB) or
    `pem_not_leaf` (a CA certificate, or more than one certificate)."""
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_LEAF_PEM_BYTES or _private_key(text):
        raise PemInvalid(PEM_UNREADABLE)
    ders = _blocks(text)
    certificates = [_certificate(der) for der in ders]
    if len(certificates) != 1 or _is_ca(certificates[0]):
        raise PemInvalid(PEM_NOT_LEAF)
    certificate = certificates[0]
    return Leaf(x5t_s256=x5t_s256(ders[0]), spiffe_id=_spiffe_id(certificate), not_after=_not_after(certificate))


def _spiffe_id(certificate: x509.Certificate) -> Optional[str]:
    try:
        names = certificate.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    except (x509.ExtensionNotFound, ValueError):
        return None
    uris = names.get_values_for_type(x509.UniformResourceIdentifier)
    if len(uris) != 1 or not uris[0].startswith("spiffe://"):
        return None
    return uris[0]


__all__ = [
    "AUTHORITY_PROBLEMS",
    "Authority",
    "Leaf",
    "MAX_AUTHORITIES",
    "MAX_LEAF_PEM_BYTES",
    "MAX_PEM_CHARS",
    "PEM_EXPIRED",
    "PEM_NOT_CA",
    "PEM_NOT_LEAF",
    "PEM_PRIVATE_KEY",
    "PEM_TOO_MANY",
    "PEM_UNREADABLE",
    "PemInvalid",
    "authorities",
    "leaf",
    "summary",
    "x5t_s256",
]
