# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An authenticator in software: what a browser and a fingerprint reader or a
security key would answer.

Written from the WebAuthn standard and not from the library that checks it.
Every part of an answer can be made wrong, one at a time.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

import cbor2
from cryptography.hazmat.primitives.asymmetric.ec import ECDSA, SECP256R1, generate_private_key
from cryptography.hazmat.primitives.hashes import SHA256

PRESENT, VERIFIED, MAY_SYNC, SYNCED, HAS_CREDENTIAL = 0x01, 0x04, 0x08, 0x10, 0x40


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@dataclass
class Device:
    """One passkey on one device, used at one page."""

    origin: str
    host: str
    #: Whose it is, as we said when it was made.
    user: bytes = b""
    #: Security keys count their uses; synchronised passkeys always say 0.
    counts: bool = False
    uses: int = 0
    synced: bool = False
    id: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    _key: Any = field(default_factory=lambda: generate_private_key(SECP256R1()))

    def _said(self, kind: str, asked: str, origin: Optional[str], **more: Any) -> bytes:
        about = {"type": f"webauthn.{kind}", "challenge": asked, "origin": origin or self.origin, "crossOrigin": False}
        return json.dumps({**about, **more}).encode()

    def _data(self, host: Optional[str], flags: int) -> bytes:
        flags |= (MAY_SYNC | SYNCED) if self.synced else 0
        return hashlib.sha256((host or self.host).encode()).digest() + bytes([flags]) + self.uses.to_bytes(4, "big")

    def create(self, options: Dict[str, Any], *, origin: Optional[str] = None, host: Optional[str] = None,
               verified: bool = True, kind: str = "create", **client: Any) -> Dict[str, Any]:
        """`navigator.credentials.create()`"""
        self.user = unb64(options["user"]["id"])
        numbers = self._key.public_key().public_numbers()
        public = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")})
        data = self._data(host, PRESENT | HAS_CREDENTIAL | (VERIFIED if verified else 0))
        data += bytes(16) + len(self.id).to_bytes(2, "big") + self.id + public
        return {**self._answer(
            clientDataJSON=self._said(kind, options["challenge"], origin, **client),
            attestationObject=cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": data}),
        ), "transports": ["internal"]}

    def get(self, options: Dict[str, Any], *, origin: Optional[str] = None, host: Optional[str] = None,
            verified: bool = True, present: bool = True, user: Optional[bytes] = None, kind: str = "get",
            **client: Any) -> Dict[str, Any]:
        """`navigator.credentials.get()`"""
        if self.counts:
            self.uses += 1
        data = self._data(host, (PRESENT if present else 0) | (VERIFIED if verified else 0))
        said = self._said(kind, options["challenge"], origin, **client)
        signature = self._key.sign(data + hashlib.sha256(said).digest(), ECDSA(SHA256()))
        return self._answer(clientDataJSON=said, authenticatorData=data, signature=signature,
                            userHandle=self.user if user is None else user)

    def _answer(self, **response: bytes) -> Dict[str, Any]:
        return {"id": b64(self.id), "rawId": b64(self.id), "type": "public-key",
                "response": {name: b64(value) for name, value in response.items()}}
