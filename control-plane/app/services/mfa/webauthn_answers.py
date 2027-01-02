# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Passkeys (WebAuthn): what a browser is asked for, and whether its answer is
right. The operator's console behaves the same.

This module knows no table and no route. The library `webauthn` reads and
checks the answers: origin, relying party, challenge, that a person was there
and was recognised by fingerprint, face or PIN, and the signature. What the
standard leaves to us is here:

* **A challenge is ours**, of the last minutes and for one purpose. It is
  random and sealed (a MAC under the installation keyring) with its end and its
  purpose, so that asking for one writes nothing and a stranger cannot fill the
  database by asking. The purpose names the session or the sign-in step it is
  for (`passkeys.py`). The caller keeps the used ones.
* An answer from inside a page of somebody else is refused.
* A counter that does not rise is told apart: the key may have been copied.
* Whether a passkey may be synchronised never changes: another answer than at
  its registration is refused.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

import webauthn
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
from webauthn.helpers import (
    base64url_to_bytes,
    encode_cbor,
    options_to_json_dict,
    parse_authentication_credential_json,
    parse_client_data_json,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    CredentialDeviceType,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

#: For how long an answer to a challenge is taken, in seconds.
CHALLENGE_HOLDS = 300
_REQUIRED = UserVerificationRequirement.REQUIRED
_TRANSPORTS = {transport.value for transport in AuthenticatorTransport}
_KEYRING_CONTEXT = b"admin-passkey"
_RANDOM, _END = 16, 8
_BODY = _RANDOM + _END
_MAC = hashlib.sha256().digest_size

Known = Iterable[Tuple[bytes, List[str]]]


def _nobodys_key() -> bytes:
    """What an answer is checked with when nobody knows the passkey, so that
    this takes as long. Its secret half is thrown away here."""
    point = generate_private_key(SECP256R1()).public_key().public_numbers()
    x, y = point.x.to_bytes(32, "big"), point.y.to_bytes(32, "big")
    return encode_cbor({1: 2, 3: -7, -1: 1, -2: x, -3: y})  # an ES256 key as COSE writes it


_NOBODYS = _nobodys_key()


class PasskeyRefused(Exception):
    """An answer that is not right. `reason` is for the audit log, never for
    the caller."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Place:
    """The page that asks: its origin, and the host its passkeys belong to."""

    origin: str
    rp_id: str


@dataclass(frozen=True)
class Challenge:
    """One that we made for this purpose and that has not ended. Good once:
    `sha256` is what to keep."""

    value: bytes

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.value).hexdigest()

    @property
    def ends_at(self) -> datetime:
        return datetime.fromtimestamp(int.from_bytes(self.value[_RANDOM:_BODY], "big"), timezone.utc)


@dataclass(frozen=True)
class NewPasskey:
    credential_id: bytes
    public_key: bytes
    sign_count: int
    backup_eligible: bool
    backed_up: bool
    transports: List[str]


@dataclass(frozen=True)
class Stored:
    """What we know of the passkey an answer is about."""

    public_key: bytes
    sign_count: int
    backup_eligible: bool
    user_handle: bytes


@dataclass(frozen=True)
class Used:
    sign_count: int
    backed_up: bool


def _now() -> float:
    """Tests replace it."""
    return time.time()


# --- the challenge ------------------------------------------------------------------


def _mac(key: bytes, purpose: str, body: bytes) -> bytes:
    return hmac.new(key, b"passkey challenge\n" + purpose.encode() + b"\n" + body, hashlib.sha256).digest()


def new_challenge(purpose: str) -> bytes:
    """`random | end | MAC | key id`."""
    from app.core.admin_user.browser_session import _master
    from app.services.keyring.purpose import Purpose
    from app.services.keyring.runtime import now, runtime

    key = runtime().keyring(_master(), sealing=True).derive(Purpose.SESSION_CSRF, _KEYRING_CONTEXT, now())
    body = secrets.token_bytes(_RANDOM) + int(_now() + CHALLENGE_HOLDS).to_bytes(_END, "big")
    return body + _mac(key.key, purpose, body) + key.kid.encode()


def _ours(value: bytes, purpose: str) -> bool:
    from app.core.admin_user.browser_session import _master
    from app.services.keyring.errors import KeyringError, UnknownKid
    from app.services.keyring.purpose import Purpose
    from app.services.keyring.runtime import runtime

    body, mac = value[:_BODY], value[_BODY : _BODY + _MAC]
    try:
        kid = value[_BODY + _MAC :].decode("ascii")
    except UnicodeDecodeError:
        return False
    if len(mac) != _MAC or not kid:
        return False

    def derive() -> Any:
        return runtime().keyring(_master(), sealing=False).derive_with(kid, Purpose.SESSION_CSRF, _KEYRING_CONTEXT)

    try:
        try:
            key = derive()
        except UnknownKid:
            if not runtime().unknown_kid(kid):
                return False
            key = derive()
    except KeyringError:
        return False
    return hmac.compare_digest(mac, _mac(key.key, purpose, body))


def challenge_of(purpose: str, answer: Mapping[str, Any]) -> Challenge:
    """The challenge that this answer of a browser is about."""
    try:
        said = parse_client_data_json(base64url_to_bytes(answer["response"]["clientDataJSON"]))
    except (WebAuthnException, KeyError, TypeError, ValueError, RecursionError) as error:
        raise PasskeyRefused("unreadable") from error
    if not _ours(said.challenge, purpose):
        raise PasskeyRefused("challenge")
    challenge = Challenge(said.challenge)
    if challenge.ends_at.timestamp() < _now():
        raise PasskeyRefused("late")
    if said.cross_origin:
        raise PasskeyRefused("framed")
    return challenge


# --- what a browser is asked ----------------------------------------------------------


def _descriptors(known: Known) -> List[PublicKeyCredentialDescriptor]:
    return [
        PublicKeyCredentialDescriptor(id=id_, transports=[AuthenticatorTransport(one) for one in transports])
        for id_, transports in known
    ]


def creation_options(
    place: Place, purpose: str, *, issuer: str, user_handle: bytes, account: str, name: str, known: Known
) -> Dict[str, Any]:
    """For `navigator.credentials.create()`. `known`: the person's passkeys
    here, so that no device gets two."""
    return options_to_json_dict(webauthn.generate_registration_options(
        rp_id=place.rp_id,
        rp_name=issuer,
        user_id=user_handle,
        user_name=account,
        user_display_name=name,
        challenge=new_challenge(purpose),
        timeout=CHALLENGE_HOLDS * 1000,
        # Kept by the device together with whose it is: signing in then needs
        # no name typed.
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED, user_verification=_REQUIRED
        ),
        exclude_credentials=_descriptors(known),
    ))


def request_options(place: Place, purpose: str, allowed: Known = ()) -> Dict[str, Any]:
    """For `navigator.credentials.get()`. `allowed`: only these; none given:
    the browser shows what it has."""
    return options_to_json_dict(webauthn.generate_authentication_options(
        rp_id=place.rp_id,
        challenge=new_challenge(purpose),
        timeout=CHALLENGE_HOLDS * 1000,
        allow_credentials=_descriptors(allowed) or None,
        user_verification=_REQUIRED,
    ))


# --- what it answered -----------------------------------------------------------------


def check_new(answer: Mapping[str, Any], challenge: Challenge, place: Place) -> NewPasskey:
    """The new passkey in what `navigator.credentials.create()` gave."""
    try:
        found = webauthn.verify_registration_response(
            credential=dict(answer),
            expected_challenge=challenge.value,
            expected_rp_id=place.rp_id,
            expected_origin=place.origin,
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, RecursionError) as error:
        raise PasskeyRefused("not_right") from error
    response = answer.get("response")
    said = answer.get("transports", response.get("transports") if isinstance(response, dict) else None)
    return NewPasskey(
        credential_id=found.credential_id,
        public_key=found.credential_public_key,
        sign_count=found.sign_count,
        backup_eligible=found.credential_device_type is CredentialDeviceType.MULTI_DEVICE,
        backed_up=found.credential_backed_up,
        transports=sorted(one for one in _TRANSPORTS if one in said) if isinstance(said, list) else [],
    )


def credential_id_of(answer: Mapping[str, Any]) -> bytes:
    """Which passkey it says it is; empty when that cannot be read."""
    try:
        return base64url_to_bytes(answer["rawId"])
    except (KeyError, TypeError, ValueError):
        return b""


def check(
    answer: Mapping[str, Any], challenge: Challenge, place: Place, stored: Optional[Stored], *, user_is_known: bool
) -> Used:
    """Whether this is what `navigator.credentials.get()` gives for that
    passkey. `stored`: None when we know no such passkey; it takes as long and
    is never right. `user_is_known`: we knew who it is before we asked, so the
    browser may leave it out."""
    try:
        said = parse_authentication_credential_json(dict(answer))
        found = webauthn.verify_authentication_response(
            credential=said,
            expected_challenge=challenge.value,
            expected_rp_id=place.rp_id,
            expected_origin=place.origin,
            credential_public_key=stored.public_key if stored else _NOBODYS,
            # Compared below: only then do we know why it was refused.
            credential_current_sign_count=0,
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, RecursionError) as error:
        raise PasskeyRefused("not_right") from error
    if stored is None:
        raise PasskeyRefused("not_right")
    handle = said.response.user_handle
    if handle != stored.user_handle and (handle or not user_is_known):
        raise PasskeyRefused("somebody_else")
    if (found.credential_device_type is CredentialDeviceType.MULTI_DEVICE) != stored.backup_eligible:
        raise PasskeyRefused("backup")
    # WebAuthn 7.2, step 22. Where both are 0 the device does not count.
    counted = found.new_sign_count
    if (counted or stored.sign_count) and counted <= stored.sign_count:
        raise PasskeyRefused("counter")
    return Used(counted, found.credential_backed_up)
