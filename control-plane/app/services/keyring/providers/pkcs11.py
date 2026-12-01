# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
PKCS#11 (the core's `pkcs11.rs`): a sensitive, non-extractable AES key on a
token wraps the roots with `CKM_AES_GCM`, the root AAD as GCM additional
data and a fresh 96-bit IV per wrap; the blob is `0x01 ‖ iv ‖ ciphertext ‖
tag`. A key that could leave the token is refused. The module is loaded
once, the user logs in once, and calls take turns on the one session.
"""

from __future__ import annotations

import threading
from typing import List

from app.services.keyring import crypto
from app.services.keyring.backend import WrappedKey
from app.services.keyring.errors import BackendError
from app.services.keyring.providers import _common as c

NAME = "pkcs11"
BLOB_VERSION = 1
IV_LEN = 12
TAG_LEN = 16


class Pkcs11:
    name = NAME

    def __init__(self, settings):
        import pkcs11
        from pkcs11.exceptions import PKCS11Error

        self._pkcs11 = pkcs11
        self._error = PKCS11Error
        self.key = settings.key
        self.key_ref = settings.key.canonical()
        self.trusted: List[str] = [*(p.canonical() for p in settings.previous), self.key_ref]
        self._lock = threading.Lock()
        try:
            lib = pkcs11.lib(settings.module)
        except Exception as e:  # noqa: BLE001 - the library raises a bare error for a module that does not load
            raise BackendError(NAME, self.key_ref, f"the module {settings.module} does not load: {e}") from None
        try:
            self._token = lib.get_token(token_label=settings.key.token)
        except pkcs11.exceptions.NoSuchToken:
            raise BackendError(NAME, self.key_ref, f"no token is labelled {settings.key.token}") from None
        except pkcs11.exceptions.MultipleTokensReturned:
            raise BackendError(NAME, self.key_ref, f"two tokens are labelled {settings.key.token}") from None
        try:
            self._session = self._token.open(user_pin=settings.pin)
        except pkcs11.exceptions.UserAlreadyLoggedIn:
            # The log-in state is the application's, per token: another
            # backend of this process logged the user in already.
            self._session = self._token.open()
        except PKCS11Error as e:
            raise BackendError(NAME, self.key_ref, f"C_Login: {type(e).__name__}") from None
        self.hardware = bool(self._token.slot.flags & pkcs11.SlotFlag.HW_SLOT)

    def __repr__(self) -> str:
        return f"Pkcs11(key_ref={self.key_ref!r})"

    def origins(self) -> List[str]:
        return []

    def _trusted_uri(self, key_ref: str) -> c.Pkcs11Uri:
        try:
            uri = c.Pkcs11Uri.parse(key_ref)
        except ValueError as e:
            raise BackendError(NAME, key_ref, str(e)) from None
        if uri.token != self.key.token:
            raise BackendError(NAME, key_ref, "the key is on another token")
        if uri.canonical() not in self.trusted:
            raise BackendError(NAME, key_ref, f"the key is neither the configured one ({self.key_ref}) nor listed in "
                                              "BRUTOR_KEYRING_PKCS11_PREVIOUS_KEYS")
        return uri

    def _find(self, uri: c.Pkcs11Uri, key_ref: str):
        p = self._pkcs11
        query = {"object_class": p.ObjectClass.SECRET_KEY}
        if uri.object is not None:
            query["label"] = uri.object
        if uri.id is not None:
            query["id"] = uri.id
        try:
            return self._session.get_key(**query)
        except p.exceptions.NoSuchKey:
            raise BackendError(NAME, key_ref, "no such object on the token") from None
        except p.exceptions.MultipleObjectsReturned:
            raise BackendError(NAME, key_ref, "the URI names more than one object: add id= or a unique label") from None

    def _unfit(self, key) -> str:
        p = self._pkcs11
        attr = p.Attribute

        def get(a):
            try:
                return key[a]
            except self._error:
                return None

        if get(attr.KEY_TYPE) != p.KeyType.AES:
            return "the key is not an AES key"
        if get(attr.EXTRACTABLE) is not False:
            return "the key is extractable (CKA_EXTRACTABLE): its material could leave the token"
        if get(attr.SENSITIVE) is not True:
            return "the key is not sensitive (CKA_SENSITIVE)"
        if get(attr.ENCRYPT) is not True or get(attr.DECRYPT) is not True:
            return "the key may not encrypt and decrypt (CKA_ENCRYPT, CKA_DECRYPT)"
        return ""

    def _gcm(self, iv: bytes, aad: bytes):
        from pkcs11.mechanisms import GCMParams

        return GCMParams(iv, aad, TAG_LEN * 8)

    def default_key_ref(self) -> str:
        return self.key_ref

    def wrap(self, key_ref: str, plaintext: bytes, aad: bytes) -> WrappedKey:
        uri = self._trusted_uri(key_ref)
        canonical = uri.canonical()
        iv = crypto.random_bytes(IV_LEN)
        with self._lock:
            key = self._find(uri, canonical)
            why = self._unfit(key)
            if why:
                raise BackendError(NAME, canonical, why)
            try:
                sealed = key.encrypt(bytes(plaintext), mechanism=self._pkcs11.Mechanism.AES_GCM,
                                     mechanism_param=self._gcm(iv, bytes(aad)))
            except self._error as e:
                raise BackendError(NAME, canonical, f"C_Encrypt: {type(e).__name__}") from None
        return WrappedKey(NAME, canonical, bytes([BLOB_VERSION]) + iv + bytes(sealed))

    def unwrap(self, wrapped: WrappedKey, aad: bytes) -> bytes:
        key_ref = wrapped.key_ref
        if wrapped.backend != NAME:
            raise BackendError(NAME, key_ref, f"it names the backend {wrapped.backend}")
        uri = self._trusted_uri(key_ref)
        blob = bytes(wrapped.blob)
        if len(blob) < 1 + IV_LEN + TAG_LEN or blob[0] != BLOB_VERSION:
            raise BackendError(NAME, key_ref, "the wrapped key is not a PKCS#11 backend blob")
        with self._lock:
            key = self._find(uri, key_ref)
            try:
                return bytes(key.decrypt(blob[1 + IV_LEN:], mechanism=self._pkcs11.Mechanism.AES_GCM,
                                         mechanism_param=self._gcm(blob[1:1 + IV_LEN], bytes(aad))))
            except self._error:
                raise BackendError(NAME, key_ref, "the wrapped key does not authenticate (altered, or bound to another "
                                                  "key id)") from None

    def health(self) -> c.BackendHealth:
        protection = c.HSM if self.hardware else c.SOFTWARE
        try:
            with self._lock:
                key = self._find(self.key, self.key_ref)
                why = self._unfit(key)
                token = f"{self._token.manufacturer_id.strip()} {self._token.model.strip()} ({self.key.token})"
        except BackendError as e:
            return c.BackendHealth(NAME, self.key_ref, False, c.UNKNOWN, str(e))
        return c.checked(self, self.key_ref, protection, [why] if why else [],
                         f"sensitive, non-extractable AES key on {token}, "
                         f"{'hardware' if self.hardware else 'software'} slot")
