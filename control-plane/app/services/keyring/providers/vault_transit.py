# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
HashiCorp Vault (or OpenBao) Transit (the core's `vault_transit.rs`):
`encrypt` and `decrypt` of a non-exportable AEAD Transit key with the root
AAD as `associated_data`; the blob is Vault's `vault:v<n>:…` ciphertext.
Log-in: a token, a token file, AppRole or Kubernetes, renewed by logging in
again before the lease ends and once more when Vault refuses the token.
"""

from __future__ import annotations

import base64
from typing import List, Optional

from app.services.first_party_http import first_party_client
from app.services.keyring.backend import WrappedKey
from app.services.keyring.errors import BackendError
from app.services.keyring.providers import _common as c

NAME = "vault-transit"
AEAD_TYPES = ("aes256-gcm96", "aes128-gcm96", "chacha20-poly1305")


class VaultTransit:
    name = NAME

    def __init__(self, settings):
        from app.services.keyring.providers import vault_transit_ref_parts

        self._parts = vault_transit_ref_parts
        self.settings = settings
        self.key_ref = f"{settings.mount}/keys/{settings.key}"
        self.trusted: List[str] = [*settings.previous, self.key_ref]
        self._tokens = c.TokenCache()
        from app.services.keyring.providers import track

        track(self)
        self._http = first_party_client("keyring-vault-transit", timeout=c.REQUEST_TIMEOUT, follow_redirects=False)

    def __repr__(self) -> str:
        return f"VaultTransit(key_ref={self.key_ref!r}, auth={self.settings.auth.kind!r})"

    def origins(self) -> List[str]:
        return [self.settings.addr]

    def _headers(self) -> dict:
        return {"X-Vault-Namespace": self.settings.namespace} if self.settings.namespace else {}

    def _read(self, path: str, what: str) -> str:
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read().strip()
        except OSError:
            raise BackendError(NAME, self.key_ref, f"the {what} file {path} does not read") from None
        if not text:
            raise BackendError(NAME, self.key_ref, f"the {what} file {path} is empty")
        return text

    def _log_in(self):
        auth = self.settings.auth
        if auth.kind == "token":
            return auth.token, 3600
        if auth.kind == "token_file":
            return self._read(auth.file, "token"), 60 * 6
        if auth.kind == "approle":
            body = {"role_id": auth.role, "secret_id": self._read(auth.file, "AppRole secret id")}
        else:
            body = {"role": auth.role, "jwt": self._read(auth.file, "Kubernetes service account token")}
        r = c.send(NAME, self._http, self.key_ref, "POST", f"{self.settings.addr}/v1/auth/{auth.mount}/login",
                   json=body, headers=self._headers())
        v = c.json_of(NAME, self.key_ref, r)
        token = (v.get("auth") or {}).get("client_token")
        if not token:
            raise BackendError(NAME, self.key_ref, "the log-in answer has no client_token")
        lease = int((v.get("auth") or {}).get("lease_duration") or 3600)
        return token, max(lease * 2 // 3, 301)

    def _call(self, method: str, path: str, body: Optional[dict] = None) -> dict:
        renewable = self.settings.auth.kind != "token"
        for attempt in range(2):
            token = self._tokens.get(self._log_in)
            r = c.send(NAME, self._http, self.key_ref, method, f"{self.settings.addr}/v1/{path}",
                       headers={"X-Vault-Token": token, **self._headers()},
                       **({"json": body} if body is not None else {}))
            if r.status_code == 403 and attempt == 0 and renewable:
                self._tokens.clear()
                continue
            return c.json_of(NAME, self.key_ref, r)
        raise BackendError(NAME, self.key_ref, "Vault refused the token after a fresh log-in")

    def _trusted_parts(self, key_ref: str):
        if key_ref not in self.trusted:
            raise BackendError(NAME, key_ref, f"the key is neither the configured one ({self.key_ref}) nor listed in "
                                              "BRUTOR_KEYRING_VAULT_PREVIOUS_KEYS")
        parts = self._parts(key_ref)
        if parts is None:
            raise BackendError(NAME, key_ref, "not <mount>/keys/<name>")
        return parts

    def default_key_ref(self) -> str:
        return self.key_ref

    def wrap(self, key_ref: str, plaintext: bytes, aad: bytes) -> WrappedKey:
        mount, name = self._trusted_parts(key_ref)
        v = self._call("POST", f"{mount}/encrypt/{name}", {"plaintext": base64.b64encode(plaintext).decode(),
                                                          "associated_data": base64.b64encode(aad).decode()})
        ciphertext = (v.get("data") or {}).get("ciphertext")
        if not isinstance(ciphertext, str) or not ciphertext.startswith("vault:v"):
            raise BackendError(NAME, key_ref, "encrypt returned no vault:v… ciphertext")
        return WrappedKey(NAME, key_ref, ciphertext.encode())

    def unwrap(self, wrapped: WrappedKey, aad: bytes) -> bytes:
        key_ref = wrapped.key_ref
        if wrapped.backend != NAME:
            raise BackendError(NAME, key_ref, f"it names the backend {wrapped.backend}")
        mount, name = self._trusted_parts(key_ref)
        try:
            ciphertext = bytes(wrapped.blob).decode("ascii")
        except UnicodeDecodeError:
            ciphertext = ""
        if not ciphertext.startswith("vault:v"):
            raise BackendError(NAME, key_ref, "the wrapped root is not a vault:v… ciphertext")
        v = self._call("POST", f"{mount}/decrypt/{name}", {"ciphertext": ciphertext,
                                                          "associated_data": base64.b64encode(aad).decode()})
        try:
            return base64.b64decode((v.get("data") or {}).get("plaintext") or "", validate=True)
        except ValueError:
            raise BackendError(NAME, key_ref, "decrypt returned no plaintext") from None

    def health(self) -> c.BackendHealth:
        try:
            v = self._call("GET", f"{self.settings.mount}/keys/{self.settings.key}")
        except BackendError as e:
            return c.BackendHealth(NAME, self.key_ref, False, c.UNKNOWN, str(e))
        d = v.get("data") or {}
        kind = d.get("type") or "unknown"
        protection = c.HSM if kind == "managed_key" else c.SOFTWARE
        problems = []
        if kind not in AEAD_TYPES and kind != "managed_key":
            problems.append(f"the key type is {kind}, not an AEAD type ({', '.join(AEAD_TYPES)})")
        for flag in ("supports_encryption", "supports_decryption"):
            if d.get(flag) is not True:
                problems.append(f"the key does not have {flag}")
        if d.get("exportable") is True:
            problems.append("the key is exportable: its material could leave Vault")
        return c.checked(self, self.key_ref, protection, problems,
                         f"{kind} key, latest version {d.get('latest_version', 0)}, minimum decryption version "
                         f"{d.get('min_decryption_version', 0)}, logged in by {self.settings.auth.words}")
