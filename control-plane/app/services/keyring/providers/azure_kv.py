# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Azure Key Vault and Managed HSM (the core's `azure_kv.rs`): `wrapKey` and
`unwrapKey` with RSA-OAEP-256 of `root ‖ SHA-256(aad)`, the digest checked
after the unwrap. A key reference is the key's URL with its version; every
version of a trusted key is trusted. The token audience comes from the
vault's own 401 challenge and must be the vault's domain. Entra ID tokens:
a client secret, a client certificate, a federated token file or the
managed identity (`IDENTITY_ENDPOINT`, else the instance metadata service).
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from typing import Dict, List, Optional

from app.services.first_party_http import first_party_client
from app.services.keyring import crypto
from app.services.keyring.backend import WrappedKey
from app.services.keyring.errors import BackendError
from app.services.keyring.providers import _common as c

NAME = "azure-key-vault"
API_VERSION = "7.4"
ALGORITHM = "RSA-OAEP-256"
IMDS_URL = "http://169.254.169.254/metadata/identity/oauth2/token"


def bound_value(plaintext: bytes, aad: bytes) -> bytes:
    return plaintext + hashlib.sha256(aad).digest()


def unbind(value: bytes, aad: bytes) -> Optional[bytes]:
    if len(value) < 32:
        return None
    plain, digest = value[:-32], value[-32:]
    return plain if crypto.equal(digest, hashlib.sha256(aad).digest()) else None


def challenge_scope(challenge: str, vault_host: str) -> Optional[str]:
    """The scope a `WWW-Authenticate` challenge names, if its resource is
    the vault's own domain or a parent of it."""
    text = challenge.strip()
    if not text.startswith("Bearer"):
        return None
    found: Dict[str, str] = {}
    for part in text[len("Bearer"):].split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            found[k.strip().lower()] = v.strip().strip('"')
    if "scope" in found:
        scope = found["scope"]
    elif "resource" in found:
        scope = found["resource"].rstrip("/") + "/.default"
    else:
        return None
    resource = scope[:-len("/.default")] if scope.endswith("/.default") else scope
    if not resource.startswith("https://"):
        return None
    host = resource[len("https://"):].split("/")[0].lower()
    vault = vault_host.lower()
    return scope if host and (vault == host or vault.endswith("." + host)) else None


class AzureKeyVault:
    name = NAME

    def __init__(self, settings):
        self.settings = settings
        key = c.AzureKeyId.parse(settings.key_id)
        if key is None:
            raise BackendError(NAME, settings.key_id, "not a key URL")
        self.key = key
        self.trusted = [k for k in (c.AzureKeyId.parse(p) for p in settings.previous) if k is not None]
        self.trusted.append(c.AzureKeyId(key.vault, key.name, None))
        self._scopes: Dict[str, str] = {}
        self._tokens: Dict[str, c.TokenCache] = {}
        self._lock = threading.Lock()
        from app.services.keyring.providers import track

        track(self)
        self._http = first_party_client("keyring-azure-key-vault", timeout=c.REQUEST_TIMEOUT, follow_redirects=False)

    def __repr__(self) -> str:
        return f"AzureKeyVault(key={self.key.full()!r}, credential={self.settings.credential.kind!r})"

    def origins(self) -> List[str]:
        out = sorted({k.vault for k in [self.key, *self.trusted]})
        cred = self.settings.credential
        if cred.kind == "managed_identity":
            out.append(cred.endpoint[0] if cred.endpoint else IMDS_URL)
        else:
            out.append(self.settings.authority_host)
        return out

    def _check_trusted(self, key_ref: str) -> c.AzureKeyId:
        kid = c.AzureKeyId.parse(key_ref)
        if kid is None:
            raise BackendError(NAME, key_ref, "not a key URL")
        if any(t.covers(kid) for t in self.trusted):
            return kid
        raise BackendError(NAME, key_ref, f"the key is neither the configured one ({self.key.versionless()}) nor "
                                          "listed in BRUTOR_KEYRING_AZURE_PREVIOUS_KEYS")

    def _scope(self, kid: c.AzureKeyId) -> str:
        with self._lock:
            if kid.vault in self._scopes:
                return self._scopes[kid.vault]
        r = c.send(NAME, self._http, kid.full(), "GET", kid.versionless(), params={"api-version": API_VERSION})
        if r.status_code != 401:
            raise c.status_error(NAME, kid.full(), r.status_code, r.content)
        scope = challenge_scope(r.headers.get("www-authenticate", ""), kid.vault[len("https://"):])
        if scope is None:
            raise BackendError(NAME, kid.full(), "the vault's authentication challenge names no resource of its own "
                                                 "domain")
        with self._lock:
            self._scopes[kid.vault] = scope
        return scope

    def _token_cache(self, scope: str) -> c.TokenCache:
        with self._lock:
            return self._tokens.setdefault(scope, c.TokenCache())

    def _fetch_token(self, scope: str, key_ref: str):
        cred, authority = self.settings.credential, self.settings.authority_host

        def grant(form: dict):
            r = c.send(NAME, self._http, key_ref, "POST", f"{authority}/{cred.tenant_id}/oauth2/v2.0/token", data=form)
            return c.json_of(NAME, key_ref, r)

        if cred.kind == "client_secret":
            v = grant({"grant_type": "client_credentials", "client_id": cred.client_id,
                       "client_secret": cred.secret, "scope": scope})
        elif cred.kind in ("client_certificate", "federated_token"):
            try:
                with open(cred.file, encoding="utf-8") as f:
                    content = f.read()
            except OSError:
                what = "the federated token file" if cred.kind == "federated_token" else "the certificate file"
                raise BackendError(NAME, key_ref, f"{what} {cred.file} does not read") from None
            if cred.kind == "federated_token":
                assertion = content.strip()
            else:
                certs = c.pem_blocks(content, "CERTIFICATE")
                if not certs:
                    raise BackendError(NAME, key_ref, "the certificate file holds no CERTIFICATE")
                now = int(time.time())
                audience = f"{authority}/{cred.tenant_id}/oauth2/v2.0/token"
                try:
                    assertion = c.sign_rs256(
                        content,
                        {"alg": "RS256", "typ": "JWT", "x5t": c.x5t_sha1(certs[0]), "x5t#S256": c.x5t_s256(certs[0])},
                        {"aud": audience, "iss": cred.client_id, "sub": cred.client_id, "jti": secrets.token_hex(16),
                         "nbf": now, "iat": now, "exp": now + 600})
                except ValueError as e:
                    raise BackendError(NAME, key_ref, str(e)) from None
            v = grant({"grant_type": "client_credentials", "client_id": cred.client_id, "scope": scope,
                       "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                       "client_assertion": assertion})
        else:
            resource = scope[:-len("/.default")] if scope.endswith("/.default") else scope
            params = {"resource": resource}
            if cred.client_id:
                params["client_id"] = cred.client_id
            if cred.endpoint:
                params["api-version"] = "2019-08-01"
                r = c.send(NAME, self._http, key_ref, "GET", cred.endpoint[0], params=params,
                           headers={"X-IDENTITY-HEADER": cred.endpoint[1]})
            else:
                params["api-version"] = "2018-02-01"
                r = c.send(NAME, self._http, key_ref, "GET", IMDS_URL, params=params, headers={"Metadata": "true"})
            v = c.json_of(NAME, key_ref, r)
        token = v.get("access_token")
        if not token:
            raise BackendError(NAME, key_ref, "the token answer has no access_token")
        return token, c.expires_in(v)

    def _call(self, kid: c.AzureKeyId, operation: Optional[str], body: Optional[dict]) -> dict:
        key_ref = kid.full()
        scope = self._scope(kid)
        cache = self._token_cache(scope)
        url = f"{key_ref}/{operation}" if operation else key_ref
        for attempt in range(2):
            token = cache.get(lambda: self._fetch_token(scope, key_ref))
            r = c.send(NAME, self._http, key_ref, "POST" if body is not None else "GET", url,
                       params={"api-version": API_VERSION}, headers={"Authorization": f"Bearer {token}"},
                       **({"json": body} if body is not None else {}))
            if r.status_code == 401 and attempt == 0:
                cache.clear()
                continue
            return c.json_of(NAME, key_ref, r)
        raise BackendError(NAME, key_ref, "the access token was refused twice")

    def _value(self, key_ref: str, v: dict) -> bytes:
        text = v.get("value")
        if not isinstance(text, str):
            raise BackendError(NAME, key_ref, "the answer has no value")
        try:
            return c.b64url_decode(text.rstrip("="))
        except ValueError:
            raise BackendError(NAME, key_ref, "the answer's value is not base64url") from None

    def default_key_ref(self) -> str:
        return self.key.full()

    def wrap(self, key_ref: str, plaintext: bytes, aad: bytes) -> WrappedKey:
        kid = self._check_trusted(key_ref)
        if kid.version is None:
            current = c.AzureKeyId.parse((self._call(kid, None, None).get("key") or {}).get("kid") or "")
            if current is None or current.version is None or not kid.covers(current):
                raise BackendError(NAME, key_ref, "the key's current version is not named")
            kid = current
        v = self._call(kid, "wrapkey", {"alg": ALGORITHM, "value": c.b64url(bound_value(plaintext, aad))})
        used = c.AzureKeyId.parse(v.get("kid") or "")
        if used is None or used.version is None or not kid.covers(used):
            raise BackendError(NAME, key_ref, f"wrapKey used another key ({v.get('kid')})")
        return WrappedKey(NAME, used.full(), self._value(key_ref, v))

    def unwrap(self, wrapped: WrappedKey, aad: bytes) -> bytes:
        key_ref = wrapped.key_ref
        if wrapped.backend != NAME:
            raise BackendError(NAME, key_ref, f"it names the backend {wrapped.backend}")
        kid = self._check_trusted(key_ref)
        if kid.version is None:
            raise BackendError(NAME, key_ref, "the key reference names no key version")
        v = self._call(kid, "unwrapkey", {"alg": ALGORITHM, "value": c.b64url(bytes(wrapped.blob))})
        plain = unbind(self._value(key_ref, v), aad)
        if plain is None:
            raise BackendError(NAME, key_ref, "the unwrapped value is bound to another key id (altered, or moved)")
        return plain

    def health(self) -> c.BackendHealth:
        key = self.key.full()
        try:
            v = self._call(self.key, None, None)
        except BackendError as e:
            return c.BackendHealth(NAME, key, False, c.UNKNOWN, str(e))
        jwk, attrs = v.get("key") or {}, v.get("attributes") or {}
        kty = jwk.get("kty") or "unknown"
        protection = c.HSM if kty.endswith("-HSM") else c.SOFTWARE
        ops = jwk.get("key_ops") or []
        problems = []
        if not kty.startswith("RSA"):
            problems.append(f"the key type is {kty}, not RSA or RSA-HSM")
        if "wrapKey" not in ops or "unwrapKey" not in ops:
            problems.append("the key does not permit wrapKey and unwrapKey")
        if attrs.get("enabled") is not True:
            problems.append("the key is not enabled")
        if attrs.get("exportable") is True:
            problems.append("the key is exportable: its material could leave the vault")
        version = (jwk.get("kid") or "?").rsplit("/", 1)[-1]
        return c.checked(self, key, protection, problems,
                         f"enabled {kty} key, current version {version}, signed in by "
                         f"{self.settings.credential.words}")
