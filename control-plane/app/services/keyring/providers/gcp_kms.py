# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Google Cloud KMS over its REST API (the core's `gcp_kms.rs`): `encrypt` and
`decrypt` of a symmetric `ENCRYPT_DECRYPT` CryptoKey, the root AAD as
additional authenticated data, CRC32C checksums sent and verified on every
call. Credentials: a service account key, an authorized user or an external
account (workload identity federation, a file- or URL-sourced subject token)
from `BRUTOR_KEYRING_GCP_CREDENTIALS_FILE`; without one, the metadata
server. Every address it reaches is one of its configuration's
(`first_party_http`, service `keyring-gcp-kms`).
"""

from __future__ import annotations

import base64
import json
import time
from typing import List, Optional

from app.services.first_party_http import first_party_client
from app.services.keyring.backend import WrappedKey
from app.services.keyring.errors import BackendError
from app.services.keyring.providers import _common as c

NAME = "gcp-kms"
KMS_SCOPE = "https://www.googleapis.com/auth/cloudkms"
PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
METADATA_TOKEN_URL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
_PROTECTION = {"HSM": c.HSM, "SOFTWARE": c.SOFTWARE, "EXTERNAL": c.EXTERNAL, "EXTERNAL_VPC": c.EXTERNAL}


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def parse_credentials(text: str) -> dict:
    """The credentials of a credentials file; the core's rules and messages."""
    try:
        v = json.loads(text)
    except ValueError:
        raise ValueError("the credentials file is not JSON") from None
    kind = v.get("type") if isinstance(v, dict) else None
    if kind == "service_account":
        for k in ("private_key", "client_email"):
            if not v.get(k):
                raise ValueError(f"the service account key has no {k}")
        return {"kind": "service account", "email": v["client_email"], "key": v["private_key"],
                "token_uri": v.get("token_uri") or "https://oauth2.googleapis.com/token"}
    if kind == "authorized_user":
        for k in ("client_id", "client_secret", "refresh_token"):
            if not v.get(k):
                raise ValueError(f"the authorized user has no {k}")
        return {"kind": "authorized user", "client_id": v["client_id"], "client_secret": v["client_secret"],
                "refresh_token": v["refresh_token"],
                "token_uri": v.get("token_uri") or "https://oauth2.googleapis.com/token"}
    if kind == "external_account":
        cs = v.get("credential_source")
        if not isinstance(cs, dict):
            raise ValueError("the external account has no credential_source")
        if "environment_id" in cs:
            raise ValueError("an AWS-sourced external account is not taken: on AWS, use AWS KMS, or a file- or "
                             "URL-sourced subject token")
        if "executable" in cs:
            raise ValueError("an executable-sourced external account is not taken: the keyring runs no command; "
                             "use a file- or URL-sourced subject token")
        fmt = cs.get("format") or {}
        if fmt.get("type") == "json":
            field_name = fmt.get("subject_token_field_name")
            if not field_name:
                raise ValueError("format json needs subject_token_field_name")
        elif fmt.get("type") in (None, "text"):
            field_name = None
        else:
            raise ValueError(f"the subject token format {fmt.get('type')} is not json or text")
        if cs.get("file"):
            source = {"file": cs["file"]}
        elif cs.get("url"):
            source = {"url": cs["url"], "headers": {k: v2 for k, v2 in (cs.get("headers") or {}).items()
                                                    if isinstance(v2, str)}}
        else:
            raise ValueError("the external account's credential_source has neither file nor url")
        for k in ("audience", "subject_token_type"):
            if not v.get(k):
                raise ValueError(f"the external account has no {k}")
        return {"kind": "workload identity federation", "audience": v["audience"],
                "subject_token_type": v["subject_token_type"],
                "token_url": v.get("token_url") or "https://sts.googleapis.com/v1/token",
                "impersonation_url": v.get("service_account_impersonation_url"), "source": source,
                "field": field_name}
    raise ValueError(f"the credentials file's type {kind or '(none)'!r} is not service_account, authorized_user or "
                     "external_account")


class GcpKms:
    name = NAME

    def __init__(self, settings, *, fixed_token: Optional[str] = None):
        """`fixed_token`: a backend that sends that token (the contract
        tests against a recorded API)."""
        self.settings = settings
        if fixed_token is not None:
            self._creds = {"kind": "fixed token", "token": fixed_token}
        elif settings.credentials_file:
            try:
                with open(settings.credentials_file, encoding="utf-8") as f:
                    self._creds = parse_credentials(f.read())
            except OSError:
                raise BackendError(NAME, settings.key, f"{settings.credentials_file} does not read") from None
            except ValueError as e:
                raise BackendError(NAME, settings.key, str(e)) from None
        else:
            self._creds = {"kind": "metadata server"}
        self.trusted: List[str] = [*settings.previous, settings.key]
        self._tokens = c.TokenCache()
        from app.services.keyring.providers import track

        track(self)
        self._http = first_party_client("keyring-gcp-kms", timeout=c.REQUEST_TIMEOUT, follow_redirects=False)

    def __repr__(self) -> str:
        return f"GcpKms(key={self.settings.key!r}, credentials={self._creds['kind']!r})"

    def origins(self) -> List[str]:
        out = [self.settings.endpoint]
        kind = self._creds["kind"]
        if kind == "metadata server":
            out.append(METADATA_TOKEN_URL)
        elif kind in ("service account", "authorized user"):
            out.append(self._creds["token_uri"])
        elif kind == "workload identity federation":
            out.append(self._creds["token_url"])
            if self._creds["impersonation_url"]:
                out.append(self._creds["impersonation_url"])
            if "url" in self._creds["source"]:
                out.append(self._creds["source"]["url"])
        return out

    # --- tokens -----------------------------------------------------------------------------

    def _post_form(self, url: str, form: dict) -> dict:
        return c.json_of(NAME, self.settings.key, c.send(NAME, self._http, self.settings.key, "POST", url, data=form))

    def _fetch_token(self):
        cr = self._creds
        kind = cr["kind"]
        if kind == "fixed token":
            return cr["token"], 3600
        if kind == "metadata server":
            v = c.json_of(NAME, self.settings.key, c.send(NAME, self._http, self.settings.key, "GET",
                                                          METADATA_TOKEN_URL, params={"scopes": KMS_SCOPE},
                                                          headers={"Metadata-Flavor": "Google"}))
        elif kind == "service account":
            now = int(time.time())
            try:
                assertion = c.sign_rs256(cr["key"], {"alg": "RS256", "typ": "JWT"},
                                         {"iss": cr["email"], "scope": KMS_SCOPE, "aud": cr["token_uri"], "iat": now,
                                          "exp": now + 3600})
            except ValueError as e:
                raise BackendError(NAME, self.settings.key, str(e)) from None
            v = self._post_form(cr["token_uri"], {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                                                  "assertion": assertion})
        elif kind == "authorized user":
            v = self._post_form(cr["token_uri"], {"grant_type": "refresh_token", "client_id": cr["client_id"],
                                                  "client_secret": cr["client_secret"],
                                                  "refresh_token": cr["refresh_token"]})
        else:
            subject = self._subject_token()
            scope = PLATFORM_SCOPE if cr["impersonation_url"] else KMS_SCOPE
            v = self._post_form(cr["token_url"], {
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "audience": cr["audience"],
                "scope": scope, "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "subject_token": subject, "subject_token_type": cr["subject_token_type"]})
            if cr["impersonation_url"]:
                federated = v.get("access_token")
                if not federated:
                    raise BackendError(NAME, self.settings.key, "the token answer has no access_token")
                v2 = c.json_of(NAME, self.settings.key, c.send(
                    NAME, self._http, self.settings.key, "POST", cr["impersonation_url"],
                    headers={"Authorization": f"Bearer {federated}"},
                    json={"scope": [KMS_SCOPE], "lifetime": "3600s"}))
                if not v2.get("accessToken"):
                    raise BackendError(NAME, self.settings.key, "generateAccessToken returned no accessToken")
                return v2["accessToken"], 3600
        token = v.get("access_token")
        if not token:
            raise BackendError(NAME, self.settings.key, "the token answer has no access_token")
        return token, c.expires_in(v)

    def _subject_token(self) -> str:
        source, field_name = self._creds["source"], self._creds["field"]
        if "file" in source:
            try:
                with open(source["file"], encoding="utf-8") as f:
                    raw = f.read()
            except OSError:
                raise BackendError(NAME, self.settings.key,
                                   f"the subject token file {source['file']} does not read") from None
        else:
            r = c.send(NAME, self._http, self.settings.key, "GET", source["url"], headers=source["headers"])
            if not 200 <= r.status_code < 300:
                raise c.status_error(NAME, self.settings.key, r.status_code, r.content)
            raw = r.text
        if field_name:
            try:
                token = json.loads(raw).get(field_name)
            except (ValueError, AttributeError):
                token = None
            if not isinstance(token, str):
                raise BackendError(NAME, self.settings.key, f"the subject token has no field {field_name}")
        else:
            token = raw.strip()
        if not token:
            raise BackendError(NAME, self.settings.key, "the subject token is empty")
        return token

    # --- calls ------------------------------------------------------------------------------

    def _call(self, name: str, verb: Optional[str], body: Optional[dict]) -> dict:
        url = f"{self.settings.endpoint}/v1/{name}" + (f":{verb}" if verb else "")
        for attempt in range(2):
            token = self._tokens.get(self._fetch_token)
            headers = {"Authorization": f"Bearer {token}"}
            r = c.send(NAME, self._http, name, "POST" if body is not None else "GET", url, headers=headers,
                       **({"json": body} if body is not None else {}))
            if r.status_code == 401 and attempt == 0:
                self._tokens.clear()
                continue
            return c.json_of(NAME, name, r)
        raise BackendError(NAME, name, "the access token was refused twice")

    def _check_trusted(self, key_ref: str) -> None:
        if key_ref not in self.trusted:
            raise BackendError(NAME, key_ref, f"the key is neither the configured one ({self.settings.key}) nor "
                                              "listed in BRUTOR_KEYRING_GCP_KMS_PREVIOUS_KEYS")

    @staticmethod
    def _crc(v: dict, name: str) -> Optional[int]:
        raw = v.get(name)
        try:
            return int(raw) if raw is not None else None
        except (TypeError, ValueError):
            return None

    def _decode(self, key_ref: str, v: dict, name: str) -> bytes:
        text = v.get(name)
        if not isinstance(text, str):
            raise BackendError(NAME, key_ref, f"the answer has no {name}")
        try:
            return base64.b64decode(text, validate=True)
        except ValueError:
            raise BackendError(NAME, key_ref, f"the answer's {name} is not base64") from None

    def default_key_ref(self) -> str:
        return self.settings.key

    def wrap(self, key_ref: str, plaintext: bytes, aad: bytes) -> WrappedKey:
        self._check_trusted(key_ref)
        v = self._call(key_ref, "encrypt", {
            "plaintext": _b64(plaintext), "additionalAuthenticatedData": _b64(aad),
            "plaintextCrc32c": str(c.crc32c(plaintext)), "additionalAuthenticatedDataCrc32c": str(c.crc32c(aad))})
        if v.get("verifiedPlaintextCrc32c") is not True or v.get("verifiedAdditionalAuthenticatedDataCrc32c") is not True:
            raise BackendError(NAME, key_ref, "Cloud KMS did not verify the request's checksums")
        blob = self._decode(key_ref, v, "ciphertext")
        if self._crc(v, "ciphertextCrc32c") != c.crc32c(blob):
            raise BackendError(NAME, key_ref, "the ciphertext's checksum does not match (altered on the way)")
        version = v.get("name") or ""
        if not version.startswith(f"{key_ref}/cryptoKeyVersions/"):
            raise BackendError(NAME, key_ref, f"encrypt answered for another key ({version})")
        return WrappedKey(NAME, key_ref, blob)

    def unwrap(self, wrapped: WrappedKey, aad: bytes) -> bytes:
        key_ref = wrapped.key_ref
        if wrapped.backend != NAME:
            raise BackendError(NAME, key_ref, f"it names the backend {wrapped.backend}")
        self._check_trusted(key_ref)
        blob = bytes(wrapped.blob)
        v = self._call(key_ref, "decrypt", {
            "ciphertext": _b64(blob), "additionalAuthenticatedData": _b64(aad),
            "ciphertextCrc32c": str(c.crc32c(blob)), "additionalAuthenticatedDataCrc32c": str(c.crc32c(aad))})
        plain = self._decode(key_ref, v, "plaintext")
        if self._crc(v, "plaintextCrc32c") != c.crc32c(plain):
            raise BackendError(NAME, key_ref, "the plaintext's checksum does not match (altered on the way)")
        return plain

    def health(self) -> c.BackendHealth:
        key = self.settings.key
        try:
            v = self._call(key, None, None)
        except BackendError as e:
            return c.BackendHealth(NAME, key, False, c.UNKNOWN, str(e))
        primary = v.get("primary") or {}
        level = primary.get("protectionLevel")
        problems = []
        if v.get("purpose") != "ENCRYPT_DECRYPT":
            problems.append(f"its purpose is {v.get('purpose') or 'unknown'}, not ENCRYPT_DECRYPT")
        if primary.get("state") != "ENABLED":
            problems.append(f"its primary version is {primary.get('state') or 'missing'}")
        version = (primary.get("name") or "?").rsplit("/", 1)[-1]
        return c.checked(self, key, _PROTECTION.get(level, c.UNKNOWN), problems,
                         f"ENCRYPT_DECRYPT key, primary version {version} enabled ({level or '?'}), signed in by "
                         f"{self._creds['kind']}")
