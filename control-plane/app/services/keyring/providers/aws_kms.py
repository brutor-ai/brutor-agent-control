# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
AWS KMS: a symmetric KMS key wraps the roots with `Encrypt` and unwraps them
with `Decrypt`, the root AAD bound as the encryption context
`{"brutor-keyring": base64url(aad)}` (the core's `aws_kms.rs`). A `Decrypt`
names the key it expects, so KMS itself refuses a blob under another key.
The credentials are boto3's chain (environment, profile, web identity, the
ECS task role, the instance role).
"""

from __future__ import annotations

import threading
from typing import Dict, List, Optional

from app.services.keyring.errors import BackendError
from app.services.keyring.backend import WrappedKey
from app.services.keyring.providers._common import EXTERNAL, HSM, UNKNOWN, BackendHealth, b64url, checked

NAME = "aws-kms"
CONTEXT_KEY = "brutor-keyring"
_UNAVAILABLE = {"ThrottlingException", "KMSInternalException", "DependencyTimeoutException",
                "KeyUnavailableException", "CustomKeyStoreInvalidStateException"}


def context_value(aad: bytes) -> str:
    return b64url(aad)


def arn_region(arn: str) -> Optional[str]:
    parts = arn.split(":")
    if len(parts) < 4 or parts[0] != "arn" or parts[2] != "kms" or not parts[3]:
        return None
    return parts[3]


class AwsKms:
    name = NAME

    def __init__(self, settings, client_factory=None):
        """`client_factory(region)` builds a KMS client (tests); by default
        boto3's, verifying against the installation's roots."""
        self.settings = settings
        self._factory = client_factory or self._boto_client
        self._clients: Dict[str, object] = {}
        self._lock = threading.Lock()
        self._region = settings.region or arn_region(settings.key_id)
        described = self._call(settings.key_id, "describe_key", KeyId=settings.key_id)
        self.key_arn = (described.get("KeyMetadata") or {}).get("Arn") or ""
        if not self.key_arn:
            raise BackendError(NAME, settings.key_id, "DescribeKey named no ARN")
        self.trusted: List[str] = [*settings.previous, self.key_arn]

    def __repr__(self) -> str:
        return f"AwsKms(key_arn={self.key_arn!r})"

    def _boto_client(self, region: Optional[str]):
        from botocore.config import Config

        from app.services.outbound_aws import aws_client

        # The installation's trust and outbound policy, and the egress proxy.
        return aws_client("kms", region_name=region, endpoint_url=self.settings.endpoint,
                          config=Config(connect_timeout=10, read_timeout=15, retries={"max_attempts": 3}))

    def _client(self, key_ref: str):
        region = arn_region(key_ref) or self._region
        with self._lock:
            client = self._clients.get(region or "")
            if client is None:
                client = self._factory(region)
                self._clients[region or ""] = client
            return client

    def _call(self, key_ref: str, operation: str, **kwargs) -> dict:
        from botocore.exceptions import BotoCoreError, ClientError, NoRegionError

        from app.services.outbound_policy import as_ourselves

        try:
            client = self._client(key_ref)
            endpoint = getattr(getattr(client, "meta", None), "endpoint_url", None)
            # The installation's own keys: a tenant that binds the key service's host does not stop them.
            with as_ourselves(*([endpoint] if isinstance(endpoint, str) else [])):
                return getattr(client, operation)(**kwargs)
        except ClientError as e:
            error = e.response.get("Error", {})
            code, message = error.get("Code", "unknown"), error.get("Message", "")
            raise BackendError(NAME, key_ref, f"{code}: {message}", unavailable=code in _UNAVAILABLE) from None
        except NoRegionError:
            raise BackendError(NAME, key_ref, "no region: set BRUTOR_KEYRING_AWS_KMS_REGION or use a key ARN") from None
        except BotoCoreError as e:
            raise BackendError(NAME, key_ref, str(e), unavailable=True) from None

    def _check_trusted(self, key_ref: str) -> None:
        if key_ref not in self.trusted:
            raise BackendError(NAME, key_ref, f"the key is neither the configured one ({self.key_arn}) nor listed in "
                                              "BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS")

    def default_key_ref(self) -> str:
        return self.key_arn

    def origins(self) -> List[str]:
        return []

    def wrap(self, key_ref: str, plaintext: bytes, aad: bytes) -> WrappedKey:
        self._check_trusted(key_ref)
        out = self._call(key_ref, "encrypt", KeyId=key_ref, Plaintext=plaintext,
                         EncryptionContext={CONTEXT_KEY: context_value(aad)})
        if out.get("KeyId", key_ref) != key_ref:
            raise BackendError(NAME, key_ref, f"Encrypt used another key ({out.get('KeyId')})")
        blob = out.get("CiphertextBlob")
        if not blob:
            raise BackendError(NAME, key_ref, "Encrypt returned no ciphertext")
        return WrappedKey(NAME, key_ref, bytes(blob))

    def unwrap(self, wrapped: WrappedKey, aad: bytes) -> bytes:
        if wrapped.backend != NAME:
            raise BackendError(NAME, wrapped.key_ref, f"it names the backend {wrapped.backend}")
        self._check_trusted(wrapped.key_ref)
        out = self._call(wrapped.key_ref, "decrypt", KeyId=wrapped.key_ref, CiphertextBlob=bytes(wrapped.blob),
                         EncryptionContext={CONTEXT_KEY: context_value(aad)})
        if out.get("KeyId") != wrapped.key_ref:
            raise BackendError(NAME, wrapped.key_ref, "Decrypt used another key")
        plain = out.get("Plaintext")
        if plain is None:
            raise BackendError(NAME, wrapped.key_ref, "Decrypt returned no plaintext")
        return bytes(plain)

    def health(self) -> BackendHealth:
        try:
            m = self._call(self.key_arn, "describe_key", KeyId=self.key_arn).get("KeyMetadata") or {}
        except BackendError as e:
            return BackendHealth(NAME, self.key_arn, False, UNKNOWN, str(e))
        origin = m.get("Origin")
        protection = EXTERNAL if origin == "EXTERNAL_KEY_STORE" else (HSM if origin else UNKNOWN)
        problems = []
        if not m.get("Enabled") or m.get("KeyState") != "Enabled":
            problems.append(f"the key is {m.get('KeyState') or 'not enabled'}")
        if m.get("KeyUsage") != "ENCRYPT_DECRYPT":
            problems.append("its usage is not ENCRYPT_DECRYPT")
        if m.get("KeySpec", m.get("CustomerMasterKeySpec")) != "SYMMETRIC_DEFAULT":
            problems.append("it is not a SYMMETRIC_DEFAULT key")
        return checked(self, self.key_arn, protection, problems,
                       f"enabled SYMMETRIC_DEFAULT key, origin {origin or 'unknown'}, rotation by KMS keeps its ARN")
