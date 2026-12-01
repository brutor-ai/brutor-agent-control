# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The provider key backends and their configuration: the core's
(`crates/brutor-keyring/src/providers/`) in Python. The Control Plane
writes the key table (it stages new versions and re-wraps roots) and loads
the keyring itself, so it wraps and unwraps under exactly the same backends
and writes exactly the same blobs; the published vectors
(`vectors/backends-v1.json`) and the cross-language tests hold the two to
one format.

| Backend | Name | Key reference | Blob |
|---|---|---|---|
| AWS KMS | `aws-kms` | the key's ARN | `Encrypt`'s `CiphertextBlob`, encryption context `{"brutor-keyring": base64url(aad)}` |
| Google Cloud KMS | `gcp-kms` | the CryptoKey's resource name | `encrypt`'s `ciphertext`, the AAD as additional authenticated data |
| Azure Key Vault | `azure-key-vault` | the key's URL with its version | `wrapKey`'s value (RSA-OAEP-256) of `root ‖ SHA-256(aad)` |
| Vault Transit | `vault-transit` | `<mount>/keys/<name>` | the `vault:v<n>:…` ciphertext, the AAD as associated data |
| PKCS#11 | `pkcs11` | a PKCS#11 URI | `0x01 ‖ iv ‖ ciphertext ‖ tag` of `CKM_AES_GCM` |

A backend unwraps only under its configured key and the keys listed as
previous; any other key reference in the key table is refused, so whoever
can write the key table cannot point a version at a key of their own.
"""

from __future__ import annotations

import threading
import time
import weakref
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from app.services.keyring.backend import Backends, KeyBackend
from app.services.keyring.errors import BackendError, KeyringError
from app.services.keyring.local import LOCAL
from app.services.keyring.providers._common import HSM, AzureKeyId, BackendHealth, Pkcs11Uri

AWS_KMS, GCP_KMS, AZURE_KEY_VAULT, KR_VAULT_TRANSIT, PKCS11 = (
    "aws-kms", "gcp-kms", "azure-key-vault", "vault-transit", "pkcs11")
NAMES = (LOCAL, AWS_KMS, GCP_KMS, AZURE_KEY_VAULT, KR_VAULT_TRANSIT, PKCS11)

BACKEND = "BRUTOR_KEYRING_BACKEND"
REQUIRE_HSM = "BRUTOR_KEYRING_REQUIRE_HSM_ENABLED"
HEALTH_SECS = "BRUTOR_KEYRING_BACKEND_HEALTH_SECS"
AWS_KMS_KEY_ID = "BRUTOR_KEYRING_AWS_KMS_KEY_ID"
AWS_KMS_REGION = "BRUTOR_KEYRING_AWS_KMS_REGION"
AWS_KMS_ENDPOINT = "BRUTOR_KEYRING_AWS_KMS_ENDPOINT"
AWS_KMS_PREVIOUS_KEYS = "BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS"
GCP_KMS_KEY = "BRUTOR_KEYRING_GCP_KMS_KEY"
GCP_KMS_ENDPOINT = "BRUTOR_KEYRING_GCP_KMS_ENDPOINT"
GCP_CREDENTIALS_FILE = "BRUTOR_KEYRING_GCP_CREDENTIALS_FILE"
GCP_KMS_PREVIOUS_KEYS = "BRUTOR_KEYRING_GCP_KMS_PREVIOUS_KEYS"
KR_AZURE_KEY_ID = "BRUTOR_KEYRING_AZURE_KEY_ID"
KR_AZURE_TENANT_ID = "BRUTOR_KEYRING_AZURE_TENANT_ID"
KR_AZURE_CLIENT_ID = "BRUTOR_KEYRING_AZURE_CLIENT_ID"
KR_AZURE_CLIENT_SECRET = "BRUTOR_KEYRING_AZURE_CLIENT_SECRET"
KR_AZURE_CLIENT_CERTIFICATE_FILE = "BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE"
KR_AZURE_FEDERATED_TOKEN_FILE = "BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE"
KR_AZURE_AUTHORITY_HOST = "BRUTOR_KEYRING_AZURE_AUTHORITY_HOST"
KR_AZURE_PREVIOUS_KEYS = "BRUTOR_KEYRING_AZURE_PREVIOUS_KEYS"
IDENTITY_ENDPOINT = "IDENTITY_ENDPOINT"
IDENTITY_HEADER = "IDENTITY_HEADER"
KR_VAULT_ADDR = "BRUTOR_KEYRING_VAULT_ADDR"
KR_VAULT_NAMESPACE = "BRUTOR_KEYRING_VAULT_NAMESPACE"
KR_VAULT_TRANSIT_MOUNT = "BRUTOR_KEYRING_VAULT_TRANSIT_MOUNT"
KR_VAULT_TRANSIT_KEY = "BRUTOR_KEYRING_VAULT_TRANSIT_KEY"
KR_VAULT_TOKEN = "BRUTOR_KEYRING_VAULT_TOKEN"
KR_VAULT_TOKEN_FILE = "BRUTOR_KEYRING_VAULT_TOKEN_FILE"
KR_VAULT_APPROLE_ROLE_ID = "BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID"
KR_VAULT_APPROLE_SECRET_ID_FILE = "BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE"
KR_VAULT_KUBERNETES_ROLE = "BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE"
KR_VAULT_KUBERNETES_TOKEN_FILE = "BRUTOR_KEYRING_VAULT_KUBERNETES_TOKEN_FILE"
KR_VAULT_AUTH_MOUNT = "BRUTOR_KEYRING_VAULT_AUTH_MOUNT"
KR_VAULT_PREVIOUS_KEYS = "BRUTOR_KEYRING_VAULT_PREVIOUS_KEYS"
PKCS11_MODULE = "BRUTOR_KEYRING_PKCS11_MODULE"
PKCS11_KEY = "BRUTOR_KEYRING_PKCS11_KEY"
PKCS11_PIN = "BRUTOR_KEYRING_PKCS11_PIN"
PKCS11_PIN_FILE = "BRUTOR_KEYRING_PKCS11_PIN_FILE"
PKCS11_PREVIOUS_KEYS = "BRUTOR_KEYRING_PKCS11_PREVIOUS_KEYS"

#: Every variable `Settings.read` reads, in the core's order (`ENV_NAMES`).
ENV_NAMES = (
    BACKEND, REQUIRE_HSM, HEALTH_SECS,
    AWS_KMS_KEY_ID, AWS_KMS_REGION, AWS_KMS_ENDPOINT, AWS_KMS_PREVIOUS_KEYS,
    GCP_KMS_KEY, GCP_KMS_ENDPOINT, GCP_CREDENTIALS_FILE, GCP_KMS_PREVIOUS_KEYS,
    KR_AZURE_KEY_ID, KR_AZURE_TENANT_ID, KR_AZURE_CLIENT_ID, KR_AZURE_CLIENT_SECRET, KR_AZURE_CLIENT_CERTIFICATE_FILE,
    KR_AZURE_FEDERATED_TOKEN_FILE, KR_AZURE_AUTHORITY_HOST, KR_AZURE_PREVIOUS_KEYS, IDENTITY_ENDPOINT, IDENTITY_HEADER,
    KR_VAULT_ADDR, KR_VAULT_NAMESPACE, KR_VAULT_TRANSIT_MOUNT, KR_VAULT_TRANSIT_KEY, KR_VAULT_TOKEN, KR_VAULT_TOKEN_FILE,
    KR_VAULT_APPROLE_ROLE_ID, KR_VAULT_APPROLE_SECRET_ID_FILE, KR_VAULT_KUBERNETES_ROLE, KR_VAULT_KUBERNETES_TOKEN_FILE,
    KR_VAULT_AUTH_MOUNT, KR_VAULT_PREVIOUS_KEYS,
    PKCS11_MODULE, PKCS11_KEY, PKCS11_PIN, PKCS11_PIN_FILE, PKCS11_PREVIOUS_KEYS,
)

DEFAULT_HEALTH_SECS, MIN_HEALTH_SECS, MAX_HEALTH_SECS = 60, 10, 3600
DEFAULT_KUBERNETES_TOKEN_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/token"

Lookup = Callable[[str], Optional[str]]


class ConfigError(KeyringError):
    """The backend configuration is refused; names the variable, never a
    secret's value."""


@dataclass(frozen=True)
class AwsKmsSettings:
    key_id: str
    region: Optional[str] = None
    endpoint: Optional[str] = None
    previous: Tuple[str, ...] = ()


@dataclass(frozen=True)
class GcpKmsSettings:
    key: str
    endpoint: str = "https://cloudkms.googleapis.com"
    credentials_file: Optional[str] = None
    previous: Tuple[str, ...] = ()


@dataclass(frozen=True)
class AzureCredential:
    """`kind`: client_secret, client_certificate, federated_token or managed_identity."""

    kind: str
    tenant_id: Optional[str] = None
    client_id: Optional[str] = None
    secret: Optional[str] = field(default=None, repr=False)
    file: Optional[str] = None
    endpoint: Optional[Tuple[str, str]] = field(default=None, repr=False)

    @property
    def words(self) -> str:
        return self.kind.replace("_", " ")


@dataclass(frozen=True)
class AzureKeyVaultSettings:
    key_id: str
    credential: AzureCredential
    authority_host: str = "https://login.microsoftonline.com"
    previous: Tuple[str, ...] = ()


@dataclass(frozen=True)
class VaultAuth:
    """`kind`: token, token_file, approle or kubernetes."""

    kind: str
    token: Optional[str] = field(default=None, repr=False)
    file: Optional[str] = None
    mount: Optional[str] = None
    role: Optional[str] = None

    @property
    def words(self) -> str:
        return self.kind.replace("_", " ")


@dataclass(frozen=True)
class VaultTransitSettings:
    addr: str
    key: str
    auth: VaultAuth
    mount: str = "transit"
    namespace: Optional[str] = None
    previous: Tuple[str, ...] = ()


@dataclass(frozen=True)
class Pkcs11Settings:
    module: str
    key: Pkcs11Uri
    pin: str = field(repr=False)
    previous: Tuple[Pkcs11Uri, ...] = ()


@dataclass(frozen=True)
class Settings:
    active: str = LOCAL
    require_hsm: bool = False
    health_every: int = DEFAULT_HEALTH_SECS
    aws_kms: Optional[AwsKmsSettings] = None
    gcp_kms: Optional[GcpKmsSettings] = None
    azure_key_vault: Optional[AzureKeyVaultSettings] = None
    vault_transit: Optional[VaultTransitSettings] = None
    pkcs11: Optional[Pkcs11Settings] = None

    def configured(self) -> List[str]:
        out = []
        for name, s in ((AWS_KMS, self.aws_kms), (GCP_KMS, self.gcp_kms), (AZURE_KEY_VAULT, self.azure_key_vault),
                        (KR_VAULT_TRANSIT, self.vault_transit), (PKCS11, self.pkcs11)):
            if s is not None:
                out.append(name)
        return out

    @classmethod
    def read(cls, lookup: Lookup) -> "Settings":
        """Read and check the configuration, before anything is reached:
        the core's rules (`Settings::read`), with its messages."""
        return _Reader(lookup).settings()


def valid_gcp_key(name: str) -> bool:
    parts = name.split("/")
    return (len(parts) == 8 and parts[0] == "projects" and parts[2] == "locations" and parts[4] == "keyRings"
            and parts[6] == "cryptoKeys"
            and all(parts[i] and all(c.isascii() and (c.isalnum() or c in "-_") for c in parts[i])
                    for i in (1, 3, 5, 7)))


def _valid_vault_path(name: str, slashes: bool) -> bool:
    return (bool(name) and not name.startswith("/") and not name.endswith("/") and "//" not in name
            and all(c.isascii() and (c.isalnum() or c in "-_." or (slashes and c == "/")) for c in name))


def vault_transit_ref_parts(key_ref: str) -> Optional[Tuple[str, str]]:
    if "/keys/" not in key_ref:
        return None
    mount, name = key_ref.rsplit("/keys/", 1)
    return (mount, name) if _valid_vault_path(mount, True) and _valid_vault_path(name, False) else None


class _Reader:
    def __init__(self, lookup: Lookup):
        self._lookup = lookup

    def get(self, name: str) -> Optional[str]:
        v = self._lookup(name)
        v = v.strip() if v is not None else None
        return v or None

    def list(self, name: str) -> List[str]:
        v = self.get(name)
        return [s.strip() for s in v.split(",") if s.strip()] if v else []

    @staticmethod
    def url(name: str, value: str, allow_http: bool) -> str:
        lower = value.lower()
        ok = lower.startswith("https://") or (allow_http and lower.startswith("http://"))
        if not ok or any(c.isspace() for c in value) or len(value) < 9:
            raise ConfigError(f"{name} is not valid: it must be an "
                              f"{'http:// or https://' if allow_http else 'https://'} URL")
        return value.rstrip("/")

    @staticmethod
    def readable(name: str, path: str) -> None:
        import os

        if not os.path.isfile(path):
            raise ConfigError(f"{name}: {path} is not a readable file")

    def stray(self, key: str, others: Sequence[str]) -> None:
        for name in others:
            if self.get(name) is not None:
                raise ConfigError(f"{name} is set and {key} is not: set {key} too, or unset {name}")

    def settings(self) -> Settings:
        active = (self.get(BACKEND) or LOCAL).lower()
        if active not in NAMES:
            raise ConfigError(f"{BACKEND} is not valid: it must be one of {', '.join(NAMES)}")
        require_hsm = False
        raw = self.get(REQUIRE_HSM)
        if raw is not None:
            low = raw.lower()
            if low not in ("true", "1", "yes", "on", "false", "0", "no", "off"):
                raise ConfigError(f"{REQUIRE_HSM} is not valid: it must be one of true, false, 1, 0, yes, no, on, off")
            require_hsm = low in ("true", "1", "yes", "on")
        health = DEFAULT_HEALTH_SECS
        raw = self.get(HEALTH_SECS)
        if raw is not None:
            if not raw.isdigit() or not MIN_HEALTH_SECS <= int(raw) <= MAX_HEALTH_SECS:
                raise ConfigError(f"{HEALTH_SECS} is not valid: it must be a whole number of seconds, "
                                  f"{MIN_HEALTH_SECS} to {MAX_HEALTH_SECS}")
            health = int(raw)
        s = Settings(active=active, require_hsm=require_hsm, health_every=health, aws_kms=self.aws(),
                     gcp_kms=self.gcp(), azure_key_vault=self.azure(), vault_transit=self.vault(),
                     pkcs11=self.pkcs11())
        if s.active != LOCAL and s.active not in s.configured():
            key = {AWS_KMS: AWS_KMS_KEY_ID, GCP_KMS: GCP_KMS_KEY, AZURE_KEY_VAULT: KR_AZURE_KEY_ID,
                   KR_VAULT_TRANSIT: KR_VAULT_TRANSIT_KEY}.get(s.active, PKCS11_KEY)
            raise ConfigError(f"{BACKEND} is {s.active}, and that backend is not configured: set its key ({key})")
        if s.require_hsm and s.active == LOCAL:
            raise ConfigError(f"{REQUIRE_HSM} is true, and {BACKEND} is local: the local backend keeps its key in "
                              "the process")
        return s

    def aws(self) -> Optional[AwsKmsSettings]:
        key_id = self.get(AWS_KMS_KEY_ID)
        if key_id is None:
            self.stray(AWS_KMS_KEY_ID, (AWS_KMS_REGION, AWS_KMS_ENDPOINT, AWS_KMS_PREVIOUS_KEYS))
            return None
        previous = self.list(AWS_KMS_PREVIOUS_KEYS)
        for p in previous:
            if not p.startswith("arn:") or ":key/" not in p:
                raise ConfigError(f"{AWS_KMS_PREVIOUS_KEYS} is not valid: each entry is a key ARN "
                                  "(arn:<partition>:kms:<region>:<account>:key/<id>)")
        endpoint = self.get(AWS_KMS_ENDPOINT)
        return AwsKmsSettings(key_id, self.get(AWS_KMS_REGION),
                              self.url(AWS_KMS_ENDPOINT, endpoint, True) if endpoint else None, tuple(previous))

    def gcp(self) -> Optional[GcpKmsSettings]:
        key = self.get(GCP_KMS_KEY)
        if key is None:
            self.stray(GCP_KMS_KEY, (GCP_KMS_ENDPOINT, GCP_CREDENTIALS_FILE, GCP_KMS_PREVIOUS_KEYS))
            return None
        if not valid_gcp_key(key):
            raise ConfigError(f"{GCP_KMS_KEY} is not valid: it must be projects/<project>/locations/<location>/"
                              "keyRings/<ring>/cryptoKeys/<key>")
        previous = self.list(GCP_KMS_PREVIOUS_KEYS)
        for p in previous:
            if not valid_gcp_key(p):
                raise ConfigError(f"{GCP_KMS_PREVIOUS_KEYS} is not valid: {p} is not a CryptoKey resource name")
        creds = self.get(GCP_CREDENTIALS_FILE)
        if creds is not None:
            self.readable(GCP_CREDENTIALS_FILE, creds)
        endpoint = self.get(GCP_KMS_ENDPOINT)
        return GcpKmsSettings(key, self.url(GCP_KMS_ENDPOINT, endpoint, True) if endpoint
                              else "https://cloudkms.googleapis.com", creds, tuple(previous))

    def azure(self) -> Optional[AzureKeyVaultSettings]:
        names = (KR_AZURE_TENANT_ID, KR_AZURE_CLIENT_ID, KR_AZURE_CLIENT_SECRET, KR_AZURE_CLIENT_CERTIFICATE_FILE,
                 KR_AZURE_FEDERATED_TOKEN_FILE, KR_AZURE_AUTHORITY_HOST, KR_AZURE_PREVIOUS_KEYS)
        key_id = self.get(KR_AZURE_KEY_ID)
        if key_id is None:
            self.stray(KR_AZURE_KEY_ID, names)
            return None
        key_id = self.url(KR_AZURE_KEY_ID, key_id, False)
        if AzureKeyId.parse(key_id) is None:
            raise ConfigError(f"{KR_AZURE_KEY_ID} is not valid: it must be https://<vault>/keys/<name>, optionally "
                              "with /<version>")
        previous = self.list(KR_AZURE_PREVIOUS_KEYS)
        for p in previous:
            if AzureKeyId.parse(p) is None:
                raise ConfigError(f"{KR_AZURE_PREVIOUS_KEYS} is not valid: {p} is not a key URL "
                                  "(https://<vault>/keys/<name>[/<version>])")
        tenant, client = self.get(KR_AZURE_TENANT_ID), self.get(KR_AZURE_CLIENT_ID)
        secret, cert, federated = (self.get(KR_AZURE_CLIENT_SECRET), self.get(KR_AZURE_CLIENT_CERTIFICATE_FILE),
                                   self.get(KR_AZURE_FEDERATED_TOKEN_FILE))
        if sum(x is not None for x in (secret, cert, federated)) > 1:
            raise ConfigError(f"{KR_AZURE_CLIENT_SECRET}, {KR_AZURE_CLIENT_CERTIFICATE_FILE} and "
                              f"{KR_AZURE_FEDERATED_TOKEN_FILE} are three ways to sign in: set one")

        def need(what: str) -> None:
            if tenant is None or client is None:
                raise ConfigError(f"{what} needs {KR_AZURE_TENANT_ID} and {KR_AZURE_CLIENT_ID}")

        if secret is not None:
            need(KR_AZURE_CLIENT_SECRET)
            credential = AzureCredential("client_secret", tenant, client, secret=secret)
        elif cert is not None:
            need(KR_AZURE_CLIENT_CERTIFICATE_FILE)
            self.readable(KR_AZURE_CLIENT_CERTIFICATE_FILE, cert)
            credential = AzureCredential("client_certificate", tenant, client, file=cert)
        elif federated is not None:
            need(KR_AZURE_FEDERATED_TOKEN_FILE)
            credential = AzureCredential("federated_token", tenant, client, file=federated)
        else:
            if tenant is not None:
                raise ConfigError(f"{KR_AZURE_TENANT_ID} is set without a credential: set {KR_AZURE_CLIENT_SECRET}, "
                                  f"{KR_AZURE_CLIENT_CERTIFICATE_FILE} or {KR_AZURE_FEDERATED_TOKEN_FILE} (a managed "
                                  "identity needs no tenant)")
            e, h = self.get(IDENTITY_ENDPOINT), self.get(IDENTITY_HEADER)
            if (e is None) != (h is None):
                raise ConfigError(f"{IDENTITY_ENDPOINT} and {IDENTITY_HEADER} are set together (the platform sets "
                                  "both)")
            endpoint = (self.url(IDENTITY_ENDPOINT, e, True), h) if e is not None and h is not None else None
            credential = AzureCredential("managed_identity", None, client, endpoint=endpoint)
        authority = self.get(KR_AZURE_AUTHORITY_HOST)
        return AzureKeyVaultSettings(key_id, credential,
                                     self.url(KR_AZURE_AUTHORITY_HOST, authority, False) if authority
                                     else "https://login.microsoftonline.com", tuple(previous))

    def vault(self) -> Optional[VaultTransitSettings]:
        names = (KR_VAULT_ADDR, KR_VAULT_NAMESPACE, KR_VAULT_TRANSIT_MOUNT, KR_VAULT_TOKEN, KR_VAULT_TOKEN_FILE,
                 KR_VAULT_APPROLE_ROLE_ID, KR_VAULT_APPROLE_SECRET_ID_FILE, KR_VAULT_KUBERNETES_ROLE,
                 KR_VAULT_KUBERNETES_TOKEN_FILE, KR_VAULT_AUTH_MOUNT, KR_VAULT_PREVIOUS_KEYS)
        key = self.get(KR_VAULT_TRANSIT_KEY)
        if key is None:
            self.stray(KR_VAULT_TRANSIT_KEY, names)
            return None
        addr = self.get(KR_VAULT_ADDR)
        if addr is None:
            raise ConfigError(f"{KR_VAULT_TRANSIT_KEY} needs {KR_VAULT_ADDR}")
        addr = self.url(KR_VAULT_ADDR, addr, True)
        mount = self.get(KR_VAULT_TRANSIT_MOUNT) or "transit"
        if not _valid_vault_path(mount, True) or not _valid_vault_path(key, False):
            raise ConfigError(f"{KR_VAULT_TRANSIT_MOUNT} or {KR_VAULT_TRANSIT_KEY} is not valid: letters, digits, -, _ "
                              "and . (and / between a mount's segments)")
        previous = self.list(KR_VAULT_PREVIOUS_KEYS)
        for p in previous:
            if vault_transit_ref_parts(p) is None:
                raise ConfigError(f"{KR_VAULT_PREVIOUS_KEYS} is not valid: {p} is not <mount>/keys/<name>")
        token, token_file = self.get(KR_VAULT_TOKEN), self.get(KR_VAULT_TOKEN_FILE)
        role_id, k8s_role = self.get(KR_VAULT_APPROLE_ROLE_ID), self.get(KR_VAULT_KUBERNETES_ROLE)
        if sum(x is not None for x in (token, token_file, role_id, k8s_role)) != 1:
            raise ConfigError(f"Vault Transit needs exactly one way to log in: {KR_VAULT_TOKEN}, {KR_VAULT_TOKEN_FILE}, "
                              f"{KR_VAULT_APPROLE_ROLE_ID} (with {KR_VAULT_APPROLE_SECRET_ID_FILE}) or "
                              f"{KR_VAULT_KUBERNETES_ROLE}")
        auth_mount = self.get(KR_VAULT_AUTH_MOUNT)
        if auth_mount is not None and not _valid_vault_path(auth_mount, True):
            raise ConfigError(f"{KR_VAULT_AUTH_MOUNT} is not a valid mount path")
        if token is not None:
            auth = VaultAuth("token", token=token)
        elif token_file is not None:
            auth = VaultAuth("token_file", file=token_file)
        elif role_id is not None:
            secret_file = self.get(KR_VAULT_APPROLE_SECRET_ID_FILE)
            if secret_file is None:
                raise ConfigError(f"{KR_VAULT_APPROLE_ROLE_ID} needs {KR_VAULT_APPROLE_SECRET_ID_FILE}")
            self.readable(KR_VAULT_APPROLE_SECRET_ID_FILE, secret_file)
            auth = VaultAuth("approle", file=secret_file, mount=auth_mount or "approle", role=role_id)
        else:
            auth = VaultAuth("kubernetes", file=self.get(KR_VAULT_KUBERNETES_TOKEN_FILE) or DEFAULT_KUBERNETES_TOKEN_FILE,
                             mount=auth_mount or "kubernetes", role=k8s_role)
        return VaultTransitSettings(addr, key, auth, mount, self.get(KR_VAULT_NAMESPACE), tuple(previous))

    def pkcs11(self) -> Optional[Pkcs11Settings]:
        raw = self.get(PKCS11_KEY)
        if raw is None:
            self.stray(PKCS11_KEY, (PKCS11_MODULE, PKCS11_PIN, PKCS11_PIN_FILE, PKCS11_PREVIOUS_KEYS))
            return None
        try:
            key = Pkcs11Uri.parse(raw)
        except ValueError as e:
            raise ConfigError(f"{PKCS11_KEY} is not valid: {e}") from None
        module = self.get(PKCS11_MODULE)
        if module is None:
            raise ConfigError(f"{PKCS11_KEY} needs {PKCS11_MODULE}")
        self.readable(PKCS11_MODULE, module)
        pin, pin_file = self.get(PKCS11_PIN), self.get(PKCS11_PIN_FILE)
        if pin is not None and pin_file is not None:
            raise ConfigError(f"{PKCS11_PIN} and {PKCS11_PIN_FILE} are both set: set one")
        if pin is None and pin_file is None:
            raise ConfigError(f"{PKCS11_KEY} needs the user PIN: {PKCS11_PIN} or {PKCS11_PIN_FILE}")
        if pin_file is not None:
            self.readable(PKCS11_PIN_FILE, pin_file)
            with open(pin_file, encoding="utf-8") as f:
                pin = f.read().rstrip("\r\n")
        if not pin:
            raise ConfigError(f"the PKCS#11 user PIN ({PKCS11_PIN}) is empty")
        previous = []
        for p in self.list(PKCS11_PREVIOUS_KEYS):
            try:
                previous.append(Pkcs11Uri.parse(p))
            except ValueError as e:
                raise ConfigError(f"{PKCS11_PREVIOUS_KEYS} is not valid: {e}") from None
        return Pkcs11Settings(module, key, pin, tuple(previous))


class ConfiguredBackends:
    """The configured provider backends of this process."""

    def __init__(self, settings: Settings, providers: List[KeyBackend]):
        self.settings = settings
        self.providers = providers

    @classmethod
    def connect(cls, settings: Settings) -> "ConfiguredBackends":
        """Build every configured provider; nothing is checked over the
        network yet (`check_at_start` does)."""
        providers: List[KeyBackend] = []
        if settings.aws_kms is not None:
            from app.services.keyring.providers.aws_kms import AwsKms

            providers.append(AwsKms(settings.aws_kms))
        if settings.gcp_kms is not None:
            from app.services.keyring.providers.gcp_kms import GcpKms

            providers.append(GcpKms(settings.gcp_kms))
        if settings.azure_key_vault is not None:
            from app.services.keyring.providers.azure_kv import AzureKeyVault

            providers.append(AzureKeyVault(settings.azure_key_vault))
        if settings.vault_transit is not None:
            from app.services.keyring.providers.vault_transit import VaultTransit

            providers.append(VaultTransit(settings.vault_transit))
        if settings.pkcs11 is not None:
            from app.services.keyring.providers.pkcs11 import Pkcs11

            providers.append(Pkcs11(settings.pkcs11))
        return cls(settings, providers)

    @property
    def active(self) -> str:
        return self.settings.active

    def backends(self, local: KeyBackend) -> Backends:
        """`local` (always: the bootstrap version, versions not yet
        re-wrapped) and every provider."""
        return Backends([local, *self.providers])

    def provider(self, name: str) -> Optional[KeyBackend]:
        return next((p for p in self.providers if p.name == name), None)

    def check(self) -> List[BackendHealth]:
        return [p.health() for p in self.providers]

    def check_at_start(self) -> List[BackendHealth]:
        """Every provider is healthy and, with `BRUTOR_KEYRING_REQUIRE_HSM_ENABLED`,
        in an HSM; else `ConfigError` naming each backend and why."""
        results = self.check()
        problems = []
        for h in results:
            if not h.healthy:
                problems.append(f"{h.backend}: {h.detail}")
            elif self.settings.require_hsm and h.protection != HSM:
                problems.append(f"{h.backend}: the key is protected as {h.protection}, and {REQUIRE_HSM} is true")
        if problems:
            raise ConfigError("; ".join(problems))
        return results


# --- the process's backends ------------------------------------------------------------------

_lock = threading.Lock()
_configured: Optional[ConfiguredBackends] = None
_health: Dict[str, BackendHealth] = {}
_health_at = 0.0


def _process_vars() -> Dict[str, object]:
    """The registry's definition of each variable the reader reads."""
    from app import env_vars

    return {v.name: v for v in (
        env_vars.BRUTOR_KEYRING_BACKEND,
        env_vars.BRUTOR_KEYRING_REQUIRE_HSM_ENABLED,
        env_vars.BRUTOR_KEYRING_BACKEND_HEALTH_SECS,
        env_vars.BRUTOR_KEYRING_AWS_KMS_KEY_ID,
        env_vars.BRUTOR_KEYRING_AWS_KMS_REGION,
        env_vars.BRUTOR_KEYRING_AWS_KMS_ENDPOINT,
        env_vars.BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS,
        env_vars.BRUTOR_KEYRING_GCP_KMS_KEY,
        env_vars.BRUTOR_KEYRING_GCP_KMS_ENDPOINT,
        env_vars.BRUTOR_KEYRING_GCP_CREDENTIALS_FILE,
        env_vars.BRUTOR_KEYRING_GCP_KMS_PREVIOUS_KEYS,
        env_vars.BRUTOR_KEYRING_AZURE_KEY_ID,
        env_vars.BRUTOR_KEYRING_AZURE_TENANT_ID,
        env_vars.BRUTOR_KEYRING_AZURE_CLIENT_ID,
        env_vars.BRUTOR_KEYRING_AZURE_CLIENT_SECRET,
        env_vars.BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE,
        env_vars.BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE,
        env_vars.BRUTOR_KEYRING_AZURE_AUTHORITY_HOST,
        env_vars.BRUTOR_KEYRING_AZURE_PREVIOUS_KEYS,
        env_vars.IDENTITY_ENDPOINT,
        env_vars.IDENTITY_HEADER,
        env_vars.BRUTOR_KEYRING_VAULT_ADDR,
        env_vars.BRUTOR_KEYRING_VAULT_NAMESPACE,
        env_vars.BRUTOR_KEYRING_VAULT_TRANSIT_MOUNT,
        env_vars.BRUTOR_KEYRING_VAULT_TRANSIT_KEY,
        env_vars.BRUTOR_KEYRING_VAULT_TOKEN,
        env_vars.BRUTOR_KEYRING_VAULT_TOKEN_FILE,
        env_vars.BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID,
        env_vars.BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE,
        env_vars.BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE,
        env_vars.BRUTOR_KEYRING_VAULT_KUBERNETES_TOKEN_FILE,
        env_vars.BRUTOR_KEYRING_VAULT_AUTH_MOUNT,
        env_vars.BRUTOR_KEYRING_VAULT_PREVIOUS_KEYS,
        env_vars.BRUTOR_KEYRING_PKCS11_MODULE,
        env_vars.BRUTOR_KEYRING_PKCS11_KEY,
        env_vars.BRUTOR_KEYRING_PKCS11_PIN,
        env_vars.BRUTOR_KEYRING_PKCS11_PIN_FILE,
        env_vars.BRUTOR_KEYRING_PKCS11_PREVIOUS_KEYS,
    )}


def process_lookup(name: str) -> Optional[str]:
    """A variable through the Control Plane's registry, when the
    environment sets it."""
    var = _process_vars().get(name)
    if var is None:
        raise KeyError(f"{name} is not in the Control Plane's registry")
    # Only what the environment sets: the defaults are the reader's own, so
    # an unconfigured backend's defaults are not "set without its key".
    return var.string() if var.is_set() else None


def configured() -> ConfiguredBackends:
    """The process's backends, read from its configuration once."""
    global _configured
    with _lock:
        if _configured is None:
            _configured = ConfiguredBackends.connect(Settings.read(process_lookup))
        return _configured


def configure(backends: Optional[ConfiguredBackends]) -> None:
    """Replace the process's backends (a test), or forget them (None: read
    again on next use)."""
    global _configured, _health_at
    with _lock:
        _configured = backends
        _health.clear()
        _health_at = 0.0


def health(max_age: Optional[int] = None) -> List[BackendHealth]:
    """Each provider's health, checked at most every
    `BRUTOR_KEYRING_BACKEND_HEALTH_SECS` (or `max_age`)."""
    global _health_at
    backends = configured()
    age = backends.settings.health_every if max_age is None else max_age
    with _lock:
        if _health and time.monotonic() - _health_at < age:
            return [_health[p.name] for p in backends.providers if p.name in _health]
    results = backends.check()
    with _lock:
        _health.clear()
        _health.update({h.backend: h for h in results})
        _health_at = time.monotonic()
    return results


_instances: Dict[str, "weakref.WeakSet"] = {}


def track(backend) -> None:
    """Record a REST backend instance: its first-party service reaches the
    origins of the live instances of its kind and no other."""
    with _lock:
        _instances.setdefault(backend.name, weakref.WeakSet()).add(backend)


def origins_of(name: str) -> List[str]:
    """The configured origins of the live backends `name` (their
    first-party service's addresses)."""
    with _lock:
        live = list(_instances.get(name, ()))
    out: List[str] = []
    for b in live:
        out.extend(b.origins())
    return out


def _register_services() -> None:
    from app.services.first_party_http import register_service

    register_service("keyring-gcp-kms", lambda: origins_of(GCP_KMS))
    register_service("keyring-azure-key-vault", lambda: origins_of(AZURE_KEY_VAULT))
    register_service("keyring-vault-transit", lambda: origins_of(KR_VAULT_TRANSIT))


_register_services()

__all__ = ["BackendError", "BackendHealth", "ConfigError", "ConfiguredBackends", "ENV_NAMES", "NAMES", "Settings",
           "configure", "configured", "health"]
