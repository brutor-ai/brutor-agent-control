# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What the provider backends share, each the core's (`crates/brutor-keyring/
src/providers/`) in Python: the health result and protection names, the
probe round trip, the HTTP answer classification of the REST backends, the
access-token cache, CRC32C, the key names with a structure (a PKCS#11 URI,
an Azure Key Vault key identifier), and RS256 assertions.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Callable, List, Optional, Tuple
from urllib.parse import unquote_to_bytes

import httpx

from app.services.keyring import crypto
from app.services.keyring.errors import BackendError

PROCESS, SOFTWARE, HSM, EXTERNAL, UNKNOWN = "process", "software", "hsm", "external", "unknown"

#: How long one call may take, and how long before its expiry a token is fetched again.
REQUEST_TIMEOUT = httpx.Timeout(15.0, connect=10.0)
REFRESH_BEFORE_SECS = 300
_MESSAGE_MAX = 300


@dataclass(frozen=True)
class BackendHealth:
    """What a backend's health check found; never key material."""

    backend: str
    key_ref: Optional[str]
    healthy: bool
    protection: str
    detail: str
    probed_at: int = field(default_factory=lambda: int(time.time()))

    def to_dict(self) -> dict:
        return asdict(self)


def probe_aad() -> bytes:
    """The AAD of a health probe's wrap: no root is ever bound to it."""
    return crypto.info([b"health-probe"])


def probe_round_trip(backend, key_ref: str) -> None:
    """Wrap a fresh random value under `key_ref` and unwrap it again."""
    value = crypto.random_bytes(32)
    wrapped = backend.wrap(key_ref, value, probe_aad())
    if not crypto.equal(backend.unwrap(wrapped, probe_aad()), value):
        raise BackendError(backend.name, key_ref, "the probe value unwrapped to other bytes")


def checked(backend, key_ref: str, protection: str, problems: List[str], detail: str) -> BackendHealth:
    """The health result after a key's own checks: unhealthy with the
    problems, else the probe round trip decides."""
    if problems:
        return BackendHealth(backend.name, key_ref, False, protection, "; ".join(problems))
    try:
        probe_round_trip(backend, key_ref)
    except BackendError as e:
        return BackendHealth(backend.name, key_ref, False, protection, str(e))
    return BackendHealth(backend.name, key_ref, True, protection, detail)


# --- HTTP ------------------------------------------------------------------------------------


def provider_message(body: bytes) -> str:
    """The message of a provider's error body (Google, Azure, OAuth, Vault)."""
    try:
        v = json.loads(body)
    except ValueError:
        return ""
    text = ""
    if isinstance(v, dict):
        err = v.get("error")
        if isinstance(err, dict) and isinstance(err.get("message"), str):
            text = err["message"]
        elif isinstance(v.get("error_description"), str):
            text = v["error_description"]
        elif isinstance(v.get("errors"), list):
            text = "; ".join(x for x in v["errors"] if isinstance(x, str))
        elif isinstance(err, str):
            text = err
    text = "".join(c for c in text if c.isprintable())
    return text if len(text) <= _MESSAGE_MAX else text[:_MESSAGE_MAX] + "…"


def status_error(backend: str, key_ref: str, status: int, body: bytes) -> BackendError:
    """A non-2xx answer: 408, 429 and 5xx are unavailable, the rest refused."""
    message = provider_message(body)
    reason = f"HTTP {status}: {message}" if message else f"HTTP {status}"
    return BackendError(backend, key_ref, reason, unavailable=status in (408, 429) or status >= 500)


def send(backend: str, client: httpx.Client, key_ref: str, method: str, url: str, **kwargs) -> httpx.Response:
    """One request; one that does not complete is unavailable."""
    try:
        return client.request(method, url, **kwargs)
    except httpx.TimeoutException:
        raise BackendError(backend, key_ref, "it did not answer in time", unavailable=True) from None
    except httpx.ConnectError as e:
        raise BackendError(backend, key_ref, f"it could not be reached: {e}", unavailable=True) from None
    except httpx.HTTPError as e:
        raise BackendError(backend, key_ref, str(e), unavailable=True) from None


def json_of(backend: str, key_ref: str, response: httpx.Response) -> dict:
    """The JSON of a 2xx answer; any other status is an error."""
    if not 200 <= response.status_code < 300:
        raise status_error(backend, key_ref, response.status_code, response.content)
    try:
        v = response.json()
    except ValueError:
        raise BackendError(backend, key_ref, "the answer is not JSON") from None
    if not isinstance(v, dict):
        raise BackendError(backend, key_ref, "the answer is not a JSON object")
    return v


def expires_in(v: dict) -> int:
    raw = v.get("expires_in")
    try:
        return int(raw) if raw is not None else 3600
    except (TypeError, ValueError):
        return 3600


class TokenCache:
    """A cached access token, fetched again before it expires; one fetch at
    a time."""

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._lock = threading.Lock()
        self._clock = clock
        self._token: Optional[Tuple[str, float]] = None

    def get(self, fetch: Callable[[], Tuple[str, int]]) -> str:
        with self._lock:
            if self._token is not None and self._token[1] > self._clock() + REFRESH_BEFORE_SECS:
                return self._token[0]
            value, lifetime = fetch()
            self._token = (value, self._clock() + lifetime)
            return value

    def clear(self) -> None:
        with self._lock:
            self._token = None


# --- CRC32C ----------------------------------------------------------------------------------


def _crc_table() -> List[int]:
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (0x82F63B78 ^ (c >> 1)) if c & 1 else c >> 1
        table.append(c)
    return table


_CRC = _crc_table()


def crc32c(data: bytes) -> int:
    """CRC32C (Castagnoli), the checksum Cloud KMS verifies end to end."""
    c = 0xFFFFFFFF
    for b in data:
        c = _CRC[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


# --- key names -------------------------------------------------------------------------------


@dataclass(frozen=True)
class Pkcs11Uri:
    """A PKCS#11 key named by PKCS#11 URI attributes (token, object, id)."""

    token: str
    object: Optional[str] = None
    id: Optional[bytes] = None

    @classmethod
    def parse(cls, raw: str) -> "Pkcs11Uri":
        if not raw.startswith("pkcs11:"):
            raise ValueError("it must start with pkcs11: (the PKCS#11 URI scheme)")
        path = raw[len("pkcs11:"):]
        if "?" in path:
            raise ValueError("query attributes (?pin-value=, ?module-path=) are not taken: the module and the "
                             "PIN have their own variables")
        token = obj = None
        ident = None
        for attr in filter(None, path.split(";")):
            if "=" not in attr:
                raise ValueError(f"{attr} is not name=value")
            name, value = attr.split("=", 1)
            decoded = _pct_decode(value)
            if name == "token":
                token = decoded.decode("utf-8")
            elif name == "object":
                obj = decoded.decode("utf-8")
            elif name == "id":
                ident = decoded
            elif name == "type" and value in ("secret-key", "private"):
                pass
            else:
                raise ValueError(f"the attribute {name} is not taken (token, object, id, type)")
        if not token:
            raise ValueError("it names no token (token=<label>)")
        if not obj and not ident:
            raise ValueError("it names no object (object=<label> or id=<hex>)")
        return cls(token, obj, ident)

    def canonical(self) -> str:
        out = f"pkcs11:token={_pct_encode(self.token.encode())}"
        if self.object is not None:
            out += f";object={_pct_encode(self.object.encode())}"
        if self.id is not None:
            out += ";id=" + "".join(f"%{b:02x}" for b in self.id)
        return out


def _pct_encode(raw: bytes) -> str:
    """Percent-encoding with lower-case hex, the unreserved characters kept
    (the core's spelling)."""
    return "".join(chr(b) if chr(b).isascii() and (chr(b).isalnum() or chr(b) in "-._~") else f"%{b:02x}"
                   for b in raw)


def _pct_decode(raw: str) -> bytes:
    i = 0
    while True:
        i = raw.find("%", i)
        if i < 0:
            break
        hex_ = raw[i + 1:i + 3]
        if len(hex_) != 2 or any(c not in "0123456789abcdefABCDEF" for c in hex_):
            raise ValueError(f"{raw}: a % is not followed by two hex digits")
        i += 3
    return unquote_to_bytes(raw)


@dataclass(frozen=True)
class AzureKeyId:
    """`https://<host>/keys/<name>[/<version>]`."""

    vault: str
    name: str
    version: Optional[str] = None

    @classmethod
    def parse(cls, raw: str) -> Optional["AzureKeyId"]:
        if not raw.startswith("https://"):
            return None
        rest = raw[len("https://"):]
        if "/" not in rest:
            return None
        host, path = rest.split("/", 1)
        if not host or any(c in host for c in "@?#"):
            return None
        parts = path.rstrip("/").split("/")
        if parts[0] != "keys" or len(parts) not in (2, 3):
            return None

        def ok(s: str) -> bool:
            return bool(s) and all(c.isascii() and (c.isalnum() or c == "-") for c in s)

        name, version = parts[1], parts[2] if len(parts) == 3 else None
        if not ok(name) or (version is not None and not ok(version)):
            return None
        return cls(f"https://{host.lower()}", name, version)

    def versionless(self) -> str:
        return f"{self.vault}/keys/{self.name}"

    def full(self) -> str:
        return f"{self.versionless()}/{self.version}" if self.version else self.versionless()

    def covers(self, other: "AzureKeyId") -> bool:
        return (self.vault == other.vault and self.name.lower() == other.name.lower()
                and (self.version is None or (other.version or "").lower() == self.version.lower()))


# --- RS256 -----------------------------------------------------------------------------------


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign_rs256(private_key_pem: str, header: dict, claims: dict) -> str:
    """A compact JWS of `header` and `claims`, signed RS256."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("the private key is not an RSA key")
    signing_input = (b64url(json.dumps(header, separators=(",", ":")).encode()) + "."
                     + b64url(json.dumps(claims, separators=(",", ":")).encode()))
    signature = key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{b64url(signature)}"


def pem_blocks(pem: str, label: str) -> List[bytes]:
    """The DER bodies of every PEM block labelled `label`."""
    begin, end = f"-----BEGIN {label}-----", f"-----END {label}-----"
    out, rest = [], pem
    while begin in rest:
        after = rest[rest.index(begin) + len(begin):]
        if end not in after:
            break
        body = "".join(after[:after.index(end)].split())
        try:
            out.append(base64.b64decode(body, validate=True))
        except ValueError:
            pass
        rest = after[after.index(end) + len(end):]
    return out


def x5t_sha1(cert_der: bytes) -> str:
    return b64url(hashlib.sha1(cert_der, usedforsecurity=False).digest())


def x5t_s256(cert_der: bytes) -> str:
    return b64url(hashlib.sha256(cert_der).digest())
