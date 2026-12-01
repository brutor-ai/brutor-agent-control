# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""DPoP (RFC 9449): the key pair, its proofs, the ``htu`` rule and the server nonces.

One ES256 key pair per ``WorkloadAuth``, held in memory only: it is never
written anywhere, never pickled or copied, and its ``repr`` names only its
RFC 7638 thumbprint. Needs ``cryptography`` (the ``pop`` extra).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import threading
from collections.abc import Iterable, Mapping
from typing import Any, NoReturn

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from brutor.auth._urls import EXCHANGE_PATH, Gateway, HtuError, normalise_htu, origin

__all__ = ["EXCHANGE_PATH", "DpopKey", "HtuError", "Prover", "normalise_htu", "origin", "thumbprint"]

TOKEN = "token"  # noqa: S105 (not a credential) the audience of the token exchange's nonces (RFC 9449 section 8)
RESOURCE = "resource"  # the audience of every governed route's nonces (RFC 9449 section 9)
# A nonce longer than this is not one the gateway issues; it is never kept.
MAX_NONCE_CHARS = 1024
# RFC 9449: nonce = 1*NQCHAR; NQCHAR = %x21 / %x23-5B / %x5D-7E
_NONCE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")
_THUMBPRINT_MEMBERS = {"EC": ("crv", "kty", "x", "y"), "OKP": ("crv", "kty", "x")}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _json(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# --- thumbprints -----------------------------------------------------------------------------------


def thumbprint_input(jwk: Mapping[str, Any]) -> str:
    """RFC 7638: the required members of the key, sorted, without white space."""
    members = _THUMBPRINT_MEMBERS.get(str(jwk.get("kty")))
    if members is None or any(not isinstance(jwk.get(m), str) for m in members):
        raise ValueError("no RFC 7638 thumbprint for this key: an EC or OKP public key is needed")
    return json.dumps({m: jwk[m] for m in members}, separators=(",", ":"), sort_keys=True)


def thumbprint(jwk: Mapping[str, Any]) -> str:
    """RFC 7638 thumbprint (SHA-256, base64url): the ``jkt`` a bound token names in ``cnf``."""
    return b64url(hashlib.sha256(thumbprint_input(jwk).encode("utf-8")).digest())


def ath(access_token: str) -> str:
    """base64url(SHA-256(ASCII of the access token)), the ``ath`` of a resource request's proof."""
    return b64url(hashlib.sha256(access_token.encode("ascii")).digest())


# --- the key pair ----------------------------------------------------------------------------------


def _never_serialised(what: str) -> NoReturn:
    raise TypeError(f"{what} holds a private key in memory only; it is never serialised or copied")


class DpopKey:
    """An ES256 (P-256) key pair, in memory only."""

    __slots__ = ("_private_key", "jkt", "jwk")

    def __init__(self, private_key: ec.EllipticCurvePrivateKey) -> None:
        numbers = private_key.public_key().public_numbers()
        self._private_key = private_key
        self.jwk = {
            "kty": "EC",
            "crv": "P-256",
            "x": b64url(numbers.x.to_bytes(32, "big")),
            "y": b64url(numbers.y.to_bytes(32, "big")),
        }
        self.jkt = thumbprint(self.jwk)

    @classmethod
    def generate(cls) -> DpopKey:
        return cls(ec.generate_private_key(ec.SECP256R1()))

    def proof(self, method: str, htu: str, *, iat: int, access_token: str | None, nonce: str | None) -> str:
        """A compact JWS: ``typ: dpop+jwt``, the public ``jwk``, a new ``jti``, ``htm``, ``htu``, ``iat``,
        ``ath`` when an access token is presented and ``nonce`` when one is held."""
        if not method:
            raise ValueError("a DPoP proof needs the request method")
        header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk}
        payload: dict[str, Any] = {
            "jti": secrets.token_urlsafe(24),
            "htm": method,
            "htu": normalise_htu(htu),
            "iat": int(iat),
        }
        if access_token is not None:
            payload["ath"] = ath(access_token)
        if nonce is not None:
            payload["nonce"] = nonce
        signing_input = f"{b64url(_json(header))}.{b64url(_json(payload))}".encode("ascii")
        r, s = decode_dss_signature(self._private_key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
        return f"{signing_input.decode('ascii')}.{b64url(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"

    def __repr__(self) -> str:
        return f"DpopKey(jkt={self.jkt!r})"

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        _never_serialised("DpopKey")

    def __copy__(self) -> NoReturn:
        _never_serialised("DpopKey")

    def __deepcopy__(self, memo: object) -> NoReturn:
        _never_serialised("DpopKey")


# --- nonces and challenges -------------------------------------------------------------------------


def header_values(headers: Mapping[str, str] | Iterable[tuple[str, str]] | Any, name: str) -> list[str]:
    """Every value of a header, case-insensitively, from a mapping, a message or (name, value) pairs."""
    get_all = getattr(headers, "get_all", None) or getattr(headers, "get_list", None)
    if callable(get_all):
        values = get_all(name)
        if values:
            return [str(v) for v in values]
    multi = getattr(headers, "multi_items", None)
    if callable(multi):
        return [str(v) for k, v in multi() if str(k).lower() == name.lower()]
    items = headers.items() if hasattr(headers, "items") else headers
    return [str(v) for k, v in items if str(k).lower() == name.lower()]


def usable_nonce(value: str | None) -> str | None:
    """The nonce when it is one RFC 9449 allows (1*NQCHAR) and of a sane size; else None."""
    if value is None or len(value) > MAX_NONCE_CHARS or not _NONCE.fullmatch(value):
        return None
    return value


_TCHAR = frozenset("!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


def _skip(value: str, i: int, chars: str) -> int:
    while i < len(value) and value[i] in chars:
        i += 1
    return i


def _param_value(value: str, i: int) -> tuple[str, int]:
    """An auth-param value at ``i`` (a token or a quoted-string) and the index after it."""
    n = len(value)
    if i < n and value[i] == '"':
        i += 1
        chars: list[str] = []
        while i < n and value[i] != '"':
            if value[i] == "\\" and i + 1 < n:
                i += 1
            chars.append(value[i])
            i += 1
        return "".join(chars), i + 1
    start = i
    while i < n and value[i] not in " \t,":
        i += 1
    return value[start:i], i


def challenges(value: str) -> list[tuple[str, dict[str, str]]]:
    """The challenges of one ``WWW-Authenticate`` value: (scheme lower-cased, auth-params) (RFC 9110 11.6.1)."""
    out: list[tuple[str, dict[str, str]]] = []
    i, n = 0, len(value)
    while i < n:
        i = _skip(value, i, " \t,")
        start = i
        while i < n and value[i] in _TCHAR:
            i += 1
        token = value[start:i]
        if not token:
            i += 1
            continue
        j = _skip(value, i, " \t")
        if j < n and value[j] == "=":
            param, i = _param_value(value, _skip(value, j + 1, " \t"))
            if out:
                out[-1][1].setdefault(token.lower(), param)
        else:
            out.append((token.lower(), {}))
            i = j
    return out


def dpop_challenge(www_authenticate: Iterable[str]) -> dict[str, str] | None:
    """The parameters of the ``DPoP`` challenge among ``WWW-Authenticate`` values, if there is one."""
    for value in www_authenticate:
        for scheme, params in challenges(value):
            if scheme == "dpop":
                return params
    return None


def nonce_challenge(audience: str, status: int, headers: Any, body: bytes | None) -> str | None:
    """The reason when the answer is ``use_dpop_nonce`` for that audience, else None.

    At the token exchange: 400 with a JSON body whose ``error`` is
    ``use_dpop_nonce`` (RFC 9449 section 8). On a governed route: 401 whose
    ``WWW-Authenticate`` holds a DPoP challenge with ``error="use_dpop_nonce"``
    (RFC 9449 section 9). The reason is the gateway's ``brutor_code`` or
    ``error_description`` (``unknown`` when it names none).
    """
    if audience == TOKEN:
        return _token_challenge(status, body)
    if status != 401:
        return None
    params = dpop_challenge(header_values(headers, "WWW-Authenticate"))
    if params is None or params.get("error") != "use_dpop_nonce":
        return None
    return params.get("error_description") or "unknown"


def _token_challenge(status: int, body: bytes | None) -> str | None:
    parsed: Any = None
    if status == 400 and body:
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
    if not isinstance(parsed, dict) or parsed.get("error") != "use_dpop_nonce":
        return None
    code = parsed.get("brutor_code")
    return code if isinstance(code, str) and code else "unknown"


# --- the prover ------------------------------------------------------------------------------------


class Prover:
    """The DPoP state of one ``WorkloadAuth``: its key pair, its nonces, its ``htu`` rule."""

    def __init__(self, *, public_url: str, gateway_url: str, clock: Any) -> None:
        self.public_url = normalise_htu(public_url).rstrip("/")
        self.gateway = Gateway(gateway_url)
        self._clock = clock
        self._lock = threading.Lock()
        self._key: DpopKey | None = None
        self._nonces: dict[tuple[str, str], str] = {}

    # The key pair.

    def key(self) -> DpopKey:
        with self._lock:
            if self._key is None:
                self._key = DpopKey.generate()
            return self._key

    def drop_key(self) -> None:
        with self._lock:
            self._key = None

    # Which request is which.

    def _relative_path(self, url: str) -> str:
        return self.gateway.relative_path(url)

    def audience(self, url: str) -> str:
        """``token`` for the token exchange, ``resource`` for every other request."""
        try:
            path = self._relative_path(url)
        except ValueError:
            return RESOURCE  # the exchange is on the gateway; nothing else is
        return TOKEN if path == EXCHANGE_PATH else RESOURCE

    def htu(self, url: str) -> str:
        """The public URL followed by the request path (query and fragment removed), normalised."""
        return normalise_htu(self.public_url + self._relative_path(url))

    # Nonces.

    def cached_nonce(self, url: str) -> str | None:
        with self._lock:
            return self._nonces.get((origin(url), self.audience(url)))

    def remember(self, url: str, headers: Any) -> None:
        """Keep the answer's ``DPoP-Nonce`` for the request's (origin, audience), when it is a valid one."""
        values = header_values(headers, "DPoP-Nonce")
        nonce = usable_nonce(values[-1].strip()) if values else None
        if nonce is not None:
            with self._lock:
                self._nonces[(origin(url), self.audience(url))] = nonce

    def observe(self, url: str, status: int, headers: Any, body: bytes | None) -> str | None:
        """Remember the answer's nonce; the reason when the answer is ``use_dpop_nonce``."""
        self.remember(url, headers)
        return nonce_challenge(self.audience(url), status, headers, body)

    def fresh_nonce(self, headers: Any) -> str | None:
        values = header_values(headers, "DPoP-Nonce")
        return usable_nonce(values[-1].strip()) if values else None

    # Proofs.

    def proof(
        self,
        method: str,
        url: str,
        *,
        access_token: str | None,
        key: DpopKey | None = None,
        nonce: str | None = None,
    ) -> str:
        """A proof for this request: the cached nonce of its audience unless ``nonce`` is given."""
        htu = self.htu(url)
        if nonce is None:
            nonce = self.cached_nonce(url)
        signer = key if key is not None else self.key()
        return signer.proof(method, htu, iat=int(self._clock()), access_token=access_token, nonce=nonce)

    def __repr__(self) -> str:
        return f"Prover(public_url={self.public_url!r}, jkt={self._key.jkt if self._key else None!r})"

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        _never_serialised("Prover")
