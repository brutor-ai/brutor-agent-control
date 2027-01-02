# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# A partner's workload-identity token

The preferred way a partner authenticates to `POST /v1/integrations/findings`:
a short-lived JWT from the partner's own issuer, pinned on the integration
credential by issuer (an identity provider registered as a workload issuer
of the tenant), subject and audience.

`verify(db, tenant_id, token)` answers the credential the token stands for,
or None (the route answers 401 `integration_credential_invalid`, one answer
for every reason), or raises `IssuerUnavailable` when the issuer's keys
cannot be read (503 `integration_issuer_unavailable`, never an accept).
The rules, the same the core applies to workload tokens:

1. `iss` is read from the unverified token only to find the candidates: the
   tenant's `oidc` credentials whose identity provider has exactly that
   issuer (no normalisation: a trailing slash is another issuer).
2. The signature: an asymmetric algorithm only (RS*, PS*, ES256, ES384,
   EdDSA; never `none` or `HS*`, since a JWKS is public), verified with a key
   of the identity provider's JWKS whose stated `alg`, when it states one, is
   the token's (no RS256 to PS256 substitution). The keys an issuer publishes
   are its allow-list of algorithms. A key id the cached JWKS lacks forces
   one refetch, at most every 30 seconds.
3. `exp` and `iat` present; `exp` not more than 60 s past; `nbf`, when
   present, not more than 60 s ahead; `iat` not more than 60 s ahead; a
   lifetime `exp - iat` of at most 3,600 s (or the identity provider's own
   lower ceiling) and more than none.
4. `aud` (a string or a list) contains the credential's audience, and `sub`
   equals its subject exactly. Where tenants have an address each, `aud` is
   made for this tenant and nobody beside it (`app/services/workload_audience.py`).
5. `jti` present, and used once: it is recorded in `integration_token_uses`
   until the token expires, and a second use is refused.

The token is never logged, never kept and never put in an exception.
"""

from __future__ import annotations

import base64
import json
import logging
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.constants.integrations import AUTH_METHOD_OIDC
from app.database.models.idp_server import IdPServer
from app.database.models.integration_credential import IntegrationCredential
from app.services import workload_audience, workload_presets
from app.services.integrations import clock
from app.services.outbound_policy import as_tenant_of
from app.services.tenant.outgoing import place

log = logging.getLogger("brutor-integration-oidc")

#: Seconds of clock skew allowed on `exp`, `nbf` and `iat`.
CLOCK_SKEW_S = 60
#: The longest a partner token may live (`exp - iat`).
MAX_LIFETIME_S = 3600
#: How long a token's `jti` row is kept after the token expired.
TOKEN_USE_GRACE = timedelta(minutes=5)
#: How long a fetched JWKS is trusted, and the least time between two
#: refetches forced by an unknown key id.
JWKS_TTL_S = 300
JWKS_FORCED_REFETCH_S = 30
JWKS_FETCH_TIMEOUT_S = 5.0
#: The largest JWKS document read.
JWKS_MAX_BYTES = 1024 * 1024
#: A token longer than this is no partner token.
MAX_TOKEN_BYTES = 16 * 1024
MAX_JTI = 255

#: Asymmetric algorithms only: an HMAC key in a JWKS is public, so anyone
#: could sign with it.
ALGORITHMS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA")
_KEY_TYPES = {"RS": "RSA", "PS": "RSA", "ES": "EC", "Ed": "OKP"}

#: The identity providers a partner token may come from: the tenant's JWT
#: workload issuers (a SPIFFE trust domain is a partner's mTLS path; an AWS
#: IAM issuer signs requests, not tokens).
PARTNER_ISSUER_KINDS = tuple(
    k for k in workload_presets.WORKLOAD_KINDS if k not in (workload_presets.SPIFFE, workload_presets.AWS_IAM)
)


class IssuerUnavailable(Exception):
    """The issuer's keys could not be read. The message never names the token."""


def is_partner_issuer(idp: Optional[IdPServer]) -> bool:
    """May `idp` issue partner tokens? A JWT workload issuer with a JWKS."""
    return (
        idp is not None
        and idp.workload_kind in PARTNER_ISSUER_KINDS
        and (idp.protocol or workload_presets.OIDC_PROTOCOL) == workload_presets.OIDC_PROTOCOL
        and bool(idp.jwks_uri)
    )


# ---------------------------------------------------------------------------
# The token, read
# ---------------------------------------------------------------------------


def _b64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


@dataclass(frozen=True)
class _Token:
    header: Dict[str, Any]
    claims: Dict[str, Any]


def _read(token: str) -> Optional[_Token]:
    """The token's header and claims, unverified; None for anything that is
    not a compact JWS with two JSON objects."""
    if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES:
        return None
    parts = token.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        return None
    try:
        header = json.loads(_b64(parts[0]))
        claims = json.loads(_b64(parts[1]))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return None
    return _Token(header, claims)


def _number(claims: Dict[str, Any], name: str) -> Optional[int]:
    value = claims.get(name)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if value != value or value in (float("inf"), float("-inf")):
        return None
    return int(value)


# ---------------------------------------------------------------------------
# The issuer's keys
# ---------------------------------------------------------------------------


def _fetch_jwks(uri: str) -> Dict[str, Any]:
    """The JWKS at `uri`, through the outbound policy (the URI is an
    administrator's). Raises `IssuerUnavailable`."""
    from app.services.outbound_http import outbound_client

    try:
        with outbound_client(timeout=JWKS_FETCH_TIMEOUT_S, follow_redirects=False, purpose="identity") as client:
            response = client.get(uri, headers={"Accept": "application/json"})
    except Exception as exc:  # noqa: BLE001 - every failure is one answer
        raise IssuerUnavailable(f"the issuer's JWKS could not be fetched ({type(exc).__name__})") from None
    if response.status_code != 200:
        raise IssuerUnavailable(f"the issuer's JWKS answered {response.status_code}")
    if len(response.content) > JWKS_MAX_BYTES:
        raise IssuerUnavailable("the issuer's JWKS is too large")
    try:
        document = response.json()
    except ValueError:
        raise IssuerUnavailable("the issuer's JWKS is not JSON") from None
    if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
        raise IssuerUnavailable("the issuer's JWKS has no key list")
    return document


class _JwksCache:
    """The JWKS of each identity provider, by id and URI: fetched errors are
    never cached, so an outage ends with the issuer's."""

    def __init__(self, fetch) -> None:
        #: How a JWKS is fetched (`_fetch_jwks`; a test serves its issuer's).
        self.fetch = fetch
        self._lock = threading.Lock()
        self._sets: Dict[Tuple[str, str], Tuple[float, List[Dict[str, Any]]]] = {}
        self._forced: Dict[Tuple[str, str], float] = {}

    def keys(self, idp: IdPServer, kid: Optional[str]) -> List[Dict[str, Any]]:
        key = (idp.id, idp.jwks_uri or "")
        now = time.monotonic()
        with self._lock:
            cached = self._sets.get(key)
        fresh = cached is not None and now - cached[0] < JWKS_TTL_S
        if fresh and (kid is None or any(k.get("kid") == kid for k in cached[1])):
            return cached[1]
        if fresh:
            # An unknown key id: the issuer may have rotated. One forced
            # refetch, at most every JWKS_FORCED_REFETCH_S.
            with self._lock:
                last = self._forced.get(key)
                if last is not None and now - last < JWKS_FORCED_REFETCH_S:
                    return cached[1]
                self._forced[key] = now
        with place(of=idp.tenant_id) as refused:
            if refused is not None:
                raise IssuerUnavailable(refused)
            # A stranger's request: it is the provider's tenant whose rules hold.
            with as_tenant_of(idp):
                document = self.fetch(idp.jwks_uri)
        keys = [k for k in document["keys"] if isinstance(k, dict)]
        with self._lock:
            self._sets[key] = (now, keys)
        return keys

    def forget(self) -> None:
        with self._lock:
            self._sets.clear()
            self._forced.clear()


JWKS = _JwksCache(_fetch_jwks)


def _key_accepts(jwk: Dict[str, Any], alg: str) -> bool:
    """May `jwk` verify a token signed with `alg`? Not a symmetric key; of
    the algorithm's key type; and of exactly `alg` when the key states one."""
    kty = jwk.get("kty")
    if kty == "oct" or kty != _KEY_TYPES.get(alg[:2]):
        return False
    if jwk.get("use") not in (None, "sig"):
        return False
    stated = jwk.get("alg")
    return stated is None or stated == alg


def _signature_verifies(token: str, jwk: Dict[str, Any], alg: str) -> bool:
    import jwt

    try:
        key = jwt.PyJWK(jwk, algorithm=alg).key
        jwt.decode(
            token,
            key=key,
            algorithms=[alg],
            options={
                "verify_signature": True,
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
                "verify_aud": False,
                "verify_iss": False,
                "require": [],
            },
        )
        return True
    except Exception:  # noqa: BLE001 - any failure is "does not verify"
        return False


# ---------------------------------------------------------------------------
# The verification
# ---------------------------------------------------------------------------


def _audiences(claims: Dict[str, Any]) -> List[str]:
    aud = claims.get("aud")
    if isinstance(aud, str):
        return [aud]
    if isinstance(aud, list):
        return [a for a in aud if isinstance(a, str)]
    return []


def _every_audience(claims: Dict[str, Any]) -> List[Any]:
    """What the token names, and whatever else is in its place."""
    aud = claims.get("aud")
    return aud if isinstance(aud, list) else [aud]


def _times_hold(claims: Dict[str, Any], idp: IdPServer, now: datetime) -> bool:
    t = int(clock.aware(now).timestamp())
    exp, iat = _number(claims, "exp"), _number(claims, "iat")
    if exp is None or iat is None:
        return False
    if exp + CLOCK_SKEW_S < t:
        return False
    if "nbf" in claims:
        nbf = _number(claims, "nbf")
        if nbf is None or nbf - CLOCK_SKEW_S > t:
            return False
    if iat - CLOCK_SKEW_S > t:
        return False
    ceiling = MAX_LIFETIME_S
    if idp.max_token_lifetime_s:
        ceiling = min(ceiling, int(idp.max_token_lifetime_s))
    lifetime = exp - iat
    return 0 < lifetime <= ceiling


def _use_once(db: Session, credential: IntegrationCredential, jti: str, exp: int) -> bool:
    """Record the token's `jti` for the credential; False when it was used
    before. Its own savepoint: a duplicate refuses this token and nothing
    else of the transaction."""
    from datetime import timezone

    from app.database.models.integration_token_use import IntegrationTokenUse

    expires_at = datetime.fromtimestamp(exp, tz=timezone.utc)
    try:
        with db.begin_nested():
            db.add(IntegrationTokenUse(
                tenant_id=credential.tenant_id, credential_id=credential.id, jti=jti, expires_at=expires_at,
            ))
            db.flush()
    except IntegrityError:
        return False
    return True


def verify(db: Session, tenant_id: str, token: str) -> Optional[IntegrationCredential]:
    """The credential `token` stands for, or None. Raises `IssuerUnavailable`.

    A credential found here is still checked by the caller for revocation,
    expiry, suspension and scope; the token's `jti` is recorded only once
    every check of the token passed and the credential is live."""
    read = _read(token)
    if read is None:
        return None
    issuer = read.claims.get("iss")
    if not isinstance(issuer, str) or not issuer:
        return None
    candidates = (
        db.query(IntegrationCredential, IdPServer)
        .join(IdPServer, IdPServer.id == IntegrationCredential.oidc_idp_server_id)
        .filter(
            IntegrationCredential.tenant_id == tenant_id,
            IntegrationCredential.auth_method == AUTH_METHOD_OIDC,
            IdPServer.tenant_id == tenant_id,
            IdPServer.issuer == issuer,
        )
        .all()
    )
    candidates = [(c, idp) for c, idp in candidates if is_partner_issuer(idp) and idp.enabled]
    if not candidates:
        return None
    idp = candidates[0][1]

    alg = read.header.get("alg")
    if not isinstance(alg, str) or alg not in ALGORITHMS:
        return None
    kid = read.header.get("kid") if isinstance(read.header.get("kid"), str) else None
    keys = JWKS.keys(idp, kid)
    usable = [k for k in keys if (kid is None or k.get("kid") == kid) and _key_accepts(k, alg)]
    if not usable or not any(_signature_verifies(token, k, alg) for k in usable):
        return None

    now = clock.now()
    if not _times_hold(read.claims, idp, now):
        return None
    audiences = _audiences(read.claims)
    own = workload_audience.own(db, tenant_id)
    if own is not None and own.partner_problem(idp.workload_kind, _every_audience(read.claims)) is not None:
        return None
    subject = read.claims.get("sub")
    match = [
        c for c, i in candidates
        if i.id == idp.id and c.oidc_audience in audiences and isinstance(subject, str) and subject == c.oidc_subject
    ]
    if not match:
        return None
    credential = match[0]
    jti = read.claims.get("jti")
    if not isinstance(jti, str) or not jti or len(jti) > MAX_JTI:
        return None
    if credential.revoked_at is not None or clock.aware(credential.expires_at) <= now:
        return None
    if not _use_once(db, credential, jti, _number(read.claims, "exp")):
        return None
    return credential


def prune_token_uses(db: Session, now: Optional[datetime] = None) -> int:
    """Delete the `jti` rows of tokens that expired more than five minutes
    ago (a used token is refused by its expiry from then on). Flushes."""
    from app.database.models.integration_token_use import IntegrationTokenUse
    from app.services.integrations.abuse import bind_time

    cutoff = bind_time(db, (now or clock.now()) - TOKEN_USE_GRACE)
    return (
        db.query(IntegrationTokenUse)
        .filter(IntegrationTokenUse.expires_at < cutoff)
        .delete(synchronize_session=False)
    )


__all__ = [
    "ALGORITHMS",
    "CLOCK_SKEW_S",
    "IssuerUnavailable",
    "JWKS",
    "MAX_LIFETIME_S",
    "PARTNER_ISSUER_KINDS",
    "is_partner_issuer",
    "prune_token_uses",
    "verify",
]
