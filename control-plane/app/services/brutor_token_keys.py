# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The keys that sign Brutor tokens, the short-lived tokens the gateway's token
exchange issues. One `active` key per tenant signs; the gateway verifies
with the active key and any `retiring` key before its `retire_after`.

* **Generation.** ES256 (P-256). The private key is a PKCS#8 PEM, sealed
  with the installation keyring for the purpose `token-signing-key` and
  bound to its row (`private_key_context`: the tenant and the key id, as the
  gateway opens it), never the JWT secret: copied into another tenant's row
  or under another key id, it does not open, so it never signs. The
  public key is a JWK whose `kid` is its JWK thumbprint: the SHA-256 of
  its required members (`crv`, `kty`, `x`, `y`) as compact JSON in
  lexicographic order, base64url without padding.
* **Bootstrap** (`ensure_active_keys`): every tenant without an active key
  gets one. The control plane runs it after its migrations at start, under
  the startup lock, and when it provisions a tenant
  (`provision_token_signing_key`, a tenant provisioning step). Idempotent.
* **Rotation** (`rotate`, the command `rotate-token-keys`): in one
  transaction per tenant, the active key becomes `retiring` with
  `retire_after = now + 20 minutes` (longer than a Brutor token lives, plus
  skew) and a new active key is inserted; and every retiring key past its
  `retire_after` becomes `retired`. A retired key never verifies again.

Nothing here logs or returns a private key.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, Iterable, List, Optional

from Crypto.PublicKey import ECC
from sqlalchemy.orm import Session
from ulid import ULID

from app.database.models.brutor_token_key import (
    KEY_STATUS_ACTIVE,
    KEY_STATUS_RETIRED,
    KEY_STATUS_RETIRING,
    BrutorTokenKey,
)
from app.database.models.tenant import Tenant

ALGORITHM = "ES256"
CURVE = "P-256"
#: How long a retiring key still verifies: a Brutor token lives at most 15
#: minutes, plus clock skew.
RETIRING_WINDOW = timedelta(minutes=20)

#: Seals a private key PEM for its row: `(tenant_id, kid, pem) -> sealed`.
Seal = Callable[[str, str, str], str]


def private_key_context(tenant_id: str, kid: str) -> bytes:
    """The context a key's private half is sealed with: its row, as
    `brutor_token_keys/<length of the tenant id in bytes>:<tenant id>/<kid>`
    (the length keeps a `/` in a tenant id from making two rows one). The
    gateway's `signing_keys::private_key_context`, byte for byte."""
    return f"brutor_token_keys/{len(tenant_id.encode('utf-8'))}:{tenant_id}/{kid}".encode("utf-8")


def default_seal() -> Seal:
    """The installation keyring, for the purpose `token-signing-key`."""
    from app.core.logging_system import BrutorLogger
    from app.services.config_manager import ConfigManager
    from app.services.keyring.purpose import Purpose
    from app.services.oauth.encryption_service import EncryptionService

    logger = BrutorLogger("brutor-token-keys")
    service = EncryptionService(config_manager=ConfigManager(logger=logger, validate=False), logger=logger)

    def seal(tenant_id: str, kid: str, pem: str) -> str:
        return service.encrypt_for(Purpose.TOKEN_SIGNING_KEY, private_key_context(tenant_id, kid), pem)

    return seal


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def jwk_thumbprint(jwk: Dict[str, str]) -> str:
    """The JWK thumbprint of an EC public JWK: SHA-256 over its required
    members in lexicographic order, without whitespace, base64url."""
    canonical = json.dumps(
        {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]},
        separators=(",", ":"),
        sort_keys=True,
    )
    return _b64url(hashlib.sha256(canonical.encode("utf-8")).digest())


@dataclass(frozen=True)
class GeneratedKey:
    kid: str
    public_jwk: Dict[str, str]
    private_pem: str = field(repr=False)


def generate_key() -> GeneratedKey:
    """A new ES256 key pair."""
    key = ECC.generate(curve=CURVE)
    point = key.pointQ
    jwk = {
        "kty": "EC",
        "crv": CURVE,
        "x": _b64url(int(point.x).to_bytes(32, "big")),
        "y": _b64url(int(point.y).to_bytes(32, "big")),
    }
    kid = jwk_thumbprint(jwk)
    jwk.update({"kid": kid, "alg": ALGORITHM, "use": "sig"})
    return GeneratedKey(kid=kid, public_jwk=jwk, private_pem=key.export_key(format="PEM", use_pkcs8=True))


def _new_row(tenant_id: str, seal: Seal, now: datetime) -> BrutorTokenKey:
    generated = generate_key()
    return BrutorTokenKey(
        id=f"btk-{ULID()}",
        tenant_id=tenant_id,
        kid=generated.kid,
        algorithm=ALGORITHM,
        public_jwk=generated.public_jwk,
        private_key_encrypted=seal(tenant_id, generated.kid, generated.private_pem),
        status=KEY_STATUS_ACTIVE,
        created_at=now,
    )


def _active_key(db: Session, tenant_id: str, lock: bool = False) -> Optional[BrutorTokenKey]:
    query = db.query(BrutorTokenKey).filter(
        BrutorTokenKey.tenant_id == tenant_id, BrutorTokenKey.status == KEY_STATUS_ACTIVE
    )
    if lock:
        query = query.with_for_update()
    return query.first()


def ensure_active_key(db: Session, tenant_id: str, seal: Optional[Seal] = None) -> bool:
    """Give the tenant an active key when it has none. True when one was
    made. Flushes; the caller commits."""
    if _active_key(db, tenant_id) is not None:
        return False
    db.add(_new_row(tenant_id, seal or default_seal(), datetime.now(timezone.utc)))
    db.flush()
    return True


def provision_token_signing_key(ctx) -> None:
    """The tenant provisioning step: the new tenant's signing key, in the
    provisioning transaction (`ctx` is a `ProvisioningContext`)."""
    ensure_active_key(ctx.db, ctx.tenant.id)


def ensure_active_keys(db: Session, seal: Optional[Seal] = None) -> List[str]:
    """Give every tenant without an active key one, and commit. Returns the
    tenants that got one."""
    have = {
        tenant_id
        for (tenant_id,) in db.query(BrutorTokenKey.tenant_id).filter(BrutorTokenKey.status == KEY_STATUS_ACTIVE)
    }
    missing = [tenant_id for (tenant_id,) in db.query(Tenant.id).order_by(Tenant.id) if tenant_id not in have]
    if not missing:
        return []
    seal = seal or default_seal()
    now = datetime.now(timezone.utc)
    for tenant_id in missing:
        db.add(_new_row(tenant_id, seal, now))
    db.commit()
    return missing


@dataclass
class RotationResult:
    tenant_id: str
    new_kid: str
    retiring_kid: Optional[str]
    retired_kids: List[str]


def rotate_tenant(
    db: Session, tenant_id: str, seal: Optional[Seal] = None, now: Optional[datetime] = None
) -> RotationResult:
    """Rotate one tenant's key and retire its lapsed retiring keys, in the
    caller's transaction (the caller commits)."""
    now = now or datetime.now(timezone.utc)
    retired = retire_lapsed(db, tenant_id, now)
    current = _active_key(db, tenant_id, lock=True)
    retiring_kid = None
    if current is not None:
        current.status = KEY_STATUS_RETIRING
        current.retire_after = now + RETIRING_WINDOW
        retiring_kid = current.kid
        # The one-active-key index: the old key leaves `active` first.
        db.flush()
    row = _new_row(tenant_id, seal or default_seal(), now)
    db.add(row)
    db.flush()
    return RotationResult(tenant_id=tenant_id, new_kid=row.kid, retiring_kid=retiring_kid, retired_kids=retired)


def retire_lapsed(db: Session, tenant_id: str, now: datetime) -> List[str]:
    """Mark the tenant's retiring keys past `retire_after` retired."""
    lapsed = (
        db.query(BrutorTokenKey)
        .filter(
            BrutorTokenKey.tenant_id == tenant_id,
            BrutorTokenKey.status == KEY_STATUS_RETIRING,
            BrutorTokenKey.retire_after <= now,
        )
        .all()
    )
    for key in lapsed:
        key.status = KEY_STATUS_RETIRED
        key.retired_at = now
    return [key.kid for key in lapsed]


def rotate(
    db: Session, tenant_ids: Iterable[str], seal: Optional[Seal] = None, now: Optional[datetime] = None
) -> List[RotationResult]:
    """Rotate each tenant's key, one transaction per tenant."""
    seal = seal or default_seal()
    results = []
    for tenant_id in tenant_ids:
        try:
            results.append(rotate_tenant(db, tenant_id, seal, now))
            db.commit()
        except Exception:
            db.rollback()
            raise
    return results


def all_tenant_ids(db: Session) -> List[str]:
    return [tenant_id for (tenant_id,) in db.query(Tenant.id).order_by(Tenant.id)]
