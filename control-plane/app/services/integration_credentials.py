# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Integration credentials: what an administrator does with them

Three methods, offered in this order:

* `oidc` (recommended): the partner's workload-identity token. The credential
  pins an identity provider of the tenant registered as a JWT workload issuer,
  the token's subject, and its audience (default
  `brutor-integrations:<tenant_id>`). Reviewed within 365 days: `renew`.
* `mtls` (recommended): the partner's X.509-SVID on the core's mTLS listener.
  The credential pins a SPIFFE identity provider of the tenant and the exact
  SPIFFE ID, in that provider's trust domain. Reviewed within 365 days:
  `renew`.
* `secret` (fallback): a bearer secret `brutor_int_...`, shown once and
  stored as its SHA-256, valid at most 90 days; `rotate` issues the next
  one and keeps the replaced one valid for an overlap of 1 to 168 hours.

The first credential naming a new `source_name` creates the source with the
default trust policy. A rotation or renewal resolves the credential's expiry
reminder; a reinstatement lifts a suspension and resolves its Inbox item; a
revocation keeps the row. Every refusal has its own code (the routes'
`Refusal`s below).
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from ulid import ULID

from app.constants.integrations import (
    AUTH_METHOD_MTLS,
    AUTH_METHOD_OIDC,
    AUTH_METHOD_SECRET,
    BINDING_MAX_DAYS,
    INTEGRATION_AUTH_METHODS,
    SCOPE_FINDINGS_WRITE,
    SECRET_MAX_DAYS,
    SOURCE_NAME_PATTERN,
    SUSPENDED_ADMINISTRATOR,
)
from app.core.refusal import Refusal
from app.database.models.assurance_inbox import (
    DISPOSITION_FIXED,
    INBOX_STATE_RESOLVED,
    AssuranceInboxItem,
)
from app.database.models.idp_server import IdPServer
from app.database.models.integration_credential import IntegrationCredential
from app.database.models.integration_source import IntegrationSource
from app.services import spiffe_id, workload_audience, workload_presets
from app.services.integrations import clock, oidc_auth, source_policy
from app.services.integrations.principal import SECRET_PREFIX, SYSTEM_ACTOR, sha256_hex

#: How long before expiry a credential reads `expiring`.
EXPIRING_WITHIN = timedelta(days=14)
OVERLAP_HOURS_MIN, OVERLAP_HOURS_DEFAULT, OVERLAP_HOURS_MAX = 1, 24, 168
KEY_PREFIX_LENGTH = 16
NAME_MAX = 255
SUBJECT_MAX = 512
AUDIENCE_MAX = 255

STATE_ACTIVE = "active"
STATE_EXPIRING = "expiring"
STATE_EXPIRED = "expired"
STATE_SUSPENDED = "suspended"
STATE_REVOKED = "revoked"

_SOURCE_NAME = re.compile(SOURCE_NAME_PATTERN)

#: The fields of each method; a create may name only its method's.
METHOD_FIELDS = {
    AUTH_METHOD_OIDC: ("oidc_idp_server_id", "oidc_subject", "oidc_audience"),
    AUTH_METHOD_MTLS: ("mtls_idp_server_id", "mtls_spiffe_id"),
    AUTH_METHOD_SECRET: (),
}


def ceiling_days(method: str) -> int:
    return SECRET_MAX_DAYS if method == AUTH_METHOD_SECRET else BINDING_MAX_DAYS


def default_audience(tenant_id: str) -> str:
    return f"brutor-integrations:{tenant_id}"


def state(credential: IntegrationCredential, now: Optional[datetime] = None) -> str:
    """`revoked`, `expired`, `suspended`, `expiring` (within 14 days) or `active`."""
    now = now or clock.now()
    if credential.revoked_at is not None:
        return STATE_REVOKED
    expires = clock.aware(credential.expires_at)
    if expires <= now:
        return STATE_EXPIRED
    if credential.suspended_at is not None:
        return STATE_SUSPENDED
    if expires - now <= EXPIRING_WITHIN:
        return STATE_EXPIRING
    return STATE_ACTIVE


def view(credential: IntegrationCredential, now: Optional[datetime] = None) -> Dict[str, Any]:
    """The credential as the admin API answers it: never a hash or a secret."""
    out = credential.to_dict()
    out["state"] = state(credential, now)
    return out


def _expiry(field: str, value: Optional[datetime], *, now: datetime, days: int) -> datetime:
    """`value`, or the method's ceiling when it is None; 422
    `integration_expiry_invalid` unless now < value <= now + days."""
    ceiling = now + timedelta(days=days)
    if value is None:
        return ceiling
    value = clock.aware(value)
    if not now < value <= ceiling:
        raise Refusal(
            422, "integration_expiry_invalid",
            f"The expiry is after now and at most {days} days ahead ({ceiling.isoformat()}).",
            field=field,
        )
    return value


def _method_refusal(field: str, message: str) -> Refusal:
    return Refusal(422, "integration_auth_method_invalid", message, field=field)


def _tenant_idp(db: Session, tenant_id: str, idp_id: Any) -> Optional[IdPServer]:
    if not isinstance(idp_id, str) or not idp_id:
        return None
    return db.query(IdPServer).filter(IdPServer.tenant_id == tenant_id, IdPServer.id == idp_id).first()


def _text(body: Dict[str, Any], name: str, limit: int) -> Optional[str]:
    value = body.get(name)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise _method_refusal(name, f"'{name}' is text of 1 to {limit} characters.")
    return value


@dataclass
class Issued:
    credential: IntegrationCredential
    secret: Optional[str]
    source: IntegrationSource
    source_created: bool


def _partner_audience(db: Session, tenant_id: str, idp: IdPServer, given: Optional[str]) -> str:
    """What the partner's token has to be made for: as given, or the tenant's
    own. Where tenants have an address each, nothing but the tenant's own."""
    own = workload_audience.own(db, tenant_id)
    if own is None:
        return given or default_audience(tenant_id)
    entra = idp.workload_kind == workload_presets.ENTRA
    audience = given or (None if entra else own.partner_default())
    if audience is None:
        raise _method_refusal("oidc_audience", "Name the application the partner's token is made for.")
    # An application is claimed first: from then on it is the tenant's or nobody's.
    why = own.claim([audience]) if entra else None
    why = why or own.partner_problem(idp.workload_kind, [audience])
    if why:
        raise _method_refusal("oidc_audience", f"oidc_audience: {why}")
    return audience


def new_secret() -> str:
    return SECRET_PREFIX + secrets.token_urlsafe(32)


def create(db: Session, tenant_id: str, body: Dict[str, Any], *, actor: str) -> Issued:
    """Create a credential, and its source when it is the first to name it.
    Refusals in the order the body is checked: the source name, the method,
    the expiry, the method's identity, the name, the identity's uniqueness.
    Flushes; the caller audits and commits."""
    now = clock.now()
    source_name = body.get("source_name")
    if not isinstance(source_name, str) or not _SOURCE_NAME.fullmatch(source_name):
        raise Refusal(
            422, "integration_source_name_invalid",
            "The source name is 2 to 32 characters of lower-case letters, digits and '-', starting with a "
            "letter or a digit.",
            field="source_name",
        )
    method = body.get("auth_method")
    if method not in INTEGRATION_AUTH_METHODS:
        raise _method_refusal("auth_method", f"The method is one of {', '.join(INTEGRATION_AUTH_METHODS)}.")
    for other, fields in METHOD_FIELDS.items():
        if other == method:
            continue
        for name in fields:
            if body.get(name) is not None:
                raise _method_refusal(name, f"'{name}' belongs to the method '{other}', not '{method}'.")
    expires_at = _expiry("expires_at", body.get("expires_at"), now=now, days=ceiling_days(method))

    values: Dict[str, Any] = {}
    secret: Optional[str] = None
    if method == AUTH_METHOD_OIDC:
        idp = _tenant_idp(db, tenant_id, body.get("oidc_idp_server_id"))
        if not oidc_auth.is_partner_issuer(idp):
            raise Refusal(
                422, "integration_oidc_issuer_invalid",
                "The identity provider is not a JWT workload issuer of this tenant (with a JWKS URI).",
                field="oidc_idp_server_id",
            )
        subject = _text(body, "oidc_subject", SUBJECT_MAX)
        if subject is None:
            raise _method_refusal("oidc_subject", "A workload-identity credential names the token's subject.")
        values = {
            "oidc_idp_server_id": idp.id,
            "oidc_subject": subject,
            "oidc_audience": _partner_audience(db, tenant_id, idp, _text(body, "oidc_audience", AUDIENCE_MAX)),
        }
    elif method == AUTH_METHOD_MTLS:
        idp = _tenant_idp(db, tenant_id, body.get("mtls_idp_server_id"))
        spiffe = body.get("mtls_spiffe_id")
        if not _spiffe_id_in(idp, spiffe):
            raise Refusal(
                422, "integration_spiffe_id_invalid",
                "The SPIFFE ID is not a workload ID in the trust domain of a SPIFFE identity provider of this "
                "tenant.",
                field="mtls_spiffe_id",
            )
        values = {"mtls_idp_server_id": idp.id, "mtls_spiffe_id": spiffe}
    else:
        secret = new_secret()
        values = {"key_hash": sha256_hex(secret), "key_prefix": secret[:KEY_PREFIX_LENGTH]}

    name = body.get("name")
    if db.query(IntegrationCredential.id).filter(
        IntegrationCredential.tenant_id == tenant_id, IntegrationCredential.name == name
    ).first():
        raise Refusal(409, "integration_credential_name_exists", f"A credential named '{name}' exists.")
    if _identity_bound(db, tenant_id, method, values):
        raise Refusal(
            409, "integration_credential_identity_exists",
            "Another credential of this tenant is bound to that identity.",
        )

    source, created = source_policy.ensure_source(db, tenant_id, source_name, actor=actor)
    credential = IntegrationCredential(
        id=f"int-{ULID()}",
        tenant_id=tenant_id,
        name=name,
        source_name=source_name,
        auth_method=method,
        scope=SCOPE_FINDINGS_WRITE,
        created_by=actor,
        created_at=now,
        expires_at=expires_at,
        **values,
    )
    db.add(credential)
    try:
        with db.begin_nested():
            db.flush()
    except IntegrityError:
        raise Refusal(
            409, "integration_credential_identity_exists",
            "Another credential of this tenant has that name or is bound to that identity.",
        ) from None
    return Issued(credential, secret, source, created)


def _spiffe_id_in(idp: Optional[IdPServer], value: Any) -> bool:
    if idp is None or idp.workload_kind != workload_presets.SPIFFE or not idp.spiffe_trust_domain:
        return False
    if not isinstance(value, str):
        return False
    try:
        parsed = spiffe_id.parse(value)
    except spiffe_id.InvalidSpiffeId:
        return False
    return parsed.has_path and parsed.trust_domain == idp.spiffe_trust_domain


def _identity_bound(db: Session, tenant_id: str, method: str, values: Dict[str, Any]) -> bool:
    query = db.query(IntegrationCredential.id).filter(IntegrationCredential.tenant_id == tenant_id)
    if method == AUTH_METHOD_OIDC:
        query = query.filter(
            IntegrationCredential.oidc_idp_server_id == values["oidc_idp_server_id"],
            IntegrationCredential.oidc_subject == values["oidc_subject"],
            IntegrationCredential.oidc_audience == values["oidc_audience"],
        )
    elif method == AUTH_METHOD_MTLS:
        query = query.filter(IntegrationCredential.mtls_spiffe_id == values["mtls_spiffe_id"])
    else:
        return False
    return query.first() is not None


def get(db: Session, tenant_id: str, credential_id: str, *, lock: bool = False) -> IntegrationCredential:
    query = db.query(IntegrationCredential).filter(
        IntegrationCredential.tenant_id == tenant_id, IntegrationCredential.id == credential_id
    )
    row = (query.with_for_update() if lock else query).first()
    if row is None:
        raise Refusal(404, "integration_credential_not_found", f"No integration credential '{credential_id}'.")
    return row


def _not_active(credential: IntegrationCredential) -> Refusal:
    return Refusal(
        409, "integration_credential_not_active",
        f"The credential is {state(credential)}.",
    )


def rotate(db: Session, credential: IntegrationCredential, body: Dict[str, Any]) -> str:
    """Issue the next secret of a `secret` credential; the replaced one stays
    valid for the overlap. Returns the new secret. Flushes."""
    if credential.auth_method != AUTH_METHOD_SECRET:
        raise Refusal(
            409, "integration_credential_not_rotatable",
            "Only a shared secret is rotated; renew a workload-identity or mTLS credential.",
        )
    if credential.revoked_at is not None:
        raise _not_active(credential)
    overlap = body.get("overlap_hours", OVERLAP_HOURS_DEFAULT)
    if isinstance(overlap, bool) or not isinstance(overlap, int) or not OVERLAP_HOURS_MIN <= overlap <= OVERLAP_HOURS_MAX:
        raise Refusal(
            422, "integration_expiry_invalid",
            f"The overlap is {OVERLAP_HOURS_MIN} to {OVERLAP_HOURS_MAX} hours.", field="overlap_hours",
        )
    now = clock.now()
    expires_at = _expiry("expires_at", body.get("expires_at"), now=now, days=SECRET_MAX_DAYS)
    secret = new_secret()
    credential.previous_key_hash = credential.key_hash
    credential.previous_key_expires_at = now + timedelta(hours=overlap)
    credential.key_hash = sha256_hex(secret)
    credential.key_prefix = secret[:KEY_PREFIX_LENGTH]
    credential.rotated_at = now
    credential.expires_at = expires_at
    db.flush()
    resolve_items(db, credential, ("expiring", "expired"), note="The secret was rotated.")
    return secret


def renew(db: Session, credential: IntegrationCredential, body: Dict[str, Any]) -> None:
    """Review a workload-identity or mTLS binding: its expiry counts again
    from now. Flushes."""
    if credential.auth_method == AUTH_METHOD_SECRET:
        raise Refusal(
            409, "integration_credential_not_renewable",
            "A shared secret is rotated, not renewed.",
        )
    if credential.revoked_at is not None:
        raise _not_active(credential)
    now = clock.now()
    credential.expires_at = _expiry("expires_at", body.get("expires_at"), now=now, days=BINDING_MAX_DAYS)
    credential.rotated_at = now
    db.flush()
    resolve_items(db, credential, ("expiring", "expired"), note="The binding was renewed.")


def suspend(db: Session, credential: IntegrationCredential) -> None:
    """Suspend a credential by an administrator's decision (reason
    `administrator`): it authenticates nothing until it is reinstated. A
    revoked or expired credential is not active (409); one already suspended,
    by the abuse controls or an administrator, keeps its first reason (409).
    Flushes."""
    if state(credential) in (STATE_REVOKED, STATE_EXPIRED):
        raise _not_active(credential)
    if credential.suspended_at is not None:
        raise Refusal(
            409, "integration_credential_already_suspended",
            f"The credential is already suspended ({credential.suspended_reason}).",
        )
    credential.suspended_at = clock.now()
    credential.suspended_reason = SUSPENDED_ADMINISTRATOR
    db.flush()


def reinstate(db: Session, credential: IntegrationCredential, counters: Any = None) -> None:
    """Lift a suspension. Flushes."""
    if credential.suspended_at is None:
        raise Refusal(409, "integration_credential_not_suspended", "The credential is not suspended.")
    credential.suspended_at = None
    credential.suspended_reason = None
    db.flush()
    if counters is not None:
        counters.forget(credential.id)
    resolve_items(db, credential, ("suspended",), note="An administrator reinstated the credential.")


def revoke(db: Session, credential: IntegrationCredential, *, actor: str) -> None:
    """Revoke: the row stays, the credential authenticates nothing. Flushes."""
    if credential.revoked_at is not None or clock.aware(credential.expires_at) <= clock.now():
        raise _not_active(credential)
    credential.revoked_at = clock.now()
    credential.revoked_by = actor
    db.flush()
    own = workload_audience.own(db, credential.tenant_id)
    if own is not None:
        own.claim([])
    resolve_items(db, credential, ("expiring", "suspended"), note="The credential was revoked.")


def resolve_items(db: Session, credential: IntegrationCredential, kinds: Iterable[str], *, note: str,
                  disposition: str = DISPOSITION_FIXED) -> List[str]:
    """Resolve the credential's open `integration:<kind>:<id>` items, as the
    integration guard. Returns their ids."""
    from app.services.assurance_inbox import AssuranceInboxService

    fingerprints = [f"integration:{kind}:{credential.id}" for kind in kinds]
    items = (
        db.query(AssuranceInboxItem)
        .filter(
            AssuranceInboxItem.tenant_id == credential.tenant_id,
            AssuranceInboxItem.fingerprint.in_(fingerprints),
            AssuranceInboxItem.state != INBOX_STATE_RESOLVED,
        )
        .all()
    )
    inbox = AssuranceInboxService()
    for item in items:
        inbox.resolve(db, item, admin=SYSTEM_ACTOR, disposition=disposition, note=note, by_system=True)
    db.flush()
    return [item.id for item in items]


def source_counts(db: Session, tenant_id: str, sources: List[IntegrationSource], counters: Any) -> Dict[str, Dict[str, Any]]:
    """Per source: active credentials, open items, new findings and 429
    answers of the last 24 hours."""
    from app.services.integrations import abuse

    now = clock.now()
    credentials = (
        db.query(IntegrationCredential)
        .filter(IntegrationCredential.tenant_id == tenant_id)
        .all()
    )
    by_source: Dict[str, List[IntegrationCredential]] = {}
    for credential in credentials:
        by_source.setdefault(credential.source_name, []).append(credential)
    out: Dict[str, Dict[str, Any]] = {}
    for source in sources:
        mine = by_source.get(source.source_name, [])
        out[source.source_name] = {
            "credentials": sum(1 for c in mine if state(c, now) in (STATE_ACTIVE, STATE_EXPIRING)),
            "open_items": abuse.open_items(db, tenant_id, source.source_name),
            "findings_last_24h": abuse.findings_since(db, tenant_id, source.source_name, now - timedelta(hours=24)),
            "rate_limited_last_24h": counters.rate_limited([c.id for c in mine], now) if counters else 0,
        }
    return out


__all__ = [
    "EXPIRING_WITHIN",
    "Issued",
    "METHOD_FIELDS",
    "STATE_ACTIVE",
    "STATE_EXPIRED",
    "STATE_EXPIRING",
    "STATE_REVOKED",
    "STATE_SUSPENDED",
    "create",
    "default_audience",
    "get",
    "reinstate",
    "renew",
    "resolve_items",
    "revoke",
    "rotate",
    "source_counts",
    "state",
    "view",
]
