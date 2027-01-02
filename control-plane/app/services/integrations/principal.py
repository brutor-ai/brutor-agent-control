# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The integration caller

A partner posting findings with an integration credential is a principal of
the registry (`app/composition/principals.py`, `integration`, credential
class `automation`): it acts on the tenant of its credential and on nothing
else. It never authenticates an admin route: a session JWT never stands for
it, and its secrets (`brutor_int_...`, the prefix it holds in the registry)
are refused there. It authenticates only at the findings ingest, here:

1. `Authorization: Bearer <value>` and `X-Tenant-ID` present;
2. a value starting `brutor_int_` is a shared secret: its SHA-256 is the
   `key_hash` of a `secret` credential, or its `previous_key_hash` while the
   rotation overlap lasts; any other value is a partner's workload-identity
   token (`oidc_auth`);
3. the credential is not revoked, not expired, and of the tenant named;

every failure up to here is one answer, 401 `integration_credential_invalid`
(no oracle). Then, the caller having proved the credential:

4. a suspended credential answers 403 `integration_credential_suspended`;
5. a credential without the scope `findings:write` answers 403
   `integration_scope_insufficient`.

An mTLS partner arrives through the core's mTLS listener, which verified its
X.509-SVID and found its credential; the core forwards with its key and
`X-Brutor-Integration-Credential` (`authenticate_forwarded`). Its key is
`BRUTOR_GATEWAY_SERVICE_API_KEY`, the value this control plane holds and
registered as the platform service key; both must hold (`require_gateway`).
The public route never reads that header.

What the abuse controls and the expiry task do is filed in the tenant's admin
audit trail by this principal, as the actor `system:integration-guard`
(`record_system_action`).
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, Optional, Tuple

from fastapi import HTTPException
from sqlalchemy import and_, or_, update
from sqlalchemy.orm import Session

from app.constants.integrations import (
    AUTH_METHOD_MTLS,
    AUTH_METHOD_SECRET,
    INTEGRATION_SCOPES,
)
from app.core.refusal import Refusal
from app.database.models.integration_credential import IntegrationCredential
from app.database.models.integration_source import IntegrationSource
from app.services.integrations import clock, oidc_auth
import app.services.tenant.standing as standing

NAME = "integration"
#: The prefix of a shared integration secret.
SECRET_PREFIX = "brutor_int_"
#: The header the core names a verified mTLS partner's credential in.
FORWARDED_CREDENTIAL_HEADER = "X-Brutor-Integration-Credential"
#: The actor of what the abuse controls and the expiry task do.
SYSTEM_ACTOR = "system:integration-guard"
#: How often a credential's last use is written.
TOUCH_INTERVAL = timedelta(seconds=60)
MAX_BEARER = 16 * 1024


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class IntegrationCaller:
    """A partner calling with one of its integration credentials. Holds no
    administrator permission: `has_permission` is always False."""

    password_change_required = False
    email = None
    full_name = None
    totp_enabled = False

    def __init__(self, credential: IntegrationCredential) -> None:
        self.credential = credential
        self.id = credential.id
        self.tenant_id = credential.tenant_id
        self.username = f"integration:{credential.source_name}:{credential.name}"

    def has_permission(self, permission_value: str) -> bool:
        return False

    def get_effective_permissions(self):
        return []


# ---------------------------------------------------------------------------
# The principal's parts (the registry's `PrincipalSpec`)
# ---------------------------------------------------------------------------


def verify(service, payload: Dict[str, Any], db: Session):
    """A session JWT never stands for an integration credential."""
    return None


def verify_bearer(db: Session, token: str, ip_address: Optional[str] = None):
    """An integration secret never authenticates an admin route: the
    registry hands every `brutor_int_` bearer here, and it is refused."""
    return None


def bearer_tenant(db: Session, token: str) -> Optional[str]:
    """None: an integration secret stands for no caller of an admin route,
    and the findings routes take the tenant themselves."""
    return None


def resolve_tenant(admin, tenant_id_query: Optional[str]) -> str:
    own = getattr(admin, "tenant_id", None)
    if not own:
        raise HTTPException(status_code=403, detail="Integration credential has no tenant")
    if tenant_id_query and tenant_id_query != own:
        raise HTTPException(status_code=403, detail="An integration credential acts on its own tenant only")
    return own


def find_session(db: Session, session_id: str):
    """An integration credential has no session."""
    return None


def owns(admin) -> bool:
    return isinstance(admin, IntegrationCaller)


def audit_entry(db: Session, logger, *, admin: Any, admin_id: Optional[str], tenant_id: Optional[str],
                affected_tenant_id: Optional[str], **fields: Any):
    """The row of an integration action in its tenant's trail: a partner's
    (`admin` an `IntegrationCaller`) or the integration guard's (`admin`
    None). The trail's `admin_id` names administrators; the actor is named in
    `details`."""
    from app.database.models.admin import TenantAdminAuditLog

    if admin is not None and not isinstance(admin, IntegrationCaller):
        return None
    tenant = admin.tenant_id if admin is not None else tenant_id
    if not tenant:
        return None
    details = dict(fields.pop("details", None) or {})
    if admin is None:
        details["actor"] = SYSTEM_ACTOR
    else:
        details.update({"actor": "integration", "credential_id": admin.credential.id,
                        "source_name": admin.credential.source_name})
    return TenantAdminAuditLog(tenant_id=tenant, admin_id=None, details=details, **fields)


def record_system_action(
    db: Session,
    *,
    tenant_id: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: Optional[Dict[str, Any]] = None,
) -> str:
    """File an action of `system:integration-guard` in the tenant's admin
    audit trail. Written with the session's commit (a rollback drops it)."""
    from app.core.admin_user.dependencies import get_audit_logger

    return get_audit_logger().log(
        action=action,
        db=db,
        admin=None,
        admin_type=NAME,
        resource_type=resource_type,
        resource_id=resource_id,
        tenant_id=tenant_id,
        affected_tenant_id=tenant_id,
        details=dict(details or {}),
    )


# ---------------------------------------------------------------------------
# Authentication at the ingest
# ---------------------------------------------------------------------------


class AuthFailure(Exception):
    """The answer to a request whose credential is not admitted."""

    def __init__(self, status: int, code: str, message: str, headers: Optional[Dict[str, str]] = None) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers or {}


def invalid() -> AuthFailure:
    return AuthFailure(
        401,
        "integration_credential_invalid",
        "The integration credential is missing, unknown, revoked, expired or not of this tenant.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _bearer(authorization: Optional[str]) -> Optional[str]:
    if not authorization or len(authorization) > MAX_BEARER:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer":
        return None
    value = value.strip()
    return value or None


def _live(credential: Optional[IntegrationCredential], tenant_id: str, now: datetime) -> bool:
    return (
        credential is not None
        and credential.tenant_id == tenant_id
        and credential.revoked_at is None
        and clock.aware(credential.expires_at) > now
    )


def _by_secret(db: Session, secret: str, now: datetime) -> Optional[IntegrationCredential]:
    from app.services.integrations.abuse import bind_time

    digest = sha256_hex(secret)
    return (
        db.query(IntegrationCredential)
        .filter(
            IntegrationCredential.auth_method == AUTH_METHOD_SECRET,
            or_(
                IntegrationCredential.key_hash == digest,
                and_(
                    IntegrationCredential.previous_key_hash == digest,
                    IntegrationCredential.previous_key_expires_at > bind_time(db, now),
                ),
            ),
        )
        .first()
    )


def authenticate_bearer(db: Session, authorization: Optional[str], tenant_id: Optional[str]) -> IntegrationCredential:
    """The credential of a request to the public route. Raises `AuthFailure`
    (401) or `oidc_auth.IssuerUnavailable` (the caller answers 503)."""
    value = _bearer(authorization)
    if value is None or not tenant_id:
        raise invalid()
    now = clock.now()
    if value.startswith(SECRET_PREFIX):
        credential = _by_secret(db, value, now)
    else:
        credential = oidc_auth.verify(db, tenant_id, value)
    if not _live(credential, tenant_id, now):
        raise invalid()
    return credential


def authenticate_forwarded(
    db: Session,
    authorization: Optional[str],
    tenant_id: Optional[str],
    credential_id: Optional[str],
) -> IntegrationCredential:
    """The credential of a request the core's mTLS listener forwarded. The
    caller is the platform service key (else 401 with no code: the route is
    the core's, not a partner's); the credential is the one the core named,
    re-checked: an `mtls` credential of the tenant, live."""
    require_gateway(db, authorization)
    if not tenant_id or not credential_id:
        raise invalid()
    credential = (
        db.query(IntegrationCredential)
        .filter(IntegrationCredential.id == credential_id, IntegrationCredential.tenant_id == tenant_id)
        .first()
    )
    if credential is None or credential.auth_method != AUTH_METHOD_MTLS or not _live(credential, tenant_id, clock.now()):
        raise invalid()
    return credential


def require_gateway(db: Session, authorization: Optional[str]) -> None:
    """The caller is the gateway: it presents `BRUTOR_GATEWAY_SERVICE_API_KEY`,
    the value this control plane holds, and that key is registered as the
    live platform service key. Else 401 with no code (the internal routes
    are the core's, not a partner's). A control plane that holds no key
    accepts no caller."""
    value = _bearer(authorization)
    if value is None or not gateways_own_key(value) or not platform_service_key(db, value):
        raise AuthFailure(
            401, "", "The platform service key is required for this route.", headers={"WWW-Authenticate": "Bearer"}
        )


def gateways_own_key(value: str) -> bool:
    """Is `value` the `BRUTOR_GATEWAY_SERVICE_API_KEY` this control plane
    holds (compared in constant time)?"""
    from app.constants.proxy import gateway_service_api_key

    configured = gateway_service_api_key().strip()
    return bool(configured) and hmac.compare_digest(value.encode("utf-8"), configured.encode("utf-8"))


def platform_service_key(db: Session, value: str) -> bool:
    """Is `value` the platform service key (an enabled, unrevoked, unexpired
    `api_keys` row flagged `is_platform_service`)?"""
    from app.database.models.api_key import APIKey

    digest = sha256_hex(value)
    row = (
        db.query(APIKey)
        .filter(APIKey.key_hash == digest, APIKey.is_platform_service.is_(True))
        .first()
    )
    if row is None or not hmac.compare_digest(row.key_hash or "", digest):
        return False
    if not row.enabled or row.revoked:
        return False
    return row.expires_at is None or clock.aware(row.expires_at) > clock.now()


def admit(db: Session, credential: IntegrationCredential) -> Tuple[IntegrationCredential, Optional[IntegrationSource]]:
    """The checks of a proved credential: suspension (403), what its tenant's
    standing allows (403), scope (403).
    Returns the credential and its source."""
    if credential.suspended_at is not None:
        raise AuthFailure(
            403,
            "integration_credential_suspended",
            "The integration credential is suspended; an administrator must reinstate it.",
        )
    try:
        # A finding is a write; asked once the credential has shown whose it is.
        standing.require(db, credential.tenant_id, standing.WRITE)
    except Refusal as refusal:
        raise AuthFailure(refusal.status_code, refusal.detail["code"], refusal.detail["message"]) from None
    if credential.scope not in INTEGRATION_SCOPES:
        raise AuthFailure(
            403, "integration_scope_insufficient", "The integration credential may not post findings."
        )
    source = (
        db.query(IntegrationSource)
        .filter(
            IntegrationSource.tenant_id == credential.tenant_id,
            IntegrationSource.source_name == credential.source_name,
        )
        .first()
    )
    return credential, source


def touch(db: Session, credential: IntegrationCredential) -> None:
    """Write the credential's last use, at most once a minute. Flushes."""
    from app.services.integrations.abuse import bind_time

    now = clock.now()
    last = credential.last_used_at
    if last is not None and now - clock.aware(last) < TOUCH_INTERVAL:
        return
    db.execute(
        update(IntegrationCredential)
        .where(
            IntegrationCredential.id == credential.id,
            or_(
                IntegrationCredential.last_used_at.is_(None),
                IntegrationCredential.last_used_at < bind_time(db, now - TOUCH_INTERVAL),
            ),
        )
        .values(last_used_at=now)
        .execution_options(synchronize_session=False)
    )


__all__ = [
    "AuthFailure",
    "FORWARDED_CREDENTIAL_HEADER",
    "IntegrationCaller",
    "NAME",
    "SECRET_PREFIX",
    "SYSTEM_ACTOR",
    "admit",
    "audit_entry",
    "authenticate_bearer",
    "authenticate_forwarded",
    "find_session",
    "invalid",
    "owns",
    "gateways_own_key",
    "platform_service_key",
    "require_gateway",
    "record_system_action",
    "resolve_tenant",
    "sha256_hex",
    "touch",
    "verify",
    "verify_bearer",
]
