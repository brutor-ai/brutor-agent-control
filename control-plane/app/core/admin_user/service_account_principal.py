# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The service account as a principal (`service_account`, credential class
`automation`; `app/database/models/service_account.py`).

Its credential is an opaque admin API token (`bsa_...`), not a session JWT:
`verify_bearer` finds the token by its SHA-256 and answers the account for a
token that is active (not expired, not revoked) of an account that is
active. The caller is a `ServiceAccountCaller`: what route code reads of an
administrator (`id`, `username`, `tenant_id`, `has_permission`), with the
permissions the token carries, which are the account's or fewer.

A service account is pinned to its tenant as a tenant administrator is. It
has no row of an administrator (`find_admin`), so the routes of a person's
own account (password, 2FA) refuse it, and it never signs in. Its actions
are filed in its tenant's audit trail, naming the account and the token.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.database.models.service_account import TOKEN_PREFIX, ServiceAccount, ServiceAccountToken

NAME = "service_account"

#: Permissions a service account never holds: whatever manages who may do
#: what (administrators, roles, second factors, service accounts) stays with
#: people, and so does deciding a tool approval or an AI System's contract:
#: the decision is the human oversight it asks for, recorded as a person's.
#: Opening a private address takes a fresh proof, which only a person has.
NOT_GRANTABLE = frozenset({
    "system:admin",
    "admin:user:create",
    "admin:user:update",
    "admin:user:delete",
    "admin:mfa:reset",
    "enduser:mfa:reset",
    "roles:create",
    "roles:update",
    "roles:delete",
    "roles:assign",
    "service_account:manage",
    "platform:catalog:manage",
    "tool_approval:manage",
    "ai_system_contract:approve",
    # Where a company's calls go, and what is let into its network.
    "private_network:manage",
    "private_network:enrol",
    "allowed_address:manage",
})

#: How often a token's last use is written (a request does not write a row each time).
TOUCH_SECONDS = 60


def sha256_hex(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class ServiceAccountCaller:
    """A service account calling through one of its tokens."""

    password_change_required = False
    email = None
    full_name = None
    totp_enabled = False

    def __init__(self, account: ServiceAccount, token: ServiceAccountToken) -> None:
        self.account = account
        self.token = token
        self.id = account.id
        self.tenant_id = account.tenant_id
        self.username = f"service-account:{account.name}"
        self.permissions: List[str] = token.effective_permissions(account)

    def has_permission(self, permission_value: str) -> bool:
        return permission_value in self.permissions and permission_value not in NOT_GRANTABLE

    def get_effective_permissions(self) -> List[str]:
        return list(self.permissions)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "admin_type": NAME,
            "tenant_id": self.tenant_id,
            "username": self.username,
            "email": None,
            "full_name": self.account.name,
            "is_active": True,
            "failed_sign_ins": 0,
            "role_id": None,
            "role_name": None,
            "roles": [],
            "permissions": list(self.permissions),
            "last_login": None,
            "created_at": self.account.created_at.isoformat() if self.account.created_at else None,
            "totp_enabled": False,
            "password_change_required": False,
            "service_account": {"name": self.account.name, "token_id": self.token.id, "token_name": self.token.name},
        }


def verify_bearer(db: Session, token: str, ip_address: Optional[str] = None) -> Optional[Tuple[ServiceAccountCaller, None]]:
    """The caller a `bsa_` token stands for, or None."""
    if not token.startswith(TOKEN_PREFIX) or len(token) > 128:
        return None
    row = db.query(ServiceAccountToken).filter(ServiceAccountToken.token_sha256 == sha256_hex(token)).first()
    now = datetime.now(timezone.utc)
    if row is None or row.state(now) != "active":
        return None
    account = (
        db.query(ServiceAccount)
        .filter(ServiceAccount.id == row.service_account_id, ServiceAccount.tenant_id == row.tenant_id)
        .first()
    )
    if account is None or not account.is_active:
        return None
    last = row.last_used_at
    if last is not None and last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    if last is None or now - last > timedelta(seconds=TOUCH_SECONDS):
        # Its own short transaction, like a session's activity: the request
        # never holds the row.
        row.last_used_at = now
        row.last_used_ip = ip_address
        account.last_used_at = now
        db.commit()
    return ServiceAccountCaller(account, row), None


def bearer_tenant(db: Session, token: str) -> Optional[str]:
    """The tenant of a live `bsa_` token, or None: what the tenant gates ask
    before the token is verified. Reads one row and records nothing."""
    if not token.startswith(TOKEN_PREFIX) or len(token) > 128:
        return None
    row = db.query(ServiceAccountToken).filter(ServiceAccountToken.token_sha256 == sha256_hex(token)).first()
    if row is None or row.state(datetime.now(timezone.utc)) != "active":
        return None
    return row.tenant_id


def verify(service, payload: Dict[str, Any], db: Session):
    """A session JWT never stands for a service account."""
    return None


def resolve_tenant(admin, tenant_id_query: Optional[str]) -> str:
    own = getattr(admin, "tenant_id", None)
    if not own:
        raise HTTPException(status_code=403, detail="Service account has no tenant")
    if tenant_id_query and tenant_id_query != own:
        raise HTTPException(status_code=403, detail="A service account acts on its own tenant only")
    return own


def find_session(db: Session, session_id: str):
    return None


def owns(admin: Any) -> bool:
    return isinstance(admin, ServiceAccountCaller)


def audit_entry(db: Session, logger, *, admin: Any, admin_id: Optional[str], tenant_id: Optional[str],
                affected_tenant_id: Optional[str], **fields: Any):
    """The row of a service account's action, in its tenant's trail. The
    trail's `admin_id` names administrators; the account and the token are
    named in `details`."""
    from app.database.models.admin import TenantAdminAuditLog

    if admin is None or not isinstance(admin, ServiceAccountCaller):
        return None
    details = dict(fields.pop("details", None) or {})
    details.update({
        "actor": "service_account",
        "service_account_id": admin.account.id,
        "service_account": admin.account.name,
        "token_id": admin.token.id,
    })
    return TenantAdminAuditLog(tenant_id=admin.tenant_id, admin_id=None, details=details, **fields)
