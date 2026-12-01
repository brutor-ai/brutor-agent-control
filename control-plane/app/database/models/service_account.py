# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Service accounts: automation's own principal for the admin API.

A person signs in with a password and a second factor; a script cannot, and
borrowing a person's session for it either breaks with 2FA or defeats it. A
service account is a principal of its own (`service_account`,
`app/core/admin_user/service_account_principal.py`): it belongs to one
tenant, holds an explicit list of permissions (never more than the
administrator who granted them holds, and never one that manages
administrators, roles or service accounts), and authenticates with admin API
tokens:

* a token is `bsa_` and 43 characters (256 random bits), shown once and
  stored as its SHA-256;
* every token expires (at most `MAX_TOKEN_DAYS` days) and can be revoked;
* a token may narrow the account's permissions further, never widen them;
* the account's and the token's last use are recorded, and every action the
  account takes through the admin API lands in the tenant's audit trail with
  the account and the token named.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import JSON, Boolean, CheckConstraint, Column, DateTime, ForeignKey, Index, String, Text, text
from sqlalchemy.sql import func

from app.database import Base

TOKEN_PREFIX = "bsa_"
MAX_TOKEN_DAYS = 365


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


class ServiceAccount(Base):
    __tablename__ = "service_accounts"

    id = Column(String(50), primary_key=True)
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    name = Column(String(100), nullable=False, comment="Unique within the tenant without regard to case")
    description = Column(Text, nullable=True)
    permissions = Column(JSON, nullable=False, default=list, comment="The permissions the account holds")
    is_active = Column(Boolean, nullable=False, default=True, server_default=text("true"))
    created_by = Column(String(255), nullable=False, comment="The administrator who created it")
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())
    last_used_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("uix_service_accounts_tenant_name", "tenant_id", text("lower(name)"), unique=True),
        {"comment": "Service accounts: automation's principal for the admin API"},
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "description": self.description,
            "permissions": sorted(self.permissions or []),
            "is_active": bool(self.is_active),
            "created_by": self.created_by,
            "created_at": _iso(self.created_at),
            "updated_at": _iso(self.updated_at),
            "last_used_at": _iso(self.last_used_at),
        }


class ServiceAccountToken(Base):
    __tablename__ = "service_account_tokens"

    id = Column(String(36), primary_key=True)
    service_account_id = Column(String(50), ForeignKey("service_accounts.id", ondelete="CASCADE"), nullable=False)
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    name = Column(String(100), nullable=False, comment="What the token is for")
    token_prefix = Column(String(16), nullable=False, comment="The first characters of the token, to recognise it")
    token_sha256 = Column(String(64), nullable=False, comment="SHA-256 (hex) of the token; the token is never stored")
    permissions = Column(JSON, nullable=True, comment="Narrower than the account's; null: the account's")
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_by = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    last_used_ip = Column(String(45), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_by = Column(String(255), nullable=True)

    __table_args__ = (
        Index("uix_service_account_tokens_sha256", "token_sha256", unique=True),
        Index("ix_service_account_tokens_account", "service_account_id"),
        CheckConstraint("expires_at > created_at", name="ck_service_account_tokens_expiry"),
        {"comment": "Admin API tokens of service accounts, hashed, expiring"},
    )

    def state(self, now: Optional[datetime] = None) -> str:
        now = now or datetime.now(timezone.utc)
        expires = self.expires_at if self.expires_at.tzinfo else self.expires_at.replace(tzinfo=timezone.utc)
        if self.revoked_at is not None:
            return "revoked"
        return "expired" if expires <= now else "active"

    def effective_permissions(self, account: ServiceAccount) -> List[str]:
        held = set(account.permissions or [])
        return sorted(held & set(self.permissions) if self.permissions is not None else held)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "service_account_id": self.service_account_id,
            "name": self.name,
            "token_prefix": self.token_prefix,
            "permissions": sorted(self.permissions) if self.permissions is not None else None,
            "expires_at": _iso(self.expires_at),
            "created_by": self.created_by,
            "created_at": _iso(self.created_at),
            "last_used_at": _iso(self.last_used_at),
            "last_used_ip": self.last_used_ip,
            "revoked_at": _iso(self.revoked_at),
            "revoked_by": self.revoked_by,
            "state": self.state(),
        }
