# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Admin User RBAC Database Models - CLEAN VERSION
Models for system admins, tenant admins, roles, sessions, and audit logs

SECURITY MODEL:
- SystemAdmin: Platform-level administrators (no tenant_id)
- TenantAdmin: Tenant-scoped administrators (required tenant_id)
- TenantRole: Tenant-scoped roles with customizable permissions
- Separate tables prevent privilege escalation attacks

This is the CLEAN version for fresh installations - no legacy JSON fields
"""

from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from sqlalchemy import BigInteger, CheckConstraint, Column, String, Boolean, DateTime, ForeignKey, Text, JSON, Integer, Float, Index, UniqueConstraint, LargeBinary, text
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship

import bcrypt

from app.database import Base
from app.constants.tenant import TenantDefaultRole
from app.core import audit_attribution
from app.core.admin_user import lockout, session_kinds


#: The attribute a request's verified session narrows an administrator's row
#: with, for that request only (`app/core/admin_user/cli_sessions.py`): the
#: permissions the session was granted. Absent: the session holds every
#: permission the person holds. Never a column: the row is the person, the
#: scope is the session's.
SESSION_SCOPE_ATTR = "_brutor_session_scope"


def within_session_scope(row: Any, permission_value: str) -> bool:
    """Whether the session the request was verified with may use
    `permission_value` (the person's own permissions are asked separately)."""
    scope = row.__dict__.get(SESSION_SCOPE_ATTR)
    return scope is None or permission_value in scope


class SystemAdmin(Base):
    """
    System administrators with platform-wide access

    These admins can:
    - Create and manage tenants
    - View all tenant data
    - Configure platform settings
    - Manage other system admins

    Security: NO tenant_id - exists outside tenant hierarchy
    """
    __tablename__ = "system_admins"

    id = Column(String(50), primary_key=True)

    # NO tenant_id - system admins are global
    username = Column(String(100), nullable=False)
    email = Column(String(255), nullable=False)
    password_hash = Column(String(255), nullable=False)
    full_name = Column(String(200), nullable=True)

    # Status
    is_active = Column(Boolean, default=True, nullable=False)
    # Wrong answers never lock an account (`app/core/admin_user/lockout.py`);
    # an account is stopped by deactivating it, which refuses its sessions too.
    failed_login_attempts = Column(
        Integer, default=0, nullable=False,
        comment="Consecutive failed sign-ins, shown to administrators; decides nothing",
    )

    # Permissions (JSON for system admins - they don't use TenantRole)
    # System admins typically just have ["system:admin"] permission
    permissions = Column(JSON, nullable=False, default=lambda: [])

    # Audit fields
    last_login = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
    created_by = Column(String(50), nullable=True, comment="System admin who created this account")

    # 2FA / TOTP — mirrors the TenantAdmin fields below so the same
    # /admin/users/me/2fa/* endpoints work for both admin types.
    # Nullable: 2FA is opt-in; an admin that hasn't enrolled has
    # NULL for secret/verified_at and enabled=false. Recovery codes are rows of
    # `admin_recovery_codes`.
    totp_secret = Column(Text, nullable=True, comment="Encrypted TOTP shared secret. Null until /2fa/setup runs.")
    totp_enabled = Column(Boolean, default=False, nullable=False, comment="True once a verification code has been accepted.", server_default=text("false"))
    totp_verified_at = Column(DateTime(timezone=True), nullable=True, comment="When 2FA was first verified.")
    totp_last_step = Column(BigInteger, nullable=True, comment="The RFC 6238 time step of the last TOTP code accepted: a code of that step or an earlier one is refused (a code is good once)")

    # Relationships
    sessions = relationship("SystemAdminSession", back_populates="admin", cascade="all, delete-orphan")
    audit_logs = relationship("SystemAdminAuditLog", back_populates="admin")

    __table_args__ = (
        # Unique without regard to case, as every lookup compares
        # (`app/database/names.py`).
        Index('uix_system_admins_username', text('lower(username)'), unique=True),
        Index('uix_system_admins_email', text('lower(email)'), unique=True),
        Index('ix_system_admins_active', 'is_active'),
        Index('ix_system_admins_created', 'created_at'),
        {'comment': 'Platform-level system administrators (no tenant association)'}
    )

    def __repr__(self) -> str:
        return f"<SystemAdmin(id='{self.id}', username='{self.username}')>"

    def has_permission(self, permission_value: str) -> bool:
        """Whether the system admin holds `permission_value`, within the
        scope of the session the request was verified with."""
        held = permission_value in self.permissions or "system:admin" in self.permissions
        return held and within_session_scope(self, permission_value)

    def get_effective_permissions(self) -> List[str]:
        """The permissions the system admin may use in this request: its
        own, or the ones its session's scope keeps of them."""
        scope = self.__dict__.get(SESSION_SCOPE_ATTR)
        if scope is not None:
            return sorted(p for p in scope if self.has_permission(p))
        return list(self.permissions or [])

    def set_password(self, password: str) -> None:
        """Hash and set password for sys admin"""
        from app.core.password_rule import check_password

        check_password(password)
        salt = bcrypt.gensalt()
        password_hash = bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')
        self.password_hash = password_hash
        self.updated_at = datetime.now(timezone.utc)

    def to_dict(self, include_sensitive: bool = False) -> Dict[str, Any]:
        """Convert to dictionary for API responses"""
        data = {
            "id": self.id,
            "admin_type": "system",
            "username": self.username,
            "email": self.email,
            "full_name": self.full_name,
            "is_active": self.is_active,
            "failed_sign_ins": self.failed_login_attempts or 0,
            "roles": ["super_admin"] if "system:admin" in self.permissions else [],
            "permissions": self.get_effective_permissions(),
            "last_login": self.last_login.isoformat() if self.last_login else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "totp_enabled": self.totp_enabled or False,
        }

        if include_sensitive:
            data["failed_login_attempts"] = self.failed_login_attempts

        return data


class TenantRole(Base):
    """
    Tenant-scoped roles with customizable permissions

    Each tenant can define their own roles with custom permission sets.
    System roles (is_system=True) are created during tenant initialization.
    """
    __tablename__ = "tenant_roles"

    id = Column(String(50), primary_key=True)

    # Multi-tenancy - REQUIRED
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant this role belongs to"
    )

    name = Column(String(100), nullable=False, comment="Role name (unique within tenant)")
    description = Column(Text, nullable=True, comment="Human-readable description of the role")

    # System roles can be modified but not deleted
    is_system = Column(Boolean, default=False, nullable=False, comment="System role (cannot be deleted)")

    # Audit fields
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
    created_by = Column(String(50), nullable=True, comment="Admin who created this role")

    # Relationships
    permissions = relationship("TenantRolePermission", back_populates="role", cascade="all, delete-orphan")
    tenant_admins = relationship("TenantAdmin", back_populates="role")

    __table_args__ = (
        UniqueConstraint('tenant_id', 'name', name='uix_tenant_roles_tenant_name'),
        Index('ix_tenant_roles_tenant', 'tenant_id'),
        Index('ix_tenant_roles_tenant_system', 'tenant_id', 'is_system'),
        Index('ix_tenant_roles_tenant_name', 'tenant_id', 'name'),
        {'comment': 'Tenant-scoped roles with customizable permissions'}
    )

    def __repr__(self) -> str:
        return f"<TenantRole(id='{self.id}', tenant_id='{self.tenant_id}', name='{self.name}', is_system={self.is_system})>"

    @property
    def for_administrators(self) -> bool:
        """Whether an administrator can have it. The built-in Tenant User is
        for people of the Portal; a tenant's own role may be called anything."""
        return not (self.is_system and self.name == TenantDefaultRole.END_USER.value)

    def get_permissions(self) -> List[str]:
        """Get list of permission strings for this role"""
        return [rp.permission for rp in self.permissions]

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for API responses"""
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "description": self.description,
            "is_system": self.is_system,
            "permissions": self.get_permissions(),
            "permission_count": len(self.permissions),
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "created_by": self.created_by
        }


class TenantRolePermission(Base):
    """
    Junction table linking roles to permissions

    This allows flexible permission assignment to roles.
    """
    __tablename__ = "tenant_role_permissions"

    id = Column(String(50), primary_key=True)

    role_id = Column(
        String(50),
        ForeignKey("tenant_roles.id", ondelete="CASCADE"),
        nullable=False,
        comment="Role this permission belongs to"
    )

    permission = Column(String(100), nullable=False, comment="Permission string (e.g., 'mcp:server:create')")

    # Audit
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    # Relationships
    role = relationship("TenantRole", back_populates="permissions")

    __table_args__ = (
        UniqueConstraint('role_id', 'permission', name='uix_tenant_role_permissions_role_permission'),
        Index('ix_tenant_role_permissions_role', 'role_id'),
        Index('ix_tenant_role_permissions_permission', 'permission'),
        {'comment': 'Permissions assigned to tenant roles'}
    )

    def __repr__(self) -> str:
        return f"<TenantRolePermission(role_id='{self.role_id}', permission='{self.permission}')>"


class TenantAdmin(Base):
    """
    Tenant-scoped administrators with role-based access control

    These admins can:
    - Manage their tenant's users, servers, and configurations
    - View only their tenant's data
    - Cannot see or access other tenants

    Security: REQUIRED tenant_id - scoped to single tenant
    """
    __tablename__ = "tenant_admins"

    id = Column(String(50), primary_key=True)

    # Multi-tenancy - REQUIRED (not nullable)
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant this admin belongs to"
    )

    # Role assignment - links to TenantRole (REQUIRED for new installs)
    role_id = Column(
        String(50),
        ForeignKey("tenant_roles.id", ondelete="SET NULL"),
        nullable=False,  # Required for fresh installs
        comment="Role assigned to this admin"
    )

    username = Column(String(100), nullable=False)
    email = Column(String(255), nullable=False)
    password_hash = Column(String(255), nullable=False)
    full_name = Column(String(200), nullable=True)

    # Status
    is_active = Column(Boolean, default=True, nullable=False)
    # Wrong answers never lock an account (`app/core/admin_user/lockout.py`);
    # an account is stopped by deactivating it, which refuses its sessions too.
    failed_login_attempts = Column(
        Integer, default=0, nullable=False,
        comment="Consecutive failed sign-ins, shown to administrators; decides nothing",
    )

    # Audit fields
    last_login = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
    created_by = Column(String(50), nullable=True, comment="Admin who created this account")

    # Profile Photo
    avatar_url = Column(String(500), nullable=True, comment="External URL or internal /v1/assets/... path")
    photo_data = Column(LargeBinary, nullable=True, comment="Uploaded photo binary")
    photo_mime_type = Column(String(100), nullable=True, comment="Photo MIME type")
    photo_size = Column(Integer, nullable=True, comment="Photo file size in bytes")
    photo_hash = Column(String(64), nullable=True, comment="SHA256 hash for ETag/dedup")

    # Two-Factor Authentication (TOTP)
    totp_secret = Column(Text, nullable=True, comment="Encrypted TOTP secret key")
    totp_enabled = Column(Boolean, default=False, nullable=False, comment="Whether 2FA is active")
    totp_verified_at = Column(DateTime(timezone=True), nullable=True, comment="When 2FA was first verified")
    totp_last_step = Column(BigInteger, nullable=True, comment="The RFC 6238 time step of the last TOTP code accepted: a code of that step or an earlier one is refused (a code is good once)")

    # Set when the account's password was generated for it (the first
    # administrator of a tenant created without credentials): until the
    # account has changed it, every admin route but signing out, `GET /me`
    # and `POST /me/change-password` refuses it.
    password_change_required = Column(
        Boolean, default=False, nullable=False, server_default=text("false"),
        comment="The account must change its password before anything else (a generated password).",
    )

    # External identity of an administrator. Nothing writes these columns
    # in this release (SAML single sign-on is not in it); every
    # administrator signs in with a password. The Core Gateway's approval
    # separation of duties reads them (`services/agent_approval.rs`,
    # `APPROVER_STANDING_SQL`), so they stay while that read does.
    idp_server_id = Column(
        String(255),
        ForeignKey("idp_servers.id", ondelete="SET NULL"),
        nullable=True,
        comment=(
            "FK to the SAML IdP that JIT-provisioned this admin. "
            "Lookup key is (tenant_id, idp_server_id, idp_subject)."
        ),
    )
    idp_subject = Column(
        String(512),
        nullable=True,
        comment="SAML Subject/NameID — stable identifier from the IdP.",
    )

    # Relationships
    role = relationship("TenantRole", back_populates="tenant_admins")
    sessions = relationship("TenantAdminSession", back_populates="admin", cascade="all, delete-orphan")
    audit_logs = relationship("TenantAdminAuditLog", back_populates="admin")

    __table_args__ = (
        # Unique within the tenant without regard to case, as every lookup
        # compares (`app/database/names.py`).
        Index('uix_tenant_admins_tenant_username', 'tenant_id', text('lower(username)'), unique=True),
        Index('uix_tenant_admins_tenant_email', 'tenant_id', text('lower(email)'), unique=True),
        Index('ix_tenant_admins_tenant_active', 'tenant_id', 'is_active'),
        Index('ix_tenant_admins_tenant_role', 'tenant_id', 'role_id'),
        Index('ix_tenant_admins_tenant_failed_logins', 'tenant_id', 'failed_login_attempts'),
        Index('ix_tenant_admins_tenant_created', 'tenant_id', 'created_at'),
        Index('ix_tenant_admins_idp_lookup', 'tenant_id', 'idp_server_id', 'idp_subject'),
        {'comment': 'Tenant-scoped administrators with RBAC'}
    )

    def __repr__(self) -> str:
        return f"<TenantAdmin(id='{self.id}', tenant_id='{self.tenant_id}', username='{self.username}', role_id={self.role_id})>"

    def has_permission(self, permission_value: str) -> bool:
        """
        Check if tenant admin has specific permission via their assigned role
        """
        # No role assigned = no permissions
        if not self.role:
            return False

        # Check for SYSTEM_ADMIN permission (special case - bypasses all checks)
        role_permissions = self.role.get_permissions()
        held = "system:admin" in role_permissions or permission_value in role_permissions

        # And within the scope of the session the request was verified with.
        return held and within_session_scope(self, permission_value)

    def has_role(self, role_name: str) -> bool:
        """Check if tenant admin has specific role by name"""
        return self.role and self.role.name == role_name

    def get_effective_permissions(self) -> List[str]:
        """The permissions this admin may use in this request: its role's,
        or the ones its session's scope keeps of them."""
        if not self.role:
            return []
        scope = self.__dict__.get(SESSION_SCOPE_ATTR)
        if scope is not None:
            return sorted(p for p in scope if self.has_permission(p))
        return self.role.get_permissions()

    def set_password(self, password: str) -> None:
        """Hash and set password for tenant admin"""
        from app.core.password_rule import check_password

        check_password(password)
        salt = bcrypt.gensalt()
        password_hash = bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')
        self.password_hash = password_hash
        self.updated_at = datetime.now(timezone.utc)

    def to_dict(self, include_sensitive: bool = False) -> Dict[str, Any]:
        """Convert to dictionary for API responses"""
        data = {
            "id": self.id,
            "admin_type": "tenant",
            "tenant_id": self.tenant_id,
            "username": self.username,
            "email": self.email,
            "full_name": self.full_name,
            "is_active": self.is_active,
            "failed_sign_ins": self.failed_login_attempts or 0,
            "role_id": self.role_id,
            "role_name": self.role.name if self.role else None,
            "roles": [self.role.name] if self.role else [],
            "permissions": self.get_effective_permissions(),
            "last_login": self.last_login.isoformat() if self.last_login else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "avatar_url": self.avatar_url,
            "totp_enabled": self.totp_enabled or False,
            "password_change_required": bool(self.password_change_required),
        }

        if include_sensitive:
            data["failed_login_attempts"] = self.failed_login_attempts

        return data



# The columns of a session's kind, on both admin session tables
# (`app/core/admin_user/session_kinds.py`). A Console session leaves the
# last three empty.
SCOPE_COMMENT = (
    "The permissions the session may use, granted at sign-in and never wider than the person's; "
    "null: every permission the person holds"
)
SESSION_CLIENT_COMMENT = "Self-reported: the client's label (X-Brutor-Client) at sign-in, bounded"
HOST_LABEL_COMMENT = "Self-reported: the host label the client gave at sign-in, bounded"
MAX_HOST_LABEL_LEN = 128


def _session_kind_columns():
    return (
        Column(String(16), nullable=False, default=session_kinds.ClientKind.CONSOLE.value,
               server_default=session_kinds.ClientKind.CONSOLE.value, comment=session_kinds.KIND_COMMENT),
        Column(JSON, nullable=True, comment=SCOPE_COMMENT),
        Column(String(audit_attribution.MAX_CLIENT_LEN), nullable=True, comment=SESSION_CLIENT_COMMENT),
        Column(String(MAX_HOST_LABEL_LEN), nullable=True, comment=HOST_LABEL_COMMENT),
    )


def _second_factor_column() -> Column:
    return Column(
        String(16), nullable=True,
        comment="What the sign-in proved beside the password: passkey, totp, recovery_code; NULL: nothing",
    )


def _session_kind_check(table: str) -> CheckConstraint:
    return CheckConstraint(session_kinds.kind_check(), name=f"ck_{table}_kind")


def session_kind_fields(row: Any) -> Dict[str, Any]:
    """What a session row says of its kind, for an answer."""
    from app.core.admin_user import cli_sessions

    idle = cli_sessions.idle_expires_at(row)
    return {
        "kind": row.kind,
        "scope": list(row.scope) if row.scope is not None else None,
        "client": row.client,
        "host_label": row.host_label,
        "idle_expires_at": idle.isoformat() if idle else None,
    }


class SystemAdminSession(Base):
    """Session tracking for system administrators"""
    __tablename__ = "system_admin_sessions"

    id = Column(String(50), primary_key=True)
    admin_id = Column(String(50), ForeignKey("system_admins.id", ondelete="CASCADE"), nullable=False)

    # Session security
    token_hash = Column(String(255), nullable=False, comment="Hashed JWT token for validation")
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(Text, nullable=True)
    risk_score = Column(Float, default=0.0, nullable=False, comment="Session risk score (0-1)")

    # Session lifecycle
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    last_activity = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    # Session state
    is_active = Column(Boolean, default=True, nullable=False)
    deactivated_at = Column(DateTime(timezone=True), nullable=True)
    deactivation_reason = Column(String(100), nullable=True)

    # The session's kind (`app/core/admin_user/session_kinds.py`)
    kind, scope, client, host_label = _session_kind_columns()
    second_factor = _second_factor_column()

    # Relationships
    admin = relationship("SystemAdmin", back_populates="sessions")

    __table_args__ = (
        _session_kind_check("system_admin_sessions"),
        Index('ix_system_admin_sessions_token_hash', 'token_hash'),
        Index('ix_system_admin_sessions_admin_active', 'admin_id', 'is_active'),
        Index('ix_system_admin_sessions_expires', 'expires_at'),
        Index('ix_system_admin_sessions_risk', 'risk_score'),
        Index('ix_system_admin_sessions_ip', 'ip_address'),
        {'comment': 'Session tracking for system administrators'}
    )

    def __repr__(self) -> str:
        return f"<SystemAdminSession(id='{self.id}', admin_id='{self.admin_id}', active={self.is_active})>"

    def is_expired(self) -> bool:
        """Whether the session has ended by time: past its expiry, or, for a
        kind with an idle timeout, idle longer than it."""
        from app.core.admin_user import cli_sessions

        now = datetime.now(timezone.utc)
        expires = self.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        idle = cli_sessions.idle_expires_at(self)
        return now > expires or (idle is not None and now >= idle)

    def deactivate(self, reason: str = "manual") -> None:
        """Deactivate this session"""
        self.is_active = False
        self.deactivated_at = datetime.now(timezone.utc)
        self.deactivation_reason = reason
        # The per-request read model must refuse this session immediately.
        from app.services import auth_read_model
        auth_read_model.forget_session(self.id)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for API responses"""
        return {
            "id": self.id,
            "admin_id": self.admin_id,
            "session_type": "system",
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "risk_score": self.risk_score,
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "last_activity": self.last_activity.isoformat(),
            "is_active": self.is_active,
            "deactivation_reason": self.deactivation_reason,
            **session_kind_fields(self),
        }


class TenantAdminSession(Base):
    """Session tracking for tenant administrators"""
    __tablename__ = "tenant_admin_sessions"

    id = Column(String(50), primary_key=True)
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    admin_id = Column(String(50), ForeignKey("tenant_admins.id", ondelete="CASCADE"), nullable=False)

    # Session security
    token_hash = Column(String(255), nullable=False, comment="Hashed JWT token for validation")
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(Text, nullable=True)
    risk_score = Column(Float, default=0.0, nullable=False, comment="Session risk score (0-1)")

    # Session lifecycle
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    last_activity = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    # Session state
    is_active = Column(Boolean, default=True, nullable=False)
    deactivated_at = Column(DateTime(timezone=True), nullable=True)
    deactivation_reason = Column(String(100), nullable=True)

    # The session's kind (`app/core/admin_user/session_kinds.py`)
    kind, scope, client, host_label = _session_kind_columns()
    second_factor = _second_factor_column()
    second_factor_at = Column(
        DateTime(timezone=True), nullable=True,
        comment="When the person last showed a second factor again in this session, for what needs one of now")

    # Relationships
    admin = relationship("TenantAdmin", back_populates="sessions")

    __table_args__ = (
        _session_kind_check("tenant_admin_sessions"),
        Index('ix_tenant_admin_sessions_token_hash', 'token_hash'),
        Index('ix_tenant_admin_sessions_tenant_active', 'tenant_id', 'is_active'),
        Index('ix_tenant_admin_sessions_tenant_admin_active', 'tenant_id', 'admin_id', 'is_active'),
        Index('ix_tenant_admin_sessions_tenant_expires', 'tenant_id', 'expires_at'),
        Index('ix_tenant_admin_sessions_tenant_risk', 'tenant_id', 'risk_score'),
        Index('ix_tenant_admin_sessions_tenant_ip', 'tenant_id', 'ip_address'),
        {'comment': 'Session tracking for tenant administrators'}
    )

    def __repr__(self) -> str:
        return f"<TenantAdminSession(id='{self.id}', tenant_id='{self.tenant_id}', admin_id='{self.admin_id}', active={self.is_active})>"

    def is_expired(self) -> bool:
        """Whether the session has ended by time: past its expiry, or, for a
        kind with an idle timeout, idle longer than it."""
        from app.core.admin_user import cli_sessions

        now = datetime.now(timezone.utc)
        expires = self.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        idle = cli_sessions.idle_expires_at(self)
        return now > expires or (idle is not None and now >= idle)

    def deactivate(self, reason: str = "manual") -> None:
        """Deactivate this session"""
        self.is_active = False
        self.deactivated_at = datetime.now(timezone.utc)
        self.deactivation_reason = reason
        # The per-request read model must refuse this session immediately.
        from app.services import auth_read_model
        auth_read_model.forget_session(self.id)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for API responses"""
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "admin_id": self.admin_id,
            "session_type": "tenant",
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "risk_score": self.risk_score,
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "last_activity": self.last_activity.isoformat(),
            "is_active": self.is_active,
            "deactivation_reason": self.deactivation_reason,
            **session_kind_fields(self),
        }


# The attribution columns of both admin audit trails
# (`app/core/audit_attribution.py`). A row built without them (a sweep, a
# command on the server) takes the context's: the request's, or the
# system's outside a request.
CHANNEL_COMMENT = (
    "Verified: the channel of the credential the action came through, decided by the server "
    "(console, cli, api_token, service_account, system)"
)
CLIENT_COMMENT = (
    "Self-reported: the client's own label (X-Brutor-Client), bounded; a label, never an identity"
)


def _channel_check(table: str) -> CheckConstraint:
    allowed = ", ".join(f"'{c}'" for c in sorted(audit_attribution.CHANNELS))
    return CheckConstraint(f"channel IN ({allowed})", name=f"ck_{table}_channel")


def _client_check(table: str) -> CheckConstraint:
    # Postgres only (`~`); the in-process test database has no regular
    # expressions.
    return CheckConstraint(
        f"client ~ '{audit_attribution.CLIENT_PATTERN}'", name=f"ck_{table}_client",
    ).ddl_if(dialect="postgresql")


def _channel_column() -> Column:
    return Column(String(20), nullable=False, default=audit_attribution.current_channel, comment=CHANNEL_COMMENT)


def _client_column() -> Column:
    return Column(String(audit_attribution.MAX_CLIENT_LEN), nullable=True,
                  default=audit_attribution.current_client, comment=CLIENT_COMMENT)


class SystemAdminAuditLog(Base):
    """Audit log for system admin actions"""
    __tablename__ = "system_admin_audit_logs"

    id = Column(String(50), primary_key=True)
    admin_id = Column(String(50), ForeignKey("system_admins.id", ondelete="SET NULL"), nullable=True)

    # Action details
    action = Column(String(100), nullable=False)
    resource_type = Column(String(50), nullable=True)
    resource_id = Column(String(100), nullable=True)
    affected_tenant_id = Column(String(255), nullable=True, comment="Tenant affected by this action (if applicable)")

    # Request context
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(Text, nullable=True)
    request_method = Column(String(10), nullable=True)
    request_path = Column(String(500), nullable=True)
    channel = _channel_column()
    client = _client_column()

    # Result
    success = Column(Boolean, nullable=False)
    details = Column(JSON, nullable=True)

    # Timestamp
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    # Relationships
    admin = relationship("SystemAdmin", back_populates="audit_logs")

    __table_args__ = (
        Index('ix_system_admin_audit_logs_timestamp', 'timestamp'),
        Index('ix_system_admin_audit_logs_admin_timestamp', 'admin_id', 'timestamp'),
        Index('ix_system_admin_audit_logs_action_timestamp', 'action', 'timestamp'),
        Index('ix_system_admin_audit_logs_affected_tenant', 'affected_tenant_id', 'timestamp'),
        Index('ix_system_admin_audit_logs_success_timestamp', 'success', 'timestamp'),
        Index('ix_system_admin_audit_logs_ip', 'ip_address', 'timestamp'),
        Index('ix_system_admin_audit_logs_channel', 'channel', 'timestamp'),
        Index('ix_system_admin_audit_logs_client', 'client', 'timestamp'),
        _channel_check('system_admin_audit_logs'),
        _client_check('system_admin_audit_logs'),
        {'comment': 'Audit trail for system admin actions'}
    )

    def __repr__(self) -> str:
        return f"<SystemAdminAuditLog(id='{self.id}', action='{self.action}', success={self.success})>"

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for API responses"""
        return {
            "id": self.id,
            "admin_id": self.admin_id,
            "admin_type": "system",
            "action": self.action,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "affected_tenant_id": self.affected_tenant_id,
            "success": self.success,
            "details": self.details or {},
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "channel": self.channel,
            "client": self.client,
            "request_method": self.request_method,
            "request_path": self.request_path,
            "timestamp": self.timestamp.isoformat()
        }


class TenantAdminAuditLog(Base):
    """Audit log for tenant admin actions"""
    __tablename__ = "tenant_admin_audit_logs"

    id = Column(String(50), primary_key=True)
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    admin_id = Column(String(50), ForeignKey("tenant_admins.id", ondelete="SET NULL"), nullable=True)

    # Action details
    action = Column(String(100), nullable=False)
    resource_type = Column(String(50), nullable=True)
    resource_id = Column(String(100), nullable=True)

    # Request context
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(Text, nullable=True)
    request_method = Column(String(10), nullable=True)
    request_path = Column(String(500), nullable=True)
    channel = _channel_column()
    client = _client_column()

    # Result
    success = Column(Boolean, nullable=False)
    details = Column(JSON, nullable=True)

    # Timestamp
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    # Relationships
    admin = relationship("TenantAdmin", back_populates="audit_logs")

    __table_args__ = (
        Index('ix_tenant_admin_audit_logs_tenant_timestamp', 'tenant_id', 'timestamp'),
        Index('ix_tenant_admin_audit_logs_tenant_admin_timestamp', 'tenant_id', 'admin_id', 'timestamp'),
        Index('ix_tenant_admin_audit_logs_tenant_action_timestamp', 'tenant_id', 'action', 'timestamp'),
        Index('ix_tenant_admin_audit_logs_tenant_resource', 'tenant_id', 'resource_type', 'resource_id', 'timestamp'),
        Index('ix_tenant_admin_audit_logs_tenant_success_timestamp', 'tenant_id', 'success', 'timestamp'),
        Index('ix_tenant_admin_audit_logs_tenant_ip', 'tenant_id', 'ip_address', 'timestamp'),
        Index('ix_tenant_admin_audit_logs_tenant_channel', 'tenant_id', 'channel', 'timestamp'),
        Index('ix_tenant_admin_audit_logs_tenant_client', 'tenant_id', 'client', 'timestamp'),
        _channel_check('tenant_admin_audit_logs'),
        _client_check('tenant_admin_audit_logs'),
        {'comment': 'Audit trail for tenant admin actions'}
    )

    def __repr__(self) -> str:
        return f"<TenantAdminAuditLog(id='{self.id}', tenant_id='{self.tenant_id}', action='{self.action}', success={self.success})>"

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for API responses"""
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "admin_id": self.admin_id,
            "admin_type": "tenant",
            "action": self.action,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "success": self.success,
            "details": self.details or {},
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "channel": self.channel,
            "client": self.client,
            "request_method": self.request_method,
            "request_path": self.request_path,
            "timestamp": self.timestamp.isoformat()
        }