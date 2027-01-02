# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Authentication endpoints Pydantic REQUEST/RESPONSE models
"""

from pydantic import EmailStr, Field
from app.core.model_base import BrutorModel
from typing import Any, Optional, List, Dict

from app.api.v1.pagination import OffsetPage

from pydantic import ConfigDict, model_validator

from app.constants.tenant import TenantDefault
from app.core.admin_user.session_kinds import ClientKind
from app.core.password_rule import NewPassword

#: The most permissions a scope may name.
MAX_SCOPE_PERMISSIONS = 500


class SessionKindRequest(BrutorModel):
    """What a sign-in asks of the session it issues
    (`app/core/admin_user/session_kinds.py`)."""

    client_kind: Optional[ClientKind] = Field(
        None,
        description=(
            "The kind of session to issue. Omitted or `console`: the session token as today (the "
            "Admin Console's cookie for a browser, a bearer token for anyone else). `cli`: a CLI "
            "session (an opaque `bcs_` bearer token, 8 hours idle and 30 days at most, listed and "
            "revocable with the person's sessions); a browser is refused it. The set is extensible."
        ),
    )
    scope: Optional[List[str]] = Field(
        None, max_length=MAX_SCOPE_PERMISSIONS,
        description=(
            "`cli` only: the permissions the session may use, of the ones the person holds. "
            "A permission the person does not hold is never granted. Omitted: all they hold."
        ),
    )
    read_only: bool = Field(
        False, description="`cli` only: keep only the read-only permissions of the ones granted."
    )
    host_label: Optional[str] = Field(
        None, max_length=128,
        description="`cli` only: a name for the machine the CLI runs on, shown with the session. Self-reported.",
    )

    @model_validator(mode="after")
    def _narrowing_is_for_cli(self):
        if self.client_kind != ClientKind.CLI and (self.scope is not None or self.read_only or self.host_label):
            raise ValueError("scope, read_only and host_label are for client_kind cli")
        return self


class ProofOfWork(BrutorModel):
    """The answer to the challenge of a `428 proof_of_work_required`."""
    challenge: str = Field(..., max_length=1024, description="The `challenge` of the refusal, as it was given")
    nonce: str = Field(
        ..., max_length=64,
        description="A value for which SHA-256(`challenge` + ':' + `nonce`) has `difficulty_bits` leading zero bits",
    )


class SystemAdminLoginRequest(SessionKindRequest):
    """Login request for system administrators"""
    username: str = Field(..., min_length=3, max_length=100, description="System admin username (any case)")
    password: str = Field(..., min_length=1, description="System admin password")
    proof_of_work: Optional[ProofOfWork] = Field(
        None, description="Required after a `428 proof_of_work_required`: the answer to its challenge"
    )

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "username": "sysadmin",
                "password": "<the administrator's password>"
            }
        },
    )


class TenantAdminLoginRequest(SessionKindRequest):
    """Login request for tenant administrators"""
    tenant_id: Optional[str] = Field(None, description="Tenant ID (optional: resolved from the user name when omitted)")
    username: str = Field(..., min_length=3, max_length=100, description="Tenant admin username (any case)")
    password: str = Field(..., min_length=1, description="Tenant admin password")
    proof_of_work: Optional[ProofOfWork] = Field(
        None, description="Required after a `428 proof_of_work_required`: the answer to its challenge"
    )

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "tenant_id": TenantDefault.ID.value,
                "username": "admin",
                "password": "<the administrator's password>"
            }
        },
    )

class SignInAdmin(BrutorModel):
    """The administrator a sign-in step answers about: the account's own
    members (`to_dict()` of the administrator row) once a session is issued;
    only `username` and `email` in a second-step challenge."""

    id: Optional[str] = Field(None, description="Administrator ID (absent in a second-step challenge)")
    admin_type: Optional[str] = Field(None, description="`tenant` or `system`")
    tenant_id: Optional[str] = Field(None, description="Tenant ID (tenant administrators)")
    username: str
    email: str
    full_name: Optional[str] = None
    is_active: Optional[bool] = None
    failed_sign_ins: Optional[int] = Field(None, description="Wrong answers since the last good sign-in")
    role_id: Optional[str] = None
    role_name: Optional[str] = None
    roles: Optional[List[str]] = None
    permissions: Optional[List[str]] = None
    last_login: Optional[str] = Field(None, description="ISO 8601")
    created_at: Optional[str] = Field(None, description="ISO 8601")
    avatar_url: Optional[str] = None
    totp_enabled: Optional[bool] = None
    password_change_required: Optional[bool] = None
    installation_has_system_admin: Optional[bool] = Field(
        None, description="As `GET /v1/admin/users/me` says it (absent in a second-step challenge)"
    )
    is_installation_operator: Optional[bool] = Field(
        None,
        description=(
            "Whether the administrator operates what the whole installation shares, as "
            "`GET /v1/admin/users/me` says it (absent in a second-step challenge)"
        ),
    )


class SignInResponse(BrutorModel):
    """What a sign-in step answers, for every administrator principal (the
    tenant administrator's `POST /tenant/login`, the system administrator's
    `POST /system/login`, `POST /login/2fa` and the enrolment's
    `POST /login/2fa/enroll/verify`). Members present depend on the step; a
    member the step does not carry is absent, not null.

    * Session issued by a password step: `access_token`, `token_type`,
      `expires_in`, `session_kind`, `admin_type`, `admin`; a tenant
      administrator's also the tenant members and `password_change_required`.
    * Session issued by the second step: `token` (a Console session) or
      `access_token` (a CLI session), `admin`, `session_kind` and the tenant
      members.
    * Session issued by the enrolment at sign-in: the password step's members
      and `recovery_codes`, shown this once.
    * A CLI session (`client_kind: cli`), at any of those steps: `access_token`
      is its opaque `bcs_` token, `session_kind` is `cli`, with `session_id`,
      `session_expires_at` (its absolute end), `idle_timeout_seconds` and
      `scope` (null: every permission the person holds).
    * Second factor owed: `requires_2fa` and `temp_token`, with `admin_type`,
      `admin` (user name and email) and, for a tenant administrator,
      `tenant_id` and `tenant_display_name`.
    * Enrolment owed (administrators must have a second factor and this one
      has none, or has no passkey where only those are taken):
      `requires_2fa_enrollment`, `enroll_with` and `temp_token`, with the same
      members as a challenge.

    A browser (a request with a listed `Origin`) gets no token member: the
    session is an HttpOnly cookie, and `csrf_token` and `session_expires_at`
    are carried instead (a second step's `temp_token` is a cookie too). A
    browser is never issued a CLI session.
    """

    access_token: Optional[str] = Field(
        None,
        description=(
            "The session token: the session JWT of a password step, or a CLI session's opaque `bcs_` "
            "token at any step (not sent to a browser)"
        ),
    )
    token: Optional[str] = Field(
        None, description="The session JWT of a Console session issued by the second step (not sent to a browser)"
    )
    token_type: Optional[str] = Field(None, description="`bearer`")
    expires_in: Optional[int] = Field(None, description="Seconds the session lasts at the most")
    session_kind: Optional[ClientKind] = Field(None, description="The kind of the session issued (`console`, `cli`)")
    session_id: Optional[str] = Field(None, description="A CLI session: its identifier, as the session lists show it")
    session_expires_at: Optional[str] = Field(
        None,
        description=(
            "When the session ends at the latest (ISO 8601): a CLI session's absolute end, or a "
            "browser's cookie session"
        ),
    )
    idle_timeout_seconds: Optional[int] = Field(
        None, description="A CLI session: how long it lives without a request"
    )
    scope: Optional[List[str]] = Field(
        None, description="A CLI session: the permissions it may use; null for every permission the person holds"
    )
    requires_2fa: Optional[bool] = Field(None, description="A second factor is owed: send it to `POST /login/2fa`")
    second_factors: Optional[List[str]] = Field(
        None, description="With `requires_2fa`: what it can be given with here, best first (`passkey`, `totp`, `recovery_code`)"
    )
    passkeys_at: Optional[List[str]] = Field(
        None, description="With `requires_2fa`: other addresses of the console the person has passkeys at; they work only there"
    )
    passkeys_only: Optional[bool] = Field(
        None, description="With `requires_2fa`: administrators here use passkeys only; a code only lets one add a passkey"
    )
    requires_2fa_enrollment: Optional[bool] = Field(None, description="The administrator has to set up a second factor first")
    enroll_with: Optional[List[str]] = Field(
        None, description="With `requires_2fa_enrollment`: what can be set up, best first (`passkey`, `totp`)"
    )
    temp_token: Optional[str] = Field(None, description="The second step's token (not sent to a browser)")
    admin_type: Optional[str] = Field(None, description="`tenant`, `system`, or a contributed principal's name")
    tenant_id: Optional[str] = None
    tenant_display_name: Optional[str] = None
    is_trial: Optional[bool] = None
    trial_ends_at: Optional[str] = Field(None, description="ISO 8601")
    suspended: Optional[bool] = None
    suspension_reason: Optional[str] = None
    password_change_required: Optional[bool] = Field(
        None, description="A generated password: change it before anything else"
    )
    recovery_codes: Optional[List[str]] = Field(
        None, description="The enrolment at sign-in: the new recovery codes, shown this once"
    )
    admin: SignInAdmin
    csrf_token: Optional[str] = Field(None, description="Browsers only: the token to send as the CSRF header")


class AdminAuditLogEntry(BrutorModel):
    """One row of the administrators' audit trail."""

    id: str
    tenant_id: str
    admin_id: Optional[str] = None
    admin_type: str
    action: str
    resource_type: Optional[str] = None
    resource_id: Optional[str] = None
    success: bool
    details: Dict[str, Any] = Field(description="What the action recorded (never a secret)")
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    channel: Optional[str] = Field(None, description="Verified: decided by the server from the credential")
    client: Optional[str] = Field(None, description="Self-reported: the caller's `X-Brutor-Client` label")
    request_method: Optional[str] = None
    request_path: Optional[str] = None
    timestamp: str = Field(description="ISO 8601")


class AuditLogFiltersApplied(BrutorModel):
    """The filters the list applied: the three of its own, then those it
    shares with the search, the facets and the download (only when given)."""

    user_filter: Optional[str] = None
    action_filter: Optional[str] = None
    success_only: Optional[bool] = None
    admin_ids: Optional[List[str]] = None
    actions: Optional[List[str]] = None
    resource_types: Optional[List[str]] = None
    ip_addresses: Optional[List[str]] = None
    request_methods: Optional[List[str]] = None
    channels: Optional[List[str]] = None
    clients: Optional[List[str]] = None
    success: Optional[bool] = None
    hours_ago: Optional[float] = None
    start_time: Optional[str] = Field(None, description="ISO 8601")
    end_time: Optional[str] = Field(None, description="ISO 8601")
    q: Optional[str] = None


class AdminAuditLogPage(OffsetPage):
    """A page of the audit trail, newest first."""

    logs: List[AdminAuditLogEntry]
    filters_applied: AuditLogFiltersApplied


class LogoutResponse(BrutorModel):
    """Logout response"""
    message: str = Field(default="Successfully logged out", description="Logout confirmation message")

    class Config:
        json_schema_extra = {
            "example": {
                "message": "Successfully logged out"
            }
        }

class CreateSystemAdminRequest(BrutorModel):
    """Create system admin request"""
    username: str = Field(..., min_length=3, max_length=100, description="Username for the new system admin")
    email: EmailStr = Field(..., description="Email address")
    password: NewPassword
    full_name: Optional[str] = Field(None, description="Full name of the admin")
    roles: List[str] = Field(default_factory=list, description="List of role names to assign")

    class Config:
        json_schema_extra = {
            "example": {
                "username": "newsysadmin",
                "email": "newsysadmin@system.local",
                "password": "SecurePass123!",
                "full_name": "New System Admin",
                "roles": ["super_admin"]
            }
        }


class CreateTenantAdminRequest(BrutorModel):
    """Create tenant admin request"""
    tenant_id: str = Field(..., description="Tenant ID this admin belongs to")
    username: str = Field(..., min_length=3, max_length=100, description="Username for the new tenant admin")
    email: EmailStr = Field(..., description="Email address")
    password: NewPassword
    full_name: Optional[str] = Field(None, description="Full name of the admin")
    role_id: Optional[str] = Field(None, description="Role ID to assign (defaults to 'Tenant Admin' role)")

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "tenant_id": "acme-corp",
                "username": "newadmin",
                "email": "admin@acme-corp.com",
                "password": "SecurePass123!",
                "full_name": "New Tenant Admin",
                "role_id": "role-tenant-admin"
            }
        },
    )

class AdminResponse(BrutorModel):
    """Admin user response (for creation, updates, etc.)"""
    id: str = Field(..., description="Admin user ID")
    username: str = Field(..., description="Username")
    email: str = Field(..., description="Email address")
    full_name: Optional[str] = Field(None, description="Full name")
    admin_type: str = Field(..., description="Admin type: 'system' or 'tenant'")
    tenant_id: Optional[str] = Field(None, description="Tenant ID (only for tenant admins)")
    role_id: Optional[str] = Field(None, description="Role ID (for tenant admins)")
    role_name: Optional[str] = Field(None, description="Role name (for tenant admins)")
    permissions: List[str] = Field(..., description="List of permissions")
    is_active: bool = Field(..., description="Whether the admin is active")
    totp_enabled: bool = Field(False, description="Whether the administrator has an authenticator app")
    passkeys: Optional[int] = Field(
        None, description="How many passkeys the administrator has (said by the lists and the single administrator)"
    )
    failed_sign_ins: int = Field(
        0, description="Consecutive failed sign-ins; from five, a sign-in needs a proof of work"
    )
    last_login: Optional[str] = Field(None, description="Last login timestamp (ISO format)")
    created_at: str = Field(..., description="Account creation timestamp (ISO format)")
    password_change_required: bool = Field(
        False,
        description=(
            "The account's password was generated for it (the first administrator of a tenant "
            "created without credentials) and must be changed, with "
            "`POST /v1/admin/users/me/change-password`, before any other admin route answers it."
        ),
    )

    class Config:
        from_attributes = True  # Pydantic V2
        json_schema_extra = {
            "example": {
                "id": "admin-123",
                "username": "admin",
                "email": "admin@example.com",
                "full_name": "Administrator",
                "admin_type": "tenant",
                "tenant_id": TenantDefault.ID.value,
                "role_id": "role-tenant-admin",
                "role_name": "Tenant Admin",
                "permissions": ["mcp:server:read", "mcp:server:create"],
                "is_active": True,
                "totp_enabled": False,
                "failed_sign_ins": 0,
                "last_login": "2025-11-02T10:30:00Z",
                "created_at": "2025-11-01T08:00:00Z"
            }
        }


class CurrentAdminResponse(AdminResponse):
    """The administrator who is asking, and what it is in this installation."""

    installation_has_system_admin: bool = Field(
        ...,
        description=(
            "Whether the installation has a system administrator: an administrator above "
            "the tenants, who manages them and operates what they share."
        ),
    )
    is_installation_operator: bool = Field(
        ...,
        description=(
            "Whether the caller may operate what the whole installation shares, such as "
            "pausing, resuming and triggering a background scheduler: the system "
            "administrator where the installation has one, the tenant's administrator "
            "where it has none. Those routes also ask for their permission."
        ),
    )


class TokenValidationResponse(BrutorModel):
    """Token validation response"""
    valid: bool = Field(..., description="Whether the token is valid")
    admin: Optional[dict] = Field(None, description="Admin information if token is valid")

    class Config:
        json_schema_extra = {
            "example": {
                "valid": True,
                "admin": {
                    "id": "admin-123",
                    "username": "sysadmin",
                    "email": "sysadmin@system.local",
                    "admin_type": "system",
                    "role_id": "role-system-admin",
                    "role_name": "System Admin"
                }
            }
        }


# =============================================================================
# ROLE MANAGEMENT MODELS
# =============================================================================

class PermissionInfo(BrutorModel):
    """Information about a single permission"""
    name: str = Field(..., description="Permission string (e.g., 'mcp:server:read')")
    display_name: str = Field(..., description="Human-readable name")
    description: str = Field(..., description="Description of what this permission grants")
    category: str = Field(..., description="Permission category (e.g., 'mcp', 'admin')")

    class Config:
        json_schema_extra = {
            "example": {
                "name": "mcp:server:read",
                "display_name": "MCP Server Read",
                "description": "View MCP server configurations",
                "category": "mcp"
            }
        }


class PermissionsListResponse(BrutorModel):
    """Response with all available permissions organized by category"""
    permissions_by_category: Dict[str, List[PermissionInfo]] = Field(
        ...,
        description="Permissions organized by category"
    )
    total_permissions: int = Field(..., description="Total number of permissions")

    class Config:
        json_schema_extra = {
            "example": {
                "permissions_by_category": {
                    "mcp": [
                        {
                            "name": "mcp:server:read",
                            "display_name": "MCP Server Read",
                            "description": "View MCP server configurations",
                            "category": "mcp"
                        }
                    ],
                    "admin": [
                        {
                            "name": "admin:user:read",
                            "display_name": "Admin User Read",
                            "description": "View admin user information",
                            "category": "admin"
                        }
                    ]
                },
                "total_permissions": 85
            }
        }


class RoleResponse(BrutorModel):
    """Response model for a single role"""
    id: str = Field(..., description="Role ID")
    tenant_id: str = Field(..., description="Tenant ID this role belongs to")
    name: str = Field(..., description="Role name")
    description: Optional[str] = Field(None, description="Role description")
    is_system: bool = Field(..., description="Whether this is a system-managed role")
    for_administrators: bool = Field(
        ..., description="Whether an administrator can have it. False for the built-in role of the Portal's people"
    )
    permissions: List[str] = Field(..., description="List of permission strings")
    permission_count: int = Field(..., description="Number of permissions")
    created_at: str = Field(..., description="Creation timestamp (ISO format)")
    updated_at: Optional[str] = Field(None, description="Last update timestamp (ISO format)")

    class Config:
        from_attributes = True
        json_schema_extra = {
            "example": {
                "id": "role-tenant-admin",
                "tenant_id": "default",
                "name": "Tenant Admin",
                "description": "Full administrative access within tenant",
                "is_system": True,
                "for_administrators": True,
                "permissions": [
                    "mcp:server:read",
                    "mcp:server:create",
                    "admin:user:read"
                ],
                "permission_count": 45,
                "created_at": "2025-01-01T00:00:00Z",
                "updated_at": "2025-01-01T00:00:00Z"
            }
        }


class RoleListResponse(BrutorModel):
    """Response model for listing roles"""
    roles: List[RoleResponse] = Field(..., description="List of roles")
    total: int = Field(..., description="Total number of roles")
    system_roles: int = Field(..., description="Number of system roles")
    custom_roles: int = Field(..., description="Number of custom roles")

    class Config:
        json_schema_extra = {
            "example": {
                "roles": [
                    {
                        "id": "role-tenant-admin",
                        "tenant_id": "default",
                        "name": "Tenant Admin",
                        "description": "Full administrative access within tenant",
                        "is_system": True,
                        "for_administrators": True,
                        "permissions": ["mcp:server:read", "mcp:server:create"],
                        "permission_count": 45,
                        "created_at": "2025-01-01T00:00:00Z"
                    }
                ],
                "total": 3,
                "system_roles": 3,
                "custom_roles": 0
            }
        }


class UpdateTenantAdminRequest(BrutorModel):
    """What `PATCH /v1/admin/users/tenant/{admin_id}` changes. A field that
    is not sent is left as it is; a field that is not listed is refused.
    The role is changed on `PATCH /v1/admin/users/tenant/{admin_id}/role`."""

    model_config = ConfigDict(extra="forbid")

    email: Optional[EmailStr] = Field(None, description="Email address")
    full_name: Optional[str] = Field(None, description="Full name of the admin")
    is_active: Optional[bool] = Field(None, description="False deactivates the account")
    password: Optional[NewPassword] = Field(
        None,
        description=(
            "A new password for another administrator (at least 8 characters, not blank); "
            "their sessions end. An administrator changes its own on "
            "`POST /v1/admin/users/me/change-password`."
        ),
    )


class CreateRoleRequest(BrutorModel):
    """Request model for creating a new role"""
    name: str = Field(..., min_length=1, max_length=100, description="Role name")
    description: Optional[str] = Field(None, max_length=500, description="Role description")
    permissions: List[str] = Field(..., description="List of permission strings to assign")

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "name": "Developer",
                "description": "Developers with read/write access to MCP servers",
                "permissions": [
                    "mcp:server:read",
                    "mcp:server:create",
                    "mcp:server:update",
                    "mcp:server:test"
                ]
            }
        },
    )


class UpdateRoleRequest(BrutorModel):
    """Request model for updating a role"""
    name: Optional[str] = Field(None, min_length=1, max_length=100, description="New role name")
    description: Optional[str] = Field(None, max_length=500, description="New role description")
    permissions: Optional[List[str]] = Field(None, description="New list of permissions")

    class Config:
        extra = "forbid"
        json_schema_extra = {
            "example": {
                "name": "Senior Developer",
                "description": "Senior developers with extended access",
                "permissions": [
                    "mcp:server:read",
                    "mcp:server:create",
                    "mcp:server:update",
                    "mcp:server:delete",
                    "mcp:server:test"
                ]
            }
        }


class AssignRoleRequest(BrutorModel):
    """Request model for assigning a role to an admin"""
    role_id: str = Field(..., description="ID of the role to assign")

    class Config:
        extra = "forbid"
        json_schema_extra = {
            "example": {
                "role_id": "role-tenant-user"
            }
        }

class TenantAdminSessionOut(BrutorModel):
    """One tenant administrator's session."""

    id: str
    tenant_id: str
    admin_id: str
    admin_username: Optional[str] = None
    admin_email: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    risk_score: float
    created_at: Optional[str] = None
    last_activity: Optional[str] = None
    expires_at: Optional[str] = None
    is_active: bool
    is_expired: bool
    deactivation_reason: Optional[str] = None
    is_current: bool = Field(description="The session this request was made with.")
    kind: ClientKind = Field(description="The session's kind, chosen at sign-in (`console`, `cli`)")
    scope: Optional[List[str]] = Field(
        None, description="A CLI session: the permissions it may use; null for every permission the person holds"
    )
    client: Optional[str] = Field(None, description="Self-reported: the client's label at sign-in")
    host_label: Optional[str] = Field(None, description="A CLI session: the machine it was issued to. Self-reported.")
    idle_expires_at: Optional[str] = Field(
        None, description="A CLI session: when it ends unless a request comes first (ISO 8601)"
    )


class TenantAdminSessionListResponse(OffsetPage):
    """One page of tenant administrators' sessions, newest first."""

    sessions: List[TenantAdminSessionOut]
    current_session_id: Optional[str] = Field(
        None, description="The caller's own session, whichever page it is on (or none in scope)."
    )
