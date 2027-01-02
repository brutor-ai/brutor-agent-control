# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Control Plane service information
What the control plane says about itself: `/`, `/auth/info`, `/version`, `/health`.
Before sign-in only `/health` (the status) and `/auth/info` (the edition and the
sign-in routes) answer; `/` and `/version` need a signed-in administrator
(`tests/test_unauthenticated_service_answers.py` pins the unauthenticated keys).
Health, stats, and runtime metrics live on the proxy (control) server.
"""

import threading
from datetime import datetime, timezone
from typing import Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, Request
from pydantic import Field
from app.core.model_base import BrutorModel
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.operation_permissions import PUBLIC
from app.constants.admin import AdminType
from app.database import get_db
from app.core.admin_user.admin_principal import AdminPrincipal
from app.database.models.mcp_server import MCPServer
from app.database.models.virtual_server import VirtualServer
from app.core.admin_user.dependencies import (
    require_permission,
    get_current_admin,
    tenant_scope,
)
from app.core.admin_user.permissions import Permission
from app.composition import capabilities
from app.core.logging_system import BrutorLogger
from app.services.config_manager import ConfigManager
from app.services.tenant import address


# What the signed-in `/` and `/version` answer as `service` (the product is
# Brutor Agent Control; this is its Control Plane).
SERVICE_NAME = "Brutor Agent Control Plane"

# The sign-in methods `/auth/info` lists, as (method, admin_type, endpoint),
# each only when this process serves its endpoint: the password sign-in of a
# tenant administrator and of a system administrator (Enterprise only), and
# the device sign-in a command-line client starts, which the person approves
# in the Admin Console signed in as whichever administrator they are (no
# admin_type of its own).
SIGN_IN_ROUTES = (
    ("password", "tenant", "/v1/admin/users/tenant/login"),
    ("password", "system", "/v1/admin/users/system/login"),
    ("device", None, "/v1/admin/auth/device"),
)


def _client_kinds(method: str, admin_type: Optional[str]) -> List[str]:
    """The session kinds a sign-in issues: the device sign-in's are the
    kinds marked for it; a password sign-in's are those marked for it, and
    `cli` only where the principal allows a CLI session by password."""
    from app.composition.principals import PRINCIPALS
    from app.core.admin_user.session_kinds import SESSION_KINDS, ClientKind

    if method == "device":
        return [spec.kind.value for spec in SESSION_KINDS.values() if spec.device_sign_in]
    principal = PRINCIPALS.get(admin_type)
    allows_cli = principal is not None and principal.cli_password_sign_in is True
    return [
        spec.kind.value for spec in SESSION_KINDS.values()
        if spec.password_sign_in and (spec.kind != ClientKind.CLI or allows_cli)
    ]


class SignInMethod(BrutorModel):
    """One way to sign in that this process serves."""

    method: Literal["password", "device"] = Field(
        description="`password`: the user name and password (then the second factor, when enrolled) are "
        "posted to `endpoint`. `device`: a client posts to `endpoint` for a user code that the person "
        "approves in the Admin Console, and polls for the session."
    )
    admin_type: Optional[Literal["tenant", "system"]] = Field(
        description="The administrator the sign-in is for; null for the device sign-in, which signs in "
        "whoever approves it."
    )
    endpoint: str = Field(description="The path the sign-in starts at.")
    client_kinds: List[Literal["console", "cli"]] = Field(
        description="The kinds of session (`client_kind`) this sign-in issues. A password sign-in "
        "always issues `console`, and `cli` only for an administrator whose CLI session may come from "
        "a password (a tenant administrator's; a system administrator's comes from the device sign-in "
        "only). The device sign-in issues `cli`."
    )


class AuthInfoResponse(BrutorModel):
    """How to sign in: the edition and the sign-in methods, nothing else."""

    edition: Literal["community", "enterprise"]
    sign_in: List[SignInMethod]


class FeatureCapability(BrutorModel):
    """One Enterprise feature of the edition boundary."""

    available: bool = Field(description="The application is composed of the feature: its routes are served.")
    licensed: Optional[bool] = Field(
        description="The licence in force grants the feature; null where there is no licence (the "
        "Community Edition)."
    )


class ApiDocument(BrutorModel):
    """The API document of this composition."""

    document: str = Field(description="`control-plane-community` or `control-plane-enterprise`.")
    sha256: str = Field(
        description="SHA-256 (lowercase hex) of the RFC 8785 (JCS) text of the OpenAPI document this "
        "application serves, without `info.version`.",
        pattern="^[0-9a-f]{64}$",
    )


class VersionResponse(BrutorModel):
    """What the control plane is: its version, its edition, its API and its
    capabilities."""

    service: str
    version: str
    edition: Literal["community", "enterprise"]
    api: ApiDocument
    features: Dict[str, FeatureCapability] = Field(
        description="Every Enterprise feature of the edition boundary, by id, whether or not this "
        "application is composed of it."
    )


class RootUser(BrutorModel):
    """The administrator the signed-in `/` answers to."""

    id: str
    username: str
    email: str
    full_name: Optional[str]
    is_active: bool
    admin_type: str = Field(description="`tenant` or `system`")
    tenant_id: Optional[str] = Field(description="The tenant of a tenant administrator; null otherwise.")
    last_login: Optional[str] = Field(description="ISO 8601, UTC.")


class RootConfiguration(BrutorModel):
    """What is configured, in the caller's scope."""

    registered_servers: int
    enabled_servers: int
    virtual_servers: int


class RootResponse(BrutorModel):
    """The control plane at a glance, for a signed-in administrator."""

    service: str
    version: str
    status: Literal["running"]
    rbac_enabled: bool
    authenticated_user: RootUser
    data_scope: str = Field(description="`tenant: <id>` or `platform-wide`.")
    gateway_base_url: str
    configuration: RootConfiguration


class ControlPlaneHealthResponse(BrutorModel):
    """The probe's answer. Always status 200: an unhealthy database is
    `degraded`, with `database` set to `unhealthy` (the member is absent
    while healthy)."""

    status: Literal["healthy", "degraded"]
    timestamp: str = Field(description="ISO 8601, UTC.")
    database: Optional[Literal["unhealthy"]] = Field(
        None, description="Present only when the database did not answer."
    )


def _mounted_paths(app) -> frozenset:
    """Every path `app` serves, through its included routers."""
    from fastapi.routing import iter_route_contexts

    return frozenset(context.path for context in iter_route_contexts(app.router.routes))


def _composed_features(request: Request) -> frozenset:
    """The Enterprise features the application was composed of
    (`app.state.enterprise_features`, set by `create_app`); an app assembled
    without it (a test harness) is asked what is composed in this process."""
    features = getattr(request.app.state, "enterprise_features", None)
    if features is None:
        from app.composition.edition import composed_enterprise_features

        features = composed_enterprise_features()
    return frozenset(features)


_digest_lock = threading.Lock()


def _api_digest(request: Request) -> str:
    """The digest of the document the application serves, computed once per
    application (the document does not change while it runs)."""
    state = request.app.state
    digest = getattr(state, "api_digest", None)
    if digest is None:
        with _digest_lock:
            digest = getattr(state, "api_digest", None)
            if digest is None:
                digest = capabilities.api_digest(request.app.openapi())
                state.api_digest = digest
    return digest


def _edition_of(request: Request) -> str:
    """The edition the application was composed as (`app.state.edition`,
    set by `create_app`); an app assembled without it (a test harness) is
    asked what is composed in this process."""
    edition = getattr(request.app.state, "edition", None)
    if edition is None:
        from app.composition.edition import composed_edition

        edition = composed_edition()
    return edition


def create_service_info_router(
    config_manager: ConfigManager,
    logger: BrutorLogger
) -> APIRouter:
    """
    Create control plane router for gateway configuration and management.

    Multi-Tenancy Support:
    - System admins: See platform-wide configuration
    - Tenant admins: See tenant-scoped configuration
    """

    router = APIRouter(tags=["Control Plane"])

    @router.get("/", response_model=RootResponse)
    def root(
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.GATEWAY_STATUS_READ))
    ):
        """
        Control plane root endpoint with configuration overview.

        Multi-Tenancy:
        - System admins see platform-wide configuration counts
        - Tenant admins see tenant-scoped configuration counts
        """
        admin, admin_type = admin_and_type
        admin_id = admin.id
        admin_tenant_id = admin.tenant_id if hasattr(admin, 'tenant_id') else None

        # Build query based on admin type: a tenant administrator's own
        # tenant, the platform for the system administrator, nothing (403)
        # for a type nobody registered.
        if tenant_scope(admin, admin_type):
            total_servers = db.query(MCPServer).filter(
                MCPServer.tenant_id == admin_tenant_id
            ).count()
            enabled_servers = db.query(MCPServer).filter(
                MCPServer.tenant_id == admin_tenant_id,
                MCPServer.enabled == True
            ).count()
            virtual_servers_count = db.query(VirtualServer).filter(
                VirtualServer.tenant_id == admin_tenant_id
            ).count()
            scope = f"tenant: {admin_tenant_id}"
        else:
            total_servers = db.query(MCPServer).count()
            enabled_servers = db.query(MCPServer).filter_by(enabled=True).count()
            virtual_servers_count = db.query(VirtualServer).count()
            scope = "platform-wide"

        logger.debug("Control plane root endpoint accessed", context={
            "admin_id": admin_id,
            "admin_type": admin_type,
            "admin_username": admin.username,
            "tenant_id": admin_tenant_id if admin_type == AdminType.TENANT_ADMIN_TYPE.value else None
        })

        return {
            "service": SERVICE_NAME,
            "version": config_manager.get_version(),
            "status": "running",
            "rbac_enabled": True,
            "authenticated_user": {
                "id": str(admin_id),
                "username": admin.username,
                "email": admin.email,
                "full_name": admin.full_name,
                "is_active": admin.is_active,
                "admin_type": admin_type,
                "tenant_id": admin_tenant_id if admin_type == AdminType.TENANT_ADMIN_TYPE.value else None,
                "last_login": admin.last_login.isoformat() + "Z" if admin.last_login else None
            },
            "data_scope": scope,
            "gateway_base_url": address.public_url(admin_tenant_id, address.GATEWAY, db) or config_manager.get_gateway_base_url(),
            "configuration": {
                "registered_servers": total_servers,
                "enabled_servers": enabled_servers,
                "virtual_servers": virtual_servers_count
            }
        }

    @router.get("/auth/info", response_model=AuthInfoResponse, openapi_extra=PUBLIC)
    async def get_auth_info(request: Request) -> AuthInfoResponse:
        """How to sign in: public, read before anyone has signed in.

        The edition and the sign-in methods this process serves, nothing
        else: no version, no feature list (they fingerprint the build). The
        signed-in `/version` has the version and the capabilities.
        """
        mounted = _mounted_paths(request.app)
        sign_in = [
            SignInMethod(method=method, admin_type=admin_type, endpoint=endpoint,
                         client_kinds=_client_kinds(method, admin_type))
            for method, admin_type, endpoint in SIGN_IN_ROUTES
            if endpoint in mounted and address.signs_in(admin_type)
        ]
        return AuthInfoResponse(edition=_edition_of(request), sign_in=sign_in)

    @router.get("/version", response_model=VersionResponse)
    def get_version(
        request: Request,
        _admin: AdminPrincipal = Depends(require_permission(Permission.GATEWAY_STATUS_READ)),
    ) -> VersionResponse:
        """The control plane's version, edition, API and capabilities: for a
        signed-in administrator only (an unauthenticated version helps
        whoever looks for a deployment of a vulnerable release).

        `features` has every Enterprise feature of the edition boundary:
        `available` when this application is composed of it, `licensed` as
        the licence grants it (null without a licence). `api` names the
        OpenAPI document this application serves and its digest, which a
        client generated from a recorded document compares with its own."""
        edition = _edition_of(request)
        features = capabilities.feature_capabilities(
            _composed_features(request), getattr(request.app.state, "feature_licence", None)
        )
        return VersionResponse(
            service=SERVICE_NAME,
            version=config_manager.get_version(),
            edition=edition,
            api=ApiDocument(document=capabilities.api_document_name(edition), sha256=_api_digest(request)),
            features={
                feature: FeatureCapability(available=cap.available, licensed=cap.licensed)
                for feature, cap in features.items()
            },
        )

    @router.get("/health", response_model=ControlPlaneHealthResponse, response_model_exclude_unset=True,
                openapi_extra=PUBLIC)
    def control_plane_health_check(db: Session = Depends(get_db)):
        """
        Control plane health check: public, for Docker and load-balancer
        probes. It answers the status, the time and (only when degraded) the
        database, whoever asks: no component list, no tenant context, no count,
        and no version, service name or uptime (they fingerprint the build).
        The signed-in `/` carries the version.
        """
        basic = {
            "status": "healthy",
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

        try:
            db.execute(text("SELECT 1"))
        except Exception as e:
            # The text stays in the log: a database error can name the
            # host, the user or the SQL.
            logger.error("Health check: the database did not answer",
                         context={"error": str(e)}, exc_info=True)
            basic["status"] = "degraded"
            basic["database"] = "unhealthy"

        return basic

    return router
