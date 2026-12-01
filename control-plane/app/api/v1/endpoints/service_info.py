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

from datetime import datetime, timezone
from typing import Union

from fastapi import APIRouter, Depends, Request
from sqlalchemy import text
from sqlalchemy.orm import Session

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
from app.core.logging_system import BrutorLogger
from app.services.config_manager import ConfigManager


# What the signed-in `/` and `/version` answer as `service` (the product is
# Brutor Agent Control; this is its Control Plane).
SERVICE_NAME = "Brutor Agent Control Plane"

# The administrators' sign-in routes `/auth/info` lists, each only when this
# process serves it (the system administrator's is Enterprise only).
SIGN_IN_ROUTES = (
    ("tenant", "/v1/admin/users/tenant/login"),
    ("system", "/v1/admin/users/system/login"),
)


def _mounted_paths(app) -> frozenset:
    """Every path `app` serves, through its included routers."""
    from fastapi.routing import iter_route_contexts

    return frozenset(context.path for context in iter_route_contexts(app.router.routes))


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

    @router.get("/")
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
            "gateway_base_url": config_manager.get_gateway_base_url(),
            "configuration": {
                "registered_servers": total_servers,
                "enabled_servers": enabled_servers,
                "virtual_servers": virtual_servers_count
            }
        }

    @router.get("/auth/info")
    async def get_auth_info(request: Request):
        """How to sign in: public, read before anyone has signed in.

        The edition and the sign-in routes this process serves, nothing else:
        no version, no feature list (they fingerprint the build). The
        signed-in `/version` has the version.
        """
        mounted = _mounted_paths(request.app)
        sign_in = [
            {"method": "password", "admin_type": admin_type, "endpoint": endpoint}
            for admin_type, endpoint in SIGN_IN_ROUTES
            if endpoint in mounted
        ]
        return {"edition": _edition_of(request), "sign_in": sign_in}

    @router.get("/version")
    def get_version(
        request: Request,
        _admin: AdminPrincipal = Depends(require_permission(Permission.GATEWAY_STATUS_READ)),
    ):
        """The control plane's version and edition: for a signed-in
        administrator only (an unauthenticated version helps whoever looks for
        a deployment of a vulnerable release)."""

        return {
            "service": SERVICE_NAME,
            "version": config_manager.get_version(),
            "edition": _edition_of(request),
            "features": {
                "multi_tenancy": True,
                "rbac": True,
                "audit_logging": True,
                "mcp_server_management": True,
                "virtual_server_management": True,
                "llm_model_management": True,
                "api_key_management": True,
                "user_management": True,
                "guardrail_management": True
            }
        }

    @router.get("/health")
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
