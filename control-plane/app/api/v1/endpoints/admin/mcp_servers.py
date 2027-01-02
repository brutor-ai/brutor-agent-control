# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

from app.core.operation_permissions import PUBLIC
from app.api.v1.pagination import offset_pagination
from app.core.sync_bridge import block_on
from app.database.models import IdPServer

"""
MCP Server Management Endpoints 
Multi-Tenant with Audit Logging
"""

import time
from datetime import datetime, timezone
from typing import Any, Optional, List

from fastapi import (APIRouter, Body, HTTPException, Depends, Query, Request, UploadFile, File, Form)
from fastapi.responses import Response
from app.api.v1.models.admin.tool_metadata_review import MetadataReviewOverride
from app.services.guardrails import metadata_review
from sqlalchemy.orm import Session

from app.constants.tenant import TenantResourceTypes
from app.database import get_db
from app.services.outbound_http import error_text
from app.services.outbound_policy import as_tenant, assert_allowed_url, check_url, refusal_message
from app.services.tenant_networks import Reason
from app.database.models.mcp_server import MCPServer, SERVICE_TOKEN_AUTH_TYPE
from app.services.mcp.server.service_client import SERVICE_TOKEN_NOT_HERE

from app.core.admin_user.admin_principal import AdminPrincipal
from app.core.admin_user.permissions import Permission
from app.core.admin_user.dependencies import (
    acting_tenant_id,
    require_permission,
    get_audit_logger,
    require_tenant_resource_access,
    get_current_admin,
    tenant_scope,
)
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.api.v1.models.admin.mcp_server import (ServerConnectionTestRequest, ServerCreateRequest, ServerUpdateRequest,
                                                ServerListResponse, ServerDetailResponse, ServerCreateResponse,
                                                ServerUpdateResponse, ConnectionTestResponse,
                                                MCPServerHealthStatusResponse, MCPServerBulkHealthCheckResponse,
                                                RefreshCapabilitiesResponse, PoisonedToolFinding,
                                                ToolPricingResolveRequest, ToolPricingResolveResponse)
from app.services.mcp.server import server_token
from app.services import currency_rates
from app.services.pricing import decimal_text, mcp_pricing
from app.services.mcp.server.mcp_server_manager import MCPServerManager
from app.services.mcp.server.icon_manager import IconManager, icon_url_failure
from app.services import mcp_servers
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services import fact_source_trust
from app.services.tenant import address, outgoing
from app.api.v1.models.admin.run_policy import ToolFactTrust, ToolFactTrustBody, ToolFactTrustResponse
from app.api.v1.models.admin.in_use import IN_USE_RESPONSE
from app.core.logging_system import BrutorLogger
from app.middleware.trusted_proxies import client_ip


#: The most servers one page of the list holds; also the default page, so a
#: tenant's whole set (the Admin Console reads it whole) is one call.
MCP_SERVER_LIST_LIMIT_MAX = 500


def create_mcp_server_router(
    server_manager: MCPServerManager,
    logger: BrutorLogger,
    encryption_service: Any = None,
) -> APIRouter:
    """Create router for multi-tenant MCP server management endpoints.

    `encryption_service` encrypts a server's static token before it is
    stored; without one, a request that carries a token is refused (503).
    """
    router = APIRouter(prefix="/admin/mcp-servers", tags=["MCP Servers"])
    icon_manager = IconManager(logger)

    @router.post(
        "/test-connection",
        response_model=ConnectionTestResponse,
        summary="Test connection to MCP server",
        description="""
        Test connection to an MCP server with OAuth/OIDC discovery.
        
        Tenant isolation:
        - Tenant admins: Test connections for their tenant
        - System admins: Must specify tenant_id
        """
    )
    def test_server_connection(
        test_request: ServerConnectionTestRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.MCP_SERVERS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.MCP_SERVER_TEST))
    ):
        """Test connection to an MCP server"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        if not test_request.url:
            raise HTTPException(status_code=400, detail="URL is required")

        logger.debug("Testing server connection", context={
            "admin_id": admin_id,
            "admin_type": admin_type_value,
            "tenant_id": tenant_id,
            "server_url": test_request.url
        })

        try:
            with as_tenant(tenant_id):
                reason = check_url(test_request.url)
                if isinstance(reason, Reason):
                    # An address of a private network that cannot be called as it is: a result, with why.
                    return ConnectionTestResponse(
                        status="error", connected=False, error_type="private_network", duration_ms=0.0, suggestions=[],
                        error=refusal_message(test_request.url, "MCP server URL", reason))
                assert_allowed_url(test_request.url, "MCP server URL")
            # Create temporary server object for testing
            temp_server = MCPServer(
                id="test-connection",
                tenant_id=tenant_id,
                name="Test Connection",
                base_url=test_request.url,
                mcp_endpoint_path="",
                auth_type=test_request.auth_type,
                timeout=test_request.timeout,
                enabled=True
            )

            # Test connection to MCP Server without access token, see how much info we can get via WWW-Authenicate and
            # discovery endpoints
            result = block_on(server_manager.test_connection(
                server=temp_server,
                timeout=test_request.timeout,
                db=db
            ))

            logger.debug("Server connection test completed", context={
                "admin_id": admin_id,
                "tenant_id": tenant_id,
                "status": result["status"]
            })

            return result

        except HTTPException:
            # A refusal says itself what is wrong with the request.
            raise
        except Exception as e:
            logger.warning("Server connection test failed", context={
                "admin_id": admin_id,
                "tenant_id": tenant_id,
                "error": str(e)
            })

            raise HTTPException(
                status_code=500,
                detail=f"Connection test failed: {str(e)}"
            )

    @router.get(
        "",
        response_model=ServerListResponse,
        openapi_extra=offset_pagination(items="servers", limit_max=MCP_SERVER_LIST_LIMIT_MAX),
        summary="List MCP servers",
        description="""
        List MCP servers, newest first, a page at a time (`limit`, `offset`;
        `total` counts every match over all pages).
        
        Tenant isolation:
        - Tenant admins: Only see their tenant's servers
        - System admins: See all servers or filter by tenant_id
        """
    )
    def list_servers(
        request: Request,
        tenant_id: Optional[str] = Query(None, description="Filter by tenant (system admins only)"),
        limit: int = Query(MCP_SERVER_LIST_LIMIT_MAX, ge=1, le=MCP_SERVER_LIST_LIMIT_MAX, description="Page size"),
        offset: int = Query(0, ge=0, description="Matching servers to skip"),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.MCP_SERVER_READ))
    ):
        """List MCP servers with tenant isolation"""
        admin, admin_type = admin_and_type

        # Eager load admin attributes for exception handlers
        admin_id = admin.id
        admin_tenant_id = acting_tenant_id(request, admin)
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        try:
            # Build query with LEFT JOIN to include IdP name
            query = db.query(
                MCPServer,
                IdPServer.name.label('idp_name')
            ).outerjoin(
                IdPServer,
                (MCPServer.idp_id == IdPServer.id) & (IdPServer.tenant_id == MCPServer.tenant_id)
            )

            # Tenant admins only see their tenant's servers; system admins
            # can filter by tenant or see all; a type nobody registered
            # sees none (403).
            effective_tenant_id = tenant_scope(admin, admin_type, tenant_id)
            if effective_tenant_id:
                query = query.filter(MCPServer.tenant_id == effective_tenant_id)

            # Execute query and get results with IdP names
            total = query.order_by(None).count()
            # A total order (the unique id last): pages never overlap or skip.
            results = (
                query.order_by(MCPServer.created_at.desc(), MCPServer.id.desc())
                .offset(offset).limit(limit).all()
            )

            logger.debug("MCP servers listed", context={
                "admin_id": admin_id,
                "admin_type": admin_type_value,
                "tenant_id": effective_tenant_id,
                "server_count": len(results)
            })

            # Build response dictionary
            # The handler's own dict: the response model filters it (an
            # answer built as the model would drop undeclared members
            # before anything could notice).
            return {
                "servers": {
                    server.id: server_manager.to_response(server, idp_name=idp_name)
                    for server, idp_name in results
                },
                "total": total,
                "limit": limit,
                "offset": offset,
            }

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to list servers", context={
                "admin_id": admin_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail=f"Failed to list servers: {str(e)}"
            )

    @router.get(
        "/{server_id}",
        response_model=ServerDetailResponse,
        summary="Get server details",
        description="""
        Get MCP server details.

        Tenant isolation enforced automatically.
        """
    )
    def get_server(
            server_id: str,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.MCP_SERVERS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.MCP_SERVER_READ))
    ):
        """Get MCP server details with tenant verification"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        try:
            # Query with LEFT JOIN to include IdP name
            result = db.query(
                MCPServer,
                IdPServer.name.label('idp_name')
            ).outerjoin(
                IdPServer,
                (MCPServer.idp_id == IdPServer.id) & (IdPServer.tenant_id == MCPServer.tenant_id)
            ).filter(
                MCPServer.id == server_id,
                MCPServer.tenant_id == tenant_id
            ).first()

            if not result:
                raise HTTPException(
                    status_code=404,
                    detail=f"Server {server_id} not found"
                )

            # Unpack the result
            server, idp_name = result

            logger.debug("MCP server details accessed", context={
                "admin_id": admin_id,
                "admin_type": admin_type_value,
                "tenant_id": tenant_id,
                "server_id": server_id
            })

            return ServerDetailResponse(
                server=server_manager.to_response(server, idp_name=idp_name)
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to get server", context={
                "server_id": server_id,
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail=f"Failed to get server: {str(e)}"
            )

    @router.post(
        "",
        response_model=ServerCreateResponse,
        status_code=201,
        summary="Create new MCP server",
        description="""
            Create new MCP server.

            Tenant isolation:
            - Tenant admins: Server created in their tenant
            - System admins: Must specify tenant_id
            """
    )
    def create_server(
            server_request: ServerCreateRequest,
            request: Request,
            discover_capabilities: bool = Query(
                True, description="Automatically discover server capabilities"
            ),
            db: Session = Depends(get_db),
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.MCP_SERVERS)),
            admin: AdminPrincipal = Depends(require_permission(Permission.MCP_SERVER_CREATE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Create new MCP server with tenant context"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        try:
            # Feature + quota gates
            poison_findings: list = []
            review_out: dict = {}

            not_read: list = []

            def _discover(server: MCPServer) -> bool:
                with outgoing.place() as refused:
                    if refused is not None:
                        not_read.append(refused)
                        return False
                    return _read_tools(server)

            def _read_tools(server: MCPServer) -> bool:
                # Only useful for non-OAuth servers; a catalog that breaks the
                # tool-metadata baseline, with no review covering it, refuses the create.
                try:
                    return block_on(server_manager.discover_capabilities(
                        server=server,
                        db=db,
                        out_poison_findings=poison_findings,
                        metadata_review=metadata_review.review_from(server_request.metadata_review),
                        reviewer=admin_id,
                        out_review=review_out,
                    ))
                except metadata_review.ToolMetadataRefused as refused:
                    raise metadata_review.refusal(refused) from None
                except Exception as e:
                    logger.warning("Capability discovery failed during creation", context={
                        "server_id": server.id,
                        "error": error_text(e, server.mcp_url, "MCP server URL")
                    })
                    return False

            server = mcp_servers.create(
                request, db, admin, admin_type, tenant_id, server_request, logger, encryption_service,
                discover=_discover if discover_capabilities else None,
            )

            if review_out.get("outcome") is not None:
                metadata_review.audit_acceptance(
                    audit, outcome=review_out["outcome"], admin=admin, admin_type=admin_type,
                    tenant_id=tenant_id, resource_type="mcp_server", resource_id=server.id,
                    request=request, db=db,
                )


            # Surface THREAT-01 findings inline so the admin UI
            # can show a warning modal on click. The findings are
            # also written as system_alert rows asynchronously
            # by the scanner; this payload field is the synchronous
            # signal.
            from app.api.v1.models.admin.mcp_server import PoisonedToolFinding
            poison_payload = [
                PoisonedToolFinding(**h.to_finding())
                for h in poison_findings
            ]
            msg = "Server created successfully"
            if not_read:
                msg = f"Server created. Its tools were not read yet. {not_read[0]}"
            if poison_payload:
                msg = (
                    f"Server created — {len(poison_payload)} tool metadata field(s) "
                    "break the tool-metadata injection baseline "
                    f"(name / title / description across {len({p.tool_name for p in poison_payload})} tool(s)). "
                    "See `poisoned_tools` for details and review in Mission Control alerts."
                )

            return ServerCreateResponse(
                server=server_manager.to_response(server),
                message=msg,
                poisoned_tools=poison_payload,
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Server creation failed", context={
                "server_id": server_request.id,
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail=f"Failed to create server: {str(e)}"
            )

    @router.patch(
        "/{server_id}",
        response_model=ServerUpdateResponse,
        summary="Update MCP server",
        description="""
            Update MCP server configuration.

            Tenant isolation enforced automatically.
            """
    )
    def update_server(
            server_id: str,
            server_update: ServerUpdateRequest,
            request: Request,
            db: Session = Depends(get_db),
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.MCP_SERVERS)),
            admin: AdminPrincipal = Depends(require_permission(Permission.MCP_SERVER_UPDATE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Update MCP server configuration"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id
        admin_tenant_id = acting_tenant_id(request, admin)
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        try:
            # Filter by tenant_id in query
            server = mcp_servers.find(db, tenant_id, server_id)
            if not server:
                raise HTTPException(status_code=404, detail=f"Server {server_id} not found")
            server, changes = mcp_servers.update(request, db, admin, admin_type, tenant_id, server, server_update,
                                                 logger, encryption_service)

            return ServerUpdateResponse(
                server=server_manager.to_response(server),
                message="Server updated successfully" if changes else "No changes made"
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Server update failed", context={
                "server_id": server_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail=f"Failed to update server: {str(e)}"
            )

    @router.post(
        "/{server_id}/discover-capabilities",
        response_model=RefreshCapabilitiesResponse,
        summary="Refresh MCP server capabilities (one-click discover)",
        description="""
            Re-fetch the upstream server's tools/resources/prompts and
            persist them, without requiring the operator to open the
            edit form. Same code path the create / update endpoints
            use — runs the THREAT-01 prompt-injection scan and the
            capability-diff drift detection inline, so any new
            findings still raise system_alerts.

            OAuth-authenticated servers are skipped here (no stored
            token at refresh time); use the OAuth login modal instead.
            Disabled servers are skipped too — enable first.

            Tenant isolation enforced automatically. Requires
            MCP_SERVER_UPDATE.
        """
    )
    def refresh_server_capabilities(
            server_id: str,
            request: Request,
            review: Optional[MetadataReviewOverride] = Body(
                None, description="An administrator's acceptance of discovered metadata that breaks the baseline"
            ),
            db: Session = Depends(get_db),
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.MCP_SERVERS)),
            admin: AdminPrincipal = Depends(require_permission(Permission.MCP_SERVER_UPDATE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Re-discover capabilities for a persisted MCP server."""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        try:
            server = db.query(MCPServer).filter(
                MCPServer.id == server_id,
                MCPServer.tenant_id == tenant_id,
            ).first()

            if not server:
                raise HTTPException(status_code=404, detail=f"Server {server_id} not found")

            # OAuth servers need a live access token from the operator's
            # session — that path is the OAuth login modal, not this
            # one-click action. Return a clear skip rather than a
            # confusing 500 from inside the MCP session setup.
            if server.auth_type == "oauth":
                return RefreshCapabilitiesResponse(
                    success=True,
                    server_id=server.id,
                    discovered=False,
                    message="OAuth server — refresh capabilities via the OAuth login flow.",
                )
            # Called with the service token only the gateway obtains and
            # holds: this control plane has no credential to call it with.
            if server.auth_type == SERVICE_TOKEN_AUTH_TYPE:
                return RefreshCapabilitiesResponse(
                    success=True,
                    server_id=server.id,
                    discovered=False,
                    message=SERVICE_TOKEN_NOT_HERE,
                )

            if not server.enabled:
                return RefreshCapabilitiesResponse(
                    success=True,
                    server_id=server.id,
                    discovered=False,
                    message="Server is disabled. Enable it before refreshing capabilities.",
                )

            # A stored token that cannot be read: said, and the server is
            # not called.
            try:
                server_token.open_token(server_manager.encryption_service, server)
            except server_token.TokenUnreadable as unreadable:
                raise HTTPException(status_code=503, detail=str(unreadable)) from None

            poison_findings: list = []
            diff_summary: dict = {}

            review_out: dict = {}
            try:
                discovered = block_on(server_manager.discover_capabilities(
                    server=server,
                    db=db,
                    out_poison_findings=poison_findings,
                    out_diff_summary=diff_summary,
                    metadata_review=metadata_review.review_from(review),
                    reviewer=admin_id,
                    out_review=review_out,
                ))
            except metadata_review.ToolMetadataRefused as refused:
                # The stored catalog stays as it was.
                raise metadata_review.refusal(refused) from None
            except Exception as e:
                # The SDK's transport runs in a task group: the policy's
                # refusal (host and setting) is said, not the group's own
                # "unhandled errors in a TaskGroup".
                said = error_text(e, server.mcp_url, "MCP server URL")
                logger.warning("Capability refresh failed", context={
                    "server_id": server.id,
                    "tenant_id": tenant_id,
                    "error": said,
                })
                raise HTTPException(
                    status_code=502,
                    detail=f"Upstream discovery failed: {said}",
                )

            if review_out.get("outcome") is not None:
                metadata_review.audit_acceptance(
                    audit, outcome=review_out["outcome"], admin=admin, admin_type=admin_type,
                    tenant_id=tenant_id, resource_type="mcp_server", resource_id=server.id,
                    request=request, db=db,
                )

            # Count what's now in the column. discover_capabilities
            # persists `{tools, resources, resource_templates, prompts}`
            # under `server.capabilities` via update_capabilities().
            caps = (server.capabilities or {}) if discovered else {}
            tools_count = len(caps.get("tools") or [])
            resources_count = len(caps.get("resources") or [])
            resource_templates_count = len(caps.get("resource_templates") or [])
            prompts_count = len(caps.get("prompts") or [])

            drift_detected = bool(diff_summary.get("change_count", 0))

            # Translate PoisonHit → wire model (same shape used by the
            # Create-MCP-Server endpoint).
            poison_payload = [
                PoisonedToolFinding(**h.to_finding())
                for h in poison_findings
            ]

            # Build a toast-friendly summary. Keep it short and
            # parseable — the UI also has the raw counts.
            if discovered:
                parts = [f"{tools_count} tool{'s' if tools_count != 1 else ''}"]
                if resources_count:
                    parts.append(f"{resources_count} resource{'s' if resources_count != 1 else ''}")
                if prompts_count:
                    parts.append(f"{prompts_count} prompt{'s' if prompts_count != 1 else ''}")
                summary = f"Refreshed: {', '.join(parts)}"
                if drift_detected:
                    summary += f" ({diff_summary.get('summary') or 'drift detected'})"
            else:
                summary = "Discovery skipped."

            audit.log(
                action="mcp_server_refresh_capabilities",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.MCP_SERVERS.value,
                resource_id=server.id,
                details={
                    "server_name": server.name,
                    "discovered": discovered,
                    "tools_count": tools_count,
                    "resources_count": resources_count,
                    "prompts_count": prompts_count,
                    "drift_detected": drift_detected,
                    "poison_finding_count": len(poison_payload),
                },
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db,
            )

            block_on(invalidate_proxy_cache(request, "mcp_server", tenant_id, server.id, "update"))

            logger.info("MCP server capabilities refreshed", context={
                "server_id": server.id,
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "discovered": discovered,
                "tools_count": tools_count,
                "drift_detected": drift_detected,
            })

            # The price table is never touched by a refresh; what it names
            # that discovery no longer finds is said again.
            unknown_prices = mcp_pricing.unknown(
                server.tool_pricing, mcp_pricing.Discovered.of(server.capabilities)
            )

            return RefreshCapabilitiesResponse(
                **unknown_prices.as_response(),
                success=True,
                server_id=server.id,
                discovered=discovered,
                tools_count=tools_count,
                resources_count=resources_count,
                resource_templates_count=resource_templates_count,
                prompts_count=prompts_count,
                drift_detected=drift_detected,
                poisoned_tools=poison_payload,
                message=summary,
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to refresh capabilities", context={
                "server_id": server_id,
                "tenant_id": tenant_id,
                "error": str(e),
            }, exc_info=True)
            raise HTTPException(
                status_code=500,
                detail=f"Failed to refresh capabilities: {str(e)}",
            )

    @router.get(
        "/{server_id}/tool-fact-trust",
        response_model=ToolFactTrustResponse,
        summary="The server's per-tool overrides of trusted_fact_source",
    )
    def get_tool_fact_trust(
            server_id: str,
            db: Session = Depends(get_db),
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.MCP_SERVERS)),
            _admin: AdminPrincipal = Depends(require_permission(Permission.MCP_SERVER_READ)),
    ) -> ToolFactTrustResponse:
        _, tenant_id, _ = admin_and_tenant
        server = db.query(MCPServer).filter(MCPServer.id == server_id, MCPServer.tenant_id == tenant_id).first()
        if server is None:
            raise HTTPException(status_code=404, detail=f"Server {server_id} not found")
        return ToolFactTrustResponse(
            mcp_server_id=server.id,
            trusted_fact_source=bool(server.trusted_fact_source),
            overrides=[ToolFactTrust(tool_name=r.tool_name, trusted=bool(r.trusted))
                       for r in fact_source_trust.overrides_of(db, tenant_id, server.id)],
        )

    @router.put(
        "/{server_id}/tool-fact-trust",
        response_model=ToolFactTrustResponse,
        summary="Replace the server's per-tool overrides of trusted_fact_source",
        description=(
            "Full replace, at most 256 (422 `tool_fact_trust_limit`). `trusted: true` makes a tool's results "
            "facts on an untrusted server; `false` never, on a trusted one. Needs mcp:server:update and "
            "run_policy:manage; every changed tool is audited."
        ),
    )
    def put_tool_fact_trust(
            server_id: str,
            body: ToolFactTrustBody,
            request: Request,
            db: Session = Depends(get_db),
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.MCP_SERVERS)),
            _admin: AdminPrincipal = Depends(require_permission(Permission.MCP_SERVER_UPDATE)),
    ) -> ToolFactTrustResponse:
        admin, tenant_id, admin_type = admin_and_tenant
        fact_source_trust.require_trust_permission(admin, Permission.MCP_SERVER_UPDATE)
        server = db.query(MCPServer).filter(MCPServer.id == server_id, MCPServer.tenant_id == tenant_id).first()
        if server is None:
            raise HTTPException(status_code=404, detail=f"Server {server_id} not found")
        wanted = fact_source_trust.validate_overrides((o.tool_name, o.trusted) for o in body.overrides)
        changes = fact_source_trust.replace_overrides(db, tenant_id, server, wanted)
        for tool, before, after in changes:
            fact_source_trust.record_change(
                request, db, admin, admin_type, source_kind=fact_source_trust.SOURCE_MCP_TOOL, source_id=server.id,
                tool=tool, before=before, after=after, tenant_id=tenant_id,
            )
        if changes:
            server.updated_at = datetime.now(timezone.utc)
            block_on(invalidate_proxy_cache(request, "mcp_server", tenant_id, server.id, "update"))
            block_on(fact_source_trust.publish(request, tenant_id))
        return ToolFactTrustResponse(
            mcp_server_id=server.id,
            trusted_fact_source=bool(server.trusted_fact_source),
            overrides=[ToolFactTrust(tool_name=t, trusted=v)
                       for t, v in sorted(wanted.items(), key=lambda kv: kv[0].encode("utf-8"))],
            applies_within_seconds=30 if changes else None,
        )

    @router.post(
        "/{server_id}/tool-pricing/resolve",
        response_model=ToolPricingResolveResponse,
        response_model_exclude_none=True,
        summary="Price one call by the gateway's rules",
        description="""
            What the gateway would charge for one tools/call, resources/read or
            prompts/get of this server: by its stored price table, or by a table
            sent in the request to try before saving it. A resource read names
            the URI pattern that won. Read-only: nothing is saved or audited.

            Answers `{"priced": <micro-USD>, "amount": "<USD>", "charge_on":
            "dispatch" | "success", "list_currency", "list_amount",
            "usd_per_unit"}` (the price as declared and the rate it was
            converted at; with `matched_pattern` for a resource read priced by
            a pattern) or `{"unpriced": true}`. A table sent in the request is
            converted at the tenant's rate in effect, as on save.
            """
    )
    def resolve_tool_price(
            server_id: str,
            body: ToolPricingResolveRequest,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.MCP_SERVERS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.MCP_SERVER_READ))
    ):
        _, tenant_id, _ = admin_and_tenant
        server = db.query(MCPServer).filter(
            MCPServer.id == server_id,
            MCPServer.tenant_id == tenant_id,
        ).first()
        if not server:
            raise HTTPException(status_code=404, detail=f"Server {server_id} not found")
        if "table" in body.model_fields_set:
            table = currency_rates.normalise_table(db, tenant_id, currency_rates.KIND_MCP_SERVER, body.table)
        else:
            table = server.tool_pricing
        price, pattern = mcp_pricing.resolve(table, body.kind, body.item)
        if price is None:
            return ToolPricingResolveResponse(unpriced=True)
        listed = price.list.as_json()
        return ToolPricingResolveResponse(
            priced=price.micros,
            amount=decimal_text(price.micros),
            charge_on=price.charge_on,
            list_currency=listed["currency"],
            list_amount=listed["amount"],
            usd_per_unit=listed["usd_per_unit"],
            matched_pattern=pattern,
        )

    @router.delete(
        "/{server_id}",
        status_code=204,
        summary="Delete MCP server",
        description="""
                Delete MCP server.

                Refused with 409 while a virtual server references it: take
                it out of those first.

                Tenant isolation enforced automatically.
                """,
        responses={
            409: {
                **IN_USE_RESPONSE,
                "description": "A virtual server references the server; `detail.used_by.virtual_servers` lists them.",
            }
        },
    )
    def delete_server(
            server_id: str,
            request: Request,
            db: Session = Depends(get_db),
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.MCP_SERVERS)),
            admin: AdminPrincipal = Depends(require_permission(Permission.MCP_SERVER_DELETE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Delete MCP server"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        try:
            server = mcp_servers.find(db, tenant_id, server_id)
            if not server:
                raise HTTPException(status_code=404, detail=f"Server {server_id} not found")
            mcp_servers.delete(request, db, admin, admin_type, tenant_id, server, audit, logger)

            return None

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Server deletion failed", context={
                "server_id": server_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail=f"Failed to delete server: {str(e)}"
            )

    @router.get(
        "/{server_id}/health",
        response_model=MCPServerHealthStatusResponse,
        summary="Check server health",
        description="""
        Perform an immediate health check on a specific MCP server.

        This endpoint:
        - Tests connectivity to the MCP server
        - Verifies authentication if required
        - Updates the server's health status in the database
        - Returns detailed health information

        Tenant isolation enforced automatically.
        """
    )
    def check_server_health(
            server_id: str,
            request: Request,
            timeout: float = Query(10.0, ge=1.0, le=60.0, description="Health check timeout in seconds", allow_inf_nan=False),
            db: Session = Depends(get_db),
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.MCP_SERVERS)),
            admin: AdminPrincipal = Depends(require_permission(Permission.MCP_SERVER_HEALTH)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        """
        Check health of a specific MCP server

        Performs immediate health check and updates database status.
        """
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id
        admin_username = admin.username
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        try:
            # Query server with tenant isolation
            server = db.query(MCPServer).filter(
                MCPServer.id == server_id,
                MCPServer.tenant_id == tenant_id
            ).first()

            if not server:
                raise HTTPException(
                    status_code=404,
                    detail=f"Server {server_id} not found"
                )

            if not server.enabled:
                # Server disabled - skip health check
                return {
                    "server_id": server_id,
                    "server_name": server.name,
                    "status": "server is disabled",
                    "admin_id": admin_id
                }

            logger.debug("Health check requested", context={
                "server_id": server_id,
                "server_name": server.name,
                "admin_id": admin_id,
                "admin_type": admin_type_value,
                "tenant_id": tenant_id,
                "timeout": timeout
            })

            # Perform health check
            result = block_on(server_manager.check_health(
                server=server,
                timeout=timeout,
                db=db
            ))

            # Add checked_by information
            result["checked_by"] = {
                "user_id": admin_id,
                "username": admin_username,
                "admin_type": admin_type_value
            }

            # Determine success based on health status
            is_healthy = result.get("status") == "healthy"

            logger.debug("Health check completed", context={
                "server_id": server_id,
                "server_name": server.name,
                "status": result.get("status"),
                "duration_ms": result.get("check_duration_ms"),
                "admin_id": admin_id
            })

            return result

        except HTTPException:
            raise
        except Exception as e:
            logger.warning("Health check failed", context={
                "server_id": server_id,
                "admin_id": admin_id,
                "tenant_id": tenant_id,
                "error": str(e)
            })

            raise HTTPException(
                status_code=500,
                detail=f"Failed to check server health: {str(e)}"
            )

    @router.post(
        "/health/bulk",
        response_model=MCPServerBulkHealthCheckResponse,
        summary="Bulk health check",
        description="""
        Perform health checks on multiple servers at once.

        This endpoint:
        - Checks health of all specified servers (or all enabled servers if none specified)
        - Runs checks in parallel for efficiency
        - Returns aggregated results
        - Updates database for all checked servers

        Tenant isolation enforced automatically.
        """
    )
    def bulk_health_check(
            request: Request,
            server_ids: Optional[List[str]] = None,
            timeout: float = Query(10.0, ge=1.0, le=60.0, description="Health check timeout per server", allow_inf_nan=False),
            enabled_only: bool = Query(True, description="Only check enabled servers"),
            db: Session = Depends(get_db),
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.MCP_SERVERS)),
            admin: AdminPrincipal = Depends(require_permission(Permission.MCP_SERVER_HEALTH)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        """
        Perform health checks on multiple servers

        If server_ids is provided, checks only those servers.
        Otherwise, checks all servers for the current tenant.
        """
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id

        try:
            # Build query with tenant filter
            query = db.query(MCPServer).filter(MCPServer.tenant_id == tenant_id)

            if server_ids:
                query = query.filter(MCPServer.id.in_(server_ids))

            if enabled_only:
                query = query.filter(MCPServer.enabled == True)

            servers = query.all()

            if not servers:
                return {
                    "total": 0,
                    "checked": 0,
                    "healthy": 0,
                    "unhealthy": 0,
                    "failed": 0,
                    "results": []
                }

            logger.debug("Bulk health check started", context={
                "server_count": len(servers),
                "admin_id": admin_id,
                "tenant_id": tenant_id
            })

            outgoing.more(len(servers))
            # Shared ``BulkRunner``. Cap is derived from
            # ``BRUTOR_GATEWAY_DB_POOL_SIZE`` exactly like the LLM bulk
            # health check, so both endpoints scale uniformly with
            # the proxy's pool ceiling and we don't accumulate
            # divergent per-endpoint hardcodes.
            from app.services.concurrency import BulkRunner

            began = time.monotonic()

            def failed(server: MCPServer, error: Optional[BaseException]) -> dict:
                """The entry of a check that broke: every field of a check that did not."""
                return {
                    "server_id": server.id,
                    "server_name": server.name,
                    "server_url": server.mcp_url,
                    "status": "error",
                    "connected": False,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "health_status": server.health_status or "unknown",
                    "check_duration_ms": (time.monotonic() - began) * 1000,
                    "error": error_text(error, server.mcp_url, "MCP server URL") if error else "The check gave no result",
                }

            async def check_one_server(server):
                try:
                    return await server_manager.check_health(
                        server=server,
                        timeout=timeout,
                        db=db,
                    )
                except Exception as e:
                    logger.error("MCP health check failed unexpectedly", context={
                        "server_id": server.id,
                        "error_type": type(e).__name__,
                    }, exc_info=True)
                    return failed(server, e)

            run = block_on(BulkRunner(
                coroutine_factory=check_one_server,
                inputs=servers,
                op_kind="mcp_health_check",
                logger=logger,
            ).run())
            # As with LLM bulk health, per-item exceptions are absorbed inside
            # ``check_one_server``; what the runner itself reports gets the
            # same entry.
            results = [
                r if r is not None else failed(server, err)
                for server, r, err in zip(run.inputs, run.results, run.errors)
            ]

            # Count results
            healthy_count = sum(1 for r in results if r.get("status") == "healthy")
            unhealthy_count = sum(1 for r in results if r.get("status") == "unhealthy")
            failed_count = sum(1 for r in results if r.get("status") == "error")

            logger.debug("Bulk health check completed", context={
                "total": len(servers),
                "healthy": healthy_count,
                "unhealthy": unhealthy_count,
                "failed": failed_count
            })

            return {
                "total": len(servers),
                "checked": len(results),
                "healthy": healthy_count,
                "unhealthy": unhealthy_count,
                "failed": failed_count,
                "results": results
            }

        except HTTPException:
            raise
        except Exception as e:
            logger.warning("Bulk health check failed", context={
                "admin_id": admin.id,
                "tenant_id": tenant_id,
                "error": str(e)
            })

            raise HTTPException(
                status_code=500,
                detail=f"Bulk health check failed: {str(e)}"
            )

    @router.get("/{server_id}/icon", openapi_extra=PUBLIC)
    def get_server_icon(
            server_id: str,
            db: Session = Depends(get_db)
    ):
        """
        Get server icon - PUBLIC endpoint
        Icons are non-sensitive and server_id is globally unique
        """
        # Query server directly by ID (no tenant filter needed)
        server = db.query(MCPServer).filter(MCPServer.id == server_id).first()

        if not server or not server.icon_data or not address.shows(server.tenant_id):
            raise HTTPException(status_code=404, detail="Icon not found")

        return Response(
            content=server.icon_data,
            media_type=server.icon_mime_type or "image/png",
            headers={
                "Cache-Control": "no-cache, must-revalidate",
                "ETag": f'"{server.icon_hash}"' if server.icon_hash else None,
                "Last-Modified": server.icon_uploaded_at.strftime('%a, %d %b %Y %H:%M:%S GMT') if server.icon_uploaded_at else None
            }
        )

    @router.post(
        "/{server_id}/icon",
        summary="Upload server icon",
        description="""
        Upload an icon for an MCP server from multiple sources.
        
        Supports three upload methods (provide exactly one):
        - file: Upload file directly (multipart/form-data)
        - icon_base64: Base64 encoded image data
        - icon_url: URL to download icon from
        
        Tenant isolation enforced automatically.
        """
    )
    def upload_server_icon(
        server_id: str,
        request: Request,
        db: Session = Depends(get_db),
        file: Optional[UploadFile] = File(None),
        icon_base64: Optional[str] = Form(None),
        icon_url: Optional[str] = Form(None),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.MCP_SERVERS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.MCP_SERVER_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """
        Upload icon for MCP server from file, base64, or URL

        Form Parameters:
            - file: File upload (multipart/form-data)
            - icon_base64: Base64 encoded image string
            - icon_url: URL to download icon from
        """
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        try:
            # Filter by tenant_id in query
            server = db.query(MCPServer).filter(
                MCPServer.id == server_id,
                MCPServer.tenant_id == tenant_id
            ).first()

            if not server:
                raise HTTPException(
                    status_code=404,
                    detail=f"Server {server_id} not found"
                )

            # Validate that exactly one upload method is provided
            upload_methods = [file, icon_base64, icon_url]
            provided_methods = [m for m in upload_methods if m is not None]

            if len(provided_methods) == 0:
                raise HTTPException(
                    status_code=400,
                    detail="Must provide one of: file, icon_base64, or icon_url"
                )

            if len(provided_methods) > 1:
                raise HTTPException(
                    status_code=400,
                    detail="Provide exactly one upload method: file, icon_base64, or icon_url"
                )

            # Determine upload method and source info for logging
            upload_method = None
            source_info = {}

            if file:
                upload_method = "file"
                source_info = {
                    "filename": file.filename,
                    "content_type": file.content_type
                }
            elif icon_base64:
                upload_method = "base64"
                source_info = {
                    "data_length": len(icon_base64)
                }
            elif icon_url:
                upload_method = "url"
                source_info = {
                    "source_url": icon_url
                }

            logger.debug("Icon upload requested", context={
                "server_id": server_id,
                "tenant_id": server.tenant_id,
                "admin_id": admin_id,
                "admin_type": admin_type_value,
                "upload_method": upload_method,
                **source_info
            })

            # Use IconManager with appropriate method
            if file:
                icon_info = block_on(icon_manager.save_icon_from_upload(
                    server_id=server_id,
                    file=file,
                    db=db,
                    optimize=True
                ))
            elif icon_base64:
                icon_info = block_on(icon_manager.save_icon_from_base64(
                    server_id=server_id,
                    base64_data=icon_base64,
                    db=db,
                    optimize=True
                ))
            elif icon_url:
                icon_info = block_on(icon_manager.save_icon_from_url(
                    server_id=server_id,
                    url=icon_url,
                    db=db,
                    optimize=True,
                    server=server,
                ))

            logger.info("Icon uploaded successfully", context={
                "server_id": server_id,
                "tenant_id": server.tenant_id,
                "admin_id": admin_id,
                "upload_method": upload_method,
                **source_info
            })

            # Audit successful upload
            audit.log(
                action="mcp_server_icon_upload",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type="mcp_server_icon",
                resource_id=server_id,
                details={
                    "server_name": server.name,
                    "upload_method": upload_method,
                    "icon_size": icon_info["size"],
                    "mime_type": icon_info["mime_type"],
                    "icon_hash": icon_info["hash"][:16],
                    **source_info
                },
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            return {
                "message": "Icon uploaded successfully",
                "icon": icon_info,
                "upload_method": upload_method
            }

        except HTTPException:
            raise
        except Exception as e:
            # IconManager's validation (400), the outbound policy's refusal
            # (400), a fetch that failed (502/504), anything else (500): the
            # answer never carries an exception's text; the log does.
            status_code, detail = icon_url_failure(e, icon_url or "")
            if status_code >= 500:
                logger.error("Icon upload failed", context={
                    "server_id": server_id,
                    "error": str(e)
                }, exc_info=True)
            else:
                logger.warning("Icon upload refused", context={
                    "server_id": server_id,
                    "error": str(e)
                })
            raise HTTPException(status_code=status_code, detail=detail)

    @router.delete(
        "/{server_id}/icon",
        status_code=200,
        summary="Delete server icon",
        description="""
        Delete the icon for an MCP server.
        
        Tenant isolation enforced automatically.
        """
    )
    def delete_server_icon(
        server_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.MCP_SERVERS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.MCP_SERVER_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Delete icon for MCP server"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        try:
            # Filter by tenant_id in query
            server = db.query(MCPServer).filter(
                MCPServer.id == server_id,
                MCPServer.tenant_id == tenant_id
            ).first()

            if not server:
                raise HTTPException(
                    status_code=404,
                    detail=f"Server {server_id} not found"
                )

            # Store info for audit before deletion
            had_icon = server.has_icon()
            icon_hash = server.icon_hash if had_icon else None
            icon_size = server.icon_size if had_icon else None

            if not had_icon:
                return {"message": "Server has no icon to delete"}

            logger.debug("Icon deletion requested", context={
                "server_id": server_id,
                "tenant_id": server.tenant_id,
                "admin_id": admin_id,
                "admin_type": admin_type_value
            })

            # Use IconManager directly to delete icon with tenant_id
            deleted = icon_manager.delete_icon(server_id, tenant_id, db)

            if deleted:
                logger.info("Icon deleted successfully", context={
                    "server_id": server_id,
                    "tenant_id": server.tenant_id,
                    "admin_id": admin.id
                })

                # Audit successful deletion
                audit.log(
                    action="mcp_server_icon_delete",
                    admin=admin,
                    admin_type=admin_type,
                    tenant_id=tenant_id,
                    success=True,
                    resource_type="mcp_server_icon",
                    resource_id=server_id,
                    details={
                        "server_name": server.name,
                        "icon_hash": icon_hash[:16] if icon_hash else None,
                        "icon_size": icon_size
                    },
                    ip_address=client_ip(request),
                    user_agent=request.headers.get('user-agent'),
                    request_method=request.method,
                    request_path=str(request.url.path),
                    db=db
                )

                return {"message": "Icon deleted successfully"}
            else:
                return {"message": "No icon to delete"}

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Icon deletion failed", context={
                "server_id": server_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail=f"Failed to delete icon: {str(e)}"
            )

    return router