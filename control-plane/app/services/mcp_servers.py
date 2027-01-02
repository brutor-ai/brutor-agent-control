# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The writes of an MCP server (a configured instance, `mcp_servers`): create,
update, delete, and the capability discovery that follows a write.

One write path for every way a change arrives: the admin API
(`/v1/admin/mcp-servers`) and configuration as code
(`/v1/admin/config/apply`) both call these, so the gates, the checks of the
identity provider and the service client, the sealing of the static token,
the price conversion, the trust change, the audit record and the
proxy-cache invalidation are the same. A function flushes and audits; the
caller owns the transaction (the invalidation waits for its commit and is
dropped on a rollback: `app/services/cache_invalidation.py`).

Capability discovery calls the server. The admin API runs it inside the
create (`discover`), and refuses the create when the discovered tool
metadata breaks the baseline; configuration as code runs it after its
commit, as a follow-up (`discover_after_write`).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Tuple

from fastapi import HTTPException
from sqlalchemy.orm import Session
from ulid import ULID

from app.api.v1.models.admin.mcp_server import ServerCreateRequest, ServerUpdateRequest
from app.api.v1.models.admin.in_use import in_use
from app.composition.hooks import HOOKS, MCP_SERVER_DEPLOYMENT_TEARDOWN
from app.constants.tenant import TenantResourceTypes
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.core.sync_bridge import block_on
from app.database.models.mcp_server import BEARER_AUTH_TYPE, SERVICE_TOKEN_AUTH_TYPE, MCPServer
from app.database.models.virtual_server import VirtualServer
from app.middleware.trusted_proxies import client_ip
from app.services import admin_audit, currency_rates, fact_source_trust, named_rules
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services.mcp.server import server_token, service_client
from app.services.outbound_policy import as_tenant, assert_allowed_url
from app.services.tenant.tenant_service import TenantService

TOKEN_IS_A_BEARER_SERVERS = (
    "auth_token is the static token of a server with auth_type 'bearer': it is not stored for "
    "another auth type. Send auth_type 'bearer' with it, or leave it out. (Saving a server with "
    "another auth type removes a token stored for it.)"
)


def find(db: Session, tenant_id: str, server_id: str) -> Optional[MCPServer]:
    return db.query(MCPServer).filter(MCPServer.id == server_id, MCPServer.tenant_id == tenant_id).first()


def find_by_name(db: Session, tenant_id: str, name: str) -> Optional[MCPServer]:
    return db.query(MCPServer).filter(MCPServer.tenant_id == tenant_id, MCPServer.name == name).first()


def _require_tenant_idp(db: Session, tenant_id: str, idp_id: Optional[str]) -> None:
    """An `idp_id` names an identity provider of the tenant, or the save
    is refused: the gateway pairs a server with its tenant's providers
    only, so any other value can never be used."""
    from app.services.mcp.server.oauth_pairing import tenant_has_idp

    if idp_id and not tenant_has_idp(db, tenant_id, idp_id):
        raise HTTPException(status_code=400, detail=f"Identity provider '{idp_id}' not found")


def _settle_service_client(db: Session, tenant_id: str, server: MCPServer, update_data: dict) -> None:
    """The service client an update leaves the server with, in `update_data`.

    A server saved with the service-token auth type keeps its client unless
    the update names another, and its identity provider is the client's; a
    server saved with any other auth type has none. When the client changes
    (or goes), the token the gateway held for the server is removed: it was
    obtained with a client the server no longer uses."""
    final_auth_type = update_data.get("auth_type", server.auth_type)
    if final_auth_type == SERVICE_TOKEN_AUTH_TYPE:
        final_client = update_data.get("service_oauth_client_id", server.service_oauth_client_id)
        # Held again when the client or the auth type changes, or an identity
        # provider is named: a save that leaves both as they were is not
        # refused for what has changed at the client since.
        if (
            final_client != server.service_oauth_client_id
            or server.auth_type != SERVICE_TOKEN_AUTH_TYPE
            or "idp_id" in update_data
        ):
            update_data["idp_id"] = service_client.resolve(
                db, tenant_id, auth_type=final_auth_type, service_oauth_client_id=final_client,
                idp_id=update_data.get("idp_id"),
            )
        update_data["service_oauth_client_id"] = final_client
    else:
        service_client.resolve(
            db, tenant_id, auth_type=final_auth_type,
            service_oauth_client_id=update_data.get("service_oauth_client_id"), idp_id=None,
        )
        update_data["service_oauth_client_id"] = None
    if update_data["service_oauth_client_id"] != server.service_oauth_client_id:
        service_client.drop_held_token(db, server.id)


def _refuse_taken_name(db: Session, tenant_id: str, name: str, server_id: Optional[str]) -> None:
    taken = find_by_name(db, tenant_id, name)
    if taken is not None and taken.id != server_id:
        raise HTTPException(status_code=409, detail=f"An MCP server named {name!r} already exists in this tenant")


def create(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str,
           server_request: ServerCreateRequest, logger: BrutorLogger, encryption_service: Any,
           discover: Optional[Callable[[MCPServer], bool]] = None) -> MCPServer:
    """Create a server; 409 for a name or an address the tenant has, 400 for
    an identity provider of another tenant, 422 for a token of a server that
    is not a bearer server, 503 for a token nothing can seal. `discover`
    runs on the flushed server (when it is enabled) and answers whether
    capabilities were discovered; a refusal it raises refuses the create."""
    admin_id = admin.id
    admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)
    TenantService.check_feature_access(db, tenant_id, 'mcp_servers')
    TenantService.check_quota(db, tenant_id, TenantResourceTypes.MCP_SERVERS)
    with as_tenant(tenant_id):
        assert_allowed_url(server_request.base_url, "MCP server base URL")
    _require_tenant_idp(db, tenant_id, server_request.idp_id)
    # A service-token server's client must be usable for the grant;
    # the server's identity provider is the client's.
    server_idp_id = service_client.resolve(
        db, tenant_id,
        auth_type=server_request.auth_type,
        service_oauth_client_id=server_request.service_oauth_client_id,
        idp_id=server_request.idp_id,
    )
    if server_request.trusted_fact_source:
        fact_source_trust.require_trust_permission(admin, Permission.MCP_SERVER_UPDATE)
    # The name is the server's natural key (unique per tenant).
    _refuse_taken_name(db, tenant_id, server_request.name, None)

    # Check if MCP server already exists in this tenant
    # It is considered that the server already exists if it has a matching base URL + MCP protocol endpoint path
    # and is in the same tenant.
    # If it does, return 409 (Conflict) with a message indicating the server already exists
    existing = db.query(MCPServer).filter_by(
        base_url=server_request.base_url,
        mcp_endpoint_path=server_request.mcp_endpoint_path,
        tenant_id=tenant_id
    ).first()

    if existing:
        raise HTTPException(
            status_code=409,
            detail=f"Server '{server_request.base_url}/{server_request.mcp_endpoint_path}' already exists in this tenant"
        )

    logger.debug("Server creation requested", context={
        "admin_id": admin_id,
        "admin_type": admin_type_value,
        "tenant_id": tenant_id,
        "base_url": server_request.base_url,
        "mcp_endpoint_path": server_request.mcp_endpoint_path,
        "ip_address": client_ip(request)
    })

    # Encrypted before anything is written; refused (503) where
    # this control plane cannot encrypt.
    # A token is a bearer server's: one sent for another auth type
    # is refused, not dropped.
    if server_request.auth_token and server_request.auth_type != BEARER_AUTH_TYPE:
        raise HTTPException(status_code=422, detail=TOKEN_IS_A_BEARER_SERVERS)
    # Generate MCP server ID, Result: 'mcp-01ARZ3NDEKTSV4RRFFQ69G5FAV'
    server_id = f"mcp-{ULID()}"
    stored_token = server_token.seal(encryption_service, server_id, tenant_id, server_request.auth_token)

    # Create server with tenant_id
    server = MCPServer(
        id=server_id,
        tenant_id=tenant_id,
        name=server_request.name,
        description=server_request.description,
        base_url=server_request.base_url,
        mcp_endpoint_path=server_request.mcp_endpoint_path,
        auth_type=server_request.auth_type,
        auth_token=stored_token,
        idp_id=server_idp_id,
        service_oauth_client_id=(
            server_request.service_oauth_client_id
            if server_request.auth_type == SERVICE_TOKEN_AUTH_TYPE else None
        ),
        timeout=server_request.timeout,
        max_concurrent_requests=server_request.max_concurrent_requests,
        enabled=server_request.enabled,
        mcp_apps_enabled=server_request.mcp_apps_enabled,
        # Seed wants_listener from the operator's
        # choice; the first capability discovery
        # overwrites it with the gateway-derived value.
        # Safe to take the create-form default here
        # because the column is NOT NULL.
        wants_listener=server_request.wants_listener,
        tenant_limits=server_request.tenant_limits,
        tenant_governance=server_request.tenant_governance,
        # Data residency. The Rust residency check reads the
        # column: a server without it is unscoped and a
        # block_global tenant cannot use it.
        region=server_request.region,
        # Declared prices in their stored form: converted to US
        # dollars at the tenant's rate, or refused with 422.
        tool_pricing=currency_rates.normalise_table(
            db, tenant_id, currency_rates.KIND_MCP_SERVER, server_request.tool_pricing,
        ),
        trusted_fact_source=bool(server_request.trusted_fact_source),
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
        # Passed only when supplied, so an omitted version falls
        # through to the column default ("1.0") rather than NULL.
        **({"version": server_request.version} if server_request.version else {}),
    )

    db.add(server)
    db.flush()
    db.refresh(server)

    capabilities_discovered = bool(discover(server)) if discover is not None and server.enabled else False

    # Audit successful creation
    admin_audit.record(
        request, db, admin, admin_type,
        action="mcp_server_create",
        resource_type=TenantResourceTypes.MCP_SERVERS.value,
        resource_id=server.id,
        tenant_id=tenant_id,
        after=server,
        details={
            "server_name": server.name,
            "server_url": server.mcp_url,
            "auth_type": server.auth_type,
            "enabled": server.enabled,
            "capabilities_discovered": capabilities_discovered,
            "tool_pricing": server.tool_pricing,
        },
    )

    block_on(invalidate_proxy_cache(request, "mcp_server", tenant_id, server.id, "create"))
    if server.trusted_fact_source:
        fact_source_trust.record_change(
            request, db, admin, admin_type, source_kind=fact_source_trust.SOURCE_MCP, source_id=server.id,
            before=False, after=True, tenant_id=tenant_id,
        )
        block_on(fact_source_trust.publish(request, tenant_id))
    return server


def update(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, server: MCPServer,
           server_update: ServerUpdateRequest, logger: BrutorLogger,
           encryption_service: Any) -> Tuple[MCPServer, Dict[str, Any]]:
    """Set the fields `server_update` carries; answers the server and what
    changed (a token as `***`)."""
    admin_id = admin.id
    server_id = server.id
    admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)
    before_state = admin_audit.snapshot(server)

    # Track changes for audit
    changes = {}
    update_data = server_update.model_dump(exclude_unset=True)
    if update_data.get("name"):
        _refuse_taken_name(db, tenant_id, update_data["name"], server.id)
        if update_data["name"] != server.name:
            # A rule naming the server by its name would match nothing.
            named_rules.refuse_if_named(f"MCP server {server.name!r}", "rename",
                                        named_rules.mcp_server(db, tenant_id, server.id, server.name, by_id=False))

    _require_tenant_idp(db, tenant_id, update_data.get("idp_id"))
    _settle_service_client(db, tenant_id, server, update_data)

    # Trust changes what enforce run policies rest on: it needs
    # run_policy:manage as well, and is recorded on its own.
    trust_change = None
    if "trusted_fact_source" in update_data:
        wanted = update_data.pop("trusted_fact_source")
        if wanted is not None and bool(wanted) != bool(server.trusted_fact_source):
            fact_source_trust.require_trust_permission(admin, Permission.MCP_SERVER_UPDATE)
            trust_change = (bool(server.trusted_fact_source), bool(wanted))
            changes["trusted_fact_source"] = {"old": trust_change[0], "new": trust_change[1]}
            server.trusted_fact_source = bool(wanted)

    # The MCP server quota counts enabled rows: switching a row on
    # is one more of them, and is asked as a creation is.
    if update_data.get("enabled") is True and not server.enabled:
        TenantService.check_quota(db, tenant_id, TenantResourceTypes.MCP_SERVERS)

    # The static token: not named leaves it, empty removes it, a
    # value replaces it (encrypted). The audit row says that it
    # changed and never what it was or is.
    # A token is a bearer server's: a server saved with another
    # auth type keeps none, whatever the request carries.
    final_auth_type = update_data.get("auth_type", server.auth_type)
    if final_auth_type != BEARER_AUTH_TYPE:
        if update_data.pop("auth_token", None):
            raise HTTPException(status_code=422, detail=TOKEN_IS_A_BEARER_SERVERS)
        if server.auth_token:
            changes["auth_token"] = {"old": "***", "new": None}
            server.auth_token = None
    if "auth_token" in update_data:
        new_token = server_token.seal(encryption_service, server.id, server.tenant_id, update_data.pop("auth_token"))
        if new_token is not None or server.auth_token:
            changes["auth_token"] = {"old": "***", "new": "***"}
            server.auth_token = new_token

    # Declared prices: converted to US dollars at the tenant's rate
    # in effect (or refused with 422) before they are compared.
    if "tool_pricing" in update_data:
        update_data["tool_pricing"] = currency_rates.normalise_table(
            db, tenant_id, currency_rates.KIND_MCP_SERVER, update_data["tool_pricing"],
        )

    for field, value in update_data.items():
        if hasattr(server, field):
            old_value = getattr(server, field)
            if old_value != value:
                changes[field] = {"old": old_value, "new": value}
                setattr(server, field, value)

    if changes:
        server.updated_at = datetime.now(timezone.utc)
        db.flush()
        db.refresh(server)

        logger.info("Server updated successfully", context={
            "server_id": server_id,
            "tenant_id": server.tenant_id,
            "admin_id": admin_id,
            "admin_type": admin_type_value,
            "changes": list(changes.keys())
        })

        # Audit successful update
        admin_audit.record(
            request, db, admin, admin_type,
            action="mcp_server_update",
            resource_type=TenantResourceTypes.MCP_SERVERS.value,
            resource_id=server_id,
            tenant_id=server.tenant_id,
            before=before_state,
            after=server,
            details={"server_name": server.name, "changes": changes},
        )
    else:
        logger.debug("No changes for server update", context={
            "server_id": server_id
        })

    block_on(invalidate_proxy_cache(request, "mcp_server", tenant_id, server_id, "update"))
    if trust_change is not None:
        fact_source_trust.record_change(
            request, db, admin, admin_type, source_kind=fact_source_trust.SOURCE_MCP, source_id=server_id,
            before=trust_change[0], after=trust_change[1], tenant_id=tenant_id,
        )
        block_on(fact_source_trust.publish(request, tenant_id))
    return server, changes


def delete(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, server: MCPServer,
           audit: Any, logger: BrutorLogger) -> None:
    """Delete a server; 409 while an enabled virtual server references it."""
    admin_id = admin.id
    admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)
    server_id = server.id
    server_name = server.name
    server_url = server.mcp_url
    tenant_id = server.tenant_id
    had_icon = server.has_icon()

    # Check for linked virtual servers
    # Get all virtual servers in this tenant
    virtual_servers = db.query(VirtualServer).filter(
        VirtualServer.tenant_id == tenant_id,
        VirtualServer.enabled == True
    ).all()

    # Filter to find which ones reference this server
    affected_virtual_servers = []
    for vs in virtual_servers:
        if server_id in vs.get_referenced_servers():
            affected_virtual_servers.append(vs)

    # A rule naming the server (by its id or its name) would match nothing.
    named_rules.refuse_if_named(f"MCP server {server_name!r}", "delete",
                                named_rules.mcp_server(db, tenant_id, server_id, server_name, by_id=True))

    # Referenced by virtual servers - cannot delete
    if affected_virtual_servers:
        virtual_server_names = [vs.name for vs in affected_virtual_servers]

        # Prevent deletion
        raise in_use(
            f"Cannot delete server. It is referenced by {len(affected_virtual_servers)} virtual server(s): "
            f"{', '.join(virtual_server_names)}",
            virtual_servers=affected_virtual_servers,
        )

    # Tear down the live deployment BEFORE deleting the DB row: the
    # cascade removes the deployment rows, not the container / pod /
    # task they describe. The teardown belongs to the Enterprise
    # Edition's deployment feature and is a behaviour hook
    # (`composition/hooks.py`); a composition without it has no
    # deployments, and nothing is torn down.
    #
    # Best-effort: a teardown failure is logged but does not
    # block the DB delete — better an orphan container the
    # operator can `docker rm -f` than a phantom DB row the
    # admin UI can't act on.
    for teardown in HOOKS.all(MCP_SERVER_DEPLOYMENT_TEARDOWN):
        try:
            teardown(server=server, logger=logger)
        except Exception as exc:
            logger.warning("Container teardown failed during MCP server delete (non-fatal)", context={
                "server_id": server_id,
                "error": str(exc),
            })

    # Delete server (cascades to icon data + deployment rows)
    db.delete(server)
    db.flush()

    logger.info("Server deleted successfully", context={
        "server_id": server_id,
        "server_name": server_name,
        "tenant_id": tenant_id,
        "admin_id": admin_id,
        "admin_type": admin_type_value
    })

    # Successful deletion
    audit.log(
        action="mcp_server_delete",
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=TenantResourceTypes.MCP_SERVERS.value,
        resource_id=server_id,
        details={
            "server_name": server_name,
            "server_url": server_url,
            "had_icon": had_icon,
            "auth_type": server.auth_type if hasattr(server, 'auth_type') else None,
            "checked_virtual_servers": len(virtual_servers),
            "affected_virtual_servers": 0  # Successfully deleted, so none affected
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    block_on(invalidate_proxy_cache(request, "mcp_server", tenant_id, server_id, "delete"))
