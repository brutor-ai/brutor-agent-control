# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Virtual Server Manager
Service for managing virtual MCP servers that aggregate capabilities
"""

import copy
from typing import Optional, List, Dict, Any
from sqlalchemy.orm import Session

from app.database.models.virtual_server import VirtualServer
from app.database.models.mcp_server import MCPServer
from app.core.logging_system import BrutorLogger
from app.services.mcp.server.vmcp_normalizer import normalize_capabilities


def _name_taken(name: str):
    from app.core.refusal import Refusal

    return Refusal(409, "name_taken", f"A virtual server named {name!r} already exists in this tenant", name=name)


def refuse_taken_name(db: Session, tenant_id: str, name: str, *, excluding: Optional[str] = None) -> None:
    """409 `name_taken` when another virtual server of the tenant has the
    name: groups and configuration documents name a virtual server
    (`virtualServerRef`), so the name is unique in the tenant (the database's
    `uq_virtual_servers_tenant_name` holds it under a race)."""
    q = db.query(VirtualServer.id).filter(VirtualServer.tenant_id == tenant_id, VirtualServer.name == name)
    if excluding is not None:
        q = q.filter(VirtualServer.id != excluding)
    if q.first() is not None:
        raise _name_taken(name)


def _flush_unique(db: Session, name: str, stage: Any) -> None:
    """Flush; a name another session took meanwhile (the unique index) is the
    same 409 as `refuse_taken_name`. No savepoint: the refusal ends the
    request, whose transaction is rolled back with what it staged (a
    savepoint opened before the request's first write would, on SQLite, be
    its outermost transaction, and releasing it would commit)."""
    from sqlalchemy.exc import IntegrityError

    stage()
    try:
        db.flush()
    except IntegrityError as e:
        if "uq_virtual_servers_tenant_name" not in str(e.orig) and "virtual_servers.tenant_id" not in str(e.orig):
            raise
        raise _name_taken(name) from e


class VirtualServerManager:
    """
    Virtual Server Management Service

    Handles CRUD operations for virtual servers that aggregate
    capabilities from multiple real MCP servers.
    """

    def __init__(self, logger: Optional[BrutorLogger] = None):
        self.logger = logger or BrutorLogger("virtual-server-manager")

    # =========================================================================
    # CRUD Operations
    # =========================================================================

    def get_virtual_server(
            self,
            server_id: str,
            db: Session,
            tenant_id: Optional[str] = None
    ) -> Optional[VirtualServer]:
        """Get virtual server by ID with optional tenant filter"""
        query = db.query(VirtualServer).filter_by(id=server_id)

        if tenant_id:
            query = query.filter_by(tenant_id=tenant_id)

        return query.first()

    def list_virtual_servers(
            self,
            owner: Optional[str] = None,
            enabled_only: bool = False,
            tenant_id: Optional[str] = None,
            db: Session = None
    ) -> List[VirtualServer]:
        """
        List virtual servers

        Args:
            owner: Filter by owner ID (admin user)
            enabled_only: Only return enabled servers
            tenant_id: Filter by tenant ID (required for multi-tenant)
            db: Database session

        Returns:
            List of virtual servers
        """
        query = db.query(VirtualServer)

        if tenant_id:
            query = query.filter_by(tenant_id=tenant_id)

        if owner:
            query = query.filter_by(owner=owner)

        if enabled_only:
            query = query.filter_by(enabled=True)

        return query.order_by(VirtualServer.name).all()

    def create_virtual_server(
            self,
            server_id: str,
            name: str,
            owner: str,
            tenant_id: str,
            description: Optional[str] = None,
            capabilities: Optional[Dict[str, Any]] = None,
            enabled: bool = True,
            db: Session = None
    ) -> VirtualServer:
        """
        Create new virtual server

        Args:
            server_id: Unique server ID
            name: Server name
            owner: Owner admin user ID
            tenant_id: Tenant ID (required for multi-tenant isolation)
            description: Optional description
            capabilities: Initial capabilities
            enabled: Whether server is enabled
            db: Database session

        Returns:
            Created virtual server
        """
        refuse_taken_name(db, tenant_id, name)
        # The stored shape is always the normalizer's (vmcp_normalizer.py):
        # snapshots, exposed names, the per-kind routing maps, collisions
        # refused (VMCPNormalizationError, a 400 at the API).
        normalized = normalize_capabilities(
            db=db, tenant_id=tenant_id,
            capabilities_input=capabilities or {},
        )

        server = VirtualServer(
            id=server_id,
            name=name,
            owner=owner,
            tenant_id=tenant_id,
            description=description,
            capabilities=normalized,
            enabled=enabled
        )

        _flush_unique(db, name, lambda: db.add(server))
        db.refresh(server)

        self.logger.info("Virtual server created", context={
            "server_id": server_id,
            "name": name,
            "owner": owner,
            "tenant_id": tenant_id
        })

        return server

    def update_virtual_server(
            self,
            server_id: str,
            updates: Dict[str, Any],
            db: Session,
            tenant_id: Optional[str] = None
    ) -> Optional[VirtualServer]:
        """
        Update virtual server

        Args:
            server_id: Server ID
            updates: Fields to update
            db: Database session
            tenant_id: Tenant ID for access control

        Returns:
            Updated server or None if not found
        """
        server = self.get_virtual_server(server_id, db, tenant_id=tenant_id)
        if not server:
            return None

        # Update allowed fields
        if "name" in updates and updates["name"] != server.name:
            refuse_taken_name(db, server.tenant_id, updates["name"], excluding=server.id)
            server.name = updates["name"]
        if "description" in updates:
            server.description = updates["description"]
        if "enabled" in updates:
            server.enabled = updates["enabled"]
        if "capabilities" in updates:
            # Re-normalized on every update: the routing maps follow the
            # operator's intent (see create_virtual_server).
            server.capabilities = normalize_capabilities(
                db=db,
                tenant_id=server.tenant_id,
                capabilities_input=updates["capabilities"] or {},
            )
        if "owner" in updates:
            server.owner = updates["owner"]

        _flush_unique(db, server.name, lambda: None)
        db.refresh(server)

        self.logger.info("Virtual server updated", context={
            "server_id": server_id,
            "updated_fields": list(updates.keys())
        })

        return server

    def delete_virtual_server(
            self,
            server_id: str,
            db: Session,
            tenant_id: Optional[str] = None
    ) -> bool:
        """
        Delete virtual server

        Args:
            server_id: Server ID
            db: Database session
            tenant_id: Tenant ID for access control

        Returns:
            True if deleted, False if not found
        """
        server = self.get_virtual_server(server_id, db, tenant_id=tenant_id)
        if not server:
            return False

        db.delete(server)
        db.flush()

        self.logger.info("Virtual server deleted", context={
            "server_id": server_id,
            "tenant_id": tenant_id
        })

        return True

    # =========================================================================
    # Capability Management
    # =========================================================================

    def _renormalize(self, virtual_server: VirtualServer, db: Session) -> None:
        """Keep the mappings the core reads in step with an edited capability
        list. `capabilities` is plain JSON, so the ORM only sees an assignment;
        the callers edit a copy, which leaves the committed value intact for
        the comparison at flush."""
        virtual_server.capabilities = normalize_capabilities(
            db=db,
            tenant_id=virtual_server.tenant_id,
            capabilities_input=virtual_server.capabilities or {},
        )

    def add_tool_capability(
            self,
            virtual_server_id: str,
            source_server_id: str,
            tool_name: str,
            db: Session,
            tenant_id: Optional[str] = None
    ) -> bool:
        """
        Add tool capability from an MCP server

        Args:
            virtual_server_id: Virtual server ID
            source_server_id: Source MCP server ID
            tool_name: Name of the tool
            db: Database session
            tenant_id: Tenant ID for access control

        Returns:
            True if added successfully
        """
        virtual_server = self.get_virtual_server(virtual_server_id, db, tenant_id=tenant_id)
        if not virtual_server:
            return False

        # Verify source server exists (with tenant check)
        query = db.query(MCPServer).filter_by(id=source_server_id)
        if tenant_id:
            query = query.filter_by(tenant_id=tenant_id)
        source_server = query.first()

        if not source_server:
            self.logger.warning("Source server not found", context={
                "source_server_id": source_server_id,
                "tenant_id": tenant_id
            })
            return False

        virtual_server.capabilities = copy.deepcopy(virtual_server.capabilities or {})
        virtual_server.add_tool(source_server_id, tool_name)
        self._renormalize(virtual_server, db)
        db.flush()

        self.logger.info("Tool capability added to virtual server", context={
            "virtual_server_id": virtual_server_id,
            "source_server_id": source_server_id,
            "tool_name": tool_name,
            "tenant_id": tenant_id
        })

        return True

    def add_resource_capability(
            self,
            virtual_server_id: str,
            source_server_id: str,
            resource_name: str,
            db: Session,
            tenant_id: Optional[str] = None
    ) -> bool:
        """Add resource capability from an MCP server"""
        virtual_server = self.get_virtual_server(virtual_server_id, db, tenant_id=tenant_id)
        if not virtual_server:
            return False

        query = db.query(MCPServer).filter_by(id=source_server_id)
        if tenant_id:
            query = query.filter_by(tenant_id=tenant_id)
        source_server = query.first()
        if not source_server:
            return False

        virtual_server.capabilities = copy.deepcopy(virtual_server.capabilities or {})
        virtual_server.add_resource(source_server_id, resource_name)
        self._renormalize(virtual_server, db)
        db.flush()

        self.logger.info("Resource capability added to virtual server", context={
            "virtual_server_id": virtual_server_id,
            "source_server_id": source_server_id,
            "resource_name": resource_name,
            "tenant_id": tenant_id
        })

        return True

    def add_prompt_capability(
            self,
            virtual_server_id: str,
            source_server_id: str,
            prompt_name: str,
            db: Session,
            tenant_id: Optional[str] = None
    ) -> bool:
        """Add prompt capability from an MCP server"""
        virtual_server = self.get_virtual_server(virtual_server_id, db, tenant_id=tenant_id)
        if not virtual_server:
            return False

        query = db.query(MCPServer).filter_by(id=source_server_id)
        if tenant_id:
            query = query.filter_by(tenant_id=tenant_id)
        source_server = query.first()
        if not source_server:
            return False

        virtual_server.capabilities = copy.deepcopy(virtual_server.capabilities or {})
        virtual_server.add_prompt(source_server_id, prompt_name)
        self._renormalize(virtual_server, db)
        db.flush()

        self.logger.info("Prompt capability added to virtual server", context={
            "virtual_server_id": virtual_server_id,
            "source_server_id": source_server_id,
            "prompt_name": prompt_name,
            "tenant_id": tenant_id
        })

        return True

    def remove_server_capabilities(
            self,
            virtual_server_id: str,
            source_server_id: str,
            db: Session,
            tenant_id: Optional[str] = None
    ) -> int:
        """
        Remove all capabilities from a specific source server

        Args:
            virtual_server_id: Virtual server ID
            source_server_id: Source server to remove
            db: Database session
            tenant_id: Tenant ID for access control

        Returns:
            Number of capabilities removed
        """
        virtual_server = self.get_virtual_server(virtual_server_id, db, tenant_id=tenant_id)
        if not virtual_server:
            return 0

        removed_count = virtual_server.remove_server_references(source_server_id)
        db.flush()

        self.logger.info("Server capabilities removed from virtual server", context={
            "virtual_server_id": virtual_server_id,
            "source_server_id": source_server_id,
            "removed_count": removed_count
        })

        return removed_count

    # =========================================================================
    # Query Methods
    # =========================================================================

    def get_referenced_servers(
            self,
            virtual_server_id: str,
            db: Session,
            tenant_id: Optional[str] = None
    ) -> List[str]:
        """
        Get list of MCP servers referenced by virtual server

        Args:
            virtual_server_id: Virtual server ID
            db: Database session
            tenant_id: Tenant ID for access control

        Returns:
            List of MCP server IDs
        """
        virtual_server = self.get_virtual_server(virtual_server_id, db, tenant_id=tenant_id)
        if not virtual_server:
            return []

        return virtual_server.get_referenced_servers()

    def get_capability_counts(
            self,
            virtual_server_id: str,
            db: Session,
            tenant_id: Optional[str] = None
    ) -> Dict[str, int]:
        """
        Get counts of each capability type

        Args:
            virtual_server_id: Virtual server ID
            db: Database session
            tenant_id: Tenant ID for access control

        Returns:
            Dictionary with counts
        """
        virtual_server = self.get_virtual_server(virtual_server_id, db, tenant_id=tenant_id)
        if not virtual_server or not virtual_server.capabilities:
            return {
                "tools": 0,
                "resources": 0,
                "prompts": 0
            }

        return {
            "tools": len(virtual_server.capabilities.get("tools", [])),
            "resources": len(virtual_server.capabilities.get("resources", [])),
            "prompts": len(virtual_server.capabilities.get("prompts", []))
        }

    # =========================================================================
    # Authorization Helpers
    # =========================================================================

    # =========================================================================
    # Statistics
    # =========================================================================

    def get_statistics(self, db: Session, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """Get virtual server statistics with optional tenant filter"""
        query = db.query(VirtualServer)
        if tenant_id:
            query = query.filter_by(tenant_id=tenant_id)
        total = query.count()

        enabled_query = db.query(VirtualServer).filter_by(enabled=True)
        if tenant_id:
            enabled_query = enabled_query.filter_by(tenant_id=tenant_id)
        enabled = enabled_query.count()

        # Count by owner
        owner_query = db.query(VirtualServer.owner).distinct()
        if tenant_id:
            owner_query = owner_query.filter(VirtualServer.tenant_id == tenant_id)
        owners = owner_query.all()
        unique_owners = len(owners)

        return {
            "total_virtual_servers": total,
            "enabled_virtual_servers": enabled,
            "unique_owners": unique_owners
        }

    # =========================================================================
    # Response Building
    # =========================================================================

    def to_response(
            self,
            server: VirtualServer,
            include_capabilities: bool = True
    ) -> Dict[str, Any]:
        """
        Convert virtual server to API response format

        Args:
            server: Virtual server instance
            include_capabilities: Include full capability details

        Returns:
            Dictionary for API response
        """
        response = server.to_dict()

        if not include_capabilities:
            # Just include counts
            response["capabilities_summary"] = {
                "tools_count": len(server.capabilities.get("tools", [])),
                "resources_count": len(server.capabilities.get("resources", [])),
                "prompts_count": len(server.capabilities.get("prompts", []))
            }
            response.pop("capabilities", None)

        return response
