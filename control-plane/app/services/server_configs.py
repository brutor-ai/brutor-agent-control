# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The writes of a server configuration (`server_configs`: how an MCP server,
or a virtual server, is reached through the gateway and shown in the
portal, with the OAuth app client it signs users in with): create, update,
delete.

One write path for every way a change arrives: the admin API
(`/v1/admin/server-configs`) and configuration as code (an `MCPServer`
document's `serverConfigs`, `/v1/admin/config/apply`) both call these, so
the checks (`ServerConfigManager`), the audit record and the proxy-cache
invalidation are the same. A function flushes and audits; the caller owns
the transaction. A refusal of the manager's is a `ValueError` (the caller's
error: 400 on the admin API).
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.api.v1.models.admin.server_config import ServerConfigCreate, ServerConfigUpdate
from app.constants.tenant import TenantResourceTypes
from app.core.logging_system import BrutorLogger
from app.core.sync_bridge import block_on
from app.middleware.trusted_proxies import client_ip
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services.portal.server_config_manager import ServerConfigManager


def _manager(logger: BrutorLogger) -> ServerConfigManager:
    return ServerConfigManager(logger=logger)


def _audit(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, audit: Any, action: str,
           resource_id: Optional[str], details: Dict[str, Any]) -> None:
    audit.log(
        action=action,
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=TenantResourceTypes.SERVER_CONFIGS,
        resource_id=resource_id,
        details=details,
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db,
    )


def create(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, config: ServerConfigCreate,
           audit: Any, logger: BrutorLogger) -> Dict[str, Any]:
    """Create a server configuration; answers it as the admin API does."""
    created = block_on(_manager(logger).create_config(config=config, db=db, tenant_id=tenant_id))
    config_id = created.get('id') if isinstance(created, dict) else created.id
    _audit(request, db, admin, admin_type, tenant_id, audit, "server_config_create", config_id, {
        "mcp_server_id": config.mcp_server_id,
        "oauth_client_id": config.oauth_client_id,
        "enabled": config.enabled,
        "groups_count": len(config.group_ids) if config.group_ids else 0,
    })
    block_on(invalidate_proxy_cache(request, "server_config", tenant_id, config_id, "create"))
    return created


def update(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, existing: Any, config_id: str,
           updates: ServerConfigUpdate, audit: Any, logger: BrutorLogger) -> Dict[str, Any]:
    """Set the fields `updates` carries on the configuration `existing` (as
    the manager answers it); answers it as the admin API does."""
    def value(field: str) -> Any:
        return existing.get(field) if isinstance(existing, dict) else getattr(existing, field, None)

    original = {field: value(field) for field in ServerConfigUpdate.model_fields if field != "group_ids"}
    updated = block_on(_manager(logger).update_config(config_id=config_id, updates=updates, db=db,
                                                       tenant_id=tenant_id))
    update_dict = updates.model_dump(exclude_unset=True)
    changes = {field: {"from": original[field], "to": new} for field, new in update_dict.items()
               if field in original and original[field] != new}
    _audit(request, db, admin, admin_type, tenant_id, audit, "server_config_update", config_id, {
        "updated_fields": list(update_dict.keys()),
        "changes": changes,
    })
    block_on(invalidate_proxy_cache(request, "server_config", tenant_id, config_id, "update"))
    return updated


def delete(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, existing: Any, config_id: str,
           audit: Any, logger: BrutorLogger) -> bool:
    """Delete the configuration `existing`; False when it no longer exists."""
    def value(field: str) -> Any:
        return existing.get(field) if isinstance(existing, dict) else getattr(existing, field, None)

    if not block_on(_manager(logger).delete_config(config_id=config_id, db=db, tenant_id=tenant_id)):
        return False
    _audit(request, db, admin, admin_type, tenant_id, audit, "server_config_delete", config_id, {
        "mcp_server_id": value("mcp_server_id"),
        "oauth_client_id": value("oauth_client_id"),
    })
    block_on(invalidate_proxy_cache(request, "server_config", tenant_id, config_id, "delete"))
    return True
