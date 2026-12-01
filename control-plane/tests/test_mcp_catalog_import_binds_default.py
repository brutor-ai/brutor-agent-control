# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Importing an MCP catalog entry grants the server to the tenant's Default
group, and to no other.

MCP servers are denied by default: a server config bound to no group reaches
no one, so the import's own binding is what makes the imported server
usable. The import picked "a system group" (`is_system` and `.first()`, no
name, no order), and every tenant has two: Default and Unbound (the platform
service key's billing group, of which no person is a member). Whichever the
database returned first got the server.
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from sqlalchemy import inspect, select

from app.api.v1.endpoints.admin.mcp_catalog import create_mcp_catalog_router
from app.core.logging_system import BrutorLogger
from app.database.models.mcp_catalog_entry import MCPCatalogEntry
from app.database.models.resource_group import GroupType, ResourceGroup, resource_group_server_configs
from app.database.models.server_config import ServerConfig
from tests.admin_endpoint_harness import build_admin_harness

DEFAULT_GROUP = "group-default-t1"  # what build_admin_harness provisions
UNBOUND_GROUP = "group-unbound-t1"


@pytest.fixture()
def h():
    harness = build_admin_harness(
        [create_mcp_catalog_router(logger=BrutorLogger("catalog-import-default"))],
        logger_name="catalog-import-default",
    )

    def seed(s):
        # Unbound is stored before Default, so an unordered "first system
        # group" is Unbound.
        default = s.get(ResourceGroup, DEFAULT_GROUP)
        values = {a.key: getattr(default, a.key) for a in inspect(ResourceGroup).column_attrs}
        s.delete(default)
        s.flush()
        s.add(ResourceGroup(id=UNBOUND_GROUP, tenant_id="t1", name="Unbound", hierarchy_level=0,
                            is_active=True, is_system=True, group_type=GroupType.CUSTOM))
        s.flush()
        s.add(ResourceGroup(**values))
        s.add(MCPCatalogEntry(
            id="cat-remote", tenant_id="t1", slug="remote_mcp", name="Remote MCP",
            runtime="remote", auth_pattern="none", enabled=True, source="system",
            remote_config={"fixedURL": "https://mcp.example.invalid"},
        ))

    harness.seed(seed)
    yield harness
    harness.close()


def test_the_import_grants_the_server_to_the_default_group_only(h, monkeypatch):
    # The post-import capability probe is not the question (and reaches
    # no network here).
    from app.services.mcp.server.mcp_server_manager import MCPServerManager

    monkeypatch.setattr(MCPServerManager, "discover_capabilities", AsyncMock(return_value=False))
    r = h.client.post(
        "/v1/admin/mcp-catalog/cat-remote/import",
        headers=h.headers("t1"),
        json={"deploy_container": False, "enabled": True},
    )
    assert r.status_code in (200, 201), r.text
    s = h.Factory()
    try:
        config = s.execute(select(ServerConfig)).scalars().one()
        bound = {
            row[0]
            for row in s.execute(
                select(resource_group_server_configs.c.resource_group_id).where(
                    resource_group_server_configs.c.server_config_id == config.id
                )
            ).all()
        }
    finally:
        s.close()
    assert bound == {DEFAULT_GROUP}
