# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The MCP Registry's own tables in the platform database.

The Enterprise packages give the MCP Registry the platform database, where it
keeps its own tables (``mcp-registry/migrations/``), created by the registry
at its start, outside Alembic. On a first start it can create them before the
Control Plane creates the schema, so a database holding these tables and no
other is still a new one to ``init_database()``. Enterprise's tests hold this
set equal to the registry's migrations.
"""

MCP_REGISTRY_TABLES = frozenset(
    {
        "mcp_registry_connections",
        "mcp_registry_namespace_verifications",
        "mcp_registry_packages",
        "mcp_registry_remotes",
        "mcp_registry_server_versions",
        "mcp_registry_servers",
    }
)
