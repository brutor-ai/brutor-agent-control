# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The MCP Registry's own tables in the platform database.

The Enterprise packages give the MCP Registry the platform database, where it
keeps its own tables (``mcp-registry/migrations/``), created by the registry
at its start, outside Alembic. On a first start it can create them before the
Control Plane creates the schema, so a database holding these tables and no
other is still a new one to ``init_database()``. Enterprise's tests hold this
set equal to the registry's migrations.

Every one of them carries `tenant_id`: a tenant's id, or the empty string for
the installation's own part. The Control Plane touches them in two places: the
deletion of a tenant (`purge_tenant`) and the re-encryption of the
connections' tokens (`app/services/keyring/columns.py`). Both ask `present`
first: the tables are there only where a registry runs, and have the column
once that registry has started in a release that has it.
"""

from sqlalchemy import text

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

#: Deleting these deletes the rest: a server's rows go with it. The
#: connections first: a sync still running can then add no server that would
#: be left behind (a server names its connection), and what it added before is
#: seen by the next statement.
_OWNED_BY_A_TENANT = (
    "mcp_registry_connections",
    "mcp_registry_servers",
    "mcp_registry_namespace_verifications",
)


def present(connection) -> bool:
    """Whether a registry with tenants keeps its tables in this database."""
    if connection.dialect.name != "postgresql":
        return False
    return bool(connection.execute(text(
        "SELECT count(*) = 1 FROM pg_attribute WHERE attrelid = to_regclass('mcp_registry_connections') "
        "AND attname = 'tenant_id' AND NOT attisdropped"
    )).scalar())


def purge_tenant(connection, tenant_id: str) -> int:
    """Delete everything `tenant_id` keeps in the registry, in the caller's
    transaction; how many connections, servers and namespaces it was."""
    if not tenant_id:
        raise ValueError("the installation's part is no tenant's")
    if not present(connection):
        return 0
    return sum(
        connection.execute(text(f"DELETE FROM {table} WHERE tenant_id = :tenant"), {"tenant": tenant_id}).rowcount
        for table in _OWNED_BY_A_TENANT
    )
