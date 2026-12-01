# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A shared MCP server (BRUTOR_SHARED_MCP_SERVERS) is granted to the group its
entry names, and to no other.

MCP servers are denied by default, so the seed's binding is what makes the
server usable. An entry naming a group the tenant does not have was bound to
the Default group instead: a server meant for one team was granted to
everyone. It is now refused, with an error that names the entry and the
group, and nothing of it is written.
"""

from __future__ import annotations

import pytest
from sqlalchemy import select

from app.core.logging_system import BrutorLogger
from app.database import seed_shared_mcp_servers as seed
from app.database.models.mcp_server import MCPServer
from app.database.models.resource_group import GroupType, ResourceGroup, resource_group_server_configs
from app.database.models.server_config import ServerConfig
from tests.admin_endpoint_harness import build_admin_harness

DEFAULT_GROUP = "group-default-t1"  # what build_admin_harness provisions


@pytest.fixture()
def h():
    harness = build_admin_harness([], logger_name="shared-mcp-seed-group")
    harness.seed(lambda s: s.add(ResourceGroup(
        id="group-eng-t1", tenant_id="t1", name="Engineering", hierarchy_level=0,
        is_active=True, is_system=False, group_type=GroupType.CUSTOM)))
    yield harness
    harness.close()


class _Log(BrutorLogger):
    def __init__(self):
        super().__init__("shared-mcp-seed-group")
        self.errors = []

    def error(self, message, *args, **kwargs):
        self.errors.append((message, kwargs.get("context") or {}))
        return super().error(message, *args, **kwargs)


def _seed(h, monkeypatch, specs, log):
    monkeypatch.setattr(seed, "_load_spec", lambda: specs)
    with h.Factory() as s:
        seed.seed_shared_mcp_servers(s, "t1", log)
        s.commit()


def _bindings(h, config_id):
    with h.Factory() as s:
        return {r[0] for r in s.execute(select(resource_group_server_configs.c.resource_group_id).where(
            resource_group_server_configs.c.server_config_id == config_id)).all()}


@pytest.mark.parametrize("named, group", [(None, DEFAULT_GROUP), ("Default", DEFAULT_GROUP),
                                          ("Engineering", "group-eng-t1")])
def test_the_server_is_granted_to_the_group_its_entry_names(h, monkeypatch, named, group):
    spec = {"slug": "map", "base_url": "http://127.0.0.1:9/mcp"}
    if named:
        spec["default_group"] = named
    _seed(h, monkeypatch, [spec], _Log())
    assert _bindings(h, "shared-mcp-cfg-map-t1") == {group}


def test_an_entry_naming_a_missing_group_is_refused_and_nothing_is_written(h, monkeypatch):
    log = _Log()
    _seed(h, monkeypatch, [
        {"slug": "lost", "base_url": "http://127.0.0.1:9/mcp", "default_group": "Research"},
        {"slug": "map", "base_url": "http://127.0.0.1:9/mcp"},
    ], log)
    with h.Factory() as s:
        assert s.get(MCPServer, "shared-mcp-lost-t1") is None
        assert s.get(ServerConfig, "shared-mcp-cfg-lost-t1") is None
    assert _bindings(h, "shared-mcp-cfg-map-t1") == {DEFAULT_GROUP}, "the other entries are seeded"
    [(message, context)] = log.errors
    assert "Research" in message and context.get("slug") == "lost"
