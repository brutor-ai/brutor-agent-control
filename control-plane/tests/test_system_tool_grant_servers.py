# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The tools of the built-in system MCP servers are granted like any MCP tool:
an agent calls one only under an `mcp_tool` grant that names the tenant's
system server and the tool (`<server id>/<tool>`). The server ids are the
seeded ones (`system_server_id`), and the run-policy checks read a grant on a
`system:` action against the same server (`system_tool_servers`).
"""

from __future__ import annotations

import inspect

from app.constants.system_server import (
    AgentSkillServer,
    SearchServer,
    system_server_id,
    system_tool_servers,
)


def _seeded_tools(server_cls):
    tools = server_cls.VERB_TOOLS if server_cls is AgentSkillServer else server_cls.TOOLS
    return [t["name"] for t in tools]


def test_each_system_tool_is_offered_by_the_tenants_own_system_server():
    got = system_tool_servers("t-1")
    want = {n: f"{AgentSkillServer.SERVER_ID}-t-1" for n in _seeded_tools(AgentSkillServer)} | {
        n: f"{SearchServer.SERVER_ID}-t-1" for n in _seeded_tools(SearchServer)
    }
    assert got == want
    assert all("/" not in sid for sid in got.values()), "a server id must not hold the separator"


def test_the_seeding_uses_the_same_server_id():
    from app.database import seed_system_servers as seed

    src = inspect.getsource(seed)
    assert "system_server_id(AgentSkillServer, tenant_id)" in src
    assert "system_server_id(SearchServer, tenant_id)" in src
    assert system_server_id(SearchServer, "t") == f"{SearchServer.SERVER_ID}-t"


def test_the_run_policy_checks_list_the_same_system_tools():
    from app.services.run_policy_checks import SYSTEM_TOOLS

    assert set(SYSTEM_TOOLS) <= set(system_tool_servers("t")), "a system: action without its server"
