# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A virtual server's create takes the console's "Enable virtual server"
switch, and only the fields it takes.

The create form shows the switch, and an update takes it: a create that
ignored it made every new virtual server enabled whatever the switch said.
So `enabled` is stored as given, and a virtual server created disabled is
one the gateway does not serve (it looks a virtual server up with
`enabled = true`), as the enabled-only listing shows. The owner of a new
virtual server is the administrator who creates it; the create takes no
`owner` (an update hands it on), and a create naming any field it does not
take is refused.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.virtual_servers import create_virtual_server_router
from app.core.logging_system import BrutorLogger
from app.database.models.mcp_server import MCPServer
from app.database.models.virtual_server import VirtualServer
from app.services.mcp.server.virtual_server_manager import VirtualServerManager
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/virtual-servers"


@pytest.fixture()
def h():
    log = BrutorLogger("test-virtual-server-create-fields")
    for url in throwaway_pg_database("virtual_server_create"):
        harness = build_admin_harness(
            [create_virtual_server_router(VirtualServerManager(logger=log), log)], database_url=url
        )
        harness.seed(lambda s: s.add(MCPServer(id="up-t1", tenant_id="t1", name="up", base_url="https://mcp.example")))
        yield harness
        harness.close()


def _body(name, **over):
    body = {"name": name, "description": "d", "capabilities": {"tools": [{"server_id": "up-t1", "capability_name": "read"}]}}
    body.update(over)
    return body


def _create(h, name, **over):
    r = h.client.post(BASE, json=_body(name, **over), headers=h.headers("t1"))
    assert r.status_code in (200, 201), r.text
    return r.json()["server"]["id"]


def _stored(h, vs_id):
    s = h.Factory()
    try:
        row = s.get(VirtualServer, vs_id)
        return {"enabled": row.enabled, "owner": row.owner}
    finally:
        s.close()


def _listed(h, **params):
    r = h.client.get(BASE, params=params, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.text


def test_a_virtual_server_created_disabled_is_stored_disabled_and_is_not_served(h):
    off = _create(h, "vs-off", enabled=False)
    on = _create(h, "vs-on", enabled=True)
    assert _stored(h, off)["enabled"] is False
    assert _stored(h, on)["enabled"] is True
    served = _listed(h, enabled_only="true")
    assert on in served and off not in served
    assert off in _listed(h)


def test_a_virtual_server_created_without_the_switch_is_enabled(h):
    assert _stored(h, _create(h, "vs-default"))["enabled"] is True


@pytest.mark.parametrize("field,value", [("owner", "someone-else"), ("id", "vs-mine")])
def test_a_field_the_create_does_not_take_is_refused(h, field, value):
    r = h.client.post(BASE, json=_body("vs-x", **{field: value}), headers=h.headers("t1"))
    assert r.status_code == 422, r.text
    assert field in r.text
