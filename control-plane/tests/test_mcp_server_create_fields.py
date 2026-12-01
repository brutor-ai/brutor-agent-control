# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An MCP server's create names only the fields it takes.

The Control Plane gives every server its id (`mcp-<ULID>`): an id in the
body was dropped, so the deployment tabs' "Server ID" field named a server
that never existed under that id. There is no per-server health check
switch either: a server's health is checked when an administrator asks
(`POST .../{server_id}/health`, `POST .../health/bulk`), and the form's
"Enable health check" box changed nothing. A create naming any field it
does not take is refused, as an update is.
"""

import pytest

from app.api.v1.endpoints.admin.mcp_servers import create_mcp_server_router
from app.core.logging_system import BrutorLogger
from app.services.mcp.server.mcp_server_manager import MCPServerManager
from tests.admin_endpoint_harness import build_admin_harness

URL = "/v1/admin/mcp-servers?discover_capabilities=false"


@pytest.fixture()
def h():
    log = BrutorLogger("test-mcp-server-create-fields")
    harness = build_admin_harness(
        [create_mcp_server_router(MCPServerManager(log), log)],
        logger_name="test-mcp-server-create-fields",
    )
    yield harness
    harness.close()


def _body(**over):
    body = {"name": "sales-tools", "base_url": "http://tools.internal:3000", "mcp_endpoint_path": "/mcp", "auth_type": "none"}
    body.update(over)
    return body


@pytest.mark.parametrize("field,value", [("id", "mcp-sales-tools"), ("enable_health_check", True)])
def test_a_field_the_create_does_not_take_is_refused(h, field, value):
    r = h.client.post(URL, json=_body(**{field: value}), headers=h.headers("t1"))
    assert r.status_code == 422, r.text
    assert field in r.text
    assert h.client.get("/v1/admin/mcp-servers", headers=h.headers("t1")).json()["servers"] == {}


def test_the_control_plane_names_the_server(h):
    r = h.client.post(URL, json=_body(), headers=h.headers("t1"))
    assert r.status_code in (200, 201), r.text
    created = r.json().get("server", r.json())
    assert created["id"].startswith("mcp-") and created["id"] != "mcp-sales-tools"
