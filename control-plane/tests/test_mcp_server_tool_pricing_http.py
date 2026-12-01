# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An MCP server's declared prices through the admin API.

* Create and PATCH take `tool_pricing`, store its normalised form and answer
  it; a table the rules refuse is a 422 `tool_pricing_invalid` naming the
  `field` and the `problem`, and nothing is stored. Explicit null on PATCH
  removes the table; a PATCH that does not name it keeps it.
* The change is in the server's update audit entry as `{old, new}`.
* Prices for tools, prompts and resource patterns discovery has not found
  are kept and reported (`tool_pricing_unknown_*`), on every read and on a
  capability refresh, which never touches the table.
* `POST /{id}/tool-pricing/resolve` prices one call by the gateway's rules,
  by the stored table or one sent to try, and needs only the read permission.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.api.v1.endpoints.admin.mcp_servers import create_mcp_server_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.mcp_server import MCPServer
from app.services.mcp.server.mcp_server_manager import MCPServerManager
from tests.admin_endpoint_harness import build_admin_harness

BASE = "/v1/admin/mcp-servers"
CREATE = f"{BASE}?discover_capabilities=false"

TABLE = {
    "source": "  Vendor order form FC-2026-114  ",
    "tools": {"screen_entity": {"per_call": 0.40}, "batch_screen": {"per_call": 2.5, "charge_on": "success"}},
    "resources": {"uris": [{"pattern": "bureau://reports/{report_id}", "per_read": 0.05}], "default_per_read": 0.001},
    "currency": "USD",
}
STORED = {
    "currency": "USD",
    "tools": {"batch_screen": {"per_call": 2.5, "charge_on": "success"}, "screen_entity": {"per_call": 0.4}},
    "resources": {"default_per_read": 0.001, "uris": [{"pattern": "bureau://reports/{report_id}", "per_read": 0.05}]},
    "source": "Vendor order form FC-2026-114",
}
CAPABILITIES = {
    "tools": [{"name": "screen_entity", "inputSchema": {"type": "object"}}],
    "resources": [],
    "resource_templates": [{"uriTemplate": "bureau://reports/{id}", "name": "Report"}],
    "prompts": [],
}


@pytest.fixture()
def h():
    log = BrutorLogger("test-mcp-server-tool-pricing")
    harness = build_admin_harness(
        [create_mcp_server_router(MCPServerManager(log), log)],
        logger_name="test-mcp-server-tool-pricing",
    )
    yield harness
    harness.close()


def _create(h, **over):
    body = {"name": "bureau", "base_url": "http://bureau.internal:3000", "mcp_endpoint_path": "/mcp", "auth_type": "none"}
    body.update(over)
    return h.client.post(CREATE, json=body, headers=h.headers("t1"))


def _row(h, server_id):
    s = h.Factory()
    try:
        return s.get(MCPServer, server_id).tool_pricing
    finally:
        s.close()


def _set_capabilities(h, server_id, caps):
    def seed(s):
        s.get(MCPServer, server_id).capabilities = caps
    h.seed(seed)


def test_create_stores_and_answers_the_normalised_table(h):
    r = _create(h, tool_pricing=TABLE)
    assert r.status_code == 201, r.text
    server = r.json()["server"]
    assert server["tool_pricing"] == STORED
    assert list(server["tool_pricing"]) == ["currency", "tools", "resources", "source"]
    assert _row(h, server["id"]) == STORED
    # No capabilities discovered yet: every named item is unknown.
    assert server["tool_pricing_unknown_tools"] == ["batch_screen", "screen_entity"]
    assert server["tool_pricing_unmatched_patterns"] == ["bureau://reports/{report_id}"]
    assert server["tool_pricing_unknown_prompts"] == []


def test_a_table_that_prices_nothing_is_stored_as_null(h):
    r = _create(h, tool_pricing={"currency": "USD", "source": "list price"})
    assert r.status_code == 201, r.text
    assert r.json()["server"]["tool_pricing"] is None


@pytest.mark.parametrize("table,field,problem", [
    ([], "", "not_an_object"),
    ({"currency": "EUR", "default_per_call": 0.1}, "currency", "currency_rate_missing"),
    ({"currency": "USD", "default_per_call": "0.40"}, "default_per_call", "not_a_number"),
    ({"currency": "USD", "tools": {"screen_entity": {"per_call": 0.1234567}}}, "tools.screen_entity.per_call", "too_precise"),
    ({"currency": "USD", "resources": {"uris": [{"pattern": "bureau://r{?id}", "per_read": 1}]}},
     "resources.uris[0].pattern", "pattern_invalid"),
    ({"currency": "USD", "tools": {"a": {"charge_on": "success"}}, "default_per_call": 0.1},
     "tools.a.charge_on", "charge_on_without_price"),
])
def test_a_refused_table_is_a_coded_422_and_nothing_is_stored(h, table, field, problem):
    r = _create(h, tool_pricing=table)
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "tool_pricing_invalid"
    assert (detail["field"], detail["problem"]) == (field, problem)
    assert detail["message"]
    assert h.client.get(BASE, headers=h.headers("t1")).json()["servers"] == {}


def test_nan_in_the_body_is_refused_as_not_a_number(h):
    body = (
        '{"name": "bureau", "base_url": "http://bureau.internal:3000", "mcp_endpoint_path": "/mcp", '
        '"auth_type": "none", "tool_pricing": {"currency": "USD", "default_per_call": NaN}}'
    )
    r = h.client.post(CREATE, content=body, headers={**h.headers("t1"), "Content-Type": "application/json"})
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    if isinstance(detail, dict):
        assert (detail["field"], detail["problem"]) == ("default_per_call", "not_a_number")
    # A parser that refuses NaN refuses the body: either way nothing is stored.
    assert h.client.get(BASE, headers=h.headers("t1")).json()["servers"] == {}


def test_patch_replaces_removes_and_keeps_and_is_audited(h):
    server_id = _create(h, tool_pricing=TABLE).json()["server"]["id"]

    r = h.client.patch(f"{BASE}/{server_id}", json={"tool_pricing": {"currency": "USD", "default_per_call": 0.1}},
                       headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert r.json()["server"]["tool_pricing"] == {"currency": "USD", "default_per_call": 0.1}

    s = h.Factory()
    try:
        audit = (
            s.query(TenantAdminAuditLog)
            .filter(TenantAdminAuditLog.action == "mcp_server_update", TenantAdminAuditLog.resource_id == server_id)
            .one()
        )
        assert audit.details["changes"]["tool_pricing"] == {
            "before": STORED, "after": {"currency": "USD", "default_per_call": 0.1},
        }
    finally:
        s.close()

    # A PATCH that does not name the table keeps it.
    r = h.client.patch(f"{BASE}/{server_id}", json={"description": "Credit bureau"}, headers=h.headers("t1"))
    assert r.json()["server"]["tool_pricing"] == {"currency": "USD", "default_per_call": 0.1}

    # A refused PATCH changes nothing.
    r = h.client.patch(f"{BASE}/{server_id}", json={"tool_pricing": {"currency": "USD", "default_per_call": -1}},
                       headers=h.headers("t1"))
    assert r.status_code == 422 and r.json()["detail"]["problem"] == "out_of_range"
    assert _row(h, server_id) == {"currency": "USD", "default_per_call": 0.1}

    # Explicit null removes it.
    r = h.client.patch(f"{BASE}/{server_id}", json={"tool_pricing": None}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert r.json()["server"]["tool_pricing"] is None
    assert _row(h, server_id) is None


def test_the_unknown_lists_follow_discovery(h):
    server_id = _create(h, tool_pricing=TABLE).json()["server"]["id"]
    _set_capabilities(h, server_id, CAPABILITIES)
    server = h.client.get(f"{BASE}/{server_id}", headers=h.headers("t1")).json()["server"]
    assert server["tool_pricing_unknown_tools"] == ["batch_screen"]
    # A pattern of the same shape as a discovered template is matched.
    assert server["tool_pricing_unmatched_patterns"] == []
    listed = h.client.get(BASE, headers=h.headers("t1")).json()["servers"][server_id]
    assert listed["tool_pricing"] == STORED
    assert listed["tool_pricing_unknown_tools"] == ["batch_screen"]


def test_a_refresh_keeps_the_table_and_reports_what_it_names(h, monkeypatch):
    server_id = _create(h, tool_pricing=TABLE).json()["server"]["id"]

    async def discover(self, server, db, access_token=None, out_poison_findings=None,
                       out_diff_summary=None, metadata_review=None, reviewer=None, out_review=None):
        server.capabilities = CAPABILITIES
        db.flush()
        return True

    monkeypatch.setattr(MCPServerManager, "discover_capabilities", discover)
    monkeypatch.setattr(
        "app.api.v1.endpoints.admin.mcp_servers.server_token.open_token", lambda *a, **k: None,
    )
    r = h.client.post(f"{BASE}/{server_id}/discover-capabilities", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["tool_pricing_unknown_tools"] == ["batch_screen"]
    assert body["tool_pricing_unknown_prompts"] == []
    assert body["tool_pricing_unmatched_patterns"] == []
    assert _row(h, server_id) == STORED


def _resolve(h, server_id, headers=None, **body):
    return h.client.post(f"{BASE}/{server_id}/tool-pricing/resolve", json=body, headers=headers or h.headers("t1"))


def test_resolve_prices_by_the_stored_table(h):
    server_id = _create(h, tool_pricing=TABLE).json()["server"]["id"]
    assert _resolve(h, server_id, kind="tool", item="screen_entity").json() == {
        "priced": 400000, "amount": "0.4", "charge_on": "dispatch",
        "list_currency": "USD", "list_amount": "0.4", "usd_per_unit": "1",
    }
    assert _resolve(h, server_id, kind="tool", item="batch_screen").json() == {
        "priced": 2500000, "amount": "2.5", "charge_on": "success",
        "list_currency": "USD", "list_amount": "2.5", "usd_per_unit": "1",
    }
    assert _resolve(h, server_id, kind="tool", item="other").json() == {"unpriced": True}
    assert _resolve(h, server_id, kind="resource", item="BUREAU://reports/7").json() == {
        "priced": 50000, "amount": "0.05", "charge_on": "dispatch",
        "list_currency": "USD", "list_amount": "0.05", "usd_per_unit": "1",
        "matched_pattern": "bureau://reports/{report_id}",
    }
    assert _resolve(h, server_id, kind="resource", item="ledger://x").json() == {
        "priced": 1000, "amount": "0.001", "charge_on": "dispatch",
        "list_currency": "USD", "list_amount": "0.001", "usd_per_unit": "1",
    }
    assert _resolve(h, server_id, kind="prompt", item="summary").json() == {"unpriced": True}


def test_resolve_tries_an_unsaved_table_without_saving_it(h):
    server_id = _create(h, tool_pricing=TABLE).json()["server"]["id"]
    r = _resolve(h, server_id, kind="tool", item="other", table={"currency": "USD", "default_per_call": 0})
    assert r.json() == {"priced": 0, "amount": "0", "charge_on": "dispatch",
                        "list_currency": "USD", "list_amount": "0", "usd_per_unit": "1"}
    assert _resolve(h, server_id, kind="tool", item="screen_entity", table=None).json() == {"unpriced": True}
    r = _resolve(h, server_id, kind="tool", item="x", table={"currency": "EUR", "default_per_call": 1})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "tool_pricing_invalid"
    assert _row(h, server_id) == STORED
    s = h.Factory()
    try:
        actions = [a.action for a in s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.resource_id == server_id)]
        assert actions == ["mcp_server_create"]
    finally:
        s.close()


def test_resolve_needs_only_read_and_stays_in_the_tenant(h):
    server_id = _create(h, tool_pricing=TABLE).json()["server"]["id"]
    reader = h.limited_headers("t1", [Permission.MCP_SERVER_READ])
    assert _resolve(h, server_id, headers=reader, kind="tool", item="screen_entity").status_code == 200
    nobody = h.limited_headers("t1", [Permission.MCP_SERVER_CREATE])
    assert _resolve(h, server_id, headers=nobody, kind="tool", item="screen_entity").status_code == 403
    assert _resolve(h, server_id, headers=h.headers("t2"), kind="tool", item="screen_entity").status_code == 404
    assert _resolve(h, server_id, kind="skill", item="x").status_code == 422


def test_to_dict_carries_the_table_and_what_it_names():
    server = MCPServer(id="mcp-1", tenant_id="t1", name="b", base_url="http://b", mcp_endpoint_path="/mcp",
                       auth_type="none", tool_pricing=STORED, capabilities=CAPABILITIES)
    data = server.to_dict()
    assert data["tool_pricing"] == STORED
    assert data["tool_pricing_unknown_tools"] == ["batch_screen"]
    assert SimpleNamespace(**data).tool_pricing_unmatched_patterns == []
