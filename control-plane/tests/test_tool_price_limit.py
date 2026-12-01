# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The tenant's maximum price per call

What it must hold:

  * every tenant starts at 1000 US dollars; the setting reads back in
    `GET`/`PATCH /v1/admin/tenants/current` with the installation's ceiling;
  * a price table whose price is above the tenant's maximum (after
    conversion) is refused at save, `above_price_limit`, and one at it is
    stored; the ceiling (`BRUTOR_TOOL_PRICE_CEILING_USD`) bounds every tenant;
  * the setting goes from 0 to the ceiling, with at most six decimals; above
    the ceiling it is refused;
  * raising it needs `confirm_price_limit_raise: true` (409 otherwise, and
    nothing changes); lowering it needs no confirmation but is refused while a
    stored price is above the new value (422, naming it);
  * every change is in the admin audit (`tool_price_limit_change`, before and
    after), and the gateway's cached tenant status is dropped.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.mcp_servers import create_mcp_server_router
from app.api.v1.endpoints.admin.tenant_settings import create_tenant_settings_router
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.tenant import Tenant
from app.services.mcp.server.mcp_server_manager import MCPServerManager
from tests.admin_endpoint_harness import build_admin_harness

SETTINGS = "/v1/admin/tenants/current"
SERVERS = "/v1/admin/mcp-servers?discover_capabilities=false"


@pytest.fixture()
def h():
    log = BrutorLogger("test-tool-price-limit")
    harness = build_admin_harness(
        [create_tenant_settings_router(log), create_mcp_server_router(MCPServerManager(log), log)],
        logger_name="test-tool-price-limit",
    )
    yield harness
    harness.close()


def _set(h, value, confirm=None):
    body = {"max_price_per_call_usd": value}
    if confirm is not None:
        body["confirm_price_limit_raise"] = confirm
    return h.client.patch(SETTINGS, json=body, headers=h.headers("t1"))


def _server(h, name, price):
    return h.client.post(SERVERS, json={
        "name": name, "base_url": f"http://{name}.internal:3000", "mcp_endpoint_path": "/mcp", "auth_type": "none",
        "tool_pricing": {"currency": "USD", "tools": {"screen_entity": {"per_call": price}}},
    }, headers=h.headers("t1"))


def _stored_micros(h):
    s = h.Factory()
    try:
        return s.get(Tenant, "t1").max_price_per_call_micros
    finally:
        s.close()


def _audits(h):
    s = h.Factory()
    try:
        keys = ("tenant_name", "before_usd", "after_usd", "raised")
        return [{k: a.details[k] for k in keys} for a in s.query(TenantAdminAuditLog)
                .filter(TenantAdminAuditLog.action == "tool_price_limit_change").all()]
    finally:
        s.close()


def test_every_tenant_starts_at_1000_and_reads_back_with_the_ceiling(h):
    r = h.client.get(SETTINGS, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert r.json()["max_price_per_call_usd"] == "1000"
    assert r.json()["tool_price_ceiling_usd"] == "100000"
    assert _stored_micros(h) == 1_000_000_000


def test_a_price_above_the_maximum_is_refused_at_save_and_one_at_it_is_stored(h):
    r = _server(h, "above", 1000.000001)
    assert r.status_code == 422, r.text
    assert r.json()["detail"]["problem"] == "above_price_limit"
    assert r.json()["detail"]["field"] == "tools.screen_entity.per_call"
    assert "Settings" in r.json()["detail"]["message"]
    assert _server(h, "at", 1000).status_code in (200, 201)


def test_lowering_needs_no_confirmation_and_binds_the_next_save(h):
    r = _set(h, 50)
    assert r.status_code == 200, r.text
    assert r.json()["max_price_per_call_usd"] == "50"
    assert _stored_micros(h) == 50_000_000
    assert _server(h, "fifty", 50).status_code in (200, 201)
    r = _server(h, "above-fifty", 50.000001)
    assert r.status_code == 422 and r.json()["detail"]["problem"] == "above_price_limit"
    assert _audits(h) == [{"tenant_name": "t1", "before_usd": "1000", "after_usd": "50", "raised": False}]


def test_raising_needs_the_confirmation_and_is_audited(h):
    r = _set(h, 5000)
    assert r.status_code == 409, r.text
    assert r.json()["detail"]["code"] == "price_limit_raise_unconfirmed"
    assert _stored_micros(h) == 1_000_000_000, "nothing changes without the confirmation"
    r = _set(h, 5000, confirm=False)
    assert r.status_code == 409
    r = _set(h, 5000, confirm=True)
    assert r.status_code == 200, r.text
    assert _stored_micros(h) == 5_000_000_000
    assert _server(h, "dear", 4999.99).status_code in (200, 201)
    assert _audits(h) == [{"tenant_name": "t1", "before_usd": "1000", "after_usd": "5000", "raised": True}]


def test_the_boundaries_of_the_setting(h):
    assert _set(h, 0).status_code == 200
    assert _stored_micros(h) == 0
    r = _server(h, "one-micro", 0.000001)
    assert r.status_code == 422 and r.json()["detail"]["problem"] == "above_price_limit"
    assert _server(h, "free", 0).status_code in (200, 201)
    assert _set(h, 100000, confirm=True).status_code == 200, "the ceiling itself"
    r = _set(h, "100000.000001", confirm=True)
    assert r.status_code == 422 and r.json()["detail"]["code"] == "price_limit_above_ceiling"
    assert _set(h, -1).status_code == 422
    r = _set(h, "0.0000001")
    assert r.status_code == 422 and r.json()["detail"]["code"] == "price_limit_invalid"
    assert _set(h, None).status_code == 422, "the setting is never empty"


def test_the_ceiling_bounds_the_setting_and_every_save(h, monkeypatch):
    from app.env_vars import BRUTOR_TOOL_PRICE_CEILING_USD

    monkeypatch.setenv(BRUTOR_TOOL_PRICE_CEILING_USD.name, "2000")
    r = _set(h, 2500, confirm=True)
    assert r.status_code == 422 and r.json()["detail"]["code"] == "price_limit_above_ceiling"
    assert h.client.get(SETTINGS, headers=h.headers("t1")).json()["tool_price_ceiling_usd"] == "2000"
    monkeypatch.setenv(BRUTOR_TOOL_PRICE_CEILING_USD.name, "500")
    r = _server(h, "above-ceiling", 600)
    assert r.status_code == 422 and r.json()["detail"]["problem"] == "out_of_range"


def test_lowering_below_a_stored_price_is_refused_naming_it(h):
    assert _server(h, "bureau", 400).status_code in (200, 201)
    r = _set(h, 100)
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "price_limit_below_declared_prices"
    assert detail["prices"][0]["name"] == "bureau" and detail["prices"][0]["usd"] == "400"
    assert _stored_micros(h) == 1_000_000_000
    assert _set(h, 400).status_code == 200, "down to the highest stored price"


def test_a_change_drops_the_gateways_cached_tenant_status(h, monkeypatch):
    published = []

    async def capture(request, resource_type, resource_id, tenant_id, action="update"):
        published.append((resource_type, tenant_id))

    monkeypatch.setattr("app.api.v1.endpoints.admin.tenant_settings.invalidate_proxy_cache", capture)
    assert _set(h, 10).status_code == 200
    assert ("resource_group", "t1") in published
