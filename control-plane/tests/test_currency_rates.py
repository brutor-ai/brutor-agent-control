# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Exchange rates, and prices declared in a currency

What must hold:

  * a tenant sets a rate per currency (`PUT /v1/admin/currency-rates/{cur}`,
    `currency_rate:manage`, audited); every rate is kept (`/history`); the
    latest is in effect; USD and codes that are not ISO 4217 are refused;
  * an MCP server, a skill and an agent card may declare prices in any
    currency the tenant has a rate for: stored in US dollars with the
    declared currency, amounts and the rate beside them; answered as declared
    (`tool_pricing`) and as stored (`tool_pricing_normalised`); a currency
    with no rate is a 422 `currency_rate_missing`;
  * setting a rate converts again, in the same transaction, every table of
    the tenant declared in that currency (and no other tenant's, no other
    currency's), audits what changed and tells the gateways; a rate a table
    cannot take is a 422 `currency_rate_refused` and nothing changes;
  * the contract of a bound AI System moves with the rate (its closure
    carries the dollars and the rate);
  * the resolve preview answers the price as declared and in dollars;
  * a save and a rate change never interleave (Postgres: the advisory locks).
"""

from __future__ import annotations

import os
import threading
import time
from decimal import Decimal

import pytest

from app.api.v1.endpoints.admin.agent_cards import create_agent_cards_router
from app.api.v1.endpoints.admin.currency_rates import create_currency_rates_router
from app.api.v1.endpoints.admin.mcp_servers import create_mcp_server_router
from app.core.admin_user.permissions import PERMISSION_READ_ONLY, Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.currency_rate import CurrencyRate
from app.database.models.mcp_server import MCPServer
from app.services import currency_rates
from app.services.mcp.server.mcp_server_manager import MCPServerManager
from app.services.pricing import mcp_pricing
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

RATES = "/v1/admin/currency-rates"
SERVERS = "/v1/admin/mcp-servers"

EUR_TABLE = {
    "currency": "EUR",
    "default_per_call": 0.4,
    "tools": {"screen_entity": {"per_call": 0.37}, "health_probe": {}},
    "source": "Vendor order form",
}


def _harness(url=None):
    log = BrutorLogger("test-currency-rates")
    return build_admin_harness(
        [
            create_currency_rates_router(log),
            create_mcp_server_router(MCPServerManager(log), log),
            create_agent_cards_router(log),
        ],
        logger_name="test-currency-rates",
        database_url=url,
    )


@pytest.fixture()
def h():
    harness = _harness()
    yield harness
    harness.close()


def _set(h, cur, rate, headers=None, **over):
    return h.client.put(f"{RATES}/{cur}", json={"usd_per_unit": rate, **over}, headers=headers or h.headers("t1"))


def _server(h, table, tenant="t1", name="bureau"):
    body = {"name": name, "base_url": f"http://{name}.internal:3000", "mcp_endpoint_path": "/mcp",
            "auth_type": "none", "tool_pricing": table}
    return h.client.post(f"{SERVERS}?discover_capabilities=false", json=body, headers=h.headers(tenant))


def _stored(h, server_id):
    s = h.Factory()
    try:
        return s.get(MCPServer, server_id).tool_pricing
    finally:
        s.close()


def _audit(h, action):
    s = h.Factory()
    try:
        return s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.action == action).all()
    finally:
        s.close()


# --- the permissions -----------------------------------------------------------

def test_the_permissions():
    assert Permission.CURRENCY_RATE_READ.value == "currency_rate:read"
    assert Permission.CURRENCY_RATE_MANAGE.value == "currency_rate:manage"
    assert PERMISSION_READ_ONLY[Permission.CURRENCY_RATE_READ] is True
    assert PERMISSION_READ_ONLY[Permission.CURRENCY_RATE_MANAGE] is False


def test_setting_a_rate_needs_currency_rate_manage(h):
    reader = h.limited_headers("t1", [Permission.CURRENCY_RATE_READ])
    r = _set(h, "EUR", "1.08", headers=reader)
    assert r.status_code == 403, r.text
    assert "currency_rate:manage" in r.text
    assert h.client.get(RATES, headers=reader).status_code == 200
    nobody = h.limited_headers("t1", [Permission.MCP_SERVER_READ])
    assert h.client.get(RATES, headers=nobody).status_code == 403
    assert h.client.get(f"{RATES}/currencies", headers=nobody).status_code == 403


# --- rates -----------------------------------------------------------------------

def test_a_rate_is_set_kept_and_the_latest_is_in_effect(h):
    r = _set(h, "EUR", "1.0823", source="ECB reference rate")
    assert r.status_code == 200, r.text
    first = r.json()
    assert first["rate"]["usd_per_unit"] == "1.0823" and first["previous"] is None
    assert first["rate"]["source"] == "ECB reference rate"
    second = _set(h, "EUR", 1.1).json()
    assert second["previous"]["id"] == first["rate"]["id"]
    assert second["rate"]["effective_at"] > first["rate"]["effective_at"]
    listed = h.client.get(RATES, headers=h.headers("t1")).json()
    assert [(x["currency"], x["usd_per_unit"]) for x in listed["rates"]] == [("EUR", "1.1")]
    assert listed["billing_currency"] == "USD"
    history = h.client.get(f"{RATES}/EUR/history", headers=h.headers("t1")).json()
    assert [x["usd_per_unit"] for x in history["rates"]] == ["1.1", "1.0823"]
    # Every set is audited.
    rows = _audit(h, "currency_rate.set")
    assert len(rows) == 2
    assert rows[-1].details["previous_usd_per_unit"] == "1.0823"


def test_rates_are_per_tenant(h):
    _set(h, "EUR", "1.08")
    assert h.client.get(RATES, headers=h.headers("t2")).json()["rates"] == []
    r = _server(h, EUR_TABLE, tenant="t2")
    assert r.status_code == 422 and r.json()["detail"]["problem"] == "currency_rate_missing"


@pytest.mark.parametrize(
    ("cur", "rate", "problem"),
    [("USD", "1", "currency_is_usd"), ("eur", "1.1", "currency_invalid"), ("XAU", "2600", "currency_invalid"),
     ("EUR", "0", "rate_invalid"), ("EUR", "-1", "rate_invalid"), ("EUR", "1e3", "rate_invalid"),
     ("EUR", "1.0000000000000000001", "rate_invalid"), ("EUR", "1000000.1", "rate_invalid")],
)
def test_a_rate_that_is_not_a_rate_is_refused(h, cur, rate, problem):
    r = _set(h, cur, rate)
    assert r.status_code == 422, r.text
    assert (r.json()["detail"]["code"], r.json()["detail"]["problem"]) == ("currency_rate_invalid", problem)
    assert h.client.get(RATES, headers=h.headers("t1")).json()["rates"] == []


def test_the_currencies_listed(h):
    body = h.client.get(f"{RATES}/currencies", headers=h.headers("t1")).json()
    by = {c["code"]: c for c in body["currencies"]}
    assert by["JPY"] == {"code": "JPY", "minor_unit": 0, "max_decimals": 4}
    assert by["KWD"]["max_decimals"] == 7 and "XAU" not in by


# --- prices declared in a currency --------------------------------------------------

def test_a_currency_without_a_rate_is_refused_at_save(h):
    r = _server(h, EUR_TABLE)
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert (detail["code"], detail["field"], detail["problem"]) == (
        "tool_pricing_invalid", "currency", "currency_rate_missing")


def test_a_table_in_a_currency_is_stored_in_dollars_and_answered_both_ways(h):
    rate_id = _set(h, "EUR", "1.0823").json()["rate"]["id"]
    r = _server(h, EUR_TABLE)
    assert r.status_code == 201, r.text
    server = r.json()["server"]
    assert server["tool_pricing"] == {
        "currency": "EUR", "default_per_call": 0.4,
        "tools": {"health_probe": {}, "screen_entity": {"per_call": 0.37}}, "source": "Vendor order form",
    }
    normalised = server["tool_pricing_normalised"]
    assert normalised["currency"] == "USD" and normalised["default_per_call"] == 0.43292
    assert normalised["tools"]["screen_entity"] == {"per_call": 0.400451}
    assert normalised["declared"]["rate"]["id"] == rate_id
    assert normalised["declared"]["tools"] == {"screen_entity": "0.37"}
    assert _stored(h, server["id"]) == normalised
    # Sending the table back as it was answered changes nothing.
    r = h.client.patch(f"{SERVERS}/{server['id']}", json={"tool_pricing": server["tool_pricing"]}, headers=h.headers("t1"))
    assert r.status_code == 200 and r.json()["message"] == "No changes made"


def test_the_preview_answers_the_declared_price_and_the_dollars(h):
    _set(h, "EUR", "1.0823")
    server_id = _server(h, EUR_TABLE).json()["server"]["id"]
    r = h.client.post(f"{SERVERS}/{server_id}/tool-pricing/resolve", json={"kind": "tool", "item": "screen_entity"},
                      headers=h.headers("t1"))
    assert r.json() == {"priced": 400451, "amount": "0.400451", "charge_on": "dispatch",
                        "list_currency": "EUR", "list_amount": "0.37", "usd_per_unit": "1.0823"}
    # An unsaved table in a currency without a rate is refused as on save.
    r = h.client.post(f"{SERVERS}/{server_id}/tool-pricing/resolve",
                      json={"kind": "tool", "item": "x", "table": {"currency": "GBP", "default_per_call": 1}},
                      headers=h.headers("t1"))
    assert r.status_code == 422 and r.json()["detail"]["problem"] == "currency_rate_missing"


# --- a rate change -------------------------------------------------------------------

def test_a_rate_change_converts_every_table_in_its_currency_again(h):
    _set(h, "EUR", "1.0823")
    _set(h, "JPY", "0.0067")
    eur = _server(h, EUR_TABLE).json()["server"]["id"]
    jpy = _server(h, {"currency": "JPY", "default_per_call": 65}, name="tokyo").json()["server"]["id"]
    usd = _server(h, {"currency": "USD", "default_per_call": 0.4}, name="local").json()["server"]["id"]
    jpy_before, usd_before = _stored(h, jpy), _stored(h, usd)

    r = _set(h, "EUR", "1.1")
    assert r.status_code == 200, r.text
    assert [(t["kind"], t["id"]) for t in r.json()["renormalised"]] == [("mcp_server", eur)]
    after = _stored(h, eur)
    assert after["default_per_call"] == 0.44 and after["tools"]["screen_entity"] == {"per_call": 0.407}
    assert after["declared"]["rate"]["usd_per_unit"] == "1.1"
    assert after["declared"]["tools"] == {"screen_entity": "0.37"}  # what was declared does not move
    assert _stored(h, jpy) == jpy_before and _stored(h, usd) == usd_before
    audit = [r for r in _audit(h, "currency_rate.set") if r.details["usd_per_unit"] == "1.1"][0]
    assert audit.details["renormalised"][0]["id"] == eur
    assert audit.details["renormalised"][0]["old"]["default_per_call"] == 0.43292
    assert audit.details["renormalised"][0]["new"]["default_per_call"] == 0.44


def test_a_rate_a_table_cannot_take_is_refused_and_nothing_changes(h):
    _set(h, "KWD", "4")
    server_id = _server(h, {"currency": "KWD", "default_per_call": 250}).json()["server"]["id"]
    before = _stored(h, server_id)
    r = _set(h, "KWD", "4.0000001")
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert (detail["code"], detail["table_kind"], detail["table_id"], detail["field"], detail["problem"]) == (
        "currency_rate_refused", "mcp_server", server_id, "default_per_call", "above_price_limit")
    assert _stored(h, server_id) == before
    history = h.client.get(f"{RATES}/KWD/history", headers=h.headers("t1")).json()["rates"]
    assert [x["usd_per_unit"] for x in history] == ["4"]


def test_a_rate_change_reaches_other_kinds_and_not_other_tenants(h):
    _set(h, "EUR", "1.0823")
    r = h.client.post("/v1/admin/agent-cards", json={
        "name": "fraud-agent", "card_json": {"name": "Fraud", "description": "Fraud screening agent", "version": "1",
                                              "supportedInterfaces": [{"url": "https://fraud.example/a2a",
                                                                       "protocolBinding": "JSONRPC",
                                                                       "protocolVersion": "1.0"}],
                                              "capabilities": {}, "defaultInputModes": ["text/plain"],
                                              "defaultOutputModes": ["text/plain"],
                                              "skills": [{"id": "fraud_screen", "name": "Screen",
                                                          "description": "Screens", "tags": ["fraud"]}]},
        "task_pricing": {"currency": "EUR", "default_per_task": 0.5},
    }, headers=h.headers("t1"))
    if r.status_code == 403:
        pytest.skip("A2A is not enabled for the test tenant in this harness")
    assert r.status_code in (200, 201), r.text
    card = r.json()
    assert card["task_pricing"] == {"currency": "EUR", "default_per_task": 0.5}
    assert card["task_pricing_normalised"]["default_per_task"] == 0.54115
    renormalised = _set(h, "EUR", "1.2").json()["renormalised"]
    assert [(t["kind"], t["id"]) for t in renormalised] == [("agent_card", card["id"])]


def test_the_contract_closure_moves_with_the_rate():
    from datetime import datetime, timezone

    at = datetime(2026, 11, 23, tzinfo=timezone.utc)
    rates_a = currency_rates.n.Rates({"EUR": currency_rates.n.FxRate("EUR", Decimal("1.08"), "a", at)})
    rates_b = currency_rates.n.Rates({"EUR": currency_rates.n.FxRate("EUR", Decimal("1.08000001"), "b", at)})
    a = mcp_pricing.normalise({"currency": "EUR", "default_per_call": 1}, rates_a)
    b = mcp_pricing.normalise({"currency": "EUR", "default_per_call": 1}, rates_b)
    assert a["default_per_call"] == b["default_per_call"]  # the same micros
    assert mcp_pricing.closure_form(a) != mcp_pricing.closure_form(b)  # yet the contract moves


def test_the_rate_tables_kept_in_writer_order(h):
    """Two sets in the same instant still take effect in order."""
    from datetime import datetime, timezone

    s = h.Factory()
    try:
        at = datetime(2026, 11, 23, 10, tzinfo=timezone.utc)
        currency_rates.set_rate(s, "t1", "EUR", "1.08", source=None, actor="a", now=at)
        currency_rates.set_rate(s, "t1", "EUR", "1.09", source=None, actor="a", now=at)
        s.commit()
        rows = currency_rates.history(s, "t1", "EUR")
        assert [Decimal(r.usd_per_unit) for r in rows] == [Decimal("1.09"), Decimal("1.08")]
        assert rows[0].effective_at > rows[1].effective_at
        assert currency_rates.latest(s, "t1", "EUR").id == rows[0].id
        assert s.query(CurrencyRate).count() == 2
    finally:
        s.close()


# --- a save and a rate change never interleave (Postgres) ------------------------------

@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs Postgres (BRUTOR_PG_TESTS=1)")
def test_a_save_waits_for_a_rate_change_and_converts_at_the_new_rate():
    for url in throwaway_pg_database("pc_p6fx_rates"):
        h = _harness(url)
        try:
            _set(h, "EUR", "1.08")
            changer = h.Factory()
            # The rate change holds its lock, uncommitted.
            currency_rates.set_rate(changer, "t1", "EUR", "1.2", source=None, actor="a")
            result = {}

            def save():
                result["r"] = _server(h, {"currency": "EUR", "default_per_call": 1})

            t = threading.Thread(target=save)
            t.start()
            time.sleep(1.0)
            assert t.is_alive(), "the save did not wait for the rate change"
            changer.commit()
            changer.close()
            t.join(30)
            stored = result["r"].json()["server"]["tool_pricing_normalised"]
            assert stored["default_per_call"] == 1.2 and stored["declared"]["rate"]["usd_per_unit"] == "1.2"
        finally:
            h.close()


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs Postgres (BRUTOR_PG_TESTS=1)")
def test_a_rate_change_waits_for_a_save_and_converts_it_too():
    for url in throwaway_pg_database("pc_p6fx_rates"):
        h = _harness(url)
        try:
            _set(h, "EUR", "1.08")
            saver = h.Factory()
            stored = currency_rates.normalise_table(saver, "t1", currency_rates.KIND_MCP_SERVER,
                                                    {"currency": "EUR", "default_per_call": 1})
            saver.add(MCPServer(id="srv-race", tenant_id="t1", name="race", base_url="http://r",
                                mcp_endpoint_path="/mcp", auth_type="none", tool_pricing=stored))
            saver.flush()
            result = {}

            def change():
                result["r"] = _set(h, "EUR", "1.2")

            t = threading.Thread(target=change)
            t.start()
            time.sleep(1.0)
            assert t.is_alive(), "the rate change did not wait for the save"
            saver.commit()
            saver.close()
            t.join(30)
            assert [x["id"] for x in result["r"].json()["renormalised"]] == ["srv-race"]
            assert _stored(h, "srv-race")["default_per_call"] == 1.2
        finally:
            h.close()


# --- a dry run of a rate change -------------------------------------------------------

def _count(h, model):
    s = h.Factory()
    try:
        return s.query(model).count()
    finally:
        s.close()


@pytest.fixture()
def invalidations(monkeypatch):
    from app.api.v1.endpoints.admin import currency_rates as module

    calls = []

    async def fake(*args, **kwargs):
        calls.append((args[1:], kwargs))

    monkeypatch.setattr(module, "invalidate_proxy_cache", fake)
    return calls


def _dry(h, cur, rate, headers=None, **over):
    return h.client.put(f"{RATES}/{cur}?dry_run=true", json={"usd_per_unit": rate, **over},
                        headers=headers or h.headers("t1"))


def test_a_dry_run_answers_each_table_before_and_after_and_writes_nothing(h, invalidations):
    _set(h, "EUR", "1.0823")
    eur = _server(h, EUR_TABLE).json()["server"]["id"]
    usd = _server(h, {"currency": "USD", "default_per_call": 0.4}, name="local").json()["server"]["id"]
    stored, rates_before, audits_before = _stored(h, eur), _count(h, CurrencyRate), len(_audit(h, "currency_rate.set"))
    invalidations.clear()

    r = _dry(h, "EUR", "1.1")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["dry_run"] is True and body["currency"] == "EUR" and body["usd_per_unit"] == "1.1"
    assert body["previous"]["usd_per_unit"] == "1.0823" and body["would_apply"] is True and body["refused"] == 0
    (table,) = body["tables"]
    assert (table["kind"], table["id"], table["name"], table["status"]) == ("mcp_server", eur, "bureau", "converted")
    assert table["before"]["default_per_call"] == 0.43292 and table["after"]["default_per_call"] == 0.44
    assert table["after"]["tools"]["screen_entity"] == {"per_call": 0.407}
    assert table["refusal"] is None and usd not in [t["id"] for t in body["tables"]]
    # Nothing was written, audited or announced.
    assert _stored(h, eur) == stored
    assert _count(h, CurrencyRate) == rates_before and len(_audit(h, "currency_rate.set")) == audits_before
    assert invalidations == []
    assert h.client.get(f"{RATES}/EUR/history", headers=h.headers("t1")).json()["rates"][0]["usd_per_unit"] == "1.0823"


def test_a_dry_run_is_the_real_conversion_exactly(h):
    _set(h, "EUR", "1.0823")
    eur = _server(h, EUR_TABLE).json()["server"]["id"]
    dry = _dry(h, "EUR", "1.1").json()["tables"][0]["after"]
    assert _set(h, "EUR", "1.1").status_code == 200
    real = _stored(h, eur)
    # Everything but the id and the instant of the rate, which only a real set mints.
    for table in (dry, real):
        del table["declared"]["rate"]["id"], table["declared"]["rate"]["effective_at"]
    assert real == dry


def test_a_dry_run_names_every_table_that_would_refuse_and_still_answers_200(h):
    _set(h, "KWD", "4")
    big = _server(h, {"currency": "KWD", "default_per_call": 250}, name="big").json()["server"]["id"]
    small = _server(h, {"currency": "KWD", "default_per_call": 1}, name="small").json()["server"]["id"]
    before = _stored(h, big)
    r = _dry(h, "KWD", "4.0000001")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["would_apply"] is False and body["refused"] == 1
    by = {t["id"]: t for t in body["tables"]}
    assert by[small]["status"] == "converted" and by[small]["refusal"] is None
    refused = by[big]
    assert refused["status"] == "refused" and refused["after"] is None and refused["before"] == before
    assert (refused["refusal"]["field"], refused["refusal"]["problem"]) == ("default_per_call", "above_price_limit")
    assert "would be refused" in refused["refusal"]["message"]
    # The real change is still refused, and nothing changed.
    assert _set(h, "KWD", "4.0000001").status_code == 422
    assert _stored(h, big) == before


def test_a_dry_run_of_an_invalid_rate_or_currency_is_refused_as_a_real_one(h):
    assert _dry(h, "USD", "1").status_code == 422
    assert _dry(h, "ZZZ", "1").status_code == 422
    r = _dry(h, "EUR", "0")
    assert r.status_code == 422 and r.json()["detail"]["code"] == "currency_rate_invalid"
    assert _count(h, CurrencyRate) == 0


def test_a_dry_run_with_no_table_and_no_previous_rate(h):
    body = _dry(h, "EUR", "1.1").json()
    assert body["tables"] == [] and body["previous"] is None and body["would_apply"] is True


def test_a_dry_run_needs_the_read_and_the_manage_permission(h):
    only_manage = h.limited_headers("t1", [Permission.CURRENCY_RATE_MANAGE])
    r = _dry(h, "EUR", "1.1", headers=only_manage)
    assert r.status_code == 403 and "currency_rate:read" in r.text
    only_read = h.limited_headers("t1", [Permission.CURRENCY_RATE_READ])
    r = _dry(h, "EUR", "1.1", headers=only_read)
    assert r.status_code == 403 and "currency_rate:manage" in r.text
    both = h.limited_headers("t1", [Permission.CURRENCY_RATE_READ, Permission.CURRENCY_RATE_MANAGE])
    assert _dry(h, "EUR", "1.1", headers=both).status_code == 200
    # A real change keeps needing the manage permission only.
    assert _set(h, "EUR", "1.1", headers=only_manage).status_code == 200


def test_a_dry_run_does_not_touch_another_tenants_tables(h):
    _set(h, "EUR", "1.0823")
    other = h.headers("t2")
    _set(h, "EUR", "1.0823", headers=other)
    mine = _server(h, EUR_TABLE, tenant="t1").json()["server"]["id"]
    theirs = _server(h, EUR_TABLE, tenant="t2", name="theirs").json()["server"]["id"]
    ids = [t["id"] for t in _dry(h, "EUR", "1.2").json()["tables"]]
    assert ids == [mine] and theirs not in ids


def test_a_dry_run_leaves_a_following_set_to_succeed_and_audit_once(h):
    _set(h, "EUR", "1.0823")
    _server(h, EUR_TABLE)
    _dry(h, "EUR", "1.1")
    _dry(h, "EUR", "1.2")
    assert _set(h, "EUR", "1.1").status_code == 200
    assert [a.details["usd_per_unit"] for a in _audit(h, "currency_rate.set")].count("1.1") == 1
    assert _count(h, CurrencyRate) == 2
