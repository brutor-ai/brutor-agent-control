# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Mission Control's cost views: the model / tool split

Governed cost is read from the audit log, so the views count model calls at
their model cost and every dispatched priced call at its declared price:

  * `by_resource_type`: `model` {cost, requests, failed} and `tool` {cost,
    requests, failed, unpriced, by_kind: {tool, resource, prompt, skill,
    a2a_task}}, on the window and on `previous`; `totals.cost` includes
    declared prices;
  * the composition series by `resource_type` and by `price_kind`;
  * the FOCUS export: one row per day, target and item for declared prices,
    with `x_ToolName`, `x_PriceKind`, `x_FailedCalls`, `x_UnpricedCalls`;
  * a closed day (read from the roll-up) and an open day (read live) give
    the same figures, and a window that cuts a closed day reads that part
    live.

Runs on SQLite, and on a throwaway Postgres database with BRUTOR_PG_TESTS=1.
"""

from __future__ import annotations

import csv
import io
import uuid
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

import pytest

from app.api.v1.endpoints.admin.metrics import create_proxy_metrics_admin_router
from app.core.logging_system import BrutorLogger
from app.database.models.mcp_server import MCPServer
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import ResourceGroup
from app.services import cost_rollup
from app.services.cost_metrics_service import CostMetricsService
from app.services.proxy_metrics_service import UnifiedProxyMetricsService
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

TENANT = "t1"
GROUP = "g-screening"
# A closed day long past: no clock is read at import, and nothing here is
# relative to the present.
OLD = date(2026, 1, 15)


def _at(day: date, hour: int) -> datetime:
    return datetime(day.year, day.month, day.day, hour, tzinfo=timezone.utc)


def _row(at, **over):
    v = dict(
        id=f"plog-{uuid.uuid4().hex[:16]}", tenant_id=TENANT, proxy_type="mcp",
        end_user_session_id="s", http_method="POST", endpoint="/v1/proxy/mcp",
        success=True, http_status_code=200, timestamp=at, created_at=at,
        resource_group_id=GROUP,
    )
    v.update(over)
    return ProxyLog(**v)


def _priced(at, kind, target, item, price, **over):
    if kind == "skill":
        over.setdefault("skill_id", target)
    return _row(at, server_id=target, mcp_capability_name=item, priced_kind=kind,
                tool_cost_usd=Decimal(str(price)),
                **{"tool_list_currency": "USD", "tool_list_price": Decimal(str(price)), "tool_fx_rate": Decimal(1),
                   **over})


def _day(day):
    """One day of a screening system's traffic: $0.03 of model, $2.27 declared."""
    return [
        _row(_at(day, 1), proxy_type="llm", llm_provider="openai", llm_model_used="gpt-5.2",
             llm_estimated_cost_usd=0.02, llm_total_tokens=100),
        _row(_at(day, 2), proxy_type="llm", llm_provider="openai", llm_model_used="gpt-5.2",
             llm_estimated_cost_usd=0.01, llm_total_tokens=40, http_status_code=502, success=False),
        _priced(_at(day, 3), "tool", "mcp-bureau", "bureau_get_report", 0.4),
        _priced(_at(day, 4), "tool", "mcp-bureau", "bureau_get_report", 0.4,
                http_status_code=500, success=False),
        _priced(_at(day, 5), "resource", "mcp-bureau", "bureau://reports/7", 0.05),
        _priced(_at(day, 6), "prompt", "mcp-bureau", "adverse_media_summary", 0.02),
        _priced(_at(day, 7), "skill", "skill-sanctions", "sanctions_lookup", 0.2),
        _priced(_at(day, 8), "a2a_task", "card-fraud", "fraud_screen", 1.2),
        _row(_at(day, 9), server_id="mcp-bureau", mcp_capability_name="bureau_lookup",
             priced_kind="tool", tool_unpriced=True),
        _row(_at(day, 10), server_id="mcp-bureau", mcp_capability_name="bureau_get_report",
             priced_kind="tool", tool_charge_waived=True, success=False, http_status_code=200,
             tool_list_currency="USD", tool_list_price=Decimal("0.4"), tool_fx_rate=Decimal(1)),
        # Refused before dispatch: no price kind, no cost.
        _row(_at(day, 11), server_id="mcp-bureau", mcp_capability_name="bureau_get_report",
             http_status_code=429, success=False),
    ]


@pytest.fixture()
def h():
    for url in throwaway_pg_database("pc_p6k_a_cost_split"):
        log = BrutorLogger("test-cost-split")
        harness = build_admin_harness(
            [create_proxy_metrics_admin_router(UnifiedProxyMetricsService(log), log)],
            logger_name="test-cost-split", database_url=url,
        )

        def seed(s):
            from app.database.models.tenant import Tenant

            if s.get(Tenant, TENANT) is None:
                s.add(Tenant(id=TENANT, name=TENANT))
            s.add(ResourceGroup(id=GROUP, tenant_id=TENANT, name="screening", display_name="Screening",
                                hierarchy_level=0, hierarchy_path=f"/{GROUP}", is_active=True))
            s.add(MCPServer(id="mcp-bureau", tenant_id=TENANT, name="Bureau", base_url="http://b",
                            mcp_endpoint_path="/mcp", auth_type="none"))
            s.flush()
            s.add_all(_day(OLD))

        harness.seed(seed)
        yield harness
        harness.close()


@pytest.fixture()
def db(h):
    s = h.Factory()
    yield s
    s.close()


svc = CostMetricsService()
WINDOW = dict(start=datetime.combine(OLD, datetime.min.time(), tzinfo=timezone.utc),
              end=datetime.combine(OLD + timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc))


def _split(db, **kw):
    return svc.breakdown(db, tenant_id=TENANT, period_hours=0, **{**WINDOW, **kw})


def test_the_split_by_resource_type(db):
    r = _split(db)
    model, tool = r["by_resource_type"]["model"], r["by_resource_type"]["tool"]
    assert model["cost"] == pytest.approx(0.03) and model["requests"] == 2 and model["failed"] == 1
    assert tool["cost"] == pytest.approx(2.27)
    assert tool["requests"] == 8 and tool["failed"] == 2 and tool["unpriced"] == 1
    kinds = tool["by_kind"]
    assert kinds["tool"] == {"cost": pytest.approx(0.8), "requests": 4, "unpriced": 1}
    assert kinds["resource"]["cost"] == pytest.approx(0.05)
    assert kinds["prompt"]["cost"] == pytest.approx(0.02)
    assert kinds["skill"]["cost"] == pytest.approx(0.2)
    assert kinds["a2a_task"]["cost"] == pytest.approx(1.2)
    # The totals include every declared price.
    assert r["totals"]["cost"] == pytest.approx(2.30)
    assert r["totals"]["tokens"] == 140
    assert r["by_source"]["governed"]["cost"] == pytest.approx(2.30)


def test_a_closed_day_reads_the_same_as_the_audit_log(db):
    live = _split(db)
    cost_rollup.close_day(db, TENANT, OLD)
    db.commit()
    # Remove the audit rows: the figures can now only come from the roll-up.
    db.query(ProxyLog).filter(ProxyLog.tenant_id == TENANT).delete()
    db.commit()
    closed = _split(db)
    assert closed["totals"] == pytest.approx(live["totals"])
    assert closed["by_resource_type"]["tool"]["by_kind"] == live["by_resource_type"]["tool"]["by_kind"]
    assert closed["by_resource_type"]["model"] == live["by_resource_type"]["model"]


def test_a_window_that_cuts_a_closed_day_reads_that_part_live(db):
    cost_rollup.close_day(db, TENANT, OLD)
    db.commit()
    # 05:00 to the end of the day: the resource read and every later row.
    part = svc.breakdown(db, tenant_id=TENANT, period_hours=0, start=_at(OLD, 5),
                         end=WINDOW["end"])
    kinds = part["by_resource_type"]["tool"]["by_kind"]
    assert kinds["tool"]["requests"] == 2  # the unpriced and the waived call, not the 03:00/04:00 ones
    assert kinds["resource"]["cost"] == pytest.approx(0.05)
    assert part["by_resource_type"]["model"]["requests"] == 0


def test_previous_carries_the_split_too(db):
    later = WINDOW["end"] + timedelta(days=1)
    r = svc.breakdown(db, tenant_id=TENANT, period_hours=0, start=WINDOW["end"], end=later, compare=True)
    assert r["previous"]["by_resource_type"]["tool"]["cost"] == pytest.approx(2.27)
    assert r["previous"]["totals"]["cost"] == pytest.approx(2.30)


def test_the_series_by_resource_type_and_by_price_kind(db):
    by_type = svc.series(db, tenant_id=TENANT, dimension="resource_type", period_hours=0, **WINDOW)
    values = by_type["data"][0]["values"]
    assert values["model"]["cost"] == pytest.approx(0.03)
    assert values["tool"]["cost"] == pytest.approx(2.27)
    by_kind = svc.series(db, tenant_id=TENANT, dimension="price_kind", period_hours=0, top_n=6, **WINDOW)
    keys = {k["key"] for k in by_kind["keys"]}
    assert keys == {"model", "tool", "resource", "prompt", "skill", "a2a_task"}
    assert sum(v["cost"] for v in by_kind["data"][0]["values"].values()) == pytest.approx(2.30)


def test_the_focus_export_has_a_row_per_item_with_the_price_columns(db):
    rows = list(svc.focus_rows(db, tenant_id=TENANT, period_hours=0, **WINDOW))
    assert all(set(r) == set(svc.FOCUS_COLUMNS) for r in rows)
    tool = next(r for r in rows if r["x_ToolName"] == "bureau_get_report")
    assert tool["ServiceName"] == "Bureau"
    assert tool["ChargeDescription"] == "Declared tool price"
    assert (tool["ConsumedQuantity"], tool["ConsumedUnit"]) == (3, "calls")  # 2 charged + 1 waived
    assert tool["BilledCost"] == pytest.approx(0.8)
    assert (tool["x_PriceKind"], tool["x_FailedCalls"], tool["x_UnpricedCalls"]) == ("tool", 2, 0)
    assert (tool["x_ListCurrency"], tool["x_ListUnitPrice"], tool["x_FxRate"]) == ("USD", "0.4", "1")
    assert tool["BillingCurrency"] == "USD"
    assert tool["SubAccountName"] == "Screening"
    units = {r["x_PriceKind"]: (r["ChargeDescription"], r["ConsumedUnit"]) for r in rows if r["x_PriceKind"]}
    assert units == {
        "tool": ("Declared tool price", "calls"),
        "resource": ("Declared resource price", "reads"),
        "prompt": ("Declared prompt price", "gets"),
        "skill": ("Declared skill price", "invocations"),
        "a2a_task": ("Declared A2A task price", "tasks"),
    }
    lookup = next(r for r in rows if r["x_ToolName"] == "bureau_lookup")
    assert lookup["x_UnpricedCalls"] == 1 and lookup["BilledCost"] == 0
    # An unpriced call has no list price.
    assert (lookup["x_ListCurrency"], lookup["x_ListUnitPrice"], lookup["x_FxRate"]) == ("", "", "")
    model = next(r for r in rows if r["ResourceType"] == "llm")
    assert (model["x_ListCurrency"], model["x_ListUnitPrice"], model["x_FxRate"]) == ("", "", "")
    assert sum(r["BilledCost"] for r in rows) == pytest.approx(2.30)


def test_the_http_views_carry_the_split(h):
    q = f"start={WINDOW['start'].isoformat()}&end={WINDOW['end'].isoformat()}".replace("+", "%2B")
    r = h.client.get(f"/v1/admin/metrics/cost/breakdown?{q}", headers=h.headers(TENANT))
    assert r.status_code == 200, r.text
    assert r.json()["by_resource_type"]["tool"]["cost"] == pytest.approx(2.27)
    for dim in ("resource_type", "price_kind"):
        r = h.client.get(f"/v1/admin/metrics/cost/series?dimension={dim}&{q}", headers=h.headers(TENANT))
        assert r.status_code == 200, r.text
    r = h.client.get("/v1/admin/metrics/cost/series?dimension=colour", headers=h.headers(TENANT))
    assert r.status_code == 422
    r = h.client.get(f"/v1/admin/metrics/cost/export/focus?{q}", headers=h.headers(TENANT))
    assert r.status_code == 200
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert {
        "x_ToolName", "x_PriceKind", "x_FailedCalls", "x_UnpricedCalls",
        "x_ListCurrency", "x_ListUnitPrice", "x_FxRate",
    } <= set(rows[0])
    assert sum(float(x["BilledCost"]) for x in rows) == pytest.approx(2.30)
