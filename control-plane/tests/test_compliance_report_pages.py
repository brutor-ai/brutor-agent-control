# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""`GET /v1/admin/compliance/reports` is a paged list: `limit` and `offset`
in, the page with the `total` of every matching report out (the total used to
be the page's own length). Pages neither repeat nor skip a report: the order
ends on the report id. Runs on SQLite and, with `BRUTOR_PG_TESTS=1`, on
Postgres.
"""

from __future__ import annotations

from datetime import date, timedelta

import pytest

URL = "/v1/admin/compliance/reports"


@pytest.fixture()
def pg_url():
    from tests.admin_endpoint_harness import throwaway_pg_database

    yield from throwaway_pg_database("report_pages")


@pytest.fixture()
def h(pg_url):
    from app.api.v1.endpoints.admin.compliance_reports import create_compliance_reports_router
    from app.core.logging_system import BrutorLogger
    from tests.admin_endpoint_harness import build_admin_harness

    harness = build_admin_harness([create_compliance_reports_router(BrutorLogger("t"))], database_url=pg_url)
    yield harness
    harness.close()


def _seed(h):
    from app.database.models.compliance_report import ComplianceReport

    def fn(s):
        # Nine monthly estate reports, two per period start so the order's
        # later columns decide; one AI System report; another tenant's.
        for i in range(9):
            start = date(2026, 1, 1) + timedelta(days=31 * (i // 2))
            s.add(ComplianceReport(
                id=f"rpt-{i}", tenant_id="t1", framework_id="soc2" if i % 2 else "eu-ai-act", ai_system_id=None,
                cadence="monthly", period_start=start, period_end=start + timedelta(days=27),
                catalog_version="1", status="ready",
            ))
        s.add(ComplianceReport(
            id="rpt-sys", tenant_id="t1", framework_id="soc2", ai_system_id="sys-a", cadence="monthly",
            period_start=date(2026, 1, 1), period_end=date(2026, 1, 28), catalog_version="1", status="ready",
        ))
        s.add(ComplianceReport(
            id="rpt-other", tenant_id="t2", framework_id="soc2", ai_system_id=None, cadence="monthly",
            period_start=date(2026, 1, 1), period_end=date(2026, 1, 28), catalog_version="1", status="ready",
        ))

    h.seed(fn)


def _walk(h, query, limit):
    ids, offset = [], 0
    while True:
        r = h.client.get(f"{URL}?{query}&limit={limit}&offset={offset}", headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        body = r.json()
        assert (body["limit"], body["offset"]) == (limit, offset)
        ids.extend(x["id"] for x in body["items"])
        offset += limit
        if offset >= body["total"]:
            return ids, body["total"]


def test_every_report_is_reachable_page_by_page(h):
    _seed(h)
    ids, total = _walk(h, "cadence=monthly", 3)
    assert total == 10, "the total counts every matching report, not the page"
    assert len(ids) == len(set(ids)) == 10
    assert "rpt-other" not in ids

    estate, total = _walk(h, "ai_system_id=estate", 4)
    assert total == 9 and set(estate) == {f"rpt-{i}" for i in range(9)}

    past = h.client.get(f"{URL}?limit=3&offset=50", headers=h.headers("t1")).json()
    assert past["items"] == [] and past["total"] == 10


def test_the_report_page_bounds(h):
    body = h.client.get(URL, headers=h.headers("t1")).json()
    assert (body["limit"], body["offset"]) == (100, 0)
    for bad in ("limit=0", "limit=501", "offset=-1"):
        assert h.client.get(f"{URL}?{bad}", headers=h.headers("t1")).status_code == 422, bad


def test_the_report_list_declares_the_page():
    from app.api.v1.endpoints.admin.compliance_reports import ReportListResponse

    assert set(ReportListResponse.model_fields) == {"items", "total", "limit", "offset"}
