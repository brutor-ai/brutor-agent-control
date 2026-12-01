# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The compliance overview names each AI System's latest report. It used to
look for them among the tenant's newest 500 reports of the framework, so a
system whose latest report was older than 500 reports of the others was
shown with no report at all. Each system's latest is now the database's
answer, however many reports the others have. SQLite, and Postgres with
`BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

import pytest


@pytest.fixture()
def h():
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

    for url in throwaway_pg_database("srvpage3_latest_reports"):
        harness = build_admin_harness([], database_url=url)
        yield harness
        harness.close()


def test_every_systems_latest_report_is_named_however_many_others_have(h):
    from app.database.models.compliance_report import ComplianceReport
    from app.services.compliance.evaluation import _latest_reports

    at = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def seed(s):
        def report(rid, system, day, created):
            s.add(ComplianceReport(
                id=rid, tenant_id="t1", framework_id="soc2", ai_system_id=system, cadence="daily",
                period_start=day, period_end=day, catalog_version="1", status="ready", created_at=created,
            ))

        report("rpt-a-old", "sys-a", date(2025, 1, 1), at)
        report("rpt-a-new", "sys-a", date(2025, 1, 2), at + timedelta(minutes=1))
        report("rpt-estate", None, date(2025, 1, 1), at + timedelta(minutes=2))
        for i in range(520):
            report(f"rpt-b-{i}", "sys-b", date(2025, 2, 1) + timedelta(days=i), at + timedelta(hours=1, minutes=i))
        # Another tenant's newer report of a system of the same id is not t1's.
        s.add(ComplianceReport(
            id="rpt-t2", tenant_id="t2", framework_id="soc2", ai_system_id="sys-a", cadence="daily",
            period_start=date(2025, 6, 1), period_end=date(2025, 6, 1), catalog_version="1", status="ready",
            created_at=at + timedelta(days=90),
        ))

    h.seed(seed)
    s = h.Factory()
    try:
        latest = _latest_reports(s, "t1", "soc2")
    finally:
        s.close()
    assert set(latest) == {"sys-a", "sys-b", None}
    assert latest["sys-a"]["id"] == "rpt-a-new"
    assert latest["sys-b"]["id"] == "rpt-b-519"
    assert latest[None]["id"] == "rpt-estate"
