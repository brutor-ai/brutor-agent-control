# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The GDPR Article 30 and HIPAA PHI-access exports hold every record of
the window, in CSV and in JSON, streamed in batches from a server-side
cursor. They used to take a `limit` (default 10,000) and cut the export
there without saying so: an auditor sampling a busy month got the newest
10,000 calls as if they were all of them.

On Postgres (the tag filter is jsonb): `BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

import csv
import io
import os

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)

#: Beyond the old silent cut of 10,000.
ROWS = 10_050
WINDOW = {"from": "2026-11-01T00:00:00Z", "to": "2026-11-15T00:00:00Z"}


@pytest.fixture(scope="module")
def h():
    from app.api.v1.endpoints.admin.compliance import create_compliance_admin_router
    from app.core.logging_system import BrutorLogger
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

    for url in throwaway_pg_database("compliance_exports_whole"):
        harness = build_admin_harness([create_compliance_admin_router(BrutorLogger("t"))], database_url=url)
        s = harness.Factory()
        try:
            from sqlalchemy import text

            # ROWS tagged calls in the window, every 100th one in one shared
            # second (the id ends the order); a tenant t2 call and a call
            # outside the window, both tagged, that the export must not hold.
            s.execute(text(
                "INSERT INTO proxy_logs (id, tenant_id, timestamp, proxy_type, end_user_session_id, http_method, "
                "endpoint, success, guardrail_blocked, pii_detected, argument_policy_denied, gateway_user_id, "
                "idp_user_email, resource_group_id, compliance_tags) "
                "SELECT 'pl-' || lpad(g::text, 6, '0'), 't1', "
                "TIMESTAMPTZ '2026-11-14T00:00:00Z' - make_interval(secs => CASE WHEN g % 100 = 0 THEN 0 ELSE g END), "
                "'llm', '', 'POST', '/v1/proxy/llm/chat/completions', true, false, true, false, 'u-' || g, "
                "'user' || g || '@example.com', 'rg-1', "
                "CASE WHEN g % 2 = 0 THEN CAST('[\"gdpr_art_30\", \"hipaa.phi\"]' AS jsonb) "
                "ELSE CAST('[\"gdpr_art_30\", \"hipaa.rg_marked\"]' AS jsonb) END "
                "FROM generate_series(1, :n) g"
            ), {"n": ROWS})
            for pid, tenant, ts in (("pl-other", "t2", "2026-11-10T00:00:00Z"), ("pl-old", "t1", "2026-10-01T00:00:00Z")):
                s.execute(text(
                    "INSERT INTO proxy_logs (id, tenant_id, timestamp, proxy_type, end_user_session_id, http_method, "
                    "endpoint, success, guardrail_blocked, pii_detected, argument_policy_denied, compliance_tags) "
                    "VALUES (:id, :t, CAST(:ts AS timestamptz), 'llm', '', 'POST', '/x', true, false, true, false, "
                    "CAST('[\"gdpr_art_30\", \"hipaa.phi\"]' AS jsonb))"
                ), {"id": pid, "t": tenant, "ts": ts})
            s.commit()
        finally:
            s.close()
        yield harness
        harness.close()


EXPORTS = [
    ("/v1/admin/compliance/gdpr/article-30", "gdpr"),
    ("/v1/admin/compliance/hipaa/phi-access", "hipaa"),
]


@pytest.mark.parametrize("url,regime", EXPORTS, ids=[e[1] for e in EXPORTS])
def test_the_csv_export_holds_every_record_of_the_window(h, url, regime):
    r = h.client.get(url, params={**WINDOW, "format": "csv"}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text[:500]
    rows = list(csv.DictReader(io.StringIO(r.text)))
    ids = [row["id"] for row in rows]
    assert len(ids) == ROWS, f"{len(ids)} of {ROWS} records"
    assert len(set(ids)) == ROWS and not {"pl-other", "pl-old"} & set(ids)
    # Newest first, then the id.
    assert ids[0] == "pl-000100" and ids[1] == "pl-000200"
    if regime == "hipaa":
        assert {row["source"] for row in rows} == {"detected", "rg_marked"}


@pytest.mark.parametrize("url,regime", EXPORTS, ids=[e[1] for e in EXPORTS])
def test_the_json_export_holds_every_record_of_the_window(h, url, regime):
    r = h.client.get(url, params=WINDOW, headers=h.headers("t1"))
    assert r.status_code == 200, r.text[:500]
    body = r.json()
    assert body["count"] == len(body["records"]) == ROWS
    assert body["tenant_id"] == "t1" and "statements" in body
    assert len({x["id"] for x in body["records"]}) == ROWS


@pytest.mark.parametrize("url,regime", EXPORTS, ids=[e[1] for e in EXPORTS])
def test_the_export_takes_no_limit(h, url, regime):
    from app.api.v1.endpoints.admin.compliance import create_compliance_admin_router
    from app.core.logging_system import BrutorLogger

    router = create_compliance_admin_router(BrutorLogger("t"))
    route = next(r for r in router.routes if r.path.endswith(url.rsplit("/compliance", 1)[1]))
    assert "limit" not in {p.name for p in route.dependant.query_params}
