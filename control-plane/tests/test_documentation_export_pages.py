# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`GET /v1/admin/ai-systems/{id}/documentation/exports` is a paged list: `limit`
and `offset` in, the page with the `total` of every export matching out. It
used to read the newest 100 and answer `total` as the length of that cut, so
the 101st export was neither listed nor counted. Newest first, then id. The
framework filter counts too. Another tenant's exports are counted nowhere.
SQLite, and Postgres with `BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from tests.page_walk import refuses_out_of_range, walk

URL = "/v1/admin/ai-systems/sys-a/documentation/exports"


@pytest.fixture()
def h():
    from app.api.v1.endpoints.admin.compliance_documentation import create_compliance_documentation_router
    from app.core.logging_system import BrutorLogger
    from app.database.models.compliance_documentation_export import ComplianceDocumentationExport
    from app.database.models.resource_group import GroupType, ResourceGroup
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

    at = datetime(2026, 11, 1, tzinfo=timezone.utc)

    def seed(s):
        for gid, tenant in (("sys-a", "t1"), ("sys-x", "t2")):
            s.add(ResourceGroup(
                id=gid, tenant_id=tenant, name=gid, description=gid, hierarchy_level=0, inherit_resources=True,
                is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM,
            ))
        s.flush()
        # 7 exports of sys-a (5 SOC 2, 2 ISO, three sharing an instant), 1 of sys-x.
        for i in range(7):
            s.add(ComplianceDocumentationExport(
                id=f"doc-{i}", tenant_id="t1", ai_system_id="sys-a", framework_id="soc2" if i < 5 else "iso-42001",
                template="t", content={}, digest="a" * 64, created_at=at if i < 3 else at + timedelta(hours=i),
            ))
        s.add(ComplianceDocumentationExport(
            id="doc-x", tenant_id="t2", ai_system_id="sys-x", framework_id="soc2", template="t", content={},
            digest="a" * 64, created_at=at,
        ))

    for url in throwaway_pg_database("srvpage3_doc_exports"):
        harness = build_admin_harness([create_compliance_documentation_router(BrutorLogger("doc-pages"))],
                                      database_url=url)
        harness.seed(seed)
        yield harness
        harness.close()


def test_every_export_is_reachable_page_by_page(h):
    keys, total = walk(h.client, URL, h.headers("t1"), items="items", limit=2)
    assert total == 7 and set(keys) == {f"doc-{i}" for i in range(7)}
    soc2, stotal = walk(h.client, f"{URL}?framework=soc2", h.headers("t1"), items="items", limit=2)
    assert stotal == 5 and set(soc2) == {f"doc-{i}" for i in range(5)}
    first = h.client.get(f"{URL}?limit=1", headers=h.headers("t1")).json()
    assert first["items"][0]["id"] == "doc-6", "newest first"


def test_the_export_list_bounds(h):
    body = h.client.get(URL, headers=h.headers("t1")).json()
    assert (body["limit"], body["offset"], body["total"]) == (100, 0, 7)
    refuses_out_of_range(h.client, URL, h.headers("t1"), max_limit=500)
