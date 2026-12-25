# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""`GET /v1/admin/audit/chains` is a paged list.

The control plane passes `limit` and `offset` through to the core's
`GET /v1/audit/chains` and answers the core's page as it is:
`{chains, total, limit, offset}`. Every chain past the first page is
reachable, and the total says how many there are.
"""

from __future__ import annotations

import httpx
import pytest


@pytest.fixture()
def pg_url():
    from tests.admin_endpoint_harness import throwaway_pg_database

    yield from throwaway_pg_database("audit_chain_pages")


@pytest.fixture()
def core(monkeypatch):
    """A stand-in core holding chains `c-11` .. `c-0`; records each query."""
    from app.api.v1.endpoints.admin import audit_chain
    from app.services.first_party_http import first_party_client

    chains = [f"c-{i}" for i in range(11, -1, -1)]
    seen: list[dict] = []

    def answer(request: httpx.Request) -> httpx.Response:
        q = dict(request.url.params)
        seen.append(q)
        limit, offset = int(q["limit"]), int(q["offset"])
        return httpx.Response(200, json={
            "chains": chains[offset:offset + limit], "total": len(chains), "limit": limit, "offset": offset,
        })

    def client(name, **kw):
        return first_party_client(name, transport=httpx.MockTransport(answer), **kw)

    monkeypatch.setattr(audit_chain, "first_party_client", client)
    monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", "http://core-gateway.internal:8100")
    return chains, seen


@pytest.fixture()
def h(pg_url):
    from app.api.v1.endpoints.admin.audit_chain import create_audit_chain_router
    from app.core.logging_system import BrutorLogger
    from tests.admin_endpoint_harness import build_admin_harness
    from tests.principal_matrix import community_principals

    harness = build_admin_harness([create_audit_chain_router(BrutorLogger("t"))], database_url=pg_url)
    # An installation without a system administrator: its administrator is the
    # operator, whose the chains are (beside one: test_system_area_tenant_isolation.py).
    with community_principals():
        yield harness
    harness.close()


URL = "/v1/admin/audit/chains"


def test_every_chain_is_reachable_page_by_page(h, core):
    chains, seen = core
    got: list[str] = []
    offset = 0
    while True:
        r = h.client.get(f"{URL}?limit=5&offset={offset}", headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["total"] == 12 and body["limit"] == 5 and body["offset"] == offset
        got.extend(body["chains"])
        offset += 5
        if offset >= body["total"]:
            break
    assert got == chains
    assert [q["offset"] for q in seen] == ["0", "5", "10"], "the offset reaches the core"


def test_the_default_page_and_its_bounds(h, core):
    _chains, seen = core
    r = h.client.get(URL, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert (r.json()["limit"], r.json()["offset"]) == (100, 0)
    assert seen[-1] == {"limit": "100", "offset": "0"}
    for bad in ("limit=0", "limit=1001", "offset=-1"):
        assert h.client.get(f"{URL}?{bad}", headers=h.headers("t1")).status_code == 422, bad


def test_the_route_declares_the_page_model():
    from app.api.v1.endpoints.admin.audit_chain import AuditChainListResponse, create_audit_chain_router
    from app.core.logging_system import BrutorLogger

    route = next(r for r in create_audit_chain_router(BrutorLogger("t")).routes if r.path.endswith("/chains"))
    assert route.response_model is AuditChainListResponse
    assert set(AuditChainListResponse.model_fields) == {"chains", "total", "limit", "offset"}
