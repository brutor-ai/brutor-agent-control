# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The two session lists are paged: `limit` and `offset` in, the page with
the `total` of every matching session out.

- `GET /v1/admin/system/sessions?kind=admin|portal|api_key`
- `GET /v1/admin/users/tenant/sessions`

Every session past the first page is reachable, the pages neither repeat nor
skip a row (each order ends on a unique column), and the caller's own
session is named on every page, not only the page it falls on. Runs on
SQLite and, with `BRUTOR_PG_TESTS=1`, on Postgres.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

N = 7


@pytest.fixture()
def pg_url():
    from tests.admin_endpoint_harness import throwaway_pg_database

    yield from throwaway_pg_database("session_pages")


@pytest.fixture()
def h(pg_url):
    from app.api.v1.endpoints.admin.system_ops import create_system_ops_router
    from app.core.logging_system import BrutorLogger
    from tests.admin_endpoint_harness import build_admin_harness

    harness = build_admin_harness([create_system_ops_router(BrutorLogger("t"))], database_url=pg_url)
    yield harness
    harness.close()


def _now():
    return datetime.now(timezone.utc)


def _admin_id(s, tenant="t1"):
    from app.database.models.admin import TenantAdmin

    return s.query(TenantAdmin).filter(TenantAdmin.username == f"admin_{tenant}").one().id


def _seed(h):
    from app.database.models.admin import TenantAdminSession
    from app.database.models.api_key import APIKey
    from app.database.models.proxy_log import ProxyLog

    def fn(s):
        admin = _admin_id(s)
        for i in range(N):
            # Two rows share each instant: the order's last column breaks the tie.
            at = _now() - timedelta(minutes=10 + i // 2)
            s.add(TenantAdminSession(
                id=f"sess-{i}", tenant_id="t1", admin_id=admin, token_hash=f"h-{i}",
                created_at=at, last_activity=at, expires_at=_now() + timedelta(hours=1), is_active=True,
            ))
            s.add(APIKey(
                id=f"key-{i}", tenant_id="t1", name=f"Key {i}", key_hash=f"kh-{i}", key_prefix=f"bru_{i:04d}",
                scope="tenant", enabled=True, revoked=False, created_at=at, last_used_at=at,
            ))
            s.add(ProxyLog(
                id=f"pl-{i}", tenant_id="t1", timestamp=at, proxy_type="llm", http_method="POST",
                endpoint="/v1/proxy/llm/chat/completions", success=True, end_user_session_id=f"portal-{i}",
                idp_user_id=f"u-{i}",
            ))
        # Another tenant's rows never count.
        s.add(ProxyLog(
            id="pl-other", tenant_id="t2", timestamp=_now(), proxy_type="llm", http_method="POST",
            endpoint="/v1/proxy/llm/chat/completions", success=True, end_user_session_id="portal-other",
        ))
        # A row without a session id is no session, and is not counted either.
        s.add(ProxyLog(
            id="pl-blank", tenant_id="t1", timestamp=_now(), proxy_type="llm", http_method="POST",
            endpoint="/v1/proxy/llm/chat/completions", success=True, end_user_session_id="",
        ))

    h.seed(fn)


def _walk(h, url, key, *, limit=3):
    ids, totals, offset = [], set(), 0
    sep = "&" if "?" in url else "?"
    while True:
        r = h.client.get(f"{url}{sep}limit={limit}&offset={offset}", headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        body = r.json()
        assert (body["limit"], body["offset"]) == (limit, offset)
        totals.add(body["total"])
        page = body[key]
        assert len(page) <= limit
        ids.extend(x["id"] for x in page)
        offset += limit
        if offset >= body["total"]:
            return ids, totals


@pytest.mark.parametrize("kind,prefix", [("admin", "sess-"), ("api_key", "key-"), ("portal", "portal-")])
def test_every_session_of_a_kind_is_reachable_page_by_page(h, kind, prefix):
    _seed(h)
    h.headers("t1")  # signs in: the admin's own session is one more live row
    ids, totals = _walk(h, f"/v1/admin/system/sessions?kind={kind}", "items")
    seeded = [f"{prefix}{i}" for i in range(N)]
    assert len(ids) == len(set(ids)), "no row is on two pages"
    assert set(seeded) <= set(ids), "every seeded session is on some page"
    assert len(totals) == 1 and totals.pop() == len(ids), "the total counts every session, not the page"
    if kind == "portal":
        assert set(ids) == set(seeded), "no other tenant's and no blank session"


def test_the_system_session_page_bounds(h):
    base = "/v1/admin/system/sessions?kind=admin"
    r = h.client.get(base, headers=h.headers("t1"))
    assert (r.json()["limit"], r.json()["offset"]) == (50, 0)
    for bad in ("limit=0", "limit=501", "offset=-1"):
        assert h.client.get(f"{base}&{bad}", headers=h.headers("t1")).status_code == 422, bad


def test_every_tenant_admin_session_is_reachable_and_the_callers_own_is_named(h):
    _seed(h)
    h.headers("t1")
    ids, totals = _walk(h, "/v1/admin/users/tenant/sessions", "sessions")
    assert len(ids) == len(set(ids))
    assert {f"sess-{i}" for i in range(N)} <= set(ids)
    assert totals == {len(ids)}

    # The caller's session is the newest; on the last page it is not listed,
    # and it is still the one the page names as current.
    last = h.client.get(f"/v1/admin/users/tenant/sessions?limit=3&offset={len(ids) - 1}", headers=h.headers("t1"))
    body = last.json()
    assert body["current_session_id"] is not None
    assert body["current_session_id"] not in [x["id"] for x in body["sessions"]]
    first = h.client.get("/v1/admin/users/tenant/sessions?limit=1", headers=h.headers("t1")).json()
    assert first["sessions"][0]["id"] == body["current_session_id"]
    assert first["sessions"][0]["is_current"] is True


def test_the_tenant_admin_session_page_bounds(h):
    url = "/v1/admin/users/tenant/sessions"
    r = h.client.get(url, headers=h.headers("t1"))
    assert (r.json()["limit"], r.json()["offset"]) == (200, 0)
    for bad in ("limit=0", "limit=1001", "offset=-1"):
        assert h.client.get(f"{url}?{bad}", headers=h.headers("t1")).status_code == 422, bad


def test_the_session_routes_declare_their_page_models():
    from app.api.v1.endpoints.admin.admin_rbac import create_admin_users_router
    from app.api.v1.endpoints.admin.system_ops import create_system_ops_router
    from app.api.v1.models.admin.admin_rbac import TenantAdminSessionListResponse
    from app.api.v1.models.admin.system_ops_sessions import SessionListResponse
    from app.core.logging_system import BrutorLogger

    log = BrutorLogger("t")
    sys_route = next(r for r in create_system_ops_router(log).routes if r.path.endswith("/sessions") and "GET" in r.methods)
    assert sys_route.response_model is SessionListResponse
    assert {"items", "total", "limit", "offset"} <= set(SessionListResponse.model_fields)
    rbac = next(r for r in create_admin_users_router(log).routes if r.path.endswith("/tenant/sessions"))
    assert rbac.response_model is TenantAdminSessionListResponse
    assert {"sessions", "total", "limit", "offset", "current_session_id"} <= set(
        TenantAdminSessionListResponse.model_fields
    )
