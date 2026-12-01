# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The OAuth token list: what its counts count and how it pages.

- The summary counts every token of the tenant that the server, IdP and user
  filters match, in every status. The status filter narrows the rows, never the
  counts (the console's buckets are that filter: one click must not zero the
  others).
- The status filter is applied before the limit: `?status=active&limit=3`
  answers three active tokens when there are three, however many newer tokens
  of other statuses exist.
- `total` is how many tokens every filter matches; `limit` and `offset` page
  through them (newest first, then id), so every token is reachable.
- The database's classification is the one `_diagnose` gives, state by state.
"""

from __future__ import annotations

import itertools
from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.admin import oauth_tokens as module
from app.api.v1.endpoints.admin.oauth_tokens import create_admin_oauth_tokens_router
from app.core.logging_system import BrutorLogger
from app.database.models.idp_server import IdPServer
from app.database.models.mcp_server import MCPServer
from app.database.models.oauth_token import OAuthToken
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.encryption_stub import RowBoundSurface

BASE = "/v1/admin/oauth-tokens"
_ids = itertools.count()


class FakeEncryption(RowBoundSurface):
    def encrypt(self, value):
        return f"enc::{value}"

    def decrypt(self, value):
        return value.removeprefix("enc::")


def _idp(tenant, idp_id, *, enabled=True):
    return IdPServer(id=idp_id, tenant_id=tenant, name=idp_id, issuer=f"https://{idp_id}.example",
                     type="manual", enabled=enabled, token_endpoint_auth_methods=[], scopes_supported=[],
                     response_types_supported=[], grant_types_supported=[])


@pytest.fixture()
def h():
    log = BrutorLogger("test-oauth-token-counts")
    for url in throwaway_pg_database("oauth_token_counts"):
        harness = build_admin_harness([create_admin_oauth_tokens_router(log, FakeEncryption())], database_url=url)

        def seed(s):
            for tid in ("t1", "t2"):
                s.add(MCPServer(id=f"srv-{tid}", tenant_id=tid, name=f"srv-{tid}", base_url="https://mcp.example"))
                s.add(MCPServer(id=f"srv2-{tid}", tenant_id=tid, name=f"srv2-{tid}", base_url="https://mcp.example"))
                s.add(_idp(tid, f"idp-{tid}"))
                s.add(_idp(tid, f"idp-off-{tid}", enabled=False))
            # An IdP id of t2's that a t1 token names: not t1's IdP.
            s.add(_idp("t2", "idp-shared-name"))

        harness.seed(seed)
        yield harness
        harness.close()


def _token(h, tenant="t1", *, state="active", server=None, user="1", created_offset=0) -> int:
    now = datetime.now(timezone.utc)
    hours, refresh, revoked, idp = 1, None, False, f"idp-{tenant}"
    if state == "expired_with_refresh":
        hours, refresh = -1, "enc::r"
    elif state == "expired_no_refresh":
        hours = -1
    elif state == "expired_empty_refresh":
        hours, refresh = -1, ""
    elif state == "revoked":
        revoked = True
    elif state == "idp_unavailable":
        idp = f"idp-off-{tenant}"
    elif state == "idp_missing":
        idp = "idp-gone"
    elif state == "idp_of_another_tenant":
        idp = "idp-shared-name"
    s = h.Factory()
    try:
        t = OAuthToken(
            tenant_id=tenant, gateway_user_id=user, idp_user_id=f"u{next(_ids)}",
            mcp_server_id=server or f"srv-{tenant}", idp_id=idp, encrypted_access_token="enc::a",
            encrypted_refresh_token=refresh, token_type="Bearer",
            expires_at=now + timedelta(hours=hours),
            revoked=revoked, revoked_at=now if revoked else None,
            created_at=now + timedelta(seconds=created_offset),
        )
        s.add(t)
        s.commit()
        return t.id
    finally:
        s.close()


def _get(h, query=""):
    r = h.client.get(f"{BASE}{query}", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.json()


MIX = {"active": 2, "expired_with_refresh": 1, "expired_no_refresh": 1, "revoked": 3, "idp_unavailable": 1}


def _seed_mix(h):
    for state, n in MIX.items():
        for _ in range(n):
            _token(h, state=state)
    _token(h, "t2")  # another tenant's: counted nowhere


class TestCounts:
    def test_the_summary_counts_every_status_whatever_the_status_filter(self, h):
        _seed_mix(h)
        expected = {**MIX, "total": sum(MIX.values())}
        for status in (None, *module.ALL_STATUSES):
            body = _get(h, f"?status={status}" if status else "")
            summary = {k: body["summary"][k] for k in expected}
            assert summary == expected, status
            assert all(t["status"] == status for t in body["tokens"]) if status else True

    def test_the_summary_follows_the_server_idp_and_user_filters(self, h):
        _token(h, state="active")
        _token(h, state="revoked", server="srv2-t1")
        _token(h, state="active", user="2")
        assert _get(h, "?mcp_server_id=srv2-t1")["summary"]["total"] == 1
        assert _get(h, "?mcp_server_id=srv2-t1")["summary"]["revoked"] == 1
        assert _get(h, "?gateway_user_id=2")["summary"]["total"] == 1
        assert _get(h, "?idp_id=idp-t1")["summary"]["total"] == 3

    def test_the_summary_is_not_cut_by_the_limit(self, h):
        _seed_mix(h)
        assert _get(h, "?limit=1")["summary"]["total"] == sum(MIX.values())


class TestPage:
    def test_the_status_filter_is_applied_before_the_limit(self, h):
        old_active = [_token(h, state="active", created_offset=-60 - i) for i in range(3)]
        for i in range(5):
            _token(h, state="revoked", created_offset=i)  # newer than every active one
        body = _get(h, "?status=active&limit=3")
        assert sorted(t["id"] for t in body["tokens"]) == sorted(old_active)

    def test_total_counts_what_every_filter_matches_before_the_page(self, h):
        _seed_mix(h)
        body = _get(h, "?status=revoked&limit=2")
        assert len(body["tokens"]) == 2
        assert body["total"] == MIX["revoked"]
        assert _get(h)["total"] == sum(MIX.values())

    def test_every_token_is_reachable_page_by_page(self, h):
        from tests.page_walk import walk

        _seed_mix(h)
        # Two tokens created in one instant: the id ends the order.
        for _ in range(2):
            _token(h, state="revoked", created_offset=-500)
        keys, total = walk(h.client, BASE, h.headers("t1"), items="tokens", limit=3)
        assert total == sum(MIX.values()) + 2
        revoked, rtotal = walk(h.client, f"{BASE}?status=revoked", h.headers("t1"), items="tokens", limit=2)
        assert rtotal == MIX["revoked"] + 2 and set(revoked) <= set(keys)

    def test_the_page_bounds_are_refused_not_clamped(self, h):
        from tests.page_walk import refuses_out_of_range

        body = _get(h)
        assert (body["limit"], body["offset"]) == (200, 0)
        refuses_out_of_range(h.client, BASE, h.headers("t1"), max_limit=1000)

    def test_rows_are_newest_first(self, h):
        ids = [_token(h, created_offset=i) for i in range(4)]
        assert [t["id"] for t in _get(h)["tokens"]] == list(reversed(ids))


class TestClassificationAgrees:
    @pytest.mark.parametrize(
        "state,expected",
        [
            ("active", "active"),
            ("expired_with_refresh", "expired_with_refresh"),
            ("expired_no_refresh", "expired_no_refresh"),
            ("expired_empty_refresh", "expired_no_refresh"),
            ("revoked", "revoked"),
            ("idp_unavailable", "idp_unavailable"),
            ("idp_missing", "idp_unavailable"),
            ("idp_of_another_tenant", "idp_unavailable"),
        ],
    )
    def test_the_database_classifies_as_the_diagnosis_does(self, h, state, expected):
        tid = _token(h, state=state)
        body = _get(h, f"?status={expected}")
        row = {t["id"]: t for t in body["tokens"]}[tid]
        assert row["status"] == expected
        assert body["summary"][expected] == 1
        assert body["total"] == 1


def test_the_module_does_not_call_itself_read_only():
    doc = module.__doc__ or ""
    assert "Read-only" not in doc and "future iteration" not in doc
    assert "revoke" in doc.lower()
