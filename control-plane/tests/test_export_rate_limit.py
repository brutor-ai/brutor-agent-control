# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Exports are rate limited per account and per tenant.

An export hands out much at once, so every route whose path has a segment
that starts with `export` is limited (`admin_export`,
`app/middleware/rate_limit.py`) when the caller is authenticated
(`get_current_admin`): a new export route is limited without anyone
remembering to. Held through the admin audit trail's export.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.core.admin_user.dependencies import is_export_route
from tests.admin_endpoint_harness import build_admin_harness

EXPORT = "/v1/admin/users/audit-logs/export"


@pytest.fixture()
def h():
    harness = build_admin_harness([], logger_name="export-limit")
    yield harness
    harness.close()


def test_an_account_gets_ten_exports_a_minute(h):
    headers = h.headers("t1")
    codes = [h.client.get(EXPORT, headers=headers).status_code for _ in range(11)]
    assert codes[:10] == [200] * 10, codes
    assert codes[10] == 429
    r = h.client.get(EXPORT, headers=headers)
    assert r.json()["detail"]["code"] == "rate_limited" and int(r.headers["Retry-After"]) > 0
    # Not an export: not limited.
    assert all(h.client.get("/v1/admin/users/me", headers=headers).status_code == 200 for _ in range(15))


@pytest.mark.parametrize("path,export", [
    ("/v1/admin/proxy-logs/export", True),
    ("/v1/admin/argument-policies/export.yaml", True),
    ("/v1/admin/end-users/export/csv", True),
    ("/v1/admin/ai-systems/{ai_system_id}/documentation/exports", True),
    ("/v1/admin/audit-export/destinations", False),
    ("/v1/admin/users/me", False),
])
def test_what_counts_as_an_export(path, export):
    request = SimpleNamespace(scope={"route": SimpleNamespace(path=path)}, url=SimpleNamespace(path=path))
    assert is_export_route(request) is export
