# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every admin audit row says through which channel and which client the change
was made, over HTTP.

* `channel` is the server's word, from the credential: a sign-in and the
  requests of a script's bearer session are `api_token`, the Admin Console's
  cookie session is `console`, a service account's token is
  `service_account`. A caller cannot name it, and naming it opens nothing.
* `client` is the caller's own label (`X-Brutor-Client`), bounded; an
  illegal one is dropped. It never changes who the row says acted.
* The list, the facets, the suggestions and the download filter on both and
  show both; the download says which of the two is verified.
"""

from __future__ import annotations

import csv
import io
import json

import pytest
from fastapi.testclient import TestClient

from app.api.v1.endpoints.admin.service_accounts import create_service_account_router
from app.database.models.admin import TenantAdminAuditLog
from tests.admin_endpoint_harness import PASSWORD, build_admin_harness

BASE = "/v1/admin/users/audit-logs"
LOGIN = "/v1/admin/users/tenant/login"
CONSOLE = "https://admin.suite.test"
CLI = "brutor/0.12.0 (darwin-arm64; agent=claude-code)"


@pytest.fixture()
def h(monkeypatch):
    monkeypatch.setenv("BRUTOR_CORS_ORIGINS", CONSOLE)
    harness = build_admin_harness([create_service_account_router()], logger_name="audit-attribution")
    from tests.principal_matrix import unlimited_limiter

    harness.app.state.rate_limiter = unlimited_limiter()
    yield harness
    harness.close()


def _rows(h, action, tenant="t1"):
    s = h.Factory()
    try:
        return (
            s.query(TenantAdminAuditLog)
            .filter(TenantAdminAuditLog.tenant_id == tenant, TenantAdminAuditLog.action == action)
            .order_by(TenantAdminAuditLog.timestamp)
            .all()
        )
    finally:
        s.close()


def _sign_in(h, client=None, **headers):
    r = (client or h.client).post(
        LOGIN, json={"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1"}, headers=headers
    )
    assert r.status_code == 200, r.text
    return r


def _bearer(h, **headers):
    return {"Authorization": f"Bearer {_sign_in(h, **headers).json()['access_token']}"}


def _export(h, headers, **params):
    r = h.client.get(f"{BASE}/export", params={"format": "jsonl", **params}, headers=headers)
    assert r.status_code == 200, r.text
    lines = [json.loads(line) for line in r.text.strip().split("\n")]
    return lines[0]["_meta"], lines[1:]


class TestTheChannelIsTheServers:
    def test_a_scripts_sign_in_and_its_requests_are_api_token(self, h):
        headers = _bearer(h, **{"X-Brutor-Client": CLI, "User-Agent": CLI})
        (login,) = _rows(h, "tenant_admin_login")
        assert (login.channel, login.client, login.user_agent) == ("api_token", CLI, CLI)

        h.client.get(f"{BASE}/export", headers={**headers, "X-Brutor-Client": "brutor/0.12.0"})
        (export,) = _rows(h, "export_audit_logs")
        assert (export.channel, export.client) == ("api_token", "brutor/0.12.0")
        assert export.user_agent == "testclient"

    def test_the_console_cookie_session_is_console(self, h):
        browser = TestClient(h.app, base_url="https://testserver", headers={"Origin": CONSOLE})
        _sign_in(h, browser)
        (login,) = _rows(h, "tenant_admin_login")
        assert login.channel == "console" and login.client is None
        r = browser.get(f"{BASE}/export", params={"format": "jsonl"})
        assert r.status_code == 200, r.text
        (export,) = _rows(h, "export_audit_logs")
        assert export.channel == "console"

    def test_a_service_account_token_is_service_account(self, h):
        admin = _bearer(h)
        account = h.client.post(
            "/v1/admin/service-accounts", headers=admin, json={"name": "ci-bot", "permissions": ["admin:audit:read"]}
        ).json()
        token = h.client.post(
            f"/v1/admin/service-accounts/{account['id']}/tokens", headers=admin, json={"name": "deploy"}
        ).json()["token"]
        (created,) = _rows(h, "service_account_created")
        assert created.channel == "api_token"

        # It claims to be the console, from a browser page, as the person.
        r = h.client.get(
            f"{BASE}/export",
            headers={"Authorization": f"Bearer {token}", "X-Brutor-Client": "admin-console", "Origin": CONSOLE,
                     "X-Brutor-Channel": "console"},
        )
        assert r.status_code == 200, r.text
        (export,) = _rows(h, "export_audit_logs")
        assert export.channel == "service_account"
        assert export.client == "admin-console"  # what it said, and only a label
        assert export.admin_id is None and export.details["service_account_id"] == account["id"]

    @pytest.mark.parametrize("forged", [
        {"X-Brutor-Channel": "system"},
        {"X-Brutor-Client": "system"},
        {"X-Brutor-Session-Kind": "cli"},
    ])
    def test_a_header_names_neither_the_channel_nor_the_actor(self, h, forged):
        headers = _bearer(h)
        h.client.get(f"{BASE}/export", headers={**headers, **forged})
        (export,) = _rows(h, "export_audit_logs")
        assert export.channel == "api_token"
        (login,) = _rows(h, "tenant_admin_login")
        assert export.admin_id == login.admin_id

    def test_a_channel_opens_nothing(self, h):
        for headers in ({"X-Brutor-Channel": "system"}, {"X-Brutor-Client": "system"}, {"Origin": CONSOLE}):
            r = h.client.post(f"{BASE}/search", json={}, headers=headers)
            assert r.status_code == 401, r.text

    def test_a_refused_sign_in_is_attributed_too(self, h):
        r = h.client.post(
            LOGIN, json={"username": "admin_t1", "password": "wrong", "tenant_id": "t1"},
            headers={"X-Brutor-Client": CLI},
        )
        assert r.status_code == 401
        (failed,) = _rows(h, "tenant_admin_login_failed")
        assert (failed.channel, failed.client, failed.success) == ("api_token", CLI, False)


class TestTheClientIsBounded:
    @pytest.mark.parametrize("label", [
        b"x" * 129, b"brutor\x1b[31m", b"<b>cli</b>", "clié".encode("latin-1"),
    ])
    def test_an_illegal_label_is_dropped_and_the_row_still_written(self, h, label):
        headers = _bearer(h)
        h.client.get(f"{BASE}/export", headers={**headers, "X-Brutor-Client": label})
        (export,) = _rows(h, "export_audit_logs")
        assert export.client is None and export.channel == "api_token"

    def test_a_long_user_agent_is_bounded(self, h):
        _sign_in(h, **{"User-Agent": "u" * 4000})
        (login,) = _rows(h, "tenant_admin_login")
        assert login.user_agent == "u" * 512


@pytest.fixture()
def seeded(h):
    """Rows of three channels and two clients in t1, and one in t2."""
    import uuid
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)

    def seed(s):
        for tenant, channel, client, action in (
            ("t1", "console", None, "probe_a"),
            ("t1", "cli", "brutor/0.12.0", "probe_b"),
            ("t1", "cli", "brutor/0.12.0; agent=claude-code", "probe_c"),
            ("t1", "service_account", "terraform/1.9", "probe_d"),
            ("t2", "cli", "t2-only-client/1.0", "probe_e"),
        ):
            s.add(TenantAdminAuditLog(
                id=uuid.uuid4().hex[:32], tenant_id=tenant, action=action, resource_type="probe",
                success=True, channel=channel, client=client, timestamp=now,
            ))

    h.seed(seed)
    return h


def _search(h, **body):
    r = h.client.post(f"{BASE}/search", json={"resource_types": ["probe"], **body}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.json()


class TestTheTrailShowsAndFilters:
    def test_the_list_shows_both(self, seeded):
        logs = {row["action"]: row for row in _search(seeded)["logs"]}
        assert logs["probe_c"]["channel"] == "cli"
        assert logs["probe_c"]["client"] == "brutor/0.12.0; agent=claude-code"
        assert logs["probe_a"]["client"] is None

    def test_the_list_filters_on_channel_and_client(self, seeded):
        assert {r["action"] for r in _search(seeded, channels=["cli"])["logs"]} == {"probe_b", "probe_c"}
        assert {r["action"] for r in _search(seeded, channels=["console", "service_account"])["logs"]} == {
            "probe_a", "probe_d"}
        assert {r["action"] for r in _search(seeded, clients=["terraform/1.9"])["logs"]} == {"probe_d"}
        assert _search(seeded, channels=["cli"], clients=["terraform/1.9"])["total"] == 0

    def test_free_text_finds_a_client(self, seeded):
        assert {r["action"] for r in _search(seeded, q="claude-code")["logs"]} == {"probe_c"}

    def test_an_unknown_channel_is_refused(self, seeded):
        r = seeded.client.post(f"{BASE}/search", json={"channels": ["root"]}, headers=seeded.headers("t1"))
        assert r.status_code == 422 and "root" in r.text

    def test_the_facets_count_both_in_the_tenant_only(self, seeded):
        r = seeded.client.post(
            f"{BASE}/facets", json={"resource_types": ["probe"], "fields": ["channel", "client"]},
            headers=seeded.headers("t1"),
        )
        assert r.status_code == 200, r.text
        facets = r.json()["facets"]
        assert {f["value"]: f["count"] for f in facets["channel"]} == {"cli": 2, "console": 1, "service_account": 1}
        assert {f["value"] for f in facets["client"]} == {
            "brutor/0.12.0", "brutor/0.12.0; agent=claude-code", "terraform/1.9"}

    def test_every_facet_by_default_includes_both(self, seeded):
        r = seeded.client.post(f"{BASE}/facets", json={"resource_types": ["probe"]}, headers=seeded.headers("t1"))
        assert {"channel", "client"} <= set(r.json()["facets"])

    def test_a_client_is_suggested(self, seeded):
        r = seeded.client.post(
            f"{BASE}/suggest", json={"field": "client", "prefix": "brutor"}, headers=seeded.headers("t1")
        )
        assert r.status_code == 200, r.text
        assert {s["value"] for s in r.json()["suggestions"]} == {
            "brutor/0.12.0", "brutor/0.12.0; agent=claude-code"}

    def test_the_download_filters_shows_and_says_what_is_verified(self, seeded):
        meta, rows = _export(seeded, seeded.headers("t1"), channels=["cli"], resource_types=["probe"])
        assert {r["action"] for r in rows} == {"probe_b", "probe_c"}
        assert all(r["channel"] == "cli" for r in rows)
        assert meta["filters"]["channels"] == ["cli"]
        assert set(meta["attribution"]) == {"channel", "client"}
        assert "verified" in meta["attribution"]["channel"]
        assert "self-reported" in meta["attribution"]["client"]

        _, rows = _export(seeded, seeded.headers("t1"), clients=["terraform/1.9"])
        assert [r["action"] for r in rows if r["action"].startswith("probe")] == ["probe_d"]

    def test_the_csv_download_has_both_columns(self, seeded):
        r = seeded.client.get(
            f"{BASE}/export", params={"format": "csv", "channels": ["service_account"]}, headers=seeded.headers("t1")
        )
        assert r.status_code == 200, r.text
        body = "\n".join(line for line in r.text.splitlines() if not line.startswith("#"))
        rows = list(csv.DictReader(io.StringIO(body)))
        assert rows and {"channel", "client"} <= set(rows[0])
        assert [(r["channel"], r["client"]) for r in rows] == [("service_account", "terraform/1.9")]

    def test_an_unknown_channel_is_refused_by_the_download(self, seeded):
        r = seeded.client.get(f"{BASE}/export", params={"channels": ["root"]}, headers=seeded.headers("t1"))
        assert r.status_code == 422


def test_a_row_written_outside_a_request_is_the_systems(h):
    """A sweep or a command on the server builds its row itself: with no
    request, the row is the system's."""
    from datetime import datetime, timezone

    def seed(s):
        s.add(TenantAdminAuditLog(id="sweep-1", tenant_id="t1", action="probe_sweep", success=True,
                                  timestamp=datetime.now(timezone.utc)))

    h.seed(seed)
    (row,) = _rows(h, "probe_sweep")
    assert (row.channel, row.client) == ("system", None)
