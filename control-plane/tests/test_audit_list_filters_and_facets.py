# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The audit list (`GET /v1/admin/users/audit-logs`, which the CLI pages through)
filters as the search, the facets and the download do: on channel and client
among the rest, OR within one filter and AND across them, and `total` counts
the filtered rows so the pages still add up. The facets answer is typed.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.database.models.admin import TenantAdmin, TenantAdminAuditLog
from tests.admin_endpoint_harness import build_admin_harness
from tests.response_fidelity import assert_answer_declared, assert_every_answer_kept, served_answers

AUDIT = "/v1/admin/users/audit-logs"
FACETS = "/v1/admin/users/audit-logs/facets"
NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)

ROWS = (
    # tenant, channel, client, action, success, admin, hours before NOW
    ("t1", "console", None, "probe_a", True, None, 1),
    ("t1", "cli", "brutor-cli/0.12.0", "probe_b", True, None, 2),
    ("t1", "cli", "brutor-cli/0.12.0; agent=claude-code", "probe_c", False, "admin_t1", 3),
    ("t1", "service_account", "terraform/1.9", "probe_d", True, None, 30),
    ("t2", "cli", "brutor-cli/0.12.0", "probe_e", True, "admin_t2", 1),
)


@pytest.fixture()
def h():
    harness = build_admin_harness([], logger_name="audit-list-filters")

    def seed(s):
        ids = {a.username: a.id for a in s.query(TenantAdmin).all()}
        for i, (tenant, channel, client, action, ok, admin, hours) in enumerate(ROWS):
            s.add(TenantAdminAuditLog(
                id=f"{tenant}-{i}-{uuid.uuid4().hex[:6]}", tenant_id=tenant, admin_id=ids.get(admin),
                action=action,
                resource_type="probe", resource_id=f"r{i}", success=ok, details={}, channel=channel,
                client=client, request_method="POST", request_path="/v1/probe",
                timestamp=NOW - timedelta(hours=hours),
            ))

    harness.seed(seed)
    yield harness
    harness.close()


def _list(h, **params):
    r = h.client.get(AUDIT, params={"resource_types": ["probe"], **params}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.json()


def _admin_id(h, username):
    s = h.Factory()
    try:
        return s.query(TenantAdmin).filter(TenantAdmin.username == username).one().id
    finally:
        s.close()


def _actions(page):
    return {row["action"] for row in page["logs"]}


class TestTheListFilters:
    def test_on_channel_or_within_and_across(self, h):
        assert _actions(_list(h, channels=["cli"])) == {"probe_b", "probe_c"}
        assert _actions(_list(h, channels=["console", "service_account"])) == {"probe_a", "probe_d"}
        assert _actions(_list(h, channels=["cli"], clients=["terraform/1.9"])) == set()

    def test_on_client_exactly(self, h):
        assert _actions(_list(h, clients=["brutor-cli/0.12.0"])) == {"probe_b"}
        assert _actions(_list(h, clients=["brutor-cli"])) == set()

    def test_on_the_other_shared_filters(self, h):
        assert _actions(_list(h, actions=["probe_a", "probe_d"])) == {"probe_a", "probe_d"}
        assert _actions(_list(h, admin_ids=[_admin_id(h, "admin_t1")])) == {"probe_c"}
        assert _actions(_list(h, admin_ids=[_admin_id(h, "admin_t2")])) == set()
        assert _actions(_list(h, success="false")) == {"probe_c"}
        assert _actions(_list(h, q="claude-code")) == {"probe_c"}
        start = (NOW - timedelta(hours=2, minutes=30)).isoformat()
        assert _actions(_list(h, start_time=start)) == {"probe_a", "probe_b"}
        end = (NOW - timedelta(hours=10)).isoformat()
        assert _actions(_list(h, end_time=end)) == {"probe_d"}

    def test_another_tenants_rows_never_match(self, h):
        page = _list(h, channels=["cli"], clients=["brutor-cli/0.12.0"])
        assert _actions(page) == {"probe_b"} and page["total"] == 1

    def test_total_counts_the_filtered_rows_and_the_pages_add_up(self, h):
        whole = _list(h, channels=["cli", "service_account"])
        assert whole["total"] == 3
        ids, offset = [], 0
        while offset < 3:
            page = _list(h, channels=["cli", "service_account"], limit=2, offset=offset)
            assert page["total"] == 3
            ids += [row["id"] for row in page["logs"]]
            offset += 2
        assert ids == [row["id"] for row in whole["logs"]]

    def test_an_unknown_channel_is_refused(self, h):
        r = h.client.get(AUDIT, params={"channels": ["root"]}, headers=h.headers("t1"))
        assert r.status_code == 422 and "root" in r.text

    def test_a_client_label_longer_than_the_column_is_refused(self, h):
        r = h.client.get(AUDIT, params={"clients": ["x" * 1000]}, headers=h.headers("t1"))
        assert r.status_code == 422

    def test_the_applied_filters_are_stated_and_the_answer_declared(self, h):
        headers = h.headers("t1")
        with served_answers() as rec:
            r = h.client.get(
                AUDIT, params={"channels": ["cli"], "clients": ["brutor-cli/0.12.0"], "resource_types": ["probe"]},
                headers=headers,
            )
        assert r.status_code == 200, r.text
        assert_every_answer_kept(rec)
        assert_answer_declared(h.app, "GET", AUDIT, r.json())
        applied = {k: v for k, v in r.json()["filters_applied"].items() if v is not None}
        assert applied == {"channels": ["cli"], "clients": ["brutor-cli/0.12.0"], "resource_types": ["probe"]}

    def test_the_operation_declares_the_filters(self, h):
        params = {p["name"] for p in h.app.openapi()["paths"][AUDIT]["get"]["parameters"]}
        assert {"channels", "clients", "admin_ids", "actions", "resource_types", "ip_addresses",
                "request_methods", "success", "hours_ago", "start_time", "end_time", "q"} <= params


class TestTheFacetsAnswerIsTyped:
    def test_it_keeps_and_declares_every_member(self, h):
        headers = h.headers("t1")
        with served_answers() as rec:
            r = h.client.post(FACETS, json={"resource_types": ["probe"]}, headers=headers)
        assert r.status_code == 200, r.text
        assert_every_answer_kept(rec)
        assert_answer_declared(h.app, "POST", FACETS, r.json())
        facets = r.json()["facets"]
        assert {f["value"]: f["count"] for f in facets["channel"]} == {"cli": 2, "console": 1, "service_account": 1}
        assert {f["value"]: f["count"] for f in facets["success"]} == {True: 3, False: 1}

    def test_the_schema_is_named(self, h):
        schema = h.app.openapi()["paths"][FACETS]["post"]["responses"]["200"]["content"]["application/json"]["schema"]
        assert schema == {"$ref": "#/components/schemas/AuditLogFacets"}
