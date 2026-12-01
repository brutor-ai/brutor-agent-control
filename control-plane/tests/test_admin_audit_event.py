# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The admin audit event: what one record of an administrator's change holds.

`app.services.admin_audit` builds it: the state of the target before and
after the change, the fields that changed, the request it came in on and the
outcome. A secret never reaches the trail, not even as a changed value: the
change is listed, its values are not.
"""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

from app.services import admin_audit


def test_changes_lists_only_what_differs():
    before = {"a": 1, "b": "x", "c": None}
    after = {"a": 1, "b": "y", "d": True}
    assert admin_audit.changes(before, after) == {
        "b": {"before": "x", "after": "y"},
        "d": {"before": None, "after": True},
    }


def test_a_missing_key_and_a_null_are_the_same_state():
    assert admin_audit.changes({"c": None}, {}) == {}


def test_creation_and_deletion_list_every_field():
    assert admin_audit.changes(None, {"a": 1}) == {"a": {"before": None, "after": 1}}
    assert admin_audit.changes({"a": 1}, None) == {"a": {"before": 1, "after": None}}
    assert admin_audit.changes(None, None) == {}


def test_secrets_are_redacted_everywhere_but_their_change_is_listed():
    event = admin_audit.event(
        before={"name": "n", "client_secret": "old-s3cret", "nested": {"api_key": "k1"}},
        after={"name": "n", "client_secret": "new-s3cret", "nested": {"api_key": "k2"}},
        request_id="r1",
    )
    text = repr(event)
    for secret in ("old-s3cret", "new-s3cret", "k1", "k2"):
        assert secret not in text
    assert event["changes"]["client_secret"] == {"before": admin_audit.REDACTED, "after": admin_audit.REDACTED}
    assert event["changes"]["nested"]["before"] == {"api_key": admin_audit.REDACTED}
    assert "name" not in event["changes"]
    assert event["outcome"] == "succeeded"
    assert event["request_id"] == "r1"


def test_a_snapshot_is_json_shaped():
    row = SimpleNamespace(to_dict=lambda: {"at": datetime(2026, 1, 2, tzinfo=timezone.utc), "n": 1, "s": {1, 2}})
    snap = admin_audit.snapshot(row)
    assert snap == {"at": "2026-01-02T00:00:00+00:00", "n": 1, "s": [1, 2]}


def test_a_snapshot_of_a_mapped_row_without_to_dict_reads_its_columns():
    from app.database.models.admin import TenantRolePermission

    assert not hasattr(TenantRolePermission, "to_dict")
    snap = admin_audit.snapshot(TenantRolePermission(id="p", role_id="r", permission="x:y"))
    assert snap == {"id": "p", "role_id": "r", "permission": "x:y", "created_at": None}


def _request(headers=None):
    return SimpleNamespace(headers=headers or {}, state=SimpleNamespace())


def test_the_request_id_is_the_callers_when_it_is_well_formed():
    assert admin_audit.request_id(_request({"x-request-id": "abc-123_./:"})) == "abc-123_./:"


def test_a_malformed_or_missing_request_id_is_replaced_once_per_request():
    for headers in ({}, {"x-request-id": "x" * 200}, {"x-request-id": "bad id\n"}):
        request = _request(headers)
        first = admin_audit.request_id(request)
        assert first and first != headers.get("x-request-id")
        assert admin_audit.request_id(request) == first


def test_every_record_names_its_request_and_outcome_even_one_written_directly():
    """A route that writes its record with `UnifiedAdminAuditLogger.log`
    rather than `record()` still files the request id and the outcome."""
    from app.database.models.admin import TenantAdminAuditLog
    from app.middleware.request_id import RequestIdMiddleware
    from tests.admin_endpoint_harness import build_admin_harness

    h = build_admin_harness([])
    try:
        h.app.add_middleware(RequestIdMiddleware)
        r = h.client.post("/v1/admin/users/roles", json={"name": "Reviewer", "description": "d", "permissions": []},
                          headers={**h.headers("t1"), "X-Request-ID": "legacy-1"})
        assert r.status_code in (200, 201), r.text
        assert r.headers["X-Request-ID"] == "legacy-1"
        s = h.Factory()
        try:
            rows = [row.details for row in s.query(TenantAdminAuditLog).all() if (row.details or {}).get("request_id") == "legacy-1"]
        finally:
            s.close()
        assert rows and all(d["outcome"] == "succeeded" for d in rows)
    finally:
        h.close()
