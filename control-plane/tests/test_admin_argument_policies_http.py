# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Argument policies over HTTP: CRUD, group binding, tenant
isolation and permission denial. The core enforces these at runtime, so a row that
is wrong here is a control that is wrong everywhere.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.argument_policies import create_argument_policies_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.argument_policy import ArgumentPolicy
from app.database.models.tenant import Tenant
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database, patch_at_current_revision

BASE = "/v1/admin/argument-policies"
_n = {"i": 0}


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("arg_policies"):
        harness = build_admin_harness(
            [create_argument_policies_router(BrutorLogger("test-arg-policies"))], database_url=url
        )
        yield harness
        harness.close()


def _body(**over) -> dict:
    _n["i"] += 1
    return {
        "name": f"policy-{_n['i']}",
        "surface": "mcp_input",
        "target": "server:db/query",
        "argument_key": "sql",
        "analyzer": "sql",
        "rules": [{"deny_if": "writes", "message": "no writes"}],
        **over,
    }


def _policy(h, tenant: str = "t1", **over) -> dict:
    r = h.client.post(BASE, json=_body(**over), headers=h.headers(tenant))
    assert r.status_code == 201, r.text
    return r.json()


def _row(h, policy_id: str):
    s = h.Factory()
    try:
        p = s.get(ArgumentPolicy, policy_id)
        if p is None:
            return None
        return {
            "name": p.name, "enabled": p.enabled, "analyzer": p.analyzer, "rules": p.rules,
            "severity": p.severity, "tenant_id": p.tenant_id, "description": p.description,
            "groups": sorted(g.id for g in p.groups),
        }
    finally:
        s.close()


def _by_name(h, tenant: str, name: str):
    s = h.Factory()
    try:
        return s.query(ArgumentPolicy).filter_by(tenant_id=tenant, name=name).first()
    finally:
        s.close()


def _audited(h, tenant: str, action: str) -> int:
    s = h.Factory()
    try:
        return s.query(TenantAdminAuditLog).filter_by(tenant_id=tenant, action=action).count()
    finally:
        s.close()


class TestIsolation:
    def test_another_tenants_policy_looks_absent_on_every_route(self, h):
        p = _policy(h, "t2")
        t1 = h.headers("t1")
        assert h.client.get(f"{BASE}/{p['id']}", headers=t1).status_code == 404
        assert patch_at_current_revision(h.client, f"{BASE}/{p['id']}", {"enabled": False}, t1).status_code == 404
        assert h.client.delete(f"{BASE}/{p['id']}", headers=t1).status_code == 404
        assert patch_at_current_revision(h.client, f"{BASE}/{p['id']}/groups", {"group_ids": []}, t1).status_code == 404
        row = _row(h, p["id"])
        assert row["enabled"] is True and row["tenant_id"] == "t2"

    def test_listing_shows_only_the_callers_tenant(self, h):
        mine, theirs = _policy(h, "t1"), _policy(h, "t2")
        ids = {x["id"] for x in h.client.get(BASE, headers=h.headers("t1")).json()["policies"]}
        assert mine["id"] in ids and theirs["id"] not in ids

    def test_binding_another_tenants_group_is_refused(self, h):
        p = _policy(h, "t1")
        r = patch_at_current_revision(h.client, f"{BASE}/{p['id']}/groups", {"group_ids": ["group-default-t2"]}, h.headers("t1"))
        assert r.status_code == 404
        assert _row(h, p["id"])["groups"] == []

    def test_create_with_another_tenants_group_is_refused_not_silently_unbound(self, h):
        """Same rule as the group-binding route: a binding that did not land must
        not look like one that did."""
        body = _body(group_ids=["group-default-t2"])
        r = h.client.post(BASE, json=body, headers=h.headers("t1"))
        assert r.status_code == 404
        assert _by_name(h, "t1", body["name"]) is None

    def test_the_same_name_may_exist_in_two_tenants(self, h):
        body = _body()
        assert h.client.post(BASE, json=body, headers=h.headers("t1")).status_code == 201
        assert h.client.post(BASE, json=body, headers=h.headers("t2")).status_code == 201


class TestPermissions:
    @pytest.mark.parametrize(
        "method,path,kw,held",
        [
            ("get", "", {}, Permission.ARGUMENT_POLICY_CREATE),
            ("get", "/x", {}, Permission.ARGUMENT_POLICY_CREATE),
            ("post", "", {"json": "body"}, Permission.ARGUMENT_POLICY_READ),
            ("patch", "/x", {"json": {"enabled": False}}, Permission.ARGUMENT_POLICY_READ),
            ("delete", "/x", {}, Permission.ARGUMENT_POLICY_UPDATE),
            ("patch", "/x/groups", {"json": {"group_ids": []}}, Permission.ARGUMENT_POLICY_READ),
        ],
    )
    def test_the_wrong_permission_is_403(self, h, method, path, kw, held):
        if kw.get("json") == "body":
            kw = {"json": _body()}
        limited = h.limited_headers("t1", [held])
        r = getattr(h.client, method)(f"{BASE}{path}", headers=limited, **kw)
        assert r.status_code == 403, r.text

    def test_a_read_only_admin_changes_nothing(self, h):
        p = _policy(h)
        limited = h.limited_headers("t1", [Permission.ARGUMENT_POLICY_READ])
        patch_at_current_revision(h.client, f"{BASE}/{p['id']}", {"enabled": False}, limited)
        h.client.delete(f"{BASE}/{p['id']}", headers=limited)
        assert _row(h, p["id"])["enabled"] is True

    def test_anonymous_is_refused(self, h):
        assert h.client.get(BASE).status_code in (401, 403)


class TestCreate:
    def test_stores_the_policy_and_audits(self, h):
        before = _audited(h, "t1", "argument_policy_create")
        p = _policy(h, group_ids=["group-default-t1"], severity="warn", description="d")
        row = _row(h, p["id"])
        assert (row["severity"], row["description"], row["groups"]) == ("warn", "d", ["group-default-t1"])
        assert row["rules"] == [{"deny_if": "writes", "message": "no writes"}]
        assert _audited(h, "t1", "argument_policy_create") == before + 1

    def test_a_duplicate_name_is_a_conflict(self, h):
        body = _body()
        assert h.client.post(BASE, json=body, headers=h.headers("t1")).status_code == 201
        assert h.client.post(BASE, json=body, headers=h.headers("t1")).status_code == 409

    def test_a_predicate_from_another_analyzer_is_refused(self, h):
        r = h.client.post(BASE, json=_body(rules=[{"deny_if": "host_in_private_range"}]), headers=h.headers("t1"))
        assert r.status_code == 422

    def test_no_tenant_feature_flag_switches_the_control_off(self, h):
        """An argument policy is a governance control: it is behind no tenant
        feature flag. `policies` gates Policy-as-Code only."""
        def off(s):
            s.get(Tenant, "t2").features = {"policies": False}

        def on(s):
            s.get(Tenant, "t2").features = {}

        h.seed(off)
        try:
            body = _body()
            r = h.client.post(BASE, json=body, headers=h.headers("t2"))
            assert r.status_code == 201, r.text
            assert _by_name(h, "t2", body["name"]) is not None
        finally:
            h.seed(on)


class TestList:
    def test_filters(self, h):
        a = _policy(h, surface="skill_input", analyzer="url", rules=[{"deny_if": "host_in_private_range"}])
        b = _policy(h, surface="mcp_input", analyzer="sql")
        ids = lambda q: {x["id"] for x in h.client.get(f"{BASE}?{q}", headers=h.headers("t1")).json()["policies"]}
        assert a["id"] in ids("surface=skill_input") and b["id"] not in ids("surface=skill_input")
        assert b["id"] in ids("analyzer=sql") and a["id"] not in ids("analyzer=sql")

    def test_get_one(self, h):
        p = _policy(h)
        got = h.client.get(f"{BASE}/{p['id']}", headers=h.headers("t1"))
        assert got.status_code == 200 and got.json()["name"] == p["name"]
        assert h.client.get(f"{BASE}/nope", headers=h.headers("t1")).status_code == 404


class TestUpdate:
    def test_changes_what_was_sent_and_audits_the_old_value(self, h):
        p = _policy(h, description="old")
        before = _audited(h, "t1", "argument_policy_update")
        r = patch_at_current_revision(h.client, f"{BASE}/{p['id']}", {"severity": "warn", "enabled": False}, h.headers("t1"))
        assert r.status_code == 200, r.text
        row = _row(h, p["id"])
        assert (row["severity"], row["enabled"], row["description"]) == ("warn", False, "old")
        assert _audited(h, "t1", "argument_policy_update") == before + 1

    def test_a_taken_name_is_a_conflict_and_changes_nothing(self, h):
        a, b = _policy(h), _policy(h)
        r = patch_at_current_revision(h.client, f"{BASE}/{a['id']}", {"name": b["name"]}, h.headers("t1"))
        assert r.status_code == 409
        assert _row(h, a["id"])["name"] == a["name"]

    def test_renaming_to_its_own_name_is_not_a_conflict(self, h):
        a = _policy(h)
        assert patch_at_current_revision(h.client, f"{BASE}/{a['id']}", {"name": a["name"]}, h.headers("t1")).status_code == 200

    def test_new_rules_are_checked_against_the_existing_analyzer(self, h):
        a = _policy(h)
        r = patch_at_current_revision(h.client, f"{BASE}/{a['id']}", {"rules": [{"deny_if": "host_in_private_range"}]}, h.headers("t1"))
        assert r.status_code == 400
        assert _row(h, a["id"])["rules"][0]["deny_if"] == "writes"

    def test_a_new_analyzer_is_checked_against_the_existing_rules(self, h):
        a = _policy(h)
        r = patch_at_current_revision(h.client, f"{BASE}/{a['id']}", {"analyzer": "url"}, h.headers("t1"))
        assert r.status_code == 400
        assert _row(h, a["id"])["analyzer"] == "sql"

    def test_analyzer_and_rules_together_are_accepted_when_they_agree(self, h):
        a = _policy(h)
        r = patch_at_current_revision(h.client, f"{BASE}/{a['id']}", {"analyzer": "url", "rules": [{"deny_if": "host_in_private_range"}]},
            h.headers("t1"),
        )
        assert r.status_code == 200, r.text
        assert _row(h, a["id"])["analyzer"] == "url"

    def test_a_values_predicate_without_values_is_refused(self, h):
        a = _policy(h)
        r = patch_at_current_revision(h.client, f"{BASE}/{a['id']}", {"rules": [{"deny_if": "touches_any"}]}, h.headers("t1"))
        assert r.status_code == 400

    def test_a_nullable_field_can_be_cleared(self, h):
        a = _policy(h, description="old")
        r = patch_at_current_revision(h.client, f"{BASE}/{a['id']}", {"description": None}, h.headers("t1"))
        assert r.status_code == 200, r.text
        assert _row(h, a["id"])["description"] is None

    @pytest.mark.parametrize("field", ["name", "surface", "target", "argument_key", "analyzer", "rules", "enabled", "severity"])
    def test_null_on_a_required_field_changes_nothing(self, h, field):
        """No state to move to, so it is dropped like `version`, not a 500 from
        the NOT NULL constraint, nor a policy with its rules gone."""
        a = _policy(h)
        before = _row(h, a["id"])
        r = patch_at_current_revision(h.client, f"{BASE}/{a['id']}", {field: None}, h.headers("t1"))
        assert r.status_code == 200, r.text
        assert _row(h, a["id"]) == before


class TestDelete:
    def test_removes_and_audits(self, h):
        p = _policy(h)
        before = _audited(h, "t1", "argument_policy_delete")
        assert h.client.delete(f"{BASE}/{p['id']}", headers=h.headers("t1")).status_code == 204
        assert _row(h, p["id"]) is None
        assert _audited(h, "t1", "argument_policy_delete") == before + 1

    def test_unknown_is_404(self, h):
        assert h.client.delete(f"{BASE}/nope", headers=h.headers("t1")).status_code == 404


class TestGroups:
    def test_replaces_the_binding_and_audits_old_and_new(self, h):
        p = _policy(h)
        r = patch_at_current_revision(h.client, f"{BASE}/{p['id']}/groups", {"group_ids": ["group-default-t1"]}, h.headers("t1"))
        assert r.status_code == 200, r.text
        assert _row(h, p["id"])["groups"] == ["group-default-t1"]
        r = patch_at_current_revision(h.client, f"{BASE}/{p['id']}/groups", {"group_ids": []}, h.headers("t1"))
        assert r.status_code == 200, r.text
        assert _row(h, p["id"])["groups"] == []
        assert _audited(h, "t1", "argument_policy_groups_update") >= 2

    def test_an_unknown_group_is_refused_and_keeps_the_binding(self, h):
        p = _policy(h, group_ids=["group-default-t1"])
        r = patch_at_current_revision(h.client, f"{BASE}/{p['id']}/groups", {"group_ids": ["group-default-t1", "nope"]}, h.headers("t1"))
        assert r.status_code == 404
        assert _row(h, p["id"])["groups"] == ["group-default-t1"]

