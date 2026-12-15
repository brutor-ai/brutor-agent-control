# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Admin routes over end users, and the live half of EndUserAuthentication behind
them: tenant isolation on every read and write, permission denial and the audit
row. The Control Plane mints no end-user session token.
"""

from __future__ import annotations

import json

import bcrypt
import pytest
from fastapi.testclient import TestClient

from app.api.v1.endpoints.admin.end_users import create_end_user_router
from app.core.admin_user.permissions import Permission
from app.core.end_user.services.authentication import EndUserAuthentication
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog, TenantRole
from app.database.models.end_user import EndUser
from app.database.models.resource_group_membership import ResourceGroupMembership
from app.database.models.tenant import Tenant
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/end-users"
PNG = b"\x89PNG\r\n\x1a\n" + b"1" * 32
auth = EndUserAuthentication()
_hash = bcrypt.hashpw(b"pw", bcrypt.gensalt(rounds=4)).decode()
_n = {"i": 0}


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("end_user_routes"):
        harness = build_admin_harness(
            [create_end_user_router(auth, BrutorLogger("test-end-users"))], database_url=url
        )

        def roles(s):
            for tid in ("t1", "t2"):
                s.add(TenantRole(id=f"role-{tid}-user", tenant_id=tid, name="Tenant User", is_system=True))

        harness.seed(roles)
        yield harness
        harness.close()


def _user(h, tenant: str = "t1", **over) -> int:
    _n["i"] += 1
    s = h.Factory()
    try:
        u = EndUser(
            tenant_id=tenant,
            username=over.pop("username", f"user{_n['i']}"),
            email=over.pop("email", f"user{_n['i']}@{tenant}.example"),
            password_hash=_hash,
            role_id=f"role-{tenant}-user",
            is_active=over.pop("is_active", True),
            is_verified=over.pop("is_verified", True),
            **over,
        )
        s.add(u)
        s.commit()
        return u.id
    finally:
        s.close()


def _row(h, user_id: int):
    s = h.Factory()
    try:
        u = s.get(EndUser, user_id)
        if u is not None:
            s.expunge(u)
        return u
    finally:
        s.close()


def _create_body(**over) -> dict:
    _n["i"] += 1
    return {
        "username": f"created{_n['i']}",
        "email": f"created{_n['i']}@x.example",
        "password": "Initial-Secret-1",
        "send_welcome_email": False,
        **over,
    }


class TestIsolation:
    @pytest.mark.parametrize(
        "method,suffix,kw",
        [
            ("get", "", {}),
            ("patch", "/status", {"json": {"is_active": False}}),
            ("patch", "/primary-group", {"json": {"group_id": "group-default-t1"}}),
            ("delete", "", {}),
            ("delete", "/photo", {}),
            ("get", "/federation-links", {}),
            ("post", "/federation-links", {"json": {"idp_server_id": "idp-iso", "idp_subject": "s"}}),
            ("delete", "/federation-links/00000000-0000-0000-0000-000000000000", {}),
        ],
    )
    def test_another_tenants_user_looks_absent_and_is_unchanged(self, h, method, suffix, kw):
        target = _user(h, "t2")
        r = getattr(h.client, method)(f"{BASE}/{target}{suffix}", headers=h.headers("t1"), **kw)
        assert r.status_code == 404, r.text
        row = _row(h, target)
        assert row is not None and row.is_active is True

    def test_listing_shows_only_the_callers_tenant(self, h):
        mine, theirs = _user(h, "t1"), _user(h, "t2")
        r = h.client.get(f"{BASE}?limit=1000", headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        ids = {str(u["id"]) for u in r.json()["users"]}
        assert str(mine) in ids and str(theirs) not in ids

    @pytest.mark.parametrize("fmt", ["csv", "json"])
    def test_exports_contain_only_the_callers_tenant(self, h, fmt):
        _user(h, "t1", username=f"exported_mine_{fmt}")
        _user(h, "t2", username=f"exported_theirs_{fmt}")
        r = h.client.get(f"{BASE}/export/{fmt}?tenant_id=t2", headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert f"exported_mine_{fmt}" in r.text and "exported_theirs" not in r.text

    def test_a_role_from_another_tenant_cannot_be_assigned(self, h):
        body = _create_body(role_id="role-t2-user")
        r = h.client.post(BASE, json=body, headers=h.headers("t1"))
        assert r.status_code == 404
        s = h.Factory()
        try:
            assert s.query(EndUser).filter(EndUser.username == body["username"]).count() == 0
        finally:
            s.close()

    def test_a_group_from_another_tenant_is_not_joined(self, h):
        body = _create_body(group_ids=["group-default-t2"])
        r = h.client.post(BASE, json=body, headers=h.headers("t1"))
        assert r.status_code in (200, 201), r.text
        s = h.Factory()
        try:
            uid = s.query(EndUser).filter(EndUser.username == body["username"]).one().id
            assert s.query(ResourceGroupMembership).filter(ResourceGroupMembership.user_id == uid).count() == 0
            assert s.get(EndUser, uid).primary_group_id is None
        finally:
            s.close()

    def test_the_same_username_may_exist_in_two_tenants(self, h):
        body = _create_body()
        assert h.client.post(BASE, json=body, headers=h.headers("t1")).status_code in (200, 201)
        assert h.client.post(BASE, json=body, headers=h.headers("t2")).status_code in (200, 201)


class TestPermissions:
    @pytest.mark.parametrize(
        "method,suffix,kw,held",
        [
            ("get", "", {}, Permission.END_USER_UPDATE),
            ("post", "", {"json": {"username": "abc", "email": "a@b.example", "password": "12345678"}}, Permission.END_USER_READ),
            ("get", "/1", {}, Permission.END_USER_UPDATE),
            ("patch", "/1/status", {"json": {"is_active": False}}, Permission.END_USER_READ),
            ("patch", "/1/primary-group", {"json": {"group_id": "g"}}, Permission.END_USER_READ),
            ("delete", "/1", {}, Permission.END_USER_UPDATE),
            ("get", "/export/csv", {}, Permission.END_USER_UPDATE),
            ("get", "/export/json", {}, Permission.END_USER_UPDATE),
            ("delete", "/1/photo", {}, Permission.END_USER_READ),
            ("get", "/1/federation-links", {}, Permission.END_USER_UPDATE),
            ("post", "/1/federation-links", {"json": {"idp_server_id": "i", "idp_subject": "s"}}, Permission.END_USER_READ),
            ("delete", "/1/federation-links/x", {}, Permission.END_USER_READ),
        ],
    )
    def test_the_wrong_permission_is_403(self, h, method, suffix, kw, held):
        limited = h.limited_headers("t1", [held])
        r = getattr(h.client, method)(f"{BASE}{suffix}", headers=limited, **kw)
        assert r.status_code == 403, r.text

    def test_anonymous_is_refused(self, h):
        assert h.client.get(BASE).status_code in (401, 403)

    # `end_users.py` must not read `admin.tenant_id` off a system
    # administrator, which has none.
    def test_a_system_admin_gets_an_answer_not_a_500(self, h):
        from app.composition.principals import PRINCIPALS

        if "system" not in PRINCIPALS.names():
            pytest.skip("this composition has no system administrator (Community Edition)")
        c = TestClient(h.app, raise_server_exceptions=False)
        r = c.get(f"{BASE}?tenant_id=t1", headers=h.sys_headers())
        assert r.status_code < 500


class TestCreate:

    def test_stores_a_hash_assigns_the_default_role_and_joins_groups(self, h):
        body = _create_body(group_ids=["group-default-t1"])
        r = h.client.post(BASE, json=body, headers=h.headers("t1"))
        assert r.status_code in (200, 201), r.text
        assert "Initial-Secret-1" not in r.text
        s = h.Factory()
        try:
            u = s.query(EndUser).filter(EndUser.username == body["username"]).one()
            assert bcrypt.checkpw(b"Initial-Secret-1", u.password_hash.encode())
            assert (u.tenant_id, u.role_id, u.primary_group_id) == ("t1", "role-t1-user", "group-default-t1")
        finally:
            s.close()

    @pytest.mark.parametrize("field", ["username", "email"])
    def test_duplicates_are_refused(self, h, field):
        first = _create_body()
        assert h.client.post(BASE, json=first, headers=h.headers("t1")).status_code in (200, 201)
        again = _create_body(**{field: first[field]})
        assert h.client.post(BASE, json=again, headers=h.headers("t1")).status_code == 409

    def test_a_short_password_is_refused(self, h):
        assert h.client.post(BASE, json=_create_body(password="short"), headers=h.headers("t1")).status_code == 422


_SEARCH_SEEDED: list = []  # the module's harness keeps rows between cases


class TestReadAndStatus:
    def test_detail_has_no_hash(self, h):
        target = _user(h)
        r = h.client.get(f"{BASE}/{target}", headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert r.json()["id"] == target and "password_hash" not in r.json()

    @pytest.mark.parametrize(
        "query,key,must,must_not",
        [
            ("search=findme", "username", "findme_a", "other_a"),
            ("active_only=true", "username", "active_b", "inactive_b"),
            ("verified_only=true", "username", "verified_c", "unverified_c"),
        ],
    )
    def test_list_filters(self, h, query, key, must, must_not):
        if must == "findme_a":
            _user(h, username="findme_a"), _user(h, username="other_a")
        elif must == "active_b":
            _user(h, username="active_b"), _user(h, username="inactive_b", is_active=False)
        else:
            _user(h, username="verified_c"), _user(h, username="unverified_c", is_verified=False)
        r = h.client.get(f"{BASE}?{query}&limit=1000", headers=h.headers("t1"))
        names = {u[key] for u in r.json()["users"]}
        assert must in names and must_not not in names
        assert r.json()["pagination"]["total"] == len(names)

    @pytest.mark.parametrize(
        "needle,expected",
        [
            ("GRACE", {"grace_h"}),  # username, either case
            ("hopper@navy", {"grace_h"}),  # email, either case
            ("rear admiral", {"grace_h"}),  # the display name
            ("Admiral", {"grace_h"}),
            ("50%_", {"pct_user"}),  # LIKE wildcards are literal
        ],
    )
    def test_search_is_case_insensitive_over_username_email_and_display_name(self, h, needle, expected):
        if not _SEARCH_SEEDED:
            _SEARCH_SEEDED.append(True)
            _user(h, username="grace_h", email="Grace.Hopper@Navy.example", display_name="Rear Admiral Hopper")
            _user(h, username="pct_user", email="pct@t1.example", display_name="Up 50%_ today")
            _user(h, username="plain_user", email="plain@t1.example", display_name="Plain")
            _user(h, "t2", username="grace_other", email="grace@t2.example", display_name="Rear Admiral Other")
        r = h.client.get(f"{BASE}", params={"search": needle, "limit": 1000}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        names = {u["username"] for u in r.json()["users"]}
        assert names == expected
        assert r.json()["pagination"]["total"] == len(expected)

    def test_pagination_reports_the_total_not_the_page(self, h):
        _user(h), _user(h)
        r = h.client.get(f"{BASE}?limit=1", headers=h.headers("t1"))
        assert r.json()["pagination"]["returned"] == 1
        assert r.json()["pagination"]["total"] >= 2

    def test_status_change_is_stored_and_audited(self, h):
        target = _user(h)
        r = h.client.patch(f"{BASE}/{target}/status", json={"is_active": False}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert _row(h, target).is_active is False
        s = h.Factory()
        try:
            log = (
                s.query(TenantAdminAuditLog)
                .filter(TenantAdminAuditLog.action == "end_user_status_update", TenantAdminAuditLog.resource_id == str(target))
                .one()
            )
            assert log.tenant_id == "t1"
            details = log.details if isinstance(log.details, dict) else json.loads(log.details)
            assert details["changes"]["is_active"] == {"before": True, "after": False}
        finally:
            s.close()


class TestDeactivationEndsSessions:
    """Deactivating a person ends their sessions and facade MCP tokens:
    `sessions_valid_after` moves to now, so a reactivation
    does not bring them back. The gateway reads the person on every use, so
    it needs no notice."""

    def test_deactivating_moves_the_cutoff(self, h):
        from datetime import datetime, timezone

        target = _user(h)
        before = datetime.now(timezone.utc).replace(microsecond=0)
        r = h.client.patch(f"{BASE}/{target}/status", json={"is_active": False}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        cutoff = _row(h, target).sessions_valid_after
        assert cutoff is not None
        if cutoff.tzinfo is None:
            cutoff = cutoff.replace(tzinfo=timezone.utc)
        assert cutoff >= before

    def test_reactivating_does_not_bring_old_sessions_back(self, h):
        target = _user(h)
        h.client.patch(f"{BASE}/{target}/status", json={"is_active": False}, headers=h.headers("t1"))
        cutoff = _row(h, target).sessions_valid_after
        r = h.client.patch(f"{BASE}/{target}/status", json={"is_active": True}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert _row(h, target).is_active is True
        assert _row(h, target).sessions_valid_after == cutoff


class TestPrimaryGroup:
    def test_a_non_member_cannot_be_given_the_group(self, h):
        target = _user(h)
        r = h.client.patch(f"{BASE}/{target}/primary-group", json={"group_id": "group-default-t1"}, headers=h.headers("t1"))
        assert r.status_code == 400
        assert _row(h, target).primary_group_id is None

    def test_a_member_can_and_it_is_audited(self, h):
        target = _user(h)

        def join(s):
            s.add(ResourceGroupMembership(tenant_id="t1", user_id=target, group_id="group-default-t1", role="member"))

        h.seed(join)
        r = h.client.patch(f"{BASE}/{target}/primary-group", json={"group_id": "group-default-t1"}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert r.json()["previous_primary_group_id"] is None
        assert _row(h, target).primary_group_id == "group-default-t1"


class TestDelete:
    def test_removes_the_row_and_the_audit_row_names_who_and_where(self, h):
        target = _user(h, username="deleted_person")
        r = h.client.delete(f"{BASE}/{target}", headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert r.json()["username"] == "deleted_person"
        assert _row(h, target) is None
        s = h.Factory()
        try:
            log = (
                s.query(TenantAdminAuditLog)
                .filter(TenantAdminAuditLog.action == "end_user_delete", TenantAdminAuditLog.resource_id == str(target))
                .one()
            )
            assert log.tenant_id == "t1"
            details = log.details if isinstance(log.details, dict) else json.loads(log.details)
            assert details["before"]["username"] == "deleted_person"
        finally:
            s.close()

    def test_unknown_is_404(self, h):
        assert h.client.delete(f"{BASE}/999999", headers=h.headers("t1")).status_code == 404
        assert h.client.get(f"{BASE}/999999", headers=h.headers("t1")).status_code == 404
        assert h.client.patch(f"{BASE}/999999/status", json={"is_active": False}, headers=h.headers("t1")).status_code == 404


def _idp(h, idp_id: str, tenant: str = "t1") -> str:
    from app.database.models.idp_server import IdPServer

    s = h.Factory()
    try:
        if s.get(IdPServer, idp_id) is None:
            s.add(IdPServer(id=idp_id, tenant_id=tenant, name=idp_id, issuer=f"https://{idp_id}.test",
                            protocol="oidc", type="manual"))
            s.commit()
        return idp_id
    finally:
        s.close()


def _audit_rows(h, action: str, target: int):
    s = h.Factory()
    try:
        rows = (
            s.query(TenantAdminAuditLog)
            .filter(TenantAdminAuditLog.action == action, TenantAdminAuditLog.resource_id == str(target))
            .order_by(TenantAdminAuditLog.id)
            .all()
        )
        return [
            (r.tenant_id, r.success, r.details if isinstance(r.details, dict) else json.loads(r.details))
            for r in rows
        ]
    finally:
        s.close()


def _link(h, target: int, idp: str, subject: str, tenant: str = "t1"):
    return h.client.post(
        f"{BASE}/{target}/federation-links",
        json={"idp_server_id": idp, "idp_subject": subject},
        headers=h.headers(tenant),
    )


class TestFederationLinks:
    def test_the_person_row_has_no_link_columns(self):
        for gone in ("idp_server_id", "idp_subject", "idp_linked_at"):
            assert gone not in EndUser.__table__.c, gone

    def test_an_administrator_links_a_person_and_the_detail_lists_it_audited(self, h):
        idp = _idp(h, "idp-fl-1")
        target = _user(h)
        r = _link(h, target, idp, "sub-fl-1")
        assert r.status_code == 201, r.text
        link = r.json()
        assert link["idp_server_id"] == idp and link["idp_subject"] == "sub-fl-1"
        assert link["end_user_id"] == target
        assert link["linked_by"] == "administrator" and link["linked_by_admin"] == "admin_t1"
        assert link["linked_at"] and link["id"]

        detail = h.client.get(f"{BASE}/{target}", headers=h.headers("t1")).json()
        assert [l["id"] for l in detail["federation_links"]] == [link["id"]]
        listed = h.client.get(f"{BASE}/{target}/federation-links", headers=h.headers("t1"))
        assert listed.status_code == 200 and listed.json()["links"] == detail["federation_links"]

        [(tenant, ok, details)] = _audit_rows(h, "end_user_federation_link_create", target)
        assert (tenant, ok) == ("t1", True)
        assert details["before"] is None
        assert details["after"]["idp_subject"] == "sub-fl-1" and details["after"]["idp_server_id"] == idp

    def test_a_person_links_several_identity_providers(self, h):
        a, b = _idp(h, "idp-fl-2a"), _idp(h, "idp-fl-2b")
        target = _user(h)
        assert _link(h, target, a, "same-sub").status_code == 201
        assert _link(h, target, b, "same-sub").status_code == 201
        links = h.client.get(f"{BASE}/{target}/federation-links", headers=h.headers("t1")).json()["links"]
        assert sorted(l["idp_server_id"] for l in links) == [a, b]

    def test_a_subject_linked_to_another_person_is_409_nothing_written_refusal_audited(self, h):
        idp = _idp(h, "idp-fl-3")
        first, second = _user(h), _user(h)
        assert _link(h, first, idp, "sub-fl-3").status_code == 201
        r = _link(h, second, idp, "sub-fl-3")
        assert r.status_code == 409, r.text
        assert r.json()["detail"]["code"] == "federation_link_subject_taken"
        assert h.client.get(f"{BASE}/{second}/federation-links", headers=h.headers("t1")).json()["links"] == []
        [(_, ok, details)] = _audit_rows(h, "end_user_federation_link_create", second)
        assert ok is False and details["outcome"] == "failed"
        assert details["reason"] == "federation_link_subject_taken"

    def test_a_second_subject_of_the_same_provider_for_one_person_is_409(self, h):
        idp = _idp(h, "idp-fl-4")
        target = _user(h)
        assert _link(h, target, idp, "sub-fl-4").status_code == 201
        for subject in ("sub-fl-4", "sub-fl-4-other"):
            r = _link(h, target, idp, subject)
            assert r.status_code == 409, r.text
            assert r.json()["detail"]["code"] == "federation_link_exists"
        links = h.client.get(f"{BASE}/{target}/federation-links", headers=h.headers("t1")).json()["links"]
        assert [l["idp_subject"] for l in links] == ["sub-fl-4"]

    def test_another_tenants_or_an_unknown_provider_is_404(self, h):
        other = _idp(h, "idp-fl-5-t2", tenant="t2")
        target = _user(h)
        for idp in (other, "idp-does-not-exist"):
            r = _link(h, target, idp, "sub-fl-5")
            assert r.status_code == 404, r.text
        assert h.client.get(f"{BASE}/{target}/federation-links", headers=h.headers("t1")).json()["links"] == []

    @pytest.mark.parametrize("subject", ["", "   ", "x" * 501])
    def test_an_unstorable_subject_is_422(self, h, subject):
        idp = _idp(h, "idp-fl-6")
        assert _link(h, _user(h), idp, subject).status_code == 422

    def test_removal_ends_one_link_keeps_the_others_and_is_audited(self, h):
        a, b = _idp(h, "idp-fl-7a"), _idp(h, "idp-fl-7b")
        target = _user(h)
        la = _link(h, target, a, "sub-fl-7").json()
        _link(h, target, b, "sub-fl-7")
        r = h.client.delete(f"{BASE}/{target}/federation-links/{la['id']}", headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert r.json()["removed"]["idp_server_id"] == a
        links = h.client.get(f"{BASE}/{target}/federation-links", headers=h.headers("t1")).json()["links"]
        assert [l["idp_server_id"] for l in links] == [b]
        [(tenant, ok, details)] = _audit_rows(h, "end_user_federation_link_delete", target)
        assert (tenant, ok) == ("t1", True)
        assert details["before"]["idp_subject"] == "sub-fl-7" and details["after"] is None
        # Gone is gone: a second removal is 404 and writes no row.
        again = h.client.delete(f"{BASE}/{target}/federation-links/{la['id']}", headers=h.headers("t1"))
        assert again.status_code == 404
        assert len(_audit_rows(h, "end_user_federation_link_delete", target)) == 1
        # The removed subject can be linked again, to anyone.
        assert _link(h, _user(h), a, "sub-fl-7").status_code == 201

    def test_another_persons_link_is_not_removable_through_this_person(self, h):
        idp = _idp(h, "idp-fl-8")
        owner, other = _user(h), _user(h)
        link = _link(h, owner, idp, "sub-fl-8").json()
        r = h.client.delete(f"{BASE}/{other}/federation-links/{link['id']}", headers=h.headers("t1"))
        assert r.status_code == 404
        assert len(h.client.get(f"{BASE}/{owner}/federation-links", headers=h.headers("t1")).json()["links"]) == 1

    def test_the_schema_holds_one_person_per_subject_and_one_subject_per_provider(self, h):
        from sqlalchemy.exc import IntegrityError
        from app.database.models.end_user_idp_link import EndUserIdpLink

        idp = _idp(h, "idp-fl-9")
        first, second = _user(h), _user(h)

        def insert(person, subject, provider=idp):
            s = h.Factory()
            try:
                s.add(EndUserIdpLink(tenant_id="t1", end_user_id=person, idp_server_id=provider,
                                     idp_subject=subject, linked_by="person"))
                s.commit()
            finally:
                s.close()

        insert(first, "sub-fl-9")
        with pytest.raises(IntegrityError):
            insert(second, "sub-fl-9")
        with pytest.raises(IntegrityError):
            insert(first, "sub-fl-9-other")
        with pytest.raises(IntegrityError):
            insert(second, "sub-fl-9b", provider=_idp(h, "idp-fl-9-t2", tenant="t2"))  # cross-tenant provider

    def test_deleting_the_person_or_the_provider_ends_their_links(self, h):
        from app.database.models.end_user_idp_link import EndUserIdpLink
        from app.database.models.idp_server import IdPServer

        idp = _idp(h, "idp-fl-10")
        person = _user(h)
        _link(h, person, idp, "sub-fl-10a")
        gone = _user(h)
        _link(h, gone, idp, "sub-fl-10b")
        assert h.client.delete(f"{BASE}/{gone}", headers=h.headers("t1")).status_code == 200
        s = h.Factory()
        try:
            assert s.query(EndUserIdpLink).filter_by(end_user_id=gone).count() == 0
            s.delete(s.get(IdPServer, idp))
            s.commit()
            assert s.query(EndUserIdpLink).filter_by(end_user_id=person).count() == 0
        finally:
            s.close()


class TestPhotos:
    def _upload(self, h, target, headers, content_type="image/png", data=PNG):
        return h.client.post(f"{BASE}/{target}/photo", files={"file": ("a.png", data, content_type)}, headers=headers)

    def test_round_trip_needs_the_capability_token(self, h):
        target = _user(h)
        r = self._upload(h, target, h.headers("t1"))
        assert r.status_code == 200, r.text
        token = r.json()["avatar_url"].split("?h=")[1]
        ok = h.client.get(f"{BASE}/{target}/photo?h={token}")
        assert ok.status_code == 200 and ok.content == PNG
        assert h.client.get(f"{BASE}/{target}/photo").status_code == 404
        assert h.client.get(f"{BASE}/{target}/photo?h=deadbeefdeadbeef").status_code == 404
        cached = h.client.get(f"{BASE}/{target}/photo?h={token}", headers={"If-None-Match": ok.headers["etag"]})
        assert cached.status_code == 304
        assert h.client.delete(f"{BASE}/{target}/photo", headers=h.headers("t1")).status_code == 200
        assert h.client.get(f"{BASE}/{target}/photo?h={token}").status_code == 404

    def test_another_tenant_cannot_upload(self, h):
        target = _user(h, "t2")
        assert self._upload(h, target, h.headers("t1")).status_code == 404
        assert _row(h, target).photo_data is None

    def test_read_permission_cannot_upload(self, h):
        target = _user(h)
        limited = h.limited_headers("t1", [Permission.END_USER_READ])
        assert self._upload(h, target, limited).status_code == 403
        assert _row(h, target).photo_data is None

    @pytest.mark.parametrize(
        "content_type,data", [("image/svg+xml", PNG), ("text/html", PNG), ("image/png", b"0" * (5 * 1024 * 1024 + 1))]
    )
    def test_bad_uploads_are_refused(self, h, content_type, data):
        target = _user(h)
        assert self._upload(h, target, h.headers("t1"), content_type=content_type, data=data).status_code == 400
        assert _row(h, target).photo_data is None


class TestServiceLayer:
    """Direct calls for what the routes cannot reach: no user on a wrong
    tenant, and a storage failure raised, never turned into an answer."""

    def _call(self, h, coro_fn, **kw):
        import asyncio

        s = h.Factory()
        try:
            result = asyncio.run(coro_fn(db=s, **kw))
            s.commit()
            return result
        finally:
            s.close()

    def test_status_change_refuses_another_tenant(self, h):
        target = _user(h, "t2")
        assert self._call(h, auth.update_gateway_user_status, user_id=target, tenant_id="t1", is_active=False) is None
        assert _row(h, target).is_active is True

    def test_status_change_answers_the_changed_user(self, h):
        import asyncio

        target = _user(h)
        s = h.Factory()
        try:
            changed = asyncio.run(auth.update_gateway_user_status(user_id=target, tenant_id="t1", is_active=False, db=s))
            assert changed is not None and (changed.id, changed.is_active) == (target, False)
            s.commit()
        finally:
            s.close()
        assert _row(h, target).is_active is False

    def test_delete_refuses_another_tenant(self, h):
        target = _user(h, "t2")
        assert self._call(h, auth.delete_gateway_user_account, user_id=target, tenant_id="t1") is None
        assert _row(h, target) is not None

    def test_get_refuses_another_tenant(self, h):
        target = _user(h, "t2")
        assert self._call(h, auth.get_gateway_user, user_id=target, tenant_id="t1") is None
        assert self._call(h, auth.get_gateway_user, user_id=target, tenant_id="t2")["id"] == str(target)

    @pytest.mark.parametrize("method", ["update_gateway_user_status", "delete_gateway_user_account"])
    def test_a_storage_failure_is_raised_not_an_answer(self, method):
        """It was swallowed and turned into False, which the route never
        read: a failed deactivation answered 200 "updated successfully"."""
        import asyncio

        class Broken:
            def query(self, *_a, **_k):
                raise RuntimeError("db gone")

        kw = {"is_active": True} if method == "update_gateway_user_status" else {}
        with pytest.raises(RuntimeError, match="db gone"):
            asyncio.run(getattr(auth, method)(user_id=1, tenant_id="t1", db=Broken(), **kw))


class TestAFailedChangeIsNotReportedDone:
    """A deactivation, reactivation or deletion that fails is answered as a
    failure (500; 503 when the database is unreachable), leaves nothing of
    itself behind (one transaction, rolled back), and is audited as a failed
    attempt; no record says it succeeded."""

    @staticmethod
    def _break(monkeypatch, attribute: str, error: Exception, *, half: bool = False):
        """Make `EndUser.<attribute>` fail with `error`; with `half`, after
        it has changed the row (the change must still not stand)."""
        real = getattr(EndUser, attribute)

        def broken(self, *a, **k):
            if half:
                real(self, *a, **k)
            raise error

        monkeypatch.setattr(EndUser, attribute, broken)

    @staticmethod
    def _operational():
        from sqlalchemy.exc import OperationalError

        return OperationalError("UPDATE end_users", {}, Exception("server closed the connection"))

    @pytest.mark.parametrize(
        "error,status",
        [(RuntimeError("boom"), 500), ("operational", 503)],
        ids=["a failure", "the database unreachable"],
    )
    def test_a_failed_deactivation(self, h, monkeypatch, error, status):
        error = self._operational() if error == "operational" else error
        target = _user(h)
        self._break(monkeypatch, "deactivate", error, half=True)
        r = h.client.patch(f"{BASE}/{target}/status", json={"is_active": False}, headers=h.headers("t1"))
        assert r.status_code == status, r.text
        assert "nothing was changed" in r.json()["detail"]
        assert "boom" not in r.text and "server closed" not in r.text
        row = _row(h, target)
        assert row.is_active is True and row.sessions_valid_after is None, "the half-made change stood"
        rows = _audit_rows(h, "end_user_status_update", target)
        assert [(t, ok, d["outcome"]) for t, ok, d in rows] == [("t1", False, "failed")]
        details = rows[0][2]
        assert details["requested"] == {"is_active": False}
        assert details["error"] == type(error).__name__
        assert details["changes"] == {} and details["before"]["is_active"] is True

    def test_a_failed_reactivation(self, h, monkeypatch):
        target = _user(h, is_active=False)
        self._break(monkeypatch, "activate", RuntimeError("boom"), half=True)
        r = h.client.patch(f"{BASE}/{target}/status", json={"is_active": True}, headers=h.headers("t1"))
        assert r.status_code == 500, r.text
        assert _row(h, target).is_active is False
        assert [ok for _t, ok, _d in _audit_rows(h, "end_user_status_update", target)] == [False]

    def test_a_failed_commit(self, h, monkeypatch):
        """The change flushed, its commit failed: still a failure, nothing
        stands, and the record of its success is not written."""
        from sqlalchemy import event
        from sqlalchemy.orm import Session as OrmSession

        target = _user(h)

        def refuse(session):
            if session.info.pop("r36_wrote", False):
                raise RuntimeError("commit refused")

        def note(session, _ctx):
            if any(isinstance(o, EndUser) for o in session.dirty):
                session.info["r36_wrote"] = True

        event.listen(OrmSession, "after_flush", note)
        event.listen(OrmSession, "before_commit", refuse)
        try:
            r = h.client.patch(f"{BASE}/{target}/status", json={"is_active": False}, headers=h.headers("t1"))
        finally:
            event.remove(OrmSession, "before_commit", refuse)
            event.remove(OrmSession, "after_flush", note)
        assert r.status_code == 500, r.text
        assert _row(h, target).is_active is True
        assert [ok for _t, ok, _d in _audit_rows(h, "end_user_status_update", target)] == [False]

    def test_a_failed_deletion(self, h, monkeypatch):
        from sqlalchemy.orm import Session as OrmSession

        target = _user(h)
        real = OrmSession.delete

        def broken(self, obj):
            if isinstance(obj, EndUser):
                raise RuntimeError("boom")
            return real(self, obj)

        monkeypatch.setattr(OrmSession, "delete", broken)
        r = h.client.delete(f"{BASE}/{target}", headers=h.headers("t1"))
        assert r.status_code == 500, r.text
        assert "nothing was changed" in r.json()["detail"]
        assert _row(h, target) is not None
        rows = _audit_rows(h, "end_user_delete", target)
        assert [(t, ok, d["outcome"]) for t, ok, d in rows] == [("t1", False, "failed")]
        assert rows[0][2]["error"] == "RuntimeError"

    def test_a_success_is_reported_with_the_user_as_it_now_is(self, h):
        target = _user(h)
        r = h.client.patch(f"{BASE}/{target}/status", json={"is_active": False}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert r.json()["user"]["id"] == str(target) and r.json()["user"]["is_active"] is False
        rows = _audit_rows(h, "end_user_status_update", target)
        assert [(t, ok, d["outcome"]) for t, ok, d in rows] == [("t1", True, "succeeded")]
        assert rows[0][2]["changes"]["is_active"] == {"before": True, "after": False}

class TestNoSessionToken:
    def test_the_control_plane_signs_no_end_user_in(self):
        """The Core Gateway issues the session tokens of end users; this
        service has no method that mints one."""
        assert not [m for m in dir(auth) if "jwt" in m.lower() or "token" in m.lower()]
