# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The audit records of a person's and an administrator's lifecycle are
complete, in the one shape of every admin change (`app/services/admin_audit`).

The defect: deleting an end user was recorded with
`{"cleanup": {"api_keys_deleted": "TBD", "tokens_revoked": "TBD"}}`: the
record said nothing of what the deletion removed (and claimed tokens were
revoked, which nothing did). The other lifecycle records each had a shape of
their own (`old_status`/`new_status`, `updated_fields`, `deleted_username`,
`old_role_name`...), none of them the state before and after.

Now each one names who acted (the record's administrator), on whom (the
target's id, and its state before and after), when (the record's time), and
what changed; a deletion lists what was removed with the person and what was
kept with its reference cleared, with counts, read from the schema.
"""

from __future__ import annotations

import json
import pathlib
import re

import pytest

from app.api.v1.endpoints.admin.end_users import create_end_user_router
from app.core.admin_user.services.unified_auth_service import UnifiedAuthService
from app.core.end_user.services.authentication import EndUserAuthentication, what_goes_with
from app.core.logging_system import BrutorLogger
from app.database.models.agent_identity import AgentIdentity
from app.database.models.admin import TenantAdmin, TenantAdminAuditLog, TenantRole
from app.database.models.end_user import EndUser
from app.database.models.end_user_recovery_code import EndUserRecoveryCode
from app.database.models.resource_group_membership import ResourceGroupMembership
from tests.admin_endpoint_harness import PASSWORD, build_admin_harness, throwaway_pg_database

END_USERS = "/v1/admin/end-users"
ADMINS = "/v1/admin/users/tenant"
#: The keys of every admin change's record (`admin_audit.event`).
SHAPE = {"request_id", "outcome", "before", "after", "changes"}


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("fx_lifecycle_audit"):
        harness = build_admin_harness(
            [create_end_user_router(EndUserAuthentication(), BrutorLogger("test-lifecycle"))],
            logger_name="lifecycle-audit",
            database_url=url,
        )

        def roles(s):
            for tid in ("t1", "t2"):
                s.add(TenantRole(id=f"role-{tid}-user", tenant_id=tid, name="Tenant User", is_system=True))
                s.add(TenantRole(id=f"role-{tid}-other", tenant_id=tid, name="Other", is_system=False))

        harness.seed(roles)
        yield harness
        harness.close()


_n = {"i": 0}
#: The username of each person this module made, by id. (An id can come
#: again on a database that reuses the ids of deleted rows: a record is
#: the person's when it names its username.)
_names: dict = {}


def _person(h, tenant: str = "t1") -> int:
    r = h.client.post(
        END_USERS,
        json={"username": f"person{_next()}", "email": f"p{_n['i']}@{tenant}.example", "password": "Long-enough-pw-1",
              "group_ids": [f"group-default-{tenant}"]},
        headers=h.headers(tenant),
    )
    assert r.status_code in (200, 201), r.text
    user = r.json()["user"]
    _names[int(user["id"])] = user["username"]
    return int(user["id"])


def _next() -> int:
    _n["i"] += 1
    return _n["i"]


def _admin(h, tenant: str = "t1") -> str:
    username = f"adm{_next()}"
    s = h.Factory()
    try:
        UnifiedAuthService().create_tenant_admin(
            username=username, email=f"{username}@{tenant}.example", password=PASSWORD,
            tenant_id=tenant, db=s, role_id=f"role-{tenant}-admin",
        )
        s.commit()
        return s.query(TenantAdmin.id).filter(TenantAdmin.username == username).scalar()
    finally:
        s.close()


def _records(h, action: str, target) -> list:
    s = h.Factory()
    try:
        rows = (
            s.query(TenantAdminAuditLog)
            .filter(TenantAdminAuditLog.action == action, TenantAdminAuditLog.resource_id == str(target))
            .all()
        )
        return [
            {
                "admin_id": r.admin_id,
                "tenant_id": r.tenant_id,
                "success": r.success,
                "timestamp": r.timestamp,
                "details": r.details if isinstance(r.details, dict) else json.loads(r.details),
            }
            for r in rows
            if not isinstance(target, int) or _names.get(target) in _usernames(r.details)
        ]
    finally:
        s.close()


def _usernames(details) -> set:
    details = details if isinstance(details, dict) else json.loads(details)
    return {(details.get(side) or {}).get("username") for side in ("before", "after")}


def _me(h, tenant: str = "t1") -> str:
    return h.client.get("/v1/admin/users/me", headers=h.headers(tenant)).json()["id"]


class TestDeletingAPerson:
    def test_the_record_says_who_whom_when_and_what_went(self, h):
        target = _person(h)
        s = h.Factory()
        try:
            s.add(EndUserRecoveryCode(id=f"rc-{target}-1", tenant_id="t1", end_user_id=target, code_sha256="a" * 64))
            s.add(EndUserRecoveryCode(id=f"rc-{target}-2", tenant_id="t1", end_user_id=target, code_sha256="b" * 64))
            s.add(AgentIdentity(id=f"agent-{target}", tenant_id="t1", name=f"agent-{target}", owner_user_id=target))
            s.commit()
        finally:
            s.close()

        r = h.client.delete(f"{END_USERS}/{target}", headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        expected = {
            "removed": {"end_user_recovery_codes": 2, "resource_group_memberships": 1},
            "detached": {"agent_identities.owner_user_id": 1},
        }
        assert {k: r.json()[k] for k in ("removed", "detached")} == expected

        [record] = _records(h, "end_user_delete", target)
        details = record["details"]
        assert SHAPE <= set(details)
        assert "TBD" not in json.dumps(details) and "cleanup" not in details
        # Who, whom, when, what.
        assert record["admin_id"] == _me(h) and record["tenant_id"] == "t1" and record["success"] is True
        assert record["timestamp"] is not None
        assert details["before"]["id"] == str(target) and details["before"]["username"].startswith("person")
        assert details["after"] is None and details["outcome"] == "succeeded"
        assert {k: details[k] for k in ("removed", "detached")} == expected
        # The owner was cleared, the agent kept.
        s = h.Factory()
        try:
            assert s.get(AgentIdentity, f"agent-{target}").owner_user_id is None
        finally:
            s.close()

    def test_a_person_with_nothing_attached_removes_nothing_else(self, h):
        s = h.Factory()
        try:
            person = EndUser(tenant_id="t1", username=f"bare{_next()}", email=None, password_hash="x",
                             role_id="role-t1-user", is_active=True, is_verified=True)
            s.add(person)
            s.commit()
            target = person.id
            _names[target] = person.username
        finally:
            s.close()
        assert h.client.delete(f"{END_USERS}/{target}", headers=h.headers("t1")).status_code == 200
        [record] = _records(h, "end_user_delete", target)
        assert (record["details"]["removed"], record["details"]["detached"]) == ({}, {})

    def test_what_goes_with_reads_every_reference_from_the_schema(self, h):
        """Every foreign key to `end_users.id` is counted, whatever table it
        is in: a table added later needs no change here."""
        import app.database.models  # noqa: F401
        from app.database import Base

        refs = {
            (t.name, fk.parent.name, (fk.ondelete or "").upper())
            for t in Base.metadata.tables.values()
            for fk in t.foreign_keys
            if fk.column.table is EndUser.__table__ and fk.column.name == "id"
        }
        assert ("resource_group_memberships", "user_id", "CASCADE") in refs
        assert ("agent_identities", "owner_user_id", "SET NULL") in refs
        # Every reference is one the delete either removes or clears: any
        # other kind would refuse the delete in the database.
        assert {kind for *_, kind in refs} <= {"CASCADE", "SET NULL"}
        s = h.Factory()
        try:
            assert what_goes_with(s, 987654321) == {"removed": {}, "detached": {}}
        finally:
            s.close()


class TestEveryLifecycleRecordHasTheShape:
    """Creation, status change, deletion of a person; creation, update,
    deactivation, deletion and a new role of an administrator."""

    def test_a_persons_lifecycle(self, h):
        target = _person(h)
        h.client.patch(f"{END_USERS}/{target}/status", json={"is_active": False}, headers=h.headers("t1"))
        h.client.delete(f"{END_USERS}/{target}", headers=h.headers("t1"))
        created, = _records(h, "create_end_user", target)
        status, = _records(h, "end_user_status_update", target)
        deleted, = _records(h, "end_user_delete", target)
        for record in (created, status, deleted):
            assert SHAPE <= set(record["details"]), record
            assert record["admin_id"] == _me(h)
        assert created["details"]["before"] is None
        assert created["details"]["after"]["username"].startswith("person")
        assert created["details"]["groups_added"] == ["group-default-t1"]
        assert status["details"]["changes"]["is_active"] == {"before": True, "after": False}

    def test_an_administrators_lifecycle(self, h):
        r = h.client.post(
            ADMINS,
            json={"username": f"new{_next()}", "email": f"new{_n['i']}@t1.example", "password": "Another-pass-9!",
                  "tenant_id": "t1"},
            headers=h.headers("t1"),
        )
        assert r.status_code == 201, r.text
        target = r.json()["id"]
        h.client.patch(f"{ADMINS}/{target}", json={"full_name": "Renamed", "password": "Yet-another-9!"},
                       headers=h.headers("t1"))
        h.client.patch(f"{ADMINS}/{target}/role", json={"role_id": "role-t1-other"}, headers=h.headers("t1"))
        h.client.patch(f"{ADMINS}/{target}", json={"is_active": False}, headers=h.headers("t1"))
        h.client.delete(f"{ADMINS}/{target}", headers=h.headers("t1"))

        created, = _records(h, "tenant_admin_created", target)
        updates = _records(h, "tenant_admin_updated", target)
        role, = _records(h, "role_assigned", target)
        deleted, = _records(h, "tenant_admin_soft_deleted", target)
        for record in (created, *updates, role, deleted):
            assert SHAPE <= set(record["details"]), record
            assert record["admin_id"] == _me(h) and record["tenant_id"] == "t1"
        assert created["details"]["before"] is None and created["details"]["after"]["id"] == target
        renamed, deactivated = updates
        assert renamed["details"]["changes"]["full_name"]["after"] == "Renamed"
        assert renamed["details"]["credential_replaced"] is True
        assert "Yet-another" not in json.dumps(renamed["details"])
        assert deactivated["details"]["changes"]["is_active"] == {"before": True, "after": False}
        assert role["details"]["changes"]["role_id"] == {"before": "role-t1-admin", "after": "role-t1-other"}
        assert deleted["details"]["deletion_type"] == "soft"


def test_no_audit_record_is_written_with_a_placeholder():
    """A class guard: no admin route of either edition writes `TBD` (or any
    placeholder) where the record should say what happened."""
    root = pathlib.Path(__file__).resolve().parent.parent
    placeholder = re.compile(r"""["'](TBD|TODO|FIXME|XXX)["']""")
    found = [
        f"{path.relative_to(root)}:{n}"
        for tree in ("app", "enterprise/brutor_enterprise")
        if (root / tree).is_dir()
        for path in (root / tree).rglob("*.py")
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if placeholder.search(line)
    ]
    assert found == []
    # The guard, against the shape it forbids.
    assert placeholder.search('"api_keys_deleted": "TBD",')
