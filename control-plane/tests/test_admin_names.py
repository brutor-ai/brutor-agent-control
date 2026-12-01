# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
One normalisation of administrators' names and addresses.

A tenant administrator's user name and e-mail address are unique within the
tenant without regard to case, a system administrator's across the
installation, and a service account's name within its tenant: unique indexes
on the lower-cased values. Every lookup by name or address goes through
`same_name` (`app/database/names.py`): the database's `lower()` of the trimmed
value, on both sides. This file pins the predicate and the indexes and holds
the source to it: no lookup compares an administrator's name or address any
other way.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError

from app.database.models.admin import SystemAdmin, TenantAdmin
from app.database.models.service_account import ServiceAccount
from app.database.names import same_name
from tests.admin_endpoint_harness import PASSWORD, build_admin_harness

ROOT = Path(__file__).resolve().parents[1]


def test_the_predicate_folds_both_sides_in_the_database():
    sql = str(same_name(TenantAdmin.username, "Alice").compile(dialect=postgresql.dialect()))
    assert sql == "lower(tenant_admins.username) = lower(trim(%(trim_1)s))"


@pytest.mark.parametrize("table,name,columns", [
    (TenantAdmin.__table__, "uix_tenant_admins_tenant_username", ["tenant_id", "lower(username)"]),
    (TenantAdmin.__table__, "uix_tenant_admins_tenant_email", ["tenant_id", "lower(email)"]),
    (SystemAdmin.__table__, "uix_system_admins_username", ["lower(username)"]),
    (SystemAdmin.__table__, "uix_system_admins_email", ["lower(email)"]),
    (ServiceAccount.__table__, "uix_service_accounts_tenant_name", ["tenant_id", "lower(name)"]),
])
def test_the_unique_indexes_are_on_the_lower_cased_values(table, name, columns):
    (index,) = [i for i in table.indexes if i.name == name]
    assert index.unique
    assert [str(getattr(e, "text", getattr(e, "name", e))) for e in index.expressions] == columns


def test_no_lookup_compares_an_administrators_name_another_way():
    pattern = re.compile(
        r"(TenantAdmin|SystemAdmin)\.(username|email)\s*(==|!=)|"
        r"func\.lower\((TenantAdmin|SystemAdmin)\.(username|email)\)|"
        r"(TenantAdmin|SystemAdmin)\.(username|email)\.(ilike|like|in_)\(|"
        r"filter_by\([^)]*\b(username|email)\s*="
    )
    offenders = []
    for base in ("app", "enterprise/brutor_enterprise"):
        for path in (ROOT / base).rglob("*.py"):
            rel = str(path.relative_to(ROOT))
            for n, line in enumerate(path.read_text().splitlines(), 1):
                if pattern.search(line):
                    offenders.append(f"{rel}:{n}: {line.strip()}")
    assert offenders == [], "compare administrators' names with same_name:\n" + "\n".join(offenders)


@pytest.fixture()
def h():
    harness = build_admin_harness([], logger_name="admin-names")
    yield harness
    harness.close()


def test_a_name_in_another_case_is_the_same_administrator(h):
    def twin(s):
        s.add(TenantAdmin(
            id="twin", tenant_id="t1", role_id="role-t1-admin", username="ADMIN_T1",
            email="other@t1.example", password_hash="x",
        ))

    with pytest.raises(IntegrityError):
        h.seed(twin)

    def twin_address(s):
        s.add(TenantAdmin(
            id="twin2", tenant_id="t1", role_id="role-t1-admin", username="someone_else",
            email="ADMIN@T1.EXAMPLE", password_hash="x",
        ))

    with pytest.raises(IntegrityError):
        h.seed(twin_address)


def test_creating_an_administrator_in_another_case_is_refused(h):
    r = h.client.post(
        "/v1/admin/users/tenant",
        headers=h.headers("t1"),
        json={"tenant_id": "t1", "username": "Admin_T1", "email": "new@t1.example", "password": PASSWORD + "x"},
    )
    assert r.status_code in (400, 409), r.text
