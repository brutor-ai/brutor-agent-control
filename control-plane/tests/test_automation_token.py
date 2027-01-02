# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`python main.py automation-token`: a script's way into the admin API where
administrators have a second factor. It issues what an administrator could, for
a short time, says who asked, and never what a service account cannot hold.
"""

import pytest
from click.testing import CliRunner

from app.api.v1.endpoints.admin.service_accounts import create_service_account_router
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.service_account import ServiceAccount, ServiceAccountToken
from app.services import automation_token as command
from app.services.mfa import break_glass, policy
from tests.admin_endpoint_harness import build_admin_harness

SA = "/v1/admin/service-accounts"
WHY = ["--reason", "the set-up step of the test"]


@pytest.fixture()
def h(monkeypatch):
    harness = build_admin_harness([create_service_account_router()], logger_name="automation-token")
    monkeypatch.setattr(break_glass, "_engine", lambda: harness.engine)
    yield harness
    harness.close()


def run(*arguments):
    return CliRunner().invoke(command.automation_token, list(arguments))


def rows(h, model):
    with h.Factory() as s:
        return s.query(model).all()


def test_it_works_for_minutes_with_what_was_asked(h):
    done = run("ci-setup", *WHY, "--tenant", "t1", "--permission", "service_account:read", "--minutes", "5")
    assert done.exit_code == 0, done.output
    token = done.stdout.strip()
    assert token.startswith("bsa_") and "\n" not in token
    listed = h.client.get(SA, headers={"Authorization": f"Bearer {token}"})
    assert listed.status_code == 200 and [one["name"] for one in listed.json()["service_accounts"]] == ["ci-setup"]
    (issued,) = rows(h, ServiceAccountToken)
    assert token not in (issued.token_sha256, issued.token_prefix) and issued.permissions == ["service_account:read"]
    assert (issued.expires_at - issued.created_at).total_seconds() == 300
    (entry,) = [r for r in rows(h, TenantAdminAuditLog) if r.action == "service_account_token_issued_by_operator"]
    assert entry.details["operator"] and entry.details["reason"] == WHY[1] and token not in str(entry.details)
    # Again: the same account, another token.
    again = run("ci-setup", *WHY, "--tenant", "t1").stdout.strip()
    assert again != token and len(rows(h, ServiceAccount)) == 1


def test_never_what_manages_people_or_decides(h):
    from app.core.admin_user.service_account_principal import NOT_GRANTABLE

    token = run("ci-setup", *WHY, "--tenant", "t1").stdout.strip()
    (issued,) = rows(h, ServiceAccountToken)
    assert not NOT_GRANTABLE & set(issued.permissions)
    assert h.client.post(SA, headers={"Authorization": f"Bearer {token}"}, json={"name": "x-bot", "permissions": ["admin:user:read"]}).status_code == 403
    for wrong in ("roles:assign", "system:admin", "no:such"):
        assert run("other", *WHY, "--tenant", "t1", "--permission", wrong).exit_code == 2


@pytest.mark.parametrize("arguments", [
    ["ci-setup", "--reason", "short", "--tenant", "t1"], ["x", *WHY, "--tenant", "t1"], ["ci-setup", *WHY, "--tenant", "nobody"],
    ["ci-setup", *WHY, "--tenant", "t1", "--minutes", "1441"], ["ci-setup", "--tenant", "t1"]])
def test_it_refuses_and_changes_nothing(h, arguments):
    done = run(*arguments)
    assert done.exit_code == 2 and "bsa_" not in done.output
    assert not rows(h, ServiceAccount)


def test_an_account_of_an_administrator_is_not_used(h):
    h.client.post(SA, headers=h.headers("t1"), json={"name": "Nightly", "permissions": ["admin:user:read"]})
    done = run("nightly", *WHY, "--tenant", "t1")
    assert done.exit_code == 2 and "administrator made" in done.output and not rows(h, ServiceAccountToken)


def test_not_where_every_tenant_is_a_customers(h, monkeypatch):
    monkeypatch.setattr(policy, "always_required", lambda: True)
    assert run("ci-setup", *WHY, "--tenant", "t1").exit_code == 2 and not rows(h, ServiceAccount)
