# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Separation of duty on an AI System's contract.

* Approving, rejecting and promoting take `ai_system_contract:approve`: held
  by the roles that hold `resourcegroup:update` (the Tenant Admin role holds
  every permission), never by a service account (not grantable).
* The person who minted a draft may not approve it or promote it (`403
  self_approval_refused`, the vocabulary of tool approvals), through the
  Console or the CLI. Rejecting stays open to them.
* A draft a service account minted (CI) may be approved by any person
  holding the permission, and still not by a service account.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.ai_system_contracts import create_ai_system_contracts_router
from app.core.admin_user.permissions import PERMISSION_READ_ONLY, Permission
from app.core.admin_user.service_account_principal import NOT_GRANTABLE
from app.core.logging_system import BrutorLogger
from app.database.models.ai_system_contract import AISystemContract
from app.database.models.resource_group import GroupType, ResourceGroup
from tests.app_factory import every_permission
from tests.cli_session_harness import add_admin, audit_rows, bearer, build, cli_headers, code_of

SA = "/v1/admin/service-accounts"
APPROVE = Permission.AI_SYSTEM_CONTRACT_APPROVE.value


@pytest.fixture()
def h(monkeypatch):
    harness = build(monkeypatch, [create_ai_system_contracts_router(BrutorLogger("sod"))])
    harness.seed(lambda s: s.add(ResourceGroup(
        id="sys", tenant_id="t1", name="sys", hierarchy_level=0, inherit_resources=True, is_active=True,
        is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent", owner="team", intended_use="x",
    )))
    from app.services import ai_system_contract_service

    monkeypatch.setattr(ai_system_contract_service, "_require_replay_into_production", lambda db, c: None)
    everything = [p.value for p in every_permission() if p.value != "system:admin"]
    add_admin(harness, "t1", "second", everything)
    yield harness
    harness.close()


def _mint(h, headers):
    r = h.client.post("/v1/admin/ai-systems/sys/contracts", params={"force": "true"}, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()["contract"]


def _act(h, cid, verb, headers, **body):
    return h.client.post(f"/v1/admin/contracts/{cid}/{verb}", json=body, headers=headers)


def _service_account_token(h, permissions):
    account = h.client.post(SA, headers=h.headers("t1"), json={"name": "ci-release", "permissions": permissions})
    assert account.status_code in (200, 201), account.text
    r = h.client.post(f"{SA}/{account.json()['id']}/tokens", headers=h.headers("t1"), json={"name": "pipeline"})
    return {**bearer(r.json()["token"])}


class TestThePermission:
    def test_it_is_registered_not_read_only_and_never_a_service_accounts(self):
        assert PERMISSION_READ_ONLY[Permission.AI_SYSTEM_CONTRACT_APPROVE] is False
        assert APPROVE in NOT_GRANTABLE and "tool_approval:manage" in NOT_GRANTABLE

    def test_the_roles_that_update_resource_groups_hold_it(self):
        from app.services.tenant.tenant_provisioning import TenantProvisioner

        roles = TenantProvisioner(BrutorLogger("roles")).get_default_tenant_roles()
        assert any(Permission.RESOURCE_GROUP_UPDATE.value in r["permissions"] for r in roles.values())
        for name, role in roles.items():
            held = set(role["permissions"])
            if Permission.RESOURCE_GROUP_UPDATE.value in held:
                assert APPROVE in held, name

    def test_a_service_account_is_never_granted_it(self, h):
        r = h.client.post(SA, headers=h.headers("t1"), json={"name": "ci-x", "permissions": [APPROVE]})
        assert r.status_code in (400, 403, 422), r.text

    @pytest.mark.parametrize("verb,body", [("approve", {}), ("reject", {"reason": "no"}), ("promote", {})])
    def test_updating_resource_groups_is_not_enough(self, h, verb, body):
        add_admin(h, "t1", "editor", [Permission.RESOURCE_GROUP_UPDATE.value, Permission.RESOURCE_GROUP_READ.value])
        contract = _mint(h, h.headers("t1"))
        r = _act(h, contract["id"], verb, cli_headers(h, "editor"), **body)
        assert r.status_code == 403 and APPROVE in r.text


class TestTheMinterDoesNotApprove:
    @pytest.mark.parametrize("via", ["console", "cli"])
    def test_approve_is_refused_to_the_minter(self, h, via):
        headers = h.headers("t1") if via == "console" else cli_headers(h)
        contract = _mint(h, headers)
        assert (contract["created_by"], contract["created_by_principal"]) == ("admin_t1", "tenant")
        r = _act(h, contract["id"], "approve", headers)
        assert r.status_code == 403 and code_of(r) == "self_approval_refused"
        s = h.Factory()
        try:
            assert s.get(AISystemContract, contract["id"]).approved_by is None
        finally:
            s.close()

    def test_promote_is_refused_to_the_minter_after_another_approved(self, h):
        contract = _mint(h, h.headers("t1"))
        assert _act(h, contract["id"], "approve", cli_headers(h, "second")).status_code == 200
        r = _act(h, contract["id"], "promote", h.headers("t1"))
        assert r.status_code == 403 and code_of(r) == "self_approval_refused"
        r = _act(h, contract["id"], "promote", cli_headers(h, "second"))
        assert r.status_code == 200 and r.json()["status"] == "active"

    def test_the_minter_may_reject(self, h):
        contract = _mint(h, h.headers("t1"))
        r = _act(h, contract["id"], "reject", h.headers("t1"), reason="minted by mistake")
        assert r.status_code == 200 and r.json()["status"] == "rejected"

    def test_another_person_approves_and_is_recorded(self, h):
        contract = _mint(h, h.headers("t1"))
        r = _act(h, contract["id"], "approve", cli_headers(h, "second"))
        assert r.status_code == 200
        body = r.json()
        assert (body["approved_by"], body["approved_by_principal"]) == ("second", "tenant")
        (row,) = audit_rows(h, "ai_system_contract_approve")
        assert row.channel == "cli" and row.details["step_up"] == "not_enrolled"

    def test_the_minter_is_compared_by_principal_and_id_not_by_name(self, h):
        """A person renamed to the minter's old name is not the minter; the
        minter renamed is still the minter."""
        from app.database.models.admin import TenantAdmin

        contract = _mint(h, h.headers("t1"))
        s = h.Factory()
        try:
            s.query(TenantAdmin).filter(TenantAdmin.username == "admin_t1").one().username = "renamed"
            # The old name is free before the other person takes it: one
            # flush would update both rows in the order of their ids.
            s.flush()
            s.query(TenantAdmin).filter(TenantAdmin.username == "second").one().username = "admin_t1"
            s.commit()
        finally:
            s.close()
        assert _act(h, contract["id"], "approve", cli_headers(h, "renamed")).status_code == 403
        assert _act(h, contract["id"], "approve", cli_headers(h, "admin_t1")).status_code == 200


class TestADraftCiMinted:
    def test_any_person_holding_the_permission_approves_it(self, h):
        ci = _service_account_token(h, [Permission.RESOURCE_GROUP_UPDATE.value, Permission.RESOURCE_GROUP_READ.value])
        contract = _mint(h, ci)
        assert contract["created_by_principal"] == "service_account"
        assert contract["created_by"].startswith("service-account:")
        r = _act(h, contract["id"], "approve", h.headers("t1"))
        assert r.status_code == 200, r.text
        assert _act(h, contract["id"], "promote", h.headers("t1")).status_code == 200

    @pytest.mark.parametrize("verb,body", [("approve", {}), ("reject", {"reason": "no"}), ("promote", {})])
    def test_the_service_account_never_decides_it(self, h, verb, body):
        ci = _service_account_token(h, [Permission.RESOURCE_GROUP_UPDATE.value, Permission.RESOURCE_GROUP_READ.value])
        contract = _mint(h, ci)
        r = _act(h, contract["id"], verb, ci, **body)
        assert r.status_code == 403
