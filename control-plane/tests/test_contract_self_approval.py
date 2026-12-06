# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Self-approval of an AI System's contract: an installation setting.

* By default the person who minted a draft may not approve or promote it
  (`403 self_approval_refused`): a second person must.
* BRUTOR_CONTRACT_SELF_APPROVAL_ENABLED (an installation's environment,
  default off) lets the minter approve and promote it. The approval is
  never silent: the answer, the contract (`self_approved`), its portable
  document, the sealed promotion record, the audit rows and the evidence
  resolvers say so (their database-backed tests are in
  `tests/test_compliance_resolvers_pg.py`).
* It is the installation's alone: no tenant setting and no request field
  turns it on.
* A service account still never approves; with the setting off, the minter
  cannot reach `active` through promote either.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from app import env_vars
from app.api.v1.endpoints.admin.ai_system_contracts import create_ai_system_contracts_router
from app.api.v1.endpoints.admin.tenant_settings import create_tenant_settings_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.ai_system_contract import AISystemContract
from app.database.models.resource_group import GroupType, ResourceGroup
from app.env_registry import BOTH, REGISTRY
from tests.app_factory import every_permission
from tests.cli_session_harness import add_admin, audit_rows, bearer, build, cli_headers, code_of

SETTING = env_vars.BRUTOR_CONTRACT_SELF_APPROVAL_ENABLED
SA = "/v1/admin/service-accounts"
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def h(monkeypatch):
    monkeypatch.delenv(SETTING.name, raising=False)
    harness = build(monkeypatch, [create_ai_system_contracts_router(BrutorLogger("sap")),
                                  create_tenant_settings_router(BrutorLogger("sap-settings"))])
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


@pytest.fixture()
def sealed(monkeypatch):
    """The records the promotion seals, as the core would receive them."""
    sent = []
    monkeypatch.setattr("app.services.evidence.core_client.seal",
                        lambda t, recs, **kw: sent.extend(recs) or {"sealed": [{"record_id": "f" * 64}]})
    return sent


def _allow(monkeypatch, value="true"):
    monkeypatch.setenv(SETTING.name, value)


def _mint(h, headers):
    r = h.client.post("/v1/admin/ai-systems/sys/contracts", params={"force": "true"}, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()["contract"]


def _act(h, cid, verb, headers, **body):
    return h.client.post(f"/v1/admin/contracts/{cid}/{verb}", json=body, headers=headers)


def _stored(h, cid):
    s = h.Factory()
    try:
        return s.get(AISystemContract, cid)
    finally:
        s.close()


class TestTheSetting:
    def test_it_is_a_registered_installation_boolean_off_by_default(self):
        assert REGISTRY.find(SETTING.name) is SETTING
        assert SETTING.kind == "boolean" and SETTING.default == "false" and SETTING.edition == BOTH
        assert not SETTING.required and not SETTING.secret
        assert SETTING.name.startswith("BRUTOR_") and SETTING.name.endswith("_ENABLED")

    def test_unset_and_false_spellings_are_off(self, monkeypatch):
        from app.services import ai_system_contract_service as contracts

        monkeypatch.delenv(SETTING.name, raising=False)
        assert contracts.self_approval_allowed() is False
        for raw in ("false", "0", "no", "off", "FALSE"):
            monkeypatch.setenv(SETTING.name, raw)
            assert contracts.self_approval_allowed() is False, raw
        for raw in ("true", "1", "yes", "on", "True"):
            monkeypatch.setenv(SETTING.name, raw)
            assert contracts.self_approval_allowed() is True, raw

    def test_a_malformed_value_stops_the_start(self):
        problems = REGISTRY.view(enterprise=False).problems({SETTING.name: "maybe"}, missing=False)
        assert any(p.name == SETTING.name and p.kind == "invalid" for p in problems)

    def test_it_is_in_the_generated_env_example(self):
        # The Community file: the one every checkout has. The Enterprise file holds every
        # setting of its edition, this one too (enterprise/tests/test_env_registry.py).
        assert f"{SETTING.name}=" in (ROOT / ".env.example").read_text()

    def test_only_the_registry_and_the_service_read_it(self):
        """No tenant setting, no request field: the environment is the only source."""
        readers = sorted(
            str(p.relative_to(ROOT)) for p in [*(ROOT / "app").rglob("*.py"),
                                              *(ROOT / "enterprise" / "brutor_enterprise").rglob("*.py")]
            if f"{SETTING.name}.flag" in p.read_text()
        )
        assert readers == ["app/services/ai_system_contract_service.py"]


class TestOffByDefault:
    @pytest.mark.parametrize("via", ["console", "cli"])
    def test_the_minter_is_refused(self, h, via):
        headers = h.headers("t1") if via == "console" else cli_headers(h)
        contract = _mint(h, headers)
        r = _act(h, contract["id"], "approve", headers)
        assert r.status_code == 403 and code_of(r) == "self_approval_refused"
        stored = _stored(h, contract["id"])
        assert stored.approved_by is None and stored.self_approved is False

    def test_the_list_says_self_approval_is_not_allowed(self, h):
        _mint(h, h.headers("t1"))
        body = h.client.get("/v1/admin/ai-systems/sys/contracts", headers=h.headers("t1")).json()
        assert body["self_approval_allowed"] is False
        assert body["contracts"][0]["self_approved"] is False

    def test_a_second_person_approval_is_not_self_approved(self, h, sealed):
        contract = _mint(h, h.headers("t1"))
        r = _act(h, contract["id"], "approve", cli_headers(h, "second"))
        assert r.status_code == 200 and r.json()["self_approved"] is False
        (row,) = audit_rows(h, "ai_system_contract_approve")
        assert row.details["self_approved"] is False
        assert _act(h, contract["id"], "promote", cli_headers(h, "second")).status_code == 200
        assert sealed[-1]["context"]["self_approved"] == "false"


class TestAdversarialWithTheSettingOff:
    def test_the_minter_cannot_reach_active_through_promote(self, h):
        """Neither without an approval nor after another person's: promote
        is the same separation of duty, not a way around approve."""
        contract = _mint(h, h.headers("t1"))
        r = _act(h, contract["id"], "promote", h.headers("t1"))
        assert r.status_code == 403 and code_of(r) == "self_approval_refused"
        assert _act(h, contract["id"], "approve", cli_headers(h, "second")).status_code == 200
        r = _act(h, contract["id"], "promote", cli_headers(h))
        assert r.status_code == 403 and code_of(r) == "self_approval_refused"
        assert _stored(h, contract["id"]).status == "draft"

    def test_a_self_approval_made_while_allowed_cannot_be_promoted_by_the_minter_once_off(self, h, monkeypatch):
        contract = _mint(h, h.headers("t1"))
        _allow(monkeypatch)
        assert _act(h, contract["id"], "approve", h.headers("t1")).status_code == 200
        monkeypatch.setenv(SETTING.name, "false")
        r = _act(h, contract["id"], "promote", h.headers("t1"))
        assert r.status_code == 403 and code_of(r) == "self_approval_refused"

    def test_a_tenant_setting_does_not_turn_it_on(self, h):
        r = h.client.patch("/v1/admin/tenants/current", headers=h.headers("t1"), json={"settings": {
            "contract_self_approval_enabled": True, SETTING.name: "true", "self_approval_allowed": True}})
        assert r.status_code in (200, 422), r.text
        contract = _mint(h, h.headers("t1"))
        r = _act(h, contract["id"], "approve", h.headers("t1"))
        assert r.status_code == 403 and code_of(r) == "self_approval_refused"

    @pytest.mark.parametrize("body", [{"self_approved": True}, {"self_approval": True}, {SETTING.name: "true"}])
    def test_no_request_field_turns_it_on(self, h, body):
        contract = _mint(h, h.headers("t1"))
        r = _act(h, contract["id"], "approve", h.headers("t1"), **body)
        assert r.status_code == 422, r.text
        assert _stored(h, contract["id"]).approved_by is None

    def test_no_query_parameter_or_header_turns_it_on(self, h):
        contract = _mint(h, h.headers("t1"))
        r = h.client.post(f"/v1/admin/contracts/{contract['id']}/approve", json={},
                          params={SETTING.name: "true", "self_approval": "true"},
                          headers={**h.headers("t1"), SETTING.name: "true", "X-Brutor-Self-Approval": "true"})
        assert r.status_code == 403 and code_of(r) == "self_approval_refused"


class TestOn:
    @pytest.mark.parametrize("via", ["console", "cli"])
    def test_the_minter_approves_and_it_is_recorded_as_self_approved(self, h, monkeypatch, via):
        _allow(monkeypatch)
        headers = h.headers("t1") if via == "console" else cli_headers(h)
        contract = _mint(h, headers)
        r = _act(h, contract["id"], "approve", headers)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["self_approved"] is True and body["is_approved"] is True
        assert (body["approved_by"], body["approved_by_principal"]) == ("admin_t1", "tenant")
        assert _stored(h, contract["id"]).self_approved is True
        (row,) = audit_rows(h, "ai_system_contract_approve")
        assert row.details["self_approved"] is True
        if via == "cli":
            assert row.channel == "cli"

    def test_the_list_and_the_document_say_so(self, h, monkeypatch):
        _allow(monkeypatch)
        contract = _mint(h, h.headers("t1"))
        assert _act(h, contract["id"], "approve", h.headers("t1")).status_code == 200
        body = h.client.get("/v1/admin/ai-systems/sys/contracts", headers=h.headers("t1")).json()
        assert body["self_approval_allowed"] is True
        assert body["contracts"][0]["self_approved"] is True
        doc = h.client.get(f"/v1/admin/ai-systems/sys/contracts/{contract['version']}/export",
                           headers=h.headers("t1"))
        assert doc.status_code == 200, doc.text
        assert doc.json()["contract"]["self_approved"] is True
        assert doc.json()["spec_version"] == "1.2"

    def test_the_document_validates_against_the_published_schema(self, h, monkeypatch):
        import jsonschema

        from app.standards import CONTRACT_SPEC, load_schema

        _allow(monkeypatch)
        contract = _mint(h, h.headers("t1"))
        assert _act(h, contract["id"], "approve", h.headers("t1")).status_code == 200
        doc = h.client.get(f"/v1/admin/ai-systems/sys/contracts/{contract['version']}/export",
                           headers=h.headers("t1")).json()
        schema = load_schema(CONTRACT_SPEC)
        jsonschema.validate(doc, schema)
        assert schema["properties"]["contract"]["properties"]["self_approved"]["type"] == "boolean"

    def test_the_minter_promotes_and_the_seal_and_audit_row_say_so(self, h, monkeypatch, sealed):
        _allow(monkeypatch)
        contract = _mint(h, h.headers("t1"))
        assert _act(h, contract["id"], "approve", h.headers("t1")).status_code == 200
        r = _act(h, contract["id"], "promote", h.headers("t1"))
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "active" and r.json()["self_approved"] is True
        (row,) = audit_rows(h, "ai_system_contract_promote")
        assert row.details["self_approved"] is True and row.details["self_promoted"] is True
        (record,) = [rec for rec in sealed if rec["record_type"] == "ai.brutor.epoch-boundary"]
        assert record["context"]["self_approved"] == "true"
        assert record["disposition"]["approver"] == "human"

    def test_a_second_person_approving_after_is_not_self_approved(self, h, monkeypatch):
        _allow(monkeypatch)
        contract = _mint(h, h.headers("t1"))
        assert _act(h, contract["id"], "approve", h.headers("t1")).json()["self_approved"] is True
        r = _act(h, contract["id"], "approve", cli_headers(h, "second"))
        assert r.status_code == 200 and r.json()["self_approved"] is False
        rows = audit_rows(h, "ai_system_contract_approve")
        # The earlier self-approval is still on record.
        assert [row.details["self_approved"] for row in rows] == [True, False]

    def test_a_service_account_still_never_approves(self, h, monkeypatch):
        _allow(monkeypatch)
        account = h.client.post(SA, headers=h.headers("t1"), json={
            "name": "ci-release",
            "permissions": [Permission.RESOURCE_GROUP_UPDATE.value, Permission.RESOURCE_GROUP_READ.value]})
        assert account.status_code in (200, 201), account.text
        token = h.client.post(f"{SA}/{account.json()['id']}/tokens", headers=h.headers("t1"),
                              json={"name": "pipeline"}).json()["token"]
        ci = bearer(token)
        contract = _mint(h, ci)
        for verb in ("approve", "promote"):
            assert _act(h, contract["id"], verb, ci).status_code == 403
        r = h.client.post(SA, headers=h.headers("t1"), json={
            "name": "ci-x", "permissions": [Permission.AI_SYSTEM_CONTRACT_APPROVE.value]})
        assert r.status_code in (400, 403, 422), r.text

    def test_the_minter_is_still_compared_by_principal_and_id(self, h, monkeypatch):
        """A person the setting lets approve is the minter, not someone with the minter's name."""
        from app.database.models.admin import TenantAdmin

        _allow(monkeypatch)
        contract = _mint(h, h.headers("t1"))
        s = h.Factory()
        try:
            s.query(TenantAdmin).filter(TenantAdmin.username == "admin_t1").one().username = "renamed"
            s.flush()
            s.query(TenantAdmin).filter(TenantAdmin.username == "second").one().username = "admin_t1"
            s.commit()
        finally:
            s.close()
        r = _act(h, contract["id"], "approve", cli_headers(h, "admin_t1"))
        assert r.status_code == 200 and r.json()["self_approved"] is False


class TestTheServiceRule:
    """`refuse_the_minter` on its own: plants for the guard."""

    def _contract(self, **kw):
        return AISystemContract(version=1, created_by="alice", created_by_principal="tenant",
                                created_by_id="a1", **kw)

    def _alice(self, is_person=True):
        from app.services.ai_system_contract_service import Actor

        return Actor(principal="tenant", id="a1", username="alice", is_person=is_person)

    def test_off_refuses_on_allows_and_another_person_is_not_a_self_approval(self, monkeypatch):
        from app.services import ai_system_contract_service as contracts

        monkeypatch.delenv(SETTING.name, raising=False)
        with pytest.raises(contracts.SelfApprovalRefused):
            contracts.refuse_the_minter(self._contract(), self._alice(), "approve")
        _allow(monkeypatch)
        assert contracts.refuse_the_minter(self._contract(), self._alice(), "approve") is True
        bob = contracts.Actor(principal="tenant", id="b1", username="bob", is_person=True)
        assert contracts.refuse_the_minter(self._contract(), bob, "approve") is False

    def test_the_waiver_is_for_a_person_only(self, monkeypatch):
        from app.services import ai_system_contract_service as contracts

        _allow(monkeypatch)
        with pytest.raises(contracts.SelfApprovalRefused):
            contracts.refuse_the_minter(self._contract(), self._alice(is_person=False), "approve")


class TestTheRevision:
    def _module(self):
        (path,) = (ROOT / "alembic" / "versions").glob("*_sap1_contract_self_approval.py")
        spec = importlib.util.spec_from_file_location("sap1", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_it_follows_the_server_config_names_revision_on_the_one_chain(self):
        from alembic.config import Config
        from alembic.script import ScriptDirectory

        module = self._module()
        assert (module.revision, module.down_revision) == ("sap1_contract_self_approval",
                                                           "cfg4_server_config_names")
        config = Config(str(ROOT / "alembic.ini"))
        config.set_main_option("script_location", str(ROOT / "alembic"))
        script = ScriptDirectory.from_config(config)
        (head,) = script.get_heads()
        assert "sap1_contract_self_approval" in {r.revision for r in script.walk_revisions("base", head)}

    def test_its_words_are_the_models(self):
        from app.database import Base
        from app.database.models import ai_system_contract as model
        import app.database.models  # noqa: F401

        assert self._module().SELF_APPROVED_COMMENT == model.SELF_APPROVED_COMMENT
        column = Base.metadata.tables["ai_system_contracts"].columns["self_approved"]
        assert column.nullable is False and column.comment == model.SELF_APPROVED_COMMENT
