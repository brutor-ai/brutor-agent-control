# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `AIAsset` kind (`/v1/admin/config`): the governance an operator records
of an AI asset in the register, in both editions.

* a resource created in the same apply gets its asset the way the register's
  sync makes it, then its governance; a second apply writes nothing; the
  round trip export → plan is empty;
* an asset the sync found is adopted, and the admin API reads what the apply
  wrote (one source of truth); a console edit is `changed_outside`;
* an omitted field is the register's default; the sync-owned display name
  and the review status are unmanaged;
* the register's checks at plan time: a risk tier on a component, a GPAI
  track on anything but a model, `warn`/`enforce`; a description; a
  `displayName` of a discovered asset;
* manual (`external`) assets: created, updated, pruned;
* references: a missing resource, another tenant's, a kind that is not a
  configuration kind here, a resource this plan deletes;
* permissions: `ai_asset:write`;
* a Community server refuses the Enterprise kinds (`kind_not_available`).
"""

from __future__ import annotations

import copy

import pytest

from app.api.v1.endpoints.admin.ai_assets import create_ai_assets_router
from app.api.v1.endpoints.admin.config import create_config_router
from app.composition.config_kinds import CONFIG_KINDS
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.ai_asset import AiAsset
from app.database.models.llm_model import LLModel
from app.services.asset_registry_service import AssetRegistryService
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/config"
SECRET = "sk-asset-test-0123456789abcdef"
_n = {"i": 0}


def _encryption():
    from app.services.config_manager import ConfigManager
    from app.services.oauth.encryption_service import EncryptionService

    return EncryptionService(config_manager=ConfigManager(logger=BrutorLogger("t"), validate=False))


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-config-ai-assets")
    for url in throwaway_pg_database("config_ai_assets"):
        harness = build_admin_harness([
            create_config_router(log, encryption_service=_encryption()),
            create_ai_assets_router(log),
        ], database_url=url)
        yield harness
        harness.close()


def _stack() -> str:
    _n["i"] += 1
    return f"assets-{_n['i']}"


def _doc(kind: str, name: str, spec: dict, **meta) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": kind, "metadata": {"name": name, **meta}, "spec": spec}


def _provider(name: str) -> dict:
    return _doc("Provider", name, {"displayName": name.title(), "category": "self_hosted",
                                   "defaultApiUrl": "https://vllm.example.com/v1"})


def _model(name: str, provider: str) -> dict:
    return _doc("Model", name, {"providerRef": {"name": provider}, "modelName": "llama-4-scout", "mode": "chat",
                                "apiUrl": "https://vllm.example.com/v1",
                                "apiKey": {"secretRef": {"env": "VLLM_API_KEY"}}})


def _asset(name: str, **spec) -> dict:
    return _doc("AIAsset", name, {"subjectKind": "Model", **spec})


def _body(docs, stack, **extra):
    return {"documents": docs, "stack": stack, "secrets": {"env:VLLM_API_KEY": SECRET}, **extra}


def _plan(h, docs, stack, headers=None, **extra):
    return h.client.post(f"{BASE}/plan", json=_body(docs, stack, **extra), headers=headers or h.headers("t1"))


def _apply(h, docs, stack, headers=None, **extra):
    return h.client.post(f"{BASE}/apply", json=_body(docs, stack, **extra), headers=headers or h.headers("t1"))


def _actions(plan: dict) -> dict:
    return {f"{r['kind']}/{r['name']}": r["action"] for r in plan["resources"]}


def _problems(r) -> set:
    return {(p["path"], p["code"]) for p in r.json()["detail"]["problems"]}


def _count(h, model, **filters) -> int:
    with h.Factory() as s:
        return s.query(model).filter_by(**filters).count()


def _asset_row(h, model_name: str, tenant: str = "t1") -> AiAsset:
    with h.Factory() as s:
        model = s.query(LLModel).filter_by(tenant_id=tenant, name=model_name).one()
        row = s.query(AiAsset).filter_by(tenant_id=tenant, asset_kind="llm_model", ref_id=model.id).one()
        s.expunge(row)
        return row


def _with_model(stack: str):
    p, m = f"{stack}-p", f"{stack}-m"
    return p, m, [_provider(p), _model(m, p)]


class TestApply:
    def test_a_model_and_its_asset_in_one_apply_then_nothing_to_do(self, h):
        stack = _stack()
        _, m, docs = _with_model(stack)
        asset = _asset(m, owner="ml-platform", lifecycleStage="approved", gpaiClassification="gpai",
                       operatedBy="third_party", tags=["b", "a", "a"], intendedUse="Answers questions")
        r = _plan(h, docs + [asset], stack)
        assert r.status_code == 200, r.text
        assert _actions(r.json())[f"AIAsset/Model/{m}"] == "create"
        before = _count(h, TenantAdminAuditLog, tenant_id="t1", action="ai_asset.create")
        r = _apply(h, docs + [asset], stack)
        assert r.status_code == 200, r.text
        row = _asset_row(h, m)
        assert (row.owner, row.lifecycle_stage, row.gpai_classification, row.operated_by) == (
            "ml-platform", "approved", "gpai", "third_party")
        assert row.tags == ["a", "b"] and row.source == "discovered" and row.display_name == m
        assert _count(h, TenantAdminAuditLog, tenant_id="t1", action="ai_asset.create") == before + 1
        again = _plan(h, docs + [asset], stack).json()
        assert set(_actions(again).values()) == {"noop"}

    def test_the_export_plans_as_nothing_to_do(self, h):
        stack = _stack()
        _, m, docs = _with_model(stack)
        assert _apply(h, docs + [_asset(m, owner="o", tags=["x"])], stack).status_code == 200
        r = h.client.get(f"{BASE}/export", params={"kind": "AIAsset", "stack": stack}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        exported = r.json()["documents"]
        assert [d["metadata"]["name"] for d in exported] == [m]
        assert exported[0]["spec"] == {"subjectKind": "Model", "owner": "o", "tags": ["x"]}
        plan = _plan(h, docs + exported, stack).json()
        assert set(_actions(plan).values()) == {"noop"}

    def test_a_discovered_asset_is_adopted_and_the_admin_api_reads_what_was_applied(self, h):
        stack = _stack()
        _, m, docs = _with_model(stack)
        assert _apply(h, docs, stack).status_code == 200
        with h.Factory() as s:
            AssetRegistryService().sync_tenant(s, "t1")
            s.commit()
        row = _asset_row(h, m)
        r = _plan(h, docs + [_asset(m, owner="governance")], stack)
        assert _actions(r.json())[f"AIAsset/Model/{m}"] == "adopt"
        assert _apply(h, docs + [_asset(m, owner="governance")], stack).status_code == 409
        r = _apply(h, docs + [_asset(m, owner="governance")], stack, adopt=True)
        assert r.status_code == 200, r.text
        got = h.client.get(f"/v1/admin/assets/{row.id}", headers=h.headers("t1")).json()
        assert got["owner"] == "governance" and got["id"] == row.id
        # A console edit of the same row is seen as a change made outside.
        r = h.client.patch(f"/v1/admin/assets/{row.id}", json={"owner": "console"}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        plan = _plan(h, docs + [_asset(m, owner="governance")], stack).json()
        res = next(x for x in plan["resources"] if x["kind"] == "AIAsset")
        assert res["action"] == "update" and res["changed_outside"] is True

    def test_an_omitted_field_is_the_registers_default(self, h):
        stack = _stack()
        _, m, docs = _with_model(stack)
        assert _apply(h, docs + [_asset(m, owner="o", lifecycleStage="deprecated", tags=["t"])], stack).status_code == 200
        assert _apply(h, docs + [_asset(m)], stack).status_code == 200
        row = _asset_row(h, m)
        assert (row.owner, row.lifecycle_stage, row.tags, row.enforcement_mode) == (None, "active", None, "off")

    def test_the_sync_owned_name_and_the_review_status_are_unmanaged(self, h):
        stack = _stack()
        _, m, docs = _with_model(stack)
        assert _apply(h, docs + [_asset(m)], stack).status_code == 200
        row = _asset_row(h, m)
        h.client.patch(f"/v1/admin/assets/{row.id}", json={"status": "review_due"}, headers=h.headers("t1"))
        plan = _plan(h, docs + [_asset(m)], stack).json()
        res = next(x for x in plan["resources"] if x["kind"] == "AIAsset")
        assert res["action"] == "noop"
        unmanaged = {u["path"]: u["value"] for u in res["unmanaged"]}
        assert unmanaged == {"spec.displayName": m, "spec.status": "review_due"}

    def test_a_prune_deletes_the_asset_and_the_resource_stays(self, h):
        stack = _stack()
        _, m, docs = _with_model(stack)
        assert _apply(h, docs + [_asset(m)], stack).status_code == 200
        r = _apply(h, docs, stack, prune=True)
        assert r.status_code == 200, r.text
        with h.Factory() as s:
            assert s.query(LLModel).filter_by(tenant_id="t1", name=m).count() == 1
            model = s.query(LLModel).filter_by(tenant_id="t1", name=m).one()
            assert s.query(AiAsset).filter_by(tenant_id="t1", ref_id=model.id).count() == 0


class TestManualAssets:
    def test_an_external_asset_is_created_updated_and_pruned(self, h):
        stack = _stack()
        ref = f"vendor/{stack}"
        doc = _doc("AIAsset", ref, {"external": {"assetKind": "llm_model"}, "displayName": "Scorer",
                                    "operatedBy": "third_party"})
        assert _actions(_plan(h, [doc], stack).json()) == {f"AIAsset/external:llm_model/{ref}": "create"}
        r = _apply(h, [doc], stack)
        assert r.status_code == 200, r.text
        with h.Factory() as s:
            row = s.query(AiAsset).filter_by(tenant_id="t1", ref_id=ref).one()
            assert (row.source, row.display_name, row.operated_by) == ("manual", "Scorer", "third_party")
        changed = copy.deepcopy(doc)
        changed["spec"]["displayName"] = "Claims scorer"
        assert _apply(h, [changed], stack).status_code == 200
        with h.Factory() as s:
            assert s.query(AiAsset).filter_by(tenant_id="t1", ref_id=ref).one().display_name == "Claims scorer"
        assert set(_actions(_plan(h, [changed], stack).json()).values()) == {"noop"}
        other = _doc("AIAsset", f"{ref}-2", {"external": {"assetKind": "mcp_server"}})
        assert _apply(h, [other], stack, prune=True).status_code == 200
        with h.Factory() as s:
            assert s.query(AiAsset).filter_by(tenant_id="t1", ref_id=ref).count() == 0


class TestRefusals:
    def test_the_registers_checks_run_at_plan_time(self, h):
        stack = _stack()
        _, m, docs = _with_model(stack)
        r = _plan(h, docs + [_asset(m, riskTier="high")], stack)
        assert r.status_code == 422 and ("spec.riskTier", "risk_tier_system_only") in _problems(r)
        system = _doc("AISystem", f"{stack}-sys", {"systemKind": "agent"})
        bad = _doc("AIAsset", f"{stack}-sys", {"subjectKind": "AISystem", "gpaiClassification": "gpai"})
        r = _plan(h, [system, bad], stack)
        assert r.status_code == 422 and ("spec.gpaiClassification", "gpai_llm_model_only") in _problems(r)
        good = _doc("AIAsset", f"{stack}-sys", {"subjectKind": "AISystem", "riskTier": "high"})
        assert _plan(h, [system, good], stack).status_code == 200

    @pytest.mark.parametrize("spec,path", [
        ({"subjectKind": "Model", "enforcementMode": "enforce"}, "spec.enforcementMode"),
        ({"subjectKind": "Model", "external": {"assetKind": "llm_model"}}, "spec"),
        ({}, "spec"),
        ({"subjectKind": "Model", "displayName": "x"}, "spec"),
        ({"subjectKind": "Model", "tags": [" "]}, "spec.tags"),
        ({"subjectKind": "Model", "status": "ok"}, "spec.status"),
    ])
    def test_a_spec_the_schema_refuses(self, h, spec, path):
        r = _plan(h, [_doc("AIAsset", "x", spec)], _stack())
        assert r.status_code == 422
        assert any(p.startswith(path) for p, _ in _problems(r)), r.text

    def test_a_description_is_refused_the_register_stores_none(self, h):
        stack = _stack()
        _, m, docs = _with_model(stack)
        r = _plan(h, docs + [_doc("AIAsset", m, {"subjectKind": "Model"}, description="d")], stack)
        assert ("metadata.description", "description_not_stored") in _problems(r)

    def test_a_missing_resource_and_another_tenants_are_unresolved(self, h):
        stack = _stack()
        _, m, docs = _with_model(stack)
        assert _apply(h, docs, stack, headers=h.headers("t2")).status_code == 200
        r = _plan(h, [_asset(m)], _stack())
        assert r.status_code == 422 and ("metadata.name", "reference_unresolved") in _problems(r)

    def test_an_agent_card_that_does_not_exist_is_unresolved(self, h):
        # AgentCard is a configuration kind: an asset names a card by name.
        r = _plan(h, [_doc("AIAsset", "no-such-card", {"subjectKind": "AgentCard"})], _stack())
        assert r.status_code == 422 and ("metadata.name", "reference_unresolved") in _problems(r)

    def test_a_resource_this_plan_deletes_cannot_keep_its_asset(self, h):
        stack = _stack()
        p, m, docs = _with_model(stack)
        assert _apply(h, docs + [_asset(m)], stack).status_code == 200
        # The model is pruned (its document is gone) while the asset still names it.
        r = _plan(h, [_provider(p), _asset(m)], stack, prune=True)
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["problems"][0]["code"] == "reference_deleted"

    def test_a_write_needs_ai_asset_write(self, h):
        stack = _stack()
        _, m, docs = _with_model(stack)
        assert _apply(h, docs, stack).status_code == 200
        limited = h.limited_headers("t1", [Permission.AI_ASSET_READ, Permission.AI_MODEL_READ,
                                           Permission.AI_MODEL_CREATE, Permission.AI_MODEL_UPDATE])
        plan = _plan(h, docs + [_asset(m)], stack, headers=limited).json()
        assert Permission.AI_ASSET_WRITE.value in plan["missing_permissions"]
        r = _apply(h, docs + [_asset(m)], stack, headers=limited)
        assert r.status_code == 403


def test_the_kind_is_community_and_last_in_the_order():
    spec = CONFIG_KINDS.get("AIAsset")
    assert spec is not None and spec.feature is None
    assert all(s.order < spec.order for s in CONFIG_KINDS.specs() if s.kind != "AIAsset")


def test_a_community_server_refuses_the_enterprise_kinds(h):
    from tests.community_process import community_composition

    with community_composition():
        for kind in ("TenantQuota", "CacheConfig", "PromptCachePolicy"):
            assert CONFIG_KINDS.get(kind) is None
            r = _plan(h, [_doc(kind, "x", {})], _stack())
            assert r.status_code == 422 and r.json()["detail"]["code"] == "kind_not_available", r.text
        r = h.client.get(f"{BASE}/kinds", headers=h.headers("t1"))
        assert "AIAsset" in {k["kind"] for k in r.json()["kinds"]}
        assert not {"TenantQuota", "CacheConfig", "PromptCachePolicy"} & {k["kind"] for k in r.json()["kinds"]}
