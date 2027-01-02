# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `RoutingGroup` kind and a `Model`'s membership of a group, over the
Declarative Configuration API (`/v1/admin/config`):

* the round trip (plan, apply, the second apply empty, export then plan
  empty), the apply order (a group before its models, its tier map after
  them), names and never ids in an export;
* one write path: the admin API and the configuration path write the same
  rows (a group made in the console is adopted unchanged; both audit and
  refuse alike);
* the checks: a tier naming a model outside the group, a member of another
  mode, a member the gateway cannot forward to, a group its own fallback, a
  mode change while models are in the group, dangling and cross-tenant
  references, an id another tenant holds;
* fallbacks naming models and groups, in order, stored by id as the gateway
  reads them and exported by name: the round trip, a reorder, the admin
  API's entries (a model by model name or id, a group by id or name), the
  refusals of both paths (nothing named, several named, itself, a virtual
  model, twice, another tenant's, one the gateway cannot forward to), a
  model a kept group falls back to not deleted (409 `in_use`);
* deletes: a group a kept member or another group's fallbacks still use is
  refused (409 `in_use`), a group pruned with its members goes, a model a kept
  group's tier map names is refused; a model that leaves a group leaves its
  tier map (admin API too);
* the schema and the permissions per change.

With `BRUTOR_PG_TESTS=1` the module runs on an empty Postgres database.
"""

from __future__ import annotations

import json

import pytest

from app.api.v1.endpoints.admin.config import create_config_router
from app.api.v1.endpoints.admin.llm_models import create_llm_models_router
from app.api.v1.endpoints.admin.llm_providers import create_llm_providers_router
from app.api.v1.endpoints.admin.llm_routing_groups import create_llm_router_admin_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.database.models.llm_routing_group import LLMRoutingGroup, LLMRoutingGroupTier
from app.services.llm.model.llm_models_manager import LLModelsManager
from app.services.llm.router.llm_router_service import LLMRouterService
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/config"
API = "/v1/admin/llm-router/routing-groups"
API_KEY = "sk-f21e-SENTINEL-0123456789"
_n = {"i": 0}


def _encryption():
    from app.services.config_manager import ConfigManager
    from app.services.oauth.encryption_service import EncryptionService

    return EncryptionService(config_manager=ConfigManager(logger=BrutorLogger("t"), validate=False))


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-config-routing-groups")
    enc = _encryption()
    for url in throwaway_pg_database("config_as_code_f21e_rg"):
        harness = build_admin_harness([
            create_config_router(log, encryption_service=enc),
            create_llm_providers_router(log),
            create_llm_models_router(LLModelsManager(logger=log, encryption_service=enc), log, encryption_service=enc),
            create_llm_router_admin_router(LLMRouterService(logger=log), log),
        ], database_url=url)

        def seed(s):
            for tenant in ("t1", "t2"):
                s.add(LlmProvider(id=f"prov-openai-{tenant}", tenant_id=tenant, key="openai", display_name="OpenAI",
                                  is_system=True, default_api_url="https://api.openai.com/v1"))
                s.add(LlmProvider(id=f"prov-bedrock-{tenant}", tenant_id=tenant, key="bedrock",
                                  display_name="Amazon Bedrock", is_system=True))
            s.add(LLMRoutingGroup(id="t2-pool", tenant_id="t2", name="Tenant two", mode="chat"))

        harness.seed(seed)
        yield harness
        harness.close()


def _stack() -> str:
    _n["i"] += 1
    return f"f21e-rg-{_n['i']}"


def _doc(kind: str, name: str, spec: dict) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": kind, "metadata": {"name": name}, "spec": spec}


def _group(name: str, **spec) -> dict:
    return _doc("RoutingGroup", name, {"mode": "chat", **spec})


def _model(name: str, group: str | None = None, weight: int | None = None, **spec) -> dict:
    return _doc("Model", name, {"providerRef": {"name": "openai"}, "modelName": f"gpt-{name}", "mode": "chat",
                                "apiKey": {"secretRef": {"env": "KEY"}},
                                **({"routingGroup": {"name": group}} if group else {}),
                                **({"routingWeight": weight} if weight is not None else {}), **spec})


def _tier(tier: str, model: str, position: int = 0) -> dict:
    return {"tier": tier, "modelRef": {"name": model}, **({"position": position} if position else {})}


def _gref(name: str) -> dict:
    """A fallback entry naming a routing group."""
    return {"routingGroupRef": {"name": name}}


def _mref(name: str) -> dict:
    """A fallback entry naming a model."""
    return {"modelRef": {"name": name}}


def _post(h, what, docs, stack, headers=None, **extra):
    secrets = {"env:KEY": API_KEY}
    for d in docs:
        ref = d.get("spec", {}).get("apiKey", {}).get("secretRef", {}).get("env")
        if ref:
            secrets[f"env:{ref}"] = API_KEY
    return h.client.post(f"{BASE}/{what}", json={"documents": docs, "stack": stack, "secrets": secrets, **extra},
                         headers=headers or h.headers("t1"))


def _plan(h, docs, stack, **kw):
    return _post(h, "plan", docs, stack, **kw)


def _apply(h, docs, stack, **kw):
    return _post(h, "apply", docs, stack, **kw)


def _actions(plan: dict) -> dict:
    return {f"{r['kind']}/{r['name']}": r["action"] for r in plan["resources"]}


def _problems(r) -> list:
    return [(p["document"], p["path"], p["code"]) for p in r.json()["detail"]["problems"]]


def _export(h, *kinds, stack=None):
    params = [("kind", k) for k in kinds] + ([("stack", stack)] if stack else [])
    r = h.client.get(f"{BASE}/export", params=params, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.json()["documents"]


def _row(h, model, **filters):
    with h.Factory() as s:
        row = s.query(model).filter_by(**filters).first()
        if row is not None:
            s.expunge(row)
        return row


def _model_row(h, name):
    return _row(h, LLModel, tenant_id="t1", name=name)


def _tiers(h, group):
    with h.Factory() as s:
        names = dict(s.query(LLModel.id, LLModel.name).all())
        return sorted((t.tier, names[t.llm_model_id], t.position) for t in
                      s.query(LLMRoutingGroupTier).filter_by(tenant_id="t1", routing_group_id=group).all())


def _audits(h, action):
    with h.Factory() as s:
        return [r.resource_id for r in s.query(TenantAdminAuditLog).filter_by(tenant_id="t1", action=action).all()]


# ── The round trip ──────────────────────────────────────────────────────────


class TestRoundTrip:
    def test_plan_apply_idempotent_export_and_order(self, h):
        stack = _stack()
        g, small, big = (f"{x}-{stack}" for x in ("pool", "small", "big"))
        docs = [
            _model(small, g, weight=3), _model(big, g),
            _group(g, routingStrategy="complexity-based-routing", complexityFloorTier="medium", numRetries=2,
                   displayName="Support pool", tiers=[_tier("complex", big), _tier("simple", small),
                                                      _tier("complex", small, position=1)]),
        ]
        plan = _plan(h, docs, stack)
        assert plan.status_code == 200, plan.text
        # The group first: its models name it.
        assert [r["kind"] for r in plan.json()["resources"]] == ["RoutingGroup", "Model", "Model"]
        r = _apply(h, docs, stack)
        assert r.status_code == 200, r.text
        row = _row(h, LLMRoutingGroup, id=g)
        assert (row.tenant_id, row.name, row.routing_strategy, row.complexity_floor_tier, row.num_retries) == (
            "t1", "Support pool", "complexity-based-routing", "medium", 2)
        assert (_model_row(h, small).routing_group_id, _model_row(h, small).routing_weight) == (g, 3)
        assert _model_row(h, big).routing_weight == 1
        # The tier map, written after its member models.
        assert _tiers(h, g) == [("complex", big, 0), ("complex", small, 1), ("simple", small, 0)]
        # The virtual model the group makes callers address is not a Model document.
        assert _row(h, LLModel, tenant_id="t1", routing_group_id=g, mode="routing") is not None
        assert _apply(h, docs, stack).json()["committed"] is False
        exported = _export(h, "RoutingGroup", "Model", stack=stack)
        by = {(d["kind"], d["metadata"]["name"]): d for d in exported}
        assert set(by) == {("RoutingGroup", g), ("Model", small), ("Model", big)}
        assert by[("Model", small)]["spec"]["routingGroup"] == {"name": g}
        assert by[("Model", small)]["spec"]["routingWeight"] == 3
        assert "routingWeight" not in by[("Model", big)]["spec"]
        assert by[("RoutingGroup", g)]["spec"]["tiers"] == [
            {"tier": "simple", "modelRef": {"name": small}},
            {"tier": "complex", "modelRef": {"name": big}},
            {"tier": "complex", "modelRef": {"name": small}, "position": 1},
        ]
        assert _model_row(h, small).id not in json.dumps(exported)
        assert set(_actions(_plan(h, exported, stack).json()).values()) == {"noop"}

    def test_a_change_updates_and_a_tier_left_out_is_removed(self, h):
        stack = _stack()
        g, a = f"pool-{stack}", f"a-{stack}"
        docs = [_group(g, tiers=[_tier("simple", a)]), _model(a, g)]
        assert _apply(h, docs, stack).status_code == 200
        docs = [_group(g, cooldownTime=30), _model(a, g, weight=0)]
        plan = _plan(h, docs, stack).json()
        assert _actions(plan) == {f"RoutingGroup/{g}": "update", f"Model/{a}": "update"}
        assert _apply(h, docs, stack).status_code == 200
        assert _row(h, LLMRoutingGroup, id=g).cooldown_time == 30
        assert _model_row(h, a).routing_weight == 0
        assert _tiers(h, g) == []

    def test_a_model_without_routing_group_leaves_it_and_its_tiers(self, h):
        stack = _stack()
        g, a = f"pool-{stack}", f"a-{stack}"
        assert _apply(h, [_group(g, tiers=[_tier("simple", a)]), _model(a, g)], stack).status_code == 200
        # The tier map naming it goes in the same plan, or the plan is refused.
        r = _plan(h, [_group(g, tiers=[_tier("simple", a)]), _model(a)], stack)
        assert r.status_code == 422 and (f"RoutingGroup/{g}", "spec.tiers[0].modelRef", "tier_not_member") in _problems(r)
        assert _apply(h, [_group(g), _model(a)], stack).status_code == 200
        assert _model_row(h, a).routing_group_id is None and _tiers(h, g) == []

    def test_mutual_fallbacks_are_allowed_and_stored_by_id(self, h):
        stack = _stack()
        a, b = f"a-{stack}", f"b-{stack}"
        docs = [_group(a, fallbackModels=[_gref(b)]), _group(b, fallbackModels=[_gref(a)],
                                                                defaultFallbacks=[_gref(a)])]
        r = _apply(h, docs, stack)
        assert r.status_code == 200, r.text
        assert _row(h, LLMRoutingGroup, id=a).fallback_models == [b]
        assert _row(h, LLMRoutingGroup, id=b).default_fallbacks == [a]
        assert _apply(h, docs, stack).json()["committed"] is False


# ── One write path ──────────────────────────────────────────────────────────


class TestOneWritePath:
    def test_a_group_made_with_the_admin_api_is_adopted_unchanged(self, h):
        stack = _stack()
        g = f"api-{stack}"
        r = h.client.post(API, json={"id": g, "name": g, "mode": "chat", "routing_strategy": "least-busy",
                                     "rpm_limit": 100, "fallback_models": None}, headers=h.headers("t1"))
        assert r.status_code == 201, r.text
        plan = _plan(h, [_group(g, routingStrategy="least-busy", rpmLimit=100)], stack, adopt=True).json()
        assert _actions(plan) == {f"RoutingGroup/{g}": "adopt"}
        assert plan["resources"][0]["changes"] == []
        assert _apply(h, [_group(g, routingStrategy="least-busy", rpmLimit=100)], stack, adopt=True).status_code == 200

    def test_both_paths_audit_and_invalidate_alike(self, h):
        stack = _stack()
        g = f"aud-{stack}"
        assert _apply(h, [_group(g)], stack).status_code == 200
        assert g in _audits(h, "CREATE_ROUTING_GROUP")
        assert _apply(h, [_group(g, numRetries=1)], stack).status_code == 200
        assert g in _audits(h, "UPDATE_ROUTING_GROUP")

    def test_the_admin_api_refuses_a_group_as_its_own_fallback(self, h):
        g = f"self-{_stack()}"
        r = h.client.post(API, json={"id": g, "name": g, "mode": "chat", "fallback_models": [g]},
                          headers=h.headers("t1"))
        assert r.status_code == 422 and "own fallback" in r.text
        assert h.client.post(API, json={"id": g, "name": g, "mode": "chat"}, headers=h.headers("t1")).status_code == 201
        r = h.client.patch(f"{API}/{g}", json={"default_fallbacks": [g]}, headers=h.headers("t1"))
        assert r.status_code == 422 and "own fallback" in r.text

    def test_the_admin_api_refuses_deleting_a_group_another_falls_back_to(self, h):
        stack = _stack()
        a, b = f"a-{stack}", f"b-{stack}"
        assert _apply(h, [_group(a), _group(b, fallbackModels=[_gref(a)])], stack).status_code == 200
        r = h.client.delete(f"{API}/{a}", headers=h.headers("t1"))
        assert r.status_code == 409 and r.json()["detail"]["used_by"]["routing_groups"][0]["id"] == b

    def test_a_member_leaving_through_the_admin_api_leaves_the_tier_map(self, h):
        stack = _stack()
        g, a = f"pool-{stack}", f"a-{stack}"
        assert _apply(h, [_group(g, tiers=[_tier("simple", a)]), _model(a, g)], stack).status_code == 200
        r = h.client.patch(f"/v1/admin/llms/{_model_row(h, a).id}", json={"routing_group_id": None},
                           headers=h.headers("t1"))
        if r.status_code == 405:
            r = h.client.put(f"/v1/admin/llms/{_model_row(h, a).id}", json={"routing_group_id": None},
                             headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert _tiers(h, g) == []
        # The stack sees both resources changed another way, and its apply
        # puts the model back and maps it again (the model before its tier).
        plan = _plan(h, [_group(g, tiers=[_tier("simple", a)]), _model(a, g)], stack).json()
        assert {r["name"]: (r["action"], r["changed_outside"]) for r in plan["resources"]} == {
            g: ("update", True), a: ("update", True)}
        assert _apply(h, [_group(g, tiers=[_tier("simple", a)]), _model(a, g)], stack).status_code == 200
        assert _model_row(h, a).routing_group_id == g and _tiers(h, g) == [("simple", a, 0)]


# ── The checks ──────────────────────────────────────────────────────────────


class TestComplexityConfig:
    """The scorer's overrides: the closed document the gateway reads, in
    camelCase in files and the product's names on the API."""

    FILE = {"boundaries": {"simpleMax": 0.1, "mediumMax": 0.4, "complexMax": 0.7},
            "weights": {"codePresence": 0.9, "toolPresence": 0.2}, "reasoningKeywords": ["ponder", "muse"]}

    def test_it_applies_stored_in_the_products_names_and_exports_as_written(self, h):
        stack = _stack()
        g = f"pool-{stack}"
        docs = [_group(g, routingStrategy="complexity-based-routing", complexityConfig=self.FILE)]
        assert _apply(h, docs, stack).status_code == 200
        row = _row(h, LLMRoutingGroup, id=g)
        assert row.complexity_config == {"boundaries": {"simple_max": 0.1, "medium_max": 0.4, "complex_max": 0.7},
                                         "weights": {"code_presence": 0.9, "tool_presence": 0.2},
                                         "reasoning_keywords": ["ponder", "muse"]}
        (doc,) = _export(h, "RoutingGroup", stack=stack)
        assert doc["spec"]["complexityConfig"] == self.FILE
        assert set(_actions(_plan(h, [doc], stack).json()).values()) == {"noop"}

    @pytest.mark.parametrize("config, path", [
        ({"boundaries": {"simple_max": 0.1}}, "spec.complexityConfig.boundaries.simple_max"),
        ({"weights": {"codePresense": 0.9}}, "spec.complexityConfig.weights.codePresense"),
        ({"weights": {"codePresence": -1}}, "spec.complexityConfig.weights.codePresence"),
        ({"boundaries": {"simpleMax": 2}}, "spec.complexityConfig.boundaries.simpleMax"),
        ({"multiStepPatterns": ["then"]}, "spec.complexityConfig.multiStepPatterns"),
        ({"codeKeywords": "def"}, "spec.complexityConfig.codeKeywords"),
    ])
    def test_a_member_the_gateway_does_not_read_or_a_value_it_ignores_is_refused(self, h, config, path):
        stack = _stack()
        r = _plan(h, [_group(f"pool-{stack}", complexityConfig=config)], stack)
        assert r.status_code == 422 and path in [p for _, p, _ in _problems(r)], r.text

    def test_the_admin_api_refuses_what_the_gateway_would_ignore(self, h):
        from pydantic import ValidationError

        from app.api.v1.models.admin.llm_routing_group import RoutingGroupCreate, RoutingGroupUpdate

        for model in (RoutingGroupCreate, RoutingGroupUpdate):
            extra = {"id": "x", "name": "x", "mode": "chat"} if model is RoutingGroupCreate else {}
            with pytest.raises(ValidationError):
                model(**extra, complexity_config={"weights": {"code_presence": "heavy"}})
            with pytest.raises(ValidationError):
                model(**extra, complexity_config={"boundaries": {"simpleMax": 0.1}})
            assert model(**extra, complexity_config={"code_keywords": ["def"]}).complexity_config == {
                "code_keywords": ["def"]}


class TestChecks:
    def test_a_tier_naming_a_model_outside_the_group(self, h):
        stack = _stack()
        g, a = f"pool-{stack}", f"a-{stack}"
        r = _plan(h, [_group(g, tiers=[_tier("simple", a)]), _model(a)], stack)
        assert r.status_code == 422 and (f"RoutingGroup/{g}", "spec.tiers[0].modelRef", "tier_not_member") in _problems(r)
        r = _plan(h, [_group(g, tiers=[_tier("simple", "nowhere")])], stack)
        assert r.status_code == 422 and (f"RoutingGroup/{g}", "spec.tiers[0].modelRef", "reference_unresolved") in _problems(r)
        r = _plan(h, [_group(g, tiers=[_tier("simple", a), _tier("simple", a, 2)]), _model(a, g)], stack)
        assert r.status_code == 422 and (f"RoutingGroup/{g}", "spec.tiers[1]", "invalid") in _problems(r)

    def test_a_member_of_another_mode_is_refused_at_plan_and_save(self, h):
        stack = _stack()
        g, a = f"emb-{stack}", f"a-{stack}"
        r = _plan(h, [_group(g, mode="embedding"), _model(a, g)], stack)
        assert r.status_code == 422 and (f"Model/{a}", "spec.routingGroup", "routing_group_mode_mismatch") in _problems(r)
        assert _apply(h, [_group(g, mode="embedding")], stack).status_code == 200
        r = _plan(h, [_group(g, mode="embedding"), _model(a, g)], stack)
        assert (f"Model/{a}", "spec.routingGroup", "routing_group_mode_mismatch") in _problems(r)

    def test_a_member_the_gateway_cannot_forward_to_is_refused(self, h):
        stack = _stack()
        g = f"pool-{stack}"
        claude = _doc("Model", f"claude-{stack}", {
            "providerRef": {"name": "bedrock"}, "modelName": "anthropic.claude-sonnet-5-5-v1:0", "mode": "chat",
            "authType": "aws_iam", "enabled": False, "routingGroup": {"name": g}})
        r = _plan(h, [_group(g), claude], stack)
        assert r.status_code == 422 and (f"Model/claude-{stack}", "spec.routingGroup", "member_not_forwardable") in _problems(r)

    def test_a_group_cannot_be_its_own_fallback(self, h):
        stack = _stack()
        g = f"self-{stack}"
        r = _plan(h, [_group(g, contextWindowFallbacks=[_gref(g)])], stack)
        assert r.status_code == 422 and (f"RoutingGroup/{g}", "spec.contextWindowFallbacks[0].routingGroupRef", "reference_cycle") in _problems(r)

    def test_two_groups_of_one_display_name_are_refused_and_nothing_is_applied(self, h):
        stack = _stack()
        r = _apply(h, [_group(f"a-{stack}", displayName=f"Pool {stack}"), _group(f"b-{stack}", displayName=f"Pool {stack}")],
                   stack)
        assert r.status_code == 409, r.text
        assert f"A routing group with the name 'Pool {stack}' already exists" in r.text and "integrity" not in r.text
        assert _row(h, LLMRoutingGroup, id=f"a-{stack}") is None and _row(h, LLMRoutingGroup, id=f"b-{stack}") is None

    def test_the_mode_of_a_group_with_models_is_fixed(self, h):
        stack = _stack()
        g, a = f"pool-{stack}", f"a-{stack}"
        assert _apply(h, [_group(g), _model(a, g)], stack).status_code == 200
        r = _plan(h, [_group(g, mode="responses"), _model(a, g, mode="responses")], stack)
        assert r.status_code == 422 and (f"RoutingGroup/{g}", "spec.mode", "routing_group_mode_fixed") in _problems(r)

    def test_dangling_and_cross_tenant_references(self, h):
        stack = _stack()
        r = _plan(h, [_model(f"a-{stack}", "nowhere")], stack)
        assert r.status_code == 422 and (f"Model/a-{stack}", "spec.routingGroup", "reference_unresolved") in _problems(r)
        # Another tenant's group is no group of this one.
        r = _plan(h, [_model(f"a-{stack}", "t2-pool")], stack)
        assert r.status_code == 422 and (f"Model/a-{stack}", "spec.routingGroup", "reference_unresolved") in _problems(r)
        r = _plan(h, [_group(f"g-{stack}", fallbackModels=[_gref("t2-pool")])], stack)
        assert r.status_code == 422 and (f"RoutingGroup/g-{stack}", "spec.fallbackModels[0].routingGroupRef", "reference_unresolved") in _problems(r)
        # Its id says nothing here, and is free.
        assert _apply(h, [_group("t2-pool")], f"{stack}-own").status_code == 200
        assert {_row(h, LLMRoutingGroup, id="t2-pool", tenant_id=t).tenant_id for t in ("t1", "t2")} == {"t1", "t2"}
        assert _apply(h, [], f"{stack}-own", prune=True).status_code == 200
        assert _row(h, LLMRoutingGroup, id="t2-pool", tenant_id="t1") is None
        assert _row(h, LLMRoutingGroup, id="t2-pool", tenant_id="t2") is not None
        # And another tenant's stack never sees this tenant's groups.
        assert _apply(h, [_group(f"mine-{stack}")], stack).status_code == 200
        other = _post(h, "plan", [_model(f"x-{stack}", f"mine-{stack}")], stack, headers=h.headers("t2"))
        assert other.status_code == 422

    def test_unavailable_fields_are_not_in_the_spec(self, h):
        stack = _stack()
        r = _plan(h, [_group(f"g-{stack}", alertingEnabled=True)], stack)
        assert r.status_code == 422
        r = _plan(h, [_group(f"g-{stack}", id="other")], stack)
        assert r.status_code == 422


# ── Deletes ─────────────────────────────────────────────────────────────────


class TestDeletes:
    def test_a_group_with_a_kept_member_is_not_deleted(self, h):
        stack, other = _stack(), _stack()
        g = f"pool-{stack}"
        assert _apply(h, [_group(g)], stack).status_code == 200
        assert _apply(h, [_model(f"a-{stack}", g)], other).status_code == 200
        plan = _plan(h, [], stack, prune=True).json()
        (deleted,) = [r for r in plan["resources"] if r["action"] == "delete"]
        assert {"kind": "Model", "name": f"a-{stack}", "resource_id": None} in deleted["dependents"]
        r = _apply(h, [], stack, prune=True)
        assert r.status_code == 409, r.text
        assert _row(h, LLMRoutingGroup, id=g) is not None
        assert _model_row(h, f"a-{stack}").routing_group_id == g

    def test_a_group_another_falls_back_to_is_not_deleted(self, h):
        stack, other = _stack(), _stack()
        a = f"a-{stack}"
        assert _apply(h, [_group(a)], stack).status_code == 200
        assert _apply(h, [_group(f"b-{stack}", fallbackModels=[_gref(a)])], other).status_code == 200
        r = _apply(h, [], stack, prune=True)
        assert r.status_code == 409 and _row(h, LLMRoutingGroup, id=a) is not None
        # A document naming a group this plan deletes is refused.
        r = _plan(h, [_model(f"m-{stack}", a)], stack, prune=True)
        assert r.status_code == 422 and (f"Model/m-{stack}", "spec.routingGroup", "reference_deleted") in _problems(r)

    def test_a_group_pruned_with_its_members_and_its_fallback_peer(self, h):
        stack = _stack()
        g, peer, a = f"pool-{stack}", f"peer-{stack}", f"a-{stack}"
        docs = [_group(g, fallbackModels=[_gref(peer)], tiers=[_tier("simple", a)]),
                _group(peer, fallbackModels=[_gref(g)]), _model(a, g)]
        assert _apply(h, docs, stack).status_code == 200
        r = _apply(h, [], stack, prune=True)
        assert r.status_code == 200, r.text
        assert [(x["kind"], x["name"]) for x in r.json()["resources"] if x["action"] == "delete"][0] == ("Model", a)
        assert _row(h, LLMRoutingGroup, id=g) is None and _row(h, LLMRoutingGroup, id=peer) is None
        assert _model_row(h, a) is None and _row(h, LLModel, tenant_id="t1", routing_group_id=g, mode="routing") is None

    def test_a_model_a_kept_tier_map_names_is_not_deleted(self, h):
        stack, other = _stack(), _stack()
        g, a = f"pool-{stack}", f"a-{stack}"
        assert _apply(h, [_model(a)], other).status_code == 200
        assert _apply(h, [_group(g)], stack).status_code == 200
        # The model joins in its stack, the group maps it in its own.
        assert _apply(h, [_model(a, g)], other).status_code == 200
        assert _apply(h, [_group(g, tiers=[_tier("reasoning", a)])], stack).status_code == 200
        plan = _plan(h, [], other, prune=True).json()
        (deleted,) = [r for r in plan["resources"] if r["action"] == "delete"]
        assert {"kind": "RoutingGroup", "name": g, "resource_id": None} in deleted["dependents"]
        r = _apply(h, [], other, prune=True)
        assert r.status_code == 409 and r.json()["detail"]["cause"]["code"] == "in_use", r.text
        assert _model_row(h, a) is not None and _tiers(h, g) == [("reasoning", a, 0)]


# ── Fallbacks naming models ─────────────────────────────────────────────────


def _stored(h, group, field="fallback_models"):
    return getattr(_row(h, LLMRoutingGroup, id=group), field)


def _api_group(h, gid, **body):
    return h.client.post(API, json={"id": gid, "name": body.pop("name", gid), "mode": "chat", **body},
                         headers=h.headers("t1"))


class TestModelFallbacks:
    def test_round_trip_of_ordered_model_and_group_fallbacks(self, h):
        stack = _stack()
        g, peer, m1, m2 = (f"{x}-{stack}" for x in ("pool", "peer", "m1", "m2"))
        docs = [
            # Every target is created by this apply: the models after the
            # group, the peer group after it in the same kind.
            _group(g, fallbackModels=[_mref(m1), _gref(peer), _mref(m2)], defaultFallbacks=[_mref(m2)],
                   contextWindowFallbacks=[_gref(peer), _mref(m1)]),
            _group(peer, defaultFallbacks=[_mref(m1)]),
            _model(m1), _model(m2),
        ]
        plan = _plan(h, docs, stack)
        assert plan.status_code == 200, plan.text
        r = _apply(h, docs, stack)
        assert r.status_code == 200, r.text
        id1, id2 = _model_row(h, m1).id, _model_row(h, m2).id
        # Stored as the gateway reads them: in order, a group by its id, a model by its id.
        assert _stored(h, g) == [id1, peer, id2]
        assert _stored(h, g, "default_fallbacks") == [id2]
        assert _stored(h, g, "context_window_fallbacks") == [peer, id1]
        assert _stored(h, peer, "default_fallbacks") == [id1]
        assert _apply(h, docs, stack).json()["committed"] is False
        r = h.client.get(f"{BASE}/export", params=[("kind", "RoutingGroup"), ("kind", "Model"), ("stack", stack)],
                         headers=h.headers("t1"))
        assert r.status_code == 200 and r.json()["warnings"] == [], r.text
        exported = r.json()["documents"]
        spec = {d["metadata"]["name"]: d["spec"] for d in exported}[g]
        assert spec["fallbackModels"] == [_mref(m1), _gref(peer), _mref(m2)]
        assert spec["contextWindowFallbacks"] == [_gref(peer), _mref(m1)]
        assert id1 not in json.dumps(exported) and id2 not in json.dumps(exported)
        assert set(_actions(_plan(h, exported, stack).json()).values()) == {"noop"}

    def test_a_reorder_is_an_update(self, h):
        stack = _stack()
        g, m1, m2 = f"pool-{stack}", f"m1-{stack}", f"m2-{stack}"
        assert _apply(h, [_group(g, fallbackModels=[_mref(m1), _mref(m2)]), _model(m1), _model(m2)],
                      stack).status_code == 200
        docs = [_group(g, fallbackModels=[_mref(m2), _mref(m1)]), _model(m1), _model(m2)]
        assert _actions(_plan(h, docs, stack).json())[f"RoutingGroup/{g}"] == "update"
        assert _apply(h, docs, stack).status_code == 200
        assert _stored(h, g) == [_model_row(h, m2).id, _model_row(h, m1).id]

    def test_a_live_model_fallback_resolves_at_once(self, h):
        stack, other = _stack(), _stack()
        g, m = f"pool-{stack}", f"m-{stack}"
        assert _apply(h, [_model(m)], other).status_code == 200
        assert _apply(h, [_group(g, fallbackModels=[_mref(m)])], stack).status_code == 200
        assert _stored(h, g) == [_model_row(h, m).id]
        # One write of the group: its fallbacks were not left for later.
        assert _audits(h, "UPDATE_ROUTING_GROUP").count(g) == 0

    def test_the_admin_api_stores_what_it_names_by_id_and_exports_without_warnings(self, h):
        stack, other = _stack(), _stack()
        peer, m1, m2, g = f"peer-{stack}", f"m1-{stack}", f"m2-{stack}", f"api-{stack}"
        assert _apply(h, [_group(peer, displayName=f"Peer {stack}"), _model(m1), _model(m2)], other).status_code == 200
        id1 = _model_row(h, m1).id
        # A model by its model name or its id, a group by its id or its name: as the gateway resolves them.
        r = _api_group(h, g, fallback_models=[f"gpt-{m2}", f"Peer {stack}", id1], default_fallbacks=[peer])
        assert r.status_code == 201, r.text
        assert r.json()["fallback_models"] == [_model_row(h, m2).id, peer, id1]
        assert _stored(h, g) == [_model_row(h, m2).id, peer, id1]
        r = h.client.get(f"{BASE}/export", params=[("kind", "RoutingGroup")], headers=h.headers("t1"))
        assert r.status_code == 200 and r.json()["warnings"] == [], r.text
        spec = {d["metadata"]["name"]: d["spec"] for d in r.json()["documents"]}[g]
        assert spec["fallbackModels"] == [_mref(m2), _gref(peer), _mref(m1)]
        assert spec["defaultFallbacks"] == [_gref(peer)]
        plan = _plan(h, [_doc("RoutingGroup", g, spec)], stack, adopt=True).json()
        assert _actions(plan) == {f"RoutingGroup/{g}": "adopt"} and plan["resources"][0]["changes"] == []

    def test_a_row_written_another_way_exports_as_the_gateway_reads_it(self, h):
        stack = _stack()
        g, m = f"raw-{stack}", f"m-{stack}"
        assert _apply(h, [_group(g), _model(m)], stack).status_code == 200

        def raw(s):
            s.query(LLMRoutingGroup).filter_by(id=g).update({"fallback_models": [f"gpt-{m}"]})

        h.seed(raw)
        r = h.client.get(f"{BASE}/export", params=[("kind", "RoutingGroup"), ("stack", stack)], headers=h.headers("t1"))
        assert r.status_code == 200 and r.json()["warnings"] == [], r.text
        assert r.json()["documents"][0]["spec"]["fallbackModels"] == [_mref(m)]

    def test_a_dangling_row_is_refused_not_exported_with_a_warning(self, h):
        stack = _stack()
        g = f"dangling-{stack}"
        assert _apply(h, [_group(g)], stack).status_code == 200

        def raw(s):
            s.query(LLMRoutingGroup).filter_by(id=g).update({"fallback_models": ["no-such-thing"]})

        h.seed(raw)
        r = h.client.get(f"{BASE}/export", params=[("kind", "RoutingGroup"), ("stack", stack)], headers=h.headers("t1"))
        assert r.status_code == 409, r.text
        assert r.json()["detail"]["code"] == "live_state_invalid"
        assert (f"RoutingGroup/{g}", "spec.fallbackModels[0]", "fallback_unresolved") in _problems(r)
        r = _plan(h, [_group(g)], stack)
        assert r.status_code == 409 and r.json()["detail"]["code"] == "live_state_invalid"

        def fix(s):
            s.query(LLMRoutingGroup).filter_by(id=g).update({"fallback_models": None})

        h.seed(fix)


class TestModelFallbackChecks:
    def test_dangling_and_cross_tenant_model_refs(self, h):
        stack = _stack()
        g = f"g-{stack}"
        r = _plan(h, [_group(g, fallbackModels=[_mref("nowhere")])], stack)
        assert r.status_code == 422 and (f"RoutingGroup/{g}", "spec.fallbackModels[0].modelRef",
                                         "reference_unresolved") in _problems(r)
        t2 = _post(h, "apply", [_model(f"t2m-{stack}")], stack, headers=h.headers("t2"))
        assert t2.status_code == 200, t2.text
        r = _plan(h, [_group(g, defaultFallbacks=[_mref(f"t2m-{stack}")])], stack)
        assert r.status_code == 422 and (f"RoutingGroup/{g}", "spec.defaultFallbacks[0].modelRef",
                                         "reference_unresolved") in _problems(r)

    def test_an_entry_names_one_target(self, h):
        stack = _stack()
        g = f"g-{stack}"
        for entry in ({}, {"routingGroupRef": {"name": "a"}, "modelRef": {"name": "b"}}, {"name": "a"}):
            r = _plan(h, [_group(g, fallbackModels=[entry])], stack)
            assert r.status_code == 422, (entry, r.text)

    def test_an_entry_named_twice_in_one_list(self, h):
        stack = _stack()
        g, m = f"g-{stack}", f"m-{stack}"
        r = _plan(h, [_group(g, fallbackModels=[_mref(m), _mref(m)]), _model(m)], stack)
        assert r.status_code == 422 and (f"RoutingGroup/{g}", "spec.fallbackModels[1]", "invalid") in _problems(r)

    def test_a_model_the_gateway_cannot_forward_to_is_refused(self, h):
        stack = _stack()
        g, c = f"g-{stack}", f"claude-{stack}"
        claude = _doc("Model", c, {"providerRef": {"name": "bedrock"}, "modelName": "anthropic.claude-sonnet-5-5-v1:0",
                                   "mode": "chat", "authType": "aws_iam", "enabled": False})
        r = _plan(h, [_group(g, fallbackModels=[_mref(c)]), claude], stack)
        assert r.status_code == 422 and (f"RoutingGroup/{g}", "spec.fallbackModels[0].modelRef",
                                         "fallback_not_forwardable") in _problems(r)

    def test_a_virtual_model_is_named_by_its_group(self, h):
        stack = _stack()
        g, peer = f"g-{stack}", f"peer-{stack}"
        assert _apply(h, [_group(peer)], stack).status_code == 200
        virtual = _row(h, LLModel, tenant_id="t1", routing_group_id=peer, mode="routing")
        r = _plan(h, [_group(peer), _group(g, fallbackModels=[_mref(virtual.name)])], stack)
        assert r.status_code == 422 and (f"RoutingGroup/{g}", "spec.fallbackModels[0].modelRef",
                                         "fallback_is_routing_group") in _problems(r)

    def test_the_admin_api_refuses_what_names_nothing_one_thing_or_itself(self, h):
        stack, other = _stack(), _stack()
        a, b, g = f"a-{stack}", f"b-{stack}", f"api-{stack}"
        assert _apply(h, [_model(a, modelName=f"shared-{stack}"), _model(b, modelName=f"shared-{stack}")],
                      other).status_code == 200
        assert _post(h, "apply", [_model(f"t2only-{stack}")], stack, headers=h.headers("t2")).status_code == 200
        for entries, words in (
                (["no-such-model"], "names no routing group and no model"),
                ([f"gpt-t2only-{stack}"], "names no routing group and no model"),
                ([f"shared-{stack}"], "names 2 models"),
                ([_model_row(h, a).id, _model_row(h, a).id], "twice"),
                ([g], "own fallback")):
            r = _api_group(h, g, fallback_models=entries)
            assert r.status_code == 422 and words in r.text, (entries, r.text)
            assert _row(h, LLMRoutingGroup, id=g) is None
        assert _api_group(h, f"peer-{stack}").status_code == 201
        r = _api_group(h, g, default_fallbacks=[
            _row(h, LLModel, tenant_id="t1", routing_group_id=f"peer-{stack}", mode="routing").id])
        assert r.status_code == 422 and "virtual model" in r.text, r.text
        assert _api_group(h, g).status_code == 201
        r = h.client.patch(f"{API}/{g}", json={"default_fallbacks": ["no-such-model"]}, headers=h.headers("t1"))
        assert r.status_code == 422 and "names no routing group and no model" in r.text


class TestModelFallbackDeletes:
    def test_a_model_a_kept_group_falls_back_to_is_not_deleted(self, h):
        stack, other = _stack(), _stack()
        g, m = f"pool-{stack}", f"m-{stack}"
        assert _apply(h, [_model(m)], other).status_code == 200
        assert _apply(h, [_group(g, contextWindowFallbacks=[_mref(m)])], stack).status_code == 200
        plan = _plan(h, [], other, prune=True).json()
        (deleted,) = [r for r in plan["resources"] if r["action"] == "delete"]
        assert {"kind": "RoutingGroup", "name": g, "resource_id": None} in deleted["dependents"]
        r = _apply(h, [], other, prune=True)
        assert r.status_code == 409 and r.json()["detail"]["cause"]["code"] == "in_use", r.text
        assert _model_row(h, m) is not None
        # The admin API refuses it alike.
        r = h.client.delete(f"/v1/admin/llms/{_model_row(h, m).id}", headers=h.headers("t1"))
        assert r.status_code == 409 and r.json()["detail"]["used_by"]["routing_groups"][0]["id"] == g, r.text
        # A document naming a model this plan deletes is refused.
        r = _plan(h, [_group(f"x-{other}", fallbackModels=[_mref(m)])], other, prune=True)
        assert r.status_code == 422 and (f"RoutingGroup/x-{other}", "spec.fallbackModels[0].modelRef",
                                         "reference_deleted") in _problems(r)

    def test_a_model_pruned_with_the_group_naming_it(self, h):
        stack = _stack()
        g, m = f"pool-{stack}", f"m-{stack}"
        assert _apply(h, [_group(g, fallbackModels=[_mref(m)]), _model(m)], stack).status_code == 200
        r = _apply(h, [], stack, prune=True)
        assert r.status_code == 200, r.text
        assert _row(h, LLMRoutingGroup, id=g) is None and _model_row(h, m) is None

    def test_a_model_dropped_from_the_fallbacks_and_pruned_in_one_apply(self, h):
        stack = _stack()
        g, m = f"pool-{stack}", f"m-{stack}"
        assert _apply(h, [_group(g, fallbackModels=[_mref(m)]), _model(m)], stack).status_code == 200
        r = _apply(h, [_group(g)], stack, prune=True)
        assert r.status_code == 200, r.text
        assert _stored(h, g) is None and _model_row(h, m) is None


# ── The schema and the permissions ──────────────────────────────────────────


class TestSchemaAndPermissions:
    def test_the_schema(self, h):
        kinds = h.client.get(f"{BASE}/schema", headers=h.headers("t1")).json()["kinds"]
        model = kinds["Model"]
        assert "x-brutor-unmanaged" not in model
        props = model["properties"]["spec"]["properties"]
        assert "routingGroup" in props and "routingWeight" in props and "routingGroupId" not in props
        group = kinds["RoutingGroup"]["properties"]["spec"]["properties"]
        assert {"mode", "routingStrategy", "tiers", "fallbackModels", "displayName"} <= set(group)
        entry = kinds["RoutingGroup"]["properties"]["spec"]["properties"]["fallbackModels"]["items"]
        entry = kinds["RoutingGroup"].get("$defs", {}).get(entry.get("$ref", "").rsplit("/", 1)[-1], entry)
        assert set(entry["properties"]) == {"routingGroupRef", "modelRef"}
        assert not {"id", "name", "alertingEnabled", "routerSettings", "contentPolicyFallbacks"} & set(group)

    def test_a_group_needs_the_router_permissions(self, h):
        stack = _stack()
        reader = h.limited_headers("t1", [Permission.LLM_ROUTER_READ, Permission.AI_MODEL_READ])
        plan = _plan(h, [_group(f"g-{stack}")], stack, headers=reader).json()
        assert plan["missing_permissions"] == [Permission.LLM_ROUTER_UPDATE.value]
        r = _apply(h, [_group(f"g-{stack}")], stack, headers=reader)
        assert r.status_code == 403
        r = _plan(h, [_group(f"g-{stack}")], stack, headers=h.limited_headers("t1", [Permission.AI_MODEL_READ]))
        assert r.status_code == 403 and r.json()["detail"]["code"] == "permissions_missing"
