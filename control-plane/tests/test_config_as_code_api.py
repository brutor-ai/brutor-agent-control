# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Declarative Configuration API over HTTP (`/v1/admin/config`), on the
three first kinds (`Guardrail`, `ArgumentPolicy`, `SemanticPolicy`).

Plan, apply, idempotency (the same documents twice write nothing and audit
nothing), dry run, saved plans (stale, expired, forged, another tenant's),
prune and retain, ownership (adopt, unowned, another stack's), the round
trip export → plan = empty, secrets (a fingerprint, never a value), the
reserved labels, permission refusals per kind, and a refusal half way
through an apply rolling back what came before it. Each change goes
through the kind's REST service, so it writes the REST endpoint's audit
record.

The behaviour only Postgres has (the stack's advisory lock serializing two
applies, row locks against a concurrent console write) is in
`test_config_as_code_pg.py`, run with `BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

import copy

import pytest

from app.api.v1.endpoints.admin.argument_policies import create_argument_policies_router
from app.api.v1.endpoints.admin.config import create_config_router
from app.api.v1.endpoints.admin.guardrails import create_guardrails_router
from app.api.v1.endpoints.admin.semantic_policies import create_semantic_policies_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.argument_policy import ArgumentPolicy
from app.database.models.config_ownership import ConfigOwnership
from app.database.models.guardrail_config import GuardrailConfig
from app.database.models.mcp_server import MCPServer
from app.database.models.semantic_policy import SemanticPolicy
from app.services.config_as_code import engine
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.guardrail_payloads import surfaces

BASE = "/v1/admin/config"
SECRET = "lakera-secret-value-0123456789"
_n = {"i": 0}


def _encryption():
    from app.services.config_manager import ConfigManager
    from app.services.oauth.encryption_service import EncryptionService

    return EncryptionService(config_manager=ConfigManager(logger=BrutorLogger("t"), validate=False))


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-config")
    enc = _encryption()
    # In-process SQLite, or an empty Postgres database with BRUTOR_PG_TESTS=1.
    for url in throwaway_pg_database("config_as_code_api"):
        harness = build_admin_harness([
            create_config_router(log, encryption_service=enc),
            create_guardrails_router(log, encryption_service=enc),
            create_argument_policies_router(log),
            create_semantic_policies_router(log),
        ], database_url=url)
        # The MCP server an `mcp_input` policy names, by its name.
        harness.seed(lambda s: s.add_all([MCPServer(id=f"mcp-db-{t}", tenant_id=t, name="db",
                                                    base_url="https://db.example.com") for t in ("t1", "t2")]))
        yield harness
        harness.close()


def _stack() -> str:
    _n["i"] += 1
    return f"stack-{_n['i']}"


def _guardrail(name: str, **spec) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": "Guardrail", "metadata": {"name": name},
            "spec": {"surfaces": ["chat_input", "mcp_input"], **spec}}


def _argpol(name: str, **spec) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": "ArgumentPolicy", "metadata": {"name": name},
            "spec": {"surface": "mcp_input", "target": "db/query", "argumentKey": "sql", "analyzer": "sql",
                     "rules": [{"denyIf": "writes", "message": "no writes"}], **spec}}


def _semantic(name: str, **spec) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": "SemanticPolicy", "metadata": {"name": name},
            "spec": {"constraintText": "Never send customer PII to a peer", **spec}}


def _plan(h, docs, stack, headers=None, **extra):
    return h.client.post(f"{BASE}/plan", json={"documents": docs, "stack": stack, **extra},
                         headers=headers or h.headers("t1"))


def _apply(h, docs, stack, headers=None, **extra):
    return h.client.post(f"{BASE}/apply", json={"documents": docs, "stack": stack, **extra},
                         headers=headers or h.headers("t1"))


def _actions(plan: dict) -> dict:
    return {f"{r['kind']}/{r['name']}": r["action"] for r in plan["resources"]}


def _count(h, model, **filters) -> int:
    with h.Factory() as s:
        return s.query(model).filter_by(**filters).count()


def _audits(h, action: str, tenant: str = "t1") -> int:
    return _count(h, TenantAdminAuditLog, tenant_id=tenant, action=action)


def _code(r) -> str:
    detail = r.json()["detail"]
    return detail["code"] if isinstance(detail, dict) else str(detail)


# ── Plan and apply ──────────────────────────────────────────────────────────


class TestPlanAndApply:
    def test_a_plan_writes_nothing_and_an_apply_creates_through_the_rest_services(self, h):
        stack = _stack()
        docs = [_guardrail(f"{stack}-g"), _argpol(f"{stack}-a"), _semantic(f"{stack}-s")]
        r = _plan(h, docs, stack)
        assert r.status_code == 200, r.text
        plan = r.json()
        assert plan["api_version"] == "ai.brutor/config-plan/v1" and plan["kind"] == "Plan"
        assert set(_actions(plan).values()) == {"create"}
        assert _count(h, GuardrailConfig, name=f"{stack}-g") == 0
        before = (_audits(h, "guardrail_config_create"), _audits(h, "argument_policy_create"),
                  _audits(h, "semantic_policy_create"), _audits(h, "config_apply"))
        r = _apply(h, docs, stack)
        assert r.status_code == 200, r.text
        assert r.json()["committed"] is True
        assert _count(h, GuardrailConfig, name=f"{stack}-g") == 1
        assert _count(h, ArgumentPolicy, name=f"{stack}-a") == 1
        assert _count(h, SemanticPolicy, name=f"{stack}-s") == 1
        after = (_audits(h, "guardrail_config_create"), _audits(h, "argument_policy_create"),
                 _audits(h, "semantic_policy_create"), _audits(h, "config_apply"))
        assert after == tuple(b + 1 for b in before)
        assert _count(h, ConfigOwnership, stack=stack) == 3

    def test_the_plan_goes_down_the_kinds_order(self, h):
        stack = _stack()
        r = _plan(h, [_semantic(f"{stack}-s"), _argpol(f"{stack}-a"), _guardrail(f"{stack}-g")], stack)
        kinds = [x["kind"] for x in r.json()["resources"]]
        assert kinds == ["Guardrail", "ArgumentPolicy", "SemanticPolicy"]

    def test_applying_twice_writes_nothing_and_audits_nothing(self, h):
        stack = _stack()
        docs = [_guardrail(f"{stack}-g", builtin={"pii": {"action": "block"}}), _argpol(f"{stack}-a"),
                _semantic(f"{stack}-s", surfaces=["mcp_input", "chat_input"])]
        assert _apply(h, docs, stack).status_code == 200
        audits = _count(h, TenantAdminAuditLog, tenant_id="t1")
        plan = _plan(h, docs, stack).json()
        assert set(_actions(plan).values()) == {"noop"}, plan["resources"]
        r = _apply(h, docs, stack)
        assert r.status_code == 200 and r.json()["committed"] is False
        assert _count(h, TenantAdminAuditLog, tenant_id="t1") == audits

    def test_an_omitted_field_is_the_default_not_left_as_it_is(self, h):
        stack = _stack()
        name = f"{stack}-a"
        _apply(h, [_argpol(name, severity="warn", rules=[{"denyIf": "writes", "message": "x"}])], stack)
        plan = _plan(h, [_argpol(name)], stack).json()
        change = {c["path"]: c for c in plan["resources"][0]["changes"]}
        assert change["spec.severity"]["before"] == "warn" and change["spec.severity"]["after"] == "deny"
        assert _apply(h, [_argpol(name)], stack).status_code == 200
        with h.Factory() as s:
            assert s.query(ArgumentPolicy).filter_by(name=name).one().severity == "deny"

    def test_a_dry_run_catches_what_an_apply_would_refuse(self, h):
        stack = _stack()
        bad = _argpol(f"{stack}-a", rules=[{"denyIf": "not_a_predicate"}])
        r = _plan(h, [bad], stack)
        assert r.status_code == 422 and _code(r) == "config_invalid"
        problem = r.json()["detail"]["problems"][0]
        assert problem["document"] == f"ArgumentPolicy/{stack}-a"
        assert _apply(h, [bad], stack).status_code == 422

    def test_every_problem_is_answered_at_once_with_its_document_and_field(self, h):
        stack = _stack()
        docs = [_guardrail(f"{stack}-g", builtin={"pii": {"action": "explode"}}),
                _semantic(f"{stack}-s", action="nope"), {"apiVersion": "x", "kind": "Guardrail"}]
        r = _plan(h, docs, stack)
        assert r.status_code == 422, r.text
        problems = r.json()["detail"]["problems"]
        where = {(p["document"], p["path"]) for p in problems}
        assert (f"Guardrail/{stack}-g", "spec.builtin.pii.action") in where
        assert (f"SemanticPolicy/{stack}-s", "spec.action") in where
        assert ("documents[2]", "apiVersion") in where

    def test_an_unknown_kind_is_not_available_here(self, h):
        doc = {"apiVersion": "ai.brutor/config/v1", "kind": "AgentRunner", "metadata": {"name": "x"}, "spec": {}}
        r = _plan(h, [doc], _stack())
        assert r.status_code == 422 and _code(r) == "kind_not_available"
        assert r.json()["detail"]["kinds"] == ["AgentRunner"]

    def test_a_kind_a_later_version_applies_is_not_available_either(self, h):
        # The kinds after v1 (a VirtualServer is a reference target until its kind lands).
        for kind in ("AssuranceCheck", "VirtualServer", "AuditExportDestination"):
            doc = {"apiVersion": "ai.brutor/config/v1", "kind": kind, "metadata": {"name": "x"}, "spec": {}}
            assert _code(_plan(h, [doc], _stack())) == "kind_not_available"

    def test_a_reference_to_a_missing_resource_is_refused(self, h):
        stack = _stack()
        r = _plan(h, [_semantic(f"{stack}-s", judgeModelRef={"name": "no-such-model"})], stack)
        assert r.status_code == 422
        assert r.json()["detail"]["problems"][0]["code"] == "reference_unresolved"

    def test_the_same_document_twice_is_refused(self, h):
        stack = _stack()
        r = _plan(h, [_argpol(f"{stack}-a"), _argpol(f"{stack}-a")], stack)
        assert r.status_code == 422

    def test_a_stack_is_required_and_must_be_one(self, h):
        doc = _argpol("lonely")
        r = h.client.post(f"{BASE}/plan", json={"documents": [doc]}, headers=h.headers("t1"))
        assert r.status_code == 422 and r.json()["detail"]["problems"][0]["code"] == "stack_required"
        other = copy.deepcopy(doc)
        other["metadata"]["stack"] = "elsewhere"
        r = _plan(h, [other], "here")
        assert r.json()["detail"]["problems"][0]["code"] == "stack_mismatch"

    def test_a_stack_document_names_the_stack_and_its_prune(self, h):
        stack = _stack()
        stack_doc = {"apiVersion": "ai.brutor/config/v1", "kind": "Stack", "metadata": {"name": stack},
                     "spec": {"include": ["config/**/*.yaml"], "prune": True}}
        r = h.client.post(f"{BASE}/plan", json={"documents": [stack_doc, _argpol(f"{stack}-a")]}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert r.json()["stack"] == stack and r.json()["prune"] is True

    def test_two_defaults_in_one_plan_are_refused(self, h):
        stack = _stack()
        r = _plan(h, [_guardrail(f"{stack}-1", isDefault=True), _guardrail(f"{stack}-2", isDefault=True)], stack)
        assert r.status_code == 422 and "default" in r.text

    def test_the_isdefault_side_effect_on_another_guardrail_is_stated(self, h):
        stack = _stack()
        _apply(h, [_guardrail(f"{stack}-1", isDefault=True)], stack)
        plan = _plan(h, [_guardrail(f"{stack}-1", isDefault=True), _guardrail(f"{stack}-2")], stack).json()
        assert plan["resources"][1]["effects"] == []
        other = _stack()
        plan = _plan(h, [_guardrail(f"{other}-x", isDefault=True)], other).json()
        assert f"Guardrail/{stack}-1 stops being the tenant default" in plan["resources"][0]["effects"]


# ── Transactions ────────────────────────────────────────────────────────────


class TestOneTransaction:
    def test_a_refusal_in_the_last_document_rolls_back_the_first(self, h, monkeypatch):
        from fastapi import HTTPException

        from app.services import semantic_policies

        stack = _stack()
        docs = [_guardrail(f"{stack}-g"), _argpol(f"{stack}-a"), _semantic(f"{stack}-s")]
        audits = _count(h, TenantAdminAuditLog, tenant_id="t1")

        def refuse(*a, **k):
            raise HTTPException(409, "the database said no")

        monkeypatch.setattr(semantic_policies, "create", refuse)
        r = _apply(h, docs, stack)
        assert r.status_code == 409, r.text
        detail = r.json()["detail"]
        assert detail["code"] == "config_apply_refused" and detail["document"] == f"SemanticPolicy/{stack}-s"
        assert _count(h, GuardrailConfig, name=f"{stack}-g") == 0
        assert _count(h, ArgumentPolicy, name=f"{stack}-a") == 0
        assert _count(h, ConfigOwnership, stack=stack) == 0
        assert _count(h, TenantAdminAuditLog, tenant_id="t1") == audits


# ── Saved plans ─────────────────────────────────────────────────────────────


class TestSavedPlans:
    def test_a_saved_plan_applies_as_planned(self, h):
        stack = _stack()
        docs = [_argpol(f"{stack}-a")]
        plan = _plan(h, docs, stack).json()
        r = _apply(h, docs, stack, plan=plan)
        assert r.status_code == 200, r.text
        assert r.json()["plan_digest"] == plan["plan_digest"]

    def test_a_change_since_the_plan_makes_it_stale(self, h):
        stack = _stack()
        name = f"{stack}-a"
        _apply(h, [_argpol(name)], stack)
        docs = [_argpol(name, severity="warn")]
        plan = _plan(h, docs, stack).json()
        # Someone changes it in the console meanwhile.
        with h.Factory() as s:
            s.query(ArgumentPolicy).filter_by(name=name).one().enabled = False
            s.commit()
        r = _apply(h, docs, stack, plan=plan)
        assert r.status_code == 409 and _code(r) == "stale_plan"
        assert r.json()["detail"]["changes"][0]["name"] == name

    def test_other_documents_than_planned_make_it_stale(self, h):
        stack = _stack()
        plan = _plan(h, [_argpol(f"{stack}-a")], stack).json()
        r = _apply(h, [_argpol(f"{stack}-a", enabled=False)], stack, plan=plan)
        assert r.status_code == 409 and _code(r) == "stale_plan"

    def test_a_forged_plan_does_not_verify(self, h):
        stack = _stack()
        docs = [_argpol(f"{stack}-a")]
        plan = _plan(h, docs, stack).json()
        plan["expires_at"] = "2099-01-01T00:00:00Z"
        r = _apply(h, docs, stack, plan=plan)
        assert r.status_code == 422 and _code(r) == "plan_invalid"

    def test_an_expired_plan_is_refused(self, h, monkeypatch):
        from datetime import datetime, timedelta, timezone

        stack = _stack()
        docs = [_argpol(f"{stack}-a")]
        plan = _plan(h, docs, stack).json()
        later = datetime.now(timezone.utc) + timedelta(hours=2)
        original = engine.check_saved_plan
        monkeypatch.setattr(engine, "check_saved_plan", lambda ctx, saved, req, now=None: original(ctx, saved, req, later))
        r = _apply(h, docs, stack, plan=plan)
        assert r.status_code == 409 and _code(r) == "plan_expired"

    def test_another_tenants_plan_is_refused(self, h):
        stack = _stack()
        docs = [_argpol(f"{stack}-a")]
        plan = _plan(h, docs, stack, headers=h.headers("t2")).json()
        r = _apply(h, docs, stack, plan=plan)
        assert r.status_code == 409 and _code(r) == "plan_tenant_mismatch"

    def test_a_secret_changed_since_the_plan_makes_it_stale(self, h):
        stack = _stack()
        name = f"{stack}-g"
        ref = {"secretRef": {"env": "LAKERA_KEY"}}
        docs = [_guardrail(name, providers=[{"provider": "lakera", "apiKey": ref}])]
        plan = _plan(h, docs, stack, secrets={"env:LAKERA_KEY": SECRET}).json()
        r = _apply(h, docs, stack, plan=plan, secrets={"env:LAKERA_KEY": SECRET + "-rotated"})
        assert r.status_code == 409 and _code(r) == "stale_plan"


# ── Secrets ─────────────────────────────────────────────────────────────────


class TestSecrets:
    def _docs(self, name):
        return [_guardrail(name, providers=[{"provider": "lakera", "apiKey": {"secretRef": {"env": "LAKERA_KEY"}}}],
                           builtin={"promptInjection": {"provider": "lakera_guard"}})]

    def test_a_secret_is_never_echoed_by_a_plan_an_apply_or_an_export(self, h):
        stack = _stack()
        name = f"{stack}-g"
        secrets = {"env:LAKERA_KEY": SECRET}
        plan = _plan(h, self._docs(name), stack, secrets=secrets)
        applied = _apply(h, self._docs(name), stack, secrets=secrets)
        exported = h.client.get(f"{BASE}/export", params={"stack": stack}, headers=h.headers("t1"))
        for r in (plan, applied, exported):
            assert r.status_code == 200, r.text
            assert SECRET not in r.text
        change = next(c for c in plan.json()["resources"][0]["changes"] if c["path"].endswith("apiKey"))
        assert change["secret"] is True and change["after"]["fingerprint"].startswith("hmac-sha256:")
        doc = exported.json()["documents"][0]
        assert doc["spec"]["providers"][0]["apiKey"] == {"secretRef": {"env": f"GUARDRAIL_{name.upper().replace('-', '_')}_LAKERA_API_KEY"}}
        with h.Factory() as s:
            stored = s.query(GuardrailConfig).filter_by(name=name).one().providers[0]["api_key"]
        assert stored != SECRET and SECRET not in stored

    def test_the_same_secret_is_unchanged_and_a_new_one_is_changed(self, h):
        stack = _stack()
        name = f"{stack}-g"
        _apply(h, self._docs(name), stack, secrets={"env:LAKERA_KEY": SECRET})
        same = _plan(h, self._docs(name), stack, secrets={"env:LAKERA_KEY": SECRET}).json()
        assert _actions(same) == {f"Guardrail/{name}": "noop"}
        other = _plan(h, self._docs(name), stack, secrets={"env:LAKERA_KEY": "another-one"}).json()
        changes = other["resources"][0]["changes"]
        assert [c["path"] for c in changes] == ["spec.providers[0].apiKey"] and changes[0]["secret"]

    def test_a_literal_secret_is_refused_by_the_schema(self, h):
        stack = _stack()
        docs = [_guardrail(f"{stack}-g", providers=[{"provider": "lakera", "apiKey": SECRET}])]
        r = _plan(h, docs, stack)
        assert r.status_code == 422 and SECRET not in r.text.replace(f'"{SECRET}"', "")

    def test_an_unresolved_secret_is_refused(self, h):
        stack = _stack()
        r = _plan(h, self._docs(f"{stack}-g"), stack)
        assert r.status_code == 422
        assert r.json()["detail"]["problems"][0]["code"] == "secret_unresolved"

    def test_a_secret_the_document_no_longer_states_is_removed(self, h):
        stack = _stack()
        name = f"{stack}-g"
        _apply(h, self._docs(name), stack, secrets={"env:LAKERA_KEY": SECRET})
        bare = [_guardrail(name, providers=[{"provider": "lakera"}])]
        assert _apply(h, bare, stack).status_code == 200
        with h.Factory() as s:
            assert not s.query(GuardrailConfig).filter_by(name=name).one().providers[0].get("api_key")
        assert set(_actions(_plan(h, bare, stack).json()).values()) == {"noop"}


# ── Export round trip ───────────────────────────────────────────────────────


class TestExport:
    def test_export_then_plan_is_empty_for_every_kind(self, h):
        stack = _stack()
        docs = [
            _guardrail(f"{stack}-g", enabled=True, priority=7, builtin={"pii": {"categories": ["ssn", "email"]},
                       "bannedWords": {"words": ["x"]}},
                       providers=[{"provider": "lakera", "apiKey": {"secretRef": {"env": "K"}}}]),
            _argpol(f"{stack}-a", duringSkill="refund-*", analyzerConfig={"dialect": "postgres"}),
            _semantic(f"{stack}-s", mode="enforce", surfaces=["chat_input"]),
        ]
        assert _apply(h, docs, stack, secrets={"env:K": SECRET}).status_code == 200
        exported = h.client.get(f"{BASE}/export", params={"stack": stack}, headers=h.headers("t1")).json()
        assert len(exported["documents"]) == 3
        placeholder = exported["documents"][0]["spec"]["providers"][0]["apiKey"]["secretRef"]["env"]
        plan = h.client.post(f"{BASE}/plan", json={"documents": exported["documents"],
                                                   "secrets": {f"env:{placeholder}": SECRET}},
                             headers=h.headers("t1")).json()
        assert set(_actions(plan).values()) == {"noop"}, plan

    def test_export_leaves_out_defaults_unless_full(self, h):
        stack = _stack()
        _apply(h, [_argpol(f"{stack}-a")], stack)
        short = h.client.get(f"{BASE}/export", params={"stack": stack}, headers=h.headers("t1")).json()["documents"][0]
        full = h.client.get(f"{BASE}/export", params={"stack": stack, "full": True}, headers=h.headers("t1")).json()["documents"][0]
        assert "severity" not in short["spec"] and full["spec"]["severity"] == "deny"
        assert short["metadata"]["stack"] == stack

    def test_generated_documents_are_kept_apart(self, h):
        stack = _stack()
        gen = _argpol(f"{stack}-gen")
        gen["metadata"]["labels"] = {"ai.brutor/generated-by": "agent-runtime/0.3.1", "team": "pay"}
        assert _apply(h, [gen, _argpol(f"{stack}-hand")], stack).status_code == 200
        def names(generated):
            r = h.client.get(f"{BASE}/export", params={"stack": stack, "generated": generated}, headers=h.headers("t1"))
            return {d["metadata"]["name"] for d in r.json()["documents"]}
        assert names("only") == {f"{stack}-gen"}
        assert names("exclude") == {f"{stack}-hand"}
        doc = next(d for d in h.client.get(f"{BASE}/export", params={"stack": stack}, headers=h.headers("t1")).json()["documents"]
                   if d["metadata"]["name"] == f"{stack}-gen")
        assert doc["metadata"]["labels"] == {"ai.brutor/generated-by": "agent-runtime/0.3.1", "team": "pay"}
        with h.Factory() as s:
            assert s.query(ConfigOwnership).filter_by(name=f"{stack}-gen").one().generated_by == "agent-runtime/0.3.1"


# ── Labels ──────────────────────────────────────────────────────────────────


class TestReservedLabels:
    @pytest.mark.parametrize("labels", [
        {"ai.brutor/owner": "x"},
        {"ai.brutor/generated-by": "Not A Tool!"},
        {"ai.brutor/generated-by": "Agent/ trailing-space "},
        {"ai.brutor/generated-by": "Agent/" + "x" * 123},
        {"ai.brutor/generated-by": "agent/two/versions"},
        {"bad key with spaces": "x"},
    ])
    def test_a_reserved_or_malformed_label_is_refused(self, h, labels):
        stack = _stack()
        doc = _argpol(f"{stack}-a")
        doc["metadata"]["labels"] = labels
        r = _plan(h, [doc], stack)
        assert r.status_code == 422, r.text

    @pytest.mark.parametrize("value", ["agent-runtime", "agent-runtime/0.3.1", "Agent/loan-screener",
                                       "ServiceTemplate/payments api", "Agent/" + "x" * 122])
    def test_generated_by_is_a_tool_or_the_provider_document_it_was_expanded_from(self, h, value):
        stack = _stack()
        doc = _argpol(f"{stack}-a")
        doc["metadata"]["labels"] = {"ai.brutor/generated-by": value}
        r = _apply(h, [doc], stack)
        assert r.status_code == 200, r.text
        with h.Factory() as s:
            assert s.query(ConfigOwnership).filter_by(name=f"{stack}-a").one().generated_by == value

    def test_a_labels_only_change_is_an_update_without_a_write(self, h):
        stack = _stack()
        doc = _argpol(f"{stack}-a")
        _apply(h, [doc], stack)
        doc["metadata"]["labels"] = {"team": "payments"}
        updates = _audits(h, "argument_policy_update")
        plan = _plan(h, [doc], stack).json()
        assert _actions(plan) == {f"ArgumentPolicy/{stack}-a": "update"}
        assert _apply(h, [doc], stack).status_code == 200
        assert _audits(h, "argument_policy_update") == updates
        assert set(_actions(_plan(h, [doc], stack).json()).values()) == {"noop"}


# ── Ownership, adopt, prune ─────────────────────────────────────────────────


class TestOwnership:
    def test_another_stacks_resource_is_a_conflict(self, h):
        mine, theirs = _stack(), _stack()
        _apply(h, [_argpol(f"{mine}-a")], mine)
        plan = _plan(h, [_argpol(f"{mine}-a")], theirs).json()
        assert plan["resources"][0]["action"] == "conflict" and plan["resources"][0]["owner_stack"] == mine
        r = _apply(h, [_argpol(f"{mine}-a")], theirs)
        assert r.status_code == 409 and _code(r) == "owned_by_other_stack"

    def test_an_unowned_resource_is_adopted_only_when_asked(self, h):
        stack = _stack()
        name = f"{stack}-console"
        r = h.client.post("/v1/admin/semantic-policies", json={"name": name, "constraint_text": "x"}, headers=h.headers("t1"))
        assert r.status_code == 201, r.text
        assert _actions(_plan(h, [_semantic(name)], stack).json()) == {f"SemanticPolicy/{name}": "adopt"}
        r = _apply(h, [_semantic(name)], stack)
        assert r.status_code == 409 and _code(r) == "unowned_exists"
        assert _apply(h, [_semantic(name)], stack, adopt=True).status_code == 200
        assert _count(h, ConfigOwnership, stack=stack, name=name) == 1

    def test_a_console_edit_shows_as_changed_outside(self, h):
        stack = _stack()
        name = f"{stack}-a"
        _apply(h, [_argpol(name)], stack)
        with h.Factory() as s:
            s.query(ArgumentPolicy).filter_by(name=name).one().enabled = False
            s.commit()
        planned = _plan(h, [_argpol(name)], stack).json()["resources"][0]
        assert planned["action"] == "update" and planned["changed_outside"] is True

    def test_without_prune_a_dropped_resource_is_retained(self, h):
        stack = _stack()
        _apply(h, [_argpol(f"{stack}-a"), _argpol(f"{stack}-b")], stack)
        plan = _plan(h, [_argpol(f"{stack}-a")], stack).json()
        assert [r["name"] for r in plan["retained"]] == [f"{stack}-b"]
        assert _apply(h, [_argpol(f"{stack}-a")], stack).status_code == 200
        assert _count(h, ArgumentPolicy, name=f"{stack}-b") == 1

    def test_prune_deletes_only_what_the_stack_owns(self, h):
        stack, other = _stack(), _stack()
        _apply(h, [_argpol(f"{stack}-a"), _argpol(f"{stack}-b")], stack)
        _apply(h, [_argpol(f"{other}-c")], other)
        deletes = _audits(h, "argument_policy_delete")
        plan = _plan(h, [_argpol(f"{stack}-a")], stack, prune=True).json()
        assert _actions(plan)[f"ArgumentPolicy/{stack}-b"] == "delete"
        assert f"ArgumentPolicy/{other}-c" not in _actions(plan)
        assert _apply(h, [_argpol(f"{stack}-a")], stack, prune=True).status_code == 200
        assert _count(h, ArgumentPolicy, name=f"{stack}-b") == 0
        assert _count(h, ArgumentPolicy, name=f"{other}-c") == 1
        assert _audits(h, "argument_policy_delete") == deletes + 1

    def test_prune_only_deletes_the_one_resource_named_and_keeps_the_rest(self, h):
        """`brutor delete KIND NAME`: no documents, the one owned resource."""
        stack = _stack()
        _apply(h, [_argpol(f"{stack}-a"), _argpol(f"{stack}-b"), _semantic(f"{stack}-s")], stack)
        only = [{"kind": "ArgumentPolicy", "name": f"{stack}-b"}]
        plan = _plan(h, [], stack, prune_only=only).json()
        assert _actions(plan) == {f"ArgumentPolicy/{stack}-b": "delete"}
        assert plan["prune"] is True and plan["prune_only"] == only
        assert sorted(r["name"] for r in plan["retained"]) == [f"{stack}-a", f"{stack}-s"]
        r = _apply(h, [], stack, prune_only=only, plan=plan)
        assert r.status_code == 200, r.text
        assert _count(h, ArgumentPolicy, name=f"{stack}-b") == 0
        assert _count(h, ArgumentPolicy, name=f"{stack}-a") == 1
        assert _count(h, SemanticPolicy, name=f"{stack}-s") == 1

    def test_prune_only_names_nothing_another_stack_owns(self, h):
        stack, other = _stack(), _stack()
        _apply(h, [_argpol(f"{other}-c")], other)
        plan = _plan(h, [], stack, prune_only=[{"kind": "ArgumentPolicy", "name": f"{other}-c"}]).json()
        assert plan["resources"] == [] and _count(h, ArgumentPolicy, name=f"{other}-c") == 1

    def test_prune_only_is_part_of_a_saved_plan_and_never_with_prune_false(self, h):
        stack = _stack()
        _apply(h, [_argpol(f"{stack}-a"), _argpol(f"{stack}-b")], stack)
        only = [{"kind": "ArgumentPolicy", "name": f"{stack}-b"}]
        plan = _plan(h, [], stack, prune_only=only).json()
        r = _apply(h, [], stack, plan=plan)
        assert r.status_code == 422 and _code(r) == "plan_options_mismatch", r.text
        r = _plan(h, [], stack, prune_only=only, prune=False)
        assert r.status_code == 422 and _code(r) == "config_invalid", r.text
        assert _count(h, ArgumentPolicy, name=f"{stack}-b") == 1

    def test_a_resource_deleted_in_the_console_is_forgotten_then_recreated(self, h):
        stack = _stack()
        name = f"{stack}-a"
        _apply(h, [_argpol(name), _argpol(f"{stack}-b")], stack)
        with h.Factory() as s:
            s.delete(s.query(ArgumentPolicy).filter_by(name=f"{stack}-b").one())
            s.commit()
        plan = _plan(h, [_argpol(name)], stack).json()
        assert [r["name"] for r in plan["forgotten"]] == [f"{stack}-b"]
        assert _apply(h, [_argpol(name)], stack).status_code == 200
        assert _count(h, ConfigOwnership, stack=stack) == 1

    def test_releasing_a_stack_deletes_nothing(self, h):
        stack = _stack()
        _apply(h, [_argpol(f"{stack}-a")], stack)
        listed = h.client.get(f"{BASE}/stacks", headers=h.headers("t1")).json()
        assert stack in {s["name"] for s in listed["stacks"]}
        detail = h.client.get(f"{BASE}/stacks/{stack}", headers=h.headers("t1")).json()
        assert detail["members"][0]["exists"] is True and detail["members"][0]["channel"]
        r = h.client.delete(f"{BASE}/stacks/{stack}", headers=h.headers("t1"))
        assert r.status_code == 200 and r.json()["released"] == 1
        assert _count(h, ArgumentPolicy, name=f"{stack}-a") == 1
        assert _count(h, ConfigOwnership, stack=stack) == 0
        assert _audits(h, "config_stack_release") >= 1
        assert h.client.get(f"{BASE}/stacks/{stack}", headers=h.headers("t1")).status_code == 404

    def test_stacks_are_per_tenant(self, h):
        stack = _stack()
        _apply(h, [_argpol(f"{stack}-a")], stack)
        assert h.client.get(f"{BASE}/stacks/{stack}", headers=h.headers("t2")).status_code == 404
        assert _actions(_plan(h, [_argpol(f"{stack}-a")], stack, headers=h.headers("t2")).json()) == {
            f"ArgumentPolicy/{stack}-a": "create"}


# ── Permissions ─────────────────────────────────────────────────────────────


class TestPermissions:
    def test_no_permission_of_any_kind_is_refused_on_every_route(self, h):
        nothing = h.limited_headers("t1", [Permission.ADMIN_AUDIT_READ])
        for method, url in (("get", "/kinds"), ("get", "/schema"), ("get", "/export"), ("get", "/stacks")):
            assert getattr(h.client, method)(f"{BASE}{url}", headers=nothing).status_code == 403, url
        assert _plan(h, [], "s", headers=nothing).status_code == 403
        assert _apply(h, [], "s", headers=nothing).status_code == 403

    def test_a_plan_needs_the_read_permission_of_each_kind(self, h):
        reader = h.limited_headers("t1", [Permission.ARGUMENT_POLICY_READ])
        stack = _stack()
        r = _plan(h, [_argpol(f"{stack}-a"), _semantic(f"{stack}-s")], stack, headers=reader)
        assert r.status_code == 403 and _code(r) == "permissions_missing"
        assert r.json()["detail"]["permissions"] == [Permission.SEMANTIC_POLICY_READ.value]

    def test_a_reader_may_plan_and_the_plan_says_what_an_apply_needs(self, h):
        reader = h.limited_headers("t1", [Permission.ARGUMENT_POLICY_READ, Permission.GUARDRAIL_READ])
        stack = _stack()
        plan = _plan(h, [_argpol(f"{stack}-a"), _guardrail(f"{stack}-g")], stack, headers=reader).json()
        assert plan["missing_permissions"] == sorted([Permission.ARGUMENT_POLICY_CREATE.value, Permission.GUARDRAIL_UPDATE.value])

    def test_an_apply_lists_every_missing_permission_and_writes_nothing(self, h):
        creator = h.limited_headers("t1", [Permission.ARGUMENT_POLICY_READ, Permission.ARGUMENT_POLICY_CREATE,
                                           Permission.SEMANTIC_POLICY_READ])
        stack = _stack()
        r = _apply(h, [_argpol(f"{stack}-a"), _semantic(f"{stack}-s")], stack, headers=creator)
        assert r.status_code == 403 and r.json()["detail"]["permissions"] == [Permission.SEMANTIC_POLICY_WRITE.value]
        assert _count(h, ArgumentPolicy, name=f"{stack}-a") == 0

    def test_create_permission_does_not_open_update_or_prune(self, h):
        stack = _stack()
        _apply(h, [_argpol(f"{stack}-a"), _argpol(f"{stack}-b")], stack)
        creator = h.limited_headers("t1", [Permission.ARGUMENT_POLICY_READ, Permission.ARGUMENT_POLICY_CREATE])
        r = _apply(h, [_argpol(f"{stack}-a", enabled=False)], stack, headers=creator)
        assert r.status_code == 403 and r.json()["detail"]["permissions"] == [Permission.ARGUMENT_POLICY_UPDATE.value]
        r = _apply(h, [_argpol(f"{stack}-a")], stack, headers=creator, prune=True)
        assert r.status_code == 403 and r.json()["detail"]["permissions"] == [Permission.ARGUMENT_POLICY_DELETE.value]

    def test_an_export_of_a_kind_the_caller_cannot_read_is_refused_or_skipped(self, h):
        reader = h.limited_headers("t1", [Permission.ARGUMENT_POLICY_READ])
        r = h.client.get(f"{BASE}/export", params={"kind": "Guardrail"}, headers=reader)
        assert r.status_code == 403
        r = h.client.get(f"{BASE}/export", headers=reader)
        community = {k["kind"] for k in h.client.get(f"{BASE}/kinds", headers=h.headers("t1")).json()["kinds"]
                     if k["feature"] is None}
        assert r.status_code == 200 and set(r.json()["skipped_kinds"]) & community == {
            "Stack", "Provider", "RoutingGroup", "Model", "MCPServer", "Guardrail", "SemanticPolicy", "Skill", "AgentCard",
            "ResourceGroup", "AISystem", "AgentIdentity", "FactExtractor", "RunPolicy", "AIAsset"}


# ── Kinds and schemas ───────────────────────────────────────────────────────


class TestKindsAndSchemas:
    def test_kinds_are_listed_in_order_with_their_permissions(self, h):
        # The built-in (Community) kinds; an Enterprise server lists the extension's among them.
        kinds = [k for k in h.client.get(f"{BASE}/kinds", headers=h.headers("t1")).json()["kinds"]
                 if k["feature"] is None]
        assert [k["kind"] for k in kinds] == [
            "Stack", "Provider", "RoutingGroup", "Model", "MCPServer", "Guardrail", "ArgumentPolicy", "SemanticPolicy",
            "Skill", "AgentCard", "ResourceGroup", "AISystem", "AgentIdentity", "FactExtractor", "RunPolicy", "AIAsset"]
        assert [k["order"] for k in kinds] == [0, 1, 1, 2, 3, 4, 5, 5, 6, 7, 8, 9, 10, 10, 11, 50]
        assert kinds[0]["permissions"] == {"read": Permission.CONFIG_STACK_READ.value,
                                           "create": Permission.CONFIG_STACK_MANAGE.value,
                                           "update": Permission.CONFIG_STACK_MANAGE.value,
                                           "delete": Permission.CONFIG_STACK_MANAGE.value}
        kinds = kinds[1:]
        assert kinds[12]["references"] == ["AISystem"]
        assert kinds[11]["references"] == ["IdentityProvider", "EndUser", "Model", "MCPServer", "Skill",
                                             "AgentCard", "ResourceGroup", "AISystem"]
        # An mcp_input target names its MCP server by name.
        assert kinds[5]["references"] == ["MCPServer"]
        assert {"RoutingGroup", "VirtualServer", "AgentCard"} <= set(kinds[9]["references"])
        assert kinds[8]["permissions"]["create"] == Permission.A2A_CARD_CREATE.value
        assert kinds[5]["permissions"]["delete"] == Permission.ARGUMENT_POLICY_DELETE.value

    def test_each_kind_has_a_camel_case_schema_and_the_contract_is_published(self, h):
        doc = h.client.get(f"{BASE}/schema", headers=h.headers("t1")).json()
        spec = doc["kinds"]["ArgumentPolicy"]["properties"]["spec"]
        assert "argumentKey" in spec["properties"] and "argument_key" not in spec["properties"]
        assert spec.get("additionalProperties") is False
        assert {"Plan", "ApplyResult", "PlanRequest", "ApplyRequest"} <= set(doc["contract"])
        guard = doc["kinds"]["Guardrail"]
        assert "SecretRef" in guard["$defs"]

    def test_a_kinds_descriptions_name_its_members_as_the_file_writes_them(self, h):
        """Prose in a kind's schema names the kind's members in camelCase."""
        import re
        doc = h.client.get(f"{BASE}/schema", headers=h.headers("t1")).json()

        def members(node, out):
            if isinstance(node, dict):
                for k, v in node.items():
                    if k == "properties" and isinstance(v, dict):
                        out.update(n for n in v if re.fullmatch(r"[a-z]+([A-Z][a-z0-9]*)+", n))
                    members(v, out)
            elif isinstance(node, list):
                for v in node:
                    members(v, out)
            return out

        def prose(node, out):
            if isinstance(node, dict):
                for k, v in node.items():
                    if k == "description" and isinstance(v, str):
                        out.append(v)
                    prose(v, out)
            elif isinstance(node, list):
                for v in node:
                    prose(v, out)
            return out

        leaks = []
        for kind, schema in doc["kinds"].items():
            snakes = {re.sub(r"([A-Z])", lambda m: "_" + m.group(1).lower(), n) for n in members(schema, set())}
            for text in prose(schema, []):
                leaks += [(kind, n) for n in snakes if re.search(rf"(?<![A-Za-z0-9_]){n}(?![A-Za-z0-9_])", text)]
        assert not leaks, leaks[:10]
        # approvalTimeoutSeconds is a ceiling on the approval window
        text = " ".join(prose(doc["kinds"]["MCPServer"], []))
        assert "approvalTimeoutSeconds" in text and "a ceiling on the approval window" in text

    def test_the_schema_validates_the_example_documents(self, h):
        import jsonschema
        doc = h.client.get(f"{BASE}/schema", headers=h.headers("t1")).json()
        for example in (_guardrail("g"), _argpol("a"), _semantic("s")):
            jsonschema.validate(example, doc["kinds"][example["kind"]])
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(_guardrail("g", providers=[{"provider": "lakera", "apiKey": "literal"}]), doc["kinds"]["Guardrail"])


def test_surfaces_helper_is_complete():
    # The harness helper the REST tests use agrees with the kind's surface list.
    from app.services.config_as_code.kinds.guardrail import SURFACES

    assert list(surfaces()) == list(SURFACES)
