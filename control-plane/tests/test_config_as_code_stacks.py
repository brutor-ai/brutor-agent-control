# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `Stack` kind: a stack's own document, stored (`config_stacks`), over
HTTP (`/v1/admin/config`).

* the kind is listed (order 0, its permissions, its key) and its schema is
  published, closed, with `spec.include` marked as the client's;
* a Stack document is planned, applied, exported and round-tripped like any
  kind's; `spec.include` is never stored nor digested;
* the stored `prune` is the stack's default; an apply without the Stack
  document leaves it as it is, and it is never pruned (nor by `prune_only`);
* an empty stack stays (its document is stored);
* a generated stack (its document labelled `ai.brutor/generated-by`) takes
  only documents of its generator: anything else is refused, at plan and at
  apply, with 409 `stack_generated`; a tool's later version is the same
  generator, another tool or provider document is not;
* releasing a stack deletes its stored document and its ownership, no
  resource; the stacks routes are the kind's (`config_stack:read`,
  `config_stack:manage`);
* adversarial documents: a bad name, an unknown member, a wrong type, a
  control character, too many patterns, two Stack documents, another
  tenant's stack.

With `BRUTOR_PG_TESTS=1` it runs on an empty Postgres database.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, Optional

import pytest

from app.api.v1.endpoints.admin.argument_policies import create_argument_policies_router
from app.api.v1.endpoints.admin.config import create_config_router
from app.composition.config_kinds import CONFIG_KINDS, STACK_SPEC, ConfigKindRegistry, ConfigKindSpec
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.argument_policy import ArgumentPolicy
from app.database.models.config_ownership import ConfigOwnership
from app.database.models.config_stack import ConfigStack
from app.database.models.mcp_server import MCPServer
from app.services.config_as_code.engine import same_generator
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/config"
GEN = "ai.brutor/generated-by"
_n = {"i": 0}


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-config-stacks")
    for url in throwaway_pg_database("config_as_code_stacks"):
        harness = build_admin_harness([
            create_config_router(log),
            create_argument_policies_router(log),
        ], database_url=url)
        # The MCP server an `mcp_input` policy names, by its name.
        harness.seed(lambda s: s.add_all([MCPServer(id=f"mcp-db-{t}", tenant_id=t, name="db",
                                                    base_url="https://db.example.com") for t in ("t1", "t2")]))
        yield harness
        harness.close()


def _name() -> str:
    _n["i"] += 1
    return f"st-{_n['i']}"


def _stack(name: str, *, prune: Optional[bool] = None, include=None, description: Optional[str] = None,
           labels: Optional[Dict[str, str]] = None, **meta: Any) -> dict:
    spec: Dict[str, Any] = {}
    if prune is not None:
        spec["prune"] = prune
    if include is not None:
        spec["include"] = include
    metadata: Dict[str, Any] = {"name": name, **meta}
    if description is not None:
        metadata["description"] = description
    if labels is not None:
        metadata["labels"] = labels
    return {"apiVersion": "ai.brutor/config/v1", "kind": "Stack", "metadata": metadata, "spec": spec}


def _argpol(name: str, generated_by: Optional[str] = None, **spec) -> dict:
    metadata: Dict[str, Any] = {"name": name}
    if generated_by is not None:
        metadata["labels"] = {GEN: generated_by}
    return {"apiVersion": "ai.brutor/config/v1", "kind": "ArgumentPolicy", "metadata": metadata,
            "spec": {"surface": "mcp_input", "target": "db/query", "argumentKey": "sql", "analyzer": "sql",
                     "rules": [{"denyIf": "writes", "message": "no writes"}], **spec}}


def _plan(h, docs, stack=None, headers=None, tenant="t1", **extra):
    body = {"documents": docs, **({"stack": stack} if stack else {}), **extra}
    return h.client.post(f"{BASE}/plan", json=body, headers=headers or h.headers(tenant))


def _apply(h, docs, stack=None, headers=None, tenant="t1", **extra):
    body = {"documents": docs, **({"stack": stack} if stack else {}), **extra}
    return h.client.post(f"{BASE}/apply", json=body, headers=headers or h.headers(tenant))


def _ok(r) -> dict:
    assert r.status_code == 200, r.text
    return r.json()


def _code(r) -> str:
    detail = r.json()["detail"]
    return detail["code"] if isinstance(detail, dict) else str(detail)


def _problems(r) -> set:
    return {(p["document"], p["path"], p["code"]) for p in r.json()["detail"]["problems"]}


def _actions(plan: dict) -> dict:
    return {f"{r['kind']}/{r['name']}": r["action"] for r in plan["resources"]}


def _row(h, name: str, tenant: str = "t1") -> Optional[ConfigStack]:
    with h.Factory() as s:
        row = s.query(ConfigStack).filter_by(tenant_id=tenant, name=name).first()
        if row is not None:
            s.expunge(row)
        return row


def _count(h, model, **filters) -> int:
    with h.Factory() as s:
        return s.query(model).filter_by(**filters).count()


# ── The kind ────────────────────────────────────────────────────────────────


class TestTheKind:
    def test_it_is_listed_first_with_its_own_permissions_and_key(self, h):
        kinds = _ok(h.client.get(f"{BASE}/kinds", headers=h.headers("t1")))["kinds"]
        stack = kinds[0]
        assert stack["kind"] == "Stack" and stack["order"] == 0 and stack["feature"] is None
        assert stack["natural_key"] == "{metadata.name}" and stack["references"] == []
        assert stack["permissions"] == {"read": "config_stack:read", "create": "config_stack:manage",
                                        "update": "config_stack:manage", "delete": "config_stack:manage"}
        assert all(k["order"] > 0 for k in kinds[1:])

    def test_its_schema_is_closed_and_marks_include_as_the_clients(self, h):
        schema = _ok(h.client.get(f"{BASE}/schema", params={"kind": "Stack"}, headers=h.headers("t1")))["kinds"]["Stack"]
        spec = schema["properties"]["spec"]
        assert schema["additionalProperties"] is False and spec["additionalProperties"] is False
        assert set(spec["properties"]) == {"include", "prune"}
        assert spec["properties"]["include"]["x-brutor-client-only"] is True
        assert spec["properties"]["prune"]["type"] == "boolean" and spec["properties"]["prune"]["default"] is False
        assert schema["examples"][0]["kind"] == "Stack"

    def test_the_registry_keeps_order_0_and_the_name_to_the_builtin_kind(self):
        assert CONFIG_KINDS.get("Stack") == STACK_SPEC and STACK_SPEC.order == 0
        stand_in = ConfigKindSpec("Stack", 0, resolve=lambda *a: [], name_of=lambda *a: None)
        for spec in (stand_in, ConfigKindSpec("Stack", 5, handler=STACK_SPEC.handler),
                     ConfigKindSpec("Widget", 0, resolve=lambda *a: [], name_of=lambda *a: None)):
            with pytest.raises(ValueError):
                ConfigKindRegistry([spec])
        ConfigKindRegistry([STACK_SPEC])  # the built-in itself registers

    @pytest.mark.parametrize("stack_label, label, same", [
        ("brutor-runtime/1.2", "brutor-runtime/1.3", True),
        ("brutor-runtime", "brutor-runtime/2.0", True),
        ("brutor-runtime/1.2", "other-tool/1.2", False),
        ("brutor-runtime/1.2", "Agent/brutor-runtime", False),
        ("Agent/loan-screener", "Agent/loan-screener", True),
        ("Agent/loan-screener", "Agent/loan-screener/model", True),
        ("Agent/loan-screener", "Agent/loan-screener-2", False),
        ("Agent/loan-screener", "agent/loan-screener", False),
        ("Agent/loan-screener", None, False),
    ])
    def test_what_counts_as_the_same_generator(self, stack_label, label, same):
        assert same_generator(label, stack_label) is same


# ── Stored, planned, applied, exported ──────────────────────────────────────


class TestStored:
    def test_a_stack_document_is_stored_without_its_include(self, h):
        stack = _name()
        doc = _stack(stack, prune=True, include=["config/**/*.yaml"], description="Lending", labels={"team": "l"})
        plan = _ok(_plan(h, [doc, _argpol(f"{stack}-a")]))
        assert _actions(plan) == {f"Stack/{stack}": "create", f"ArgumentPolicy/{stack}-a": "create"}
        assert plan["prune"] is True and plan["resources"][0]["required_permission"] == "config_stack:manage"
        # The include is never digested: the same document without it plans the same.
        bare = _ok(_plan(h, [_stack(stack, prune=True, description="Lending", labels={"team": "l"}),
                             _argpol(f"{stack}-a")]))
        assert bare["resources"][0]["desired_digest"] == plan["resources"][0]["desired_digest"]
        assert "include" not in str(plan["resources"][0]["changes"])
        _ok(_apply(h, [doc, _argpol(f"{stack}-a")]))
        row = _row(h, stack)
        assert (row.description, row.labels, row.prune, row.generated_by) == ("Lending", {"team": "l"}, True, None)
        assert _count(h, ConfigOwnership, tenant_id="t1", stack=stack, kind="Stack") == 1
        # Applying it again writes nothing.
        again = _ok(_plan(h, [doc, _argpol(f"{stack}-a")]))
        assert set(_actions(again).values()) == {"noop"}

    def test_a_change_of_its_labels_alone_is_written(self, h):
        stack = _name()
        _ok(_apply(h, [_stack(stack, labels={"team": "a"})]))
        plan = _ok(_plan(h, [_stack(stack, labels={"team": "b"})]))
        assert _actions(plan) == {f"Stack/{stack}": "update"}
        _ok(_apply(h, [_stack(stack, labels={"team": "b"})]))
        assert _row(h, stack).labels == {"team": "b"}
        assert set(_actions(_ok(_plan(h, [_stack(stack, labels={"team": "b"})]))).values()) == {"noop"}

    def test_an_empty_stack_stays_and_is_listed(self, h):
        stack = _name()
        _ok(_apply(h, [_stack(stack, description="Nothing yet")]))
        listed = {s["name"]: s for s in _ok(h.client.get(f"{BASE}/stacks", headers=h.headers("t1")))["stacks"]}
        assert listed[stack]["resources"] == 0 and listed[stack]["kinds"] == {}
        assert listed[stack]["document"] == {"apiVersion": "ai.brutor/config/v1", "kind": "Stack",
                                             "metadata": {"name": stack, "description": "Nothing yet"},
                                             "spec": {"prune": False}}
        one = _ok(h.client.get(f"{BASE}/stacks/{stack}", headers=h.headers("t1")))
        assert one["members"] == [] and one["document"]["metadata"]["name"] == stack

    def test_the_stored_prune_is_the_default_and_the_document_is_never_pruned(self, h):
        stack = _name()
        _ok(_apply(h, [_stack(stack, prune=True), _argpol(f"{stack}-a"), _argpol(f"{stack}-b")]))
        # Without the Stack document: the stored prune deletes what is no longer named...
        plan = _ok(_plan(h, [_argpol(f"{stack}-a")], stack))
        assert plan["prune"] is True
        assert _actions(plan) == {f"ArgumentPolicy/{stack}-a": "noop", f"ArgumentPolicy/{stack}-b": "delete"}
        assert plan["retained"] == []  # ...and never the stack's own document.
        # The apply's own word wins.
        kept = _ok(_plan(h, [_argpol(f"{stack}-a")], stack, prune=False))
        assert kept["prune"] is False and [r["name"] for r in kept["retained"]] == [f"{stack}-b"]
        _ok(_apply(h, [_argpol(f"{stack}-a")], stack))
        assert _row(h, stack) is not None and _row(h, stack).prune is True
        assert _count(h, ArgumentPolicy, tenant_id="t1", name=f"{stack}-b") == 0
        # A Stack document saying otherwise changes the default.
        _ok(_apply(h, [_stack(stack), _argpol(f"{stack}-a")]))
        assert _row(h, stack).prune is False
        assert _ok(_plan(h, [], stack))["prune"] is False

    def test_prune_only_never_names_the_stacks_own_document(self, h):
        stack = _name()
        _ok(_apply(h, [_stack(stack), _argpol(f"{stack}-a")]))
        r = _plan(h, [], stack, prune_only=[{"kind": "Stack", "name": stack}])
        assert r.status_code == 422 and (f"Stack/{stack}", "prune_only", "stack_not_prunable") in _problems(r)

    def test_export_writes_it_without_a_stack_and_round_trips(self, h):
        stack = _name()
        _ok(_apply(h, [_stack(stack, prune=True, include=["**/*.yaml"], description="D", labels={"x": "y"}),
                       _argpol(f"{stack}-a")]))
        export = _ok(h.client.get(f"{BASE}/export", params={"stack": stack}, headers=h.headers("t1")))
        stacks = [d for d in export["documents"] if d["kind"] == "Stack"]
        assert stacks == [{"apiVersion": "ai.brutor/config/v1", "kind": "Stack",
                           "metadata": {"name": stack, "description": "D", "labels": {"x": "y"}},
                           "spec": {"prune": True}}]
        assert export["documents"][0]["kind"] == "Stack"  # first, in the apply order
        plan = _ok(_plan(h, export["documents"]))
        assert set(_actions(plan).values()) == {"noop"} and plan["stack"] == stack
        full = _ok(h.client.get(f"{BASE}/export", params={"stack": stack, "kind": "Stack", "full": True},
                                headers=h.headers("t1")))
        assert full["documents"][0]["spec"] == {"prune": True}
        # Without prune the default is left out.
        _ok(_apply(h, [_stack(stack), _argpol(f"{stack}-a")]))
        bare = _ok(h.client.get(f"{BASE}/export", params={"stack": stack, "kind": "Stack"}, headers=h.headers("t1")))
        assert bare["documents"][0]["spec"] == {}

    def test_a_saved_plan_is_stale_once_the_stored_default_changed(self, h):
        stack = _name()
        _ok(_apply(h, [_stack(stack, prune=False), _argpol(f"{stack}-a"), _argpol(f"{stack}-b")]))
        saved = _ok(_plan(h, [_argpol(f"{stack}-a")], stack))
        assert saved["prune"] is False
        _ok(_apply(h, [_stack(stack, prune=True), _argpol(f"{stack}-a"), _argpol(f"{stack}-b")]))
        r = _apply(h, [_argpol(f"{stack}-a")], stack, plan=saved)
        assert r.status_code == 409 and _code(r) == "stale_plan"
        assert _count(h, ArgumentPolicy, tenant_id="t1", name=f"{stack}-b") == 1

    def test_another_tenants_stack_of_the_same_name_is_its_own(self, h):
        stack = _name()
        _ok(_apply(h, [_stack(stack, prune=True, labels={GEN: "Agent/x"})]))
        assert _row(h, stack, "t2") is None
        listed = _ok(h.client.get(f"{BASE}/stacks", headers=h.headers("t2")))["stacks"]
        assert stack not in {s["name"] for s in listed}
        assert h.client.get(f"{BASE}/stacks/{stack}", headers=h.headers("t2")).status_code == 404
        # t2 plans its own stack of that name: not generated, not pruning by default.
        plan = _ok(_plan(h, [_argpol(f"{stack}-t2")], stack, tenant="t2"))
        assert plan["prune"] is False and _actions(plan) == {f"ArgumentPolicy/{stack}-t2": "create"}


# ── Generated stacks ────────────────────────────────────────────────────────


class TestGenerated:
    def _generated(self, h, generator: str = "Agent/loan-screener") -> str:
        stack = _name()
        _ok(_apply(h, [_stack(stack, prune=True, labels={GEN: generator}),
                       _argpol(f"{stack}-a", generator), _argpol(f"{stack}-b", generator)]))
        assert _row(h, stack).generated_by == generator
        return stack

    def test_its_generator_reapplies_it(self, h):
        stack = self._generated(h)
        gen = "Agent/loan-screener"
        plan = _ok(_plan(h, [_stack(stack, prune=True, labels={GEN: gen}), _argpol(f"{stack}-a", gen + "/policy")]))
        assert _actions(plan)[f"ArgumentPolicy/{stack}-b"] == "delete"
        listed = _ok(h.client.get(f"{BASE}/stacks/{stack}", headers=h.headers("t1")))
        assert listed["document"]["metadata"]["labels"] == {GEN: gen}

    @pytest.mark.parametrize("how", ["plan", "apply"])
    def test_a_hand_written_document_is_refused(self, h, how):
        stack = self._generated(h)
        gen = "Agent/loan-screener"
        send = _plan if how == "plan" else _apply
        r = send(h, [_stack(stack, prune=True, labels={GEN: gen}), _argpol(f"{stack}-a", gen),
                     _argpol(f"{stack}-hand")])
        assert r.status_code == 409 and _code(r) == "stack_generated", r.text
        detail = r.json()["detail"]
        assert detail["documents"] == [f"ArgumentPolicy/{stack}-hand"] and detail["generated_by"] == gen
        assert "brutor stacks release" in detail["message"]
        assert _count(h, ArgumentPolicy, tenant_id="t1", name=f"{stack}-hand") == 0

    @pytest.mark.parametrize("prune", [None, True, False])
    def test_a_plan_without_its_stack_document_is_refused_and_prunes_nothing(self, h, prune):
        stack = self._generated(h)
        extra = {} if prune is None else {"prune": prune}
        for docs in ([], [_argpol(f"{stack}-a", "Agent/loan-screener")], [_argpol(f"{stack}-hand")]):
            r = _apply(h, docs, stack, **extra)
            assert r.status_code == 409 and _code(r) == "stack_generated", r.text
            assert r.json()["detail"]["documents"] == [f"Stack/{stack}"]
        assert _count(h, ArgumentPolicy, tenant_id="t1", name=f"{stack}-b") == 1

    def test_an_unlabelled_or_another_generators_stack_document_is_refused(self, h):
        stack = self._generated(h)
        for labels in (None, {GEN: "Agent/other"}, {GEN: "some-tool/1.0"}):
            r = _plan(h, [_stack(stack, prune=True, labels=labels), _argpol(f"{stack}-a", "Agent/loan-screener")])
            assert r.status_code == 409 and _code(r) == "stack_generated"
            assert f"Stack/{stack}" in r.json()["detail"]["documents"]
        # Nor may another generator's documents land in it under its label.
        r = _plan(h, [_stack(stack, prune=True, labels={GEN: "Agent/loan-screener"}), _argpol(f"{stack}-a", "Agent/x")])
        assert r.status_code == 409 and r.json()["detail"]["documents"] == [f"ArgumentPolicy/{stack}-a"]

    def test_a_tools_later_version_is_the_same_generator(self, h):
        stack = self._generated(h, "brutor-runtime/1.2")
        plan = _ok(_plan(h, [_stack(stack, prune=True, labels={GEN: "brutor-runtime/1.3"}),
                             _argpol(f"{stack}-a", "brutor-runtime/1.3"), _argpol(f"{stack}-b", "brutor-runtime/1.3")]))
        assert _actions(plan)[f"Stack/{stack}"] == "update"
        _ok(_apply(h, [_stack(stack, prune=True, labels={GEN: "brutor-runtime/1.3"}),
                       _argpol(f"{stack}-a", "brutor-runtime/1.3"), _argpol(f"{stack}-b", "brutor-runtime/1.3")]))
        assert _row(h, stack).generated_by == "brutor-runtime/1.3"

    def test_a_new_generated_stack_takes_only_its_generators_documents(self, h):
        stack = _name()
        r = _plan(h, [_stack(stack, labels={GEN: "Agent/a"}), _argpol(f"{stack}-a", "Agent/a"), _argpol(f"{stack}-h")])
        assert r.status_code == 409 and r.json()["detail"]["documents"] == [f"ArgumentPolicy/{stack}-h"]
        assert _row(h, stack) is None

    def test_a_hand_written_stack_is_not_generated(self, h):
        stack = _name()
        _ok(_apply(h, [_stack(stack), _argpol(f"{stack}-a", "Agent/a"), _argpol(f"{stack}-h")]))
        _ok(_apply(h, [_argpol(f"{stack}-h2")], stack))

    def test_releasing_it_lets_a_person_take_it_over(self, h):
        stack = self._generated(h)
        released = _ok(h.client.delete(f"{BASE}/stacks/{stack}", headers=h.headers("t1")))
        assert released == {"name": stack, "released": 2, "document_deleted": True}
        assert _row(h, stack) is None and _count(h, ConfigOwnership, tenant_id="t1", stack=stack) == 0
        assert _count(h, ArgumentPolicy, tenant_id="t1", name=f"{stack}-a") == 1  # nothing deleted
        plan = _ok(_plan(h, [_stack(stack), _argpol(f"{stack}-a"), _argpol(f"{stack}-hand")]))
        assert _actions(plan) == {f"Stack/{stack}": "create", f"ArgumentPolicy/{stack}-a": "adopt",
                                  f"ArgumentPolicy/{stack}-hand": "create"}


# ── Release and the stacks routes ───────────────────────────────────────────


class TestRelease:
    def test_release_deletes_the_document_and_ownership_never_a_resource(self, h):
        stack = _name()
        _ok(_apply(h, [_stack(stack, prune=True), _argpol(f"{stack}-a")]))
        before = _count(h, TenantAdminAuditLog, tenant_id="t1", action="config_stack_release")
        assert _ok(h.client.delete(f"{BASE}/stacks/{stack}", headers=h.headers("t1"))) == {
            "name": stack, "released": 1, "document_deleted": True}
        assert _row(h, stack) is None and _count(h, ArgumentPolicy, tenant_id="t1", name=f"{stack}-a") == 1
        assert _count(h, TenantAdminAuditLog, tenant_id="t1", action="config_stack_release") == before + 1
        with h.Factory() as s:
            record = (s.query(TenantAdminAuditLog).filter_by(tenant_id="t1", action="config_stack_release",
                                                              resource_id=stack).one())
            details = record.details
        # The record keeps the document it deleted, and says so.
        assert details["before"]["document"]["spec"] == {"prune": True}
        assert details["after"]["document"] is None and details["document_deleted"] is True
        assert h.client.delete(f"{BASE}/stacks/{stack}", headers=h.headers("t1")).status_code == 404

    def test_an_empty_stack_is_released_and_a_stack_without_a_document_too(self, h):
        empty, plain = _name(), _name()
        _ok(_apply(h, [_stack(empty)]))
        _ok(_apply(h, [_argpol(f"{plain}-a")], plain))
        assert _ok(h.client.delete(f"{BASE}/stacks/{empty}", headers=h.headers("t1"))) == {
            "name": empty, "released": 0, "document_deleted": True}
        assert _ok(h.client.delete(f"{BASE}/stacks/{plain}", headers=h.headers("t1"))) == {
            "name": plain, "released": 1, "document_deleted": False}
        assert h.client.get(f"{BASE}/stacks/{plain}", headers=h.headers("t1")).status_code == 404

    def test_a_stack_without_a_document_is_listed_without_one(self, h):
        stack = _name()
        _ok(_apply(h, [_argpol(f"{stack}-a")], stack))
        one = _ok(h.client.get(f"{BASE}/stacks/{stack}", headers=h.headers("t1")))
        assert one["document"] is None and one["resources"] == 1 and [m["kind"] for m in one["members"]] == [
            "ArgumentPolicy"]

    def test_the_routes_need_the_kinds_permissions(self, h):
        stack = _name()
        _ok(_apply(h, [_stack(stack), _argpol(f"{stack}-a")]))
        policies = h.limited_headers("t1", [Permission.ARGUMENT_POLICY_READ, Permission.ARGUMENT_POLICY_UPDATE])
        assert h.client.get(f"{BASE}/stacks", headers=policies).status_code == 403
        assert h.client.get(f"{BASE}/stacks/{stack}", headers=policies).status_code == 403
        assert h.client.delete(f"{BASE}/stacks/{stack}", headers=policies).status_code == 403
        reader = h.limited_headers("t1", [Permission.CONFIG_STACK_READ])
        assert h.client.get(f"{BASE}/stacks", headers=reader).status_code == 200
        assert h.client.delete(f"{BASE}/stacks/{stack}", headers=reader).status_code == 403
        # Releasing still needs the update permission of every kind the stack owns.
        manager = h.limited_headers("t1", [Permission.CONFIG_STACK_MANAGE])
        r = h.client.delete(f"{BASE}/stacks/{stack}", headers=manager)
        assert r.status_code == 403 and r.json()["detail"]["permissions"] == [Permission.ARGUMENT_POLICY_UPDATE.value]
        assert _row(h, stack) is not None

    def test_a_plan_and_an_apply_need_the_stacks_permissions(self, h):
        stack = _name()
        _ok(_apply(h, [_stack(stack), _argpol(f"{stack}-a")]))
        policies = h.limited_headers("t1", [Permission.ARGUMENT_POLICY_READ, Permission.ARGUMENT_POLICY_CREATE,
                                            Permission.ARGUMENT_POLICY_UPDATE])
        # A stack with a stored document involves the Stack kind: its read permission.
        r = _plan(h, [_argpol(f"{stack}-a")], stack, headers=policies)
        assert r.status_code == 403 and r.json()["detail"]["permissions"] == [Permission.CONFIG_STACK_READ.value]
        # Writing a Stack document needs its manage permission.
        other = _name()
        writer = h.limited_headers("t1", [Permission.ARGUMENT_POLICY_READ, Permission.ARGUMENT_POLICY_CREATE,
                                          Permission.CONFIG_STACK_READ])
        r = _apply(h, [_stack(other), _argpol(f"{other}-a")], headers=writer)
        assert r.status_code == 403 and r.json()["detail"]["permissions"] == [Permission.CONFIG_STACK_MANAGE.value]
        assert _row(h, other) is None


# ── Adversarial documents ───────────────────────────────────────────────────


class TestAdversarial:
    @pytest.mark.parametrize("doc, path", [
        (lambda s: _stack(s.upper()), "metadata.name"),
        (lambda s: _stack(s + "-"), "metadata.name"),
        (lambda s: {**_stack(s), "spec": {"prune": "yes"}}, "spec.prune"),
        (lambda s: {**_stack(s), "spec": {"include": "**/*.yaml"}}, "spec.include"),
        (lambda s: {**_stack(s), "spec": {"include": [""]}}, "spec.include[0]"),
        (lambda s: {**_stack(s), "spec": {"include": ["a\nb"]}}, "spec.include[0]"),
        (lambda s: {**_stack(s), "spec": {"include": ["x"] * 257}}, "spec.include"),
        (lambda s: {**_stack(s), "spec": {"stack": s}}, "spec.stack"),
        (lambda s: _stack(s, description="x" * 1025), "metadata.description"),
        (lambda s: _stack(s, labels={"ai.brutor/owner": "me"}), "metadata.labels.ai.brutor/owner"),
    ])
    def test_a_malformed_stack_document_is_refused_at_its_path(self, h, doc, path):
        stack = _name()
        r = _plan(h, [doc(stack)], stack)
        assert r.status_code == 422, r.text
        paths = {p["path"] for p in r.json()["detail"]["problems"]}
        assert any(p == path or p.startswith(path) for p in paths), paths
        assert _row(h, stack) is None and _row(h, stack.upper()) is None

    def test_two_stack_documents_and_another_stack_are_refused(self, h):
        a, b = _name(), _name()
        r = _plan(h, [_stack(a), _stack(b)])
        assert r.status_code == 422 and {c for _, _, c in _problems(r)} >= {"stack_mismatch"}
        r = _plan(h, [_stack(a), _stack(a)])
        assert r.status_code == 422
        r = _plan(h, [_stack(a, stack=b)])
        assert r.status_code == 422 and "stack_mismatch" in {c for _, _, c in _problems(r)}
        r = _plan(h, [_stack(a)], b)
        assert r.status_code == 422 and "stack_mismatch" in {c for _, _, c in _problems(r)}

    def test_a_stack_document_with_its_own_stack_is_accepted(self, h):
        stack = _name()
        plan = _ok(_plan(h, [_stack(stack, stack=stack)]))
        assert plan["stack"] == stack and _actions(plan) == {f"Stack/{stack}": "create"}

    def test_a_forged_generator_on_a_hand_written_stack_is_only_a_label(self, h):
        """The rule keeps people from mistakes, not from themselves: a
        person who labels every document as the generator does applies them
        (and the next expansion puts back what it generates)."""
        stack = self._copy_generated(h)
        gen = "Agent/loan-screener"
        _ok(_apply(h, [_stack(stack, prune=True, labels={GEN: gen}), _argpol(f"{stack}-a", gen)]))

    def _copy_generated(self, h) -> str:
        stack = _name()
        _ok(_apply(h, [_stack(stack, prune=True, labels={GEN: "Agent/loan-screener"}),
                       _argpol(f"{stack}-a", "Agent/loan-screener")]))
        return stack


def test_the_stack_example_is_the_documented_one():
    example = copy.deepcopy(CONFIG_KINDS.handler("Stack").examples[0])
    assert example["spec"] == {"include": ["config/**/*.yaml"], "prune": True}
