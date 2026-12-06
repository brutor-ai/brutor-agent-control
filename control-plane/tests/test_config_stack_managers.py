# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The managers of configuration stacks (`app/composition/config_stacks.py`).

The registry's rules (names, labels, features, all-or-none registration),
and what the configuration API does with a stack a manager keeps: an apply,
a prune and a release are refused with 409 `stack_managed` unless the caller
acts for the manager; a plan is answered with a warning; the stacks listing
and the ownership answer name the manager. A Community composition registers
no manager, so every stack is the configuration API's own.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin import config as config_endpoints
from app.api.v1.endpoints.admin.config import create_config_router
from app.api.v1.endpoints.admin.guardrails import create_guardrails_router
from app.composition.config_stacks import (
    CONFIG_STACK_MANAGERS,
    ConfigStackManagerRegistry,
    ConfigStackManagerSpec,
)
from app.core.logging_system import BrutorLogger
from app.services.config_as_code import engine
from tests.admin_endpoint_harness import build_admin_harness

BASE = "/v1/admin/config"
KEPT = "kept-stack"


def _keeps(db, tenant_id, stacks):
    return {s for s in stacks if s == KEPT}


SPEC = ConfigStackManagerSpec(name="test_keeper", label="a test keeper", remedy="ask the test", manages=_keeps)


class TestTheRegistry:
    def test_a_manager_is_registered_once_and_the_same_again_is_a_no_op(self):
        r = ConfigStackManagerRegistry([SPEC])
        r.register([SPEC])
        assert r.specs() == (SPEC,) and r.get("test_keeper") is SPEC and r.get(None) is None

    @pytest.mark.parametrize("bad", [
        dict(name="Bad Name"), dict(name=""), dict(label=" "), dict(remedy=""), dict(manages=None),
        dict(feature="not_a_feature"),
    ])
    def test_a_malformed_manager_is_refused(self, bad):
        fields = dict(name="m", label="l", remedy="r", manages=_keeps)
        fields.update(bad)
        with pytest.raises(ValueError):
            ConfigStackManagerRegistry([ConfigStackManagerSpec(**fields)])

    def test_a_registration_is_all_or_none(self):
        r = ConfigStackManagerRegistry([SPEC])
        other = ConfigStackManagerSpec(name="test_keeper", label="else", remedy="r", manages=_keeps)
        with pytest.raises(ValueError):
            r.register([ConfigStackManagerSpec(name="fine", label="l", remedy="r", manages=_keeps), other])
        assert [s.name for s in r.specs()] == ["test_keeper"]

    def test_managers_of_answers_only_the_kept_stacks(self):
        r = ConfigStackManagerRegistry([SPEC])
        assert r.managers_of(None, "t1", ["a", KEPT]) == {KEPT: (SPEC,)}
        assert r.managers_of(None, "t1", []) == {}

    def test_a_community_composition_registers_no_manager(self):
        from tests import app_factory

        if app_factory.edition_under_test() != app_factory.COMMUNITY:
            pytest.skip("the Community composition only")
        assert CONFIG_STACK_MANAGERS.specs() == ()


@pytest.fixture(scope="module")
def h():
    harness = build_admin_harness([create_config_router(BrutorLogger("t")), create_guardrails_router(BrutorLogger("t"))])
    yield harness
    harness.close()


@pytest.fixture
def keeper(monkeypatch):
    registry = ConfigStackManagerRegistry([*CONFIG_STACK_MANAGERS.specs(), SPEC])
    monkeypatch.setattr(engine, "CONFIG_STACK_MANAGERS", registry)
    monkeypatch.setattr(config_endpoints, "CONFIG_STACK_MANAGERS", registry)
    return registry


def _guardrail(name: str, **spec) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": "Guardrail", "metadata": {"name": name},
            "spec": {"surfaces": ["chat_input"], **spec}}


def _code(r) -> str:
    return r.json()["detail"]["code"]


class TestAKeptStack:
    def test_it_is_written_only_by_its_manager(self, h, monkeypatch):
        # Applied before the manager keeps it (as a bundle created later would not be allowed to;
        # here only the refusal is under test).
        r = h.client.post(f"{BASE}/apply", json={"documents": [_guardrail("kept-g")], "stack": KEPT},
                          headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        registry = ConfigStackManagerRegistry([*CONFIG_STACK_MANAGERS.specs(), SPEC])
        monkeypatch.setattr(engine, "CONFIG_STACK_MANAGERS", registry)
        monkeypatch.setattr(config_endpoints, "CONFIG_STACK_MANAGERS", registry)
        docs = [_guardrail("kept-g", priority=3)]
        r = h.client.post(f"{BASE}/apply", json={"documents": docs, "stack": KEPT}, headers=h.headers("t1"))
        assert r.status_code == 409 and _code(r) == "stack_managed"
        assert r.json()["detail"]["managed_by"] == "test_keeper" and "ask the test" in r.json()["detail"]["message"]
        r = h.client.post(f"{BASE}/apply", json={"documents": [], "stack": KEPT,
                                                 "prune_only": [{"kind": "Guardrail", "name": "kept-g"}]},
                          headers=h.headers("t1"))
        assert r.status_code == 409 and _code(r) == "stack_managed"
        r = h.client.delete(f"{BASE}/stacks/{KEPT}", headers=h.headers("t1"))
        assert r.status_code == 409 and _code(r) == "stack_managed"
        plan = h.client.post(f"{BASE}/plan", json={"documents": docs, "stack": KEPT}, headers=h.headers("t1"))
        assert plan.status_code == 200 and any("a test keeper" in w for w in plan.json()["warnings"])
        stacks = {s["name"]: s["managed_by"] for s in h.client.get(f"{BASE}/stacks", headers=h.headers("t1")).json()["stacks"]}
        assert stacks[KEPT] == "test_keeper"
        assert h.client.get(f"{BASE}/stacks/{KEPT}", headers=h.headers("t1")).json()["managed_by"] == "test_keeper"
        owned = h.client.get(f"{BASE}/ownership", headers=h.headers("t1")).json()["resources"]
        assert {r["managed_by"] for r in owned if r["stack"] == KEPT} == {"test_keeper"}

    def test_another_stack_is_not_kept(self, h, keeper):
        r = h.client.post(f"{BASE}/apply", json={"documents": [_guardrail("free-g")], "stack": "free-stack"},
                          headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        stacks = {s["name"]: s["managed_by"] for s in h.client.get(f"{BASE}/stacks", headers=h.headers("t1")).json()["stacks"]}
        assert stacks["free-stack"] is None

    def test_a_manager_writing_a_stack_it_does_not_keep_is_a_bug(self, h, keeper):
        from unittest.mock import MagicMock

        ctx = MagicMock(tenant_id="t1", stack_manager="test_keeper")
        with pytest.raises(RuntimeError):
            engine.check_stack_writable(ctx, "not-kept")
        # A plan of it is allowed: the stack is not written.
        assert engine._foreign_manager(ctx, "not-kept", writing=False) is None


def test_the_document_schema_check_reads_each_document_alone():
    ok = _guardrail("fine")
    problems = engine.schema_problems([ok, {"apiVersion": "x"}, _guardrail("bad", surfaces=["nowhere"]),
                                       {"apiVersion": "ai.brutor/config/v1", "kind": "Nope", "metadata": {"name": "n"}}])
    codes = sorted(p.code for p in problems)
    assert "api_version" in codes and "kind_not_available" in codes
    assert any(p.document == "Guardrail/bad" for p in problems)
    assert engine.schema_problems([ok]) == []
