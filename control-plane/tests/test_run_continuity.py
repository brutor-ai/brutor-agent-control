# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Run continuity is the gateway's: one effective value, one set of principal
ceilings, one rule for what is protected.

The gateway refuses a step by the effective value it computes for the
step's chain (`run_identity.rs`); the console shows the value this side
computes (`app/services/run_continuity.py`). The shared run-identity cases
pin both: `continuity_cases` (the effective value and where it comes from),
`ceiling_cases` (what one principal is bounded by), `protected_cases` (what
a value asks of one step). The envelope term the open-runs ceiling is
declared under is the cases' too.
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import pytest

from app.database.models.resource_group import RUN_CONTINUITY_LEVELS, GroupType, ResourceGroup
from app.services import ai_system_envelope as env
from app.services import run_continuity as rc
from tests.run_identity_cases import constants, section


def _effective_of(case):
    chain = [
        rc.ChainNode(id=n["id"], is_ai_system=n["is_ai_system"], stage=n["stage"], stored=n["stored"],
                     has_enforce_rule=n["has_enforce_rule"])
        for n in case["chain"]
    ]
    got = rc.effective(chain)
    return {"effective": got.value, "source": got.source()}


class TestTheSharedCases:
    def test_the_order_and_the_production_stages(self):
        c = constants()
        assert list(rc.LEVELS) == c["continuity_order"] == list(RUN_CONTINUITY_LEVELS)
        assert list(rc.PRODUCTION_STAGES) == c["production_stages"]

    def test_the_effective_value(self):
        rows = section("continuity_cases")
        assert len(rows) >= 17
        failures = [f"{c['name']}: {_effective_of(c)} != {c['expect']}" for c in rows if _effective_of(c) != c["expect"]]
        assert not failures, failures

    def test_the_principal_ceilings(self):
        defaults = constants()["default_ceilings"]
        assert (rc.DEFAULT_MAX_NEW_RUNS_PER_WINDOW, rc.DEFAULT_NEW_RUNS_WINDOW, rc.DEFAULT_MAX_OPEN_RUNS_PER_PRINCIPAL) == (
            defaults["new_runs"], defaults["window_s"], defaults["open_runs"])
        failures = []
        for case in section("ceiling_cases"):
            got = rc.principal_ceilings(case["envelope"])
            if got != case["expect"]:
                failures.append(f"{case['name']}: {got} != {case['expect']}")
        assert not failures, failures

    def test_the_ceilings_are_always_on_whatever_the_continuity(self):
        for case in section("ceiling_cases"):
            assert all(c["source"] in ("envelope", "default") and c["value"] for c in case["expect"].values()), case["name"]
        assert rc.principal_ceilings(None) == rc.principal_ceilings({}) == {
            "max_new_runs_per_window": {"value": 200, "source": "default"},
            "new_runs_window_seconds": {"value": 3600, "source": "default"},
            "max_open_runs_per_principal": {"value": 50, "source": "default"},
        }

    def test_what_each_value_asks_of_a_step(self):
        failures = []
        for case in section("protected_cases"):
            protected, refuse = rc.judge(case["effective"], case["data_scope"], case["kind"],
                                         case["data_scope_name"], case["continuity"], case["principal_ref"])
            got = {"protected": protected, "refuse": refuse or False}
            if got != case["expect"]:
                failures.append(f"{case['name']}: {got} != {case['expect']}")
        assert not failures, failures

    def test_the_open_runs_term_is_declared_as_the_gateway_reads_it(self):
        term = constants()["envelope_term"]
        spec = env.known_terms()[term["key"]]
        assert term["key"] == env.TERM_MAX_OPEN_RUNS_PER_PRINCIPAL
        for key in ("whole_number", "minimum", "maximum", "graded", "requires"):
            assert spec[key] == term[key], key
        assert spec["enforced"] is True and spec.get("default") is None
        assert env.validate_envelope({term["key"]: term["maximum"]}) == {term["key"]: float(term["maximum"])}
        for bad in (0, term["maximum"] + 1, 2.5, True, "many"):
            with pytest.raises(env.EnvelopeValidationError):
                env.validate_envelope({term["key"]: bad})


class TestHowAStepJoinedItsRun:
    @pytest.mark.parametrize("sealed, continuity", [
        ("handle", "handle"), ("verified", "chain"), ("client_asserted", "asserted"),
        ("minted", "minted"), ("client_dropped", "minted"), ("sig_failed", "minted"),
        ("external", "minted"), (None, "minted"),
    ])
    def test_the_sealed_value_maps_to_one_kind(self, sealed, continuity):
        assert rc.continuity_of(sealed) == continuity

    def test_an_unknown_stored_value_never_loosens(self):
        node = rc.ChainNode(id="s", is_ai_system=True, stage="proposed", stored="lenient", has_enforce_rule=False)
        assert rc.effective([node]).value == "required"


@pytest.fixture()
def db():
    from tests.test_ai_system_contract_services import open_db

    yield from open_db()


def _system(db, sid, *, parent=None, stage="proposed", stored="optional", kind=GroupType.AI_SYSTEM):
    g = ResourceGroup(id=sid, tenant_id="t1", name=sid, group_type=kind, parent_group_id=parent,
                      lifecycle_stage=stage if kind == GroupType.AI_SYSTEM else None,
                      run_continuity=stored, hierarchy_level=0 if parent is None else 1)
    db.add(g)
    db.flush()
    return g


def _scope(db, sid, mode, tools):
    from app.database.models.ai_system_data_scope import AISystemDataScope

    db.add(AISystemDataScope(id=f"ds-{sid}", tenant_id="t1", ai_system_id=sid, mode=mode,
                             keys=[{"key": "customer", "source": "declared"}],
                             rules=[{"tool": t, "argument": "id", "key": "customer"} for t in tools]))
    db.flush()


class TestFromTheDatabase:
    def test_an_active_system_with_an_enforced_rule_protects_by_default(self, db):
        sys = _system(db, "sys-a", stage="active")
        _scope(db, "sys-a", "enforce", ["mcp-loans/get_credit_report", "mcp-loans/get_credit_report", "model:lookup", "skill:score"])
        eff = rc.resolve(db, sys)
        assert (eff.value, eff.source()) == ("required_for_protected", {"kind": "production_default", "group_id": "sys-a"})
        assert rc.protected_actions(db, sys) == [
            {"action": "mcp-loans/get_credit_report", "source": "data_scope"},
            {"action": "skill:score", "source": "data_scope"},
        ]

    def test_an_audit_scope_protects_nothing(self, db):
        sys = _system(db, "sys-b", stage="active")
        _scope(db, "sys-b", "audit", ["mcp-loans/get_credit_report"])
        assert rc.resolve(db, sys).value == "optional"
        assert rc.protected_actions(db, sys) == []

    def test_a_parents_setting_binds_a_plain_group_below_it(self, db):
        _system(db, "sys-p", stored="required")
        child = _system(db, "rg-c", parent="sys-p", kind=GroupType.CUSTOM, stored="optional")
        eff = rc.resolve(db, child)
        assert (eff.value, eff.source()) == ("required", {"kind": "setting", "group_id": "sys-p"})

    def test_the_gate_judges_the_stage_a_system_moves_to(self, db):
        sys = _system(db, "sys-g", stage="approved")
        _scope(db, "sys-g", "enforce", ["mcp-loans/get_credit_report"])
        assert rc.resolve(db, sys).value == "optional"
        assert rc.resolve(db, sys, stages={"sys-g": "active"}).value == "required_for_protected"

    def test_the_answer_names_every_field(self, db):
        sys = _system(db, "sys-s", stage="active", stored="required")
        sys.operating_envelope = {"max_open_runs_per_principal": 7.0}
        db.flush()
        body = rc.settings(db, sys)
        assert body["ai_system_id"] == "sys-s" and body["run_continuity"] == "required"
        assert body["effective"] == "required" and body["effective_source"] == {"kind": "setting", "group_id": "sys-s"}
        assert body["principal_ceilings"]["max_open_runs_per_principal"] == {"value": 7, "source": "envelope"}
        assert body["principal_ceilings"]["max_new_runs_per_window"] == {"value": 200, "source": "default"}
        assert body["protected_actions"] == [] and body["config_drifted"] in (True, False)


class TestTheContractCarriesIt:
    def test_the_closure_carries_a_stricter_value_and_only_that(self, db):
        from app.services.ai_system_closure import resolve_and_hash, resolve_closure

        sys = _system(db, "sys-c", stage="active")
        closure, digest = resolve_and_hash(db, sys)
        assert "run_continuity" not in closure
        sys.run_continuity = "required_for_protected"
        db.flush()
        stricter, stricter_digest = resolve_and_hash(db, sys)
        assert stricter["run_continuity"] == "required_for_protected" and stricter_digest != digest
        sys.run_continuity = "optional"
        db.flush()
        assert resolve_and_hash(db, sys)[1] == digest
        assert "run_continuity" not in resolve_closure(db, sys)

    @pytest.mark.parametrize("was, now, widened", [
        (None, "required", False), ("required", None, True),
        ("required", "required_for_protected", True), ("required_for_protected", "required", False),
    ])
    def test_the_diff_says_which_way_it_moved(self, was, now, widened):
        from app.services.ai_system_contract_service import diff_closures

        before = {} if was is None else {"run_continuity": was}
        after = {} if now is None else {"run_continuity": now}
        summary = diff_closures(before, after)
        side = summary["widened"] if widened else summary["narrowed"]
        [entry] = [e for e in side if e["section"] == "run_continuity"]
        assert entry["from"] == (was or "optional") and entry["to"] == (now or "optional")
        other = summary["narrowed"] if widened else summary["widened"]
        assert not [e for e in other if e["section"] == "run_continuity"]
