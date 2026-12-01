# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An AI System's runtime hook settings in its contract closure.

The settings (`ai_system_runtime_hooks`, written only by the runtime hooks
feature) are part of what governs the system: how its agents' in-process
actions are decided, which host tools it declares, what coverage it
requires. The closure carries them when the system's own row declares
anything, so declaring hooks drifts the contract and the frozen contract a
replay evaluates has them; a system with no row (every Community system)
keeps its canonical JSON and its hash. The contract diff says which way
they moved.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.database.models.ai_system_runtime_hooks import AISystemRuntimeHooks
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services.ai_system_closure import resolve_and_hash, resolve_closure
from app.services.ai_system_contract_service import diff_closures


@pytest.fixture()
def db():
    from tests.test_ai_system_contract_services import open_db

    yield from open_db()


def _system(db, sid, tenant="t1"):
    g = ResourceGroup(id=sid, tenant_id=tenant, name=sid, group_type=GroupType.AI_SYSTEM,
                      lifecycle_stage="proposed", hierarchy_level=0)
    db.add(g)
    db.flush()
    return g


def _hooks(db, sid, **values):
    row = AISystemRuntimeHooks(id=f"rh-{sid}", tenant_id="t1", group_id=sid, **values)
    db.add(row)
    db.flush()
    return row


SHELL = {"name": "shell", "destructive": True}
READ = {"name": "read_file", "read_only": True}


class TestTheClosure:
    def test_a_system_without_settings_keeps_its_closure_and_hash(self, db):
        sys = _system(db, "sys-a")
        closure, digest = resolve_and_hash(db, sys)
        assert "runtime_hooks" not in closure
        _hooks(db, "sys-a")  # mode off, nothing declared
        again, again_digest = resolve_and_hash(db, sys)
        assert "runtime_hooks" not in again and again_digest == digest

    def test_declared_settings_are_carried_and_drift_the_hash(self, db):
        sys = _system(db, "sys-b")
        _, digest = resolve_and_hash(db, sys)
        row = _hooks(db, "sys-b", mode="enforce", declared_host_tools=[SHELL, READ],
                     coverage_policy={"points": ["pre_tool_call"]})
        closure, declared = resolve_and_hash(db, sys)
        assert closure["runtime_hooks"] == {
            "mode": "enforce",
            "declared_host_tools": [READ, SHELL],
            "coverage_policy": {"points": ["pre_tool_call"]},
        }
        assert declared != digest
        # The order the tools were declared in is not a change.
        row.declared_host_tools = [READ, SHELL]
        db.flush()
        assert resolve_and_hash(db, sys)[1] == declared
        # Back to nothing declared: back to the first hash.
        row.mode, row.declared_host_tools, row.coverage_policy = "off", [], None
        db.flush()
        assert resolve_and_hash(db, sys)[1] == digest

    @pytest.mark.parametrize("values", [
        {"mode": "observe"},
        {"declared_host_tools": [SHELL]},
        {"coverage_policy": {"points": ["input"]}},
    ])
    def test_any_one_declaration_is_carried(self, db, values):
        sys = _system(db, "sys-c")
        _hooks(db, "sys-c", **values)
        carried = resolve_closure(db, sys)["runtime_hooks"]
        assert carried["mode"] == values.get("mode", "off")

    def test_only_the_systems_own_row_is_read(self, db):
        _system(db, "sys-d")
        other = _system(db, "sys-e")
        _hooks(db, "sys-d", mode="required")
        assert "runtime_hooks" not in resolve_closure(db, other)

    def test_the_stored_settings_are_not_shared_with_the_closure(self, db):
        sys = _system(db, "sys-f")
        row = _hooks(db, "sys-f", mode="enforce", declared_host_tools=[{"name": "shell"}])
        resolve_closure(db, sys)["runtime_hooks"]["declared_host_tools"][0]["name"] = "changed"
        assert row.declared_host_tools == [{"name": "shell"}]


class TestTheDiff:
    @pytest.mark.parametrize("was, now, widened", [
        (None, "enforce", False), ("enforce", None, True), ("required", "observe", True),
        ("observe", "required", False), ("enforce", "off", True),
    ])
    def test_the_mode_says_which_way_it_moved(self, was, now, widened):
        before = {} if was is None else {"runtime_hooks": {"mode": was}}
        after = {} if now is None else {"runtime_hooks": {"mode": now}}
        summary = diff_closures(before, after)
        side, other = (summary["widened"], summary["narrowed"]) if widened else (summary["narrowed"], summary["widened"])
        [entry] = [e for e in side if e["section"] == "runtime_hooks"]
        assert (entry["from"], entry["to"]) == (was or "off", now or "off")
        assert not [e for e in other if e["section"] == "runtime_hooks"]

    def test_a_declared_tool_widens_and_a_removed_one_narrows(self):
        base = {"runtime_hooks": {"mode": "enforce", "declared_host_tools": [READ]}}
        more = {"runtime_hooks": {"mode": "enforce", "declared_host_tools": [READ, SHELL]}}
        grown = diff_closures(base, more)
        assert [(e["kind"], e["id"]) for e in grown["widened"]] == [("host_tool_declared", "shell")]
        assert grown["has_widened_permissions"] is True
        shrunk = diff_closures(more, base)
        assert [(e["kind"], e["id"]) for e in shrunk["narrowed"]] == [("host_tool_removed", "shell")]
        assert shrunk["widened"] == []

    def test_a_tool_whose_declaration_changed_is_for_the_approver(self):
        before = {"runtime_hooks": {"mode": "enforce", "declared_host_tools": [SHELL]}}
        after = {"runtime_hooks": {"mode": "enforce", "declared_host_tools": [{"name": "shell", "destructive": False}]}}
        [entry] = diff_closures(before, after)["widened"]
        assert entry["kind"] == "host_tool_changed" and entry["id"] == "shell"

    def test_a_host_tool_gaining_fact_source_trust_widens_and_losing_it_narrows(self):
        """Its host's reports become facts rules may rest on: a widening, named
        as such and not as a changed declaration; losing it is a narrowing."""
        plain = {"runtime_hooks": {"mode": "enforce", "declared_host_tools": [SHELL]}}
        trusted = {"runtime_hooks": {"mode": "enforce",
                                     "declared_host_tools": [{**SHELL, "trusted_fact_source": True}]}}
        granted = diff_closures(plain, trusted)
        assert [(e["kind"], e["id"]) for e in granted["widened"]] == [("host_tool_trust_granted", "shell")]
        assert granted["narrowed"] == []
        revoked = diff_closures(trusted, plain)
        assert [(e["kind"], e["id"]) for e in revoked["narrowed"]] == [("host_tool_trust_revoked", "shell")]
        assert revoked["widened"] == []
        # Removing a trusted tool narrows twice: the tool and its trust.
        gone = diff_closures(trusted, {"runtime_hooks": {"mode": "enforce", "declared_host_tools": []}})
        assert sorted(e["kind"] for e in gone["narrowed"]) == ["host_tool_removed", "host_tool_trust_revoked"]
        # Declaring a trusted tool widens twice.
        new = diff_closures({"runtime_hooks": {"mode": "enforce", "declared_host_tools": []}}, trusted)
        assert sorted(e["kind"] for e in new["widened"]) == ["host_tool_declared", "host_tool_trust_granted"]

    def test_a_coverage_policy_change_is_listed(self):
        before = {"runtime_hooks": {"mode": "enforce", "coverage_policy": None}}
        after = {"runtime_hooks": {"mode": "enforce", "coverage_policy": {"points": ["input"]}}}
        summary = diff_closures(before, after)
        assert [e["kind"] for e in summary["changed"]] == ["runtime_hooks_coverage"]
        assert summary["widened"] == []

    def test_no_settings_on_either_side_is_no_entry(self):
        summary = diff_closures({}, {})
        assert not [e for side in ("widened", "narrowed", "changed") for e in summary[side]
                    if e.get("section") == "runtime_hooks"]


def test_the_closure_imports_nothing_of_the_enterprise_edition():
    source = (Path(__file__).resolve().parents[1] / "app" / "services" / "ai_system_closure.py").read_text()
    assert "brutor_enterprise" not in source and "enterprise." not in source
