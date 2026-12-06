# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Run policies in the service layer, beyond the shared fixture.

* A stored policy is its rule without `id`, `kind`, `effect` and `mode`, and
  reads back as the rule that was written.
* `mode` defaults to `audit`; validation never changes a rule otherwise.
* A provenance or an action prefix exists only when this edition has it: a
  Community install refuses a value an extension would register, and
  accepts it once one does.
* A glob's `?` matches one character and never `/`; `*` crosses `/`.
* A system keeps a run history from its first policy or extractor.
* The seven-day counts are the system's own.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.services import run_policy_grammar as g
from app.services.run_policies import (
    RunPolicyRefusal,
    ValidationContext,
    rule_of,
    split_rule,
    validate_rule,
)

FORBID = {
    "id": "no-export-after-report",
    "kind": "forbids_after",
    "applies_to": {"action": "mcp:crm/export_*"},
    "event": {"action": "mcp:bureau/get_report", "phase": "response"},
    "effect": "deny",
}


def _problems(rule, **ctx):
    with pytest.raises(RunPolicyRefusal) as refused:
        validate_rule(rule, ValidationContext(**ctx))
    return refused.value


class TestStoredForm:
    def test_split_and_read_back(self):
        valid = validate_rule({**FORBID, "within": "PT1H", "message": "No."}, ValidationContext())
        pid, kind, effect, mode, definition = split_rule(valid)
        assert (pid, kind, effect, mode) == ("no-export-after-report", "forbids_after", "deny", "audit")
        assert definition == {"applies_to": FORBID["applies_to"], "event": FORBID["event"], "within": "PT1H",
                              "message": "No."}

        from types import SimpleNamespace

        row = SimpleNamespace(id=pid, kind=kind, effect=effect, mode=mode, definition=definition)
        assert rule_of(row) == {**FORBID, "within": "PT1H", "message": "No.", "mode": "audit"}

    def test_an_explicit_mode_is_kept(self):
        assert validate_rule({**FORBID, "mode": "enforce"}, ValidationContext())["mode"] == "enforce"

    def test_enabled_is_not_a_rule_member(self):
        refusal = _problems({**FORBID, "enabled": True})
        assert refusal.problems == [{"path": "/enabled", "problem": "unknown member"}]

    def test_a_refusal_carries_its_detail(self):
        refusal = _problems({**FORBID, "effect": "allow"})
        assert refusal.status == 422
        assert refusal.detail() == {"code": "run_policy_invalid", "message": "The run policy is not valid.",
                                    "problems": [{"path": "/effect", "problem": "must be deny, approval_required or warn"}]}


class TestEditionVocabulary:
    def test_an_unregistered_provenance_is_refused(self):
        rule = {**FORBID, "event": {**FORBID["event"], "provenance": ["agent_reported"]}}
        refusal = _problems(rule)
        assert refusal.problems == [{"path": "/event/provenance/0", "problem": "unknown provenance"}]
        assert validate_rule(rule, ValidationContext(
            provenances=("gateway_observed", "delegate_reported", "agent_reported")))

    def test_delegate_reported_is_accepted_in_community(self):
        rule = {**FORBID, "event": {**FORBID["event"], "provenance": ["gateway_observed", "delegate_reported"]}}
        assert validate_rule(rule, ValidationContext())

    def test_an_unregistered_action_prefix_is_refused(self):
        rule = {**FORBID, "applies_to": {"action": "agent:shell"}}
        refusal = _problems(rule)
        assert refusal.problems[0]["path"] == "/applies_to/action"
        assert validate_rule(rule, ValidationContext(action_prefixes=g.ACTION_PREFIXES + ("agent:",)))

    def test_the_context_reads_the_hooks(self, monkeypatch):
        from app.composition import hooks

        monkeypatch.setattr(hooks, "run_policy_action_prefixes", lambda: {"agent_observed": "agent:"})
        monkeypatch.setattr(
            hooks, "vocabulary",
            lambda point: hooks.Vocabulary(community=hooks.COMMUNITY_RUN_PROVENANCES, registered=("agent_observed",)),
        )
        from app.services import run_policies

        class Q:
            def filter(self, *a):
                return self

            def all(self):
                return []

            def scalar(self):
                return 0

        class Db:
            def query(self, *a):
                return Q()

        ctx = run_policies._context(Db(), "t1", "sys-1", path_id=None, excluding=None)
        assert "agent:" in ctx.action_prefixes and "agent_observed" in ctx.provenances


class TestGlob:
    @pytest.mark.parametrize(("pattern", "action", "matches"), [
        ("mcp:crm/export_*", "mcp:crm/export_applicants", True),
        ("mcp:crm/export_*", "mcp:crm/export_a/b", True),
        ("mcp:crm?export_*", "mcp:crm/export_applicants", False),
        ("mcp:crm?export_*", "mcp:crm-export_applicants", True),
        ("mcp:crm/export_applicant?", "mcp:crm/export_applicants", True),
        ("mcp:crm/export_applicant?", "mcp:crm/export_applicant/", False),
        ("mcp:crm/export_applicant?", "mcp:crm/export_applicant", False),
        ("mcp:*", "mcp:a/b", True),
        ("mcp:crm/[x]", "mcp:crm/[x]", True),
        ("mcp:crm/.*", "mcp:crm/ab", False),
    ])
    def test_matching(self, pattern, action, matches):
        assert g.glob_match(pattern, action) is matches

    @pytest.mark.parametrize(("text", "ok"), [
        ("mcp:crm/*", True), ("mcp:*", True), ("*", False), ("mo*:x", False), ("mcp:", False),
        ("model:*", True), ("host:*", False), ("mcp:" + "x" * 252 + "*", False),
    ])
    def test_a_glob_writes_its_prefix_out(self, text, ok):
        assert g.is_action_glob(text) is ok


class TestHistoryKeeping:
    @pytest.fixture()
    def db(self):
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from sqlalchemy.pool import StaticPool

        import tests.conftest  # noqa: F401
        from app.database import Base
        import app.database.models  # noqa: F401

        engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(engine)
        session = sessionmaker(bind=engine)()
        yield session
        session.close()
        engine.dispose()

    def test_from_the_first_policy_or_extractor(self, db):
        from app.database.models.run_fact_extractor import RunFactExtractor
        from app.database.models.run_policy import RunPolicy
        from app.services.run_policies import run_history_keeping

        assert run_history_keeping(db, "t1", "sys-1") is False
        db.add(RunFactExtractor(id="rfx_1", tenant_id="t1", group_id="sys-2", name="skill-s-response", action="skill:s",
                                phase="response", facts=[{"name": "a", "path": "/output/a", "type": "string"}]))
        db.add(RunPolicy(tenant_id="t1", group_id="sys-3", id="p-one", kind="requires", definition={},
                         effect="deny", mode="audit", enabled=False))
        db.flush()
        assert run_history_keeping(db, "t1", "sys-2") is True
        assert run_history_keeping(db, "t1", "sys-3") is True  # a disabled policy too
        assert run_history_keeping(db, "t2", "sys-3") is False

    def test_hits_are_the_systems_own(self, db):
        from app.database.models.run_policy_decision import RunPolicyDecision
        from app.services.run_policies import hits_7d

        now = datetime.now(timezone.utc)
        for i, (system, verdict, mode) in enumerate([("sys-1", "deny", "enforce"), ("sys-2", "deny", "enforce"),
                                                     ("sys-1", "warn", "audit"), ("sys-1", "pass", "audit")]):
            db.add(RunPolicyDecision(tenant_id="t1", root_task_id="r", seq=i + 1, proxy_log_id=f"l{i}",
                                     ai_system_id=system, policy_id="p-one", policy_version=1, kind="requires",
                                     verdict=verdict, mode=mode, relied_on_seqs=[], decided_at=now - timedelta(hours=1)))
        db.flush()
        assert hits_7d(db, "t1", "sys-1") == {"p-one": {"deny": 1, "approval_required": 0, "warn": 0, "audit": 1}}
