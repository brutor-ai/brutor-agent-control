# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Commits that relied on a delegate's verdict

`consumption_figures` reads, per `consumes` policy of an AI System, the
decisions of the period: how many commits consumed a delegate's outcome, how
many were refused or held and why, what the policy in audit mode would have
refused, and how old the consumed outcome's data was when the commit relied
on it (the decision's time minus the `as_of` of the delegate event it relied
on, whole seconds, nearest-rank percentiles). The same ages, per dependency
edge, go to the composition. The report carries the figures as
`consumptions`, only for a system that has such a policy.

What is pinned: every count, by mode and verdict; 0, 1 and 20 samples of age;
the encodings of `as_of`; what is left out (other systems, tenants, kinds,
the period); a policy deleted after its decisions; the edge ages; the report
section and its schema; the composition edge's consumed age.
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import pytest
from sqlalchemy.exc import IntegrityError

from app.services import ai_system_service_signals as signals
from tests.test_identity_policy_routes import _group, harness_on

NOW = datetime(2026, 11, 18, 10, 0, 0, tzinfo=timezone.utc)
SINCE = NOW - timedelta(hours=72)
SYS = "sys-loans"
DEP = "dep-loans-to-screener"
DEP2 = "dep-loans-to-kyc"
CARD_ACTION = "a2a:brutor-demo-fraud-screener"
COMMIT = "mcp:brutor-demo-applications/applications_set_recommendation"


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    for harness in harness_on(request.param, "pde_p11ctl_consumptions"):
        signals.RUN_POLICY_TABLES.create_all(bind=harness.Factory().get_bind())
        yield harness


def _policy(pid: str, *, kind: str = "consumes", system: str = SYS, tenant: str = "t1", dependency: str = DEP,
            outcome: str = "screening_completed", mode: str = "enforce", effect: str = "deny",
            enabled: bool = True) -> Dict[str, Any]:
    definition: Dict[str, Any] = {"applies_to": {"action": COMMIT}}
    if kind == "consumes":
        definition.update(
            outcome={"dependency": dependency, "id": outcome},
            match={"record": {"kind": "application", "action_arg": "/application_id",
                              "version_arg": "/application_version"}},
            max_age_seconds=600,
            message="Screen the application again.",
        )
    else:
        definition.update(event={"action": COMMIT, "phase": "request"}, n=3)
    return {"tenant_id": tenant, "group_id": system, "id": pid, "kind": kind, "definition": definition,
            "effect": effect, "mode": mode, "version": 1, "enabled": enabled}


class _Seq:
    def __init__(self) -> None:
        self.n = 0

    def __call__(self) -> int:
        self.n += 1
        return self.n


def _decision(pid: str, verdict: str, *, mode: str = "enforce", reason: Optional[str] = None, root: str = "run-1",
              seq: int, relied: Optional[List[int]] = None, at: datetime = NOW - timedelta(hours=1),
              system: str = SYS, tenant: str = "t1", kind: str = "consumes") -> Dict[str, Any]:
    return {"tenant_id": tenant, "root_task_id": root, "seq": seq, "proxy_log_id": f"log-{root}-{seq}",
            "ai_system_id": system, "policy_id": pid, "policy_version": 1, "kind": kind, "verdict": verdict,
            "mode": mode, "reason": reason, "relied_on_seqs": relied or [], "correlation_ref": None,
            "decided_at": at}


def _event(root: str, seq: int, as_of: Any, *, tenant: str = "t1", facts: Any = "default") -> Dict[str, Any]:
    if facts == "default":
        facts = {"outcome_id": "screening_completed.clear", "outcome_conformance": "declared",
                 "basis_conformance": "ok", "dependency_id": DEP, "delegate_system_id": "sys-fraud-screener"}
        if as_of is not None:
            facts["as_of"] = as_of
    return {"tenant_id": tenant, "root_task_id": root, "seq": seq, "proxy_log_id": f"log-{root}-{seq}",
            "decided_at": NOW - timedelta(hours=2), "durability": "async", "ai_system_id": SYS,
            "action": CARD_ACTION, "decision": "allowed", "phase": "response", "provenance": "delegate_reported",
            "occurred_at": NOW - timedelta(hours=2), "inputs": None, "facts": facts, "facts_state": "extracted"}


def _seed(h, *, policies=(), decisions=(), events=()):
    def fn(s):
        conn = s.connection()
        if policies:
            conn.execute(signals.RUN_POLICIES.insert(), list(policies))
        if decisions:
            conn.execute(signals.RUN_POLICY_DECISIONS.insert(), list(decisions))
        if events:
            conn.execute(signals.RUN_EVENT_FACTS.insert(), list(events))

    h.seed(fn)


def _figures(h, system: str = SYS, tenant: str = "t1", since: datetime = SINCE) -> Dict[str, Any]:
    s = h.Factory()
    try:
        return signals.consumption_figures(s, tenant, system, since)
    finally:
        s.close()


def _ms(dt: datetime) -> Dict[str, int]:
    return {"t": int(dt.timestamp() * 1000)}


def _rank(values: List[int], p: int) -> int:
    ordered = sorted(values)
    return ordered[math.ceil(p / 100 * len(ordered)) - 1]


EMPTY_AGE = {"count": 0, "p50": None, "p95": None}


class TestCounts:
    def test_a_system_without_a_consumes_policy_has_no_figures(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("cap", kind="at_most")],
              decisions=[_decision("cap", "deny", reason="limit_reached", seq=1, kind="at_most")])
        assert _figures(h) == {"consumptions": [], "edges": {}}

    def test_a_policy_with_no_decisions_is_listed_with_zeros(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("fresh-screening", mode="audit", effect="approval_required")])
        assert _figures(h)["consumptions"] == [{
            "policy_id": "fresh-screening",
            "action": COMMIT,
            "dependency_id": DEP,
            "outcome_id": "screening_completed",
            "mode": "audit",
            "effect": "approval_required",
            "consumed": 0,
            "refused_by_reason": {},
            "held_by_reason": {},
            "audit_would_refuse_by_reason": {},
            "consumed_age_seconds": EMPTY_AGE,
        }]

    def test_every_verdict_is_counted_where_it_belongs(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        seq = _Seq()
        decisions = (
            [_decision("pol", "pass", seq=seq()) for _ in range(3)]
            + [_decision("pol", "deny", reason="expired", seq=seq()) for _ in range(4)]
            + [_decision("pol", "deny", reason="version_mismatch", seq=seq()) for _ in range(2)]
            + [_decision("pol", "approval_required", reason="no_outcome", seq=seq())]
            + [_decision("pol", "deny", mode="audit", reason="record_mismatch", seq=seq())]
            + [_decision("pol", "approval_required", mode="audit", reason="expired", seq=seq())]
            + [_decision("pol", "pass", mode="audit", seq=seq())]
        )
        _seed(h, policies=[_policy("pol")], decisions=decisions)
        (entry,) = _figures(h)["consumptions"]
        assert entry["consumed"] == 4
        assert entry["refused_by_reason"] == {"expired": 4, "version_mismatch": 2}
        assert entry["held_by_reason"] == {"no_outcome": 1}
        assert entry["audit_would_refuse_by_reason"] == {"expired": 1, "record_mismatch": 1}

    def test_decisions_outside_the_system_the_tenant_the_kind_or_the_period_are_left_out(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _group(h, "sys-other", ai_system=True, stage="active")
        _group(h, "sys-t2", tenant="t2", ai_system=True, stage="active")
        _seed(
            h,
            policies=[_policy("pol"), _policy("pol", system="sys-other"), _policy("pol", system="sys-t2", tenant="t2")],
            decisions=[
                _decision("pol", "deny", reason="expired", seq=1),
                _decision("pol", "deny", reason="expired", seq=2, system="sys-other"),
                _decision("pol", "deny", reason="expired", seq=3, tenant="t2"),
                _decision("pol", "deny", reason="limit_reached", seq=4, kind="at_most"),
                _decision("pol", "deny", reason="expired", seq=5, at=SINCE - timedelta(seconds=1)),
                _decision("pol", "deny", reason="expired", seq=6, at=SINCE),
            ],
        )
        (entry,) = _figures(h)["consumptions"]
        assert entry["refused_by_reason"] == {"expired": 2}

    def test_entries_are_sorted_by_policy_and_carry_each_policys_own_definition(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("z-kyc", dependency=DEP2, outcome="kyc_checked.passed"),
                           _policy("a-screen", mode="audit")])
        entries = _figures(h)["consumptions"]
        assert [e["policy_id"] for e in entries] == ["a-screen", "z-kyc"]
        assert entries[1]["dependency_id"] == DEP2 and entries[1]["outcome_id"] == "kyc_checked.passed"
        assert entries[0]["mode"] == "audit"

    def test_a_disabled_policy_is_still_listed(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("pol", enabled=False)],
              decisions=[_decision("pol", "deny", reason="expired", seq=1)])
        (entry,) = _figures(h)["consumptions"]
        assert entry["refused_by_reason"] == {"expired": 1}

    def test_a_policy_deleted_after_its_decisions_is_still_counted(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, decisions=[_decision("gone", "deny", reason="expired", seq=1),
                            _decision("gone", "pass", seq=2, mode="audit", at=NOW - timedelta(minutes=10))])
        (entry,) = _figures(h)["consumptions"]
        assert entry["policy_id"] == "gone"
        assert (entry["action"], entry["dependency_id"], entry["outcome_id"], entry["effect"]) == (
            None, None, None, None)
        assert entry["mode"] == "audit", "the mode of its latest decision"
        assert entry["refused_by_reason"] == {"expired": 1} and entry["consumed"] == 1


class TestConsumedAge:
    def _passes(self, h, ages: List[int], *, dependency: str = DEP, pid: str = "pol", root_prefix: str = "r"):
        decisions, events = [], []
        for i, age in enumerate(ages):
            root = f"{root_prefix}{i}"
            at = NOW - timedelta(minutes=30)
            events.append(_event(root, 1, _ms(at - timedelta(seconds=age))))
            decisions.append(_decision(pid, "pass", root=root, seq=2, relied=[1], at=at))
        _seed(h, decisions=decisions, events=events)

    def test_no_sample(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("pol")])
        (entry,) = _figures(h)["consumptions"]
        assert entry["consumed_age_seconds"] == EMPTY_AGE

    def test_one_sample(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("pol")])
        self._passes(h, [41])
        (entry,) = _figures(h)["consumptions"]
        assert entry["consumed"] == 1
        assert entry["consumed_age_seconds"] == {"count": 1, "p50": 41, "p95": 41}

    def test_twenty_samples_nearest_rank(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("pol")])
        ages = [7, 212, 41, 3, 90, 41, 600, 15, 22, 1, 0, 75, 300, 41, 18, 9, 120, 64, 5, 33]
        self._passes(h, ages)
        (entry,) = _figures(h)["consumptions"]
        assert entry["consumed_age_seconds"] == {"count": 20, "p50": _rank(ages, 50), "p95": _rank(ages, 95)}
        assert (_rank(ages, 50), _rank(ages, 95)) == (33, 300)

    def test_ages_are_whole_seconds_rounded_down(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("pol")])
        at = NOW - timedelta(minutes=30)
        _seed(h, events=[_event("r", 1, _ms(at - timedelta(seconds=41, milliseconds=999)))],
              decisions=[_decision("pol", "pass", root="r", seq=2, relied=[1], at=at)])
        (entry,) = _figures(h)["consumptions"]
        assert entry["consumed_age_seconds"]["p50"] == 41

    def test_an_as_of_in_rfc3339_text_is_text_not_a_time(self, h):
        """A stored time is `{"t": <ms UTC>}` and nothing else: a string that
        looks like a time is a string (`app/database/models/run_event_fact.py`).
        Postgres refuses it as a delegate's `as_of`; where a table holds it
        anyway, the commit is consumed but not aged."""
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("pol")])
        at = NOW - timedelta(minutes=30)
        as_of = (at - timedelta(seconds=12)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        assert signals.event_time(as_of) is None
        event = _event("r", 1, as_of)
        decision = _decision("pol", "pass", root="r", seq=2, relied=[1], at=at)
        if h.Factory().get_bind().dialect.name == "postgresql":
            with pytest.raises(IntegrityError, match="ck_run_event_facts_delegate"):
                _seed(h, events=[event], decisions=[decision])
            return
        _seed(h, events=[event], decisions=[decision])
        (entry,) = _figures(h)["consumptions"]
        assert entry["consumed"] == 1 and entry["consumed_age_seconds"] == EMPTY_AGE

    @pytest.mark.parametrize(
        "as_of, refused_by",
        [("null-facts", None), ("empty-facts", "ck_run_event_facts_delegate"), ("absent", None),
         (None, "ck_run_event_facts_delegate"), ("not a time", "ck_run_event_facts_delegate"),
         ({"t": "x"}, "ck_run_event_facts_facts"), ({"t": True}, "ck_run_event_facts_facts"),
         (1794996131000, "ck_run_event_facts_delegate"), ("hmac:" + "0" * 64, "ck_run_event_facts_delegate")],
        ids=["null-facts", "empty-facts", "no-as-of", "null", "text", "non-integer-t", "boolean-t", "bare-number",
             "hmac"],
    )
    def test_a_relied_on_event_without_a_readable_as_of_is_consumed_but_not_aged(self, h, as_of, refused_by):
        """Every other fact of the delegate event is well formed, so a
        refusal is the `as_of` member's. Postgres refuses a malformed shape by
        its named CHECK (the refusal is the assertion, never a skip); where a
        table holds one anyway, and for an event it stores, the commit is
        consumed but not aged."""
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("pol")])
        at = NOW - timedelta(minutes=30)
        if as_of == "null-facts":
            event = _event("r", 1, None, facts=None)
        elif as_of == "empty-facts":
            event = _event("r", 1, None, facts={})
        else:
            event = _event("r", 1, None)
            if as_of != "absent":
                event["facts"]["as_of"] = as_of
        decision = _decision("pol", "pass", root="r", seq=2, relied=[1], at=at)
        if refused_by is not None and h.Factory().get_bind().dialect.name == "postgresql":
            with pytest.raises(IntegrityError, match=refused_by):
                _seed(h, events=[event], decisions=[decision])
            return
        _seed(h, events=[event], decisions=[decision])
        (entry,) = _figures(h)["consumptions"]
        assert entry["consumed"] == 1 and entry["consumed_age_seconds"] == EMPTY_AGE

    def test_a_pass_whose_event_is_gone_is_consumed_but_not_aged(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("pol")],
              decisions=[_decision("pol", "pass", root="r", seq=2, relied=[1]),
                         _decision("pol", "pass", root="r2", seq=2, relied=[])])
        (entry,) = _figures(h)["consumptions"]
        assert entry["consumed"] == 2 and entry["consumed_age_seconds"] == EMPTY_AGE

    def test_the_first_relied_on_event_is_the_one_aged(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("pol")])
        at = NOW - timedelta(minutes=30)
        _seed(h, events=[_event("r", 3, _ms(at - timedelta(seconds=10))), _event("r", 5, _ms(at - timedelta(seconds=99)))],
              decisions=[_decision("pol", "pass", root="r", seq=6, relied=[3, 5], at=at)])
        (entry,) = _figures(h)["consumptions"]
        assert entry["consumed_age_seconds"]["p50"] == 10

    def test_an_event_of_another_tenant_or_run_is_never_read(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("pol")])
        at = NOW - timedelta(minutes=30)
        _seed(h, events=[_event("r", 1, _ms(at - timedelta(seconds=5)), tenant="t2"),
                         _event("other-run", 1, _ms(at - timedelta(seconds=5)))],
              decisions=[_decision("pol", "pass", root="r", seq=2, relied=[1], at=at)])
        (entry,) = _figures(h)["consumptions"]
        assert entry["consumed_age_seconds"] == EMPTY_AGE

    def test_refusals_are_not_aged(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("pol")])
        at = NOW - timedelta(minutes=30)
        _seed(h, events=[_event("r", 1, _ms(at - timedelta(seconds=900)))],
              decisions=[_decision("pol", "deny", reason="expired", root="r", seq=2, relied=[1], at=at)])
        (entry,) = _figures(h)["consumptions"]
        assert entry["consumed_age_seconds"] == EMPTY_AGE


class TestEdges:
    def test_ages_per_dependency_across_its_policies(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("aaa", dependency=DEP), _policy("bbb", dependency=DEP), _policy("kkk", dependency=DEP2)])
        at = NOW - timedelta(minutes=30)
        events, decisions = [], []
        for i, (pid, age) in enumerate([("aaa", 10), ("bbb", 30), ("aaa", 20), ("kkk", 5)]):
            events.append(_event(f"r{i}", 1, _ms(at - timedelta(seconds=age))))
            decisions.append(_decision(pid, "pass", root=f"r{i}", seq=2, relied=[1], at=at))
        _seed(h, events=events, decisions=decisions)
        edges = _figures(h)["edges"]
        assert edges == {
            DEP: {"count": 3, "p50": 20, "p95": 30},
            DEP2: {"count": 1, "p50": 5, "p95": 5},
        }

    def test_a_dependency_with_a_policy_and_no_pass_has_an_empty_age(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("aaa", dependency=DEP)])
        assert _figures(h)["edges"] == {DEP: EMPTY_AGE}

    def test_the_composition_edge_carries_the_consumed_age_in_its_outcome_basis(self):
        from app.services.ai_system_composite_compliance import with_consumed_ages

        basis = {"window_hours": 168, "outcomes": 97, "recorded_age_seconds": {"count": 96, "p50": 1, "p95": 4}}
        edges = [
            {"edge_id": DEP, "role": "shared_service", "outcome_basis": dict(basis)},
            {"edge_id": DEP2, "role": "shared_service", "outcome_basis": dict(basis)},
            {"edge_id": "dep-ext", "role": "external", "outcome_basis": None},
            {"edge_id": "dep-quiet", "role": "shared_service"},
        ]
        out = with_consumed_ages(edges, {DEP: {"count": 3, "p50": 20, "p95": 30}})
        assert out[0]["outcome_basis"] == {**basis, "consumed_age_seconds": {"count": 3, "p50": 20, "p95": 30}}
        assert out[1]["outcome_basis"] == {**basis, "consumed_age_seconds": EMPTY_AGE}
        assert out[2]["outcome_basis"] is None, "an external edge has no outcome basis"
        assert "outcome_basis" not in out[3], "no basis object, nothing to add to"
        assert "consumed_age_seconds" not in edges[0]["outcome_basis"], "the input is not changed"


class TestPercentile:
    @pytest.mark.parametrize(
        "values,p,expected",
        [([5], 50, 5), ([5], 95, 5), ([1, 2], 50, 1), ([1, 2], 95, 2), (list(range(1, 101)), 95, 95),
         (list(range(1, 101)), 50, 50), ([3, 1, 2], 50, 2)],
    )
    def test_nearest_rank(self, values, p, expected):
        assert signals.nearest_rank(values, p) == expected

    def test_no_values(self):
        assert signals.age_figures([]) == EMPTY_AGE


class TestReport:
    def _section(self, h, sid=SYS, since=SINCE):
        from app.database.models.resource_group import ResourceGroup
        from app.services.ai_system_assurance import consumptions_section

        s = h.Factory()
        try:
            return consumptions_section(s, s.get(ResourceGroup, sid), since=since)
        finally:
            s.close()

    def test_the_spec_version(self):
        from app import standards

        assert standards.REPORT_SPEC_VERSION == "1.17"

    def test_a_system_without_a_consumes_policy_has_no_section(self, h):
        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, policies=[_policy("cap", kind="at_most")])
        assert self._section(h) == {}

    def test_the_section_and_the_schema(self, h):
        import jsonschema

        from app.standards import REPORT_SPEC, load_schema

        _group(h, SYS, ai_system=True, stage="active")
        at = NOW - timedelta(hours=1)
        _seed(h, policies=[_policy("fresh-screening")],
              events=[_event("r", 1, _ms(at - timedelta(seconds=41)))],
              decisions=[_decision("fresh-screening", "pass", root="r", seq=2, relied=[1], at=at),
                         _decision("fresh-screening", "deny", reason="expired", root="r", seq=3, relied=[1], at=at)])
        section = self._section(h)
        (entry,) = section["consumptions"]
        assert entry["consumed"] == 1 and entry["refused_by_reason"] == {"expired": 1}
        assert entry["consumed_age_seconds"] == {"count": 1, "p50": 41, "p95": 41}
        schema = load_schema(REPORT_SPEC)
        assert "consumptions" not in schema["required"], "the member is optional"
        jsonschema.validate(section["consumptions"], schema["properties"]["consumptions"])

    def test_a_deleted_policys_entry_validates(self, h):
        import jsonschema

        from app.standards import REPORT_SPEC, load_schema

        _group(h, SYS, ai_system=True, stage="active")
        _seed(h, decisions=[_decision("gone", "deny", reason="expired", seq=1)])
        section = self._section(h)
        jsonschema.validate(section["consumptions"], load_schema(REPORT_SPEC)["properties"]["consumptions"])

    def test_the_title_and_the_statement(self):
        from app.services.ai_system_assurance import CONSUMPTIONS_STATEMENT, CONSUMPTIONS_TITLE

        assert CONSUMPTIONS_TITLE == "Commits that relied on a delegate's verdict"
        assert CONSUMPTIONS_STATEMENT == (
            "Brutor checks the record, version, ruleset and age the delegate reported; the system of record "
            "keeps its own version check.")

    def test_the_schema_refuses_a_malformed_section(self):
        import jsonschema

        from app.standards import REPORT_SPEC, load_schema

        schema = load_schema(REPORT_SPEC)["properties"]["consumptions"]
        good = {
            "policy_id": "pol", "action": COMMIT, "dependency_id": DEP, "outcome_id": "screening_completed",
            "mode": "enforce", "effect": "deny", "consumed": 1, "refused_by_reason": {"expired": 1},
            "held_by_reason": {}, "audit_would_refuse_by_reason": {},
            "consumed_age_seconds": {"count": 1, "p50": 41, "p95": 41},
        }
        jsonschema.validate([good], schema)
        for bad in (
            {**good, "consumed": -1},
            {**good, "mode": "shadow"},
            {**good, "refused_by_reason": {"expired": "1"}},
            {**good, "consumed_age_seconds": {"count": 1, "p50": 41}},
            {k: v for k, v in good.items() if k != "held_by_reason"},
        ):
            with pytest.raises(jsonschema.ValidationError):
                jsonschema.validate([bad], schema)
        assert json.loads(json.dumps(good)) == good
