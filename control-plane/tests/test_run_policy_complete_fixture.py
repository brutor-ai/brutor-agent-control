# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Control Plane against the complete run-policy fixture.

The core and the Control Plane read one fixture
(`tests/fixtures/run_policy_complete_cases.json` in the core, through
`tests/core_repo.py`). Here every section the Control Plane implements runs
through the production code:

* `validation_cases`: a rule of any of the seven kinds is accepted (with its
  mode and warnings) or refused with the exact status, code and sorted
  problems; the context carries the dependencies, the delegates' catalogues,
  the tools' input schemas and the inputs other policies keep sensitive;
* `closure_cases`: one normal form for every kind, idempotent, and the hash
  of an entry;
* `widening_cases_complete`: what each change widens, narrows or merely
  changes, on the operator's spelling and through a stored closure;
* `envelope_cases` (`validate`): the per-run call-count maps;
* `constants`: the limits the Control Plane enforces are the fixture's.

A missing fixture fails; it never skips.
"""

from __future__ import annotations

import hashlib
import json
from decimal import Decimal
from functools import lru_cache
from typing import Any, Dict

import pytest

from tests.core_repo import core_repo_path


@lru_cache(maxsize=1)
def fixture() -> Dict[str, Any]:
    path = core_repo_path() / "tests" / "fixtures" / "run_policy_complete_cases.json"
    if not path.exists():
        pytest.fail(f"{path} is not in the core: the complete run policy fixture is required")
    data = json.loads(path.read_text())
    assert data["schema"] == "brutor/run-policy-complete-cases/1"
    return data


def _cases(section: str):
    try:
        cases = fixture()[section]
    except BaseException:  # noqa: BLE001 - the fixture is missing: one case runs and fails saying why
        fixture.cache_clear()
        return [pytest.param(None, id=f"{section}-fixture-missing")]
    return [pytest.param(c, id=c["name"]) for c in cases]


def _require(case):
    if case is None:
        fixture()
    return case


class TestConstants:
    def test_the_vocabulary_is_the_fixtures(self):
        from app.constants import run_policies as vocab

        c = fixture()["constants"]
        assert list(vocab.RUN_POLICY_KINDS) == c["kinds"]
        assert not hasattr(vocab, "RUN_POLICY_KINDS_AVAILABLE"), "every kind is judged: there is no later kind"

    def test_the_limits_are_the_fixtures(self):
        from app.services import run_policies as rp
        from app.services import run_policy_core_client as client

        c = fixture()["constants"]
        assert Decimal(c["max_bound"]) == rp.MAX_BOUND
        assert rp.MICRO_SCALE == c["micro_scale"]
        assert list(rp.MAX_AGE_RANGE) == c["max_age_seconds_range"]
        assert list(rp.RULESET_PATTERNS) == c["ruleset_patterns"]
        assert rp.RECORD_KIND_PATTERN.pattern == c["record_kind_pattern"].strip("^$")
        assert rp.RECORD_ID_PATTERN.pattern == c["record_id_pattern"].strip("^$")
        assert rp.AMOUNT_PATTERN.pattern == c["amount_pattern"].strip("^$")
        assert client.BACKTEST_MIN_WINDOW_DAYS == c["backtest_window_days"][0]
        assert client.BACKTEST_MAX_WINDOW_DAYS == c["backtest_window_days"][1]
        assert client.BACKTEST_SUMMARY_SAMPLES == c["backtest_samples"]
        assert (client.PROPOSE_MIN_WINDOW_DAYS, client.PROPOSE_MAX_WINDOW_DAYS) == tuple(c["propose_window_days"])
        assert client.PROPOSE_DEFAULT_WINDOW_DAYS == c["propose_default_window_days"]
        assert client.PROPOSE_MIN_RUNS == c["propose_min_runs"]
        assert client.PROPOSE_MAX_DRAFTS == c["propose_top"]
        job = c["backtest_job"]
        assert client.SAMPLES_PAGE_MAX == job["samples_page_max"]
        assert client.SAMPLES_PAGE_DEFAULT == job["samples_page_default"]
        assert client.JOB_NOT_FOUND == job["codes"]["not_found"]
        assert client.JOB_NOT_FINISHED == job["codes"]["not_finished"]
        assert client.BACKTEST_UNAVAILABLE == job["codes"]["unavailable"]

    def test_the_envelope_maps_are_the_fixtures(self):
        from app.services import ai_system_envelope as env

        c = fixture()["constants"]
        assert env.ENVELOPE_MAP_MAX == c["envelope_map_max"]
        assert list(env.ENVELOPE_VALUE_RANGE) == c["envelope_value_range"]
        assert env.ENVELOPE_ACTION_MAX_BYTES == c["envelope_action_max_bytes"]
        assert list(env.ENVELOPE_SURFACES) == c["envelope_surfaces"]

    def test_the_problem_names_are_stated(self):
        from app.services.run_policies import PROBLEMS, PROBLEM_NAMES

        c = fixture()["constants"]
        assert list(PROBLEM_NAMES) == c["named_problems"]
        for key, text in c["problems"].items():
            assert PROBLEMS[key] == text, key


@pytest.mark.parametrize("case", _cases("validation_cases"))
def test_validation(case):
    _require(case)
    from app.services.run_policies import RunPolicyRefusal, ValidationContext, validate_rule_with_warnings

    ctx = case["context"]
    context = ValidationContext(
        extractors=ctx["extractors"],
        policy_count=ctx["policy_count"],
        provenances=("gateway_observed", "delegate_reported", *ctx["provenances"]),
        path_id=ctx["path_id"],
        dependencies=ctx["dependencies"],
        catalogues=ctx["catalogues"],
        schemas=ctx["schemas"],
        sensitive_inputs=ctx["sensitive_inputs"],
    )
    expect = case["expect"]
    if expect["ok"]:
        stored, warnings = validate_rule_with_warnings(case["rule"], context)
        assert stored["mode"] == expect["mode"]
        assert warnings == expect.get("warnings", [])
        return
    with pytest.raises(RunPolicyRefusal) as refused:
        validate_rule_with_warnings(case["rule"], context)
    got = refused.value
    assert (got.status, got.code, got.problems) == (expect["status"], expect["code"], expect["problems"])


class TestKindsAreNotLater:
    @pytest.mark.parametrize("kind", ["sum_at_most", "exclusive", "once_per", "consumes"])
    def test_no_kind_is_refused_as_unavailable(self, kind):
        from app.services import run_policies as rp

        assert not hasattr(rp, "CODE_KIND_UNAVAILABLE")
        assert "kind_unavailable" not in rp.PROBLEMS
        from app.services.run_policies import RunPolicyRefusal, ValidationContext, validate_rule

        with pytest.raises(RunPolicyRefusal) as refused:
            validate_rule({"kind": kind}, ValidationContext())
        assert refused.value.code == "run_policy_invalid"
        assert all(p["path"] != "/kind" for p in refused.value.problems)


def _entry_of(rule):
    from app.services.ai_system_closure import run_policy_entry

    return run_policy_entry(rule)


def _jcs(value) -> str:
    from app.services.run_policy_grammar import jcs

    return jcs(value)


@pytest.mark.parametrize("case", _cases("closure_cases"))
def test_closure_normal_form(case):
    _require(case)
    if isinstance(case["rule"], list):
        entries = [_entry_of(r) for r in case["rule"]]
        hashes = {hashlib.sha256(_jcs(e).encode()).hexdigest() for e in entries}
        assert case["expect"]["equal"] is True
        assert len(hashes) == 1 and all(e == entries[0] for e in entries)
        return
    entry = _entry_of(case["rule"])
    assert entry == case["expect"]["entry"]
    assert _jcs(entry) == case["expect"]["hash_input"]
    assert hashlib.sha256(_jcs(entry).encode()).hexdigest() == case["expect"]["sha256"]


@pytest.mark.parametrize("case", _cases("closure_cases"))
def test_closure_normal_form_is_idempotent(case):
    _require(case)
    from app.services.ai_system_closure import run_policy_entry
    from app.services.run_policy_widening import rule_of_entry

    rules = case["rule"] if isinstance(case["rule"], list) else [case["rule"]]
    for rule in rules:
        entry = run_policy_entry(rule)
        assert run_policy_entry(rule_of_entry(entry)) == entry


class TestOneNormalFormForEverySevenKinds:
    """P9's kinds are in the one normal form too: a `correlate` is a list, a
    `where` a list with its `in` values sorted, the default provenance and
    the mode are written out, `within` is in its largest units."""

    def test_requires_forbids_after_and_at_most(self):
        requires = _entry_of({
            "id": "wire-needs-kyc", "kind": "requires", "applies_to": {"action": "mcp:bank/wire_out"},
            "event": {"action": "mcp:kyc/verify", "phase": "response",
                      "where": {"fact": "level", "in": ["b", "a"]}},
            "correlate": {"event_fact": "case_id", "action_arg": "/case_id"},
            "within": "PT90M", "effect": "deny",
            "invalidated_by": {"action": "mcp:kyc/revoke", "phase": "response",
                               "correlate": {"event_fact": "case_id", "action_arg": "/case_id"}},
        })
        assert requires["mode"] == "audit" and requires["enabled"] is True
        d = requires["definition"]
        assert d["event"] == {"action": "mcp:kyc/verify", "phase": "response", "provenance": ["gateway_observed"],
                              "where": [{"fact": "level", "in": ["a", "b"]}]}
        assert d["correlate"] == [{"action_arg": "/case_id", "event_fact": "case_id"}]
        assert d["within"] == "PT1H30M"
        assert d["invalidated_by"]["correlate"] == [{"action_arg": "/case_id", "event_fact": "case_id"}]
        assert d["invalidated_by"]["provenance"] == ["gateway_observed"]
        at_most = _entry_of({
            "id": "three-reports", "kind": "at_most", "applies_to": {"action": "mcp:bureau/get_report"},
            "event": {"action": "mcp:bureau/get_report", "phase": "request"}, "n": 3, "effect": "deny",
        })
        assert at_most["definition"]["n"] == 3
        forbids = _entry_of({
            "id": "no-export", "kind": "forbids_after", "applies_to": {"action": "mcp:crm/export"},
            "event": {"action": "mcp:bureau/get_report", "phase": "response", "provenance": ["delegate_reported",
                      "gateway_observed"]}, "effect": "approval_required",
        })
        assert forbids["definition"]["event"]["provenance"] == ["delegate_reported", "gateway_observed"]

    def test_two_spellings_of_a_p9_rule_hash_alike(self):
        a = {"id": "three-reports", "kind": "at_most", "applies_to": {"action": "mcp:b/r"},
             "event": {"action": "mcp:b/r", "phase": "request"}, "n": 3, "effect": "deny",
             "correlate": {"event_input": "/a", "action_arg": "/a"}, "within": "PT60M"}
        b = {**a, "correlate": [{"action_arg": "/a", "event_input": "/a"}], "within": "PT1H", "mode": "audit",
             "event": {"action": "mcp:b/r", "phase": "request", "provenance": ["gateway_observed"]}}
        assert _entry_of(a) == _entry_of(b)


def _closure_of(side):
    """A closure carrying a fixture side's terms, rules in their normal form."""
    closure = {
        "run_policies": [_entry_of(r) for r in side.get("run_policies") or []],
        "fact_extractors": [], "composition": {"mcp_servers": [], "skills": []}, "trusted_agent_cards": [],
    }
    if side.get("envelope"):
        closure["operating_envelope"] = side["envelope"]
    return closure


@pytest.mark.parametrize("case", _cases("widening_cases_complete"))
def test_widening(case):
    _require(case)
    from app.services.run_policy_widening import diff_run_policy_terms

    assert diff_run_policy_terms(case["before"], case["after"]) == case["expect"]


@pytest.mark.parametrize("case", _cases("widening_cases_complete"))
def test_widening_through_a_stored_closure(case):
    """A rule stored in its normal form diffs as the rule the operator wrote."""
    _require(case)
    from app.services.run_policy_widening import diff_run_policy_terms, terms_of_closure

    sides = []
    for side in (case["before"], case["after"]):
        terms = terms_of_closure(_closure_of(side))
        terms["envelope"] = side.get("envelope") or {}
        sides.append(terms)
    assert diff_run_policy_terms(*sides) == case["expect"]


@pytest.mark.parametrize("case", _cases("envelope_cases"))
def test_envelope_map_validation(case):
    _require(case)
    if case["kind"] != "validate":
        pytest.skip("a verdict case: the core decides it (the same fixture runs there)")
    from app.services import ai_system_envelope as env

    assert env.validate_map_term(case["term"], case["value"]) == case["expect"]["problem_paths"]
    if case["expect"]["valid"]:
        stored = env.validate_envelope({case["term"]: case["value"]})
        assert stored == ({case["term"]: case["value"]} if case["value"] else None)
    else:
        with pytest.raises(env.EnvelopeValidationError):
            env.validate_envelope({case["term"]: case["value"]})
