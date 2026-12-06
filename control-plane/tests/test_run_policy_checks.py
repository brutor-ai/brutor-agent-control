# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The save-time run-policy checks against their shared fixture.

`tests/fixtures/run_policy_check_cases.json` states, per case, the closure
(servers, skills, cards, dependencies, models, agents and their grants, the
effective identity policy per stage, the session-path providers' answers),
the extractors, the registered provenances, the system's other rules, the
rule being checked, the stage, and the core's condition compile (a stub:
these checks call no core). Every case runs through `run_policy_checks.evaluate`
and must give exactly the checks, problems and save outcome it states;
every gate case through `run_policy_checks.gate`; every glob row through the
run-policy glob. The constants the checks rely on are the fixture's, and the
system-server tools are the core's.

A missing fixture fails; it never skips.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List

import pytest

from app.services import run_policy_checks as checks
from app.services.run_policy_grammar import glob_match
from tests.core_repo import core_source

FIXTURE = Path(__file__).parent / "fixtures" / "run_policy_check_cases.json"


@lru_cache(maxsize=1)
def fixture() -> Dict[str, Any]:
    if not FIXTURE.exists():
        pytest.fail(f"{FIXTURE} is missing: the run-policy check fixture is required")
    data = json.loads(FIXTURE.read_text())
    assert data["schema"] == "brutor/run-policy-check-cases/1"
    return data


def _closure(name: str) -> Dict[str, Any]:
    return next(c for c in fixture()["closures"] if c["name"] == name)


def _world(case: Dict[str, Any]) -> checks.World:
    return checks.World(
        closure=_closure(case["closure"]),
        extractors=case["extractors"],
        provenances=case["provenances"],
        now=checks.parse_ts(fixture()["constants"]["clock"]),
    )


def _comparable(found: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    keys = ("code", "severity", "reason", "related_policy_ids")
    return sorted(({k: c[k] for k in keys} for c in found), key=json.dumps)


def _ids(section: str):
    return [c["name"] for c in fixture()[section]]


@pytest.mark.parametrize("name", _ids("check_cases"))
def test_check_case(name: str) -> None:
    case = next(c for c in fixture()["check_cases"] if c["name"] == name)
    problems, found, save = checks.evaluate(
        _world(case), case["policies"] + [case["draft"]], case["draft"], case["stage"], case["compiled"])
    assert _comparable(found) == _comparable(case["expect"]["checks"])
    assert [{"field": p["field"], "code": p["code"]} for p in problems] == case["expect"]["problems"]
    if case["on"] == "save":
        assert save == case["expect"]["save"]
    for c in found:
        assert c["docs_url"].startswith(checks.DOCS_URL)
        assert isinstance(c["message"], str) and c["message"].strip()
        assert isinstance(c["field"], str)
        assert c["severity"] == checks.SEVERITY.get(c["code"], checks.WARNING)


@pytest.mark.parametrize("name", _ids("gate_cases"))
def test_gate_case(name: str) -> None:
    case = next(c for c in fixture()["gate_cases"] if c["name"] == name)
    result = checks.gate(_world(case), case["policies"], case["compiled"])
    assert result["satisfied"] == case["expect"]["satisfied"]
    assert result["offending_count"] == case["expect"]["offending_count"]
    assert [{k: o[k] for k in ("policy_id", "code", "reason")} for o in result["offending_policies"]] == \
        case["expect"]["offending_policies"]


@pytest.mark.parametrize("row", fixture()["glob_parity"], ids=lambda r: f"{r['pattern']}|{r['text']}")
def test_glob_parity(row: Dict[str, Any]) -> None:
    assert glob_match(row["pattern"], row["text"]) is row["expect"]


def test_constants_are_the_fixtures() -> None:
    c = fixture()["constants"]
    assert c["docs_url"] == checks.DOCS_URL
    assert c["gate_stage"] == checks.GATE_STAGE
    assert c["gate_offending_max"] == checks.GATE_OFFENDING_MAX
    assert c["envelope_per_action_policy_id"] == checks.ENVELOPE_PER_ACTION_ID
    assert list(c["system_tools"]) == list(checks.SYSTEM_TOOLS)
    assert list(c["delegate_facts"]) == list(checks.DELEGATE_FACTS)
    for code, severity in c["severity"].items():
        assert checks.SEVERITY[code] == severity
    for code, reasons in c["reasons"].items():
        assert list(checks.REASONS[code]) == reasons


def test_every_code_and_reason_occurs_in_the_fixture() -> None:
    seen = {(x["code"], x["reason"]) for case in fixture()["check_cases"] for x in case["expect"]["checks"]}
    for code, reasons in fixture()["constants"]["reasons"].items():
        for reason in reasons:
            assert (code, reason) in seen, (code, reason)


def test_system_tools_are_the_cores() -> None:
    """The system server's static tools, read from the core's constants."""
    text = core_source("constants.rs").read_text()
    found = set(re.findall(r'pub const TOOL_[A-Z_]+: &str = "((?:search|skills)__[a-z_]+)";', text))
    assert found == set(checks.SYSTEM_TOOLS)


# -- what the fixture does not state -------------------------------------------


def _loans(**over: Any) -> checks.World:
    closure = json.loads(json.dumps(_closure("loans")))
    closure.update(over)
    return checks.World(closure=closure, now=checks.parse_ts(fixture()["constants"]["clock"]))


def _rule(rid: str, kind: str, definition: Dict[str, Any], *, mode: str = "enforce", effect: str = "deny",
          enabled: bool = True) -> Dict[str, Any]:
    return {"id": rid, "kind": kind, "effect": effect, "mode": mode, "enabled": enabled, "definition": definition}


BUREAU = "mcp:brutor-demo-credit-bureau/"


def test_a_matching_deny_grant_wins_over_an_allow() -> None:
    """The gateway decides by the strictest matching grant."""
    agent = {"id": "a", "default_deny": False, "grants": [
        {"action_type": "mcp_tool", "target": "mcp-brutor-demo-credit-bureau/bureau_*", "effect": "allow", "enabled": True, "expires_at": None},
        {"action_type": "mcp_tool", "target": "mcp-brutor-demo-credit-bureau/bureau_get_report", "effect": "deny", "enabled": True,
         "expires_at": None}]}
    world = _loans(agents=[agent])
    assert world.granted(BUREAU + "bureau_get_report") == set()
    assert world.granted(BUREAU + "bureau_verify_identity") == {"a"}


def test_a_glob_over_a_server_without_a_snapshot_is_bound_and_its_grants_unknown() -> None:
    world = _loans()
    assert world.pattern_bound("mcp:payments/*")
    assert world.granted("mcp:payments/*") is None
    assert world.pattern_bound("mcp:pay*")
    assert not world.pattern_bound("mcp:ghost/*")


def test_no_common_caller_is_not_claimed_over_unknown_grants() -> None:
    """A prerequisite on a model-emitted function has no grant to read: it is
    never certainly unreachable by callers."""
    world = _loans(agents=[{"id": "a", "default_deny": True, "grants": []}])
    rule = _rule("r", "requires", {"applies_to": {"action": BUREAU + "bureau_get_report"},
                                   "event": {"action": "model:summarise", "phase": "request"}})
    _, found, save = checks.evaluate(world, [rule], rule, "active")
    assert "no_common_caller" not in {c["reason"] for c in found}


def test_an_error_prerequisite_against_a_request_forbid_is_certain() -> None:
    """A request matcher also matches a call's final error, so every event
    that satisfies the requires is one the forbids_after forbids."""
    a = _rule("a", "requires", {"applies_to": {"action": BUREAU + "bureau_get_report"},
                                "event": {"action": BUREAU + "bureau_verify_identity", "phase": "error"}})
    c = _rule("c", "forbids_after", {"applies_to": {"action": BUREAU + "bureau_get_report"},
                                     "event": {"action": BUREAU + "bureau_verify_identity", "phase": "request"}})
    assert checks.contradiction_between(a, c) == ("certain", "forbids_requires")


def test_the_smaller_of_two_caps_carries_no_shadow_check() -> None:
    base = {"applies_to": {"action": BUREAU + "bureau_get_report"},
            "event": {"action": BUREAU + "bureau_get_report", "phase": "request"}}
    small = _rule("small", "at_most", {**base, "n": 2})
    large = _rule("large", "at_most", {**base, "n": 5})
    world = _loans()
    _, on_small, _ = checks.evaluate(world, [small, large], small, "development")
    _, on_large, _ = checks.evaluate(world, [small, large], large, "development")
    assert "shadowed_cap" not in {c["code"] for c in on_small}
    assert [c["related_policy_ids"] for c in on_large if c["code"] == "shadowed_cap"] == [["small"]]


def test_a_cap_below_the_envelope_says_the_envelope_never_binds() -> None:
    rule = _rule("r", "at_most", {"applies_to": {"action": "mcp:payments/transfer_funds"},
                                  "event": {"action": "mcp:payments/transfer_funds", "phase": "request"}, "n": 2})
    _, found, _ = checks.evaluate(_loans(), [rule], rule, "development")
    shadow = [c for c in found if c["code"] == "shadowed_cap"]
    assert len(shadow) == 1 and "envelope's cap for it never binds" in shadow[0]["message"]


def test_a_disabled_rule_names_no_input() -> None:
    """The gateway records the inputs enabled rules name."""
    named = {"applies_to": {"action": BUREAU + "bureau_get_report"},
             "event": {"action": BUREAU + "bureau_verify_identity", "phase": "request"},
             "correlate": {"event_input": "/applicant_id", "action_arg": "/applicant_id"}}
    other = _rule("other", "requires", named, enabled=False)
    draft = _rule("draft", "forbids_after", {**named}, mode="audit")
    _, found, _ = checks.evaluate(_loans(), [other, draft], draft, "development")
    assert "reads_unrecorded_history" in {c["code"] for c in found}
    other["enabled"] = True
    _, found, _ = checks.evaluate(_loans(), [other, draft], draft, "development")
    assert "reads_unrecorded_history" not in {c["code"] for c in found}


def test_an_unavailable_compile_offends_the_gate() -> None:
    rule = _rule("r", "requires", {"applies_to": {"action": BUREAU + "bureau_get_report"},
                                   "event": {"action": BUREAU + "bureau_get_report", "phase": "response"},
                                   "condition": "action.args.x > 1"})
    result = checks.gate(_loans(), [rule], {"r": {"/condition": {"unavailable": True}}})
    assert not result["satisfied"]
    assert result["offending_policies"][0]["code"] == "condition_evaluator_unavailable"


def test_glob_can_extend() -> None:
    assert checks.glob_can_extend("mcp:pay*", "mcp:payments/")
    assert checks.glob_can_extend("mcp:payments/?ransfer", "mcp:payments/")
    assert not checks.glob_can_extend("mcp:pay?ents/x", "mcp:pay/")
    assert not checks.glob_can_extend("mcp:crm/*", "mcp:payments/")
    assert checks.glob_can_extend("*", "")


# An a2a_call grant names the agent card by its id, a skill_exec grant the skill
# by its id (the gateway decides on `card.id` / the skill's id); a rule names
# both by name. The checks resolve one to the other.
CONSUMES = _rule("recommend-on-fresh-screening", "consumes", {
    "applies_to": {"action": "mcp:brutor-demo-applications/applications_set_recommendation"},
    "outcome": {"dependency": "dep-screener", "id": "screening_completed"},
    "match": {"record": {"kind": "application", "action_arg": "/application_id",
                         "version_arg": "/application_version"}},
    "max_age_seconds": 600, "message": "Rule recommend-on-fresh-screening."})


def _grant(action_type: str, target: str, effect: str = "allow") -> Dict[str, Any]:
    return {"action_type": action_type, "target": target, "effect": effect, "enabled": True, "expires_at": None}


def _committer(*grants: Dict[str, Any]) -> Dict[str, Any]:
    return {"id": "agent-screening", "default_deny": True,
            "grants": [_grant("mcp_tool", "mcp-brutor-demo-applications/applications_set_recommendation"), *grants]}


def test_an_a2a_grant_reaches_the_card_it_names_by_id() -> None:
    """The Demo System's screening agent: granted the fraud screener's card by id and
    the recommendation tool. It can both delegate and commit, so the consuming rule
    can pass and saves in enforce."""
    world = _loans(agents=[_committer(_grant("a2a_call", "card-fraud-screener"))])
    assert world.granted("a2a:fraud-screener") == {"agent-screening"}
    problems, found, save = checks.evaluate(world, [CONSUMES], CONSUMES, "active")
    assert "no_common_caller" not in {c["reason"] for c in found}, found
    assert (problems, save) == ([], checks.SAVE_SAVED)


def test_an_a2a_grant_on_another_card_or_on_the_name_reaches_nothing() -> None:
    for target in ("card-kyc-agent", "fraud-screener"):
        world = _loans(agents=[_committer(_grant("a2a_call", target))])
        assert world.granted("a2a:fraud-screener") == set(), target
        _, found, save = checks.evaluate(world, [CONSUMES], CONSUMES, "active")
        assert "no_common_caller" in {c["reason"] for c in found}, target
        assert save == checks.SAVE_CHECK_FAILED


def test_a_skill_grant_reaches_the_skill_it_names_by_id_or_by_its_exact_name() -> None:
    world = _loans(agents=[_committer(_grant("skill_exec", "skill-credit-score"))])
    assert world.granted("skill:credit-score") == {"agent-screening"}
    assert world.granted("skill:legacy-score") == set()
    # The name covers every version of the skill, as the gateway decides it.
    world = _loans(agents=[_committer(_grant("skill_exec", "credit-score"))])
    assert world.granted("skill:credit-score") == {"agent-screening"}
    assert world.granted("skill:legacy-score") == set()
    # A pattern is matched against the version's id only, never the name.
    world = _loans(agents=[_committer(_grant("skill_exec", "credit-*"))])
    assert world.granted("skill:credit-score") == set()


def test_a_card_is_reachable_through_an_a2a_grant_on_its_id() -> None:
    """kyc-agent has no declared dependency: only a grant on its id reaches it."""
    assert _loans(a2a_call_targets=["card-kyc-*"]).bound("a2a:kyc-agent")
    assert not _loans(a2a_call_targets=["kyc-*"]).bound("a2a:kyc-agent")
    assert not _loans(a2a_call_targets=[]).bound("a2a:kyc-agent")
