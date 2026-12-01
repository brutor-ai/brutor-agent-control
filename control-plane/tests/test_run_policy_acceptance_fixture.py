# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The rules the Control Plane saves are the rules the gateway compiles
(OWNER-QUEUE 44), held to the core's
`tests/fixtures/run_policy_acceptance_cases.json` (a shared fixture copied
byte for byte, never edited here: every case is a valid or invalid rule with
the outcome a reference reading of the run-policy rules decides for it; the
core reads the same file in `tests/run_policy_acceptance_fixture.rs`).

Every case is decided exactly: accepted with its mode, or refused with the
status, code and sorted problems. A rule condition is taken by every kind but
`confines` (`consumes` included), an event condition by every authored
matcher, and `enabled` is never a member of a rule.

A missing fixture fails; it never skips.
"""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any, Dict

import pytest

from tests.core_repo import core_repo_path


@lru_cache(maxsize=1)
def fixture() -> Dict[str, Any]:
    path = core_repo_path() / "tests" / "fixtures" / "run_policy_acceptance_cases.json"
    if not path.exists():
        pytest.fail(f"{path} is not in the core: the run policy acceptance fixture is required")
    data = json.loads(path.read_text())
    assert data["schema"] == "brutor/run-policy-acceptance-cases/1"
    return data


def _cases():
    try:
        cases = fixture()["cases"]
    except BaseException:  # noqa: BLE001 - the fixture is missing: one case runs and fails saying why
        fixture.cache_clear()
        return [pytest.param(None, id="acceptance-fixture-missing")]
    return [pytest.param(c, id=c["name"]) for c in cases]


def _context():
    from app.services.run_policies import ValidationContext

    ctx = fixture()["context"]
    return ValidationContext(
        extractors=ctx["extractors"],
        policy_count=ctx["policy_count"],
        provenances=("gateway_observed", "delegate_reported", *ctx["provenances"]),
        path_id=ctx["path_id"],
        dependencies=ctx["dependencies"],
        catalogues=ctx["catalogues"],
        schemas=ctx["schemas"],
        sensitive_inputs=ctx["sensitive_inputs"],
    )


@pytest.mark.parametrize("case", _cases())
def test_control_accepts_exactly_what_the_gateway_compiles(case):
    if case is None:
        fixture()
    from app.services.run_policies import RunPolicyRefusal, validate_rule_with_warnings

    expect = case["expect"]
    if expect["ok"]:
        stored, _warnings = validate_rule_with_warnings(case["rule"], _context())
        assert stored["mode"] == expect["mode"]
        return
    with pytest.raises(RunPolicyRefusal) as refused:
        validate_rule_with_warnings(case["rule"], _context())
    got = refused.value
    assert (got.status, got.code, got.problems) == (expect["status"], expect["code"], expect["problems"])


def test_every_condition_site_is_one_the_compile_is_sent():
    """Each condition the fixture accepts is one the save compiles in the core
    (`run_policy_conditions.sites`): none is saved without its compile."""
    from app.services.run_policy_conditions import sites

    c = fixture()["constants"]
    seen = set()
    for case in fixture()["cases"]:
        if not case["expect"]["ok"]:
            continue
        rule = case["rule"]
        paths = {s.path for s in sites(rule)}
        if "condition" in rule:
            assert "/condition" in paths, case["name"]
            seen.add(rule["kind"])
        for matcher in c["event_condition_matchers"].get(rule["kind"], ()):
            node = rule
            for token in matcher.strip("/").split("/"):
                node = node[int(token)] if isinstance(node, list) else node[token]
            if "condition" in node:
                assert f"{matcher}/condition" in paths, (case["name"], matcher)
                seen.add(f"{rule['kind']}{matcher}")
    want = set(c["rule_condition_kinds"]) | {
        f"{kind}{m}" for kind, ms in c["event_condition_matchers"].items() for m in ms}
    assert seen == want


def test_the_condition_limit_is_the_fixtures():
    from app.services import run_policy_conditions as conditions

    assert conditions.MAX_EXPRESSION_BYTES == fixture()["constants"]["max_condition_bytes"]
