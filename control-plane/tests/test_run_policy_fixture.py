# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Control Plane against the shared run-policy fixture.

The core and the Control Plane read one fixture (`tests/fixtures/run_policy_cases.json`
in the core, through `tests/core_repo.py`). Here every case of the sections
the Control Plane implements runs through the production code:

* `validation_cases`: a rule is accepted (with its mode) or refused with the
  exact status, code and sorted problems;
* `extractor_validation_cases`: the same for fact extractors;
* `extraction_cases`: the test panel's extraction mirror yields the facts the
  core records, keyed hashes included (with the fixture's key);
* `named_cases`: the patterns a policy set names, which rows are inserted and
  deleted, and which actions are then written durably;
* `constants`: the limits the Control Plane enforces are the fixture's.

A missing fixture fails; it never skips.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from functools import lru_cache
from typing import Any, Dict

import pytest

from tests.core_repo import core_repo_path


@lru_cache(maxsize=1)
def fixture() -> Dict[str, Any]:
    path = core_repo_path() / "tests" / "fixtures" / "run_policy_cases.json"
    if not path.exists():
        pytest.fail(f"{path} is not in the core: the run policy fixture is required")
    data = json.loads(path.read_text())
    assert data["schema"] == "brutor/run-policy-cases/1"
    return data


def _cases(section: str):
    try:
        cases = fixture()[section]
    except BaseException:  # noqa: BLE001 - the fixture is missing: one case runs and fails saying why
        fixture.cache_clear()
        return [pytest.param(None, id=f"{section}-fixture-missing")]
    if section == "validation_cases":
        # The complete fixture supersedes the cases about a kind that was not
        # judged yet and the text listing the kinds (`run_policy_complete_cases.json`).
        cases = [c for c in cases if not c["name"].startswith("later_kind_") and c["name"] != "unknown_kind"]
    return [pytest.param(c, id=c["name"]) for c in cases]


def _facts_key() -> bytes:
    """The fixture tenant's facts key, derived as the core derives it."""
    constants = fixture()["constants"]
    mac = hmac.new(constants["master_key"].encode(), digestmod=hashlib.sha256)
    mac.update(constants["facts_key_domain"].encode() + b"\x00")
    mac.update(constants["tenant"].encode())
    return mac.digest()


class TestConstants:
    def test_the_limits_are_the_fixtures(self):
        from app.services import run_fact_extraction as ex
        from app.services import run_fact_extractors as fx
        from app.services import run_policies as rp
        from app.services import run_policy_grammar as g

        c = fixture()["constants"]
        assert rp.POLICIES_PER_SYSTEM == c["policies_per_system"]
        assert list(rp.WHERE_COUNT) == c["where_count"]
        assert list(rp.IN_COUNT) == c["in_count"]
        assert rp.PAIRS_MAX == c["pairs_max"]
        assert list(rp.N_RANGE) == c["n_range"]
        assert list(rp.MESSAGE_LEN) == c["message_len"]
        assert [1, g.WITHIN_MAX_SECS] == c["within_range_secs"]
        assert g.GLOB_MAX == c["glob_max"] and g.ACTION_MAX == c["action_max"]
        assert g.POINTER_MAX_CHARS == c["pointer_max_chars"] and g.POINTER_MAX_TOKENS == c["pointer_max_tokens"]
        assert list(g.FACT_TYPES) == c["fact_types"]
        assert g.FACT_NAME_PATTERN.pattern == c["fact_name_pattern"].strip("^$")
        assert list(g.ACTION_PREFIXES) == c["action_prefixes"]
        assert list(g.FACT_SOURCE_PREFIXES) == c["fact_source_prefixes"]
        assert list(fx.FACTS_PER_EXTRACTOR) == c["facts_per_extractor"]
        assert fx.EXTRACTORS_PER_SYSTEM == c["extractors_per_system"]
        assert ex.FACT_VALUE_MAX_BYTES == c["fact_value_max_bytes"]
        assert ex.TEXT_JSON_MAX_BYTES == c["text_json_max_bytes"]
        assert ex.HMAC_PREFIX == c["hmac_prefix"].encode()
        assert rp.APPLIES_WITHIN_SECONDS == c["set_cache_secs"]
        assert _facts_key().hex() == c["facts_key_hex"]


def _require(case):
    if case is None:
        fixture()
    return case


@pytest.mark.parametrize("case", _cases("validation_cases"))
def test_validation(case):
    _require(case)
    from app.services.run_policies import RunPolicyRefusal, ValidationContext, validate_rule

    ctx = case["context"]
    context = ValidationContext(
        extractors=ctx["extractors"],
        policy_count=ctx["policy_count"],
        provenances=("gateway_observed", "delegate_reported", *ctx["provenances"]),
        path_id=ctx["path_id"],
    )
    expect = case["expect"]
    if expect["ok"]:
        stored = validate_rule(case["rule"], context)
        assert stored["mode"] == expect["mode"]
        return
    with pytest.raises(RunPolicyRefusal) as refused:
        validate_rule(case["rule"], context)
    got = refused.value
    assert (got.status, got.code, got.problems) == (expect["status"], expect["code"], expect["problems"])


@pytest.mark.parametrize("case", _cases("extractor_validation_cases"))
def test_extractor_validation(case):
    _require(case)
    from app.services.run_fact_extractors import validate_extractor
    from app.services.run_policies import RunPolicyRefusal

    expect = case["expect"]
    others = case["context"]["extractors"]
    # The sources an extension registers (`host:` where the runtime hooks
    # receive host reports); none in the Community Edition.
    registered = case["context"].get("registered_sources", [])
    if expect["ok"]:
        stored = validate_extractor(case["extractor"], others, registered)
        assert stored["action"] == case["extractor"]["action"]
        return
    with pytest.raises(RunPolicyRefusal) as refused:
        validate_extractor(case["extractor"], others, registered)
    got = refused.value
    assert (got.status, got.code, got.problems) == (expect["status"], expect["code"], expect["problems"])


@pytest.mark.parametrize("case", _cases("extraction_cases"))
def test_extraction(case):
    _require(case)
    from app.services.run_fact_extraction import NotJson, Trust, extract

    result = case["result"]
    if isinstance(result, dict) and set(result) == {"$raw"}:
        result = NotJson()
    trust = Trust(flag=case["trust"]["flag"], tool_override=case["trust"].get("tool_override"))
    got = extract(case["source_kind"], case["extractor"], trust, result, case["phase"], _facts_key())
    assert got.as_fixture() == case["expect"]


@pytest.mark.parametrize("case", _cases("extraction_cases"))
def test_extraction_without_a_key_never_shows_a_sensitive_value(case):
    _require(case)
    from app.services.run_fact_extraction import SENSITIVE_PLACEHOLDER, NotJson, Trust, extract

    result = case["result"]
    if isinstance(result, dict) and set(result) == {"$raw"}:
        result = NotJson()
    trust = Trust(flag=case["trust"]["flag"], tool_override=case["trust"].get("tool_override"))
    got = extract(case["source_kind"], case["extractor"], trust, result, case["phase"], None)
    assert got.facts_state == case["expect"]["facts_state"]
    expected = case["expect"]["facts"] or {}
    for name, value in (got.facts or {}).items():
        if isinstance(expected.get(name), dict) and set(expected[name]) == {"h"}:
            assert value == SENSITIVE_PLACEHOLDER, name
        else:
            assert value == expected[name], name
    assert set(got.facts or {}) == set(expected)


@pytest.mark.parametrize("case", _cases("named_cases"))
def test_named_actions(case):
    _require(case)
    from app.services.run_policies import is_named, referenced_patterns

    patterns = referenced_patterns(case["policies"])
    before = {r["pattern"]: r["named_at_ms"] for r in case["before"]}
    rows = [{"pattern": p, "named_at_ms": before.get(p, case["now_ms"])} for p in patterns]
    expect = case["expect"]
    assert rows == expect["rows"]
    assert [p for p in patterns if p not in before] == expect["inserted"]
    assert sorted((p for p in before if p not in patterns), key=lambda s: s.encode()) == expect["deleted"]
    for item in expect["actions"]:
        named = is_named(patterns, item["action"])
        assert named is item["named"], item["action"]
        assert ("sync" if named else "async") == item["durability"]
