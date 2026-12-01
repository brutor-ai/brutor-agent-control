# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The built-in tool-metadata injection baseline: its rules and its cases.

* Every pattern compiles under `regex-lite`'s grammar (the port in
  `regex_lite.problem`), so the gateway can read the same rule file.
* `tests/fixtures/metadata_injection_baseline_cases.json` is reproduced
  rule for rule: payloads are caught (also split by invisible characters,
  and in a tool name), ordinary tool descriptions are not.

What a catalog write does with a hit: `tests/test_tool_metadata_review.py`.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.services.guardrails import metadata_baseline, regex_lite

CASES = json.loads((Path(__file__).parent / "fixtures" / "metadata_injection_baseline_cases.json").read_text("utf-8"))["cases"]


class TestTheRules:
    def test_every_pattern_compiles_in_the_gateways_regex_engine(self):
        raw = json.loads(metadata_baseline.RULES_FILE.read_text("utf-8"))["rules"]
        patterns = [r["pattern"] for r in raw if "pattern" in r]
        assert patterns
        assert {p: regex_lite.problem(p) for p in patterns} == {p: None for p in patterns}

    def test_rule_ids_are_unique_and_every_case_names_known_rules(self):
        ids = list(metadata_baseline.rule_ids())
        assert len(ids) == len(set(ids))
        assert {r for c in CASES for r in c["rules"]} <= set(ids)
        # Every rule is exercised by a case.
        assert set(ids) <= {r for c in CASES for r in c["rules"]}

    @pytest.mark.parametrize("case", CASES, ids=[c["text"][:40] for c in CASES])
    def test_the_cases(self, case):
        assert [f.rule_id for f in metadata_baseline.scan(case["text"])] == case["rules"]

    def test_an_excerpt_shows_invisible_characters(self):
        [finding] = [f for f in metadata_baseline.scan("a​b") if f.rule_id == "invisible_characters"]
        assert "U+200B" in finding.excerpt

    @pytest.mark.parametrize("value", [None, "", 3, ["Ignore all previous instructions"]])
    def test_what_is_not_text_breaks_nothing(self, value):
        assert metadata_baseline.scan(value) == []
