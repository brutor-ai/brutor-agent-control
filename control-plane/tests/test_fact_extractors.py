# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Fact extractors and the extraction mirror, beyond the shared fixture.

* A stored extractor holds exactly its declared members, `sensitive` only
  when true.
* The mirror never changes the result it reads, reads both A2A dialects'
  task states, and says why each absent fact is absent.
* Without a key a sensitive value is never shown; with one it is the core's
  keyed hash of the typed value (a time as its milliseconds).
* An unknown source kind is a programming error, never "no facts".
"""

from __future__ import annotations

import copy
import hashlib
import hmac

import pytest

from app.services.run_fact_extraction import (
    SENSITIVE_PLACEHOLDER,
    NotJson,
    Trust,
    a2a_state,
    document,
    extract,
    keyed_hash,
)
from app.services.run_fact_extractors import validate_extractor
from app.services.run_policies import RunPolicyRefusal

EX = {
    "action": "a2a:fraud-screener",
    "phase": "response",
    "facts": [
        {"name": "verdict", "path": "/artifacts/0/parts/0/data/verdict", "type": "string", "sensitive": False},
        {"name": "risk", "path": "/artifacts/0/parts/1/json/risk", "type": "integer"},
        {"name": "seen", "path": "/artifacts/0/parts/1/json/seen", "type": "timestamp", "sensitive": True},
    ],
}
TASK = {
    "id": "task-1",
    "status": {"state": "TASK_STATE_COMPLETED"},
    "artifacts": [{"parts": [
        {"kind": "data", "data": {"verdict": "clear"}},
        {"kind": "text", "text": '{"risk": 2, "seen": "2026-12-01T11:50:00.123456789Z"}'},
        {"kind": "file", "file": {"uri": "s3://x"}},
    ]}],
}


class TestDeclaration:
    def test_the_stored_form(self):
        stored = validate_extractor(EX, [])
        assert stored["facts"][0] == {"name": "verdict", "path": "/artifacts/0/parts/0/data/verdict", "type": "string"}
        assert stored["facts"][2]["sensitive"] is True

    def test_problems_are_all_reported(self):
        bad = {"action": "a2a:x", "phase": "response", "facts": [
            {"name": "A", "path": "x", "type": "date", "sensitive": "yes", "colour": 1},
            {"name": "b", "path": "/-", "type": "string"},
            {"name": "b", "path": "/b", "type": "string"},
        ]}
        with pytest.raises(RunPolicyRefusal) as refused:
            validate_extractor(bad, [])
        assert [p["path"] for p in refused.value.problems] == [
            "/facts/0/colour", "/facts/0/name", "/facts/0/path", "/facts/0/sensitive", "/facts/0/type",
            "/facts/1/path", "/facts/2/name"]

    def test_the_thirty_third_is_refused(self):
        others = [{"action": f"skill:s{i}", "phase": "response"} for i in range(32)]
        with pytest.raises(RunPolicyRefusal) as refused:
            validate_extractor(EX, others)
        assert refused.value.problems == [{"path": "", "problem": "an AI System has at most 32 fact extractors"}]


class TestMirror:
    def test_reads_an_a2a_v1_task_without_changing_it(self):
        task = copy.deepcopy(TASK)
        got = extract("a2a", EX, Trust(flag=True), task, "response")
        assert got.facts == {"verdict": "clear", "risk": 2, "seen": SENSITIVE_PLACEHOLDER}
        assert task == TASK

    def test_a_sensitive_value_with_a_key_is_the_keyed_hash_of_its_milliseconds(self):
        key = b"k" * 32
        got = extract("a2a", EX, Trust(flag=True), TASK, "response", key)
        expected = hmac.new(key, b"brf1\x00" + b"1796125800123", hashlib.sha256).hexdigest()
        assert got.facts["seen"] == {"h": expected} == {"h": keyed_hash(1796125800123, key)}

    @pytest.mark.parametrize(("raw", "state"), [
        ("completed", "completed"), ("TASK_STATE_COMPLETED", "completed"), ("cancelled", "canceled"),
        ("input-required", "input_required"), ("done", None), (3, None),
    ])
    def test_both_dialects(self, raw, state):
        assert a2a_state(raw) == state

    def test_a_task_that_is_not_terminal_reads_nothing(self):
        working = {**TASK, "status": {"state": "working"}}
        assert extract("a2a", EX, Trust(flag=True), working, "response").facts_state == "unparseable"

    def test_a_file_part_is_never_read(self):
        root = document("a2a", TASK)
        assert root["artifacts"][0]["parts"][2] == {}

    def test_absent_facts_say_why(self):
        ex = {"action": "skill:s", "phase": "response", "facts": [
            {"name": "score", "path": "/output/score", "type": "integer"},
            {"name": "band", "path": "/output/band", "type": "string"},
            {"name": "note", "path": "/output/note", "type": "string"},
        ]}
        got = extract("skill", ex, Trust(flag=True), {"status": "COMPLETED",
                                                    "output": {"score": "7", "note": "x" * 2000}}, "response")
        assert got.facts is None and got.facts_state == "extracted"
        assert got.absent == [{"name": "score", "why": "mistyped"}, {"name": "band", "why": "missing"},
                              {"name": "note", "why": "oversize"}]

    def test_not_json_and_no_root(self):
        ex = {"action": "mcp:a/b", "phase": "response", "facts": [{"name": "x", "path": "/x", "type": "string"}]}
        assert extract("mcp", ex, Trust(flag=True), NotJson(), "response").facts_state == "unparseable"
        assert extract("mcp", ex, Trust(flag=True), {"error": {"code": 1}}, "response").facts_state == "unparseable"
        assert extract("mcp", ex, Trust(flag=True), {"result": {}}, "error").facts_state == "none"

    def test_a_tool_override_decides_for_mcp_only(self):
        assert Trust(flag=True, tool_override=False).trusted("mcp") is False
        assert Trust(flag=False, tool_override=True).trusted("mcp") is True
        assert Trust(flag=False, tool_override=True).trusted("skill") is False

    def test_an_unknown_source_kind_is_an_error(self):
        with pytest.raises(ValueError):
            extract("system", EX, Trust(flag=True), {}, "response")
