# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The per-run call-count envelope terms: `max_calls_per_action_per_run` and
`max_calls_per_surface_per_run`.

* A value is an object of whole numbers (1 to 100000) by key, at most 50
  entries: a canonical action (no glob, no model call, at most 200 bytes) or
  one of the four surfaces. Anything else is refused with the key named.
* The stored form is sorted by key; an empty map is no declaration.
* The envelope API answers them as unit `map`, enforced and not graded, with
  what the keys are and how many entries fit; the report states them without
  grading them.
* A key added or a value lowered narrows the contract; a key removed or a
  value raised widens it, per key (the shared fixture pins the rows).
* The published contract schema accepts exactly such maps.
"""

from __future__ import annotations

import jsonschema
import pytest

from app import standards
from app.services import ai_system_contract_service as contracts
from app.services import ai_system_envelope as env
from tests.test_ai_system_envelope_and_standards import _add_system, _put_envelope, h  # noqa: F401

ACTION = env.TERM_MAX_CALLS_PER_ACTION_PER_RUN
SURFACE = env.TERM_MAX_CALLS_PER_SURFACE_PER_RUN
REPORT = "mcp:brutor-demo-credit-bureau/bureau_get_report"
TERMS = (ACTION, SURFACE)


class TestStoredForm:
    def test_the_map_is_sorted_by_key_and_whole(self):
        stored = env.validate_envelope({ACTION: {"mcp:z/b": 2, REPORT: 3, "mcp:a/c": 1}})
        assert list(stored[ACTION]) == ["mcp:a/c", REPORT, "mcp:z/b"]
        assert stored[ACTION][REPORT] == 3 and isinstance(stored[ACTION][REPORT], int)

    @pytest.mark.parametrize("term", TERMS)
    def test_an_empty_map_declares_nothing(self, term):
        assert env.validate_envelope({term: {}}) is None
        assert env.validate_envelope({term: {}, env.TERM_MAX_COST_PER_RUN: 0.5}) == {env.TERM_MAX_COST_PER_RUN: 0.5}

    @pytest.mark.parametrize("key", ["mcp:crm/*", "llm:gpt-4o", "model:transfer", "crm/export", "", "skill:"])
    def test_an_action_key_must_be_a_canonical_action(self, key):
        with pytest.raises(env.EnvelopeValidationError) as refused:
            env.validate_envelope({ACTION: {key: 3}})
        assert f"/{key}" in str(refused.value)

    @pytest.mark.parametrize("key", ["llm", "host", "mcp:crm/t", "MCP"])
    def test_a_surface_key_is_one_of_four(self, key):
        with pytest.raises(env.EnvelopeValidationError):
            env.validate_envelope({SURFACE: {key: 3}})
        assert env.validate_envelope({SURFACE: {s: 1 for s in env.ENVELOPE_SURFACES}})

    @pytest.mark.parametrize("value", [0, -1, 100001, 2.5, "3", True, None, [3]])
    def test_a_value_is_a_whole_number_in_range(self, value):
        with pytest.raises(env.EnvelopeValidationError):
            env.validate_envelope({ACTION: {REPORT: value}})

    @pytest.mark.parametrize("value", ["a", 3, [REPORT], None, True])
    def test_the_term_is_an_object(self, value):
        with pytest.raises(env.EnvelopeValidationError):
            env.validate_envelope({ACTION: value})

    def test_fifty_entries_fit_and_fifty_one_do_not(self):
        fifty = {f"mcp:s/t{i:02d}": 1 for i in range(50)}
        assert len(env.validate_envelope({ACTION: fifty})[ACTION]) == 50
        with pytest.raises(env.EnvelopeValidationError, match="the map"):
            env.validate_envelope({ACTION: {**fifty, "mcp:s/t50": 1}})

    def test_the_refusal_names_every_bad_key_and_says_what_is_allowed(self):
        with pytest.raises(env.EnvelopeValidationError) as refused:
            env.validate_envelope({ACTION: {"mcp:crm/*": 3, "mcp:ok/t": 0, "mcp:fine/t": 3}})
        text = str(refused.value)
        assert "/mcp:crm/*" in text and "/mcp:ok/t" in text and "/mcp:fine/t" not in text
        assert "100000" in text and "50" in text


class TestVocabulary:
    @pytest.mark.parametrize(("term", "keys"), [(ACTION, "action"), (SURFACE, "surface")])
    def test_the_term_is_enforced_not_graded_and_a_map(self, term, keys):
        spec = env.ENVELOPE_TERMS[term]
        assert (spec["unit"], spec["enforced"], spec["graded"], spec["map_keys"]) == ("map", True, False, keys)
        assert term in env.ENFORCED_TERMS and term in env.ENFORCED_ONLY_TERMS
        assert env.MAP_KEY_KINDS[term] == keys and spec["help"]
        known = env.known_terms()[term]
        assert (known["minimum"], known["maximum"], known["max_entries"], known["whole_number"]) == (1.0, 100000.0, 50, True)

    @pytest.mark.parametrize("term", TERMS)
    def test_the_api_answers_the_term_as_a_map(self, h, term):
        sid = _add_system(h, f"sys-map-vocab-{term}")
        known = h.client.get(f"/v1/admin/ai-systems/{sid}/envelope", headers=h.headers()).json()["known_terms"]
        spec = known[term]
        assert spec["unit"] == "map" and spec["max_entries"] == 50
        assert spec["map_keys"] == env.MAP_KEY_KINDS[term]
        assert (spec["enforced"], spec["graded"]) == (True, False)

    def test_a_declared_map_round_trips_over_http(self, h):
        sid = _add_system(h, "sys-map-http")
        body = {ACTION: {REPORT: 3}, SURFACE: {"mcp": 10, "a2a": 1}, env.TERM_MAX_COST_PER_RUN: 0.5}
        r = _put_envelope(h, sid, body)
        assert r.status_code == 200, r.text
        assert r.json()["operating_envelope"] == body
        got = h.client.get(f"/v1/admin/ai-systems/{sid}/envelope", headers=h.headers()).json()
        assert got["operating_envelope"][ACTION] == {REPORT: 3}

    @pytest.mark.parametrize("bad", [{ACTION: {"mcp:crm/*": 3}}, {SURFACE: {"llm": 1}}, {ACTION: {REPORT: 0}}])
    def test_a_bad_map_is_422_over_http(self, h, bad):
        sid = _add_system(h, f"sys-map-bad-{abs(hash(str(bad)))}")
        assert _put_envelope(h, sid, bad).status_code == 422


class TestContractDiff:
    @staticmethod
    def _closure(envelope):
        return {"composition": {}, **({"operating_envelope": envelope} if envelope else {})}

    def _diff(self, before, after):
        return contracts.diff_closures(self._closure(before), self._closure(after))

    def test_a_key_added_narrows(self):
        diff = self._diff({ACTION: {REPORT: 3}}, {ACTION: {REPORT: 3, "mcp:a/b": 1}})
        assert diff["widened"] == []
        [entry] = diff["narrowed"]
        assert (entry["kind"], entry["change"]) == ("envelope_map_key", "key_added")
        assert entry["id"] == f"{ACTION}[mcp:a/b]"

    def test_a_key_removed_widens(self):
        diff = self._diff({SURFACE: {"mcp": 10, "a2a": 1}}, {SURFACE: {"mcp": 10}})
        [entry] = diff["widened"]
        assert (entry["change"], entry["id"]) == ("key_removed", f"{SURFACE}[a2a]")
        assert diff["has_widened_permissions"]

    def test_a_value_raised_widens_and_lowered_narrows(self):
        raised = self._diff({ACTION: {REPORT: 3}}, {ACTION: {REPORT: 4}})
        assert [e["change"] for e in raised["widened"]] == ["value_raised"] and raised["narrowed"] == []
        lowered = self._diff({ACTION: {REPORT: 3}}, {ACTION: {REPORT: 2}})
        assert [e["change"] for e in lowered["narrowed"]] == ["value_lowered"] and lowered["widened"] == []

    def test_the_whole_map_removed_widens_every_key(self):
        diff = self._diff({ACTION: {REPORT: 3, "mcp:a/b": 1}}, None)
        assert sorted(e["id"] for e in diff["widened"]) == sorted([f"{ACTION}[{REPORT}]", f"{ACTION}[mcp:a/b]"])

    def test_the_same_map_is_no_change(self):
        same = {ACTION: {REPORT: 3}, SURFACE: {"mcp": 10}}
        diff = self._diff(same, dict(same))
        assert diff["widened"] == diff["narrowed"] == []


class TestContractSchema:
    @pytest.fixture()
    def schema(self):
        return standards.load_schema(standards.CONTRACT_SPEC)["properties"]["closure"]["properties"]["operating_envelope"]

    @pytest.mark.parametrize("value", [
        {ACTION: {REPORT: 3}}, {SURFACE: {"mcp": 5, "a2a": 1}}, {ACTION: {}},
    ])
    def test_a_valid_map_is_accepted(self, schema, value):
        jsonschema.validate(value, schema)

    @pytest.mark.parametrize("value", [
        {SURFACE: {"llm": 1}}, {ACTION: {REPORT: 0}}, {ACTION: {REPORT: 100001}}, {ACTION: {REPORT: 1.5}},
        {ACTION: [REPORT]}, {ACTION: {f"mcp:s/{'t' * 201}": 1}},
        {ACTION: {f"mcp:s/t{i}": 1 for i in range(51)}},
    ])
    def test_a_bad_map_is_refused(self, schema, value):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(value, schema)
