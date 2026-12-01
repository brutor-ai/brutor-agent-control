# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The price requirements: `require_tool_prices` and `require_resource_prices`.

* A flag term has one stored form, `true`; `false` is refused (omit the term
  to remove it), so a contract says "not required" one way and hashes one way.
* The envelope API answers both terms with unit `flag`, the kinds each
  covers, enforced and not graded; a declared flag reads back as `true`.
* Declaring one narrows the contract; removing one is a widening an approver
  must read. Present on both sides is no change.
* The published contract schema's `operating_envelope` is generated from the
  term vocabulary: every term, its domain, nothing else. It was a hand list of
  six terms and would have refused the flag.
"""

from __future__ import annotations

import json

import jsonschema
import pytest

from app import standards
from app.services import ai_system_contract_service as contracts
from app.services import ai_system_envelope as env
from tests.test_ai_system_envelope_and_standards import _add_system, _put_envelope, h  # noqa: F401

FLAGS = (env.TERM_REQUIRE_TOOL_PRICES, env.TERM_REQUIRE_RESOURCE_PRICES)


@pytest.mark.parametrize("term", FLAGS)
class TestDeclaration:
    def test_true_is_stored_and_read_back_as_true(self, h, term):
        sid = _add_system(h, f"sys-f-{term}")
        r = _put_envelope(h, sid, {term: True, env.TERM_MAX_COST_PER_RUN: 0.5})
        assert r.status_code == 200, r.text
        assert r.json()["operating_envelope"] == {term: True, env.TERM_MAX_COST_PER_RUN: 0.5}
        got = h.client.get(f"/v1/admin/ai-systems/{sid}/envelope", headers=h.headers()).json()
        assert got["operating_envelope"][term] is True

    def test_false_is_refused_with_the_reason(self, h, term):
        sid = _add_system(h, f"sys-f-false-{term}")
        r = _put_envelope(h, sid, {term: False})
        assert r.status_code == 422
        assert r.json()["detail"] == f"{term} is either true or absent: omit the term to remove it"

    @pytest.mark.parametrize("value", [1, 0, "true", 1.0, None])
    def test_anything_else_is_refused(self, h, term, value):
        sid = _add_system(h, f"sys-f-bad-{term}-{value!r}")
        assert _put_envelope(h, sid, {term: value}).status_code == 422

    def test_the_vocabulary_answers_it_as_a_flag(self, h, term):
        sid = _add_system(h, f"sys-f-vocab-{term}")
        known = h.client.get(f"/v1/admin/ai-systems/{sid}/envelope", headers=h.headers()).json()["known_terms"]
        spec = known[term]
        assert spec["unit"] == "flag"
        assert (spec["enforced"], spec["graded"]) == (True, False)
        assert set(spec["covers"]) == set(env.REQUIREMENT_KINDS[term])
        assert spec["minimum"] is spec["maximum"] is None


def test_the_two_flags_cover_every_price_kind_once():
    from app.constants.pricing import PRICE_KINDS

    covered = [k for kinds in env.REQUIREMENT_KINDS.values() for k in kinds]
    assert sorted(covered) == sorted(PRICE_KINDS)
    assert env.required_price_kinds({env.TERM_REQUIRE_TOOL_PRICES: True}) == {"tool", "skill", "a2a_task"}
    assert env.required_price_kinds({}) == frozenset()


class TestDiff:
    def _closure(self, envelope):
        return {"composition": {}, **({"operating_envelope": envelope} if envelope else {})}

    @pytest.mark.parametrize("term", FLAGS)
    def test_adding_narrows_removing_widens(self, term):
        added = contracts.diff_closures(self._closure(None), self._closure({term: True}))
        [entry] = added["narrowed"]
        assert (entry["kind"], entry["id"]) == ("envelope_term_added", term)
        assert entry["detail"].startswith("envelope now requires: require a declared price")
        removed = contracts.diff_closures(self._closure({term: True}), self._closure(None))
        [entry] = removed["widened"]
        assert (entry["kind"], entry["id"]) == ("envelope_term_removed", term)
        assert removed["has_widened_permissions"]

    def test_declared_on_both_sides_is_no_change(self):
        same = {env.TERM_REQUIRE_TOOL_PRICES: True}
        diff = contracts.diff_closures(self._closure(same), self._closure(dict(same)))
        assert diff["widened"] == diff["narrowed"] == []


class TestContractSchema:
    def test_the_envelope_object_is_generated_from_the_vocabulary(self):
        schema = standards.load_schema(standards.CONTRACT_SPEC)
        published = schema["properties"]["closure"]["properties"]["operating_envelope"]
        assert published == env.contract_envelope_schema(), (
            "app/standards/ai_system_contract.schema.json's operating_envelope is not the "
            "vocabulary's: replace it with ai_system_envelope.contract_envelope_schema():\n"
            + json.dumps(env.contract_envelope_schema(), indent=2)
        )

    def test_every_term_has_its_domain(self):
        generated = env.contract_envelope_schema()
        listed = set(generated["properties"]) | {
            key.split(":")[0].lstrip("^") for key in generated.get("patternProperties", {})
        }
        assert listed == set(env.ENVELOPE_TERMS)
        for term in FLAGS:
            assert generated["properties"][term] == {"type": "boolean", "const": True}

    @pytest.mark.parametrize("envelope, valid", [
        ({"require_tool_prices": True, "max_cost_per_run_usd": 0.5}, True),
        ({"require_tool_prices": False}, False),
        ({"max_outcome_share:no_applications_available": 0.9}, True),
        ({"max_outcome_share:Not An Id": 0.9}, False),
        ({"max_vibes_per_run": 3}, False),
        ({"new_runs_window_seconds": 2_678_401}, False),
        ({"max_actions_per_run": 2.5}, False),
    ])
    def test_the_schema_accepts_what_the_validator_accepts(self, envelope, valid):
        schema = {**env.contract_envelope_schema(), "$schema": "https://json-schema.org/draft/2020-12/schema"}
        ok = jsonschema.Draft202012Validator(schema).is_valid(envelope)
        assert ok is valid
        if valid:
            env.validate_envelope(envelope)
