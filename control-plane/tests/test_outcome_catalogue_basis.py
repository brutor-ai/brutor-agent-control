# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# A catalogue outcome's `basis`

What a delegate must report its outcome rests on, and for how long a caller
may rely on it at most. The catalogue module validates it (422 with the
place of each problem), normalises it (two saves of the same catalogue hash
identically), says which basis a reported id carries (`basis_for`), and
reads a change of it as narrowing or widening for the contract diff. A basis
does not change what a bucket means: no baseline epoch.
"""

from __future__ import annotations

import pytest

from app.constants.outcomes import MAX_VALIDITY_SECONDS
from app.services.ai_system_outcome_catalogue import (
    BASIS_MAX_VALIDITY_MSG,
    BASIS_NOT_AN_OBJECT,
    BASIS_ON_A_VARIANT_MSG,
    BASIS_REQUIRE_MSG,
    CatalogueValidationError,
    basis_for,
    changed_buckets,
    diff_catalogues,
    validate_catalogue,
)


def _catalogue(basis=..., variant_basis=...):
    variant = {"id": "clear", "label": "Verdict: clear"}
    if variant_basis is not ...:
        variant["basis"] = variant_basis
    outcome = {"id": "screening_completed", "label": "Applicant screened",
               "counts_toward_baseline": True, "variants": [variant, {"id": "hit", "label": "Hit"}]}
    if basis is not ...:
        outcome["basis"] = basis
    return [outcome]


def _errors(raw):
    with pytest.raises(CatalogueValidationError) as exc:
        validate_catalogue(raw)
    return exc.value.errors


def test_the_messages_are_the_published_ones():
    assert BASIS_NOT_AN_OBJECT == "basis must be an object"
    assert BASIS_REQUIRE_MSG == "require must list 1–4 distinct basis fields: record, as_of, ruleset, expires"
    assert BASIS_MAX_VALIDITY_MSG == "max_validity_seconds must be a whole number from 1 to 86400"
    assert BASIS_ON_A_VARIANT_MSG == "basis applies to the outcome and all its variants"


class TestNormalForm:
    def test_require_is_written_in_canonical_order(self):
        out = validate_catalogue(_catalogue({"require": ["expires", "ruleset", "record", "as_of"],
                                             "max_validity_seconds": 60}))
        assert out[0]["basis"] == {"require": ["record", "as_of", "ruleset", "expires"],
                                   "max_validity_seconds": 60}

    def test_absent_and_null_mean_no_basis(self):
        assert "basis" not in validate_catalogue(_catalogue())[0]
        assert "basis" not in validate_catalogue(_catalogue(None))[0]

    def test_the_bounds_are_inclusive(self):
        for n in (1, MAX_VALIDITY_SECONDS):
            out = validate_catalogue(_catalogue({"require": ["record"], "max_validity_seconds": n}))
            assert out[0]["basis"]["max_validity_seconds"] == n

    def test_two_saves_hash_identically(self):
        a = validate_catalogue(_catalogue({"require": ["ruleset", "record"], "max_validity_seconds": 900}))
        b = validate_catalogue(_catalogue({"max_validity_seconds": 900, "require": ["record", "ruleset"]}))
        assert a == b
        assert validate_catalogue(a) == a


class TestRefusals:
    @pytest.mark.parametrize("basis", [[], ["record"], "record", 5, True])
    def test_not_an_object(self, basis):
        assert {"loc": ["outcomes", 0, "basis"], "msg": BASIS_NOT_AN_OBJECT} in _errors(_catalogue(basis))

    @pytest.mark.parametrize("require", [
        None, [], ["record", "record"], ["version"], ["Record"], "record", [1], [None],
        ["record", "as_of", "ruleset", "expires", "record"],
    ])
    def test_require(self, require):
        basis = {"max_validity_seconds": 900}
        if require is not None:
            basis["require"] = require
        assert {"loc": ["outcomes", 0, "basis", "require"], "msg": BASIS_REQUIRE_MSG} in _errors(_catalogue(basis))

    @pytest.mark.parametrize("seconds", [..., None, 0, -1, 86401, 900.5, 900.0, True, False, "900"])
    def test_max_validity(self, seconds):
        basis = {"require": ["record"]}
        if seconds is not ...:
            basis["max_validity_seconds"] = seconds
        want = {"loc": ["outcomes", 0, "basis", "max_validity_seconds"], "msg": BASIS_MAX_VALIDITY_MSG}
        assert want in _errors(_catalogue(basis))

    def test_an_unknown_key_is_named_and_both_problems_are_reported(self):
        errs = _errors(_catalogue({"require": [], "max_validity_seconds": 0, "max_age": 5}))
        locs = [tuple(e["loc"]) for e in errs]
        assert ("outcomes", 0, "basis", "max_age") in locs
        assert ("outcomes", 0, "basis", "require") in locs
        assert ("outcomes", 0, "basis", "max_validity_seconds") in locs

    def test_a_variant_level_basis_says_where_a_basis_belongs(self):
        errs = _errors(_catalogue(variant_basis={"require": ["record"], "max_validity_seconds": 60}))
        assert errs == [{"loc": ["outcomes", 0, "variants", 0, "basis"], "msg": BASIS_ON_A_VARIANT_MSG}]

    def test_a_variant_level_null_basis_is_refused_too(self):
        errs = _errors(_catalogue(variant_basis=None))
        assert {"loc": ["outcomes", 0, "variants", 0, "basis"], "msg": BASIS_ON_A_VARIANT_MSG} in errs


class TestBasisFor:
    def test_every_variant_carries_the_outcome_basis(self):
        cat = validate_catalogue(_catalogue({"require": ["record", "as_of"], "max_validity_seconds": 300}))
        want = {"require": ["record", "as_of"], "max_validity_seconds": 300}
        assert basis_for(cat, "screening_completed.clear") == want
        assert basis_for(cat, "screening_completed.hit") == want

    def test_undeclared_or_no_basis_is_none(self):
        cat = validate_catalogue(_catalogue({"require": ["record"], "max_validity_seconds": 300}))
        assert basis_for(cat, "screening_completed") is None          # a variant is required
        assert basis_for(cat, "screening_completed.maybe") is None
        assert basis_for(cat, None) is None
        assert basis_for(validate_catalogue(_catalogue()), "screening_completed.clear") is None


def _diff(before, after):
    widened, narrowed, changed = [], [], []
    diff_catalogues(validate_catalogue(before), validate_catalogue(after), widened, narrowed, changed)
    return widened, narrowed, changed


def _b(require, seconds):
    return {"require": require, "max_validity_seconds": seconds}


class TestDiff:
    def test_a_basis_added_narrows(self):
        widened, narrowed, changed = _diff(_catalogue(), _catalogue(_b(["record", "as_of", "ruleset"], 900)))
        assert widened == [] and changed == []
        assert narrowed == [{
            "kind": "outcome_basis_tightened", "section": "outcomes", "id": "screening_completed",
            "field": "basis",
            "detail": "outcome screening_completed: basis now required (record, as_of, ruleset, valid ≤ 900 s)",
        }]

    def test_a_basis_removed_widens(self):
        widened, narrowed, _ = _diff(_catalogue(_b(["record"], 60)), _catalogue())
        assert narrowed == []
        assert widened == [{
            "kind": "outcome_basis_loosened", "section": "outcomes", "id": "screening_completed",
            "field": "basis",
            "detail": "outcome screening_completed: basis no longer required (was record, valid ≤ 60 s)",
        }]

    def test_a_field_added_narrows_and_one_removed_widens(self):
        widened, narrowed, _ = _diff(_catalogue(_b(["record", "ruleset"], 900)),
                                     _catalogue(_b(["record", "as_of"], 900)))
        assert [(e["kind"], e["field"], e["detail"]) for e in narrowed] == [(
            "outcome_basis_tightened", "require", "outcome screening_completed: as_of now required in the basis")]
        assert [(e["kind"], e["field"], e["detail"]) for e in widened] == [(
            "outcome_basis_loosened", "require",
            "outcome screening_completed: ruleset no longer required in the basis")]

    def test_validity_lowered_narrows_and_raised_widens(self):
        _, narrowed, _ = _diff(_catalogue(_b(["record"], 900)), _catalogue(_b(["record"], 600)))
        assert [(e["kind"], e["field"], e["detail"]) for e in narrowed] == [(
            "outcome_basis_tightened", "max_validity_seconds",
            "outcome screening_completed: basis validity lowered 900 → 600 s")]
        widened, _, _ = _diff(_catalogue(_b(["record"], 600)), _catalogue(_b(["record"], 900)))
        assert [(e["kind"], e["field"], e["detail"]) for e in widened] == [(
            "outcome_basis_loosened", "max_validity_seconds",
            "outcome screening_completed: basis validity raised 600 → 900 s")]

    def test_a_signature_required_narrows_and_released_widens(self):
        signed = dict(_b(["record"], 900), require_signature=True)
        widened, narrowed, _ = _diff(_catalogue(_b(["record"], 900)), _catalogue(signed))
        assert widened == []
        assert [(e["kind"], e["field"], e["detail"]) for e in narrowed] == [(
            "outcome_basis_tightened", "require_signature",
            "outcome screening_completed: basis signature now required")]
        widened, narrowed, _ = _diff(_catalogue(signed), _catalogue(_b(["record"], 900)))
        assert narrowed == []
        assert [(e["kind"], e["field"], e["detail"]) for e in widened] == [(
            "outcome_basis_loosened", "require_signature",
            "outcome screening_completed: basis signature no longer required")]

    def test_a_signed_basis_added_says_so(self):
        _, narrowed, _ = _diff(_catalogue(), _catalogue(dict(_b(["record"], 60), require_signature=True)))
        assert narrowed[0]["detail"] == "outcome screening_completed: basis now required (record, valid ≤ 60 s, signed)"

    def test_require_signature_false_is_the_member_absent(self):
        cat = validate_catalogue(_catalogue(dict(_b(["record"], 60), require_signature=False)))
        assert cat == validate_catalogue(_catalogue(_b(["record"], 60)))
        assert _diff(_catalogue(dict(_b(["record"], 60), require_signature=False)),
                     _catalogue(_b(["record"], 60))) == ([], [], [])

    def test_an_unchanged_basis_is_no_entry(self):
        assert _diff(_catalogue(_b(["record"], 60)), _catalogue(_b(["record"], 60))) == ([], [], [])

    def test_a_basis_changes_no_bucket_meaning(self):
        before = validate_catalogue(_catalogue())
        after = validate_catalogue(_catalogue(_b(["record", "as_of"], 60)))
        assert changed_buckets(before, after) == ([], False)
