# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
SPIFFE IDs against the cases the core runs.

The core keeps the one copy of the shared cases
(`tests/fixtures/spiffe_id_cases.json`); this file reads it from the core's
committed HEAD (`tests/core_repo.py`) and runs it against the control plane's
parser, `app/services/spiffe_id.py`, which validates an agent identity's
subject when its issuer is a SPIFFE issuer. Both planes accept and refuse the
same IDs for the same reasons.
"""

from __future__ import annotations

import json

import pytest

from tests.core_repo import core_repo_path, core_revision

SCHEMA = "brutor/spiffe-id-cases/1"
REASONS = (
    "too_long",
    "scheme",
    "query_or_fragment",
    "trust_domain_empty",
    "trust_domain_too_long",
    "trust_domain_char",
    "path_trailing_slash",
    "path_empty_segment",
    "path_dot_segment",
    "path_char",
)

@pytest.fixture(scope="module")
def cases() -> dict:
    path = core_repo_path() / "tests" / "fixtures" / "spiffe_id_cases.json"
    if not path.exists():
        pytest.fail(f"{path} is not in the core ({core_revision()}): the shared cases cannot run")
    data = json.loads(path.read_text())
    assert data["schema"] == SCHEMA
    return data


class TestTheCases:
    def test_the_reasons_in_rule_order(self, cases):
        assert tuple(cases["reasons"]) == REASONS

    def test_every_section_has_cases(self, cases):
        for section in ("valid", "invalid", "subject_cases"):
            assert cases[section], section

    def test_every_rule_is_exercised(self, cases):
        assert {c["reason"] for c in cases["invalid"]} == set(REASONS)

    def test_a_valid_id_is_its_trust_domain_and_path(self, cases):
        for case in cases["valid"]:
            assert case["id"] == f"spiffe://{case['trust_domain']}{case['path']}", case["name"]
            assert case["has_path"] is bool(case["path"]), case["name"]


def _parser():
    from app.services import spiffe_id

    return spiffe_id


def test_every_valid_id_parses(cases):
    spiffe_id = _parser()
    for case in cases["valid"]:
        parsed = spiffe_id.parse(case["id"])
        assert (parsed.trust_domain, parsed.path) == (case["trust_domain"], case["path"]), case["name"]


def test_every_invalid_id_is_refused_for_its_reason(cases):
    spiffe_id = _parser()
    for case in cases["invalid"]:
        with pytest.raises(spiffe_id.InvalidSpiffeId) as refused:
            spiffe_id.parse(case["id"])
        assert refused.value.reason == case["reason"], case["name"]


def test_every_subject_case(cases):
    spiffe_id = _parser()
    for case in cases["subject_cases"]:
        assert spiffe_id.subject_verdict(case["id"], case["issuer_trust_domain"]) == case["expect"], case["id"]
