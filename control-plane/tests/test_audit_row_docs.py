# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The published audit-row contract matches the code

`docs.brutor.ai/reference/audit-row/` is what a third party implements a
verifier from: the canonical field order and the list of columns outside the
chain, with the reason for each. The code's lists are pinned across the two
repos (`test_audit_chain_v3.py`, `test_audit_chain_v6.py`); this pins the
published page to them — the one format, its field order, its vectors — so a
format change that forgets the docs fails here
instead of shipping a page that sends an external verifier to the wrong
bytes.

The docs live in a separate repository (`brutor-ai-docs` beside this one's
root, or `BRUTOR_DOCS_REPO`). When it is not checked out the suite skips
(`tests/siblings.py`, `absent`); the docs repo's own build is where the page
ships.
"""

from __future__ import annotations

import re
from collections import defaultdict

import pytest

from app.services.audit_chain_canonical import (
    CANONICAL_VERSION,
    CHAIN_EXCLUDED_COLUMNS,
    KNOWN_VERSIONS,
    V3_FIELDS,
    V4_ADDED_FIELDS,
    V5_ADDED_FIELDS,
    V6_ADDED_FIELDS,
    V6_FIELDS,
    SEALED_JSON_FIELDS,
    hash_row,
)
from tests import siblings


# The docs site is a separate repository: where BRUTOR_DOCS_REPO says, else
# `brutor-ai-docs` beside the repository this directory is in.
PAGE = (
    siblings.beside_repository("brutor-ai-docs", "BRUTOR_DOCS_REPO")
    / "src" / "content" / "docs" / "reference" / "audit-row.mdx"
)

_TICKED = re.compile(r"`([a-z][a-z0-9_]*)`")


@pytest.fixture(scope="module")
def page() -> str:
    if not PAGE.is_file():
        siblings.absent(f"the docs site is not checked out: {PAGE} does not exist (set BRUTOR_DOCS_REPO)")
    return PAGE.read_text(encoding="utf-8")


def _paragraph(page: str, marker: str) -> str:
    lines = [line for line in page.splitlines() if line.startswith(marker)]
    assert len(lines) == 1, f"expected exactly one paragraph starting {marker!r}, found {len(lines)}"
    return lines[0]


def _section(page: str, heading: str) -> str:
    start = page.index(heading)
    nxt = re.search(r"^#{1,4} ", page[start + len(heading) :], re.M)
    return page[start : start + len(heading) + nxt.start()] if nxt else page[start:]


class TestFieldOrder:
    def test_the_documented_scalar_order_is_the_code_order(self, page):
        documented = _TICKED.findall(_paragraph(page, "**Scalar fields, in hash order.**"))
        assert tuple(documented) == V3_FIELDS

    def test_the_documented_order_is_the_code_order(self, page):
        scalars = _TICKED.findall(_paragraph(page, "**Scalar fields, in hash order.**"))
        records = _TICKED.findall(_paragraph(page, "**Then the JSON decision records:**"))
        credential = _TICKED.findall(
            _paragraph(page, "**Then the credential fields**").split(")", 1)[-1]
        )
        # The fields are the first sentence after the links.
        outcome = _TICKED.findall(
            _paragraph(page, "**Then the outcome fields and the run-policy decisions**")
            .split("): ", 1)[1]
            .split(". ", 1)[0]
        )
        assert tuple(records) == V4_ADDED_FIELDS
        assert tuple(credential) == V5_ADDED_FIELDS
        assert tuple(outcome) == V6_ADDED_FIELDS
        assert tuple(scalars + records + credential + outcome) == V6_FIELDS

    def test_the_documented_counts_match(self, page):
        assert len(V4_ADDED_FIELDS) == 6 and len(V5_ADDED_FIELDS) == 4 and len(V6_ADDED_FIELDS) == 4
        assert (
            f"The covered fields are {len(V6_FIELDS)}: {len(V3_FIELDS)} scalar fields, "
            f"then the six JSON decision records, then the four credential fields, "
            f"then the three outcome fields and the run-policy decisions." in page
        )

    def test_the_json_values_are_named(self, page):
        assert len(SEALED_JSON_FIELDS) == 8 and SEALED_JSON_FIELDS[6:] == ("outcome_basis", "run_policy_decisions")
        line = _paragraph(page, "Each of the eight JSON values")
        assert line.startswith(
            "Each of the eight JSON values (the six decision records, `outcome_basis` and `run_policy_decisions`)"
        )
        exact = _paragraph(page, "**Integers above 2^53 − 1 are stored as digit strings.**")
        assert set(SEALED_JSON_FIELDS) <= set(_TICKED.findall(exact))

    def test_the_page_documents_the_one_format_the_verifier_computes(self, page):
        # The verifier computes one format; the page must not describe
        # another as verifiable.
        assert KNOWN_VERSIONS == (CANONICAL_VERSION,)
        assert f'bytes = "{CANONICAL_VERSION}" 0x00' in page
        assert re.findall(r'bytes = "(v\d+)" 0x00', page) == [CANONICAL_VERSION]
        assert f"The canonical bytes carry a format tag, `{CANONICAL_VERSION}`" in page
        assert "**v3 field order.**" not in page and "NUL-terminated" not in page

    def test_the_documented_vectors_are_what_the_reference_verifier_computes(self, page):
        from tests.test_audit_chain_v6 import (
            BASIS_OK,
            DECISIONS_AUDIT,
            VECTOR_PREV,
            vector_outcome_basis,
            vector_run_policy_decisions,
            vector_sparse,
            vector_sparse_json,
        )

        sparse = hash_row(vector_sparse(0), VECTOR_PREV)
        assert f"hashes to `{sparse}`" in page
        assert f"hashes to `{hash_row(vector_sparse_json(), VECTOR_PREV)}`" in page
        assert f"hashes to `{hash_row(vector_outcome_basis(), VECTOR_PREV)}`" in page
        assert f"hashes to `{hash_row(vector_run_policy_decisions(), VECTOR_PREV)}`" in page
        documented = re.findall(r"hashes to `([0-9a-f]{64})`", page)
        assert len(documented) == 4, documented
        # The documents are written out on the page as the vectors use them.
        assert BASIS_OK in page
        assert DECISIONS_AUDIT in page


class TestExclusionTable:
    def _rows(self, page):
        section = _section(page, "#### What is outside, and why")
        rows = [line for line in section.splitlines() if line.startswith("| ") and not line.startswith("| ---")]
        assert rows and rows[0].startswith("| Reason"), "exclusion table header moved"
        out = []
        for line in rows[1:]:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            assert len(cells) == 2, f"malformed exclusion row: {line}"
            out.append((cells[0], frozenset(_TICKED.findall(cells[1]))))
        return out

    def test_every_excluded_column_is_documented_exactly_once(self, page):
        documented = [c for _, cols in self._rows(page) for c in cols]
        assert len(documented) == len(set(documented)), "a column is listed under two reasons"
        assert set(documented) == set(CHAIN_EXCLUDED_COLUMNS), (
            f"undocumented={sorted(set(CHAIN_EXCLUDED_COLUMNS) - set(documented))}, "
            f"documented but not excluded={sorted(set(documented) - set(CHAIN_EXCLUDED_COLUMNS))}"
        )

    def test_the_documented_grouping_is_the_code_grouping(self, page):
        # One table row per exclusion reason, holding exactly that reason's
        # columns — a column moved between reasons in code must move here.
        by_reason = defaultdict(set)
        for column, reason in CHAIN_EXCLUDED_COLUMNS.items():
            by_reason[reason].add(column)
        assert {cols for _, cols in self._rows(page)} == {frozenset(c) for c in by_reason.values()}

    def test_no_covered_column_is_documented_as_excluded(self, page):
        documented = {c for _, cols in self._rows(page) for c in cols}
        assert not documented & set(V6_FIELDS)

    def test_the_clear_basis_is_an_erasable_identifier(self, page):
        (reason,) = [r for r, cols in self._rows(page) if "outcome_basis_clear" in cols]
        assert "outcome_basis_clear" in CHAIN_EXCLUDED_COLUMNS
        assert "record ids" in _section(page, "#### What is outside, and why")
        assert "outcome_id" not in {c for _, cols in self._rows(page) for c in cols}


class TestSealedForm:
    def test_the_sealed_form_is_documented(self, page):
        section = _section(page, "## What a delegate reported")
        for name in ("outcome_id", "outcome_basis", "outcome_basis_conformance", "outcome_basis_clear"):
            assert f"`{name}`" in section, name
        assert "rid1:<kid>" in section and "rraw1:<kid>" in section and "id_hmac" in section and "raw_hmac" in section
        # The signature is sealed only as its verdict, and the page says so.
        assert "`basis_signature`" in section
        for verdict in ("verified", "invalid", "absent"):
            assert verdict in section, verdict

    def test_the_decisions_are_documented(self, page):
        from app.database.models.proxy_log import RUN_POLICY_DECISION_MEMBERS

        section = _section(page, "## What run policies decided")
        assert "`run_policy_decisions`" in section
        for member in RUN_POLICY_DECISION_MEMBERS:
            assert f"`{member}`" in section, member
