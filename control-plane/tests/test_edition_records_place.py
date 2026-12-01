# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Where the edition records are (the edition-install contract and the catalog
change notes): `release/edition-records/` of the repository, above this
directory, by default; where `BRUTOR_EDITION_RECORDS_DIR` says when it is set.
The public repository has no `release/`: there the tests that read them skip,
and the reason names the place and the variable.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.edition_boundary import EDITION_RECORDS_ENV, edition_record, edition_records_dir

NAME = "d15-contract.md"


def _repository(tmp_path: Path) -> Path:
    repo = tmp_path / "control-plane"
    repo.mkdir()
    return repo


def test_by_default_they_are_release_edition_records_of_the_repository(tmp_path, monkeypatch):
    monkeypatch.delenv(EDITION_RECORDS_ENV, raising=False)
    repo = _repository(tmp_path)
    records = tmp_path / "release" / "edition-records"
    records.mkdir(parents=True)
    (records / NAME).write_text("the contract\n", encoding="utf-8")
    assert edition_records_dir(repo) == records
    assert edition_record(NAME, repo) == records / NAME


def test_without_them_the_test_is_absent_and_says_where_it_looked(tmp_path, monkeypatch):
    monkeypatch.delenv(EDITION_RECORDS_ENV, raising=False)
    monkeypatch.delenv("BRUTOR_TEST_SIBLINGS", raising=False)
    repo = _repository(tmp_path)
    assert edition_records_dir(repo) is None
    with pytest.raises(pytest.skip.Exception) as skipped:
        edition_record(NAME, repo)
    reason = str(skipped.value)
    assert str(tmp_path / "release" / "edition-records") in reason and EDITION_RECORDS_ENV in reason


def test_without_them_a_required_run_fails(tmp_path, monkeypatch):
    monkeypatch.delenv(EDITION_RECORDS_ENV, raising=False)
    monkeypatch.setenv("BRUTOR_TEST_SIBLINGS", "required")
    with pytest.raises(pytest.fail.Exception):
        edition_record(NAME, _repository(tmp_path))


def test_the_variable_decides_on_its_own(tmp_path, monkeypatch):
    repo = _repository(tmp_path)
    (tmp_path / "release" / "edition-records").mkdir(parents=True)
    (tmp_path / "release" / "edition-records" / NAME).write_text("not this one\n", encoding="utf-8")
    given = tmp_path / "given"
    given.mkdir()
    monkeypatch.setenv(EDITION_RECORDS_ENV, str(given))
    assert edition_records_dir(repo) == given
    with pytest.raises(AssertionError, match=NAME):
        edition_record(NAME, repo)
    monkeypatch.setenv(EDITION_RECORDS_ENV, str(tmp_path / "not-there"))
    with pytest.raises(AssertionError, match="is not a directory"):
        edition_records_dir(repo)


def test_this_checkout_has_them_where_the_private_repository_keeps_them():
    """In the private repository the records are there and the tests read them;
    in the public one there is no release/ and this skips."""
    records = edition_records_dir()
    if records is None:
        from tests import siblings

        siblings.absent("no release/edition-records/ above this directory (the public repository)")
    assert (records / NAME).is_file()
