# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The tests that read another component or ask git find it in one layout
(`tests/siblings.py`): this directory is `control-plane/`, and the others
are its sibling directories. The git root is found by walking up. A skip
names the place that was looked at, and where the run says every sibling is
required (`BRUTOR_TEST_SIBLINGS=required`) it is a failure instead.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests import siblings


def _beside(tmp_path: Path, *directories: str) -> Path:
    """`tmp_path/control-plane` with `directories` beside it; returns this directory."""
    for directory in directories:
        (tmp_path / directory).mkdir(parents=True)
    return tmp_path / "control-plane"


@pytest.fixture(autouse=True)
def _siblings_not_required(monkeypatch):
    monkeypatch.delenv(siblings.SIBLINGS_ENV, raising=False)


def test_the_names_are_the_directories_of_the_repository():
    assert siblings.THIS == "control-plane"
    assert siblings.SIBLINGS == (
        "admin-console", "core-gateway", "kb-uploader", "kb-connectors", "mcp-registry", "skill-runner",
    )


def test_a_sibling_is_its_directory_beside_this_one(tmp_path):
    repo = _beside(tmp_path, "control-plane", "admin-console")
    assert siblings.sibling("admin-console", repo) == tmp_path / "admin-console"
    assert siblings.place("core-gateway", repo) == tmp_path / "core-gateway"


def test_an_old_repository_name_is_not_a_sibling(tmp_path):
    repo = _beside(tmp_path, "control-plane", "brutor-gateway-admin")
    assert siblings.sibling("admin-console", repo) is None


def test_a_file_that_is_not_a_directory_is_not_the_sibling(tmp_path):
    repo = _beside(tmp_path, "control-plane")
    (tmp_path / "admin-console").write_text("not a checkout\n")
    assert siblings.sibling("admin-console", repo) is None


def test_an_absent_sibling_skips_and_the_skip_names_the_place(tmp_path):
    repo = _beside(tmp_path, "control-plane")
    assert siblings.sibling("admin-console", repo) is None
    with pytest.raises(pytest.skip.Exception) as skipped:
        siblings.sibling_file("admin-console", "src/lib/x.ts", repo)
    assert str(tmp_path / "admin-console" / "src/lib/x.ts") in str(skipped.value)
    # Raised inside a test it skips that test; a module-level lookup would
    # hide every other test of its file.
    assert skipped.value.allow_module_level is False


@pytest.mark.parametrize("value", ["", "optional"])
def test_unset_or_optional_an_absent_sibling_is_skipped(tmp_path, monkeypatch, value):
    monkeypatch.setenv(siblings.SIBLINGS_ENV, value)
    with pytest.raises(pytest.skip.Exception):
        siblings.sibling_file("admin-console", "src/lib/x.ts", _beside(tmp_path, "control-plane"))


def test_where_every_sibling_is_required_an_absent_one_fails(tmp_path, monkeypatch):
    """The private repository's CI: every component is there, so a guard
    that finds nothing to read is broken, not skipped."""
    monkeypatch.setenv(siblings.SIBLINGS_ENV, "required")
    repo = _beside(tmp_path, "control-plane")
    with pytest.raises(pytest.fail.Exception) as failed:
        siblings.sibling_file("admin-console", "src/lib/x.ts", repo)
    assert str(tmp_path / "admin-console" / "src/lib/x.ts") in str(failed.value)
    assert "BRUTOR_TEST_SIBLINGS=required" in str(failed.value)
    with pytest.raises(pytest.fail.Exception):
        siblings.repository_file("editions.yaml", repo)
    with pytest.raises(pytest.fail.Exception):
        siblings.absent("anything a test reads")


def test_a_value_the_helper_does_not_know_is_an_error(monkeypatch):
    monkeypatch.setenv(siblings.SIBLINGS_ENV, "sometimes")
    with pytest.raises(ValueError, match="BRUTOR_TEST_SIBLINGS=sometimes"):
        siblings.absent("anything")


def test_a_sibling_without_the_file_fails_and_does_not_skip(tmp_path):
    """The sibling is there and the file the test reads is not: the file was
    moved or renamed, and a test that skipped would stop checking anything."""
    repo = _beside(tmp_path, "control-plane", "admin-console/src/lib")
    with pytest.raises(AssertionError, match="admin-console/src/lib/x.ts"):
        siblings.sibling_file("admin-console", "src/lib/x.ts", repo)
    (tmp_path / "admin-console" / "src" / "lib" / "x.ts").write_text("export {}\n")
    assert siblings.sibling_file("admin-console", "src/lib/x.ts", repo) == tmp_path / "admin-console/src/lib/x.ts"


def test_an_unknown_sibling_is_an_error(tmp_path):
    with pytest.raises(KeyError, match="no sibling is called"):
        siblings.sibling("portal", _beside(tmp_path, "control-plane"))


def test_a_repository_file_is_at_the_root_above_this_directory(tmp_path):
    repo = _beside(tmp_path, "control-plane")
    with pytest.raises(pytest.skip.Exception) as skipped:
        siblings.repository_file("editions.yaml", repo)
    assert str(tmp_path / "editions.yaml") in str(skipped.value)
    (tmp_path / "editions.yaml").write_text("services: {}\n")
    assert siblings.repository_file("editions.yaml", repo) == tmp_path / "editions.yaml"


def test_the_git_root_is_the_repositorys_root_above_this_directory(tmp_path):
    (tmp_path / "mono" / ".git").mkdir(parents=True)
    repo = tmp_path / "mono" / "control-plane"
    (repo / "tests").mkdir(parents=True)
    assert siblings.git_root(repo) == tmp_path / "mono"
    assert siblings.git_root(repo / "tests") == tmp_path / "mono"


def test_a_git_file_marks_a_root_too(tmp_path):
    """A worktree or a submodule has a `.git` file, not a directory."""
    repo = _beside(tmp_path, "control-plane")
    (repo / ".git").write_text("gitdir: /elsewhere\n")
    assert siblings.git_root(repo) == repo


def test_no_git_root_is_none_and_says_where_it_looked(tmp_path):
    repo = _beside(tmp_path, "control-plane")
    # tmp_path is not inside a git work tree on any machine this runs on;
    # the walk stops at the filesystem root.
    assert siblings.git_root(repo) is None
    assert siblings.no_git_root(repo) == f"no .git at {repo} or at any directory above it: what is tracked cannot be asked"


def test_the_repository_is_recognised_by_its_root_and_this_directorys_name(tmp_path):
    (tmp_path / "mono" / ".git").mkdir(parents=True)
    repo = tmp_path / "mono" / "control-plane"
    repo.mkdir()
    assert siblings.monorepo_root(repo) == tmp_path / "mono"
    # A directory of this name that is its own repository is not one.
    (tmp_path / "alone" / "control-plane" / ".git").mkdir(parents=True)
    assert siblings.monorepo_root(tmp_path / "alone" / "control-plane") is None
    # A directory of another name inside some repository is not one.
    other = tmp_path / "mono" / "elsewhere"
    other.mkdir()
    assert siblings.monorepo_root(other) is None


def test_this_checkout_is_in_the_repository_layout():
    """This directory is `control-plane/` of a repository: the root above it
    holds `.git` and `editions.yaml`."""
    root = siblings.monorepo_root()
    if root is None:
        siblings.absent(f"{siblings.REPO} is not the control-plane/ directory of a git repository")
    assert (root / "editions.yaml").is_file()
