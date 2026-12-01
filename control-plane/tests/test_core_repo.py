# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The parity guards read the core at its committed HEAD.

A guard that compares this repository with the gateway's source read the
gateway's working tree, so it went red while somebody was half-way through
an edit there and compared against a core nobody had committed. It reads the
commit now: `tests/core_repo.py` exports the paths the tests read from `HEAD`
of the checkout and falls back to the tree only where there is no git
repository. The core is `core-gateway/` beside this directory, and
`BRUTOR_CORE_REPO` overrides that: not there, a test that reads the core is
skipped and the reason names the place, or, where every sibling is required
(`BRUTOR_TEST_SIBLINGS=required`), it fails.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from tests import core_repo, siblings

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def _git(cwd, *args):
    done = subprocess.run(
        ["git", "-C", str(cwd), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    assert done.returncode == 0, f"git {' '.join(args)} in {cwd}: {done.stderr.strip()}"


@pytest.fixture()
def tmp_path():
    """A directory of the test's own, made and removed here, never under pytest's shared base
    directory: the sessions of one user share that, and a session's numbered directory was
    removed under a test of this module that was running git in it (both suites at once)."""
    with tempfile.TemporaryDirectory(prefix="brutor-core-repo-test-") as made:
        yield Path(made).resolve()


@pytest.fixture(autouse=True)
def _siblings_not_required(monkeypatch):
    monkeypatch.delenv(siblings.SIBLINGS_ENV, raising=False)


@pytest.fixture()
def checkout(tmp_path, monkeypatch):
    repo = tmp_path / "core"
    (repo / "src" / "services").mkdir(parents=True)
    (repo / "tests" / "fixtures").mkdir(parents=True)
    (repo / "src" / "services" / "providers.rs").write_text("committed\n")
    (repo / "tests" / "fixtures" / "f.json").write_text("{}\n")
    monkeypatch.setenv("BRUTOR_CORE_REPO", str(repo))
    monkeypatch.setattr(core_repo, "_resolved", {})
    return repo


def _commit(repo):
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "one")
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, stdout=subprocess.PIPE
    ).stdout.decode().strip()


def test_a_git_checkout_is_read_at_its_committed_head_not_its_working_tree(checkout):
    head = _commit(checkout)
    # Somebody is editing the core: a changed file, a new one, a deleted one.
    (checkout / "src" / "services" / "providers.rs").write_text("half an edit\n")
    (checkout / "src" / "services" / "new.rs").write_text("uncommitted\n")
    (checkout / "tests" / "fixtures" / "f.json").unlink()

    assert core_repo.core_source("services", "providers.rs").read_text() == "committed\n"
    assert not core_repo.core_source("services", "new.rs").exists()
    assert (core_repo.core_repo_path() / "tests" / "fixtures" / "f.json").read_text() == "{}\n"
    # Not the checkout itself, and the message names the commit.
    assert core_repo.core_repo_path() != checkout
    assert head in core_repo.core_revision()
    assert str(checkout) in core_repo.core_revision()


def test_a_directory_that_is_not_a_git_checkout_is_read_as_it_is(checkout):
    assert core_repo.core_repo_path() == checkout
    assert core_repo.core_source("services", "providers.rs").read_text() == "committed\n"
    assert "not a git checkout" in core_repo.core_revision()


def test_a_plain_directory_inside_another_repository_is_not_taken_for_a_checkout(checkout, tmp_path, monkeypatch):
    # The core unpacked into a directory of some other repository: that
    # repository's HEAD is not the core's.
    _commit(tmp_path)
    (checkout / "src" / "services" / "providers.rs").write_text("the unpacked tree\n")
    assert core_repo.core_repo_path() == checkout
    assert core_repo.core_source("services", "providers.rs").read_text() == "the unpacked tree\n"


def test_a_directory_of_this_checkouts_own_repository_is_read_at_its_head(tmp_path, monkeypatch):
    """The repository: the core is `core-gateway/`, a directory of the same
    checkout as this one (`control-plane/`), and `.git` is at their common
    root. What is read is that repository's committed HEAD; the variable is
    not needed to find it."""
    root = tmp_path / "public"
    core = root / "core-gateway"
    (core / "src" / "services").mkdir(parents=True)
    (core / "tests" / "fixtures").mkdir(parents=True)
    (root / "control-plane").mkdir()
    (core / "src" / "services" / "providers.rs").write_text("committed\n")
    (core / "tests" / "fixtures" / "f.json").write_text("{}\n")
    (root / "control-plane" / "x.py").write_text("\n")
    head = _commit(root)
    (core / "src" / "services" / "providers.rs").write_text("half an edit\n")
    (core / "src" / "services" / "new.rs").write_text("uncommitted\n")
    monkeypatch.delenv("BRUTOR_CORE_REPO", raising=False)
    monkeypatch.setattr(core_repo, "_resolved", {})
    monkeypatch.setattr(core_repo, "THIS_CHECKOUT", root / "control-plane")

    assert core_repo.core_source("services", "providers.rs").read_text() == "committed\n"
    assert not core_repo.core_source("services", "new.rs").exists()
    assert (core_repo.core_repo_path() / "tests" / "fixtures" / "f.json").read_text() == "{}\n"
    # The export holds the core's paths at its top, not under core-gateway/.
    assert not (core_repo.core_repo_path() / "core-gateway").exists()
    assert core_repo.core_repo_path() != core
    assert head in core_repo.core_revision()
    assert str(core) in core_repo.core_revision()


def test_the_directories_of_this_module_are_its_own(tmp_path, tmp_path_factory):
    """Not under pytest's shared base directory: many pytest sessions of one user run at once
    (both suites, other checkouts) and a session's numbered directory has been removed under a
    test that was still running git in it."""
    base = tmp_path_factory.getbasetemp().resolve()
    assert base not in tmp_path.resolve().parents


def test_the_override_says_where_the_core_is(checkout):
    assert core_repo.core_checkout_path() == checkout


def test_a_variable_that_names_no_directory_fails(tmp_path, monkeypatch):
    """Given and not there: a failure, never a skip. A parity guard pointed
    at nothing must not pass by skipping."""
    monkeypatch.setenv("BRUTOR_CORE_REPO", str(tmp_path / "nowhere"))
    monkeypatch.setattr(core_repo, "_resolved", {})
    with pytest.raises(AssertionError, match="BRUTOR_CORE_REPO="):
        core_repo.core_source("services", "providers.rs")


@pytest.mark.parametrize("value", [None, "", "   "])
def test_without_the_variable_the_core_is_core_gateway_beside_this_directory(tmp_path, monkeypatch, value):
    """The default is the one layout: `core-gateway/` beside `control-plane/`.
    Not there, a test that reads it is skipped and the reason names the
    place; where every sibling is required, it fails."""
    if value is None:
        monkeypatch.delenv("BRUTOR_CORE_REPO", raising=False)
    else:
        monkeypatch.setenv("BRUTOR_CORE_REPO", value)
    monkeypatch.setattr(core_repo, "_resolved", {})
    this = tmp_path / "control-plane"
    this.mkdir()
    monkeypatch.setattr(core_repo, "THIS_CHECKOUT", this)
    reads = (core_repo.core_checkout_path, core_repo.core_repo_path, core_repo.core_revision,
             lambda: core_repo.core_source("services", "providers.rs"))
    for read in reads:
        with pytest.raises(pytest.skip.Exception) as skipped:
            read()
        assert str(tmp_path / "core-gateway") in str(skipped.value)
        # Raised inside a test, it skips that test; at import time it is an
        # error, not a skipped module: a module-level read would hide every
        # other test of the file.
        assert skipped.value.allow_module_level is False
    assert core_repo.core_checkout_or_none() is None

    monkeypatch.setenv(siblings.SIBLINGS_ENV, "required")
    for read in reads:
        with pytest.raises(pytest.fail.Exception, match="BRUTOR_TEST_SIBLINGS=required"):
            read()
    monkeypatch.delenv(siblings.SIBLINGS_ENV)

    (tmp_path / "core-gateway" / "src" / "services").mkdir(parents=True)
    (tmp_path / "core-gateway" / "src" / "services" / "providers.rs").write_text("beside\n")
    assert core_repo.core_checkout_path() == tmp_path / "core-gateway"
    assert core_repo.core_source("services", "providers.rs").read_text() == "beside\n"


def test_no_test_writes_the_path_of_the_core():
    """`tests/core_repo.py` is the one place that says where the core is
    (through `tests/siblings.py`): no file of either test tree, no script,
    spells a path to it, under its directory's name or an old one."""
    import ast
    import tokenize

    from tests.source_trees import REPO, test_sources

    old = "brutor-gateway" + "-core"
    beside = "../" + "core-gateway"
    spelt = []
    files = [*test_sources(), *sorted((REPO / "scripts").rglob("*.py")), REPO / "conftest.py"]
    for path in files:
        if "__pycache__" in path.parts or not path.is_file():
            continue
        with path.open(encoding="utf-8") as handle:
            for token in tokenize.generate_tokens(handle.readline):
                if token.type != tokenize.STRING:
                    continue
                try:
                    value = ast.literal_eval(token.string)
                except (ValueError, SyntaxError):
                    continue
                if isinstance(value, str) and (
                    value == old or f"../{old}" in value or value.endswith(f"/{old}") or beside in value
                ):
                    spelt.append(f"{path.relative_to(REPO)}:{token.start[0]}")
    assert spelt == []


def test_the_real_core_is_read_at_head():
    """The core, when it is in a git checkout: what the
    guards read is a commit, whatever the working tree looks like. The export
    is made once per run, at the HEAD of the moment; somebody may commit to the
    core while a long run is going, so the commit read is the one the export
    names, and it is HEAD or behind it."""
    import re

    checkout = core_repo.core_checkout_path()
    # `.git` is at the root above `core-gateway/` and this directory alike,
    # or the core's own where the variable names a checkout of its own.
    if siblings.git_root(checkout) is None:
        siblings.absent(siblings.no_git_root(checkout))
    if subprocess.run(["git", "-C", str(checkout), "rev-parse", "--verify", "-q", "HEAD"],
                      stdout=subprocess.DEVNULL, check=False).returncode != 0:
        pytest.skip(f"the git work tree {checkout} is in has no commit yet: there is no HEAD to read")
    named = re.search(r"commit ([0-9a-f]{40})", core_repo.core_revision())
    assert named, core_repo.core_revision()
    commit = named.group(1)
    subprocess.run(["git", "-C", str(checkout), "merge-base", "--is-ancestor", commit, "HEAD"], check=True)
    committed = subprocess.run(
        ["git", "-C", str(checkout), "show", f"{commit}:./src/services/providers.rs"], check=True, stdout=subprocess.PIPE
    ).stdout
    assert core_repo.core_source("services", "providers.rs").read_bytes() == committed
