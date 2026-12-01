# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Where the other components are, and where git is: the one place a test of
this repository looks for either.

This directory is `control-plane/` in a repository whose other components
are its sibling directories (`admin-console/`, `core-gateway/`, `skill-runner/`), with `.git`
at the repository's root above. The public repository and the
Enterprise one have that layout; the Enterprise-only components
(`kb-uploader/`, `kb-connectors/`, `mcp-registry/`) are only in the second.

A sibling is its directory beside this one, and only that. Where it is not
there, the test that reads it is skipped and the skip names the place, except
where the run says every sibling is required (`BRUTOR_TEST_SIBLINGS=required`,
the private repository's CI): there an absent sibling fails the test, so no
guard reads nothing and passes. Where the sibling is there and the file the
test reads is not, the test fails: a moved file would otherwise stop being
checked.

The git root is the nearest directory, this one or above, that holds
`.git` (a directory, or a file for a worktree). A test that asks git what
is tracked runs where there is one.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import NoReturn, Optional, Tuple

import pytest

REPO = Path(__file__).resolve().parents[1]

# This directory's name in the repository.
THIS = "control-plane"

# Each sibling a test reads, by its directory in the repository.
SIBLINGS: Tuple[str, ...] = (
    "admin-console", "core-gateway", "kb-uploader", "kb-connectors", "mcp-registry", "skill-runner",
)

SIBLINGS_ENV = "BRUTOR_TEST_SIBLINGS"


def required() -> bool:
    """True where the run says every sibling is there (`BRUTOR_TEST_SIBLINGS=required`).
    Unset or `optional`, an absent sibling is skipped; any other value is an error."""
    value = os.environ.get(SIBLINGS_ENV, "").strip()
    if value not in ("", "optional", "required"):
        raise ValueError(f"{SIBLINGS_ENV}={value} is neither optional nor required")
    return value == "required"


def absent(reason: str) -> NoReturn:
    """What a test does when what it reads is not there: skip and say why,
    or, where every sibling is required, fail."""
    if required():
        pytest.fail(f"{reason} ({SIBLINGS_ENV}=required: everything a test reads must be there)", pytrace=False)
    pytest.skip(reason)


def place(name: str, repo: Path = REPO) -> Path:
    """Where the sibling `name` is: its directory beside `repo`."""
    if name not in SIBLINGS:
        raise KeyError(f"no sibling is called {name!r}: one of {', '.join(sorted(SIBLINGS))}")
    return Path(repo).parent / name


def sibling(name: str, repo: Path = REPO) -> Optional[Path]:
    """The sibling `name` when its place is a directory, else None."""
    path = place(name, repo)
    return path if path.is_dir() else None


def sibling_file(name: str, relative: str, repo: Path = REPO) -> Path:
    """The file `relative` of the sibling `name`. When the sibling is not
    there, the calling test is `absent` (the reason names the place); when
    the sibling is there and the file is not, it fails."""
    root = sibling(name, repo)
    if root is None:
        absent(f"{name} is not beside this directory: {relative} was looked for at {place(name, repo) / relative}")
    path = root / relative
    assert path.is_file(), f"{name} is at {root} and has no {relative}: {path} does not exist"
    return path


def git_root(start: Path = REPO) -> Optional[Path]:
    """The nearest directory, `start` or above, that holds `.git`; None where
    there is none."""
    start = Path(start).resolve()
    return next((directory for directory in (start, *start.parents) if (directory / ".git").exists()), None)


def no_git_root(start: Path = REPO) -> str:
    """What a test that needs git says when `git_root(start)` is None."""
    return f"no .git at {Path(start).resolve()} or at any directory above it: what is tracked cannot be asked"


def monorepo_root(repo: Path = REPO) -> Optional[Path]:
    """The repository's root when `repo` is its `control-plane/` directory
    (the git root is the directory above, and this directory has that name);
    None otherwise."""
    repo = Path(repo).resolve()
    root = git_root(repo)
    if root is not None and root == repo.parent and repo.name == THIS:
        return root
    return None


def repository_file(relative: str, repo: Path = REPO) -> Path:
    """The file `relative` at the repository's root, the directory above
    `repo` (`editions.yaml`). Not there (this directory copied out alone),
    the calling test is `absent`."""
    path = Path(repo).parent / relative
    if not path.is_file():
        absent(f"{relative} is not at the repository root above this directory: {path} does not exist")
    return path


def beside_repository(name: str, variable: str, repo: Path = REPO) -> Path:
    """A separate repository checked out beside this one's root (the licence
    library, the docs site): where `variable` says, else `<root>/../<name>`,
    the root being the directory above `repo`. Whether it is there is the
    caller's question."""
    value = os.environ.get(variable, "").strip()
    return Path(value) if value else Path(repo).resolve().parent.parent / name


def repository_module(relative: str, repo: Path = REPO):
    """The Python file `relative` at the repository root (`scripts/...`),
    imported once under its file name. Not there: the calling test is
    `absent`."""
    import importlib.util
    import sys

    path = repository_file(relative, repo)
    name = Path(relative).stem
    loaded = sys.modules.get(name)
    if loaded is not None and Path(getattr(loaded, "__file__", "")).resolve() == path.resolve():
        return loaded
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, path
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module
