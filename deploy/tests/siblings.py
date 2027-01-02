# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Reading what another component says.

Some tests here hold the packages to what a component says (the messages the
gateway and the control plane print, their variable registries, the chart's
images). The components are directories of this repository:
`sibling_text("control-plane", "app/env_vars.py")` is the file
`control-plane/app/env_vars.py` at this repository's `HEAD`
(`git show HEAD:control-plane/app/env_vars.py`). What is compared is what is
COMMITTED, so an edit in progress elsewhere in the tree does not turn the
package tests red. Without a checkout (an unpacked archive) the file is read
from disk.

A few repositories stay separate and are read beside this one, at their own
`HEAD`: `brutor-license` (`BRUTOR_LICENSE_REPO`), `brutor-ai-docs`
(`BRUTOR_DOCS_DIR`), `brutor-demo-system` (`BRUTOR_DEMO_SYSTEM_REPO`) and
`brutor-mcp-app-map` (`BRUTOR_MCP_APP_MAP_REPO`); each defaults to
`<root>/../<name>`. A test that reads another separate repository adds it
with `add_outside(name, variable)` (the Enterprise package tests add theirs in
a module of their own, which the Community export leaves out).

None when the directory or the file is not there: the caller calls
`absent(...)`, which skips and says why. `BRUTOR_TEST_SIBLINGS=required`
turns every such skip into a failure, so no check passes by reading nothing.

A test that runs a host tool (`docker compose`, `bash`, `git`) carries
`needs(...)`: conftest.py checks the mark before the test, and a missing tool
is `absent` too.

`BRUTOR_SIBLINGS=worktree` reads the working tree instead of `HEAD`: for a
change made in a package and a component at once, before it is committed.
"""

from __future__ import annotations

import functools
import os
import shutil
import subprocess
from pathlib import Path
from typing import NoReturn, Optional

import pytest

# The repository root: deploy/tests/ is two levels below it.
ROOT = Path(__file__).resolve().parents[2]
WORKTREE = "worktree"

# The components the package tests read, by their directory in this repository.
COMPONENTS = (
    "core-gateway", "control-plane", "admin-console", "user-portal", "skill-runner",
    "kb-uploader", "kb-connectors", "mcp-registry", "witness", "package",
)

# The repositories that stay separate, and the variable that names each.
OUTSIDE = {
    "brutor-license": "BRUTOR_LICENSE_REPO",
    "brutor-ai-docs": "BRUTOR_DOCS_DIR",
    "brutor-demo-system": "BRUTOR_DEMO_SYSTEM_REPO",
    "brutor-mcp-app-map": "BRUTOR_MCP_APP_MAP_REPO",
}


def add_outside(name: str, variable: str) -> None:
    """Read the separate repository `name` beside this one too, at `variable`
    (else `<root>/../<name>`)."""
    if OUTSIDE.get(name, variable) != variable:
        raise ValueError(f"{name} is read at {OUTSIDE[name]}, not {variable}")
    OUTSIDE[name] = variable


def reads_worktree() -> bool:
    return os.environ.get("BRUTOR_SIBLINGS", "").strip().lower() == WORKTREE


def required() -> bool:
    return os.environ.get("BRUTOR_TEST_SIBLINGS", "").strip().lower() == "required"


def absent(reason: str) -> NoReturn:
    """Skip a test whose input is not there; fail instead under
    BRUTOR_TEST_SIBLINGS=required."""
    if required():
        pytest.fail(f"BRUTOR_TEST_SIBLINGS=required: {reason}", pytrace=False)
    pytest.skip(reason)


# The host tools a test may run, each with the command that shows it is there.
TOOLS = {
    "bash": ("bash", "--version"),
    "sh": ("sh", "-c", "true"),
    "python3": ("python3", "--version"),
    "git": ("git", "--version"),
    "pwsh": ("pwsh", "-NoProfile", "-Command", "exit 0"),
    "docker compose": ("docker", "compose", "version"),
}


@functools.cache
def tool_there(name: str) -> bool:
    """Whether the host tool `name` (a key of TOOLS) runs."""
    command = TOOLS[name]
    if shutil.which(command[0]) is None:
        return False
    try:
        return subprocess.run(list(command), capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def needs(*names: str) -> pytest.MarkDecorator:
    """The mark of a test that runs the host tools `names`: checked before the
    test (conftest.py, `check_tools`)."""
    unknown = [name for name in names if name not in TOOLS]
    if unknown or not names:
        raise KeyError(f"no host tool is called {', '.join(unknown) or '(none given)'}: one of {', '.join(TOOLS)}")
    return pytest.mark.needs_tools(*names)


def check_tools(names) -> None:
    """A missing tool of `names` makes the test `absent`."""
    missing = [name for name in names if not tool_there(name)]
    if missing:
        absent(f"{' and '.join(missing)} {'is' if len(missing) == 1 else 'are'} not installed: the test runs it")


def _is_checkout(root: Path) -> bool:
    return (root / ".git").exists() and shutil.which("git") is not None


def outside_root(name: str) -> Optional[Path]:
    """Where a separate repository is: its variable, else beside this one.
    None when it is not there."""
    if name not in OUTSIDE:
        raise KeyError(f"{name} is not a repository read beside this one ({', '.join(OUTSIDE)})")
    given = os.environ.get(OUTSIDE[name], "").strip()
    root = Path(given).expanduser() if given else ROOT.parent / name
    return root if root.is_dir() else None


def _read(root: Path, path: str) -> Optional[str]:
    if _is_checkout(root) and not reads_worktree():
        shown = subprocess.run(
            ["git", "-C", str(root), "show", f"HEAD:{path}"],
            capture_output=True, text=True, timeout=30,
        )
        return shown.stdout if shown.returncode == 0 else None
    file = root / path
    return file.read_text() if file.is_file() else None


def outside_commit(name: str, ref: str) -> Path:
    """The checkout of the separate repository `name`, which must hold the
    commit `ref` (the one this repository pins it at): `absent` when it is
    not there or does not have that commit."""
    root = outside_root(name)
    if root is None:
        absent(f"{name} is not beside this repository ({OUTSIDE[name]})")
    if not _is_checkout(root):
        absent(f"{root} is not a git checkout: {name} is read at the commit this repository pins, {ref}")
    there = subprocess.run(["git", "-C", str(root), "cat-file", "-e", f"{ref}^{{commit}}"],
                           capture_output=True, timeout=30)
    if there.returncode != 0:
        absent(f"{root} does not have commit {ref}, the one this repository pins {name} at: fetch it")
    return root


def outside_text_at(name: str, ref: str, path: str) -> Optional[str]:
    """The text of `path` in the separate repository `name` at the commit
    `ref`; None when that commit has no such file."""
    root = outside_commit(name, ref)
    shown = subprocess.run(["git", "-C", str(root), "show", f"{ref}:{path}"],
                           capture_output=True, text=True, timeout=30)
    return shown.stdout if shown.returncode == 0 else None


def sibling_text(name: str, path: str) -> Optional[str]:
    """The committed text of `path` in the component directory `name` of this
    repository, or in the separate repository `name`. None when not there."""
    if name in COMPONENTS:
        if not (ROOT / name).is_dir() and not _is_checkout(ROOT):
            return None
        return _read(ROOT, f"{name}/{path}")
    root = outside_root(name)
    return None if root is None else _read(root, path)
