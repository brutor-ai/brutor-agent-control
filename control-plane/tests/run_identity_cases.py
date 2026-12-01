# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The gateway's shared run-identity cases, read from its committed HEAD.

`tests/fixtures/run_identity_cases.json` in the core is the one statement of
how a run handle is sealed and read, how a run's principal is named, and
what run continuity an AI System's chain asks for. The core runs every
section; the control plane runs the sections it implements too
(`test_run_principal.py`, `test_run_continuity.py`, `test_run_handle.py`),
so the two implementations give one answer. Read inside a test, never at
import time (`tests/core_repo.py`).
"""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any, Dict, List

import pytest

from tests.core_repo import core_repo_path, core_revision

SCHEMA = "brutor/run-identity-cases/1"
#: The control plane's side of a case: a case marked for other sides only
#: is the gateway's alone.
SIDE = "control"


@lru_cache(maxsize=1)
def cases() -> Dict[str, Any]:
    path = core_repo_path() / "tests" / "fixtures" / "run_identity_cases.json"
    if not path.is_file():
        pytest.fail(f"the run-identity cases are not at {path} ({core_revision()})")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["schema"] == SCHEMA, f"{path}: schema {data.get('schema')!r} ({core_revision()})"
    return data


def section(name: str) -> List[Dict[str, Any]]:
    """The cases of `name` that this side runs."""
    rows = cases()[name]
    assert rows, f"{name} is empty ({core_revision()})"
    return [c for c in rows if SIDE in c.get("sides", [SIDE, "core"])]


def constants() -> Dict[str, Any]:
    return cases()["constants"]
