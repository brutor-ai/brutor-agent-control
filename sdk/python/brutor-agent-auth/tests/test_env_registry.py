# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The environment registry: the only reader of the environment, and its generated JSON file."""

from __future__ import annotations

import json
import re
from pathlib import Path

from brutor.auth import _env

PACKAGE = Path(__file__).resolve().parents[1]
SRC = PACKAGE / "src" / "brutor" / "auth"
READS = re.compile(r"os\.environ|os\.getenv|getenv\(|environ\[|environ\.get")


def test_the_json_file_equals_the_registry() -> None:
    path = PACKAGE / "env_registry.json"
    assert path.is_file(), "run scripts/env_registry.py"
    assert path.read_text(encoding="utf-8") == _env.registry_json()
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert [v["name"] for v in doc["variables"]] == list(_env.VARIABLES)
    assert all(v["description"] for v in doc["variables"])


def test_only_the_registry_reads_the_environment() -> None:
    offenders = [
        p.name for p in SRC.glob("*.py") if p.name != "_env.py" and READS.search(p.read_text(encoding="utf-8"))
    ]
    assert offenders == []


def test_every_variable_the_code_names_is_registered() -> None:
    named: set[str] = set()
    for p in SRC.glob("*.py"):
        for m in re.finditer(r"\"((?:BRUTOR|SPIFFE|ACTIONS|IDENTITY|AWS)_[A-Z0-9_]+)\"", p.read_text(encoding="utf-8")):
            named.add(m.group(1))
    assert named <= set(_env.VARIABLES), sorted(named - set(_env.VARIABLES))
    # And nothing registered is unused.
    assert set(_env.VARIABLES) <= named
