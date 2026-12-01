# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Registration scanning has no switch.

An upstream server's tool metadata is checked against the built-in baseline
on every discovery, whatever guardrail configuration the tenant has. The
guardrail surface `mcp_registration` that used to switch it on (together
with the prompt-injection check) is deleted everywhere: the configuration
column and API field, the Policy-as-Code bundle, the console's surface
table and the seeds. This guard holds that: no source file of the control
plane (both editions) or of the console names it again.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MONO = REPO.parent
ROOTS = (
    REPO / "app",
    REPO / "enterprise" / "brutor_enterprise",
    MONO / "admin-console" / "src",
    MONO / "admin-console" / "enterprise" / "src",
)
SWITCH = re.compile(r"mcp_registration|mcpRegistration|MCP registration", re.IGNORECASE)
SKIP_PARTS = {"generated", "__tests__", "node_modules", "fixtures"}


def _sources():
    for root in ROOTS:
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if path.suffix not in {".py", ".ts", ".tsx"} or SKIP_PARTS & set(path.parts):
                continue
            yield path


def test_the_sources_are_found():
    names = {p.name for p in _sources()}
    assert "app.py" in names and "GuardrailForm.tsx" in names


def test_no_source_names_the_registration_switch():
    found = []
    for path in _sources():
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if SWITCH.search(line):
                found.append(f"{path.relative_to(MONO).as_posix()}:{n}: {line.strip()}")
    assert found == []
