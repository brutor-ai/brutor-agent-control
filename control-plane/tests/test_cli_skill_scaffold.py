# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The Brutor CLI's skill side, held to this package's one definition of the
format: the skill `brutor skills init` writes conforms (the format package
reads it with no diagnostic), and the archive limits the CLI checks locally
before it sends a zip are this package's numbers.

The CLI never re-implements the format (`skills validate` calls
`POST /v1/admin/agent-skills/conformance`); these tests keep its two local
copies, a template and a table of limits, from drifting.
"""

from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path

import pytest

from app.constants import agent_skill as limits
from app.services.agent_skill_format import archive

CLI = Path(__file__).resolve().parents[2] / "cli" / "crates" / "brutor-cli" / "src"
TEMPLATE = CLI / "commands" / "skill_template"
ARCHIVE_RS = CLI / "skill_archive.rs"


def _scaffold(name: str, description: str, version: str) -> dict:
    """The files `skills init` writes, rendered as the CLI renders them
    (`commands/skills.rs`, `scaffold`): placeholders replaced, the
    description's `\\` and `"` escaped."""
    escaped = description.replace("\\", "\\\\").replace('"', '\\"')
    md = (TEMPLATE / "SKILL.md").read_text(encoding="utf-8")
    md = md.replace("{{description}}", escaped).replace("{{name}}", name)
    side = (TEMPLATE / "brutor.skill.yaml").read_text(encoding="utf-8").replace("{{version}}", version)
    return {"SKILL.md": md, "brutor.skill.yaml": side}


def _zip_of(folder: str, files: dict) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for path, text in files.items():
            zf.writestr(f"{folder}/{path}", text)
    return buffer.getvalue()


@pytest.mark.parametrize(
    "name,description,version",
    [
        ("pdf-tools", "Describe what this skill does and when an agent should use it.", "1.0.0"),
        ("a", 'Fill "PDF" forms \\ and nothing else: not --- a fence', "0.1.0"),
        ("x" * 64, "d", "10.20.30"),
    ],
)
def test_the_scaffold_conforms(name, description, version):
    files = _scaffold(name, description, version)
    inspection = archive.inspect_archive(_zip_of(name, files), f"{name}.zip")
    assert inspection.diagnostics == []
    [skill] = inspection.skills
    assert [d.to_dict() for d in skill.diagnostics] == []
    assert skill.conforms
    assert skill.skill_md.fields.name == name
    assert skill.skill_md.fields.description == description
    assert skill.settings.version == version


def test_the_scaffold_is_refused_for_a_name_the_specification_refuses():
    # The CLI leaves the name rules to the server: this is what `validate` reports.
    files = _scaffold("PDF_Tools", "d", "1.0.0")
    inspection = archive.inspect_archive(_zip_of("PDF_Tools", files), "PDF_Tools.zip")
    [skill] = inspection.skills
    assert not skill.conforms
    assert any(d.rule.startswith("name.") for d in skill.diagnostics)


def _rust_limits() -> dict:
    text = ARCHIVE_RS.read_text(encoding="utf-8")
    block = re.search(r"pub const PRODUCT: ArchiveLimits = ArchiveLimits \{(.*?)\};", text, re.S)
    assert block, "ArchiveLimits::PRODUCT not found in skill_archive.rs"
    return {k: int(v.replace("_", "")) for k, v in re.findall(r"(\w+): ([0-9_]+),", block.group(1))}


def test_the_clis_local_limits_are_this_packages():
    assert _rust_limits() == {
        "archive_bytes": limits.ARCHIVE_MAX_BYTES,
        "archive_entries": limits.ARCHIVE_MAX_ENTRIES,
        "archive_skills": limits.ARCHIVE_MAX_SKILLS,
        "skill_files": limits.SKILL_MAX_FILES,
        "skill_bytes": limits.SKILL_MAX_BYTES,
        "file_bytes": limits.FILE_MAX_BYTES,
        "path_segments": limits.PATH_MAX_SEGMENTS,
    }
