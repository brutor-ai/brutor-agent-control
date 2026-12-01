# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The export's one layout (`app/services/agent_skill_format/bundle.py`).

* `<name>/SKILL.md` is the stored canonical SKILL.md, byte for byte; every
  file is at `<name>/<stored path>`, its bytes (a base64 asset decoded);
  `<name>/brutor.skill.yaml` is the version's settings (admin export only).
* Entries sorted by path; one fixed timestamp, mode 0644: the same version
  zips to the same bytes, and the bundle hash is stable.
* Nothing in SKILL.md names the tenant, the row, the export time or the
  product; a version without a canonical SKILL.md, a corrupt stored asset or
  a stored path not in its normal form is refused, never patched over.
"""

from __future__ import annotations

import io
from dataclasses import replace
import os
import zipfile

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import pytest

import app.database.models  # noqa: F401 — registers all tables
from app.constants.agent_skill import SkillStatus
from app.database.models.agent_skill import AgentSkill
from app.services.agent_skill_format import bundle
from app.services.agent_skill_format.sidecar import SIDECAR_FILENAME, check_sidecar


def _skill(**over) -> AgentSkill:
    fields = dict(
        id="skill-01J", tenant_id="tenant-secret", name="incident-report", description="Write the report.",
        license="MIT", compatibility="Requires git", allowed_tools="Bash(git:*) Read",
        skill_metadata={"author": "ops"}, skill_md_content="# Incident\n\nSteps.\n", skill_md_hash="h",
        version="1.4.0", status=SkillStatus.PUBLISHED, risk_classes=["read_only"],
        egress_allowlist=[{"host": "api.example.com", "ports": [443]}],
        gateway_config={"approval_required": True, "tags": ["ops"]},
    )
    fields.update(over)
    skill = AgentSkill(**fields)
    skill.skill_md = skill.render_skill_md()
    return skill


FILES = [
    ("scripts/run.py", "print('hi')\n", "utf-8"),
    ("references/CHANGELOG.md", "v1\n", "utf-8"),
    ("assets/logo.png", "iVBORw0KGgo=", "base64"),
    ("scripts/office/x/__init__.py", "", "utf-8"),
]


def test_the_layout_is_the_stored_bytes_at_the_stored_paths():
    skill = _skill()
    entries = dict(bundle.skill_entries(skill, FILES, with_settings=True))
    assert entries["incident-report/SKILL.md"] == skill.skill_md.encode()
    assert entries["incident-report/scripts/run.py"] == b"print('hi')\n"
    assert entries["incident-report/assets/logo.png"] == b"\x89PNG\r\n\x1a\n"
    assert entries["incident-report/scripts/office/x/__init__.py"] == b""
    settings, problems = check_sidecar(entries[f"incident-report/{SIDECAR_FILENAME}"])
    assert problems == [] and settings == replace(skill.settings(), bundle_digest=bundle.entries_bundle_digest(
        list(entries.items())))


def test_entries_are_sorted_and_the_portal_layout_has_no_settings():
    entries = bundle.skill_entries(_skill(), list(reversed(FILES)), with_settings=False)
    paths = [p for p, _ in entries]
    assert paths == sorted(paths, key=lambda p: p.encode())
    assert not any(p.endswith(SIDECAR_FILENAME) for p in paths)


def test_skill_md_names_no_tenant_row_time_or_product():
    skill = _skill()
    text = skill.skill_md
    for leak in ("tenant-secret", "skill-01J", "brutor", "version", "risk", "egress", "approval", "2026"):
        assert leak not in text, leak
    assert text.startswith('---\nname: "incident-report"\ndescription: "Write the report."\n')


def test_the_zip_is_byte_identical_and_fixed_in_time():
    first = bundle.build_zip(bundle.skill_entries(_skill(), FILES, with_settings=True))
    second = bundle.build_zip(bundle.skill_entries(_skill(), list(reversed(FILES)), with_settings=True))
    assert first == second
    with zipfile.ZipFile(io.BytesIO(first)) as zf:
        for info in zf.infolist():
            assert info.date_time == bundle.ZIP_DATE_TIME
            assert info.external_attr >> 16 == bundle.ZIP_MODE
            assert info.create_system == 3


def test_the_bundle_digest_follows_paths_and_bytes_and_is_in_the_sidecar():
    from app.services import agent_skill_identity

    entries = bundle.skill_entries(_skill(), FILES, with_settings=True)
    digest = bundle.entries_bundle_digest(entries)
    assert digest == bundle.entries_bundle_digest(list(reversed(entries)))
    # The settings file carries the digest and is not in it.
    sidecar_bytes = dict(entries)[f"{_skill().name}/brutor.skill.yaml"]
    assert sidecar_bytes.decode().endswith(agent_skill_identity.sidecar_digest_line(digest))
    assert bundle.entries_bundle_digest(bundle.skill_entries(_skill(), FILES, with_settings=False)) == digest
    moved = [(p.replace("run.py", "go.py"), d) for p, d in entries]
    changed = [(p, d + b"x" if p.endswith("run.py") else d) for p, d in entries]
    assert len({bundle.entries_bundle_digest(x) for x in (entries, moved, changed)}) == 3


def test_a_fixed_version_whose_files_do_not_give_its_digest_is_not_exported():
    skill = _skill()
    skill.bundle_digest = "sha256:" + "0" * 64
    with pytest.raises(bundle.ExportRefused) as refused:
        bundle.skill_entries(skill, FILES, with_settings=True)
    assert refused.value.reason == "skill_bundle_mismatch"


def test_a_version_without_a_canonical_skill_md_is_refused():
    skill = _skill()
    skill.skill_md = None
    with pytest.raises(bundle.ExportRefused) as e:
        bundle.skill_entries(skill, FILES, with_settings=True)
    assert e.value.reason == "skill_not_conforming"


def test_a_corrupt_stored_asset_is_refused_not_emptied():
    with pytest.raises(bundle.ExportRefused) as e:
        bundle.skill_entries(_skill(), [("assets/x.bin", "not base64!!", "base64")], with_settings=False)
    assert e.value.reason == "skill_file_corrupt"


@pytest.mark.parametrize("path", ["../etc/passwd", "/abs", "a//b", "a\\b"])
def test_a_stored_path_not_in_its_normal_form_is_refused(path):
    with pytest.raises(bundle.ExportRefused) as e:
        bundle.skill_entries(_skill(), [(path, "x", "utf-8")], with_settings=False)
    assert e.value.reason == "skill_file_path"
