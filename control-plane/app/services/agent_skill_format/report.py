# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The conformance report: what the format's rules say of an upload or a stored version.

The dry-run endpoints (`POST /v1/admin/agent-skills/conformance`, `GET
/v1/admin/agent-skills/{id}/conformance`) answer with these dictionaries and
write nothing. The rules are exactly the ones the import, the sync, the
admin API and the database model apply: the report is the refusal an import
would give, before it is given.
"""

from __future__ import annotations

import base64
import binascii
from typing import Any, Dict, Iterable, List, Tuple

from app.constants import agent_skill as limits
from app.services import agent_skill_paths
from app.services.agent_skill_format import gateway as gateway_config
from app.services.agent_skill_format import skill_md as skill_md_format
from app.services.agent_skill_format.archive import ArchiveInspection, InspectedSkill
from app.services.agent_skill_format.diagnostics import (
    BRUTOR,
    UPSTREAM_REPOSITORY,
    UPSTREAM_REVISION,
    Diagnostic,
)
from app.services.agent_skill_format.sidecar import version_problem

UPSTREAM = {"repository": UPSTREAM_REPOSITORY, "revision": UPSTREAM_REVISION}


def _diags(found: Iterable[Diagnostic]) -> List[Dict[str, Any]]:
    return [d.to_dict() for d in found]


def _skill_entry(skill: InspectedSkill) -> Dict[str, Any]:
    return {
        "folder": skill.folder,
        "directory": skill.directory,
        "name": skill.name,
        "conforms": skill.conforms,
        "has_settings": skill.has_sidecar,
        "version": skill.settings.version if skill.settings else None,
        "files_count": len(skill.files),
        "diagnostics": _diags(skill.diagnostics),
    }


def archive_report(inspection: ArchiveInspection) -> Dict[str, Any]:
    skills = [_skill_entry(s) for s in inspection.skills]
    return {
        "zip_filename": inspection.zip_filename,
        "conforms": not inspection.diagnostics and bool(skills) and all(s["conforms"] for s in skills),
        "diagnostics": _diags(inspection.diagnostics),
        "skills": skills,
        "unassigned_files": list(inspection.unassigned_files),
        "ignored_files": list(inspection.ignored_files),
    }


def uploads_report(inspections: Iterable[ArchiveInspection]) -> Dict[str, Any]:
    archives = [archive_report(i) for i in inspections]
    return {"upstream": UPSTREAM, "conforms": bool(archives) and all(a["conforms"] for a in archives),
            "archives": archives}


def row_diagnostics(skill, files: Iterable[Tuple[str, str, str, int]]) -> List[Diagnostic]:
    """Every rule a stored version breaks. `files` is (path, content,
    encoding, size in bytes) for each of its scripts, resources and assets."""
    found: List[Diagnostic] = []
    try:
        found += skill_md_format.field_diagnostics(skill.spec_fields())
    except (TypeError, AttributeError, ValueError):
        found.append(Diagnostic("frontmatter.fields", "The stored fields cannot be read as the format's fields.",
                                BRUTOR, None, skill_md_format.SKILL_MD))
    found += skill_md_format.body_diagnostics(skill.skill_md_content)
    problem = version_problem(skill.version)
    if problem:
        found.append(Diagnostic("sidecar.version", problem[0].upper() + problem[1:] + ".", BRUTOR, "version"))
    try:
        gateway_config.canonical(skill.gateway_config)
    except gateway_config.GatewayConfigRefused as e:
        found.append(Diagnostic("sidecar.gateway", str(e), BRUTOR, "gateway_config"))

    paths: List[str] = []
    listed = list(files)
    if len(listed) + 1 > limits.SKILL_MAX_FILES:
        found.append(Diagnostic("archive.too_many_files", (
            f"The skill has {len(listed) + 1} files, its SKILL.md among them; at most {limits.SKILL_MAX_FILES}."),
            BRUTOR))
    for path, content, encoding, size in listed:
        try:
            normal = agent_skill_paths.normalise(path)
            if normal != path:
                raise agent_skill_paths.PathRefused(f"it is not in its normal form ({normal!r})")
            agent_skill_paths.refuse_collision(normal, paths)
            paths.append(normal)
        except agent_skill_paths.PathRefused as e:
            found.append(Diagnostic("archive.path", f"The file {path!r}: {e}.", BRUTOR, None, path))
        if (size or 0) > limits.FILE_MAX_BYTES:
            found.append(Diagnostic("archive.file_too_large", (
                f"The file {path!r} holds {size} bytes, more than the per-file limit ({limits.FILE_MAX_TEXT})."),
                BRUTOR, None, path))
        if (encoding or "utf-8").lower() == "base64":
            try:
                base64.b64decode(content or "", validate=True)
            except (binascii.Error, ValueError):
                found.append(Diagnostic("archive.member_corrupt", f"The file {path!r} is not valid base64.",
                                        BRUTOR, None, path))
    if not found and skill.render_skill_md() != skill.skill_md:
        found.append(Diagnostic("skill_md.stale", "The stored canonical SKILL.md is not the rendering of the "
                                                  "stored fields.", BRUTOR, None, skill_md_format.SKILL_MD))
    return found


def row_report(skill, files: Iterable[Tuple[str, str, str, int]]) -> Dict[str, Any]:
    found = row_diagnostics(skill, files)
    status = skill.status.value if hasattr(skill.status, "value") else skill.status
    return {
        "upstream": UPSTREAM,
        "skill_id": skill.id,
        "name": skill.name,
        "version": skill.version,
        "status": status,
        "conforms": not found,
        "diagnostics": _diags(found),
    }
