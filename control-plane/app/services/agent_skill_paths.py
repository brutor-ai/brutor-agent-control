# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The one normal form of a skill file's path.

A skill file's name is its path inside the skill's directory
(`scripts/run.py`, `references/policy.md`). The export lays files out by it,
the content manifest lists it, and the skill runner writes every file of a
run into the workspace under it. So every way a file enters a skill (the
file endpoints, a zip import, a skill-source sync, a new version) stores the
path in this form, and refuses what has none:

* Unicode NFC, `/` as the separator, `.` and empty segments removed.
* Refused: an empty path, a leading `/`, a `..` segment, a backslash, a drive
  letter (`C:`), a trailing `/`, a control character (C0, DEL, C1), one of
  `< > : " | ? *` (names a Windows file system cannot hold), a segment over
  255 bytes of UTF-8, a path over 255 characters, a path of more than
  `PATH_MAX_SEGMENTS` segments (`app/constants/agent_skill.py`), and at the
  root `SKILL.md` (the skill's own file) or `brutor.skill.yaml` (the
  version's settings, `app/services/agent_skill_format/sidecar.py`), in any
  case.
* Within one skill, two paths that are equal once case is ignored, or where
  one is a directory of the other, collide (scripts, resources and assets
  share one directory tree in the runner's workspace).

The skill runner applies the same rules to what it is sent.
"""

from __future__ import annotations

import unicodedata
from typing import Iterable, Optional

from app.constants import agent_skill as _limits

MAX_PATH_CHARS = 255
MAX_SEGMENT_BYTES = 255
RESERVED_ROOT_FILE = "skill.md"
#: The version's settings file (`agent_skill_format.sidecar.SIDECAR_FILENAME`).
RESERVED_SETTINGS_FILE = "brutor.skill.yaml"
_FORBIDDEN_CHARS = frozenset('<>:"|?*\\')


class PathRefused(ValueError):
    """A path with no normal form, or one that collides with another file of the skill."""


def _show(raw: str) -> str:
    """A path as a refusal quotes it: at most 60 characters."""
    return repr(raw if len(raw) <= 60 else raw[:28] + "..." + raw[-28:])


def _is_control(ch: str) -> bool:
    code = ord(ch)
    return code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F


def normalise(raw: str) -> str:
    """The path's normal form, or `PathRefused` with the reason."""
    if not isinstance(raw, str) or not raw:
        raise PathRefused("a file path is required")
    path = unicodedata.normalize("NFC", raw)
    for ch in path:
        if _is_control(ch):
            raise PathRefused(f"the path {_show(raw)} holds a control character")
        if ch in _FORBIDDEN_CHARS:
            raise PathRefused(
                f"the path {_show(raw)} holds {ch!r}; a path uses '/' between folders and none of < > : \" | ? * \\"
            )
    if path.startswith("/"):
        raise PathRefused(f"the path {_show(raw)} is absolute; give it relative to the skill's folder")
    if path.endswith("/"):
        raise PathRefused(f"the path {_show(raw)} names a folder, not a file")
    segments = [s for s in path.split("/") if s not in ("", ".")]
    if not segments:
        raise PathRefused(f"the path {_show(raw)} names no file")
    for segment in segments:
        if segment == "..":
            raise PathRefused(f"the path {_show(raw)} leaves the skill's folder ('..')")
        if len(segment.encode("utf-8")) > MAX_SEGMENT_BYTES:
            raise PathRefused(f"a name in the path {_show(raw)} is longer than {MAX_SEGMENT_BYTES} bytes")
    if len(segments) > _limits.PATH_MAX_SEGMENTS:
        raise PathRefused(
            f"the path {_show(raw)} is nested {len(segments)} deep; at most {_limits.PATH_MAX_SEGMENTS} are allowed"
        )
    normal = "/".join(segments)
    if len(normal) > MAX_PATH_CHARS:
        raise PathRefused(f"the path {_show(raw)} is longer than {MAX_PATH_CHARS} characters")
    if normal.casefold() == RESERVED_ROOT_FILE:
        raise PathRefused("SKILL.md is the skill's own file; it is set as the skill's SKILL.md content")
    if normal.casefold() == RESERVED_SETTINGS_FILE:
        raise PathRefused("brutor.skill.yaml holds the version's settings; it is not a file of the skill")
    return normal


def refuse_collision(path: str, existing: Iterable[str], replacing: Optional[str] = None) -> None:
    """Refuse `path` (normal form) if it collides with a path in `existing`.

    `replacing` is the current path of the file being renamed or rewritten,
    which does not collide with itself.
    """
    folded = path.casefold()
    mine = path.split("/")
    for other in existing:
        if replacing is not None and other == replacing:
            continue
        theirs = other.casefold()
        if theirs == folded:
            raise PathRefused(f"the path {_show(path)} is already a file of this skill ({_show(other)})")
        if theirs.startswith(folded + "/") or folded.startswith(theirs + "/"):
            raise PathRefused(
                f"the path {_show(path)} and the file {_show(other)} cannot both exist: one would be the other's folder"
            )
        # A folder is spelt one way within a skill.
        for a, b in zip(mine[:-1], other.split("/")[:-1]):
            if a != b and a.casefold() == b.casefold():
                raise PathRefused(
                    f"the folder {a!r} of {_show(path)} is spelt {b!r} in {_show(other)}; a folder is spelt one way"
                )
            if a != b:
                break


def skill_paths(db, skill_id: str) -> list[str]:
    """Every file path of a skill, of every kind."""
    from app.database.models.agent_skill_asset import AgentSkillAsset
    from app.database.models.agent_skill_resource import AgentSkillResource
    from app.database.models.agent_skill_script import AgentSkillScript

    paths: list[str] = []
    for model in (AgentSkillScript, AgentSkillResource, AgentSkillAsset):
        paths.extend(row[0] for row in db.query(model.filename).filter(model.skill_id == skill_id).all())
    return paths


def skill_files(db, skill_id: str) -> list[tuple[str, str, str, int]]:
    """Every file of a skill as (path, stored content, encoding, size in
    bytes): what an export lays out and a conformance report checks."""
    from app.database.models.agent_skill_asset import AgentSkillAsset
    from app.database.models.agent_skill_resource import AgentSkillResource
    from app.database.models.agent_skill_script import AgentSkillScript

    out: list[tuple[str, str, str, int]] = []
    for s in db.query(AgentSkillScript).filter(AgentSkillScript.skill_id == skill_id):
        out.append((s.filename, s.script_content, "utf-8", len((s.script_content or "").encode("utf-8"))))
    for r in db.query(AgentSkillResource).filter(AgentSkillResource.skill_id == skill_id):
        out.append((r.filename, r.content, "utf-8", len((r.content or "").encode("utf-8"))))
    for a in db.query(AgentSkillAsset).filter(AgentSkillAsset.skill_id == skill_id):
        size = a.size_bytes if a.size_bytes is not None else len((a.content or "").encode("utf-8"))
        out.append((a.filename, a.content, a.encoding or "utf-8", size))
    return out
