# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A skill version as a portable directory: the export's one layout.

    <name>/SKILL.md              the stored canonical SKILL.md (`agent_skills.skill_md`), byte for byte
    <name>/<path>                every file of the version at its stored path, byte for byte
                                 (a base64 asset decoded to its bytes)
    <name>/brutor.skill.yaml     the version's settings (`sidecar.py`) and its bundle digest;
                                 the admin export only

Entries are sorted by path (UTF-8 bytes). The zip has one fixed timestamp
(1980-01-01 00:00:00, the earliest a zip can hold), mode 0644 and Deflate
at level 9: the same version exports to the same bytes on every call. No
tenant, no row id, no export time, no product key in SKILL.md: what is
exported passes the reference validator `skills-ref` at the pinned revision
(tested), and installs into any host of the Agent Skills format.

Every export carries the version's portable bundle digest
(`app/services/agent_skill_identity.py`: SKILL.md and every file, by path,
raw-byte SHA-256 and length; the settings file is not in it): in
`brutor.skill.yaml` (`bundle_digest`) and in the `X-Brutor-Bundle-Digest`
header. A version that is not a draft has it stored
(`agent_skills.bundle_digest`, computed by the database), and an export
whose bytes do not give it is refused (`skill_bundle_mismatch`).

The Enterprise Portal's local-install export (core-gateway
`enterprise/src/routes/portal_skills.rs`) writes the same layout without
the settings file, from the same stored bytes.
"""

from __future__ import annotations

import binascii
import io
import zipfile
from typing import Iterable, List, Tuple

from dataclasses import replace

from app.services import agent_skill_identity, agent_skill_paths
from app.services.agent_skill_format.sidecar import SIDECAR_FILENAME, render_sidecar
from app.services.agent_skill_format.skill_md import SKILL_MD

ZIP_DATE_TIME = (1980, 1, 1, 0, 0, 0)
ZIP_MODE = 0o100644
ZIP_COMPRESS_LEVEL = 9

Entry = Tuple[str, bytes]


class ExportRefused(ValueError):
    """A version that cannot be exported as it is stored, and why."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def _file_bytes(path: str, content: str, encoding: str) -> bytes:
    try:
        return agent_skill_identity.file_bytes(content, (encoding or "utf-8").lower())
    except (binascii.Error, ValueError):
        raise ExportRefused("skill_file_corrupt", (
            f"The file {path!r} of this skill is not valid base64 as stored; replace it and export again."))


def skill_entries(skill, files: Iterable[Tuple[str, str, str]], *, with_settings: bool) -> List[Entry]:
    """The entries of `skill`'s directory. `files` is (stored path, stored
    content, encoding) for every script, resource and asset."""
    if not skill.skill_md:
        raise ExportRefused("skill_not_conforming", (
            f"The skill {skill.name!r} {skill.version} does not conform to the Agent Skills format, so it has no "
            "SKILL.md to export; see its conformance report."))
    root = skill.name
    entries: List[Entry] = [(f"{root}/{SKILL_MD}", skill.skill_md.encode("utf-8"))]
    for path, content, encoding in files:
        try:
            normal = agent_skill_paths.normalise(path)
        except agent_skill_paths.PathRefused as e:
            raise ExportRefused("skill_file_path", f"The file {path!r} cannot be exported: {e}.")
        if normal != path:
            raise ExportRefused("skill_file_path", f"The file {path!r} is not stored in its normal form ({normal!r}).")
        entries.append((f"{root}/{path}", _file_bytes(path, content, encoding)))
    entries.sort(key=lambda e: e[0].encode("utf-8"))
    digest = entries_bundle_digest(entries)
    stored = getattr(skill, "bundle_digest", None)
    if stored is not None and stored != digest:
        raise ExportRefused("skill_bundle_mismatch", (
            f"The files of {skill.name!r} {skill.version} do not have the bundle digest the version was fixed "
            f"with ({stored}); nothing is exported."))
    if with_settings:
        settings = replace(skill.settings(), bundle_digest=digest)
        entries.append((f"{root}/{SIDECAR_FILENAME}", render_sidecar(settings).encode("utf-8")))
        entries.sort(key=lambda e: e[0].encode("utf-8"))
    return entries


def build_zip(entries: Iterable[Entry]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=ZIP_COMPRESS_LEVEL) as zf:
        for path, data in entries:
            info = zipfile.ZipInfo(path, date_time=ZIP_DATE_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = ZIP_MODE << 16
            zf.writestr(info, data, compresslevel=ZIP_COMPRESS_LEVEL)
    return buf.getvalue()


def entries_bundle_digest(entries: Iterable[Entry]) -> str:
    """The portable bundle digest of a skill's directory entries
    (`<name>/<path>`, bytes): every entry but `brutor.skill.yaml`, at its path
    inside the directory. The export's `X-Brutor-Bundle-Digest`."""
    files = []
    for path, data in entries:
        inner = path.split("/", 1)[1]
        if inner != SIDECAR_FILENAME:
            files.append((inner, data))
    return agent_skill_identity.bundle_digest_of_bytes(files)
