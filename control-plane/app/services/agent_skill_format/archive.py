# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Reading a skill zip safely: every check before anything is written.

`inspect_archive` reads a zip's central directory, refuses what is unsafe,
then reads each skill's files and checks its SKILL.md and its
`brutor.skill.yaml`. It never writes anything and never runs anything: the
import (`app/services/agent_skill_import.py`) writes the skills it finds
conforming, and the dry-run report (`report.py`) returns what it found.

# The archive (refused whole, from its directory, before decompressing)

* not a zip, or a zip the reader cannot open (`archive.invalid`);
* more than `ARCHIVE_MAX_ENTRIES` entries (`archive.too_many_entries`) or
  more than `ARCHIVE_MAX_BYTES` uncompressed (`archive.too_large`);
* two entries with the same name (`archive.duplicate_entry`): which one would
  a reviewer have read?
* an entry that is not a regular file or a folder (a symbolic link, a device,
  a FIFO, a socket: `archive.entry_type`), or an encrypted one
  (`archive.encrypted`); zip has no hard links;
* a non-ASCII name the archiver did not mark as UTF-8 (`archive.name_encoding`):
  its bytes could be read as more than one name;
* no SKILL.md at the root or in a top-level folder (`archive.no_skill`), or
  more skills than `ARCHIVE_MAX_SKILLS` (`archive.too_many_skills`).

# Each skill (refused alone; the archive's other skills go on)

A root SKILL.md makes the whole zip one skill, whose directory is the zip's
file name without `.zip`; otherwise every top-level folder with a SKILL.md
is a skill, whose directory is that folder. Its name must be its
directory's. Refused, with every problem found:

* more than `SKILL_MAX_FILES` files, its SKILL.md among them
  (`archive.too_many_files`); more than `SKILL_MAX_BYTES` uncompressed
  (`archive.skill_too_large`); a file over `FILE_MAX_BYTES`
  (`archive.file_too_large`);
* a path with no normal form (`archive.path`: absolute, `..`, a backslash, a
  control character, more than `PATH_MAX_SEGMENTS` segments, ...), a path
  not written in its normal form (`archive.path_not_normal`: `a//b`,
  `./a`), or two paths of the skill that collide once case is ignored
  (`archive.path_collision`) — refused, never skipped, so a skill never
  silently loses a file;
* a member that unpacks to more than its directory entry declares, or that
  the reader cannot decompress (`archive.member_corrupt`);
* every SKILL.md and `brutor.skill.yaml` rule (`skill_md.py`, `sidecar.py`).

Archiver metadata (`__MACOSX/`, `.DS_Store`, a top-level dotfile) is not
part of any skill: it is listed as ignored. A file outside every skill
folder is listed as unassigned and never attached to a skill.
"""

from __future__ import annotations

import io
import stat
import unicodedata
import zipfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from app.constants import agent_skill as limits
from app.services import agent_skill_identity, agent_skill_paths
from app.services.agent_skill_format import sidecar as sidecar_format
from app.services.agent_skill_format import skill_md as skill_md_format
from app.services.agent_skill_format.diagnostics import BRUTOR, SPEC, Diagnostic
from app.services.agent_skill_format.sidecar import SIDECAR_FILENAME, SkillSettings
from app.services.agent_skill_format.skill_md import SKILL_MD, SkillMd


@dataclass(frozen=True)
class ArchiveFile:
    """One file of a skill: its path inside the skill (normal form) and its bytes."""

    path: str
    data: bytes


@dataclass
class InspectedSkill:
    folder: str
    directory: str
    skill_md: Optional[SkillMd] = None
    settings: Optional[SkillSettings] = None
    #: The SKILL.md's bytes as the zip holds them.
    skill_md_bytes: bytes = b""
    has_sidecar: bool = False
    files: List[ArchiveFile] = field(default_factory=list)
    diagnostics: List[Diagnostic] = field(default_factory=list)

    @property
    def conforms(self) -> bool:
        return not self.diagnostics and self.skill_md is not None

    @property
    def name(self) -> str:
        if self.skill_md is not None:
            return self.skill_md.fields.name
        return self.directory


@dataclass
class ArchiveInspection:
    zip_filename: str
    diagnostics: List[Diagnostic] = field(default_factory=list)
    skills: List[InspectedSkill] = field(default_factory=list)
    unassigned_files: List[str] = field(default_factory=list)
    ignored_files: List[str] = field(default_factory=list)


def _a(rule: str, message: str, path: Optional[str] = None, source: str = BRUTOR) -> Diagnostic:
    return Diagnostic(f"archive.{rule}", message, source, None, path)


def is_archiver_metadata(name: str) -> bool:
    """What an archiver adds by itself: macOS resource forks, Finder files,
    a top-level dotfile."""
    base = name.rstrip("/").rsplit("/", 1)[-1]
    return name.startswith("__MACOSX/") or "/__MACOSX/" in name or name.startswith(".") or base == ".DS_Store"


def _entry_type_problem(info: zipfile.ZipInfo) -> Optional[str]:
    mode = info.external_attr >> 16
    if info.create_system != 3 or not mode:
        return None  # no Unix mode recorded: a regular file or a folder by its name
    kind = stat.S_IFMT(mode)
    if kind == stat.S_IFREG or (kind == stat.S_IFDIR and info.is_dir()) or kind == 0:
        return None
    described = {
        stat.S_IFLNK: "a symbolic link", stat.S_IFCHR: "a character device", stat.S_IFBLK: "a block device",
        stat.S_IFIFO: "a FIFO", stat.S_IFSOCK: "a socket", stat.S_IFDIR: "a folder without a trailing '/'",
    }.get(kind, f"an entry of type {oct(kind)}")
    return described


def _directory_of(zip_filename: str) -> str:
    base = zip_filename.replace("\\", "/").rsplit("/", 1)[-1]
    return base[:-4] if base.lower().endswith(".zip") else base


def inspect_archive(zip_bytes: bytes, zip_filename: str) -> ArchiveInspection:
    """Everything the import needs to know about `zip_bytes`, and every
    problem in it. Writes nothing."""
    out = ArchiveInspection(zip_filename=zip_filename)
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
        infos = zf.infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, EOFError, OSError):
        out.diagnostics.append(_a("invalid", "The file is not a zip archive, or it is corrupt."))
        return out

    if len(infos) > limits.ARCHIVE_MAX_ENTRIES:
        out.diagnostics.append(_a("too_many_entries", (
            f"The zip has {len(infos)} entries, more than the limit of {limits.ARCHIVE_MAX_ENTRIES}.")))
        return out
    unpacked = sum(info.file_size for info in infos)
    if unpacked > limits.ARCHIVE_MAX_BYTES:
        out.diagnostics.append(_a("too_large", (
            f"The zip unpacks to {unpacked} bytes, more than the archive limit ({limits.ARCHIVE_MAX_TEXT}).")))
        return out

    seen: Dict[str, int] = {}
    for info in infos:
        seen[info.filename] = seen.get(info.filename, 0) + 1
        if seen[info.filename] == 2:
            out.diagnostics.append(_a("duplicate_entry", (
                f"The zip holds the entry {info.filename!r} more than once; which one is the skill's cannot be "
                "told."), info.filename))
        problem = _entry_type_problem(info)
        if problem:
            out.diagnostics.append(_a("entry_type", (
                f"The entry {info.filename!r} is {problem}; a skill holds regular files only."), info.filename))
        if info.flag_bits & 0x1:
            out.diagnostics.append(_a("encrypted", f"The entry {info.filename!r} is encrypted.", info.filename))
        if not (info.flag_bits & 0x800) and not info.filename.isascii():
            out.diagnostics.append(_a("name_encoding", (
                f"The entry {info.filename!r} has a non-ASCII name the archiver did not mark as UTF-8, so its "
                "name is ambiguous; create the zip with UTF-8 names."), info.filename))
    if out.diagnostics:
        return out

    files = [info for info in infos if not info.is_dir()]
    names = {info.filename for info in files}
    if SKILL_MD in names:
        folders = [""]
    else:
        folders = sorted({
            name.split("/", 1)[0] for name in names
            if name.count("/") == 1 and name.endswith("/" + SKILL_MD) and not is_archiver_metadata(name)
        })
        # A folder whose only skill file is spelt otherwise (skill.md) is a
        # skill the author meant: reported, not silently unassigned.
        misspelt = sorted({
            name.split("/", 1)[0] for name in names
            if name.count("/") == 1 and name.rsplit("/", 1)[1].casefold() == SKILL_MD.casefold()
            and not name.endswith("/" + SKILL_MD) and not is_archiver_metadata(name)
        } - set(folders))
        for folder in misspelt:
            skill = InspectedSkill(folder=folder, directory=folder)
            skill.diagnostics.append(Diagnostic(
                "skill_md.missing", f"The folder {folder!r} has no file named exactly SKILL.md.", SPEC, None,
                f"{folder}/{SKILL_MD}"))
            out.skills.append(skill)
    if not folders and not out.skills:
        out.diagnostics.append(_a("no_skill", "No SKILL.md found at the zip's root or in a top-level folder."))
        return out
    if len(folders) + len(out.skills) > limits.ARCHIVE_MAX_SKILLS:
        out.diagnostics.append(_a("too_many_skills", (
            f"The zip holds {len(folders) + len(out.skills)} skills, more than the archive limit of "
            f"{limits.ARCHIVE_MAX_SKILLS}.")))
        out.skills = []
        return out

    members: Dict[str, List[zipfile.ZipInfo]] = {folder: [] for folder in folders}
    for info in files:
        if is_archiver_metadata(info.filename):
            out.ignored_files.append(info.filename)
            continue
        folder = "" if folders == [""] else (info.filename.split("/", 1)[0] if "/" in info.filename else None)
        if folder in members:
            members[folder].append(info)
        elif folder not in {s.folder for s in out.skills}:
            out.unassigned_files.append(info.filename)
    out.unassigned_files.sort()
    out.ignored_files.sort()

    for folder in folders:
        directory = folder or _directory_of(zip_filename)
        out.skills.append(_inspect_skill(zf, folder, directory, members[folder]))
    out.skills.sort(key=lambda s: s.folder)
    return out


def _inspect_skill(zf: zipfile.ZipFile, folder: str, directory: str, infos: List[zipfile.ZipInfo]) -> InspectedSkill:
    skill = InspectedSkill(folder=folder, directory=directory)
    prefix = f"{folder}/" if folder else ""
    found = skill.diagnostics

    # From the directory, before anything of this skill is decompressed.
    stored = [i for i in infos if i.filename not in (prefix + SKILL_MD, prefix + SIDECAR_FILENAME)]
    if len(stored) + 1 > limits.SKILL_MAX_FILES:
        found.append(_a("too_many_files", (
            f"The skill {directory!r} has {len(stored) + 1} files, its SKILL.md among them; a skill may have at most "
            f"{limits.SKILL_MAX_FILES}.")))
    unpacked = sum(i.file_size for i in infos)
    if unpacked > limits.SKILL_MAX_BYTES:
        found.append(_a("skill_too_large", (
            f"The skill {directory!r} unpacks to {unpacked} bytes, more than the per-skill limit "
            f"({limits.SKILL_MAX_TEXT}).")))
    for info in infos:
        if info.file_size > limits.FILE_MAX_BYTES:
            found.append(_a("file_too_large", (
                f"The file {info.filename!r} unpacks to {info.file_size} bytes, more than the per-file limit "
                f"({limits.FILE_MAX_TEXT})."), info.filename))

    taken: List[str] = []
    paths: Dict[str, str] = {}
    for info in stored:
        raw = info.filename[len(prefix):]
        try:
            normal = agent_skill_paths.normalise(raw)
        except agent_skill_paths.PathRefused as e:
            found.append(_a("path", f"The file {info.filename!r} cannot be a file of the skill: {e}.", info.filename))
            continue
        if normal != unicodedata.normalize("NFC", raw):
            found.append(_a("path_not_normal", (
                f"The file {info.filename!r} is not named in its normal form ({normal!r}): no empty or '.' "
                "folders."), info.filename))
            continue
        try:
            agent_skill_paths.refuse_collision(normal, taken)
        except agent_skill_paths.PathRefused as e:
            found.append(_a("path_collision", f"The file {info.filename!r}: {e}.", info.filename))
            continue
        taken.append(normal)
        paths[info.filename] = normal
    if found:
        return skill

    contents: Dict[str, bytes] = {}
    for info in infos:
        try:
            with zf.open(info) as member:
                data = member.read(info.file_size + 1)
        except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, EOFError, OSError, ValueError):
            found.append(_a("member_corrupt", (
                f"The file {info.filename!r} cannot be read from the zip: the archive is corrupt, truncated or "
                "uses an unsupported compression."), info.filename))
            continue
        if len(data) > info.file_size:
            found.append(_a("member_corrupt", (
                f"The file {info.filename!r} unpacks to more than its declared size."), info.filename))
            continue
        contents[info.filename] = data
    if found:
        return skill

    parsed, md_found = skill_md_format.check_skill_md(contents[prefix + SKILL_MD], directory=directory)
    found.extend(md_found)
    skill.skill_md = parsed
    skill.skill_md_bytes = contents[prefix + SKILL_MD]
    if prefix + SIDECAR_FILENAME in contents:
        skill.has_sidecar = True
        settings, side_found = sidecar_format.check_sidecar(contents[prefix + SIDECAR_FILENAME])
        found.extend(side_found)
        skill.settings = settings
    else:
        skill.settings = SkillSettings()
    skill.files = sorted((ArchiveFile(path=paths[i.filename], data=contents[i.filename]) for i in stored),
                         key=lambda f: f.path)
    if settings_digest_differs(skill.settings, contents[prefix + SKILL_MD], skill.files):
        found.append(Diagnostic(
            "sidecar.bundle_digest_mismatch",
            f"The skill {directory!r} is not the bundle its {SIDECAR_FILENAME} states "
            f"({skill.settings.bundle_digest}): a file was changed, added or removed after it was exported.",
            BRUTOR, "bundle_digest", prefix + SIDECAR_FILENAME))
    if found:
        skill.skill_md = None
    return skill


def settings_digest_differs(settings: Optional[SkillSettings], skill_md: bytes, files: List[ArchiveFile]) -> bool:
    """True when `settings` states a bundle digest (an export's) that the
    directory (its SKILL.md bytes and its files) does not have."""
    if settings is None or settings.bundle_digest is None:
        return False
    actual = agent_skill_identity.bundle_digest_of_bytes(
        [(SKILL_MD, skill_md)] + [(f.path, f.data) for f in files])
    return actual != settings.bundle_digest
