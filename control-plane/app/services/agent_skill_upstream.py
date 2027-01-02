# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Whether the repository of a published skill version still holds its files.

A published version is fixed. Its skill source goes on reading the repository,
and an administrator wants to know when what is there is no longer what is
published. Each sync compares, for the newest version it has of a skill, the
skill's **own files** with the version's: the SKILL.md in its canonical form
and every other file (the portable bundle digest), and the settings of its
`brutor.skill.yaml` but for the version number. The commit is not compared: a
commit that changes another folder changes nothing here.

What the sync finds is kept without a column of its own:
`agent_skills.source_commit_sha` is the last commit at which the repository
held exactly this version, so it is moved only while the files are the same,
and `skill_sources.last_commit_sha` is the commit read last. They differ when
the repository's skill does: changed, moved out of the source's folder or
removed. A skill that could not be downloaded says nothing, and what was known
stands (`carry_over`).

`marks` reads that for the versions of a page; `next_number` gives the version
number of the draft an administrator makes from it
(`POST /v1/admin/skill-sources/{id}/versions`).
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy.orm import Session

from app.constants.agent_skill import SkillStatus
from app.services import agent_skill_original
from app.services.agent_skill_format.sidecar import SkillSettings, render_sidecar
from app.services.agent_skill_original import Original
from app.services.agent_skill_versions import next_version, semver_key

SAME = "same"
CHANGED = "changed"

#: The versions an administrator is told about: one that is in use, and one
#: that was withdrawn, whose repair is what the repository may hold now.
TOLD = (SkillStatus.PUBLISHED, SkillStatus.DEPRECATED, SkillStatus.REVOKED)


def _settings_text(settings: SkillSettings) -> str:
    """The settings as one text, but for the version number and an export's digest."""
    return render_sidecar(replace(settings, version="0.0.0", bundle_digest=None))


def is_same(skill, original: Original, settings: SkillSettings, has_settings: bool) -> bool:
    """Whether the repository's skill, whose files are `original`, is the fixed
    version `skill`: the very files it was imported from, or files that give
    the same in our form (a comment or the spelling of the frontmatter is
    another). Without a `brutor.skill.yaml` its settings are not compared."""
    if original.digest != agent_skill_original.of(skill) and original.bundle_digest != skill.bundle_digest:
        return False
    return not has_settings or _settings_text(settings) == _settings_text(skill.settings())


def newest(rows: Sequence[Any]):
    """The version of one skill a sync compares or writes: the open one (a
    draft or validated version follows the repository), else the highest."""
    return max(rows, key=lambda r: (not r.is_fixed, semver_key(r.version), r.id), default=None)


def carry_over(rows: Iterable[Any], read_before: Optional[str], commit_sha: str) -> None:
    """The skill of `rows` could not be read at `commit_sha`: a version that was
    the repository's at the commit read before stays unremarked."""
    for row in rows:
        if row.is_fixed and row.source_commit_sha is not None and row.source_commit_sha == read_before:
            row.source_commit_sha = commit_sha


def marks(db: Session, tenant_id: str, skills: List[Any]) -> Dict[str, Dict[str, Any]]:
    """For each version of `skills` that is the newest its source has of the
    skill and is no draft: whether the repository holds the same files."""
    from app.database.models.agent_skill import AgentSkill
    from app.database.models.skill_source import SkillSource

    asked = [s for s in skills if s.source_repo_id and s.source_path and s.status in TOLD]
    if not asked:
        return {}
    source_ids = {s.source_repo_id for s in asked}
    sources = {s.id: s for s in db.query(SkillSource).filter(
        SkillSource.tenant_id == tenant_id, SkillSource.id.in_(source_ids)).all()}
    # Every version of those skills; the id alone decides which is newest.
    versions: Dict[Tuple[str, str], List[Any]] = {}
    for row in db.query(AgentSkill.id, AgentSkill.version, AgentSkill.source_repo_id, AgentSkill.source_path).filter(
            AgentSkill.tenant_id == tenant_id, AgentSkill.source_repo_id.in_(source_ids),
            AgentSkill.source_path.in_({s.source_path for s in asked})).all():
        versions.setdefault((row.source_repo_id, row.source_path), []).append(row)
    out: Dict[str, Dict[str, Any]] = {}
    for skill in asked:
        source = sources.get(skill.source_repo_id)
        if source is None or not source.last_commit_sha:
            continue
        of_skill = versions.get((skill.source_repo_id, skill.source_path), [])
        # A draft of the next version is the highest, so nothing is said of this one.
        top = max(of_skill, key=lambda v: (semver_key(v.version), v.id), default=None)
        if top is None or top.id != skill.id:
            continue
        out[skill.id] = {
            "state": SAME if skill.source_commit_sha == source.last_commit_sha else CHANGED,
            "source_id": source.id,
            "source_name": source.name,
            "commit_sha": source.last_commit_sha,
            "checked_at": source.last_synced_at.isoformat() if source.last_synced_at else None,
        }
    return out


def next_number(db: Session, tenant_id: str, name: str, stated: Optional[str]) -> str:
    """The number of a new version of `name`: the one the repository states when
    it is higher than every version there is, else the next patch."""
    from app.database.models.agent_skill import AgentSkill

    have = [semver_key(v) for (v,) in db.query(AgentSkill.version).filter(
        AgentSkill.tenant_id == tenant_id, AgentSkill.name == name).all()]
    if stated is not None and all(semver_key(stated) > v for v in have):
        return stated
    return next_version(db, tenant_id, name)
