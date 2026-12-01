# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Who wrote a version: `agent_skills.content_authors`.

Separation of duties needs every principal who wrote any of a version's
content, not only who created the row or touched it last. A flush listener
(registered once on `Session`, so every write path counts: the API, the zip
import, a skill-source sync, a new version) adds the acting principal
(`get_current_actor()`, the request's administrator, or the actor a job
binds with `acting_as`) to the version's list whenever

* a version is created, or one of its content columns changes, or
* one of its files (script, resource, asset) is created, changed or
  deleted.

The list only grows while the version is a draft or validated; a fixed
version's content cannot change (the version lock). A new version starts
with its parent's authors: its content is theirs too.
"""

from __future__ import annotations

from typing import Iterable, Optional, Set

from sqlalchemy import event, inspect
from sqlalchemy.orm import Session

from app.database.models.resource_mixins import get_current_actor

#: The columns of `agent_skills` that are the version's content.
CONTENT_COLUMNS = (
    "name", "description", "version", "skill_md_content", "skill_md_hash", "license", "compatibility",
    "allowed_tools", "skill_metadata", "egress_allowlist", "risk_classes", "disclosure_mode", "pricing",
    "workflow_definition",
)


def add_authors(skill, names: Iterable[Optional[str]]) -> None:
    current = list(skill.content_authors or [])
    merged = sorted(set(current) | {n for n in names if n})
    if merged != sorted(current):
        skill.content_authors = merged


def authors(skill) -> Set[str]:
    """Every principal who wrote the version: its content authors and who
    created the row."""
    return {a for a in (skill.content_authors or [])} | ({skill.created_by} if skill.created_by else set())


def _content_changed(obj) -> bool:
    state = inspect(obj)
    return any(state.attrs[c].history.has_changes() for c in CONTENT_COLUMNS if c in state.attrs)


def _record(session: Session, _flush_context, _instances) -> None:
    from app.database.models.agent_skill import AgentSkill
    from app.database.models.agent_skill_asset import AgentSkillAsset
    from app.database.models.agent_skill_resource import AgentSkillResource
    from app.database.models.agent_skill_script import AgentSkillScript

    actor = get_current_actor()
    if actor is None:
        return
    files = (AgentSkillScript, AgentSkillResource, AgentSkillAsset)
    touched = set()
    for obj in list(session.new) + list(session.dirty) + list(session.deleted):
        if isinstance(obj, AgentSkill):
            if obj in session.new or (obj in session.dirty and _content_changed(obj)):
                add_authors(obj, [actor])
        elif isinstance(obj, files):
            if obj in session.dirty and not session.is_modified(obj, include_collections=False):
                continue
            if obj.skill_id:
                touched.add(obj.skill_id)
    for skill_id in touched:
        skill = session.get(AgentSkill, skill_id)
        if skill is not None and not skill.is_fixed:
            add_authors(skill, [actor])


def install() -> None:
    if not event.contains(Session, "before_flush", _record):
        event.listen(Session, "before_flush", _record)
