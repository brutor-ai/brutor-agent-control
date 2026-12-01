# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A version's dependency inventory, bound to its content hash.

`inventory_for(db, skill)` returns the inventory of the version's current
files (`inventory.build`). For a version with a content hash it is stored
once per content hash and inventory format (`agent_skill_dependency_inventories`
and its dependencies) and read back after that: the same bytes always have
the same inventory, and changed content has a new one. A draft has no content
hash: its inventory is built and returned, never stored.

`packages(db, tenant_id, ...)` finds the versions whose current content
depends on a package (the stored inventories of their current content hash).

`pinning_requirement(...)` is the admission requirement `dependency_pinning`
(the origin rule's `dependency_pinning`: `off`, `pinned` or
`pinned_and_hashed`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from ulid import ULID

from app.database.models.agent_skill_inventory import AgentSkillDependencyInventory, AgentSkillInventoryDependency
from app.services.agent_skill_admission import inventory as inv


def skill_files(skill) -> List[Tuple[str, str]]:
    """The version's files as the inventory reads them: every script,
    resource and asset at its path."""
    files: List[Tuple[str, str]] = []
    for s in skill.scripts.all():
        files.append((s.filename, s.script_content or ""))
    for r in skill.resources.all():
        files.append((r.filename, r.content or ""))
    for a in skill.assets.all():
        files.append((a.filename, a.content or ""))
    return files


@dataclass
class InventoryView:
    """An inventory as the API and the decision read it."""

    stored: bool
    content_hash: Optional[str]
    summary: Dict[str, Any]
    manifests: List[Dict[str, Any]]
    dependencies: List[Dict[str, Any]]

    def as_dict(self, *, with_dependencies: bool = True) -> Dict[str, Any]:
        out = {"stored": self.stored, "content_hash": self.content_hash, **self.summary,
               "manifests": self.manifests}
        if with_dependencies:
            out["dependencies"] = self.dependencies
        return out


def _view_of_row(row: AgentSkillDependencyInventory) -> InventoryView:
    s = row.summary()
    return InventoryView(stored=True, content_hash=row.content_hash, summary=s,
                         manifests=list(row.manifests or []), dependencies=[d.to_dict() for d in row.dependencies])


def _stored(db: Session, skill) -> Optional[AgentSkillDependencyInventory]:
    return (
        db.query(AgentSkillDependencyInventory)
        .filter(AgentSkillDependencyInventory.tenant_id == skill.tenant_id,
                AgentSkillDependencyInventory.skill_id == skill.id,
                AgentSkillDependencyInventory.content_hash == skill.content_hash,
                AgentSkillDependencyInventory.format_version == inv.FORMAT_VERSION)
        .first()
    )


def _row_of(skill, built: inv.Inventory) -> AgentSkillDependencyInventory:
    row = AgentSkillDependencyInventory(
        id=f"skdi-{ULID()}",
        tenant_id=skill.tenant_id,
        skill_id=skill.id,
        content_hash=skill.content_hash,
        format_version=inv.FORMAT_VERSION,
        publisher_trust=built.publisher_trust,
        signature_files=list(built.signature_files),
        complete=built.complete,
        truncated=built.truncated,
        manifests=[m.as_dict() for m in built.manifests],
        dependency_count=len(built.dependencies),
        unpinned_count=built.unpinned_count,
        unhashed_count=built.unhashed_count,
    )
    for i, d in enumerate(built.dependencies):
        row.dependencies.append(AgentSkillInventoryDependency(
            id=f"skdd-{ULID()}", tenant_id=skill.tenant_id, position=i, **d.as_dict()))
    return row


def inventory_for(db: Session, skill) -> InventoryView:
    """The inventory of `skill`'s current content (stored for a content hash)."""
    if not skill.content_hash:
        built = inv.build(skill_files(skill))
        return InventoryView(stored=False, content_hash=None, summary=built.summary(),
                             manifests=[m.as_dict() for m in built.manifests],
                             dependencies=[d.as_dict() for d in built.dependencies])
    row = _stored(db, skill)
    if row is not None:
        return _view_of_row(row)
    built = inv.build(skill_files(skill))
    row = _row_of(skill, built)
    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
    except IntegrityError:
        # Another request stored the same content's inventory first.
        row = _stored(db, skill)
        if row is None:
            raise
    return _view_of_row(row)


def packages(db: Session, tenant_id: str, *, name: str, ecosystem: Optional[str] = None,
             limit: int = 200, offset: int = 0) -> Tuple[List[Dict[str, Any]], int]:
    """One page of the versions whose current content depends on the package
    `name` (normalised as the inventory normalises it), newest inventory first,
    and how many dependency rows match."""
    from app.database.models.agent_skill import AgentSkill

    key = inv.normalise_name(ecosystem, name)
    if key is None:
        return [], 0
    q = (
        db.query(AgentSkillInventoryDependency, AgentSkillDependencyInventory, AgentSkill)
        .join(AgentSkillDependencyInventory,
              AgentSkillDependencyInventory.id == AgentSkillInventoryDependency.inventory_id)
        .join(AgentSkill, AgentSkill.id == AgentSkillDependencyInventory.skill_id)
        .filter(AgentSkillInventoryDependency.tenant_id == tenant_id,
                AgentSkillInventoryDependency.name == key,
                AgentSkill.tenant_id == tenant_id,
                AgentSkill.content_hash == AgentSkillDependencyInventory.content_hash)
    )
    if ecosystem:
        q = q.filter(AgentSkillInventoryDependency.ecosystem == ecosystem)
    total = q.count()
    rows = q.order_by(AgentSkillDependencyInventory.created_at.desc(),
                      AgentSkillDependencyInventory.id,
                      AgentSkillInventoryDependency.position).offset(offset).limit(limit).all()
    return [{"skill_id": s.id, "skill_name": s.name, "skill_version": s.version,
             "status": getattr(s.status, "value", s.status), "content_hash": i.content_hash,
             "dependency": d.to_dict()} for d, i, s in rows], total


PINNING_MODES = ("off", "pinned", "pinned_and_hashed")


def pinning_state(view: InventoryView, mode: str) -> Tuple[bool, str, Optional[str]]:
    """(satisfied, state, detail) of the requirement `dependency_pinning`."""
    s = view.summary
    if not s["complete"]:
        return False, "inventory_incomplete", (
            "a manifest could not be read or is not supported, or the inventory was cut: its dependencies "
            "cannot be shown to be pinned")
    if s["unpinned_count"]:
        return False, "unpinned", f"{s['unpinned_count']} dependency(ies) neither pinned nor locked"
    if mode == "pinned_and_hashed" and s["unhashed_count"]:
        return False, "unhashed", f"{s['unhashed_count']} dependency(ies) without a hash"
    return True, "pinned_and_hashed" if mode == "pinned_and_hashed" else "pinned", None
