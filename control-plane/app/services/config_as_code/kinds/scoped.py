# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Kinds whose names are unique within an AI System (`RunPolicy`,
`FactExtractor`): the document names the system (`spec.systemRef`), and the
engine knows the resource as `<system>/<name>` (plans, ownership, the stack
listing). An export writes `metadata.name` and `spec.systemRef` apart again.
An AI System's name never holds a `/`.
"""

from __future__ import annotations

from typing import Any, Callable, List, Optional, Tuple

from app.database.models.resource_group import GroupType, ResourceGroup
from app.services.config_as_code.kinds.base import Context, Problem, Unplannable


def qualify(kind: str, system: str, name: str) -> str:
    if "/" in system:
        raise Unplannable([Problem(f"{kind}/{name}", "spec.systemRef.name", "an AI System's name has no '/'",
                                   "reference_unresolved")])
    return f"{system}/{name}"


def split(qualified: str) -> Tuple[str, str]:
    """`(system, name)` of a qualified name."""
    system, _, name = qualified.partition("/")
    return system, name


def find_system(ctx: Context, name: str) -> Optional[ResourceGroup]:
    """The live AI System of that name (one created earlier in this apply too)."""
    created = ctx.created.get(("AISystem", name))
    q = ctx.db.query(ResourceGroup).filter(ResourceGroup.tenant_id == ctx.tenant_id,
                                           ResourceGroup.group_type == GroupType.AI_SYSTEM)
    q = q.filter(ResourceGroup.id == created) if created is not None else q.filter(ResourceGroup.name == name)
    return q.first()


def system_names(ctx: Context) -> dict:
    """`{id: name}` of the tenant's AI Systems."""
    rows = (ctx.db.query(ResourceGroup.id, ResourceGroup.name)
            .filter(ResourceGroup.tenant_id == ctx.tenant_id, ResourceGroup.group_type == GroupType.AI_SYSTEM).all())
    return {r[0]: r[1] for r in rows}


def refuse_description(kind: str, name: str, description: Optional[str]) -> List[Problem]:
    """A kind that stores no description refuses one (it would never round-trip)."""
    if description is None:
        return []
    return [Problem(f"{kind}/{name}", "metadata.description", f"a {kind} has no description: the product does "
                    "not store one", "description_not_stored")]


def problems_of(document: str, refusal: Any, base: str, rename: Callable[[str], str] = lambda t: t) -> List[Problem]:
    """The problems of a run-policy or fact-extractor refusal, at their spec
    paths (each member through `rename`: the file's name of a product member)."""
    out: List[Problem] = []
    for p in getattr(refusal, "problems", None) or []:
        pointer = p.get("path") or ""
        path = base + "".join(f"[{t}]" if t.isdigit() else f".{rename(t)}" for t in pointer.split("/") if t)
        out.append(Problem(document, path, p.get("problem") or p.get("message") or "invalid",
                           p.get("code") or refusal.code))
    if not out:
        out.append(Problem(document, base, refusal.message, refusal.code))
    return out
