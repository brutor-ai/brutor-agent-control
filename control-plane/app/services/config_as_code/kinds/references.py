# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
References by name, resolved to ids.

A document refers to another resource by its name (`{name: ...}`). At plan
time the engine has checked that the name is a document of the same plan
or a live resource; at write time the id is the one created earlier in this
apply, or the live one's. A name two live resources share is ambiguous and
refused (the natural keys that are not unique yet are made so by the
features that apply those kinds).
"""

from __future__ import annotations

from typing import Optional

from fastapi import HTTPException

from app.composition.config_kinds import CONFIG_KINDS
from app.services.config_as_code.kinds.base import Context


def resolve_live(ctx: Context, kind: str, name: str) -> list:
    """The ids of the live resources of `kind` named `name`."""
    spec = CONFIG_KINDS.get(kind)
    if spec is None:
        return []
    if spec.applies:
        row = CONFIG_KINDS.handler(kind).find_by_name(ctx, name, False)
        return [] if row is None else [CONFIG_KINDS.handler(kind).resource_id(row)]
    return list(spec.resolve(ctx.db, ctx.tenant_id, name))


def resolve_id(ctx: Context, kind: str, name: str, path: str) -> str:
    """The id `kind`/`name` stands for now (created in this apply, or live).
    The plan checked it; a reference that no longer resolves is refused."""
    created = ctx.created.get((kind, name))
    if created is not None:
        return created
    ids = resolve_live(ctx, kind, name)
    if len(ids) != 1:
        raise HTTPException(
            422,
            f"{path}: {kind} {name!r} " + ("is ambiguous: several have that name" if ids else "does not exist"),
        )
    return ids[0]


def name_of(ctx: Context, kind: str, resource_id: Optional[str]) -> Optional[str]:
    """The name of the live resource `kind`/`resource_id`, or None."""
    if resource_id is None:
        return None
    spec = CONFIG_KINDS.get(kind)
    if spec is None:
        return None
    if spec.applies:
        handler = CONFIG_KINDS.handler(kind)
        row = handler.find_by_id(ctx, resource_id, False)
        return None if row is None else handler.live_document(ctx, row)[0]
    return spec.name_of(ctx.db, ctx.tenant_id, resource_id)
