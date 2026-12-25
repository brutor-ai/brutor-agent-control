# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An id a request body carries, held to the caller's tenant.

The object a route's path names is loaded by id and tenant. An id beside it
in the body names an object too, and the database does not hold the two to one
tenant: most references and every link table are single-column foreign keys,
which another tenant's id satisfies (it even tells an id that exists from one
that does not). Whoever stores such an id asks `require_in_tenant` first.
"""

from __future__ import annotations

from typing import Any, Iterable

from fastapi import HTTPException
from sqlalchemy.orm import Session


def require_in_tenant(db: Session, model: Any, ids: Iterable[Any], tenant_id: str, what: str) -> None:
    """400 naming the ids for which `model` has no row of `tenant_id`: an id
    of another tenant and one nobody has are answered alike. None and empty
    ids name nothing and are passed over. `what` is the object's name in the
    message ("LLM model")."""
    wanted = {i for i in ids if i is not None and i != ""}
    if not wanted:
        return
    found = {i for (i,) in db.query(model.id).filter(model.id.in_(wanted), model.tenant_id == tenant_id)}
    missing = sorted(str(i) for i in wanted - found)
    if missing:
        raise HTTPException(status_code=400, detail=f"{what} not found: {', '.join(missing)}")
