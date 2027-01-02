# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""One row by its id, asked for with its tenant.

`Session.get(Model, id)` gives whatever row has the id, and the comparison of
its tenant is a line somebody can forget. `of_tenant` has the tenant in the
query: another tenant's row is no row, as `tests/tenant_query_guard.py` asks.
"""

from __future__ import annotations

from typing import Any, Optional, Type, TypeVar

from sqlalchemy import inspect
from sqlalchemy.orm import Session

Row = TypeVar("Row")


def of_tenant(db: Session, model: Type[Row], tenant_id: str, key: Any) -> Optional[Row]:
    """The row of `model` with the primary key `key` in `tenant_id`, or None."""
    (column,) = [c for c in inspect(model).primary_key if c.name != "tenant_id"]  # some keys have the tenant in them
    return db.query(model).filter(column == key, model.tenant_id == tenant_id).one_or_none()  # type: ignore[attr-defined]
