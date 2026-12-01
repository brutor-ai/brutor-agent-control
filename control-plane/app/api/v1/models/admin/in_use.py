# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The body of a refusal to delete something that is in use.

Every such refusal of the admin API answers 409 with this body, the coded
refusal `in_use` (`app/core/refusal.py`): a sentence for a person, and
`used_by` for a program, so that no client reads the sentence to find out
what to show.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Literal

from pydantic import Field
from app.core.model_base import BrutorModel

from app.core.refusal import Refusal

#: The code of every refusal to delete a row in use.
IN_USE = "in_use"


class UsedBy(BrutorModel):
    """A row that depends on the one that was to be deleted."""

    id: str
    name: str


class InUse(BrutorModel):
    code: Literal["in_use"] = Field(IN_USE, description="The refusal's code: in_use.")
    message: str = Field(..., description="The refusal as a sentence, naming what uses the row.")
    used_by: Dict[str, List[UsedBy]] = Field(
        ...,
        description=(
            "What depends on the row, by kind (the key says which: `virtual_servers`, "
            "`server_configs`, `administrators`, ...). A kind nothing of which uses it is left out."
        ),
    )


class InUseRefusal(BrutorModel):
    """The body of a 409 that refuses to delete a row in use."""

    detail: InUse


def in_use(message: str, **used_by: Iterable[Any]) -> Refusal:
    """The 409 for a row in use. Each keyword is a kind and the rows of
    that kind that use it: objects with `id` and a name (`name`, else
    `username`)."""
    listed = {
        kind: [
            {"id": str(row.id), "name": str(getattr(row, "name", None) or getattr(row, "username", None) or row.id)}
            for row in rows
        ]
        for kind, rows in used_by.items()
    }
    return Refusal(409, IN_USE, message, used_by={kind: rows for kind, rows in listed.items() if rows})


IN_USE_RESPONSE = {"model": InUseRefusal}
