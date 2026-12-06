# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""How a list operation of the Admin API declares its pagination.

Every list a client pages through declares it in the OpenAPI document with
the extension `x-brutor-pagination`, in one of two styles:

* **offset**: a collection with a size. The operation takes the integer
  query parameters `limit` (1 to `limit_max`) and `offset` (0 or more), and
  its answer is an object with the integer members `total` (every item that
  matches, over all pages), `limit` and `offset` (the page served) and the
  page's items under the member `items` names (an array, or a map by id).
  A client asks for `offset + limit` next while it is below `total`.

      {"style": "offset", "limit_max": 500, "items": "runs"}

* **cursor**: a stream that grows while it is read (a run's events). The
  operation takes the integer query parameter `limit` (1 to `limit_max`) and
  the query parameter `cursor` names, and its answer carries the page's items
  under `items` and the value to send as that parameter for the next page
  under the member `next` names: null when the stream holds nothing more for
  now. There is no total; a client that follows a live stream asks again with
  the last cursor it was given.

      {"style": "cursor", "limit_max": 1000, "items": "events",
       "cursor": "after_seq", "next": "next_after_seq"}

`tests/test_pagination_contract.py` holds every declaration of the
application to these rules, and the CLI's generator
(`cli/xtask`, `cargo xtask codegen`) refuses a list it binds that declares
none or breaks one.
"""

from __future__ import annotations

from typing import Any, Dict

from pydantic import Field
from app.core.model_base import BrutorModel

EXTENSION = "x-brutor-pagination"


def offset_pagination(*, items: str, limit_max: int) -> Dict[str, Any]:
    """The `openapi_extra` of an offset-paginated list: its items are under
    `items`; `limit` is at most `limit_max` (the route's `le=`)."""
    if limit_max < 1:
        raise ValueError("limit_max must be positive")
    return {EXTENSION: {"style": "offset", "limit_max": limit_max, "items": items}}


def cursor_pagination(*, items: str, limit_max: int, cursor: str, next: str) -> Dict[str, Any]:
    """The `openapi_extra` of a cursor-paginated stream: its items are under
    `items`; the next page is asked with the query parameter `cursor` set to
    the answer's member `next` (null: nothing more for now)."""
    if limit_max < 1:
        raise ValueError("limit_max must be positive")
    return {
        EXTENSION: {
            "style": "cursor",
            "limit_max": limit_max,
            "items": items,
            "cursor": cursor,
            "next": next,
        }
    }


class OffsetPage(BrutorModel):
    """The members every offset-paginated answer carries beside its items."""

    total: int = Field(..., ge=0, description="Every item that matches, over all pages")
    limit: int = Field(..., ge=1, description="The largest number of items this page holds")
    offset: int = Field(..., ge=0, description="How many matching items come before this page")
