# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Walk a paged list route to its end, and hold its bounds.

The page contract (`tests/list_page_contract.py`): ``limit`` and ``offset``
in, the page with ``total``, ``limit`` and ``offset`` out; the total counts
every row matching, on every page, a page past the end included; consecutive
pages neither repeat nor skip a row; a size or offset out of range is a 422,
never a clamp.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Sequence, Tuple


def _join(url: str, query: str) -> str:
    return f"{url}{'&' if '?' in url else '?'}{query}"


def walk(
    client: Any,
    url: str,
    headers: Dict[str, str],
    *,
    items: str,
    limit: int,
    key: Callable[[Dict[str, Any]], Any] = lambda row: row["id"],
) -> Tuple[List[Any], int]:
    """Every row's key, page by page, and the total the pages agree on."""
    keys: List[Any] = []
    offset, totals = 0, set()
    while True:
        r = client.get(_join(url, f"limit={limit}&offset={offset}"), headers=headers)
        assert r.status_code == 200, r.text
        body = r.json()
        assert (body["limit"], body["offset"]) == (limit, offset), body
        rows = body[items]
        assert len(rows) <= limit
        keys.extend(key(row) for row in rows)
        totals.add(body["total"])
        offset += limit
        if offset >= body["total"]:
            break
    assert len(totals) == 1, f"the total moved between pages: {totals}"
    total = totals.pop()
    past = client.get(_join(url, f"limit={limit}&offset={total + limit}"), headers=headers)
    assert past.status_code == 200, past.text
    assert past.json()[items] == [] and past.json()["total"] == total, "a page past the end keeps the total"
    assert len(keys) == len(set(keys)), "a row repeated across pages"
    assert len(keys) == total, "the pages do not add up to the total"
    return keys, total


def refuses_out_of_range(
    client: Any,
    url: str,
    headers: Dict[str, str],
    *,
    max_limit: int,
    extra: Sequence[str] = (),
) -> None:
    """A size of 0 or above the maximum, or a negative offset, is a 422."""
    for bad in ("limit=0", f"limit={max_limit + 1}", "offset=-1", *extra):
        r = client.get(_join(url, bad), headers=headers)
        assert r.status_code == 422, f"{bad}: {r.status_code} {r.text}"
