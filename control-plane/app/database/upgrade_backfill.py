# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a revision does to the rows an earlier release wrote, when its new rule
would refuse them.

The revisions after 0.11.33 were written for an installation that starts
from scratch, and each could only succeed on tables with no row its new rule
refuses. An installation of 0.11.33 that holds data is upgraded with that
data (`./docker-start.sh --upgrade-from`), so each such revision first brings
its rows within the rule, here, then applies it:

* `rename_duplicates`: a name made unique where an earlier release let two
  rows share it (the first row by id keeps it, each other one gets `-2`,
  `-3`, ...);
* `name_fact_extractors`: a fact extractor gets the name configuration as
  code names it by, from the action it reads.

Each change is logged with the row's id (a name is not a secret). The
functions are a record, like the revisions that call them: a change of what
one does is a new function, never an edit of this one.
"""

from __future__ import annotations

import logging
import re
from typing import Optional, Sequence

from sqlalchemy import inspect, text
from sqlalchemy.engine import Connection

log = logging.getLogger("alembic.runtime.migration")


def _length(bind: Connection, table: str, column: str) -> Optional[int]:
    for described in inspect(bind).get_columns(table):
        if described["name"] == column:
            return getattr(described["type"], "length", None)
    raise LookupError(f"{table}.{column} does not exist")


def _free_name(value: str, taken: set, max_length: Optional[int]) -> str:
    """`value` with the first suffix `-2`, `-3`, ... that is not in `taken`,
    cut to `max_length`."""
    n = 2
    while True:
        suffix = f"-{n}"
        base = value if max_length is None else value[: max_length - len(suffix)]
        candidate = base + suffix
        if candidate not in taken:
            return candidate
        n += 1


def rename_duplicates(bind: Connection, table: str, keys: Sequence[str], column: str = "name",
                      id_column: str = "id") -> int:
    """Rows of `table` with the same `keys` and the same `column`: the first by
    `id_column` keeps its value; each other one gets the first free `-2`,
    `-3`, ... A row whose key holds a null is no duplicate (a unique index
    does not compare nulls). Returns how many rows were renamed."""
    max_length = _length(bind, table, column)
    present = " AND ".join(f"{k} IS NOT NULL" for k in [*keys, column])
    rows = bind.execute(text(
        f"SELECT {id_column}, {', '.join(keys)}, {column} FROM {table} WHERE {present} ORDER BY {id_column}"
    )).all()
    taken: dict[tuple, set] = {}
    for row in rows:
        taken.setdefault(tuple(row[1:-1]), set()).add(row[-1])
    seen: set = set()
    renamed = 0
    for row in rows:
        key, value = tuple(row[1:-1]), row[-1]
        if (key, value) not in seen:
            seen.add((key, value))
            continue
        new = _free_name(value, taken[key], max_length)
        bind.execute(text(f"UPDATE {table} SET {column} = :new WHERE {id_column} = :id"), {"new": new, "id": row[0]})
        taken[key].add(new)
        seen.add((key, new))
        renamed += 1
        log.warning("%s %s: %s %r was another row's too; renamed %r", table, row[0], column, value, new)
    return renamed


_SLUG_CUT = re.compile(r"[^a-z0-9]+")


def _slug(action: str) -> str:
    slug = _SLUG_CUT.sub("-", action.lower()).strip("-")[:56].strip("-")
    return slug or "extractor"


def name_fact_extractors(bind: Connection) -> int:
    """A name for each fact extractor without one: a slug of the action it
    reads, made unique within its AI System (`-2`, `-3`, ...)."""
    taken: dict[tuple, set] = {}
    rows = bind.execute(text(
        "SELECT id, tenant_id, group_id, action, name FROM run_fact_extractors ORDER BY id"
    )).all()
    for row in rows:
        if row[4] is not None:
            taken.setdefault((row[1], row[2]), set()).add(row[4])
    named = 0
    for extractor_id, tenant_id, group_id, action, name in rows:
        if name is not None:
            continue
        names = taken.setdefault((tenant_id, group_id), set())
        new = _slug(action or "")
        if new in names:
            new = _free_name(new, names, 64)
        names.add(new)
        bind.execute(text("UPDATE run_fact_extractors SET name = :n WHERE id = :id"), {"n": new, "id": extractor_id})
        named += 1
    if named:
        log.warning("run_fact_extractors: %d extractors named from the action each reads", named)
    return named
