# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A query of the product on a tenant's table names a tenant, or the test that
ran it fails.

`tests/conftest.py` installs the guard before any test module is imported, so
it watches both suites in both editions and every engine a test makes. It reads
each SELECT, UPDATE, DELETE and `INSERT ... SELECT / ON CONFLICT DO UPDATE` as
the database gets it, whether the ORM wrote it or somebody by hand, and asks
`tests/sql_tenancy.py` which tenant tables it reaches without holding them to a
tenant. Which tables those are comes from the models: a new table with a
`tenant_id` is watched the day it is added.

**Whose query it is**: the innermost frame of this repository's source that is
no part of the guard. In a test, a migration or a script it is not judged; in
`app/` or `enterprise/brutor_enterprise/` it is the product's, and its place is
`file.py::function`.

**What the ORM does by itself for an object it has** is not judged: writing its
changes back by its key (a flush), reading it again (`refresh`, an expired
column), following a relationship. The object was read by a query that was
judged; and where a relationship leads is the links' matter
(`app/database/tenant_links.py`). `Session.get(Model, id)` is a query like any
other: it takes whatever id it is given.

**A row the session holds** holds what is linked to it. `WHERE group_id = :g` is
one tenant's when `:g` is the id of a group the session has read (by a judged
query) or made: the database holds both sides of that link to one tenant. The
same query with an id from the request, before anybody asked whose it is, fails.

**The places that name no tenant on purpose** are in
`tests/tenant_query_places.py`, each with its reason. A place there that is no
function any more fails `tests/test_tenant_query_guard.py`.

A statement the guard cannot read fails like one that names no tenant.

What it cannot see: a query no test runs; whether the tenant that is named is
the right one (`tests/test_route_tenant_isolation_sweep.py` asks each route
that); a table without a tenant column (its rows are reached through a parent
that has one); that a listed place does with the row what its reason says.
"""

from __future__ import annotations

import json
import os
import sys
import weakref
from contextvars import ContextVar
from dataclasses import dataclass
from functools import lru_cache
from types import MappingProxyType
from typing import Any, FrozenSet, List, Mapping, Optional, Set, Tuple

from tests import tenant_query_places
from tests.sql_tenancy import Schema, Unreadable, schema_of, unheld

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + os.sep
_PRODUCT = ("app" + os.sep, os.path.join("enterprise", "brutor_enterprise") + os.sep)
_GUARD = os.path.abspath(__file__)
_WORDS = ("SELECT", "UPDATE", "DELETE", "INSERT", "WITH", "(")


@dataclass(frozen=True)
class Unheld:
    place: str
    line: int
    tables: Tuple[str, ...]
    sql: str

    def __str__(self) -> str:
        return f"{self.place} (line {self.line}) reaches {', '.join(self.tables)}: {' '.join(self.sql.split())[:400]}"


#: What the running test's product code did; `conftest.py` clears and reads it.
EVENTS: List[Unheld] = []
_INSTALLED = False
_REPORT = bool(os.environ.get("BRUTOR_TENANT_QUERY_LOG"))


@lru_cache(maxsize=1)
def schema() -> Schema:
    import app.database.models  # noqa: F401  (registers every model)
    from app.database import Base, tenant_links

    return schema_of(Base.metadata, tenant_links.one_tenant_links(Base.metadata))


Known = FrozenSet[Tuple[str, FrozenSet[str]]]


@lru_cache(maxsize=None)
def tables_unheld(sql: str, known: Known = frozenset()) -> Tuple[str, ...]:
    """`known`: which parameters are the id of a row that is held, of which table."""
    try:
        return tuple(unheld(sql, schema(), dict(known)))
    except Unreadable as why:
        return (f"(this guard cannot read the statement: {why})",)


def _place() -> Optional[Tuple[str, int]]:
    """The product's function that ran the query, or None for somebody else's."""
    frame: Any = sys._getframe(2)
    while frame is not None:
        name = frame.f_code.co_filename
        if name.startswith(_HERE) and name != _GUARD and "site-packages" not in name:
            inside = name[len(_HERE):]
            if not inside.startswith(_PRODUCT):
                return None
            function = frame.f_code.co_qualname.replace("<locals>.", "")
            return f"{inside.replace(os.sep, '/')}::{function}", frame.f_lineno
        frame = frame.f_back
    return None


def _the_orms_own(context: Any) -> bool:
    """Whether the ORM asks by itself, for an object the session has."""
    options = getattr(context, "execution_options", None) or {}
    loading = options.get("_sa_orm_load_options")
    if loading is not None and (
            getattr(loading, "_refresh_state", None) is not None
            or getattr(loading, "_lazy_loaded_from", None) is not None):
        return True
    if "compiled_cache" in options:  # only a flush brings the mapper's own cache
        return True
    compiled = getattr(context, "compiled", None)
    # An eager load of a relationship in a query of its own (`selectinload`).
    return bool(getattr(getattr(compiled, "compile_state", None), "current_path", None))


def _named(statement: str, parameters: Any, context: Any) -> Tuple[str, Mapping[str, Any]]:
    """The statement with a name for each parameter, and their values. SQLite's
    `?` has none; the two that are one parameter get it back."""
    if isinstance(parameters, Mapping):
        return statement, parameters
    if not isinstance(parameters, (tuple, list)) or statement.count("?") != len(parameters):
        return statement, {}
    names = getattr(getattr(context, "compiled", None), "positiontup", None)
    if not names or len(names) != len(parameters):  # an `IN (...)` was written out: each is a value of its own
        names = [str(i) for i in range(len(parameters))]
    parts, values = statement.split("?"), {}
    text = parts[0]
    for i, name in enumerate(names):
        name = f"p{names.index(name)}"
        text += f"%({name})s{parts[i + 1]}"
        if i < len(parameters):
            values[name] = parameters[i]
    return text, values


#: The session whose statement runs, and in it the ids of the rows it holds.
_SESSION: ContextVar[Any] = ContextVar("tenant_query_guard_session", default=None)
_HELD = "tenant_query_guard_held"


def _rows_held(connection: Any) -> Mapping[Any, Set[str]]:
    session = _SESSION.get()
    session = session() if session is not None else None
    if session is None or connection not in getattr(session.get_transaction(), "_connections", ()):
        return {}
    return session.info.get(_HELD, {})


def _holds(session: Any, instance: Any) -> None:
    from sqlalchemy import inspect

    state = inspect(instance)
    table = getattr(state.mapper.local_table, "name", None)
    if state.identity is not None and len(state.identity) == 1 and table in schema().tenant:
        session.info.setdefault(_HELD, {}).setdefault(state.identity[0], set()).add(table)


def judge(statement: str, parameters: Any = None, context: Any = None, held: Mapping[Any, Set[str]] = MappingProxyType({})) -> None:
    if not statement.lstrip()[:6].upper().startswith(_WORDS):
        return
    where = _place()
    if where is None or _the_orms_own(context):
        return
    sql, values = _named(statement, parameters, context)
    tables = tables_unheld(sql)
    if tables and held:
        known = frozenset((name, frozenset(held[value])) for name, value in values.items()
                          if isinstance(value, (str, int)) and value in held)
        tables = tables_unheld(sql, known) if known else tables
    if tables and (_REPORT or not tenant_query_places.allowed(where[0], tables)):
        EVENTS.append(Unheld(where[0], where[1], tables, statement))


def install() -> None:
    global _INSTALLED
    if _INSTALLED:
        return
    from sqlalchemy import event
    from sqlalchemy.engine import Engine
    from sqlalchemy.orm import Session

    @event.listens_for(Engine, "before_cursor_execute")
    def _watch(connection, _cursor, statement, parameters, context, executemany):
        judge(statement, None if executemany else parameters, context, _rows_held(connection))

    @event.listens_for(Session, "do_orm_execute")
    def _whose_statement(state):
        _SESSION.set(weakref.ref(state.session))

    event.listen(Session, "loaded_as_persistent", _holds)
    event.listen(Session, "pending_to_persistent", _holds)
    _INSTALLED = True


def reported(test: str, events: List[Unheld]) -> bool:
    """With BRUTOR_TENANT_QUERY_LOG, the name of a file: every place that names
    no tenant is written to it, the listed ones too, and no test fails. That is
    how the list is reviewed."""
    log = os.environ.get("BRUTOR_TENANT_QUERY_LOG")
    if not log:
        return False
    with open(f"{log}.{os.getpid()}", "a", encoding="utf-8") as out:
        for e in events:
            out.write(json.dumps([e.place, e.line, e.tables, e.sql, test]) + "\n")
    return True


def installed() -> bool:
    return _INSTALLED


__all__ = ["EVENTS", "Unheld", "install", "installed", "judge", "schema", "tables_unheld"]
