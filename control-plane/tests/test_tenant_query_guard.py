# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The guard of the queries (`tests/tenant_query_guard.py`) sees what the product
sends to the database, and a test whose product code forgets the tenant fails.

A planted fault each: the ORM, a table by itself, SQL written by hand, an
update, a delete. The planted functions are compiled under the name of a file
of `app/`, so the guard takes them for the product's.
"""

from __future__ import annotations

import ast
import os
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.database.models.api_key import APIKey
from app.database.models.resource_group import ResourceGroup
from tests import tenant_query_guard as guard
from tests import tenant_query_places
from tests.two_tenant_world import A, B, fill

ROOT = Path(__file__).resolve().parents[1]
PLANTED = "app/services/planted.py"


@pytest.fixture()
def db():
    from tests.test_tenant_links import make_tenants

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        make_tenants(session)
        fill(session)
        session.commit()
    with Session(engine, autoflush=False) as session:
        yield session
        session.rollback()
    engine.dispose()
    guard.EVENTS.clear()


def product(source: str, **names):
    """The function `ask(db)` of `source`, as if it stood in `app/services/planted.py`."""
    body = "".join(f"    {line}\n" for line in source.strip().splitlines())
    scope = {"APIKey": APIKey, "ResourceGroup": ResourceGroup, "A": A, "B": B, **names}
    exec("from sqlalchemy import delete, select, text, update\n", scope)
    exec(compile(f"def ask(db):\n{body}", str(ROOT / PLANTED), "exec"), scope)
    return scope["ask"]


def seen(db, source: str) -> list:
    guard.EVENTS.clear()
    product(source)(db)
    found = [(e.place, e.tables) for e in guard.EVENTS]
    guard.EVENTS.clear()
    return found


FORGOTTEN = {
    "a query of the ORM": "db.query(APIKey).filter(APIKey.id == B.key).first()",
    "the row of an id": "db.get(APIKey, B.key)",
    "a select": "db.execute(select(APIKey.name).where(APIKey.id == B.key)).all()",
    "a table": "db.execute(select(APIKey.__table__).where(APIKey.__table__.c.id == B.key)).all()",
    "by hand": "db.execute(text('SELECT * FROM api_keys WHERE id = :id'), {'id': B.key}).all()",
    "by hand, in a join": "db.execute(text('SELECT 1 FROM tenants t JOIN api_keys k ON k.id = :id WHERE t.id = :t'), "
                          "{'id': B.key, 't': A.tenant}).all()",
    "on a connection": "db.connection().exec_driver_sql('SELECT * FROM api_keys WHERE id = ?', (B.key,)).all()",
    "an update": "db.query(APIKey).filter(APIKey.id == B.key).update({'name': 'x'}, synchronize_session=False)",
    "a delete": "db.execute(delete(APIKey).where(APIKey.id == B.key))",
    "a delete by hand": "db.execute(text('DELETE FROM api_keys WHERE id = :id'), {'id': B.key})",
    "a tenant that may be left out": "db.execute(text('SELECT * FROM api_keys WHERE (:t IS NULL OR tenant_id = :t)'), {'t': None}).all()",
    "the children of an id nobody asked about": "db.query(APIKey).filter(APIKey.group_id == B.key).all()",
}


@pytest.mark.parametrize("fault", sorted(FORGOTTEN))
def test_a_forgotten_tenant_is_seen(db, fault):
    assert seen(db, FORGOTTEN[fault]) == [(f"{PLANTED}::ask", ("api_keys",))]


HELD = {
    "a query with the tenant": "assert db.query(APIKey).filter(APIKey.id == A.key, APIKey.tenant_id == A.tenant).one()",
    "by hand": "assert db.execute(text('SELECT * FROM api_keys WHERE id = :id AND tenant_id = :t'), {'id': A.key, 't': A.tenant}).all()",
    "the children of a row it has": """
group = db.query(ResourceGroup).filter(ResourceGroup.id == A.key, ResourceGroup.tenant_id == A.tenant).one()
assert db.query(APIKey).filter(APIKey.group_id == group.id).all()
assert db.query(APIKey).filter(APIKey.group_id.in_([group.id])).all()
assert db.execute(text('SELECT * FROM api_keys WHERE group_id = :g'), {'g': group.id}).all()""",
    "the children of a row it made": """
db.add(ResourceGroup(id='made', tenant_id=A.tenant, name='made'))
db.flush()
db.query(APIKey).filter(APIKey.group_id == 'made').all()""",
    "what the ORM does for a row it has": """
key = db.query(APIKey).filter(APIKey.id == A.key, APIKey.tenant_id == A.tenant).one()
key.name = 'changed'
db.flush()
db.refresh(key)
db.expire(key)
assert key.name == 'changed' and key.group.id == A.key
db.delete(key)
db.flush()""",
}


@pytest.mark.parametrize("case", sorted(HELD))
def test_a_query_that_is_held_is_not_reported(db, case):
    assert seen(db, HELD[case]) == []


def test_a_tests_own_query_is_not_the_products(db):
    guard.EVENTS.clear()
    assert db.get(APIKey, B.key) is not None
    assert guard.EVENTS == []


def test_the_test_that_ran_it_fails(pytester_of_the_guard):
    failed, passed = pytester_of_the_guard
    assert "a query of the product reaches rows of any tenant" in failed
    assert "app/services/planted.py::ask (line 2) reaches api_keys: SELECT" in failed
    assert "1 failed, 1 passed" in passed


@pytest.fixture()
def pytester_of_the_guard(tmp_path):
    """A run of its own with a test that forgets the tenant and one that does not."""
    import subprocess
    import sys

    test = tmp_path / "test_planted.py"
    test.write_text(
        "from tests.test_tenant_query_guard import FORGOTTEN, HELD, db, product  # noqa: F401\n\n\n"
        "def test_it_forgets(db):\n    product(FORGOTTEN['by hand'])(db)\n\n\n"
        "def test_it_does_not(db):\n    product(HELD['by hand'])(db)\n", encoding="utf-8")
    environment = {k: v for k, v in os.environ.items() if k != "BRUTOR_TENANT_QUERY_LOG"}
    environment["PYTHONPATH"] = os.pathsep.join([str(ROOT), environment.get("PYTHONPATH", "")])
    run = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "tests.conftest",
                          "--rootdir", str(tmp_path), str(test)], cwd=tmp_path, capture_output=True, text=True, timeout=300,
                         env=environment)
    return run.stdout, run.stdout.strip().splitlines()[-1]


# ---------------------------------------------------------------------------
# The list
# ---------------------------------------------------------------------------


def _functions(path: Path) -> set:
    """Every function of a file as the guard names it: `Class.method`, `outer.inner`."""
    out = set()

    def walk(node, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not isinstance(child, ast.ClassDef):
                    out.add(prefix + child.name)
                walk(child, f"{prefix}{child.name}.")
            else:
                walk(child, prefix)

    walk(ast.parse(path.read_text(encoding="utf-8")), "")
    return out


def test_every_listed_place_is_a_function_on_tables_of_tenants():
    assert not tenant_query_places.TWICE, f"listed twice: {tenant_query_places.TWICE}"
    wrong = []
    for place, tables in tenant_query_places.places().items():
        file, _, function = place.partition("::")
        path = ROOT / file
        name = function.split(".<")[0]  # `<genexpr>`, `<lambda>`: the function they stand in
        if not path.is_file() or name not in _functions(path):
            wrong.append(f"{place}: no such function")
        unknown = tables - {"*"} - set(guard.schema().tenant)
        if unknown:
            wrong.append(f"{place}: no tables of tenants: {sorted(unknown)}")
    assert not wrong, "\n".join(wrong)


def test_a_listed_function_is_asked_again_on_another_table(monkeypatch):
    monkeypatch.setattr(tenant_query_places, "_ALLOWED", {"a.py::f": {"api_keys"}, "a.py::all": {"*"}})
    assert tenant_query_places.allowed("a.py::f", ("api_keys",))
    assert not tenant_query_places.allowed("a.py::f", ("api_keys", "end_users"))
    assert tenant_query_places.allowed("a.py::all", ("end_users",))
    assert not tenant_query_places.allowed("a.py::g", ("api_keys",))


def test_both_suites_are_watched():
    assert guard.installed()
