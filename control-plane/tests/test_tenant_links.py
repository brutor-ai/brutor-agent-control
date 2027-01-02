# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Both sides of a link are one tenant's (`app/database/tenant_links.py`).

* Every link of the models has exactly one decision, and the decision fits the
  table. A new link fails until it has one.
* On Postgres, for every link there is: a row of A cannot be made to point to
  B's object, and can to A's. The objects are the isolation sweep's
  (`tests/two_tenant_world.py`), so a new link is tried the day it is added.
* What the deletion of a parent does is what it did.

What the database holds in a schema made by the revisions is the same:
`test_alembic_head_is_the_models_schema.py`; what the revision does with rows
that are there: `test_lnk1_one_tenant_links_migration.py`.
"""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import IntegrityError

import tests.conftest  # noqa: F401  (the SQLite shims)
import app.database.models  # noqa: F401  (registers every model)
from app.database import Base, tenant_links
from tests.admin_endpoint_harness import throwaway_pg_database
from tests.named_without_a_key import FOREIGN, RECORD, SETTING
from tests.two_tenant_world import A, B, fill, keys_off, row_of

ROOT = Path(__file__).resolve().parents[1]
METADATA = Base.metadata
LINKS = tenant_links.links_of(METADATA)
MEMBERSHIPS = {(table, column) for table, columns in tenant_links.MEMBERSHIPS.items() for column in columns.split()}
ONE_SIDE = set(tenant_links.ONE_SIDE.items())

on_postgres = pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")


def decisions_that_do_not_fit(metadata: sa.MetaData) -> list:
    """What is wrong between the models and the list of decisions."""
    links = tenant_links.links_of(metadata)
    decided = [*tenant_links.KEYS, *MEMBERSHIPS, *ONE_SIDE, *tenant_links.SPELLED_OUT]
    out = [f"{t}.{c}: a link without a decision in app/database/tenant_links.py" for t, c in set(links) - set(decided)]
    out += [f"{t}.{c}: a decision for a link that is not there" for t, c in set(decided) - set(links)]
    out += [f"{t}.{c}: decided twice" for t, c in set(decided) if decided.count((t, c)) > 1]
    for (table, column), key in links.items():
        own = metadata.tables[table]
        has_tenant = tenant_links.tenant_column(own) in own.c and (table == "tenants" or "tenant_id" in own.c)
        if (table, column) in tenant_links.KEYS:
            if not has_tenant or own.c[tenant_links.tenant_column(own)].nullable:
                out.append(f"{table}.{column}: a key with the tenant holds nothing where the tenant can be empty")
            if [e.column.name for e in key.elements] != ["id"]:
                out.append(f"{table}.{column}: only a link to `id` gets the key")
        elif (table, column) in tenant_links.SPELLED_OUT:
            if "tenant_id" not in key.column_keys:
                out.append(f"{table}.{column}: the model's key has no tenant in it")
        elif has_tenant:
            out.append(f"{table}.{column}: {table} has a tenant column: give it the key")
        else:
            sides = sum(1 for t, _ in links if t == table)
            if (sides > 1) != ((table, column) in MEMBERSHIPS):
                out.append(f"{table}.{column}: {table} has {sides} sides")
    return sorted(out)


def test_every_link_has_one_decision_that_fits():
    assert len(LINKS) > 150
    found = decisions_that_do_not_fit(METADATA)
    assert not found, "\n".join(found)


def test_a_new_link_is_found():
    """The planted fault: a table nobody has decided about."""
    metadata = sa.MetaData()
    for table in METADATA.tables.values():
        table.to_metadata(metadata)
    sa.Table("new_things", metadata, sa.Column("id", sa.String, primary_key=True),
             sa.Column("tenant_id", sa.String, nullable=False),
             sa.Column("group_id", sa.String, sa.ForeignKey("resource_groups.id")))
    assert decisions_that_do_not_fit(metadata) == [
        "new_things.group_id: a link without a decision in app/database/tenant_links.py",
        "new_things.group_id: new_things has a tenant column: give it the key"]


def test_an_id_a_caller_types_is_one_within_its_tenant():
    """Of the request models that create something, those with an `id` of the
    caller's: the row's key has the tenant in it, so that a taken id tells
    nothing about another tenant."""
    typed = {"RoutingGroupCreate": "llm_routing_group"}
    found = set()
    for module in sorted((ROOT / "app" / "api" / "v1" / "models").rglob("*.py")) + sorted(
            (ROOT / "enterprise" / "brutor_enterprise").rglob("*.py")):
        for node in ast.walk(ast.parse(module.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ClassDef) and re.search(r"Create(Request)?$", node.name) and any(
                    isinstance(n, ast.AnnAssign) and getattr(n.target, "id", "") == "id" for n in node.body):
                found.add(node.name)
    assert found == set(typed), "an id the caller types needs the tenant in the key of its table"
    assert all(tenant_links.keyed_by_tenant(METADATA.tables[t]) for t in typed.values())


def _named_without_a_key(metadata: sa.MetaData) -> set:
    return {(table.name, column.name) for table in metadata.tables.values() for column in table.c
            if ("tenant_id" in table.c or table.name == "tenants") and column.name != "tenant_id"
            and re.search(r"_ids?$|_ref$", column.name) and not column.foreign_keys}


def test_every_id_without_a_key_has_a_reason():
    listed = [(table, column) for reason in (SETTING, FOREIGN, RECORD) for table, columns in reason.items()
              for column in columns.split()]
    assert len(listed) == len(set(listed)), "listed twice"
    found = _named_without_a_key(METADATA)
    assert not found - set(listed), f"give each a foreign key, or its reason in tests/named_without_a_key.py: {found - set(listed)}"
    assert not set(listed) - found, f"no longer there: {set(listed) - found}"


def test_the_models_keep_the_key_on_the_column():
    """SQLAlchemy joins along it, and SQLite gets it (the module says why)."""
    key = LINKS[("api_keys", "group_id")]
    assert [e.parent.name for e in key.elements] == ["group_id"]
    from sqlalchemy.dialects import postgresql, sqlite
    from sqlalchemy.schema import CreateTable

    table = METADATA.tables["api_keys"]
    assert "FOREIGN KEY(tenant_id, group_id) REFERENCES resource_groups (tenant_id, id) ON DELETE CASCADE" in str(
        CreateTable(table).compile(dialect=postgresql.dialect()))
    assert "FOREIGN KEY(group_id) REFERENCES resource_groups (id) ON DELETE CASCADE" in str(
        CreateTable(table).compile(dialect=sqlite.dialect()))


# ---------------------------------------------------------------------------
# In the database
# ---------------------------------------------------------------------------


def make_tenants(connection) -> None:
    """Both tenants, and the administrator of each that `fill` looks for."""
    keys_off(connection)  # its role is made by `fill`
    admins, tenants = METADATA.tables["tenant_admins"], METADATA.tables["tenants"]
    for person in (A, B):
        connection.execute(tenants.insert().values(
            id=person.tenant, name=person.tenant, display_name=person.tenant,
            primary_contact_email=f"a@{person.tenant}.example"))
        connection.execute(admins.insert().values(
            id=f"admin-{person.tenant}", tenant_id=person.tenant, username=f"admin_{person.tenant}",
            email=f"b@{person.tenant}.example", password_hash="x", role_id=person.key))


#: The CHECKs and the other triggers of the schema: a changed row would break
#: one of them before the rule this file asks about is reached.
OTHER_RULES = """
SELECT format('ALTER TABLE %I DROP CONSTRAINT %I', conrelid::regclass::text, conname) FROM pg_constraint
 WHERE contype = 'c' AND connamespace = 'public'::regnamespace
UNION ALL
SELECT format('DROP TRIGGER %I ON %I', tgname, tgrelid::regclass::text) FROM pg_trigger
 WHERE NOT tgisinternal AND tgname NOT LIKE '%\\_one\\_tenant' AND tgname NOT LIKE '%\\_keeps\\_its\\_tenant'
   AND tgname NOT LIKE '%bound\\_via' AND tgname NOT LIKE '%\\_takes\\_its\\_bindings'
"""


@pytest.fixture(scope="module")
def world():
    """A schema made from the models, with one object of every kind for A and
    B, and of its rules the ones on tenants and keys alone."""
    from sqlalchemy.orm import Session

    for url in throwaway_pg_database("tenant_links"):
        engine = sa.create_engine(url, future=True)
        try:
            METADATA.create_all(engine)
            with Session(engine) as session:
                make_tenants(session)
                fill(session)
                for statement in session.execute(sa.text(OTHER_RULES)).scalars().all():
                    session.execute(sa.text(statement))
                session.commit()
            yield engine
        finally:
            engine.dispose()


def _own_row(table: sa.Table, person) -> sa.ColumnElement:
    """The row the world made of `table` for `person`."""
    if table.name == "tenants":
        return table.c.id == person.tenant
    row = row_of(table, person)
    return sa.and_(*(column == row[column.name] for column in table.primary_key.columns if column.name in row))


def _is_unique(table: sa.Table, column: str) -> bool:
    return any(column in c.columns.keys() for c in table.constraints
               if isinstance(c, (sa.UniqueConstraint, sa.PrimaryKeyConstraint))) or any(
        i.unique and column in {getattr(e, "name", None) for e in i.expressions} for i in table.indexes)


@on_postgres
@pytest.mark.parametrize("table, column", sorted(LINKS), ids=lambda v: v)
def test_a_row_of_one_tenant_cannot_point_to_a_row_of_another(world, table, column):
    if (table, column) in ONE_SIDE:
        pytest.skip("one parent: the row is its parent's tenant's")
    own = METADATA.tables[table]
    parent_column = next(e.column for e in LINKS[(table, column)].elements if e.parent.name == column)
    ids = {person: row_of(parent_column.table, person)[parent_column.name] for person in (A, B)}
    with world.connect() as connection:
        transaction = connection.begin()
        if _is_unique(own, column):  # B's row has what A's would get
            connection.execute(own.delete().where(_own_row(own, B)))
        found = connection.execute(sa.select(sa.func.count()).select_from(own).where(_own_row(own, A))).scalar()
        assert found == 1, "the world has no such row of A"
        kept = connection.execute(own.update().where(_own_row(own, A)).values({column: ids[A]}))
        assert kept.rowcount == 1
        with pytest.raises(IntegrityError) as refused, connection.begin_nested():
            connection.execute(own.update().where(_own_row(own, A)).values({column: ids[B]}))
        assert refused.value.orig.pgcode == "23503", refused.value
        transaction.rollback()


@on_postgres
@pytest.mark.parametrize("table", sorted({p for sides in tenant_links.membership_parents(METADATA).values() for _, p in sides}))
def test_a_joined_row_never_becomes_another_tenants(world, table):
    own = METADATA.tables[table]
    with world.connect() as connection:
        with pytest.raises(IntegrityError) as refused, connection.begin():
            connection.execute(own.update().where(_own_row(own, A)).values(tenant_id=B.tenant))
        assert refused.value.orig.pgcode == "23503"
        with connection.begin():
            connection.execute(own.update().where(_own_row(own, A)).values(tenant_id=A.tenant))


@on_postgres
def test_deleting_a_parent_does_what_it_did(world):
    """The row that goes with it goes; the one that only names it keeps its
    tenant and everything else."""
    groups, runs, keys = (METADATA.tables[t] for t in ("resource_groups", "usage_logs", "api_keys"))
    with world.connect() as connection:
        transaction = connection.begin()
        before = connection.execute(sa.select(runs).where(_own_row(runs, A))).mappings().one()
        assert before["group_id"] == A.key
        connection.execute(groups.delete().where(groups.c.id == A.key))
        after = connection.execute(sa.select(runs).where(_own_row(runs, A))).mappings().one()
        assert dict(after) == {**before, "group_id": None}
        left = connection.execute(sa.select(keys.c.tenant_id).where(keys.c.id.in_([A.key, B.key]))).scalars().all()
        assert left == [B.tenant]
        transaction.rollback()


@on_postgres
def test_a_membership_of_a_row_that_is_not_there_is_refused_by_its_key(world):
    """The trigger leaves it to the foreign key; an empty side names nothing."""
    models = METADATA.tables["resource_group_llm_models"]
    with world.connect() as connection:
        with pytest.raises(IntegrityError) as refused, connection.begin():
            connection.execute(models.update().where(_own_row(models, A)).values(llm_model_id="nobody"))
        assert "two tenants" not in str(refused.value)
        with connection.begin() as transaction:
            connection.execute(models.update().where(_own_row(models, A)).values(bound_via_routing_group_id=None))
            transaction.rollback()


@on_postgres
def test_a_derived_binding_names_a_routing_group_of_its_tenant_and_goes_with_it(world):
    """`bound_via_routing_group_id` is held by triggers: a routing group's id
    is one within its tenant, and the table has no tenant column."""
    models, groups = METADATA.tables["resource_group_llm_models"], METADATA.tables["llm_routing_group"]
    derived = models.c.bound_via_routing_group_id
    with world.connect() as connection:
        transaction = connection.begin()
        for group in (B.key, "nobody"):
            with pytest.raises(IntegrityError) as refused, connection.begin_nested():
                connection.execute(models.update().where(_own_row(models, A)).values({derived: group}))
            assert refused.value.orig.pgcode == "23503"
        # One id at two tenants: each binding is its own tenant's.
        for person in (A, B):
            connection.execute(groups.insert().values(**row_of(groups, person, id="shared")))
            connection.execute(models.update().where(_own_row(models, person)).values({derived: "shared"}))
        connection.execute(groups.delete().where(groups.c.tenant_id == A.tenant, groups.c.id == "shared"))
        left = connection.execute(sa.select(models.c.resource_group_id).where(derived == "shared")).scalars().all()
        assert left == [B.key]
        transaction.rollback()
