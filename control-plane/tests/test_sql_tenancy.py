# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What `tests/sql_tenancy.py` says of a statement: which tables of tenants it
reaches without holding them to one. Each kind of condition has a statement
that holds and one, a word away, that does not.
"""

from __future__ import annotations

import pytest

from app.database import Base
import app.database.models  # noqa: F401  (registers every model)
from tests.sql_tenancy import Unreadable, schema_of, unheld

#: Two links the database holds to one tenant; `api_keys.user_id` is not among them.
SCHEMA = schema_of(Base.metadata, {
    ("api_keys", "group_id"): ("resource_groups", "id"),
    ("resource_groups", "parent_group_id"): ("resource_groups", "id"),
    ("resource_group_guardrails", "resource_group_id"): ("resource_groups", "id"),
})
HELD: list = []
KEYS = ["api_keys"]
GROUPS = ["resource_groups"]
BOTH = ["api_keys", "resource_groups"]

STATEMENTS = [
    ("SELECT * FROM api_keys WHERE id=%(id)s", KEYS),
    ("SELECT * FROM api_keys WHERE id=:id AND tenant_id=:t", HELD),
    ("SELECT * FROM api_keys k WHERE (:t IS NULL OR k.tenant_id=:t)", KEYS),
    ("SELECT * FROM api_keys k WHERE (k.tenant_id IS NULL OR k.tenant_id=:t) AND id=1", HELD),
    ("SELECT * FROM api_keys k JOIN resource_groups g ON g.id=k.group_id WHERE g.tenant_id=:t", HELD),
    ("SELECT * FROM api_keys k JOIN resource_groups g ON g.id=k.user_id WHERE g.tenant_id=:t", KEYS),
    ("SELECT * FROM api_keys k LEFT JOIN resource_groups g ON g.id=k.group_id AND k.tenant_id=:t", KEYS),
    ((
        "SELECT * FROM api_keys k LEFT JOIN resource_groups g ON g.name=k.name AND "
        "g.tenant_id=k.tenant_id WHERE k.tenant_id=$1"), HELD),
    ("SELECT * FROM api_keys k LEFT JOIN resource_groups g ON g.name=k.name WHERE k.tenant_id=$1", GROUPS),
    ((
        "SELECT * FROM api_keys k WHERE EXISTS (SELECT 1 FROM resource_groups g WHERE g.id=k.group_id "
        "AND g.tenant_id='x')"), HELD),
    ((
        "SELECT * FROM api_keys k WHERE NOT EXISTS (SELECT 1 FROM resource_groups g WHERE "
        "g.id=k.group_id AND g.tenant_id='x')"), KEYS),
    ((
        "SELECT * FROM api_keys k WHERE tenant_id=:t AND NOT EXISTS (SELECT 1 FROM resource_groups g "
        "WHERE g.id=k.group_id)"), HELD),
    ("SELECT (SELECT count(*) FROM resource_groups) FROM api_keys k WHERE tenant_id=:t", GROUPS),
    ((
        "SELECT * FROM api_keys k WHERE 0=(SELECT count(*) FROM resource_groups g WHERE g.tenant_id=:t "
        "AND g.tenant_id=k.tenant_id)"), KEYS),
    ((
        "WITH g AS (SELECT id, tenant_id FROM resource_groups) SELECT * FROM g JOIN api_keys k ON "
        "k.group_id=g.id WHERE g.tenant_id=:t"), HELD),
    ((
        "WITH g AS (SELECT id, tenant_id FROM resource_groups) SELECT * FROM g JOIN api_keys k ON "
        "k.group_id=g.id WHERE k.tenant_id=:t AND g.id IN (SELECT id FROM g)"), GROUPS),
    ((
        "WITH RECURSIVE t(id,d) AS (SELECT id,0 FROM resource_groups WHERE id=:g AND tenant_id=:t UNION "
        "ALL SELECT g.id,t.d+1 FROM resource_groups g JOIN t ON g.parent_group_id=t.id WHERE t.d<5) "
        "SELECT * FROM api_keys WHERE group_id IN (SELECT id FROM t)"), HELD),
    ((
        "WITH RECURSIVE t AS (SELECT id,parent_group_id,0 d FROM resource_groups WHERE id=:g UNION ALL "
        "SELECT g.id,g.parent_group_id,t.d+1 FROM resource_groups g JOIN t ON g.id=t.parent_group_id) "
        "SELECT * FROM t"), GROUPS),
    ("UPDATE api_keys SET name=:n WHERE id=:id", KEYS),
    ("UPDATE api_keys k SET name=:n FROM resource_groups g WHERE k.group_id=g.id AND g.tenant_id=:t", HELD),
    ("DELETE FROM api_keys", KEYS),
    ((
        "DELETE FROM api_keys USING resource_groups g WHERE api_keys.tenant_id=g.tenant_id AND "
        "g.tenant_id=ANY(:ts)"), HELD),
    ("INSERT INTO api_keys (id,name) VALUES (:a,:b)", HELD),
    ("INSERT INTO api_keys (id,name) SELECT id,name FROM resource_groups", GROUPS),
    ("INSERT INTO api_keys (id) VALUES (:a) ON CONFLICT (id) DO UPDATE SET name='x'", KEYS),
    ("INSERT INTO api_keys (id) VALUES (:a) ON CONFLICT (tenant_id,name) DO UPDATE SET name='x'", HELD),
    ((
        "INSERT INTO api_keys (id) VALUES (:a) ON CONFLICT (id) DO UPDATE SET name='x' WHERE "
        "api_keys.tenant_id=EXCLUDED.tenant_id"), HELD),
    ("INSERT INTO api_keys (id) VALUES (:a) ON CONFLICT DO NOTHING", HELD),
    ("SELECT * FROM (SELECT tenant_id,count(*) n FROM api_keys GROUP BY tenant_id) x WHERE x.tenant_id=:t", HELD),
    ((
        "SELECT * FROM (SELECT tenant_id FROM api_keys UNION ALL SELECT tenant_id FROM resource_groups) "
        "x WHERE x.tenant_id=:t"), HELD),
    ((
        "SELECT * FROM (SELECT tenant_id FROM api_keys WHERE tenant_id=:t UNION ALL SELECT tenant_id "
        "FROM resource_groups) x"), GROUPS),
    ("SELECT * FROM api_keys WHERE (tenant_id,id) IN ((:a,:b),(:c,:d))", HELD),
    ("SELECT * FROM api_keys WHERE tenant_id=:t OR id=:i AND name='x'", KEYS),
    ("SELECT * FROM api_keys WHERE created_at BETWEEN :a AND :b AND tenant_id=:t", HELD),
    ("SELECT CASE WHEN a=1 AND b=2 THEN 1 END FROM api_keys WHERE tenant_id=CAST(:t AS text)", HELD),
    ((
        "SELECT * FROM resource_group_guardrails r JOIN resource_groups g ON g.id=r.resource_group_id "
        "JOIN api_keys k ON k.group_id=r.resource_group_id WHERE g.tenant_id=:t"), HELD),
    ((
        "SELECT * FROM api_keys k JOIN resource_groups g ON g.id=k.group_id JOIN tenants t ON "
        "t.id=g.tenant_id WHERE t.id=:x"), HELD),
    ("SELECT * FROM api_keys k, resource_groups g WHERE k.tenant_id=g.tenant_id", BOTH),
    ("SELECT * FROM api_keys WHERE tenant_id = tenant_id", KEYS),
    ("SELECT * FROM api_keys WHERE tenant_id != :t", KEYS),
    ("SELECT * FROM api_keys WHERE NOT (tenant_id = :t)", KEYS),
    ((
        "SELECT * FROM api_keys WHERE group_id IN (SELECT id FROM resource_groups WHERE tenant_id=:t) OR "
        "user_id IN (SELECT id FROM resource_groups WHERE tenant_id=:t)"), KEYS),
    ("SELECT * FROM api_keys WHERE {filter}", KEYS),
    ("CREATE TABLE x(a int)", HELD),
    ((
        "SELECT * FROM (SELECT id FROM api_keys k LEFT JOIN resource_groups g USING (tenant_id) WHERE "
        "k.tenant_id = :t) x"), HELD),
    ("SELECT * FROM api_keys WHERE tenant_id IS NOT DISTINCT FROM :t", HELD),
    ("SELECT * FROM api_keys WHERE lower(tenant_id) = :t", KEYS),
    ("SELECT * FROM api_keys WHERE tenant_id = lower(:t)", HELD),
    ("SELECT * FROM api_keys WHERE tenant_id = :t; DELETE FROM resource_groups", GROUPS),
    ("SELECT * FROM api_keys WHERE tenant_id = :t AND id IN (SELECT id FROM resource_groups)", GROUPS),
    ("SELECT * FROM api_keys k JOIN resource_groups g ON true WHERE k.tenant_id = :t", GROUPS),
    ("SELECT * FROM api_keys k RIGHT JOIN resource_groups g ON g.id = k.group_id AND g.tenant_id = :t", BOTH),
    ("SELECT * FROM api_keys WHERE tenant_id IN (SELECT id FROM tenants)", KEYS),
    ("SELECT * FROM api_keys WHERE tenant_id IN (SELECT id FROM tenants WHERE id = :t)", HELD),
    ("SELECT * FROM api_keys WHERE tenant_id NOT IN (:t)", KEYS),
    ("SELECT * FROM api_keys WHERE CASE WHEN tenant_id = :t THEN true ELSE true END", KEYS),
    ("SELECT EXTRACT(epoch FROM created_at), name IS DISTINCT FROM 'x' FROM api_keys WHERE tenant_id = :t", HELD),
    ("SELECT m.id FROM tenants t JOIN api_keys m ON m.id = t.default_judge_model_id WHERE t.id = :t", KEYS),
    ("DELETE FROM api_keys WHERE ctid = ANY(ARRAY(SELECT ctid FROM api_keys WHERE tenant_id = :t LIMIT 5))", HELD),
    ("DELETE FROM api_keys WHERE ctid = ANY(ARRAY(SELECT ctid FROM api_keys WHERE id = :t LIMIT 5))", KEYS),
    ("SELECT * FROM api_keys WHERE name LIKE '%\\' AND tenant_id = 'a'", HELD),
    ("SELECT * FROM api_keys WHERE 0 = 1", HELD),
    ("SELECT * FROM api_keys WHERE 1 = 1", KEYS),
    ("SELECT 'FROM resource_groups' FROM api_keys WHERE tenant_id = :t -- FROM resource_groups", HELD),
]


@pytest.mark.parametrize("sql, tables", STATEMENTS, ids=[str(i) for i in range(len(STATEMENTS))])
def test_what_a_statement_reaches_without_a_tenant(sql, tables):
    assert unheld(sql, SCHEMA) == tables, sql


@pytest.mark.parametrize("sql", ["SELECT * FROM api_keys WHERE (id = :i", "SELECT * FROM api_keys WHERE id = 'a", "WITH x AS () SELECT 1"])
def test_a_statement_it_cannot_read_is_never_passed(sql):
    with pytest.raises(Unreadable):
        unheld(sql, SCHEMA)


@pytest.mark.parametrize("sql, tables", [
    ("SELECT * FROM api_keys WHERE group_id = %(g)s", HELD),
    ("SELECT * FROM api_keys WHERE group_id IN (%(g)s, %(h)s)", HELD),
    ("SELECT * FROM resource_groups WHERE id = %(g)s", HELD),
    # Not the row that is held, not all of them, or not along a link the database holds.
    ("SELECT * FROM api_keys WHERE group_id = %(other)s", KEYS),
    ("SELECT * FROM api_keys WHERE group_id IN (%(g)s, %(other)s)", KEYS),
    ("SELECT * FROM api_keys WHERE user_id = %(g)s", KEYS),
    ("SELECT * FROM api_keys WHERE id = %(g)s", KEYS),
    ("SELECT * FROM api_keys WHERE group_id != %(g)s", KEYS),
])
def test_what_is_linked_to_a_row_that_is_held_is_held(sql, tables):
    group = frozenset({"resource_groups"})
    assert unheld(sql, SCHEMA, {"g": group, "h": group}) == tables


def test_the_tables_of_tenants_come_from_the_models():
    """A new table with a tenant column is watched at once."""
    import sqlalchemy as sa

    metadata = sa.MetaData()
    sa.Table("new_things", metadata, sa.Column("id", sa.String), sa.Column("tenant_id", sa.String))
    sa.Table("catalogue", metadata, sa.Column("id", sa.String))
    schema = schema_of(metadata, {})
    assert unheld("SELECT * FROM new_things WHERE id = :i", schema) == ["new_things"]
    assert unheld("SELECT * FROM catalogue WHERE id = :i", schema) == []
