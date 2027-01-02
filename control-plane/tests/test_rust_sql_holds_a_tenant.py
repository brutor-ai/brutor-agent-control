# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The SQL in the Core Gateway's source names a tenant, or the function has a
reason in `tests/rust_tenant_places.py`.

The gateway's queries run in the gateway, where this repository's guard of
running queries (`tests/tenant_query_guard.py`) cannot be. They are texts in
its source, so they are read there: `tests/rust_sql.py` finds them and says what
it cannot see, `tests/sql_tenancy.py` judges them, and the tables that are
tenants' come from the models. `enterprise/tests/test_rust_sql_holds_a_tenant_enterprise.py`
holds the Enterprise programs.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.core_repo import core_repo_path
from tests.rust_sql import problems, statements
from tests.rust_tenant_places import CORE_GATEWAY, HELD_ROW
from tests.tenant_query_guard import schema


def test_every_statement_of_the_core_gateway_names_a_tenant_or_has_a_reason():
    root = core_repo_path() / "src"
    assert len(statements(root)) > 500, "the statements are no longer found"
    found = problems(root, schema(), CORE_GATEWAY)
    assert not found, "\n".join(found)


def _program(tmp_path: Path, source: str) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.rs").write_text(source, encoding="utf-8")
    return tmp_path / "src"


#: A planted fault each: the source, and what is said of it.
PLANTED = {
    "a query": ('async fn f() { sqlx::query("SELECT id FROM api_keys WHERE id = $1"); }', "a.rs::f"),
    "a raw text": ('fn f() { q(r#"DELETE FROM "api_keys" WHERE id = $1"#) }', "a.rs::f"),
    "a const": ('const Q: &str = "UPDATE api_keys SET name = $1 WHERE id = $2";', "a.rs::Q"),
    "a format": ('fn f() { q(format!("SELECT * FROM {table} WHERE id = $1")) }', "{table}"),
    "a filled in condition": ('fn f() { q(format!("SELECT * FROM api_keys WHERE {filter}")) }', "a.rs::f"),
    "a const filled in": ('const COLS: &str = "id, name";\nfn f() { q(format!("SELECT {COLS} FROM api_keys")) }', "a.rs::f"),
    "a concat": ('fn f() { q(concat!("SELECT id FROM api_keys ", "WHERE id = $1 AND ", ok!("k."))) }', "a.rs::f"),
    "a beginning": ('fn f() { let mut s = String::from("SELECT id FROM api_keys WHERE id IN ("); s.push(x); }', "?"),
    "a from filled in": ('fn f() { q(format!("SELECT count(*) {} AND x", base)) }', "{}"),
    "a new table": ('fn g() { q("SELECT id FROM end_users WHERE id = $1"); q("DELETE FROM api_keys WHERE id = $1") }', "end_users"),
}


@pytest.mark.parametrize("fault", sorted(PLANTED))
def test_a_planted_statement_without_a_tenant_is_found(tmp_path, fault):
    source, said = PLANTED[fault]
    found = problems(_program(tmp_path, source), schema(), {HELD_ROW: {"a.rs": "g:api_keys"}} if "g()" in source else {})
    assert len(found) == 1 and said in found[0], found


NOTHING_WRONG = '''
//! SELECT * FROM api_keys
const COLS: &str = "id, name";
const HELD: &str = "tenant_id = $1";
/* "SELECT * FROM api_keys" */
fn f() {
    // "SELECT * FROM api_keys"
    q(format!("SELECT {COLS} FROM api_keys WHERE {HELD}"));
    q(concat!("SELECT id FROM api_keys ", "WHERE tenant_id = $1 AND ", ok!("k.")));
    q("SELECT id FROM api_keys \\
       WHERE tenant_id = $1");
    log("Select a key from the list");
}
#[cfg(test)]
mod tests { fn t() { q("SELECT * FROM api_keys"); let brace = "}"; q("DELETE FROM api_keys") } }
'''


def test_a_statement_with_a_tenant_a_comment_and_a_test_are_not_reported(tmp_path):
    root = _program(tmp_path, NOTHING_WRONG)
    assert problems(root, schema(), {}) == []
    assert len(statements(root)) == 3


def test_a_reason_nobody_needs_any_more_is_reported(tmp_path):
    root = _program(tmp_path, 'fn f() { q("SELECT id FROM api_keys WHERE tenant_id = $1") }')
    assert problems(root, schema(), {HELD_ROW: {"a.rs": "f:api_keys"}}) == [
        "a.rs::f is listed for api_keys and does not reach it without a tenant: take it from the list"]
