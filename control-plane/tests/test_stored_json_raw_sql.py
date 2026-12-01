# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
JSON text written through raw SQL is the writer's text too.

The engine binds every value of a JSON type with `stored_json.dumps`
(`test_stored_json_numbers.py`). A raw statement does not see that: in
`text("... CAST(:doc AS jsonb) ...")` the bound value is a string the code
made itself, and the engine binds a string as it is. When the code made it
with `json.dumps`, a float of 1e16 or more is written with an exponent and
Postgres reads it back as an integer, the defect the writer exists to
prevent. So every raw statement that writes JSON binds text made by
`stored_json.dumps`: the keyring's re-encryption job (a rewritten JSON
document, the status row's `remaining`), the compliance tag containment
query, the agent-skill migrations' `validation_errors`, and the secrets
categories column default.

Each of those sites is tested here with the value it writes, on SQLite and
(BRUTOR_PG_TESTS=1) Postgres, and a guard keeps a new one from bypassing the
writer (`raw_json_writes`, whose docstring states the rule).
"""

from __future__ import annotations

import ast
import base64
import importlib.util
import json
import math
import os
import re
import struct
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

import pytest
import sqlalchemy as sa
from sqlalchemy import create_engine, text

from app.database import stored_json
from app.services.keyring import envelope, places, reencrypt
from app.services.keyring.columns import SealedColumn, Shape
from app.services.keyring.purpose import Purpose
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

CONTROL_PLANE = Path(__file__).resolve().parents[1]
PG = os.environ.get("BRUTOR_PG_TESTS") == "1"
needs_pg = pytest.mark.skipif(not PG, reason="needs Postgres; set BRUTOR_PG_TESTS=1")

#: Numbers a numeric does not keep as `json.dumps` writes them, and their neighbours.
NUMBERS = [1e16, 1e20, -1e20, 1.5e300, sys.float_info.max, -sys.float_info.max, 0.1, 5e-324, 10**20, 3, -0.0]


def _bits(number) -> str:
    return "0x%016x" % struct.unpack("<Q", struct.pack("<d", float(number)))[0]


def _same_numbers(read: list, written: list) -> bool:
    """Each number reads back as the one written: a float as the same float
    (negative zero as zero: the writer has one zero), an int as the int."""
    if len(read) != len(written):
        return False
    for r, w in zip(read, written):
        if type(r) is not type(w):
            return False
        if isinstance(w, float) and _bits(r) != _bits(0.0 if w == 0 else w):
            return False
        if isinstance(w, int) and r != w:
            return False
    return True


# ===========================================================================
# The guard
# ===========================================================================

#: Callables whose result is JSON text made by something other than the writer.
_SERIALIZERS = frozenset({"dumps", "json_dumps", "model_dump_json", "to_json"})
#: Calls that run a statement, and those that bind its parameters.
#: Modules whose `dumps` may be imported under another name.
_SERIALIZER_MODULES = frozenset({"json", "orjson", "ujson", "simplejson", "rapidjson"})
_RUNNERS = frozenset({"execute", "exec_driver_sql", "executemany", "scalar", "scalars"})
_SQL_MAKERS = frozenset({"text", "exec_driver_sql", "execute"})
_JSON_TYPE = r"(?:jsonb?|\{\})"
_CAST_BINDS = [
    re.compile(r"CAST\s*\(\s*:(\w+)\s+AS\s+" + _JSON_TYPE + r"\s*\)", re.I),
    re.compile(r"(?<![:\w]):(\w+)\s*::\s*" + _JSON_TYPE + r"(?!\w)", re.I),
    re.compile(r"CAST\s*\(\s*%\((\w+)\)s\s+AS\s+" + _JSON_TYPE + r"\s*\)", re.I),
    re.compile(r"%\((\w+)\)s\s*::\s*" + _JSON_TYPE + r"(?!\w)", re.I),
]
_BIND = r"(?::(\w+)|%\((\w+)\)s)(?!\s*::|\w)"
_UPDATE = re.compile(r"\bUPDATE\s+(?:\w+\.)?\"?(\w+)\"?\s+SET\s+(.*?)(?=\bWHERE\b|\bRETURNING\b|\bFROM\b|$)", re.I | re.S)
_INSERT = re.compile(r"\bINSERT\s+INTO\s+(?:\w+\.)?\"?(\w+)\"?\s*\(([^)]*)\)\s*VALUES\s*\(", re.I | re.S)
_DO_UPDATE = re.compile(r"\bDO\s+UPDATE\s+SET\s+(.*?)(?=\bWHERE\b|\bRETURNING\b|$)", re.I | re.S)
_ASSIGNMENT = re.compile(r"\"?(\w+)\"?\s*=\s*" + _BIND)


def json_columns() -> Set[Tuple[str, str]]:
    """`(table, column)` of every JSON or JSONB column of the schema."""
    import app.database.models  # noqa: F401
    from app.database import Base

    found = set()
    for table in Base.metadata.tables.values():
        for column in table.columns:
            kind = column.type
            if isinstance(kind, sa.JSON) or isinstance(getattr(kind, "impl", None), sa.JSON):
                found.add((table.name, column.name))
    return found


def _values_of(sql: str, start: int) -> List[str]:
    """The comma-separated values of the `VALUES (` list opening at `start`."""
    depth, item, items = 0, "", []
    for ch in sql[start:]:
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                items.append(item.strip())
                return items
            depth -= 1
        if ch == "," and depth == 0:
            items.append(item.strip())
            item = ""
            continue
        item += ch
    return items


def json_binds(sql: str, columns: Set[Tuple[str, str]]) -> Set[str]:
    """The parameters `sql` writes as JSON: cast to json or jsonb (or to a
    type the code fills in, `CAST(:x AS {type})`), or set into a JSON column."""
    binds = {m for pattern in _CAST_BINDS for m in pattern.findall(sql)}
    for match in _UPDATE.finditer(sql):
        table = match.group(1)
        for a in _ASSIGNMENT.finditer(match.group(2)):
            if (table, a.group(1)) in columns:
                binds.add(a.group(2) or a.group(3))
    for match in _INSERT.finditer(sql):
        table = match.group(1)
        names = [c.strip().strip('"') for c in match.group(2).split(",")]
        for name, value in zip(names, _values_of(sql, match.end())):
            bound = re.fullmatch(_BIND, value)
            if bound and (table, name) in columns:
                binds.add(bound.group(1) or bound.group(2))
        for update in _DO_UPDATE.finditer(sql, match.end()):
            for a in _ASSIGNMENT.finditer(update.group(1)):
                if (table, a.group(1)) in columns:
                    binds.add(a.group(2) or a.group(3))
    return binds


def _string(node: ast.AST) -> Optional[str]:
    """The text of a string expression, `{}` for each part filled in at run time."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _string(node.left), _string(node.right)
        if left is None and right is None:
            return None
        return (left if left is not None else "{}") + (right if right is not None else "{}")
    return None


def _name(func: ast.AST) -> Optional[str]:
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return None


class _Module:
    """One module: where each name's value comes from, as far as a reading
    of the module can tell."""

    def __init__(self, tree: ast.Module, columns: Set[Tuple[str, str]]):
        self.tree = tree
        self.columns = columns
        self.parent: Dict[ast.AST, ast.AST] = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parent[child] = node
        self.functions: Dict[str, List[ast.AST]] = {}
        self.writer_modules: Set[str] = set()
        self.writer_functions: Set[str] = set()
        self.serializer_functions: Set[str] = set()
        self.attribute_values: Dict[str, List[ast.AST]] = {}
        self.calls: List[ast.Call] = []
        self.binds: Set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, []).append(node)
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if node.module == "app.database" and alias.name == "stored_json":
                        self.writer_modules.add(alias.asname or alias.name)
                    if node.module == "app.database.stored_json" and alias.name == "dumps":
                        self.writer_functions.add(alias.asname or alias.name)
                    if node.module in _SERIALIZER_MODULES and alias.name in _SERIALIZERS:
                        self.serializer_functions.add(alias.asname or alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "app.database.stored_json":
                        self.writer_modules.add(alias.asname or alias.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Attribute):
                        self.attribute_values.setdefault(target.attr, []).append(node.value)
            elif isinstance(node, ast.Call):
                self.calls.append(node)
            sql = _string(node) if isinstance(node, (ast.Constant, ast.JoinedStr, ast.BinOp)) else None
            if sql:
                self.binds |= json_binds(sql, columns)

    # -- what a value is -------------------------------------------------

    def is_writer(self, call: ast.Call) -> bool:
        func = call.func
        if isinstance(func, ast.Name):
            return func.id in self.writer_functions
        if isinstance(func, ast.Attribute) and func.attr == "dumps":
            owner = ast.unparse(func.value)
            return owner in self.writer_modules or owner.endswith("stored_json")
        return False

    def is_serializer(self, call: ast.Call) -> bool:
        name = _name(call.func)
        if isinstance(call.func, ast.Name) and name in self.serializer_functions:
            return True
        return name in _SERIALIZERS and not self.is_writer(call) and not self._local(call)

    def _local(self, call: ast.Call) -> List[ast.AST]:
        func = call.func
        if isinstance(func, ast.Name) or (isinstance(func, ast.Attribute) and ast.unparse(func.value) in ("self", "cls")):
            return self.functions.get(_name(func), [])
        return []

    def _function_of(self, node: ast.AST) -> Optional[ast.AST]:
        while node in self.parent:
            node = self.parent[node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return node
        return None

    def _assigned(self, name: str, scope: ast.AST) -> List[ast.AST]:
        values = []
        for node in ast.walk(scope):
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                values.append(node.value)
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and \
                    isinstance(node.target, ast.Name) and node.target.id == name and node.value is not None:
                values.append(node.value)
        return values

    def _arguments_for(self, function: ast.AST, name: str) -> List[ast.AST]:
        """What the module's own calls of `function` pass as its parameter `name`."""
        params = [a.arg for a in function.args.posonlyargs + function.args.args]
        index = params.index(name) if name in params else None
        values = []
        for call in self.calls:
            if _name(call.func) != function.name:
                continue
            shift = 1 if params[:1] in (["self"], ["cls"]) and isinstance(call.func, ast.Attribute) else 0
            if index is not None and 0 <= index - shift < len(call.args):
                values.append(call.args[index - shift])
            values.extend(k.value for k in call.keywords if k.arg == name)
        return values

    def bypass(self, node: ast.AST, depth: int = 0, seen: Optional[Set[int]] = None) -> Optional[ast.AST]:
        """The node that makes `node`'s JSON text other than the writer's
        (a serializer's call, or JSON text put together by hand), or None."""
        seen = set() if seen is None else seen
        if depth > 10 or id(node) in seen:
            return None
        seen.add(id(node))
        more = lambda n: self.bypass(n, depth + 1, seen)  # noqa: E731
        if isinstance(node, ast.Call):
            if self.is_writer(node):
                return None
            local = self._local(node)
            if local:
                for function in local:
                    for ret in ast.walk(function):
                        made = more(ret.value) if isinstance(ret, ast.Return) and ret.value is not None else None
                        if made is not None:
                            return made
                return None
            if self.is_serializer(node):
                return node
            if isinstance(node.func, ast.Attribute) and node.func.attr == "format" and _string(node.func.value):
                return node
            return None
        if isinstance(node, ast.Constant):
            return node if isinstance(node.value, str) and stored_json._REWRITE.search(node.value) else None
        if isinstance(node, ast.JoinedStr):
            return node
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, (ast.Add, ast.Mod)) and (_string(node.left) is not None or _string(node.right) is not None):
                return node
            return None
        if isinstance(node, ast.IfExp):
            return more(node.body) or more(node.orelse)
        if isinstance(node, ast.BoolOp):
            return next(filter(None, (more(v) for v in node.values)), None)
        if isinstance(node, ast.Name):
            function = self._function_of(node)
            values = self._assigned(node.id, function) if function else []
            params = [a.arg for a in function.args.posonlyargs + function.args.args + function.args.kwonlyargs] \
                if function else []
            if function and node.id in params:
                values += self._arguments_for(function, node.id)
            if not values and not function:
                values = self._assigned(node.id, self.tree)
            return next(filter(None, (more(v) for v in values)), None)
        if isinstance(node, ast.Attribute):
            return next(filter(None, (more(v) for v in self.attribute_values.get(node.attr, []))), None)
        return None

    # -- where a statement binds its parameters --------------------------

    def _statement_binds(self, statement: ast.AST) -> Set[str]:
        sql = _string(statement)
        if sql is None and isinstance(statement, ast.Call) and _name(statement.func) == "text" and statement.args:
            sql = _string(statement.args[0])
        if sql is None and isinstance(statement, ast.Name):
            function = self._function_of(statement)
            for value in self._assigned(statement.id, function or self.tree):
                found = self._statement_binds(value)
                if found is not None:
                    return found
            return self.binds
        return json_binds(sql, self.columns) if sql is not None else self.binds

    def _entries(self, node: ast.AST, scope: Optional[ast.AST]) -> Iterable[Tuple[str, ast.AST]]:
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    yield key.value, value
        elif isinstance(node, (ast.List, ast.Tuple)):
            for element in node.elts:
                yield from self._entries(element, scope)
        elif isinstance(node, (ast.ListComp, ast.GeneratorExp)):
            yield from self._entries(node.elt, scope)
        elif isinstance(node, ast.Call) and _name(node.func) == "dict":
            for k in node.keywords:
                if k.arg:
                    yield k.arg, k.value
        elif isinstance(node, ast.Name) and scope is not None:
            for value in self._assigned(node.id, scope):
                yield from self._entries(value, scope)
            for sub in ast.walk(scope):
                if isinstance(sub, ast.Assign):
                    for t in sub.targets:
                        if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and t.value.id == node.id \
                                and isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str):
                            yield t.slice.value, sub.value

    def bound_values(self) -> Iterable[Tuple[str, ast.AST]]:
        """`(parameter, value)` of every parameter bound to a statement that
        writes it as JSON."""
        for call in self.calls:
            name = _name(call.func)
            scope = self._function_of(call)
            if name in _RUNNERS and call.args:
                binds = self._statement_binds(call.args[0])
                params = list(call.args[1:]) + [k.value for k in call.keywords if k.arg in ("parameters", "params")]
                for param in params:
                    for key, value in self._entries(param, scope):
                        if key in binds:
                            yield key, value
            elif name == "bindparams" and isinstance(call.func, ast.Attribute):
                binds = self._statement_binds(call.func.value)
                for k in call.keywords:
                    if k.arg in binds:
                        yield k.arg, k.value
            elif name == "bindparam" and call.args and isinstance(call.args[0], ast.Constant):
                value = call.args[1] if len(call.args) > 1 else next((k.value for k in call.keywords if k.arg == "value"), None)
                if value is not None and call.args[0].value in self.binds:
                    yield call.args[0].value, value

    def spliced(self) -> Iterable[ast.AST]:
        """Serializer calls whose text is put into the SQL itself."""
        for call in self.calls:
            if _name(call.func) not in _SQL_MAKERS or not call.args:
                continue
            sql = call.args[0]
            if _string(sql) is None and not (isinstance(sql, ast.Call) and _name(sql.func) == "format"):
                continue
            for node in ast.walk(sql):
                if isinstance(node, ast.Call) and self.is_serializer(node):
                    yield node


def raw_json_writes(root: Path, columns: Optional[Set[Tuple[str, str]]] = None) -> List[Tuple[str, int, int]]:
    """Every raw-SQL JSON write under `root` that does not bind the writer's
    text: `(file, line of the bound value, line of what made its text)`.

    The rule: JSON text that raw SQL writes is made by
    `app.database.stored_json.dumps`, the engine's own JSON serializer. A
    value bound to a parameter that the statement casts to json or jsonb
    (`CAST(:p AS jsonb)`, `:p::json`, `CAST(:p AS {type})` with the type
    filled in at run time, and the `%(p)s` forms of a DB-API cursor), or that
    it sets into a JSON or JSONB column of the schema (`UPDATE t SET c = :p`,
    `INSERT INTO t (c) VALUES (:p)`, `ON CONFLICT ... DO UPDATE SET c = :p`)
    must not be the text of another serializer (`json.dumps` under any
    name, `orjson.dumps`, a `model_dump_json()`, a `to_json()`), nor JSON
    put together by hand (an f-string, a `+` or `%` of text, a `.format`),
    nor a literal holding a number a numeric would not read back as
    written. The value is followed through the module: a local variable, a
    helper function's return, a parameter (to what the module's own calls
    pass), an attribute (to what the module assigns it), either branch of a
    conditional. A serializer's text spliced into the SQL itself
    (`text(f"... {json.dumps(x)} ...")`) is one too.

    `json.dumps` elsewhere is not a JSON write and is left alone: a log line,
    an HTTP body, a file, a hash's canonical text, a parameter the statement
    binds as text into a text column. A value the reading cannot follow (a
    parameter only another module passes, a container's item) is not
    reported: the engine's serializer guard and the site tests cover those."""
    columns = json_columns() if columns is None else columns
    found = []
    for path in sorted(root.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        module = _Module(ast.parse(source, filename=str(path)), columns)
        rel = str(path.relative_to(root))
        for _, value in module.bound_values():
            made = module.bypass(value)
            if made is not None:
                found.append((rel, value.lineno, made.lineno))
        for call in module.spliced():
            found.append((rel, call.lineno, call.lineno))
    return sorted(set(found))


PRODUCT_TREES = ["app", "enterprise/brutor_enterprise", "alembic"]


def test_no_raw_json_write_bypasses_the_writer():
    for tree in PRODUCT_TREES:
        root = CONTROL_PLANE / tree
        if root.is_dir():
            assert raw_json_writes(root) == [], tree


def test_the_guard_reads_the_schemas_json_columns():
    columns = json_columns()
    assert ("keyring_reencryption_status", "remaining") in columns
    assert ("agent_skills", "validation_errors") in columns
    assert ("agent_skills", "skill_md") not in columns


PLANT = '''
import json
import orjson
from json import dumps as jd
import sqlalchemy as sa
from sqlalchemy import bindparam, text
from app.database import stored_json
from app.database import stored_json as sj
from app.database.stored_json import dumps


def direct(c, doc):
    c.execute(text("UPDATE t SET a = CAST(:doc AS jsonb) WHERE id = :id"), {"doc": json.dumps(doc), "id": 1})


def postgres_cast(c, doc):
    c.execute(text("INSERT INTO t (a) VALUES (:doc::json)"), {"doc": jd(doc)})


def a_local(c, doc):
    payload = json.dumps(doc)
    c.execute(sa.text("UPDATE t SET a = :payload::jsonb"), {"payload": payload})


def _helper(value):
    return json.dumps(value)


def a_helper(c, doc):
    c.execute(text("UPDATE t SET a = CAST(:h AS json)"), {"h": _helper(doc)})


def by_hand(c, tag):
    c.execute(text("SELECT 1 WHERE tags @> CAST(:tag AS jsonb)"), {"tag": f'["{tag}"]'})


def concatenated(c, tag):
    c.execute(text("SELECT 1 WHERE tags @> CAST(:tag2 AS jsonb)"), {"tag2": '["' + tag + '"]'})


def _write(c, nxt):
    c.execute(text(f"UPDATE t SET a = CAST(:nxt AS {KIND})"), {"nxt": nxt})


def through_a_parameter(c, doc):
    _write(c, json.dumps(doc) if doc else "{}")


class Out:
    pass


def through_an_attribute(c, doc):
    out = Out()
    out.new_text = orjson.dumps(doc)
    c.execute(text("UPDATE t SET a = CAST(:x AS jsonb)"), {"x": out.new_text})


def a_model(c, model):
    c.execute(text("UPDATE probe SET doc = :m"), {"m": model.model_dump_json()})


def an_insert(c, doc):
    c.execute(text("INSERT INTO probe (id, doc) VALUES (:id, :i) ON CONFLICT (id) DO UPDATE SET doc = :u"),
              [{"id": 1, "i": json.dumps(doc), "u": json.dumps(doc)}])


def bound_later(c, doc):
    params = {"id": 1}
    params["late"] = json.dumps(doc)
    c.execute(text("UPDATE t SET a = CAST(:late AS jsonb)"), params)


def bindparams(c, doc):
    c.execute(text("UPDATE t SET a = CAST(:bp AS jsonb)").bindparams(bp=json.dumps(doc)))


def spliced(c, doc):
    c.execute(text("UPDATE t SET a = '" + json.dumps(doc) + "'"))


def a_cursor(cur, doc):
    cur.execute("UPDATE t SET a = %(cur)s::jsonb", {"cur": json.dumps(doc)})


def an_exponent(c):
    c.execute(text("UPDATE t SET a = CAST(:lit AS jsonb)"), {"lit": "[1e+20]"})


# --- not a bypass ---------------------------------------------------------

def written_by_the_writer(c, doc):
    c.execute(text("UPDATE t SET a = CAST(:ok1 AS jsonb)"), {"ok1": stored_json.dumps(doc)})
    c.execute(text("UPDATE t SET a = :ok2::json"), {"ok2": sj.dumps(doc)})
    c.execute(text("UPDATE probe SET doc = :ok3"), {"ok3": dumps(doc)})
    payload = stored_json.dumps(doc)
    c.execute(text("UPDATE t SET a = CAST(:ok4 AS jsonb)"), {"ok4": payload})
    c.execute(text("UPDATE t SET a = CAST(:ok5 AS jsonb)"), {"ok5": "[]"})


def not_a_json_write(c, log, http, doc):
    log.info(json.dumps(doc))
    http.post("/x", content=json.dumps(doc), json={"tag": json.dumps(doc)})
    c.execute(text("UPDATE t SET note = :note, a = CAST(:ok1 AS text)"), {"note": json.dumps(doc), "ok1": json.dumps(doc)})
    c.execute(text("UPDATE probe SET label = :label"), {"label": json.dumps(doc)})
    c.execute(text("UPDATE t SET n = :n"), {"n": 1 + 2})
    return {"doc": json.dumps(doc)}
'''


def test_the_guard_catches_every_planted_bypass_and_passes_the_writer(tmp_path):
    (tmp_path / "planted.py").write_text(PLANT)
    lines = PLANT.splitlines()

    def at(fragment: str) -> int:
        return next(i for i, line in enumerate(lines, start=1) if fragment in line)

    found = raw_json_writes(tmp_path, {("probe", "doc")})
    expected = [
        (at('"doc": json.dumps(doc), "id": 1'),) * 2,
        (at('{"doc": jd(doc)}'),) * 2,
        (at('{"payload": payload}'), at("payload = json.dumps(doc)")),
        (at('{"h": _helper(doc)}'), at("return json.dumps(value)")),
        (at('{"tag": f\'["{tag}"]\'}'),) * 2,
        (at("{\"tag2\": '[\"' + tag"),) * 2,
        (at('{"nxt": nxt}'), at("_write(c, json.dumps(doc)")),
        (at('{"x": out.new_text}'), at("out.new_text = orjson.dumps(doc)")),
        (at('{"m": model.model_dump_json()}'),) * 2,
        (at('[{"id": 1, "i": json.dumps(doc)'),) * 2,
        (at('params["late"] = json.dumps(doc)'),) * 2,
        (at("bindparams(bp=json.dumps(doc))"),) * 2,
        (at("json.dumps(doc) + \"'\""),) * 2,
        (at('{"cur": json.dumps(doc)}'),) * 2,
        (at('{"lit": "[1e+20]"}'),) * 2,
    ]
    assert [(line, made) for _, line, made in found] == sorted(e for e in expected), found
    assert {f for f, _, _ in found} == {"planted.py"}


def test_the_guard_follows_a_parameter_into_both_branches(tmp_path):
    (tmp_path / "m.py").write_text(
        "import json\nfrom sqlalchemy import text\n"
        "def w(c, v):\n    c.execute(text('UPDATE t SET a = CAST(:v AS jsonb)'), {'v': v})\n"
        "def ok(c):\n    w(c, '[]')\n"
        "def bad(c, d):\n    w(c, None or json.dumps(d))\n"
    )
    assert raw_json_writes(tmp_path, set()) == [("m.py", 4, 8)]


# ===========================================================================
# The sites: each writes the writer's text, and a number reads back as written
# ===========================================================================

@pytest.fixture(scope="module", params=["sqlite"] + (["postgres"] if PG else []))
def h(request):
    if request.param == "sqlite":
        harness = build_admin_harness([])
        yield harness
        harness.close()
        return
    for url in throwaway_pg_database("stored_json_raw_sql"):
        harness = build_admin_harness([], database_url=url)
        yield harness
        harness.close()


@pytest.fixture(scope="module")
def pg():
    """Postgres only: the sites whose SQL is Postgres SQL."""
    for url in throwaway_pg_database("stored_json_raw_sql_pg"):
        harness = build_admin_harness([], database_url=url)
        yield harness
        harness.close()


def _pg(h) -> bool:
    return h.engine.dialect.name == "postgresql"


class _Recorder:
    """A connection that records what is executed and returns no rows."""

    def __init__(self):
        self.executed: List[Tuple[str, dict]] = []

    def execute(self, statement, params=None):
        self.executed.append((str(statement), dict(params or {})))
        return self

    def first(self):
        return None

    def fetchall(self):
        return []


def _read_json(h, bound: str, kind: str):
    """`bound` as the backend reads it back from a `kind` (json or jsonb)."""
    with h.engine.connect() as c:
        if _pg(h):
            return c.execute(text(f"SELECT CAST(:v AS {kind})"), {"v": bound}).scalar()
        return json.loads(c.execute(text("SELECT json(:v)"), {"v": bound}).scalar())


# --- keyring re-encryption: the status row ----------------------------------

@needs_pg
def test_the_reencryption_status_remaining_reads_back_as_written(pg):
    """The status row is written with Postgres SQL (now(), ON CONFLICT)."""
    h = pg
    remaining = {f"k{i}": n for i, n in enumerate(NUMBERS)}
    report = reencrypt.PassReport(store="rawj.status", encrypting_kid="kid-new", remaining=remaining)
    reencrypt._record_status(h.engine, report)
    with h.engine.connect() as c:
        read = c.execute(text("SELECT remaining FROM keyring_reencryption_status WHERE store = 'rawj.status'")).scalar()
    assert _same_numbers([read[k] for k in remaining], list(remaining.values())), read


def test_the_reencryption_status_binds_the_writers_text():
    recorder = _Recorder()

    class _Engine:
        def begin(self):
            return self

        def __enter__(self):
            return recorder

        def __exit__(self, *exc):
            return False

    reencrypt._record_status(_Engine(), reencrypt.PassReport(store="s", encrypting_kid="k", remaining={"k1": 1e20}))
    (_, params), = recorder.executed
    assert params["remaining"] == stored_json.dumps({"k1": 1e20}) == '{"k1": 100000000000000000000.0}'


# --- keyring re-encryption: a rewritten JSON document -----------------------

def _envelope(kid: str) -> str:
    """A token that is structurally an envelope under `kid` (it never opens)."""
    sealed = b"\x00" * (envelope.crypto.GCM_NONCE_LEN + envelope.crypto.TAG_LEN)
    body = bytes([Purpose.AT_REST.code, len(kid)]) + kid.encode() \
        + envelope._WRAPPED_DEK_LEN.to_bytes(2, "big") + b"\x01" * envelope._WRAPPED_DEK_LEN + sealed
    token = envelope.PREFIX + base64.urlsafe_b64encode(body).rstrip(b"=").decode()
    assert envelope.header(token).kid == kid
    return token


class _FakeRewrap:
    """Every envelope not under `kid` comes back under it."""

    kid = "kid-new"

    def token(self, column, context, token, out):
        return token if envelope.header(token).kid == self.kid else _envelope(self.kid)


def _document(numbers: list) -> dict:
    return {"providers": [{"api_key": _envelope("kid-old"), "limits": numbers, "nested": {"max": numbers[0]}}]}


def test_a_rewritten_json_document_is_the_writers_text():
    column = SealedColumn("probe", "doc", "id", Shape.JSON, "jsonb")
    value = stored_json.dumps(_document(NUMBERS))
    out = reencrypt.plan(column, value, lambda path: b"ctx", _FakeRewrap())
    assert out.rewritten is not None and not out.failures
    assert out.rewritten == stored_json.dumps(json.loads(out.rewritten))
    assert "e+" not in out.rewritten
    doc = json.loads(out.rewritten)
    assert envelope.header(doc["providers"][0]["api_key"]).kid == "kid-new"
    assert _same_numbers(doc["providers"][0]["limits"], NUMBERS)


@needs_pg
@pytest.mark.parametrize("kind", ["jsonb", "json"])
def test_a_rewritten_json_document_reads_back_as_written(pg, kind):
    """The whole job on a sealed column of each JSON type: pages, plan,
    replace (Postgres SQL). A jsonb column read the rewritten float back as
    an integer."""
    h = pg
    table = f"rawj_sealed_{kind}"
    column = SealedColumn(table, "doc", "id", Shape.JSON, kind)
    with h.engine.begin() as c:
        c.execute(text(f"CREATE TABLE {table} (id text PRIMARY KEY, tenant_id text, doc {kind})"))
        c.execute(text(f"INSERT INTO {table} VALUES ('a', 'default', CAST(:d AS {kind}))"),
                  {"d": stored_json.dumps(_document(NUMBERS))})
    try:
        (key, value, _), = list(reencrypt.pages(h.engine, column))
        out = reencrypt.plan(column, value, lambda path: b"ctx", _FakeRewrap())
        assert reencrypt.replace(h.engine, column, key, value, out.rewritten)
        with h.engine.connect() as c:
            doc = c.execute(text(f"SELECT doc FROM {table}")).scalar()
            stored = c.execute(text(f"SELECT doc::text FROM {table}")).scalar()
        assert envelope.header(doc["providers"][0]["api_key"]).kid == "kid-new"
        assert _same_numbers(doc["providers"][0]["limits"], NUMBERS), doc
        assert _same_numbers([doc["providers"][0]["nested"]["max"]], NUMBERS[:1])
        if kind == "json":  # json keeps the text: it is the writer's
            assert stored == out.rewritten == stored_json.dumps(doc)
    finally:
        with h.engine.begin() as c:
            c.execute(text(f"DROP TABLE {table}"))


# --- the compliance tag containment query -----------------------------------

TAGS = ["iso_42001", 'a"quote', "back\\slash", "é ☃", "line\nbreak", "1e+20"]


@pytest.mark.parametrize("tag", TAGS)
def test_the_compliance_tag_query_binds_the_writers_text(h, tag):
    from datetime import datetime, timezone

    from app.api.v1.endpoints.admin.compliance import _count_rows_by_tag

    recorder = _Recorder()
    _count_rows_by_tag(recorder, "t1", tag, datetime.now(timezone.utc), datetime.now(timezone.utc))
    (_, params), = recorder.executed
    assert params["tag_json"] == stored_json.dumps([tag])
    assert _read_json(h, params["tag_json"], "jsonb") == [tag]


@needs_pg
@pytest.mark.parametrize("tag", TAGS)
def test_the_compliance_tag_query_counts_a_row_holding_the_tag(pg, tag):
    """The query is Postgres SQL (jsonb @>)."""
    import uuid
    from datetime import datetime, timedelta, timezone

    from app.api.v1.endpoints.admin.compliance import _count_rows_by_tag
    from app.database.models.proxy_log import ProxyLog

    h = pg
    now = datetime.now(timezone.utc)
    tenant = "t1"
    with h.Factory() as s:
        s.add(ProxyLog(id=str(uuid.uuid4()), tenant_id=tenant, timestamp=now, proxy_type="mcp", http_method="POST",
                       endpoint="/x", http_status_code=200, success=True, end_user_session_id="s",
                       credential_kind="api_key", credential_ref="api_key:k1", credential_assurance="key",
                       gateway_user_id="u1", duration_ms=40.0, request_size_bytes=100, response_size_bytes=200,
                       compliance_tags=[tag, "other"]))
        s.commit()
        assert _count_rows_by_tag(s, tenant, tag, now - timedelta(minutes=1), now + timedelta(minutes=1)) == 1


# --- the agent-skill migrations' validation_errors ---------------------------

def _migration(stem: str):
    path = next((CONTROL_PLANE / "alembic" / "versions").glob(f"{stem}*.py"))
    spec = importlib.util.spec_from_file_location(f"rawj_{stem}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_conformance_migration_writes_the_writers_text(h):
    skl1 = _migration("20261125_0100_skl1_conformance")
    written = ["a problem", 1e20, sys.float_info.max, -0.0]
    bound = skl1._json(written)
    assert bound == stored_json.dumps(written)
    assert _same_numbers(_read_json(h, bound, "json")[1:], written[1:])


@pytest.mark.parametrize("status", ["PUBLISHED", "VALIDATED", "DRAFT"])
def test_the_manifest_migration_writes_the_writers_text(h, status):
    skl2 = _migration("20261125_0200_skl2_manifest_v2")
    recorder = _Recorder()
    skl2._withdraw(recorder, "skill-1", status, 'a "quoted" problem at 1e+20')
    (sql, params), = recorder.executed
    assert "CAST(:e AS json)" in sql
    assert params["e"] == stored_json.dumps(['a "quoted" problem at 1e+20'])
    assert _read_json(h, params["e"], "json") == ['a "quoted" problem at 1e+20']


# --- the secrets categories column default -----------------------------------

def test_the_secrets_categories_default_is_the_writers_text(h):
    from app.database.models.guardrail_config import DEFAULT_SECRETS_CATEGORIES, GuardrailConfig

    default = GuardrailConfig.__table__.c.secrets_categories.server_default.arg.text
    assert default == "'" + stored_json.dumps(DEFAULT_SECRETS_CATEGORIES, separators=(",", ":")) + "'"
    assert default == "'" + json.dumps(DEFAULT_SECRETS_CATEGORIES, separators=(",", ":")) + "'"  # strings only
    assert _read_json(h, default[1:-1], "jsonb") == DEFAULT_SECRETS_CATEGORIES


def test_the_writer_takes_compact_separators():
    assert stored_json.dumps({"a": [1e20, -0.0]}, separators=(",", ":")) == '{"a":[100000000000000000000.0,0.0]}'
    assert stored_json.dumps(["x", 1], separators=(",", ":")) == json.dumps(["x", 1], separators=(",", ":"))
    assert math.copysign(1.0, json.loads(stored_json.dumps(-0.0, separators=(",", ":")))) == 1.0
