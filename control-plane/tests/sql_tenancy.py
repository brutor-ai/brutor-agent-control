# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Reads one SQL statement and says which tenant tables it reaches without
holding them to a tenant.

It reads the text, so it judges what SQLAlchemy compiled, what somebody wrote
by hand and what stands in the source of a Rust program by one rule
(`tests/tenant_query_guard.py`, `tests/test_rust_sql_holds_a_tenant.py`).

**What holds a table** (every row the statement reads, changes or deletes of it
belongs to one tenant the statement names):

* its tenant column equals a parameter, a text, or a value that is itself held
  (`t.tenant_id = :t`, `IN (...)`, `IS NULL`, a held subquery);
* it is joined to a table that is held, on the tenant column of both, or along
  a link the database holds to one tenant on both sides (`Schema.links`): the
  rows of a held group are of the group's tenant. A link the database does not
  hold proves nothing;
* in an `OR`, every branch holds it: `:t IS NULL OR tenant_id = :t` does not.

An outer join's condition holds the table it adds and not the one it is added
to. What stands under `NOT`, in a `CASE` or in the selected columns holds
nothing outside itself.

`INSERT ... ON CONFLICT ... DO UPDATE` changes a row it did not make: the
conflict has to name the tenant column or a link the database holds to one
tenant (the row in the way has the same parent), or its `WHERE` has to.

`{...}` is a part of a text the source fills in (`format!`): it is read as an
unknown value, so a condition hidden in it holds nothing, and a table named by
it (`FROM {table}`) is taken for a tenant's.

A caller that knows more says so with `known`: the parameters whose value is the
id of a row it already holds, by the parent's table (`{"g": {"resource_groups"}}`
for `WHERE group_id = :g`). What is linked to that row is held with it.

A statement this module cannot read raises `Unreadable`; it is never passed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union


class Unreadable(ValueError):
    """The statement has a form this module does not know."""


@dataclass(frozen=True)
class Schema:
    """What the models say (`schema_of`)."""

    columns: Mapping[str, FrozenSet[str]]
    #: table -> its tenant column
    tenant: Mapping[str, str]
    #: (child table, child column) -> (parent table, parent column), only the
    #: links the database refuses across two tenants.
    links: Mapping[Tuple[str, str], Tuple[str, str]]
    #: Tables whose `id` alone is not one row (the tenant is in the key).
    several: FrozenSet[str] = frozenset()


TENANT_COLUMN = "tenant_id"
#: Postgres's own name of a row, which every table has.
_ROW = "ctid"
#: A tenant's own row is held by its id. It is not judged: who may list the
#: tenants is what the routes and `test_route_tenant_isolation_sweep.py` say.
TENANTS = "tenants"


def schema_of(metadata, links: Mapping[Tuple[str, str], Tuple[str, str]]) -> Schema:
    """The schema of the models; a new table is in it the day it is added."""
    columns = {name: frozenset(t.c.keys()) for name, t in metadata.tables.items()}
    tenant = {n: TENANT_COLUMN for n, c in columns.items() if TENANT_COLUMN in c}
    several = {n for n, t in metadata.tables.items() if len(t.primary_key.columns) > 1 and "id" in t.primary_key.columns}
    return Schema(columns, {**tenant, TENANTS: "id"}, dict(links), frozenset(several))


# ---------------------------------------------------------------------------
# Tokens and the tree of brackets
# ---------------------------------------------------------------------------

_TOKEN = re.compile(
    r"""
      (?P<space>\s+|--[^\n]*|/\*.*?\*/)
    | (?P<text>[eE]'(?:[^'\\]|''|\\.)*'|'(?:[^']|'')*'|\$(?P<tag>\w*)\$.*?\$(?P=tag)\$)
    | (?P<quoted>"(?:[^"]|"")*")
    | (?P<param>%\(\w+\)s|%s|\?(?![|&])|\$\d+|(?<![:\w]):[A-Za-z_]\w*)
    | (?P<hole>\{[^{}]*\})
    | (?P<cast>::)
    | (?P<word>[A-Za-z_][\w$]*)
    | (?P<number>\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|\.\d+)
    | (?P<open>[(\[])
    | (?P<close>[)\]])
    | (?P<comma>,)
    | (?P<dot>\.)
    | (?P<end>;)
    | (?P<op>->>|->|\#>>|\#>|\#-|@>|<@|@@|\|\||&&|!~~\*|!~~|~~\*|~~|!~\*|!~|~\*|<=>|<=|>=|<>|!=|=>|\?\||\?&|%%|[-+*/<>=~!@\#%^&|?:])
    """,
    re.X | re.S,
)


@dataclass(frozen=True)
class Tok:
    kind: str
    text: str

    def __repr__(self) -> str:
        return self.text


class Group(list):
    """What stands between two brackets (or between CASE and END)."""

    kind = "group"
    text = "()"


Item = Union[Tok, Group]


def _tree(sql: str) -> List[Item]:
    stack: List[List[Item]] = [[]]
    opened: List[str] = []
    at = 0
    while at < len(sql):
        m = _TOKEN.match(sql, at)
        if m is None:
            raise Unreadable(f"unknown sign {sql[at:at + 20]!r}")
        at = m.end()
        kind = m.lastgroup if m.lastgroup != "tag" else "text"
        text = m.group(0)
        if kind == "space":
            continue
        if kind == "quoted":
            kind, text = "word", text[1:-1]
            stack[-1].append(Tok("name", text))
            continue
        if kind == "word":
            text = text.lower()
        if kind == "open" or (kind == "word" and text == "case"):
            stack.append(Group())
            opened.append(text)
        elif kind == "close" or (kind == "word" and text == "end" and opened and opened[-1] == "case"):
            if not opened or (opened[-1] == "case") != (text == "end"):
                raise Unreadable("a bracket is closed that was not opened")
            was = opened.pop()
            group = stack.pop()
            if was in ("case", "["):
                group = Group([Tok("word", was), *group])
            stack[-1].append(group)
        elif kind == "end":
            stack[-1].append(Tok("end", ";"))
        else:
            stack[-1].append(Tok(kind, text))
    if opened:
        raise Unreadable("a bracket is not closed")
    return stack[0]


def _is(item: Optional[Item], *words: str) -> bool:
    return isinstance(item, Tok) and item.kind == "word" and item.text in words


def _split(items: Sequence[Item], *words: str) -> List[List[Item]]:
    out: List[List[Item]] = [[]]
    for item in items:
        if _is(item, *words) or (item.kind == "comma" and "," in words):
            out.append([])
        else:
            out[-1].append(item)
    return out


def _begins_query(items: Sequence[Item]) -> bool:
    while len(items) == 1 and isinstance(items[0], Group):
        items = items[0]
    if not items:
        return False
    first = items[0]
    if isinstance(first, Group):
        return len(items) > 1 and _is(items[1], "union", "intersect", "except") and _begins_query(first)
    return _is(first, "select", "with", "values", "insert", "update", "delete")


# ---------------------------------------------------------------------------
# What is known: which columns are equal, which are bound, which rows are held
# ---------------------------------------------------------------------------

Node = Tuple[int, str]  # (reference, column) or (-1, a parameter's or a text's own name)


@dataclass
class Ref:
    """One table (or subquery) of a FROM."""

    number: int
    name: str
    table: Optional[str]
    #: A subquery's: column -> the inner nodes it can come from, one for each part of its union.
    outputs: Optional[Dict[str, List[Optional[Node]]]] = None


@dataclass
class Facts:
    parent: Dict[Node, Node] = field(default_factory=dict)
    bound: Set[Node] = field(default_factory=set)
    held: Set[int] = field(default_factory=set)

    def copy(self) -> "Facts":
        return Facts(dict(self.parent), set(self.bound), set(self.held))

    def root(self, node: Node) -> Node:
        while self.parent.get(node, node) != node:
            node = self.parent[node]
        return node

    def same(self, a: Node, b: Node) -> None:
        ra, rb = self.root(a), self.root(b)
        self.parent.setdefault(a, ra)
        self.parent.setdefault(b, rb)
        if ra != rb:
            self.parent[ra] = rb
            if ra in self.bound:
                self.bound.add(rb)

    def bind(self, node: Node) -> None:
        self.parent.setdefault(node, node)
        self.bound.add(self.root(node))

    def is_bound(self, node: Node) -> bool:
        return self.root(node) in self.bound


@dataclass
class Scope:
    refs: List[Ref]
    outer: Optional["Scope"]
    ctes: Dict[str, "Cte"]


@dataclass
class Cte:
    name: str
    columns: List[str]
    body: List[Item]
    uses: int
    recursive: bool
    ctes: Dict[str, "Cte"]
    outputs: Optional[Dict[str, List[Optional[Node]]]] = None
    building: bool = False
    solved: Optional[Facts] = None


_JOIN_WORDS = ("join", "inner", "left", "right", "full", "cross", "natural", "outer", "lateral")
_NOT_AN_ALIAS = {
    "on", "using", "where", "set", "group", "order", "limit", "having", "union", "join", "inner", "left", "right",
    "full", "cross", "natural", "returning", "for", "window", "offset", "fetch", "as", "tablesample", "from",
    "default", "values", "select", "with", "intersect", "except", "only",
}


class _Reader:
    def __init__(self, schema: Schema, known: Mapping[str, FrozenSet[str]]):
        self.schema = schema
        self.known = known
        self.keys = set(schema.links.values())
        self.refs: List[Ref] = []
        #: Held in a WITH that is read on its own.
        self.apart: Set[int] = set()
        #: Every table of such a WITH: what one of its readers says holds nothing in it.
        self.closed: Set[int] = set()

    # -- names ---------------------------------------------------------------

    def new_ref(self, name: str, table: Optional[str], outputs=None) -> Ref:
        ref = Ref(len(self.refs), name, table, outputs)
        self.refs.append(ref)
        return ref

    def has(self, ref: Ref, column: str) -> bool:
        if ref.outputs is not None:
            return column in ref.outputs
        if _unknown(ref.table):
            return column == TENANT_COLUMN
        return column == _ROW or column in self.schema.columns.get(ref.table or "", ())

    def resolve(self, scope: Optional[Scope], qualifier: Optional[str], column: str) -> Optional[Node]:
        while scope is not None:
            for ref in scope.refs:
                if qualifier == ref.name if qualifier is not None else self.has(ref, column):
                    return (ref.number, column)
            scope = scope.outer
        return None

    def origin(self, node: Node) -> Optional[Tuple[str, str]]:
        """The table and column a node's value comes from, through subqueries."""
        for _ in range(20):
            if node[0] < 0:
                return None
            ref = self.refs[node[0]]
            if ref.outputs is None:
                return (ref.table, node[1]) if ref.table else None
            inner = [n for n in ref.outputs.get(node[1], []) if n is not None]
            if not inner:
                return None
            node = inner[0]
        return None

    def domain(self, node: Node) -> Optional[Tuple[str, str]]:
        """The key a value names a row by: `(resource_groups, id)` for a group's
        id and for every column the database holds to it."""
        origin = self.origin(node)
        if origin is None:
            return None
        if origin[0] in self.schema.tenant and (
                origin[1] == _ROW or (origin[1] == "id" and origin[0] not in self.schema.several)):
            return origin
        if origin in self.schema.links:
            return self.schema.links[origin]
        return origin if origin in self.keys else None

    # -- solving -------------------------------------------------------------

    def node_held(self, facts: Facts, node: Optional[Node], depth: int = 0) -> bool:
        if node is None or node[0] < 0 or depth > 20:
            return False
        ref = self.refs[node[0]]
        if ref.outputs is None:
            return ref.number in facts.held
        inner = ref.outputs.get(node[1])
        return bool(inner) and all(self.node_held(facts, n, depth + 1) for n in inner)

    def hold(self, facts: Facts, node: Node, depth: int = 0) -> bool:
        ref = self.refs[node[0]]
        if ref.outputs is None:
            if ref.number in facts.held or ref.number in self.closed:
                return False
            facts.held.add(ref.number)
            return True
        changed = False
        if depth < 20:
            for n in ref.outputs.get(node[1], []):
                if n is not None:
                    changed |= self.hold(facts, n, depth + 1)
        return changed

    def solve(self, facts: Facts) -> None:
        changed = True
        while changed:
            changed = False
            for ref in self.refs:
                if ref.outputs is not None:
                    for column, inner in ref.outputs.items():
                        node = (ref.number, column)
                        if facts.is_bound(node):
                            for n in inner:
                                if n is not None and n[0] not in self.closed and not facts.is_bound(n):
                                    facts.bind(n)
                                    changed = True
                        elif inner and all(n is not None and facts.is_bound(n) for n in inner):
                            facts.bind(node)
                            changed = True
                    continue
                tenant = TENANT_COLUMN if _unknown(ref.table) else self.schema.tenant.get(ref.table or "")
                if tenant is None:
                    continue
                node = (ref.number, tenant)
                if facts.is_bound(node):
                    if ref.number not in facts.held:
                        facts.held.add(ref.number)
                        changed = True
                elif ref.number in facts.held:
                    facts.bind(node)
                    changed = True
            classes: Dict[Node, List[Node]] = {}
            given: Dict[Node, Set[Tuple[str, str]]] = {}
            for node in list(facts.parent):
                if node[0] >= 0:
                    classes.setdefault(facts.root(node), []).append(node)
                elif node[1] in self.known:
                    given.setdefault(facts.root(node), set()).update((table, "id") for table in self.known[node[1]])
            for root, members in classes.items():
                if len(members) < 2 and root not in given:
                    continue
                domains = [(n, self.domain(n)) for n in members]
                held = {d for n, d in domains if d is not None and self.node_held(facts, n)} | given.get(root, set())
                for n, d in domains:
                    if d in held and not self.node_held(facts, n):
                        changed |= self.hold(facts, n)

    # -- expressions ----------------------------------------------------------

    def value(self, items: Sequence[Item], scope: Scope, facts: Facts, later: list) -> Optional[Node]:
        """The node an expression is, when it is a column, a parameter, a text
        or a subquery of one column. Anything else is None, and its subqueries
        are read later."""
        items = _without_casts(items)
        while len(items) == 1 and isinstance(items[0], Group) and not _begins_query(items[0]):
            items = _without_casts(items[0])
        if len(items) == 1:
            item = items[0]
            if isinstance(item, Group):
                # Its conditions hold for what is around it only when it gives a
                # row's own value: `0 = (SELECT count(*) ...)` is true of no row.
                mark = len(self.refs)
                given = list(self.query(item, scope, facts.copy(), []).values())
                del self.refs[mark:]
                if not given or len(given[0]) != 1 or given[0][0] is None:
                    later.append((item, scope))
                    return None
                return next(iter(self.query(item, scope, facts, later).values()))[0]
            if item.kind == "param":
                # `?` and `%s` have no name: each is a value of its own.
                name = _param([item]) or f"{item.text}{id(item)}"
                facts.bind((-1, name))
                return (-1, name)
            if item.kind in ("text", "number"):
                facts.bind((-1, item.text))
                return (-1, item.text)
            if item.kind in ("word", "name"):
                return self.resolve(scope, None, item.text)
            return None
        if len(items) == 3 and items[1].kind == "dot" and not isinstance(items[0], Group):
            return self.resolve(scope, items[0].text, items[2].text)
        if len(items) == 2 and isinstance(items[1], Group) and (
                _is(items[0], "any", "some") or (_is(items[0], "array") and _begins_query(items[1]))):
            return self.value([items[1]], scope, facts, later)
        self.look_inside(items, scope, later)
        return None

    def names_no_column(self, items: Sequence[Item], scope: Scope) -> bool:
        """Whether an expression is made of parameters and texts alone, as `lower(:t)`."""
        for i, item in enumerate(items):
            if isinstance(item, Group):
                if _begins_query(item) or not self.names_no_column(item, scope):
                    return False
            elif item.kind == "hole":
                return False
            elif item.kind in ("word", "name"):
                called = i + 1 < len(items) and isinstance(items[i + 1], Group)
                if not called and (self.resolve(scope, None, item.text) or (i + 1 < len(items) and items[i + 1].kind == "dot")):
                    return False
        return bool(items)

    def look_inside(self, items: Iterable[Item], scope: Scope, later: list) -> None:
        """Subqueries whose conditions say nothing about what is around them."""
        for item in items:
            if isinstance(item, Group):
                if _begins_query(item):
                    later.append((item, scope))
                else:
                    self.look_inside(item, scope, later)

    def condition(self, items: Sequence[Item], scope: Scope, facts: Facts, later: list, ors: list) -> None:
        """Adds what a condition says of every row that passes it."""
        for part in _conjuncts(items):
            while len(part) == 1 and isinstance(part[0], Group) and not _begins_query(part[0]):
                if _is(part[0][0] if part[0] else None, "case", "["):
                    break
                part = list(part[0])
                if len(_conjuncts(part)) > 1:
                    break
            if not part:
                continue
            if len(_conjuncts(part)) > 1:
                self.condition(part, scope, facts, later, ors)
                continue
            branches = _split(part, "or")
            if len(branches) > 1:
                ors.append((branches, scope))
                continue
            self.predicate(part, scope, facts, later)

    def predicate(self, part: List[Item], scope: Scope, facts: Facts, later: list) -> None:
        if _is(part[0], "not"):
            self.look_inside(part, scope, later)
            return
        if _is(part[0], "exists") and len(part) == 2 and isinstance(part[1], Group) and (
                len(_set_operations(part[1])) == 1):
            self.query(part[1], scope, facts, later)
            return
        for i, item in enumerate(part):
            if item.kind == "op" and item.text == "=":
                self.equal(part[:i], part[i + 1:], scope, facts, later)
                return
            if _is(item, "is"):
                rest = part[i + 1:]
                if len(rest) == 1 and _is(rest[0], "null"):
                    node = self.value(part[:i], scope, facts, later)
                    if node is not None:
                        facts.bind(node)
                    return
                if len(rest) > 3 and _is(rest[0], "not") and _is(rest[1], "distinct") and _is(rest[2], "from"):
                    self.equal(part[:i], rest[3:], scope, facts, later)
                    return
                break
            if _is(item, "in") and i + 1 < len(part) and isinstance(part[i + 1], Group) and not _is(part[i - 1], "not"):
                self.is_in(part[:i], part[i + 1], scope, facts, later)
                return
        self.look_inside(part, scope, later)

    def equal(self, left, right, scope: Scope, facts: Facts, later: list) -> None:
        a, b = _row(left), _row(right)
        if a is not None and b is not None and len(a) == len(b):
            for x, y in zip(a, b):
                self.equal(x, y, scope, facts, later)
            return
        numbers = [_without_casts(side) for side in (left, right)]
        if all(len(n) == 1 and n[0].kind == "number" for n in numbers) and numbers[0] != numbers[1]:
            facts.held |= {ref.number for ref in scope.refs}  # `0 = 1`: SQLAlchemy's "no row at all"
            return
        x, y = self.value(left, scope, facts, later), self.value(right, scope, facts, later)
        if x is not None and y is not None:
            facts.same(x, y)
        elif x is not None and self.names_no_column(right, scope):
            facts.bind(x)
        elif y is not None and self.names_no_column(left, scope):
            facts.bind(y)

    def is_in(self, left, group: Group, scope: Scope, facts: Facts, later: list) -> None:
        columns = _row(left) or [left]
        if _begins_query(group):
            outputs = list(self.query(group, scope, facts, later).values())
            for column, inner in zip(columns, outputs):
                node = self.value(column, scope, facts, later)
                if node is None:
                    continue
                if len(inner) == 1 and inner[0] is not None:
                    facts.same(node, inner[0])
                elif inner and None not in inner:
                    ref = self.new_ref("", None, {"x": list(inner)})
                    facts.same(node, (ref.number, "x"))
            return
        nodes = [self.value(c, scope, facts, later) for c in columns]
        values = _split(group, ",")
        self.look_inside(group, scope, later)
        if len(columns) == 1:
            if nodes[0] is not None and all(self.names_no_column(v, scope) for v in values if v):
                facts.bind(nodes[0])
                rows_held = [self.known.get(_param(v), frozenset()) for v in values if v]
                if rows_held and frozenset.intersection(*rows_held):
                    name = f"in {id(group)}"
                    self.known = {**self.known, name: frozenset.intersection(*rows_held)}
                    facts.bind((-1, name))
                    facts.same(nodes[0], (-1, name))
            return
        rows = [_row(v) for v in values]
        for i, node in enumerate(nodes):
            if node is not None and all(r is not None and i < len(r) and self.names_no_column(r[i], scope) for r in rows):
                facts.bind(node)

    # -- queries ---------------------------------------------------------------

    def query(self, items: Sequence[Item], outer: Optional[Scope], facts: Facts, later: list,
              ctes: Optional[Dict[str, Cte]] = None) -> Dict[str, List[Optional[Node]]]:
        """Reads a query whose conditions belong to what is around it. Returns
        its columns, each with the nodes it can come from."""
        ctes = dict(ctes if ctes is not None else (outer.ctes if outer else {}))
        items = [i for i in items if i.kind != "end"]
        while len(items) == 1 and isinstance(items[0], Group):
            items = list(items[0])
        if _is(items[0] if items else None, "with"):
            items = self.with_clause(items, ctes, outer, later)
        if not items:
            raise Unreadable("an empty query")
        if _is(items[0], "insert"):
            return self.insert(items, outer, ctes, facts, later)
        if _is(items[0], "update"):
            return self.update(items, outer, ctes, facts, later)
        if _is(items[0], "delete"):
            return self.delete(items, outer, ctes, facts, later)
        parts = _set_operations(items)
        if len(parts) == 1:
            return {k: [v] for k, v in self.select(parts[0], outer, ctes, facts, later).items()}
        # The parts of a union are apart: what one says holds nothing of another.
        all_columns = []
        for part in parts:
            if len(part) == 1 and isinstance(part[0], Group):
                all_columns.append({k: v[0] if len(v) == 1 else None
                                    for k, v in self.query(part[0], outer, facts, later, ctes).items()})
            else:
                all_columns.append(self.select(part, outer, ctes, facts, later))
        names = list(all_columns[0])
        return {name: [list(c.values())[i] if i < len(c) else None for c in all_columns] for i, name in enumerate(names)}

    def with_clause(self, items: List[Item], ctes: Dict[str, Cte], outer: Optional[Scope], later: list) -> List[Item]:
        at = 1
        recursive = _is(items[at], "recursive")
        at += recursive
        made: List[Cte] = []
        while True:
            name = items[at].text
            at += 1
            columns: List[str] = []
            if isinstance(items[at], Group):
                columns = [c[0].text for c in _split(items[at], ",") if c]
                at += 1
            if not _is(items[at], "as"):
                raise Unreadable("a WITH without AS")
            at += 1
            while _is(items[at], "not", "materialized"):
                at += 1
            body = items[at]
            if not isinstance(body, Group):
                raise Unreadable("a WITH without a body")
            at += 1
            made.append(Cte(name, columns, list(body), 0, recursive and _names(body, name) > 0, ctes))
            if at < len(items) and items[at].kind == "comma":
                at += 1
                continue
            break
        rest = items[at:]
        for i, cte in enumerate(made):
            cte.uses = sum(_names(later_one.body, cte.name) for later_one in made[i + 1:]) + _names(rest, cte.name)
            ctes[cte.name] = cte
        for cte in made:
            changes = _begins_query(cte.body) and _is(cte.body[0], "insert", "update", "delete")
            if cte.uses != 1 or cte.recursive or changes:
                # Read by several, or it changes rows whoever reads it: it has to hold on its own.
                facts = Facts()
                self.alone(cte, facts, outer)
        return rest

    def alone(self, cte: Cte, facts: Facts, outer: Optional[Scope]) -> None:
        later: list = []
        mark = len(self.refs)
        cte.building = True
        ors: list = []
        inner = {k: v for k, v in cte.ctes.items() if k != cte.name or cte.recursive}
        cte.outputs = _named(self.query(cte.body, None, facts, later, inner), cte.columns)
        cte.building = False
        self.settle(facts, later, ors)
        cte.solved = facts
        self.apart |= facts.held
        self.closed |= set(range(mark, len(self.refs)))

    def from_items(self, items: Sequence[Item], scope: Scope, facts: Facts, later: list, ors: list) -> None:
        """Adds each table of a FROM to the scope, with the conditions of its joins."""
        i, n = 0, len(items)
        outer_join: Optional[str] = None
        while i < n:
            item = items[i]
            if item.kind == "comma":
                outer_join = None
                i += 1
                continue
            if _is(item, *_JOIN_WORDS):
                if item.text in ("left", "right", "full"):
                    outer_join = item.text
                elif item.text in ("inner", "cross", "natural"):
                    outer_join = None
                i += 1
                continue
            before = len(scope.refs)
            i = self.from_item(items, i, scope, facts, later, ors)
            if i < n and _is(items[i], "on"):
                j = i + 1
                while j < n and items[j].kind != "comma" and not _is(items[j], "join", "inner", "left", "right", "full", "cross", "natural"):
                    j += 1
                condition = items[i + 1:j]
                if outer_join is None:
                    self.condition(condition, scope, facts, later, ors)
                elif outer_join == "left":
                    ors.append(("outer", condition, scope, [r.number for r in scope.refs[before:]]))
                else:
                    ors.append(("outer", condition, scope, []))
                i = j
            elif i < n and _is(items[i], "using"):
                for column in _split(items[i + 1], ","):
                    name = column[0].text
                    new = scope.refs[-1]
                    old = next((r for r in scope.refs[:before] if self.has(r, name)), None)
                    if old is not None and outer_join in (None, "left"):
                        if outer_join is None:
                            facts.same((new.number, name), (old.number, name))
                        else:
                            ors.append(("outer", [Tok("name", new.name), Tok("dot", "."), Tok("name", name), Tok("op", "="),
                                                  Tok("name", old.name), Tok("dot", "."), Tok("name", name)],
                                        scope, [new.number]))
                i += 2
            outer_join = None

    def from_item(self, items, i: int, scope: Scope, facts: Facts, later: list, ors: list) -> int:
        n = len(items)
        while i < n and _is(items[i], "lateral", "only"):
            i += 1
        item = items[i]
        outputs = None
        table: Optional[str] = None
        if isinstance(item, Group):
            if _begins_query(item) and _is(_first_word(item), "values"):
                outputs, name = {}, ""
                self.look_inside(item, scope, later)
            elif _begins_query(item):
                outputs = self.query(item, scope, facts, later)
                name = ""
            else:
                self.from_items(item, scope, facts, later, ors)
                return i + 1
            i += 1
        elif item.kind == "hole":
            name, i = item.text, i + 1
            table = item.text
            while i < n and items[i].kind == "hole":
                i += 1
        else:
            name = item.text
            i += 1
            while i + 1 < n and items[i].kind == "dot":
                name = items[i + 1].text
                i += 2
            if i < n and isinstance(items[i], Group):  # a function
                self.look_inside(items[i], scope, later)
                i += 1
                outputs = {}
                if i + 1 < n and _is(items[i], "with") and _is(items[i + 1], "ordinality"):
                    i += 2
            elif name in scope.ctes and not (scope.ctes[name].building and not scope.ctes[name].recursive):
                outputs = self.use_cte(scope.ctes[name], facts, later)
            else:
                table = name
        if i < n and _is(items[i], "as"):
            i += 1
        if i < n and items[i].kind in ("word", "name") and not (items[i].kind == "word" and items[i].text in _NOT_AN_ALIAS):
            name = items[i].text
            i += 1
        columns: List[str] = []
        if i < n and isinstance(items[i], Group) and outputs is not None:
            columns = [c[0].text for c in _split(items[i], ",") if c]
            i += 1
        if outputs is not None:
            outputs = _named(outputs, columns)
        scope.refs.append(self.new_ref(name, table, outputs))
        return i

    def use_cte(self, cte: Cte, facts: Facts, later: list) -> Dict[str, List[Optional[Node]]]:
        if cte.building:  # a recursive one names itself: what its first part gives, by induction
            first = _set_operations(cte.body)[0]
            scratch = Facts()
            pending: list = []
            outputs = self.query(first, None, scratch, pending, {k: v for k, v in cte.ctes.items() if k != cte.name})
            self.settle(scratch, pending, [])
            facts.held |= scratch.held
            for node in list(scratch.parent):
                if scratch.is_bound(node):
                    facts.bind(node)
            return _named(outputs, cte.columns)
        if cte.outputs is not None:
            solved = cte.solved or Facts()
            facts.held |= solved.held
            out: Dict[str, List[Optional[Node]]] = {}
            for name, nodes in cte.outputs.items():
                out[name] = list(nodes)
                for node in nodes:
                    if node is not None and solved.is_bound(node):
                        facts.bind(node)
            return out
        return _named(self.query(cte.body, None, facts, later, {k: v for k, v in cte.ctes.items() if k != cte.name}),
                      cte.columns)

    def select(self, items: List[Item], outer, ctes, facts: Facts, later: list) -> Dict[str, Optional[Node]]:
        if len(items) == 1 and isinstance(items[0], Group):
            return {k: v[0] if len(v) == 1 else None for k, v in self.query(items[0], outer, facts, later, ctes).items()}
        if _is(items[0], "values"):
            self.look_inside(items, Scope([], outer, ctes), later)
            return {}
        if not _is(items[0], "select"):
            raise Unreadable(f"a query that begins with {items[0]!r}")
        clauses = _clauses(items, "select", "from", "where", "group", "having", "window", "order", "limit", "offset",
                           "fetch", "for")
        scope = Scope([], outer, ctes)
        ors: list = []
        hole = next((i for i in clauses.get("select", []) if i.kind == "hole"), None)
        if hole is not None and "from" not in clauses:  # `SELECT count(*) {base}`: the FROM is in it
            scope.refs.append(self.new_ref(hole.text, hole.text))
        self.from_items(clauses.get("from", []), scope, facts, later, ors)
        self.condition(clauses.get("where", []), scope, facts, later, ors)
        for name, clause in clauses.items():
            if name not in ("from", "where"):
                self.look_inside(clause, scope, later)
        later.append(("ors", ors))
        return self.columns_of(clauses.get("select", []), scope)

    def columns_of(self, items: Sequence[Item], scope: Scope) -> Dict[str, Optional[Node]]:
        out: Dict[str, Optional[Node]] = {}
        items = list(items)
        if items and _is(items[0], "distinct", "all"):
            items = items[1:]
            if items and _is(items[0], "on"):
                items = items[2:]
        for i, column in enumerate(_split(items, ",")):
            column = _without_casts(column)
            name = None
            if len(column) >= 2 and _is(column[-2], "as"):
                name, column = column[-1].text, _without_casts(column[:-2])
            elif len(column) >= 2 and column[-1].kind in ("word", "name") and column[-2].kind not in ("dot", "op"):
                name, column = column[-1].text, column[:-1]
            if len(column) == 1 and column[0].text == "*":
                for ref in scope.refs:
                    for c in (ref.outputs if ref.outputs is not None else self.schema.columns.get(ref.table or "", ())):
                        out.setdefault(c, (ref.number, c))
                continue
            if len(column) == 3 and column[1].kind == "dot":
                if column[2].text == "*":
                    for ref in scope.refs:
                        if ref.name == column[0].text:
                            for c in (ref.outputs if ref.outputs is not None else self.schema.columns.get(ref.table or "", ())):
                                out.setdefault(c, (ref.number, c))
                    continue
                out[name or column[2].text] = self.resolve(scope, column[0].text, column[2].text)
            elif len(column) == 1 and column[0].kind in ("word", "name"):
                out[name or column[0].text] = self.resolve(scope, None, column[0].text)
            else:
                out[name or f"?{i}"] = None
        return out

    def changed_table(self, items: List[Item], at: int, scope: Scope) -> int:
        if _is(items[at], "only"):
            at += 1
        name = items[at].text
        at += 1
        while at + 1 < len(items) and items[at].kind == "dot":
            name = items[at + 1].text
            at += 2
        alias = name
        if at < len(items) and _is(items[at], "as"):
            at += 1
        if at < len(items) and items[at].kind in ("word", "name") and not (
                items[at].kind == "word" and items[at].text in _NOT_AN_ALIAS):
            alias = items[at].text
            at += 1
        scope.refs.append(self.new_ref(alias, name))
        return at

    def update(self, items, outer, ctes, facts, later):
        scope = Scope([], outer, ctes)
        at = self.changed_table(items, 1, scope)
        clauses = _clauses(items[at:], "set", "from", "where", "returning")
        ors: list = []
        self.from_items(clauses.get("from", []), scope, facts, later, ors)
        self.condition(clauses.get("where", []), scope, facts, later, ors)
        self.look_inside(clauses.get("set", []), scope, later)
        self.look_inside(clauses.get("returning", []), scope, later)
        later.append(("ors", ors))
        return {k: [v] for k, v in self.columns_of(clauses.get("returning", []), scope).items()}

    def delete(self, items, outer, ctes, facts, later):
        scope = Scope([], outer, ctes)
        at = self.changed_table(items, 2, scope)
        clauses = _clauses(items[at:], "using", "where", "returning")
        ors: list = []
        self.from_items(clauses.get("using", []), scope, facts, later, ors)
        self.condition(clauses.get("where", []), scope, facts, later, ors)
        self.look_inside(clauses.get("returning", []), scope, later)
        later.append(("ors", ors))
        return {k: [v] for k, v in self.columns_of(clauses.get("returning", []), scope).items()}

    def insert(self, items, outer, ctes, facts, later):
        scope = Scope([], outer, ctes)
        at = self.changed_table(items, 2, scope)
        target = scope.refs[0]
        rest = items[at:]
        cut = len(rest)
        for i in range(len(rest)):
            if (_is(rest[i], "on") and i + 1 < len(rest) and _is(rest[i + 1], "conflict")) or _is(rest[i], "returning"):
                cut = i
                break
        source, tail = rest[:cut], rest[cut:]
        while source and isinstance(source[0], Group) and not _begins_query(source[0]):
            source = source[1:]
        if source and _begins_query(source):
            self.query(source, outer, facts, later, ctes)
        else:
            self.look_inside(source, scope, later)
        returning = _clauses(tail, "returning").get("returning", [])
        updates = any(_is(a, "do") and _is(b, "update") for a, b in zip(tail, tail[1:]))
        if updates:
            conflict = tail[2] if len(tail) > 2 and isinstance(tail[2], Group) else None
            names = {c[0].text for c in _split(conflict, ",") if c} if conflict is not None else set()
            after = _clauses(tail[next(i for i, t in enumerate(tail) if _is(t, "do")):], "set", "where", "returning")
            scope.refs.append(self.new_ref("excluded", None, {c: [None] for c in self.schema.columns.get(target.table, ())}))
            facts.bind((scope.refs[-1].number, TENANT_COLUMN))
            ors: list = []
            tenant = self.schema.tenant.get(target.table or "")
            if tenant in names or any((target.table, name) in self.schema.links for name in names):
                facts.held.add(target.number)
            self.condition(after.get("where", []), scope, facts, later, ors)
            self.look_inside(after.get("set", []), scope, later)
            later.append(("ors", ors))
        else:
            facts.held.add(target.number)  # it makes rows, and reaches none
        return {k: [v] for k, v in self.columns_of(returning, scope).items()}

    # -- the end ----------------------------------------------------------------

    def settle(self, facts: Facts, later: list, ors: list) -> None:
        """Works out the branches of each OR and each outer join, then reads
        the subqueries that hold nothing outside themselves."""
        inside: List[Tuple[Group, Scope]] = []
        pending = list(later)
        groups = list(ors)
        for entry in pending:
            if entry[0] == "ors" and isinstance(entry[1], list):
                groups.extend(entry[1])
            else:
                inside.append(entry)
        self.solve(facts)
        mark = len(self.refs)
        known = [n for n in range(mark)]
        inner: Set[int] = set()
        for _round in range(len(groups) + 1):
            before = (len(facts.held), sum(facts.is_bound(n) for n in facts.parent))
            # What the branches reach is read afresh with what is known now.
            del self.refs[mark:]
            inner = set()
            for group in groups:
                if group[0] == "outer":
                    _, condition, scope, added = group
                    branch = self.branch(condition, scope, facts)
                    self.keep(facts, branch, set(added), mark)
                    inner |= {h for h in branch.held if h >= mark}
                    continue
                branches, scope = group
                results = [self.branch(items, scope, facts) for items in branches
                           if not (len(items) == 1 and _is(items[0], "false"))]
                if results:
                    facts.held |= set.intersection(*(r.held for r in results)) & set(known)
                    for node in set().union(*(r.parent for r in results)):
                        if node[0] < mark and all(r.is_bound(node) for r in results) and not facts.is_bound(node):
                            facts.bind(node)
                    inner |= {h for r in results for h in r.held if h >= mark}
            self.solve(facts)
            if (len(facts.held), sum(facts.is_bound(n) for n in facts.parent)) == before:
                break
        for item, scope in inside:
            branch = facts.copy()
            sub_later: list = []
            self.query(item, scope, branch, sub_later)
            self.settle(branch, sub_later, [])
            inner |= {h for h in branch.held if h >= mark}
        facts.held |= inner

    def branch(self, condition: Sequence[Item], scope: Scope, facts: Facts) -> Facts:
        branch = facts.copy()
        later: list = []
        ors: list = []
        self.condition(condition, scope, branch, later, ors)
        self.settle(branch, later, ors)
        return branch

    def keep(self, facts: Facts, branch: Facts, numbers: Set[int], mark: int) -> None:
        reached = set(numbers)
        todo = list(numbers)
        while todo:  # the tables inside a joined subquery are added with it
            ref = self.refs[todo.pop()]
            for nodes in (ref.outputs or {}).values():
                for n in nodes:
                    if n is not None and n[0] >= 0 and n[0] not in reached:
                        reached.add(n[0])
                        todo.append(n[0])
        reached = {n for n in reached if n < mark}
        facts.held |= branch.held & reached
        for node in list(branch.parent):
            if node[0] in reached and branch.is_bound(node):
                facts.bind(node)


# ---------------------------------------------------------------------------
# Small helpers over the tree
# ---------------------------------------------------------------------------


def _param(items: Sequence[Item]) -> str:
    """The name of the parameter an expression is, else nothing (`?` and `%s` have none)."""
    items = _without_casts(items)
    if len(items) != 1 or items[0].kind != "param" or items[0].text in ("?", "%s"):
        return ""
    return items[0].text[2:-2] if items[0].text.startswith("%(") else items[0].text.lstrip(":$")


def _unknown(table: Optional[str]) -> bool:
    """A table the source names at run time: it may be any tenant's."""
    return bool(table) and table.startswith("{")  # type: ignore[union-attr]


def _named(outputs, columns):
    if not columns:
        return outputs
    values = list(outputs.values())
    return {c: values[i] if i < len(values) else [None] for i, c in enumerate(columns)}


def _first_word(items: Sequence[Item]) -> Optional[Item]:
    while items and isinstance(items[0], Group):
        items = items[0]
    return items[0] if items else None


def _names(items: Sequence[Item], name: str) -> int:
    """How often a FROM of `items` names `name`."""
    count, before = 0, None
    in_from = False
    for item in items:
        if isinstance(item, Group):
            count += _names(item, name)
        elif item.kind == "word" and item.text in ("from", "join", "using", "into", "update"):
            in_from = True
            before = item
            continue
        elif item.kind == "word" and item.text in ("where", "on", "select", "group", "order", "set"):
            in_from = False
        elif item.kind in ("word", "name") and item.text == name and (
                _is(before, "from", "join", "using") or (in_from and before is not None and before.kind == "comma")):
            count += 1
        before = item
    return count


def _without_casts(items: Sequence[Item]) -> List[Item]:
    out: List[Item] = []
    i = 0
    items = list(items)
    while i < len(items):
        if items[i].kind == "cast":
            i += 2
            while i < len(items) and (_is(items[i], "varying", "precision", "with", "without", "time", "zone")
                                      or (isinstance(items[i], Group) and (not items[i] or items[i][0].kind == "number"
                                                                           or items[i] == [Tok("word", "[")]))):
                i += 1
            continue
        out.append(items[i])
        i += 1
    if len(out) == 2 and _is(out[0], "cast") and isinstance(out[1], Group):
        parts = _split(out[1], "as")
        if len(parts) == 2:
            return _without_casts(parts[0])
    return out


def _row(items: Sequence[Item]) -> Optional[List[List[Item]]]:
    """The members of `(a, b)`, or None when it is no row."""
    items = list(items)
    if len(items) == 2 and _is(items[0], "row"):
        items = items[1:]
    if len(items) != 1 or not isinstance(items[0], Group) or _begins_query(items[0]):
        return None
    if items[0] and _is(items[0][0], "case", "["):
        return None
    members = _split(items[0], ",")
    return members if len(members) > 1 else None


def _conjuncts(items: Sequence[Item]) -> List[List[Item]]:
    """The parts of a condition joined by AND. An OR beside them binds
    weaker, so it keeps the whole together."""
    if any(_is(i, "or") for i in items):
        return [list(items)]
    out: List[List[Item]] = [[]]
    between = False
    for item in items:
        if _is(item, "between"):
            between = True
        elif _is(item, "and"):
            if between:
                between = False
            else:
                out.append([])
                continue
        out[-1].append(item)
    return [part for part in out if part]


def _clauses(items: Sequence[Item], *words: str) -> Dict[str, List[Item]]:
    """The clauses of one query, by the word each begins with."""
    out: Dict[str, List[Item]] = {}
    current: List[Item] = []
    before: Optional[Item] = None
    for item in items:
        starts = _is(item, *words)
        if starts and item.text == "from" and _is(before, "distinct"):
            starts = False  # IS [NOT] DISTINCT FROM
        if starts and item.text not in out:
            current = out[item.text] = []
        else:
            current.append(item)
        before = item
    return out


def _set_operations(items: Sequence[Item]) -> List[List[Item]]:
    out: List[List[Item]] = [[]]
    fresh = False
    for item in items:
        if _is(item, "union", "intersect", "except"):
            out.append([])
            fresh = True
            continue
        if fresh and _is(item, "all", "distinct"):
            fresh = False
            continue
        fresh = False
        out[-1].append(item)
    # An ORDER BY after bracketed parts belongs to the whole.
    return [[p[0]] if p and isinstance(p[0], Group) else p for p in out]


_JUDGED = ("select", "with", "insert", "update", "delete")


def unheld(sql: str, schema: Schema, known: Mapping[str, FrozenSet[str]] = MappingProxyType({})) -> List[str]:
    """The tenant tables `sql` reaches without holding them to a tenant, sorted.
    A statement that is no query (CREATE, SET, LOCK) reaches none."""
    items = _tree(sql)
    statements = [[]]  # type: List[List[Item]]
    for item in items:
        if item.kind == "end":
            statements.append([])
        else:
            statements[-1].append(item)
    out: Set[str] = set()
    for statement in statements:
        if not statement:
            continue
        first = _first_word(statement)
        if first is None or not _is(first, *_JUDGED):
            continue
        reader = _Reader(schema, known)
        facts, later = Facts(), []  # type: ignore[var-annotated]
        reader.query(statement, None, facts, later)
        reader.settle(facts, later, [])
        out |= {ref.table for ref in reader.refs
                if ref.table != TENANTS and (ref.table in schema.tenant or _unknown(ref.table)) and ref.number not in facts.held and ref.number not in reader.apart}
    return sorted(out)
