# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Nothing is silently truncated: the source scan behind
`tests/test_no_silent_cut.py`.

A query bound written into the code (`.limit(200)`, `.limit(MAX_ROWS)`, an
SQL `LIMIT 500` or `LIMIT {CAP}`) cuts whatever it reads where the bound
falls. When that read shapes an answer (a list, a count, a "latest of each"),
the answer is short and says nothing. Such a bound is either gone (the list
pages: `limit` and `offset` from the caller, the true total beside them), or
explicit in the answer (a ranking or preview that says the total it is a
part of, a refusal that names the limit), or it only bounds an internal loop
that comes back for the rest (a sweep's batch, a worker's tick).

`findings` names every such bound in route and service code: a call
`.limit(<n>)` whose argument is an integer literal of 3 or more or an
upper-case constant (alone, qualified, or in arithmetic), and an SQL string
with `LIMIT <n>` (n of 3 or more) or `LIMIT {<CONSTANT>}`. `LIMIT 1` and
`.limit(1)` read one row (a probe, the latest one) and `LIMIT 2` / `.limit(2)`
check uniqueness: neither cuts a list, so neither is named. A bound taken
from the caller (`.limit(limit)`, `LIMIT :limit`) is the page contract's
(`tests/list_page_contract.py`), not this scan's.

Each finding is `file::function`; `ALLOWED` in the test names the ones that
stay, each with the reason a reviewer can check against the code.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Iterable, List, Set

#: Directories scanned, relative to the control-plane root.
SCANNED = ("app", "enterprise/brutor_enterprise")
#: Not route or service code: data the catalog ships, migrations.
SKIPPED_PARTS = ("catalog_data", "alembic", "tests")

_SQL_LITERAL = re.compile(r"\bLIMIT\s+(\d+)\b", re.IGNORECASE)
_SQL_PLACEHOLDER = re.compile(r"\bLIMIT\s*$", re.IGNORECASE)


def _constant(node: ast.AST) -> bool:
    """An upper-case constant, qualified or not, or arithmetic over one."""
    if isinstance(node, ast.Name):
        return node.id.isupper()
    if isinstance(node, ast.Attribute):
        return node.attr.isupper()
    if isinstance(node, ast.BinOp):
        return _constant(node.left) or _constant(node.right)
    return False


def _fixed_bound(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value >= 3
    if isinstance(node, ast.BinOp) and isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant):
        return True
    return _constant(node)


def _sql_bound(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return any(int(n) >= 3 for n in _SQL_LITERAL.findall(node.value))
    if isinstance(node, ast.JoinedStr):
        parts = node.values
        for i, part in enumerate(parts):
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                if any(int(n) >= 3 for n in _SQL_LITERAL.findall(part.value)):
                    return True
                nxt = parts[i + 1] if i + 1 < len(parts) else None
                if (_SQL_PLACEHOLDER.search(part.value) and isinstance(nxt, ast.FormattedValue)
                        and _constant(nxt.value)):
                    return True
    return False


class _Scan(ast.NodeVisitor):
    def __init__(self) -> None:
        self.stack: List[str] = []
        self.found: Set[str] = set()

    def _named(self) -> str:
        return self.stack[-1] if self.stack else "<module>"

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        self.stack.append(node.name)
        self.generic_visit(node)
        self.stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "limit" and len(node.args) == 1 and not node.keywords:
            if _fixed_bound(node.args[0]):
                self.found.add(self._named())
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:  # noqa: N802
        if _sql_bound(node):
            self.found.add(self._named())

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:  # noqa: N802
        if _sql_bound(node):
            self.found.add(self._named())
        self.generic_visit(node)


def findings_of(file: str, source: str) -> List[str]:
    """`file::function` of every fixed query bound in `source`."""
    scan = _Scan()
    scan.visit(ast.parse(source))
    return sorted(f"{file}::{name}" for name in scan.found)


def python_files(root: Path) -> Iterable[str]:
    for top in SCANNED:
        for path in sorted((root / top).rglob("*.py")):
            rel = path.relative_to(root).as_posix()
            if not any(part in SKIPPED_PARTS for part in path.relative_to(root).parts):
                yield rel


def findings(root: Path) -> List[str]:
    out: List[str] = []
    for rel in python_files(root):
        out.extend(findings_of(rel, (root / rel).read_text(encoding="utf-8")))
    return sorted(out)
