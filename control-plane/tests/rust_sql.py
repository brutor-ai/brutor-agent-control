# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The SQL that stands in the source of a Rust program.

`statements(root)` gives every text that begins a statement on tables, with
the function it stands in. The programs write their SQL as whole texts
(`sqlx::query("...")`, a `const`, `format!`), so reading them finds it.

**What it joins up.** `{NAME}` of a `format!`, and the same as a part of
`concat!`, is replaced by the text of the `const` or `static` of that name when
the program has one. Another `{...}` stays: `tests/sql_tenancy.py` reads it as
an unknown value, and a table named by one as a tenant's.

**What it cannot see.**

* A piece put on at run time (`push_str`, `QueryBuilder::push`): the beginning
  is read as if it were the whole. A condition added later is not seen, so the
  place is reported and needs its reason in the list.
* Which value is bound to `$1`: `tenant_id = $1` is a tenant, not the right one.
  The two-tenant tests of each program hold that.
* A statement that does not begin with its own word in one text: `{verb} FROM`.
* Whether the statement is ever run.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Mapping, Set, Tuple

from tests.sql_tenancy import Schema, Unreadable, unheld

_LITERAL = re.compile(
    r"""
      (?P<line>//[^\n]*)
    | (?P<block>/\*.*?\*/)
    | (?P<raw>b?r(?P<hash>\#*)"(?P<rawtext>.*?)"(?P=hash))
    | (?P<plain>b?"(?P<text>(?:[^"\\]|\\.)*)")
    | (?P<char>'(?:[^'\\\n]|\\[^\n]{1,8})')
    """,
    re.X | re.S,
)
_BEGINS = re.compile(r"[\s(]*(SELECT|UPDATE|DELETE\s+FROM|INSERT\s+INTO|WITH)\b(?!\s*:)")
_CONCAT = re.compile(r"\bconcat!\s*\(")
_FN = re.compile(r"\bfn\s+(\w+)")
_CONST = re.compile(r"\b(?:const|static)\s+(\w+)\s*:\s*&(?:'static\s+)?str\s*=\s*$")
_TESTS = re.compile(r"#\[cfg\((?:test|all\(test[^\]]*|any\(test[^\]]*)\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{")


@dataclass(frozen=True)
class Statement:
    file: str
    function: str
    line: int
    sql: str

    @property
    def place(self) -> str:
        return f"{self.file}::{self.function}"


def _unescape(text: str) -> str:
    text = re.sub(r"\\\r?\n\s*", "", text)
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}.get(m[1], m[1]), text)


def _literals(source: str) -> Iterator[Tuple[int, int, str]]:
    for m in _LITERAL.finditer(source):
        if m["raw"] is not None:
            yield m.start(), m.end(), m["rawtext"]
        elif m["plain"] is not None:
            yield m.start(), m.end(), _unescape(m["text"])


def _texts(source: str) -> Iterator[Tuple[int, int, str]]:
    """Each text of the source: where it is, where the expression it is begins,
    and what it says. A `concat!` is one text; a part of it that is no text (a
    macro, a constant) is `{...}`."""
    done = -1
    joins = [m for m in _CONCAT.finditer(source)]
    spans = list(_LITERAL.finditer(source))
    inside_comment = [(m.start(), m.end()) for m in spans if m["line"] is not None or m["block"] is not None]
    at_join = 0
    for start, _end, text in _literals(source):
        if start < done:
            continue
        while at_join < len(joins) and joins[at_join].end() <= start:
            join = joins[at_join]
            at_join += 1
            if join.start() < done or any(a <= join.start() < b for a, b in inside_comment):
                continue
            parts, done = _concat(source, join.end())
            yield join.start(), join.start(), parts
        if start >= done:
            yield start, start, text


def _concat(source: str, at: int) -> Tuple[str, int]:
    """What a `concat!(` joins, and where it ends."""
    out: List[str] = []
    depth, other = 1, False
    while at < len(source) and depth:
        m = _LITERAL.match(source, at)
        if m is not None:
            if depth == 1 and (m["raw"] is not None or m["plain"] is not None):
                out.append(m["rawtext"] if m["raw"] is not None else _unescape(m["text"]))
                other = False
            at = m.end()
            continue
        sign = source[at]
        depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(sign, 0)
        if sign == "," and depth == 1:
            other = False
        elif not sign.isspace() and depth and not other:
            word = re.match(r"(?:crate::|super::|self::)*([A-Z][A-Z0-9_]+)\s*[,)]", source[at:])
            out.append(f" {{{word[1]}}} " if word else " {} ")
            other = True
        at += 1
    return "".join(out), at


def without_tests(source: str) -> str:
    """The source with its `#[cfg(test)] mod` blocks blanked, lines kept."""
    while True:
        m = _TESTS.search(source)
        if m is None:
            return source
        depth, at = 1, m.end()
        skip = iter(_spans(source, at))
        upcoming = next(skip, None)
        while at < len(source) and depth:
            if upcoming is not None and at == upcoming[0]:
                at = upcoming[1]
                upcoming = next(skip, None)
                continue
            depth += {"{": 1, "}": -1}.get(source[at], 0)
            at += 1
        source = source[: m.start()] + re.sub(r"[^\n]", " ", source[m.start(): at]) + source[at:]


def _spans(source: str, start: int) -> Iterator[Tuple[int, int, str]]:
    for m in _LITERAL.finditer(source, start):
        yield m.start(), m.end(), ""


def _files(root: Path) -> List[Path]:
    return sorted(p for p in root.rglob("*.rs") if "tests" not in p.relative_to(root).parts and p.name != "tests.rs"
                  and not p.name.endswith("_tests.rs"))


def statements(root: Path) -> List[Statement]:
    """Every statement in the program whose sources are under `root`."""
    sources = {p: without_tests(p.read_text(encoding="utf-8")) for p in _files(root)}
    texts: Dict[str, str] = {}
    found: List[Tuple[Path, str, int, str]] = []
    for path, source in sources.items():
        functions = [(m.start(), m[1]) for m in _FN.finditer(re.sub(r"//[^\n]*", lambda c: " " * len(c[0]), source))]
        for start, before, text in _texts(source):
            named = _CONST.search(source[max(0, before - 200): before])
            if named:
                texts.setdefault(named[1], text)
                name = named[1]
            else:
                name = next((n for at, n in reversed(functions) if at < start), "")
            found.append((path, name, source.count("\n", 0, start) + 1, text))
    def fill(text: str, depth: int = 0) -> str:
        if depth > 5:
            return text
        return re.sub(r"\{([A-Z][A-Z0-9_]+)\}",
                      lambda m: fill(texts[m[1]], depth + 1) if m[1] in texts else m[0], text)

    out = []
    for path, name, line, text in found:
        text = fill(text)
        if _BEGINS.match(text) and re.search(r"\b(FROM|SET|INTO)\b|\{", text) and " " in text.strip():
            out.append(Statement(str(path.relative_to(root)), name, line, text.replace("{{", "").replace("}}", "")))
    return out


def places_without_a_tenant(root: Path, schema: Schema) -> Dict[str, Set[str]]:
    """`file::function` -> the tenant tables its SQL reaches without a tenant."""
    out: Dict[str, Set[str]] = {}
    for statement in statements(root):
        try:
            tables = unheld(statement.sql, schema)
        except Unreadable:  # only a beginning, or a form nobody has written yet
            tables = ["?"]
        if tables:
            out.setdefault(statement.place, set()).update(tables)
    return out


def problems(root: Path, schema: Schema, places: Mapping[str, Mapping[str, str]]) -> List[str]:
    """Where the source and the list of reasons differ, one line each."""
    listed: Dict[str, Set[str]] = {}
    out = []
    for files in places.values():
        for file, functions in files.items():
            for entry in functions.split():
                function, _, tables = entry.partition(":")
                place = f"{file}::{function}"
                if place in listed:
                    out.append(f"{place} is in the list twice")
                listed[place] = set(tables.split(","))
    found = places_without_a_tenant(root, schema)
    for place in sorted(set(found) | set(listed)):
        new, old = found.get(place, set()) - listed.get(place, set()), listed.get(place, set()) - found.get(place, set())
        if new:
            out.append(f"{place} reaches {', '.join(sorted(new))} without a tenant: write the tenant into the "
                       "statement, or give the reason in the list")
        if old:
            out.append(f"{place} is listed for {', '.join(sorted(old))} and does not reach it without a tenant: "
                       "take it from the list")
    return out
