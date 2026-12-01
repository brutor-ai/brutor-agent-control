# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Resource URI patterns: an absolute URI (RFC 3986) or a URI template of
level 1 or 2 limited to simple (`{var}`) and reserved (`{+var}`) expressions,
1 to 1024 characters.

* **Compiling** splits a pattern into literals and variables. No regex
  engine is used to match: a pattern is a list of parts and a URI is matched
  by walking it once per part over the set of positions reachable so far, so
  the cost is bounded by the URI's length times the number of parts, never
  exponential.
* **Normalising** a URI (RFC 3986 §6.2.2, syntax-based): the scheme and the
  host lower-cased, percent-encodings upper-cased, dot segments removed from
  the path. A pattern's literals are normalised the same way (the scheme and
  host where the pattern spells them, the percent-encodings everywhere), so
  `BUREAU://STATUS` and `bureau://status` are one pattern.
* **Matching**: `{var}` matches one or more characters other than `/`, `?`
  and `#`; `{+var}` one or more characters other than `#`; literals match
  exactly.
* **Shape**: the pattern with every simple variable written `{}` and every
  reserved one `{+}`. Two templates of one shape match the same URIs, so a
  table never holds both.
"""

from __future__ import annotations

import re
import string
from dataclasses import dataclass
from typing import FrozenSet, List, Optional, Tuple

MAX_PATTERN_LENGTH = 1024

_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:")
_VARNAME = re.compile(r"(?:[A-Za-z0-9_]|%[0-9A-Fa-f]{2})+(?:\.(?:[A-Za-z0-9_]|%[0-9A-Fa-f]{2})+)*")
_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
_HEX = frozenset(string.hexdigits)

# Characters a URI or a template literal may carry (RFC 3986 unreserved,
# reserved and `%` for a percent-encoding).
_URI_CHARS: FrozenSet[str] = frozenset(
    string.ascii_letters + string.digits + "-._~" + ":/?#[]@" + "!$&'()*+,;=" + "%"
)

_SIMPLE_STOPS = frozenset("/?#")
_RESERVED_STOPS = frozenset("#")

LITERAL = "lit"
SIMPLE = "var"
RESERVED = "res"


class PatternInvalid(ValueError):
    pass


@dataclass(frozen=True)
class CompiledPattern:
    """One pattern, ready to match normalised URIs."""

    text: str                                 # as the operator wrote it
    parts: Tuple[Tuple[str, str], ...]        # (LITERAL|SIMPLE|RESERVED, literal text or var name)

    @property
    def is_template(self) -> bool:
        return any(kind != LITERAL for kind, _ in self.parts)

    @property
    def literal_length(self) -> int:
        return sum(len(value) for kind, value in self.parts if kind == LITERAL)

    @property
    def all_simple(self) -> bool:
        return all(kind != RESERVED for kind, _ in self.parts)

    @property
    def shape(self) -> str:
        return "".join(
            value if kind == LITERAL else ("{}" if kind == SIMPLE else "{+}")
            for kind, value in self.parts
        )

    def matches(self, uri: str) -> bool:
        """Whether this template (or exact URI) matches the normalised `uri`."""
        positions = {0}
        for kind, value in self.parts:
            reached = set()
            if kind == LITERAL:
                for pos in positions:
                    if uri.startswith(value, pos):
                        reached.add(pos + len(value))
            else:
                stops = _SIMPLE_STOPS if kind == SIMPLE else _RESERVED_STOPS
                # One forward walk from the smallest start covers every
                # start: a variable reaches every position up to the first
                # stop character after its start.
                for start in sorted(positions):
                    end = start
                    while end < len(uri) and uri[end] not in stops:
                        end += 1
                        if end in reached:
                            # Already reached from an earlier start, and so
                            # is everything after it up to the same stop.
                            break
                        reached.add(end)
            if not reached:
                return False
            positions = reached
        return len(uri) in positions


def _check_literal(literal: str) -> None:
    for ch in literal:
        if ch not in _URI_CHARS:
            raise PatternInvalid(f"the character {ch!r} is not allowed in a URI")
    for index, ch in enumerate(literal):
        digits = literal[index + 1:index + 3]
        if ch == "%" and not (len(digits) == 2 and all(c in _HEX for c in digits)):
            raise PatternInvalid("a % in a URI starts a percent-encoding of two hexadecimal digits")


def compile_pattern(text: str) -> CompiledPattern:
    """Compile and normalise a pattern, or raise `PatternInvalid`."""
    if not isinstance(text, str) or not 1 <= len(text) <= MAX_PATTERN_LENGTH:
        raise PatternInvalid(f"a pattern is 1 to {MAX_PATTERN_LENGTH} characters")
    parts: List[Tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        open_at = text.find("{", pos)
        close_at = text.find("}", pos)
        if close_at != -1 and (open_at == -1 or close_at < open_at):
            raise PatternInvalid("a } closes no expression")
        if open_at == -1:
            parts.append((LITERAL, text[pos:]))
            break
        if open_at > pos:
            parts.append((LITERAL, text[pos:open_at]))
        close_at = text.find("}", open_at)
        if close_at == -1:
            raise PatternInvalid("an expression is not closed")
        body = text[open_at + 1:close_at]
        kind = SIMPLE
        if body.startswith("+"):
            kind, body = RESERVED, body[1:]
        if not _VARNAME.fullmatch(body):
            raise PatternInvalid(
                "an expression is {name} or {+name}: one variable name, no other operator"
            )
        parts.append((kind, body))
        pos = close_at + 1
    for kind, value in parts:
        if kind == LITERAL:
            _check_literal(value)
    if not parts or parts[0][0] != LITERAL or not _SCHEME.match(parts[0][1]):
        raise PatternInvalid("a pattern is absolute: it starts with a scheme (bureau://…)")
    if not any(kind != LITERAL for kind, _ in parts):
        return CompiledPattern(text, ((LITERAL, normalise_uri(text)),))
    return CompiledPattern(text, tuple(_normalise_template_parts(parts)))


def _normalise_template_parts(parts: List[Tuple[str, str]]) -> List[Tuple[str, str]]:
    out = [(kind, _upper_pct(value) if kind == LITERAL else value) for kind, value in parts]
    # The scheme always sits in the first literal; the host too where the
    # first literal spells it whole (`bureau://host/…`, not `bureau://{host}`).
    first = out[0][1]
    scheme_end = first.index(":")
    head = first[:scheme_end].lower() + first[scheme_end:]
    if head[scheme_end:].startswith("://"):
        authority_start = scheme_end + 3
        rest = head[authority_start:]
        end = min((rest.find(c) for c in "/?#" if c in rest), default=-1)
        if end != -1 or len(out) == 1:
            authority = rest if end == -1 else rest[:end]
            head = head[:authority_start] + _lower_host(authority) + (rest[end:] if end != -1 else "")
    out[0] = (LITERAL, head)
    return out


def _upper_pct(text: str) -> str:
    return _PCT.sub(lambda m: m.group(0).upper(), text)


def _lower_host(authority: str) -> str:
    """The authority with its host lower-cased (user information kept)."""
    userinfo, sep, hostport = authority.rpartition("@")
    return f"{userinfo}{sep}{hostport.lower()}"


def _remove_dot_segments(path: str) -> str:
    """RFC 3986 §5.2.4."""
    output: List[str] = []
    while path:
        if path.startswith("../"):
            path = path[3:]
        elif path.startswith("./"):
            path = path[2:]
        elif path.startswith("/./"):
            path = path[2:]
        elif path == "/.":
            path = "/"
        elif path.startswith("/../"):
            path = path[3:]
            if output:
                output.pop()
        elif path == "/..":
            path = "/"
            if output:
                output.pop()
        elif path in (".", ".."):
            path = ""
        else:
            start = 1 if path.startswith("/") else 0
            cut = path.find("/", start)
            segment = path if cut == -1 else path[:cut]
            output.append(segment)
            path = "" if cut == -1 else path[cut:]
    return "".join(output)


_URI = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):(?://([^/?#]*))?([^?#]*)(\?[^#]*)?(#.*)?$", re.S)


def normalise_uri(uri: str) -> str:
    """Syntax-based normalisation of an absolute URI (RFC 3986 §6.2.2); a
    string that is not an absolute URI is returned with only its
    percent-encodings upper-cased (it can then match no pattern by scheme)."""
    match = _URI.match(uri)
    if not match:
        return _upper_pct(uri)
    scheme, authority, path, query, fragment = match.groups()
    out = scheme.lower() + ":"
    if authority is not None:
        out += "//" + _lower_host(authority)
    out += _remove_dot_segments(path)
    out += query or ""
    out += fragment or ""
    return _upper_pct(out)


def winner(patterns: List[CompiledPattern], uri: str) -> Optional[CompiledPattern]:
    """The pattern that prices a read of `uri`, or None: an exact URI equal to
    it after normalisation; else, of the templates that match it, the one
    with the most literal characters, then the one whose variables are all
    simple. A remaining tie names no pattern (never a guess)."""
    target = normalise_uri(uri)
    for pattern in patterns:
        if not pattern.is_template and pattern.parts[0][1] == target:
            return pattern
    best: Optional[CompiledPattern] = None
    best_key: Optional[Tuple[int, bool]] = None
    tie = False
    for pattern in patterns:
        if not pattern.is_template or not pattern.matches(target):
            continue
        key = (pattern.literal_length, pattern.all_simple)
        if best_key is None or key > best_key:
            best, best_key, tie = pattern, key, False
        elif key == best_key:
            tie = True
    return None if tie else best
