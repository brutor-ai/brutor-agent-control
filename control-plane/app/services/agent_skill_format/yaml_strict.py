# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The one YAML reader of the skill format: strict, typed only by structure.

What a SKILL.md frontmatter or a `brutor.skill.yaml` says is read here and
nowhere else. The reader is PyYAML's pure-Python safe composer with these
rules, every one a refusal (there is no lenient second attempt):

* Every scalar is the string it is written as (`version: 1.0` is "1.0",
  `enabled: yes` is "yes", `name: null` is "null"), as `strictyaml` reads it
  (the reference validator `skills-ref` uses `strictyaml`). Nothing is
  turned into a number, a boolean, a date or null behind the author's back.
* A key appears once in its mapping (`yaml.duplicate_key`): a reviewer who
  reads the file sees the value that is stored.
* No tag (`!!python/object`, `!!str`, `!`) (`yaml.tag`), no anchor or alias
  (`yaml.anchor`, `yaml.alias`; this also refuses an alias bomb), no
  `%YAML`/`%TAG` directive (`yaml.directive`), one document only.
* A key is a scalar (`yaml.complex_key`); nesting is at most `MAX_DEPTH`
  deep (`yaml.depth`); the text is at most the caller's byte limit
  (`yaml.too_large`).
* Every character of the text, and of every string it yields, is printable:
  tab and line feed (a carriage return only before a line feed in the text)
  and no other C0 control, no DEL, no C1 control, no U+2028/U+2029 (YAML 1.1
  reads them as line breaks, YAML 1.2 does not), no U+FEFF and no
  noncharacter U+FFFE/U+FFFF (`yaml.character`). So a value means the same
  to every YAML reader, and the canonical rendering never needs an escape
  other than `\\\\`, `\\"`, `\\n` and `\\t`.
"""

from __future__ import annotations

from typing import Any, List, Optional

import yaml
from yaml.composer import ComposerError
from yaml.constructor import ConstructorError
from yaml.nodes import MappingNode, ScalarNode

from app.services.agent_skill_format.diagnostics import BRUTOR, SPEC, Diagnostic

#: A document is a mapping of mappings or sequences of scalars at most; the
#: allow-list of a `brutor.skill.yaml` (a list of mappings of a list) is the
#: deepest shape the format has.
MAX_DEPTH = 5


class YamlRefused(ValueError):
    def __init__(self, diagnostic: Diagnostic) -> None:
        super().__init__(diagnostic.message)
        self.diagnostic = diagnostic


#: Rules YAML itself has (a key is unique in its mapping; the text parses):
#: the specification requires YAML, so they are the specification's.
_YAML_OWN_RULES = frozenset({"yaml.duplicate_key", "yaml.syntax"})


def _refuse(rule: str, message: str, path: Optional[str]) -> YamlRefused:
    return YamlRefused(Diagnostic(rule, message, SPEC if rule in _YAML_OWN_RULES else BRUTOR, None, path))


def unprintable(ch: str) -> bool:
    code = ord(ch)
    if ch in ("\t", "\n"):
        return False
    return (
        code < 0x20
        or 0x7F <= code <= 0x9F
        or code in (0x2028, 0x2029, 0xFEFF, 0xFFFE, 0xFFFF)
    )


def first_unprintable(text: str, *, allow_crlf: bool = False) -> Optional[int]:
    """The offset of the first character `text` may not hold, or None."""
    for i, ch in enumerate(text):
        if ch == "\r" and allow_crlf and text[i + 1:i + 2] == "\n":
            continue
        if unprintable(ch):
            return i
    return None


def _describe(ch: str) -> str:
    return f"U+{ord(ch):04X}"


class _Loader(yaml.SafeLoader):
    """The safe loader with no implicit typing and the refusals above."""

    # Every plain scalar resolves to a string (no int, float, bool, null,
    # timestamp or merge key).
    yaml_implicit_resolvers: dict = {}

    def __init__(self, stream: str, path: Optional[str]) -> None:
        super().__init__(stream)
        self._path = path
        self._depth = 0

    def compose_document(self):
        event = self.peek_event()
        if getattr(event, "version", None) is not None or getattr(event, "tags", None):
            raise _refuse("yaml.directive", "The YAML may not hold a %YAML or %TAG directive.", self._path)
        return super().compose_document()

    def compose_node(self, parent, index):
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent):
            raise _refuse("yaml.alias", "The YAML may not use an alias (*name).", self._path)
        if getattr(event, "anchor", None) is not None:
            raise _refuse("yaml.anchor", "The YAML may not define an anchor (&name).", self._path)
        if getattr(event, "tag", None) is not None:
            raise _refuse("yaml.tag", f"The YAML may not use a tag ({event.tag}).", self._path)
        self._depth += 1
        try:
            if self._depth > MAX_DEPTH:
                raise _refuse("yaml.depth", f"The YAML nests deeper than {MAX_DEPTH} levels.", self._path)
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def construct_mapping(self, node, deep=False):
        if not isinstance(node, MappingNode):
            raise ConstructorError(None, None, f"expected a mapping, but found {node.id}", node.start_mark)
        seen: set = set()
        for key_node, _ in node.value:
            if not isinstance(key_node, ScalarNode):
                raise _refuse("yaml.complex_key", "A YAML key must be a plain string, not a list or a mapping.",
                              self._path)
            if key_node.value in seen:
                raise _refuse("yaml.duplicate_key",
                              f"The key {key_node.value!r} appears more than once in its mapping.", self._path)
            seen.add(key_node.value)
        return super().construct_mapping(node, deep=True)


def _check_strings(value: Any, path: Optional[str]) -> None:
    if isinstance(value, str):
        bad = first_unprintable(value)
        if bad is not None:
            raise _refuse("yaml.character",
                          f"A value holds the character {_describe(value[bad])}, which the format does not allow.",
                          path)
    elif isinstance(value, dict):
        for k, v in value.items():
            _check_strings(k, path)
            _check_strings(v, path)
    elif isinstance(value, list):
        for v in value:
            _check_strings(v, path)


def load(text: str, *, max_bytes: int, path: Optional[str] = None) -> Any:
    """The document `text` holds (strings, lists and dicts only), or
    `YamlRefused` naming the first rule it breaks. A syntax error is
    `yaml.syntax`, with the line and column."""
    size = len(text.encode("utf-8"))
    if size > max_bytes:
        raise _refuse("yaml.too_large", f"The YAML is {size} bytes; at most {max_bytes} are allowed.", path)
    bad = first_unprintable(text, allow_crlf=True)
    if bad is not None:
        line = text.count("\n", 0, bad) + 1
        raise _refuse("yaml.character",
                      f"Line {line} holds the character {_describe(text[bad])}, which the format does not allow.",
                      path)
    loader = _Loader(text, path)
    try:
        value = loader.get_single_data()
    except YamlRefused:
        raise
    except (ComposerError, ConstructorError, yaml.YAMLError) as e:
        mark = getattr(e, "problem_mark", None)
        where = f" (line {mark.line + 1}, column {mark.column + 1})" if mark is not None else ""
        problem = getattr(e, "problem", None) or str(e).splitlines()[0]
        raise _refuse("yaml.syntax", f"The YAML is not valid{where}: {problem}.", path)
    finally:
        loader.dispose()
    _check_strings(value, path)
    return value


def diagnostics_of(error: YamlRefused) -> List[Diagnostic]:
    return [error.diagnostic]
