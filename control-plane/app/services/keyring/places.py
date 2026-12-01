# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The places of the secrets inside a document a column holds.

A secret inside a JSON value or a YAML policy document is sealed for its
row and its place: its JSON Pointer (`context.Row.at`). The writers that seal
such secrets and the re-encryption pass that seals them again both find the
places here, so the two cannot disagree about a pointer:

* `json_strings`: every string leaf of a parsed JSON document, with its
  pointer;
* `yaml_scalars`: every scalar of a YAML document, with its pointer and
  where it stands in the text, so a secret is replaced where it stands and
  comments and layout stay;
* `replace_yaml_scalars`: the text with some scalars replaced, checked by
  parsing it again.

A secret of a YAML document that is not written at one place (under an
alias, which puts one scalar at two places; given by a merge key, which
copies a mapping into another; under a key repeated in its mapping) is
refused: it could not be bound to one place. The rest of such a document
is not the secrets' business.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Dict, Iterator, List, Mapping, Tuple

import yaml

from app.services.keyring.context import json_pointer


def json_strings(doc: Any, prefix: Tuple[Any, ...] = ()) -> Iterator[Tuple[str, str]]:
    """Every string leaf of `doc`, as `(pointer, value)`, in document order."""
    stack: List[Tuple[Tuple[Any, ...], Any]] = [(prefix, doc)]
    while stack:
        tokens, node = stack.pop()
        if isinstance(node, str):
            yield json_pointer(tokens), node
        elif isinstance(node, list):
            stack.extend(reversed([(tokens + (i,), v) for i, v in enumerate(node)]))
        elif isinstance(node, dict):
            stack.extend(reversed([(tokens + (k,), v) for k, v in node.items()]))


def replace_json_strings(doc: Any, replacements: Mapping[str, str]) -> Any:
    """A copy of `doc` with the string at each pointer of `replacements`
    replaced."""
    out = copy.deepcopy(doc)

    def visit(node: Any, tokens: Tuple[Any, ...]) -> Any:
        if isinstance(node, str):
            return replacements.get(json_pointer(tokens), node)
        if isinstance(node, list):
            return [visit(v, tokens + (i,)) for i, v in enumerate(node)]
        if isinstance(node, dict):
            return {k: visit(v, tokens + (k,)) for k, v in node.items()}
        return node

    return visit(out, ())


class UnplaceableDocument(ValueError):
    """A secret of a YAML document that cannot be bound to one place."""


@dataclass(frozen=True)
class YamlScalar:
    pointer: str
    #: The scalar's value, as the YAML parser reads it (before any tag).
    value: str
    #: Where the scalar stands in the text: `text[start:end]`.
    start: int
    end: int
    #: `None` for a plain scalar, else `'`, `"`, `|` or `>`.
    style: Any


@dataclass(frozen=True)
class YamlPlaces:
    """The scalars of a YAML document by pointer. `ambiguous` holds the
    pointers that name no single place in the text: a scalar reached twice
    (an alias, which puts one scalar at two places), a key given twice in
    one mapping. A value that only a merge key (`<<`) puts at a place has
    no scalar there at all."""

    scalars: Dict[str, YamlScalar]
    #: The value at each ambiguous pointer.
    ambiguous: Dict[str, str]

    def place_of(self, pointer: str) -> YamlScalar:
        """The one scalar at `pointer`.

        Raises:
            UnplaceableDocument: none, or not one."""
        if pointer in self.ambiguous:
            raise UnplaceableDocument(f"{pointer} is at more than one place of the document (a YAML alias or a repeated key)")
        if pointer not in self.scalars:
            raise UnplaceableDocument(f"{pointer} is not a value written at its place (a YAML merge key, or not a text)")
        return self.scalars[pointer]


def yaml_scalars(text: str) -> YamlPlaces:
    """Every scalar of the YAML document `text` (one document), by pointer.

    Raises:
        yaml.YAMLError: text that is not one YAML document.
    """
    root = yaml.compose(text, Loader=yaml.SafeLoader)

    def children(node: yaml.Node) -> List[Tuple[Any, yaml.Node]]:
        if isinstance(node, yaml.SequenceNode):
            return list(enumerate(node.value))
        if isinstance(node, yaml.MappingNode):
            # A merge key's mapping is not written at the places it fills.
            return [(k.value, v) for k, v in node.value
                    if isinstance(k, yaml.ScalarNode) and k.tag != "tag:yaml.org,2002:merge"]
        return []

    # How often each node is reached: one reached twice (an alias) puts
    # every scalar under it at two places, the anchor's included.
    reached: Dict[int, int] = {}
    stack = [root] if root is not None else []
    while stack:
        node = stack.pop()
        reached[id(node)] = reached.get(id(node), 0) + 1
        if reached[id(node)] == 1:
            stack.extend(child for _, child in children(node))

    found: Dict[str, List[YamlScalar]] = {}

    def visit(node: yaml.Node, tokens: Tuple[Any, ...], shared: bool) -> None:
        shared = shared or reached[id(node)] > 1
        if isinstance(node, yaml.ScalarNode):
            pointer = json_pointer(tokens)
            scalar = YamlScalar(pointer, node.value, node.start_mark.index, node.end_mark.index, node.style)
            found.setdefault(pointer, []).extend([scalar, scalar] if shared else [scalar])
        for token, child in children(node):
            visit(child, tokens + (token,), shared)

    if root is not None:
        visit(root, (), False)
    return YamlPlaces(
        scalars={p: hits[0] for p, hits in found.items() if len(hits) == 1},
        ambiguous={p: hits[0].value for p, hits in found.items() if len(hits) > 1},
    )


def replace_yaml_scalars(text: str, replacements: Mapping[str, str]) -> str:
    """`text` with the scalar at each pointer of `replacements` replaced by
    the new value, written as a plain scalar where the old one stood.

    Each new value is a text that is a plain YAML scalar as it is (a
    keyring envelope is). The result is parsed again and must be the
    document with exactly those values changed.

    Raises:
        UnplaceableDocument: a pointer that names no single scalar, or a
            result that does not parse as the expected document.
    """
    if not replacements:
        return text
    places = yaml_scalars(text)
    targets = [places.place_of(p) for p in replacements]
    out = text
    for scalar in sorted(targets, key=lambda s: s.start, reverse=True):
        old = out[scalar.start:scalar.end]
        new = replacements[scalar.pointer]
        if scalar.style in ("|", ">"):
            # A block scalar's span ends after its line breaks: keep them.
            new += old[len(old.rstrip("\r\n")):]
        out = out[:scalar.start] + new + out[scalar.end:]
    expected = replace_json_strings(yaml.safe_load(text), replacements)
    if yaml.safe_load(out) != expected:
        raise UnplaceableDocument("the document does not read back with its secrets replaced")
    return out
