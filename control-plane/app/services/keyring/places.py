# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The places of the secrets inside a document a column holds.

A secret inside a JSON value is sealed for its row and its place: its JSON
Pointer (`context.Row.at`). The writers that seal such secrets and the
re-encryption pass that seals them again both find the places here, so the
two cannot disagree about a pointer:

* `json_strings`: every string leaf of a parsed JSON document, with its
  pointer;
* `replace_json_strings`: a copy of the document with some leaves replaced.
"""

from __future__ import annotations

import copy
from typing import Any, Iterator, List, Mapping, Tuple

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
