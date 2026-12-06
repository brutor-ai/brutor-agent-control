# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
camelCase in files, snake_case in the product, for the product's JSON
documents a kind carries as they are (a group's limits and governance).

The product validates its documents in snake_case; a file writes their
member names in camelCase (`monthlyLimitUsd`). The mapping is exact both
ways: a product member that would not come back as itself (`a_1` would come
back as `a1`) is written as the product names it, and a file member that
holds a `_` is taken as the product's own name. Members that are
identifiers rather than field names (a tool's name under `per_tool`, a
media mode) are never changed: `verbatim` names the members whose own keys
are identifiers. Members whose values are documents of another format,
kept as written (a JSON Schema document), are `opaque`: neither they nor
anything inside them is renamed.
"""

from __future__ import annotations

import re
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple

from app.services.config_as_code.kinds.base import Problem

_UPPER = re.compile(r"[A-Z]")


def snake(key: str) -> str:
    """A file member's product name."""
    if "_" in key or not key[:1].islower():
        return key
    return _UPPER.sub(lambda m: "_" + m.group(0).lower(), key)


def camel(key: str) -> str:
    """A product member's name in files (its own when the mapping would not
    give it back)."""
    if not re.fullmatch(r"[a-z][a-z0-9]*(_[a-z0-9]+)*", key):
        return key
    head, *rest = key.split("_")
    out = head + "".join(p[:1].upper() + p[1:] for p in rest)
    return out if snake(out) == key else key


def file_message(message: str, vocabulary: Iterable[str]) -> str:
    """A product's sentence with every member of `vocabulary` it names
    (`default_per_call`, `analyzer_config.max_depth`) as files write it."""
    snake_names = sorted((m for m in vocabulary if "_" in m and camel(m) != m), key=len, reverse=True)
    if not snake_names:
        return message
    pattern = re.compile(r"(?<![A-Za-z0-9_])(" + "|".join(map(re.escape, snake_names)) + r")(?![A-Za-z0-9_])")
    return pattern.sub(lambda m: camel(m.group(1)), message)


def members_of(schema: Any) -> FrozenSet[str]:
    """The product names of the camelCase members a published schema holds
    (at any depth)."""
    members: set = set()

    def collect(node: Any) -> None:
        if isinstance(node, dict):
            props = node.get("properties")
            if isinstance(props, dict):
                members.update(snake(n) for n in props if snake(n) != n)
            for v in node.values():
                collect(v)
        elif isinstance(node, list):
            for v in node:
                collect(v)

    collect(schema)
    return frozenset(members)


def file_schema_prose(schema: Any) -> Any:
    """A kind's published schema with every description naming one of the
    schema's own camelCase members as the file writes it (in place)."""
    members = members_of(schema)

    def rewrite(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "description" and isinstance(v, str):
                    node[k] = file_message(v, members)
                else:
                    rewrite(v)
        elif isinstance(node, list):
            for v in node:
                rewrite(v)

    rewrite(schema)
    return schema


def to_product(value: Any, verbatim: FrozenSet[str] = frozenset(), *, top_verbatim: bool = False,
               document: str = "", path: str = "", problems: Optional[List[Problem]] = None,
               opaque: FrozenSet[str] = frozenset()) -> Any:
    """A file document as the product takes it. Two file members naming one
    product member are a problem."""
    if isinstance(value, list):
        return [to_product(v, verbatim, document=document, path=f"{path}[{i}]", problems=problems, opaque=opaque)
                for i, v in enumerate(value)]
    if not isinstance(value, dict):
        return value
    out: Dict[str, Any] = {}
    for key, item in value.items():
        name = key if top_verbatim else snake(key)
        if name in out and problems is not None:
            problems.append(Problem(document, f"{path}.{key}", f"names {name} a second time", "duplicate_member"))
        children_verbatim = name in verbatim
        if name in opaque:
            out[name] = item
        elif children_verbatim and isinstance(item, dict):
            out[name] = {k: to_product(v, verbatim, document=document, path=f"{path}.{key}.{k}", problems=problems,
                                       opaque=opaque)
                         for k, v in item.items()}
        else:
            out[name] = to_product(item, verbatim, document=document, path=f"{path}.{key}", problems=problems,
                                   opaque=opaque)
    return out


def to_file(value: Any, verbatim: FrozenSet[str] = frozenset(), *, top_verbatim: bool = False,
            opaque: FrozenSet[str] = frozenset()) -> Any:
    """A product document as a file writes it."""
    if isinstance(value, list):
        return [to_file(v, verbatim, opaque=opaque) for v in value]
    if not isinstance(value, dict):
        return value
    out: Dict[str, Any] = {}
    for key, item in value.items():
        name = key if top_verbatim else camel(key)
        if key in opaque:
            out[name] = item
        elif key in verbatim and isinstance(item, dict):
            out[name] = {k: to_file(v, verbatim, opaque=opaque) for k, v in item.items()}
        else:
            out[name] = to_file(item, verbatim, opaque=opaque)
    return out


def camel_schema(schema: Dict[str, Any], verbatim: Iterable[str] = ()) -> Dict[str, Any]:
    """A product document's JSON Schema with its member names as files write
    them; references to definitions are inlined (the schema stands alone)."""
    keep = frozenset(verbatim)
    defs = schema.get("$defs", {})

    def walk(node: Any, seen: Tuple[str, ...] = ()) -> Any:
        if isinstance(node, list):
            return [walk(n, seen) for n in node]
        if not isinstance(node, dict):
            return node
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/$defs/"):
            name = ref.rsplit("/", 1)[1]
            if name in seen:
                return {"type": "object"}
            return walk({**defs.get(name, {}), **{k: v for k, v in node.items() if k != "$ref"}}, seen + (name,))
        out: Dict[str, Any] = {}
        for key, item in node.items():
            if key == "$defs":
                continue
            if key == "properties" and isinstance(item, dict):
                out[key] = {(k if k in keep else camel(k)): walk(v, seen) for k, v in item.items()}
            elif key == "required" and isinstance(item, list):
                out[key] = [camel(k) for k in item]
            else:
                out[key] = walk(item, seen)
        return out

    return walk(schema)
