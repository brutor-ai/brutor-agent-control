# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The shared grammar of run policies and fact extractors.

One definition, read by validation (`run_policies.py`, `run_fact_extractors.py`),
the test panel's extraction mirror (`run_fact_extraction.py`), the named-action
upkeep and the contract diff. The core parses the same grammar
(`services/run_policy.rs`); the shared fixture holds both to it.

* Actions: `mcp:<server>/<tool>`, `system:<tool>`, `skill:<name>`,
  `a2a:<card>`, `llm:<model>`, `model:<function>`; at most 512 characters.
  A glob writes its family's prefix out (`mcp:crm/export_*`, never `*` or
  `mo*:`), so a glob is always of one family.
* Globs: `*` (any run of characters, a `/` included) and `?` (exactly one
  character, never `/`); nothing else is special; at most 256 characters.
* JSON Pointers (the JSON Pointer standard): start with `/`, at most 256 characters and 16
  tokens, no `-` token, `~` only as `~0` or `~1`.
* Durations: `PT[nH][nM][nS]`, from one second to 24 hours.
* Timestamps: RFC 3339 with `Z` or `+00:00` only, upper-case `T`, 1 to 9
  fraction digits, truncated to milliseconds.
* Typed scalars: a JSON string, number or boolean is itself; `{"t": ms}` is a
  time and `{"h": hex}` a keyed hash. A string never equals a number.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, List, Optional, Sequence

from app.services.audit_chain_canonical import jcs_canonicalize

ACTION_PREFIXES = ("mcp:", "system:", "skill:", "a2a:", "llm:", "model:")
FACT_SOURCE_PREFIXES = ("mcp:", "skill:", "a2a:")
ACTION_MAX = 512
GLOB_MAX = 256
POINTER_MAX_CHARS = 256
POINTER_MAX_TOKENS = 16
WITHIN_MAX_SECS = 86_400
FACT_TYPES = ("string", "integer", "number", "boolean", "timestamp")
FACT_NAME_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,63}")

_TIMESTAMP = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|\+00:00)")
_WITHIN = re.compile(r"PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?")
_ARRAY_INDEX = re.compile(r"0|[1-9][0-9]*")
_BAD_TILDE = re.compile(r"~(?![01])")

#: A pointer that resolves to nothing.
MISSING = object()


def jcs(value: Any) -> str:
    """RFC 8785 text of a JSON value."""
    return jcs_canonicalize(value)


def jcs_bytes(value: Any) -> bytes:
    return jcs(value).encode("utf-8")


# --- actions and globs ----------------------------------------------------


def has_wildcard(text: str) -> bool:
    return "*" in text or "?" in text


def action_prefix(text: str, prefixes: Sequence[str] = ACTION_PREFIXES) -> Optional[str]:
    for prefix in prefixes:
        if text.startswith(prefix):
            return prefix
    return None


def is_canonical_action(text: Any, prefixes: Sequence[str] = ACTION_PREFIXES) -> bool:
    """An exact canonical action of one of the families (the six Community
    ones, and any an extension registers)."""
    if not isinstance(text, str) or not text or len(text) > ACTION_MAX or has_wildcard(text):
        return False
    prefix = action_prefix(text, prefixes)
    if prefix is None:
        return False
    rest = text[len(prefix):]
    if prefix == "mcp:":
        server, _, tool = rest.partition("/")
        return bool(server) and bool(tool)
    return bool(rest)


def is_action_glob(text: Any, prefixes: Sequence[str] = ACTION_PREFIXES) -> bool:
    """A canonical action, or a glob of one that writes its prefix out."""
    if not isinstance(text, str) or not text:
        return False
    if not has_wildcard(text):
        return is_canonical_action(text, prefixes)
    if len(text) > GLOB_MAX:
        return False
    prefix = action_prefix(text, prefixes)
    return prefix is not None and len(text) > len(prefix)


def glob_match(pattern: str, text: str) -> bool:
    """`*` any run of characters (a `/` included), `?` exactly one character
    that is never the separator `/`, everything else literal."""
    regex = "".join(".*" if ch == "*" else "[^/]" if ch == "?" else re.escape(ch) for ch in pattern)
    return re.fullmatch(regex, text, flags=re.DOTALL) is not None


def is_model_action(text: Any) -> bool:
    return isinstance(text, str) and text.startswith("model:")


def has_control_characters(text: str) -> bool:
    return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in text)


# --- JSON Pointer ---------------------------------------------------------


def is_pointer(text: Any) -> bool:
    if not isinstance(text, str) or not text.startswith("/") or len(text) > POINTER_MAX_CHARS:
        return False
    tokens = text.split("/")[1:]
    if len(tokens) > POINTER_MAX_TOKENS:
        return False
    return all(token != "-" and not _BAD_TILDE.search(token) for token in tokens)


def resolve_pointer(document: Any, pointer: str) -> Any:
    """The value at `pointer`, or `MISSING`."""
    node = document
    for raw in pointer.split("/")[1:]:
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict):
            if token not in node:
                return MISSING
            node = node[token]
        elif isinstance(node, list):
            if not _ARRAY_INDEX.fullmatch(token) or int(token) >= len(node):
                return MISSING
            node = node[int(token)]
        else:
            return MISSING
    return node


# --- time -----------------------------------------------------------------


def parse_timestamp_ms(text: Any) -> Optional[int]:
    """Milliseconds UTC of an RFC 3339 timestamp in `Z` or `+00:00`, or None."""
    if not isinstance(text, str):
        return None
    match = _TIMESTAMP.fullmatch(text)
    if not match:
        return None
    try:
        moment = datetime(*(int(match[i]) for i in range(1, 7)), tzinfo=timezone.utc)
    except ValueError:
        return None
    fraction = (match[7] or "").ljust(3, "0")[:3]
    return int(moment.timestamp()) * 1000 + int(fraction)


def within_seconds(text: Any) -> Optional[int]:
    """Seconds of a `PT…` duration from PT1S to PT24H, or None."""
    if not isinstance(text, str) or text == "PT":
        return None
    match = _WITHIN.fullmatch(text)
    if not match:
        return None
    total = int(match[1] or 0) * 3600 + int(match[2] or 0) * 60 + int(match[3] or 0)
    return total if 1 <= total <= WITHIN_MAX_SECS else None


# --- typed scalars ----------------------------------------------------------


def is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def is_plain_scalar(value: Any) -> bool:
    return isinstance(value, (str, bool, int, float))


def operand_has_type(fact_type: str, value: Any) -> bool:
    """Whether a rule operand has a fact's declared type (an integer is a number)."""
    if fact_type == "string":
        return isinstance(value, str)
    if fact_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if fact_type == "number":
        return is_number(value)
    if fact_type == "boolean":
        return isinstance(value, bool)
    if fact_type == "timestamp":
        return parse_timestamp_ms(value) is not None
    return False


def as_list(value: Any) -> List[Any]:
    """A member that is one item or a list of them, as a list."""
    return value if isinstance(value, list) else [value]


def byte_order(text: str) -> bytes:
    """Sort key: the byte order the core sorts in."""
    return text.encode("utf-8")


__all__ = [name for name in dir() if not name.startswith("_") and name not in ("annotations", "re")]
