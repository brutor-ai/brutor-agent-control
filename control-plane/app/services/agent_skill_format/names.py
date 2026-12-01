# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The one rule for a skill's name.

The Agent Skills specification (`specification.mdx`, the `name` field): 1-64
characters; lower-case `a-z`, `0-9` and `-` only; no `-` first or last; no
`--`; equal to the name of the skill's directory. A name may start with a
digit, and a single character is a name.

The reference validator `skills-ref` accepts any Unicode lower-case letter
(`isalnum()` after NFKC). The specification's text says `a-z`, and that is
what this product holds to: a non-ASCII name is refused here (rule
`name.characters`), never normalised into something else.

Every way a name enters the product (the admin API, a zip import, a
skill-source sync, the database model) checks it with `name_diagnostics` or
`validate_name`; nothing else defines the rule.
"""

from __future__ import annotations

import re
from typing import List, Optional

from app.services.agent_skill_format.diagnostics import SPEC, Diagnostic

MAX_NAME_CHARS = 64

#: Lower-case ASCII letters and digits in runs joined by single hyphens:
#: no hyphen first or last, none doubled.
NAME_PATTERN = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_ALLOWED = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def _show(value: str) -> str:
    return repr(value if len(value) <= 70 else value[:67] + "...")


def name_diagnostics(value: object, *, directory: Optional[str] = None) -> List[Diagnostic]:
    """Every rule `value` breaks as a skill name; with `directory`, also
    whether it is that directory's name. Empty: the name conforms."""
    if not isinstance(value, str):
        return [Diagnostic("name.type", "The name must be a string.", SPEC, "name")]
    found: List[Diagnostic] = []
    if not value:
        return [Diagnostic("name.length", "The name must be 1-64 characters; it is empty.", SPEC, "name")]
    if len(value) > MAX_NAME_CHARS:
        found.append(Diagnostic(
            "name.length", f"The name must be 1-64 characters; it has {len(value)}.", SPEC, "name"))
    bad = sorted({ch for ch in value if ch not in _ALLOWED})
    if bad:
        found.append(Diagnostic(
            "name.characters",
            f"The name {_show(value)} may hold only lower-case letters a-z, digits 0-9 and hyphens; "
            f"it holds {', '.join(repr(ch) for ch in bad[:5])}.",
            SPEC, "name"))
    if value.startswith("-") or value.endswith("-"):
        found.append(Diagnostic(
            "name.hyphen_edge", f"The name {_show(value)} must not start or end with a hyphen.", SPEC, "name"))
    if "--" in value:
        found.append(Diagnostic(
            "name.consecutive_hyphens", f"The name {_show(value)} must not contain two hyphens in a row ('--').",
            SPEC, "name"))
    if directory is not None and directory != value:
        found.append(Diagnostic(
            "name.directory_mismatch",
            f"The name {_show(value)} must be the name of the skill's directory, which is {_show(directory)}.",
            SPEC, "name"))
    return found


def is_valid_name(value: object) -> bool:
    return isinstance(value, str) and len(value) <= MAX_NAME_CHARS and bool(NAME_PATTERN.fullmatch(value))


def validate_name(value: object) -> str:
    """`value` when it is a valid name; otherwise `ValueError` with every
    problem (for Pydantic validators and the database model)."""
    found = name_diagnostics(value)
    if found:
        raise ValueError(" ".join(d.message for d in found))
    assert isinstance(value, str)
    return value
