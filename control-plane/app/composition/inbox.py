# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The registry of extension Inbox categories.

The Assurance Inbox has a vocabulary of its own (`INBOX_CATEGORIES` in
`app/database/models/assurance_inbox.py`). An extension that raises findings
of its own declares the category it raises them under here, at composition
time (`Extension.inbox_categories`), with the title the category is shown
under and the severities it may be raised with.

The rules the registry exists for:

* **A category that is not declared is refused.** `AssuranceInboxService.
  raise_item` raises for a category that is neither one of the built-in
  categories nor registered here; a finding is never dropped silently.
* **A declaration is checked when the application is assembled.** An empty,
  padded, over-long or malformed name, a name that is a built-in category or
  is already registered by a different declaration, an empty title, and a
  severity outside the Inbox's vocabulary (or listed twice) are refused at
  start, all or none.
* **A registered category is a category.** The Inbox's `category` filter of
  the admin API accepts it, and nothing else about the item differs from a
  built-in one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

from app.composition.features import ENTERPRISE_FEATURES

#: The width of the `assurance_inbox_items.category` column.
CATEGORY_MAX_LENGTH = 32
TITLE_MAX_LENGTH = 80
_NAME = re.compile(r"[a-z][a-z0-9_]*")


@dataclass(frozen=True)
class InboxCategorySpec:
    """One Inbox category an extension raises findings under.

    `name` is the value of `assurance_inbox_items.category`. `title` is how
    the category reads to a person. `severities` are the severities an item
    of the category may be raised with. `feature` is the Enterprise Edition
    feature the category belongs to, or None for the Community Edition."""

    name: str
    title: str
    severities: Tuple[str, ...]
    feature: Optional[str] = None


def _builtin_categories() -> Tuple[str, ...]:
    from app.database.models.assurance_inbox import INBOX_CATEGORIES

    return INBOX_CATEGORIES


def _severities() -> Tuple[str, ...]:
    from app.database.models.assurance_inbox import INBOX_SEVERITIES

    return INBOX_SEVERITIES


def _check(spec: Any) -> None:
    name = getattr(spec, "name", None)
    if (
        not isinstance(name, str)
        or len(name) > CATEGORY_MAX_LENGTH
        or not _NAME.fullmatch(name)
    ):
        raise ValueError(
            f"inbox categories: name is not 1 to {CATEGORY_MAX_LENGTH} lower-case letters, digits and _, "
            f"starting with a letter: {name!r}"
        )
    if name in _builtin_categories():
        raise ValueError(f"inbox categories: {name} is a built-in category")
    title = spec.title
    if not isinstance(title, str) or not title or title != title.strip() or len(title) > TITLE_MAX_LENGTH:
        raise ValueError(f"inbox categories: {name}: title is empty, padded or over {TITLE_MAX_LENGTH} characters")
    severities = spec.severities
    if (
        not isinstance(severities, tuple)
        or not severities
        or len(set(severities)) != len(severities)
        or any(s not in _severities() for s in severities)
    ):
        raise ValueError(
            f"inbox categories: {name}: severities must be a non-empty tuple, each once, of {list(_severities())}"
        )
    if spec.feature is not None and spec.feature not in ENTERPRISE_FEATURES:
        raise ValueError(f"inbox categories: {name}: not an Enterprise Edition feature: {spec.feature!r}")


class InboxCategoryRegistry:
    """The extension categories, in the order they were registered."""

    def __init__(self, specs: Iterable[InboxCategorySpec] = ()) -> None:
        self._specs: Dict[str, InboxCategorySpec] = {}
        self.register(specs)

    def register(self, specs: Iterable[InboxCategorySpec]) -> None:
        """Add categories. All of them, or none. A name already registered
        is refused."""
        merged = dict(self._specs)
        for spec in specs:
            _check(spec)
            if spec.name in merged:
                raise ValueError(f"inbox categories: already registered: {spec.name}")
            merged[spec.name] = spec
        self._specs = merged

    def get(self, name: Any) -> Optional[InboxCategorySpec]:
        return self._specs.get(name) if isinstance(name, str) else None

    def names(self) -> List[str]:
        return list(self._specs)

    def specs(self) -> Tuple[InboxCategorySpec, ...]:
        return tuple(self._specs.values())

    def is_known(self, name: Any) -> bool:
        """Is `name` a built-in category or a registered one?"""
        return isinstance(name, str) and (name in _builtin_categories() or name in self._specs)


INBOX_CATEGORY_REGISTRY = InboxCategoryRegistry()
