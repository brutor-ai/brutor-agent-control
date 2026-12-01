# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What a conformance check finds: one `Diagnostic` per broken rule.

A diagnostic names its rule (`name.consecutive_hyphens`), where the rule
comes from (`agentskills`: the Agent Skills specification at the pinned
revision; `brutor`: a limit or safety rule of this product, stricter than the
specification and never looser), the field or file it is about, and a
sentence for the person. Every check of the format reports all it finds, in
a fixed order, so the dry-run report and a refused import name the same
problems in the same words.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, List, Optional

#: The Agent Skills specification every rule tagged `agentskills` is read from.
UPSTREAM_REPOSITORY = "https://github.com/agentskills/agentskills"
UPSTREAM_REVISION = "83021e2be457a9b6679148719c1f6074f0ad975e"

SPEC = "agentskills"
BRUTOR = "brutor"


@dataclass(frozen=True)
class Diagnostic:
    """One broken rule."""

    rule: str
    message: str
    source: str = SPEC
    field: Optional[str] = None
    path: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "source": self.source,
            "field": self.field,
            "path": self.path,
            "message": self.message,
        }


@dataclass
class FormatRefused(ValueError):
    """A document or an archive that does not conform: every diagnostic found."""

    diagnostics: List[Diagnostic] = field(default_factory=list)

    def __post_init__(self) -> None:
        ValueError.__init__(self, self.summary())

    @property
    def reason(self) -> str:
        """The rule of the first diagnostic, as a refusal's reason (`name_consecutive_hyphens`)."""
        return reason_of(self.diagnostics[0].rule) if self.diagnostics else "invalid_skill"

    def summary(self) -> str:
        return "; ".join(d.message for d in self.diagnostics) or "the skill does not conform"

    def __str__(self) -> str:  # dataclass would print the fields
        return self.summary()


def reason_of(rule: str) -> str:
    """A rule as a refusal reason: lower-case words joined by `_`."""
    return rule.replace(".", "_").replace("-", "_")


def raise_if_any(diagnostics: Iterable[Diagnostic]) -> None:
    found = list(diagnostics)
    if found:
        raise FormatRefused(found)
