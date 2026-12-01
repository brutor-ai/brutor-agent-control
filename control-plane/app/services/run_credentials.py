# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a run says about the credentials its steps were made with, while it is
still running.

The core writes `credential_assurance_min`, `credential_mixed` and
`credential_refs` onto a run's ledger row when the run finalizes
(`CredentialRollup` in the core's run ledger). A run in flight has no ledger
row yet, so the live-run list reads the same three facts from the run's steps
with the same rule, here:

* the level is the lowest over the steps whose credential kind is on the
  assurance ladder; a ladder step whose level cannot be read counts as the
  lowest (`key`); a person's session or the platform's own credential does
  not lower it; an anonymous step leaves the run with no level at all;
* the run is mixed when two or more distinct references made its steps (no
  reference counts as one more value);
* the references are the distinct ones, first seen first, at most eight.

No step that stated a credential (rows written before authentication): all
three are unknown.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

from app.constants.identity import CREDENTIAL_LEVELS, LADDER_KINDS

#: The most references a run keeps (the core's `MAX_RUN_CREDENTIAL_REFS`).
MAX_RUN_CREDENTIAL_REFS = 8

Step = Tuple[Optional[str], Optional[str], Optional[str]]


@dataclass(frozen=True)
class CredentialRollup:
    assurance_min: Optional[str] = None
    mixed: Optional[bool] = None
    refs: Optional[List[str]] = None


def credential_rollup(steps: Iterable[Sequence[Optional[str]]]) -> CredentialRollup:
    """From `(kind, level, reference)` per step, in step order."""
    stated: List[Step] = [
        (s[0], s[1] if len(s) > 1 else None, s[2] if len(s) > 2 else None)
        for s in steps
        if s and s[0]
    ]
    if not stated:
        return CredentialRollup()
    anonymous = any(kind == "anonymous" for kind, _, _ in stated)
    assurance_min: Optional[str] = None
    if not anonymous:
        ranks = [
            CREDENTIAL_LEVELS.index(level) if level in CREDENTIAL_LEVELS else 0
            for kind, level, _ in stated
            if kind in LADDER_KINDS
        ]
        if ranks:
            assurance_min = CREDENTIAL_LEVELS[min(ranks)]
    distinct: List[Optional[str]] = []
    for _, _, ref in stated:
        if ref not in distinct:
            distinct.append(ref)
    refs = [r for r in distinct if r is not None][:MAX_RUN_CREDENTIAL_REFS]
    return CredentialRollup(assurance_min=assurance_min, mixed=len(distinct) >= 2, refs=refs)


__all__ = ["CredentialRollup", "MAX_RUN_CREDENTIAL_REFS", "credential_rollup"]
