# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A skill version's declared tool-risk classes (`agent_skills.risk_classes`).

`None` is "not declared": the Core Gateway treats the skill's risk as
unknown, so a group whose grants deny a risk class (`deny_tool_risk`)
refuses it. Otherwise the declaration is a list drawn from `RISK_CLASSES`,
stored sorted and without duplicates; `[]` is "declared: none". The
declaration is part of the version's content (it is in the content
manifest), so it is fixed once the version leaves draft. The database holds
the same shape (`ck_agent_skills_risk_classes`). An import or a sync reads it
from the skill's `brutor.skill.yaml` (`risk_classes`), never from SKILL.md.
"""

from __future__ import annotations

from typing import Any, Optional

from app.database.skill_version_lock import RISK_CLASSES

class RiskClassesRefused(ValueError):
    """A declaration that is not a list of known risk classes."""


def canonical(value: Any) -> Optional[list[str]]:
    """The declaration as stored (sorted, no duplicates), `None` for none, or
    `RiskClassesRefused` naming what is wrong."""
    if value is None:
        return None
    if not isinstance(value, list):
        raise RiskClassesRefused(
            f"risk_classes is a list of {', '.join(RISK_CLASSES)} (or null: not declared)"
        )
    unknown = [v for v in value if not isinstance(v, str) or v not in RISK_CLASSES]
    if unknown:
        raise RiskClassesRefused(
            f"unknown risk class {unknown[0]!r}: a skill declares any of {', '.join(RISK_CLASSES)}"
        )
    return sorted(set(value))
