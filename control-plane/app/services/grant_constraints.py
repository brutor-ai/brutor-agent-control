# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The `constraints` an agent grant may carry: a closed schema per action type.

The gateway enforces a grant's constraints on the surface the grant is for and
reads a stored constraint with these same rules: a constraint it cannot read
denies the grant (fail closed). So nothing is saved that the gateway would not
enforce, and a key the gateway does not know (the documented-but-wrong
`max_depth` was silently ignored) is refused here with the key's real name.

The shared cases (`core-gateway/tests/fixtures/grant_constraint_cases.json`)
hold both planes to the same answers, problem for problem
(`tests/test_grant_constraints.py`, `core-gateway/tests/grant_constraint_fixture.rs`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List

from app.core.refusal import Refusal

#: The problem code of a refusal at save.
INVALID_CODE = "grant_constraints_invalid"

COMMON_KEYS = ("max_delegation_depth", "rate", "time_window")
#: The action types whose targets have risk classes, and so take
#: `deny_tool_risk`: an MCP tool (from its annotations), a skill and an agent
#: card's capability (as each declares them). A target whose classes are not
#: known is refused by a grant that denies tool risk.
RISK_ACTION_TYPES = ("mcp_tool", "skill_exec", "a2a_call")
_RISK_KEYS = tuple(sorted(COMMON_KEYS + ("deny_tool_risk",)))
#: The keys a grant of each action type takes.
KEYS: Dict[str, tuple] = {
    "a2a_call": _RISK_KEYS,
    "llm_call": COMMON_KEYS,
    "mcp_tool": _RISK_KEYS,
    "skill_exec": _RISK_KEYS,
}
RISK_CLASSES = ("destructive", "idempotent", "open_world", "read_only")
RATE_WINDOWS = ("hour", "day", "month")
RATE_WINDOW_DEFAULT = "hour"
MAX_DELEGATION_DEPTH = 32
RATE_MAX = 1_000_000_000

_HHMM = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]")


@dataclass(frozen=True, order=True)
class Problem:
    key: str
    problem: str

    def to_dict(self) -> Dict[str, str]:
        return {"key": self.key, "problem": self.problem}


def keys_for(action_type: str) -> tuple:
    return KEYS.get(action_type, COMMON_KEYS)


def _whole_in(value: Any, lo: int, hi: int) -> bool:
    # A JSON whole number: not a boolean, not a number with a fraction.
    return isinstance(value, int) and not isinstance(value, bool) and lo <= value <= hi


def _rate(value: Any) -> List[Problem]:
    if not isinstance(value, dict):
        return [Problem("rate", "must be an object with max and, optionally, window")]
    out = []
    if "max" not in value:
        out.append(Problem("rate.max", "is required"))
    elif not _whole_in(value["max"], 1, RATE_MAX):
        out.append(Problem("rate.max", f"must be a whole number from 1 to {RATE_MAX}"))
    if "window" in value and value["window"] not in RATE_WINDOWS:
        out.append(Problem("rate.window", "must be hour, day or month"))
    for field in value:
        if field not in ("max", "window"):
            out.append(Problem(f"rate.{field}", "unknown field; rate takes max and window"))
    return out


def _time_window(value: Any) -> List[Problem]:
    if not isinstance(value, dict):
        return [Problem("time_window", "must be an object with days, start and end (each optional)")]
    out = []
    if "days" in value:
        days = value["days"]
        ok = (
            isinstance(days, list)
            and len(days) > 0
            and all(_whole_in(d, 0, 6) for d in days)
            and len(set(days)) == len(days)
        )
        if not ok:
            out.append(Problem(
                "time_window.days",
                "must be a non-empty list of distinct whole numbers from 0 (Sunday) to 6 (Saturday)",
            ))
    for field in ("start", "end"):
        if field in value:
            v = value[field]
            if not (isinstance(v, str) and _HHMM.fullmatch(v)):
                out.append(Problem(f"time_window.{field}", "must be a time HH:MM from 00:00 to 23:59"))
    for field in value:
        if field not in ("days", "start", "end"):
            out.append(Problem(f"time_window.{field}", "unknown field; time_window takes days, start and end"))
    return out


def _deny_tool_risk(value: Any) -> List[Problem]:
    ok = (
        isinstance(value, list)
        and len(value) > 0
        and all(isinstance(v, str) and v in RISK_CLASSES for v in value)
        and len(set(value)) == len(value)
    )
    if ok:
        return []
    return [Problem(
        "deny_tool_risk",
        "must be a non-empty list of distinct risk classes: " + ", ".join(RISK_CLASSES),
    )]


def validate(action_type: str, constraints: Any) -> List[Problem]:
    """Every problem with `constraints` for a grant of `action_type`, sorted
    by key; an empty list when the grant may be saved with them."""
    if constraints is None:
        return []
    if not isinstance(constraints, dict):
        return [Problem("constraints", "must be an object or null")]
    allowed = keys_for(action_type)
    out: List[Problem] = []
    for key, value in constraints.items():
        if key == "rate":
            out += _rate(value)
        elif key == "time_window":
            out += _time_window(value)
        elif key == "max_delegation_depth":
            if not _whole_in(value, 0, MAX_DELEGATION_DEPTH):
                out.append(Problem(key, f"must be a whole number from 0 to {MAX_DELEGATION_DEPTH}"))
        elif key == "deny_tool_risk" and key not in allowed:
            out.append(Problem(
                key,
                f"applies to mcp_tool, skill_exec and a2a_call grants only: a {action_type} "
                "target has no risk classes",
            ))
        elif key == "deny_tool_risk":
            out += _deny_tool_risk(value)
        elif key == "max_depth":
            out.append(Problem(key, "unknown constraint; the delegation depth cap is max_delegation_depth"))
        else:
            out.append(Problem(key, f"unknown constraint; a {action_type} grant takes {', '.join(allowed)}"))
    return sorted(out)


def refusal(problems: List[Problem]) -> Refusal:
    """The 422 for constraints refused at save."""
    return Refusal(
        422,
        INVALID_CODE,
        "The grant's constraints cannot be saved: " + "; ".join(f"{p.key}: {p.problem}" for p in problems),
        problems=[p.to_dict() for p in problems],
    )
