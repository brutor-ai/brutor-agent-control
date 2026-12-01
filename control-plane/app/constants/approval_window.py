# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Approval windows — how long a human-approval hold stays open

The Rust core resolves the window of EVERY hold through one function
(`brutor-gateway-core/src/services/approval_window.rs`); the control plane
stores the defaults and shows the effective value. Precedence, first that
states a window wins:

1. the policy that demanded the human, when it names a window for that action
   (a capability filter's `approval_timeout_seconds`, the group-wide MCP
   default's, the skill execution mode's) — the more specific statement wins
   in both directions;
2. the Resource Group's `approval_window_seconds`, **min-wins across the
   group and every ancestor** (always inherited, not gated by
   `inherit_from_parent` — the house rule for governance: a parent's window
   is a ceiling a child cannot lengthen; the same merge every other approval
   timeout uses). A child may not store a longer window than it inherits
   (400), so the console never shows a value the runtime discards;
3. the tenant's `default_approval_window_seconds`;
4. the platform default, `PLATFORM_DEFAULT_SECONDS`: a day, a person's
   response time rather than a script's.

# Reminders and escalation of a pending hold

A hold that waits reminds the people who can decide it once a share of its
window has passed, and escalates to the AI System's owner and the tenant's
approvers at a later share. Each share is a percent of the window (1–99), or
0 for none:

1. the group and every ancestor: the **earliest** stated share wins (a
   reminder is a control; a child cannot postpone what its parent asks
   for); a chain that states only 0 has none;
2. the tenant's default;
3. the platform default, `PLATFORM_REMINDER_PERCENT` and
   `PLATFORM_ESCALATION_PERCENT`.

WIRE CONTRACT: `PLATFORM_DEFAULT_SECONDS`, `MAX_SECONDS` and `SOURCES` mirror
the core's `approval_window::{PLATFORM_DEFAULT_SECONDS, MAX_SECONDS,
WindowSource::as_str}` (pinned by `tests/test_wire_contract.py`); `MIN/MAX`
are the CHECK constraints of migration `a193_approval_window_epochs`.
"""

from __future__ import annotations

from typing import Iterable, Optional, Tuple

#: The window when no policy, group or tenant states one: a day.
PLATFORM_DEFAULT_SECONDS = 24 * 3600
#: Smallest group / tenant default an operator may set (a CHECK constraint).
MIN_SECONDS = 60
#: Largest window anywhere (7 days; a CHECK constraint and the core's clamp).
MAX_SECONDS = 7 * 24 * 3600

SOURCE_POLICY = "policy"
SOURCE_RESOURCE_GROUP = "resource_group"
SOURCE_TENANT = "tenant"
SOURCE_PLATFORM = "platform"
#: `tool_approval_requests.request_metadata.approval_window_source`.
SOURCES = (SOURCE_POLICY, SOURCE_RESOURCE_GROUP, SOURCE_TENANT, SOURCE_PLATFORM)


#: When a pending hold reminds, and escalates, where nothing states it.
PLATFORM_REMINDER_PERCENT = 50
PLATFORM_ESCALATION_PERCENT = 80
#: A share of a hold's window: 0 (none) .. 99 percent (a CHECK constraint).
MAX_PERCENT = 99


def validate_percents(reminder: Optional[int], escalation: Optional[int]) -> Optional[str]:
    """None when the pair is acceptable on one group or tenant, else why."""
    for name, value in (("reminder_percent", reminder), ("escalation_percent", escalation)):
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_PERCENT:
            return f"{name} must be a whole percent from 0 (none) to {MAX_PERCENT}"
    if reminder and escalation and escalation <= reminder:
        return "escalation_percent must be later than reminder_percent"
    return None


def chain_percent(chain: Iterable[Tuple[str, Optional[int]]]) -> Tuple[Optional[int], Optional[str]]:
    """Earliest-wins over `(group_id, percent)` pairs, nearest first:
    (percent, the group that states it). A chain that states only 0 gives
    (0, the nearest such group); one that states nothing, (None, None)."""
    best: Optional[int] = None
    holder: Optional[str] = None
    off: Optional[str] = None
    for group_id, value in chain:
        if value is None:
            continue
        if value == 0:
            off = off or group_id
            continue
        if best is None or value < best:
            best, holder = value, group_id
    if best is not None:
        return best, holder
    return (0, off) if off is not None else (None, None)


def effective_percent(
    chain: Iterable[Tuple[str, Optional[int]]], tenant_default: Optional[int], platform: int,
) -> Tuple[int, str, Optional[str]]:
    """(percent, source, stating group): 0 = none."""
    value, holder = chain_percent(chain)
    if value is not None:
        return value, SOURCE_RESOURCE_GROUP, holder
    if tenant_default is not None:
        return tenant_default, SOURCE_TENANT, None
    return platform, SOURCE_PLATFORM, None


def validate_window(value: Optional[int], field: str) -> Optional[str]:
    """None when `value` is acceptable (NULL clears it), else the reason."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        return f"{field} must be an integer number of seconds"
    if value < MIN_SECONDS or value > MAX_SECONDS:
        return f"{field} must be between {MIN_SECONDS} and {MAX_SECONDS} seconds (7 days)"
    return None


def chain_window(chain: Iterable[Tuple[str, Optional[int]]]) -> Tuple[Optional[int], Optional[str]]:
    """Min-wins over `(group_id, approval_window_seconds)` pairs, nearest
    first. Returns (window, the group that states it) — the nearest group on
    a tie."""
    best: Optional[int] = None
    holder: Optional[str] = None
    for group_id, value in chain:
        if value is None or value <= 0:
            continue
        if best is None or value < best:
            best, holder = value, group_id
    return best, holder


def effective_window(
    chain: Iterable[Tuple[str, Optional[int]]],
    tenant_default: Optional[int],
) -> Tuple[int, str, Optional[str]]:
    """The window a hold that names no policy window gets for the first
    group of `chain` (nearest first): (seconds, source, stating group)."""
    group_min, holder = chain_window(chain)
    if group_min is not None:
        return min(group_min, MAX_SECONDS), SOURCE_RESOURCE_GROUP, holder
    if tenant_default is not None and tenant_default > 0:
        return min(tenant_default, MAX_SECONDS), SOURCE_TENANT, None
    return PLATFORM_DEFAULT_SECONDS, SOURCE_PLATFORM, None


__all__ = [
    "MAX_PERCENT",
    "PLATFORM_ESCALATION_PERCENT",
    "PLATFORM_REMINDER_PERCENT",
    "chain_percent",
    "effective_percent",
    "validate_percents",
    "MAX_SECONDS",
    "MIN_SECONDS",
    "PLATFORM_DEFAULT_SECONDS",
    "SOURCES",
    "SOURCE_PLATFORM",
    "SOURCE_POLICY",
    "SOURCE_RESOURCE_GROUP",
    "SOURCE_TENANT",
    "chain_window",
    "effective_window",
    "validate_window",
]
