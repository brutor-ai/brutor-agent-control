# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Which AI Systems are high risk

A system is high risk when its EU AI Act risk tier is `high` or
`unacceptable`, or when another framework's classification of it counts the
same: Korea's AI Basic Act classifies a system `high_impact` in the
`classification` field of the profile's `korea` block. `unacceptable` is
stricter than `high` in the law, and a high-impact system carries the same
kind of duties, so nothing treats either more leniently: every decision this
plane takes for a high-risk system (the identity policy's floor, the
lifecycle gate's floor, the assurance report's severities, conformance, the
evidence options' default, the unwitnessed evidence finding, the EU AI Act
catalog's high-risk obligations) it takes for all of them.

This module is the one place it is decided. The decision always reads both
inputs, the EU tier and the system's profile framework blocks, so a caller
cannot leave a classification out; `tests/test_high_risk_tier.py` holds the
whole plane to it.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Mapping, Optional, Tuple

#: EU AI Act risk tiers that carry the high-risk floors and duties.
HIGH_RISK_TIERS: Tuple[str, ...] = ("high", "unacceptable")

#: Other frameworks' classifications that carry them: framework id → (the
#: field of the profile's framework block, the values that count).
HIGH_RISK_CLASSIFICATIONS: Mapping[str, Tuple[str, Tuple[str, ...]]] = MappingProxyType(
    {"korea": ("classification", ("high_impact",))}
)

#: The high-risk floor's condition as the gate vocabulary states it.
HIGH_RISK_FLOOR_CONDITION = " or ".join(
    [f"eu_ai_act_risk_tier in ({', '.join(repr(t) for t in HIGH_RISK_TIERS)})"]
    + [
        f"{framework}.{field} in ({', '.join(repr(v) for v in values)})"
        for framework, (field, values) in HIGH_RISK_CLASSIFICATIONS.items()
    ]
)


def high_risk_classification(tier: Optional[str], frameworks: Optional[Mapping[str, Any]]) -> Optional[str]:
    """What makes a system high risk: its EU AI Act tier (`tier`, the column
    or a framework block's `risk_tier`) when that is a high-risk tier, else
    the first high-risk classification its profile's framework blocks
    (`frameworks`) declare, lower-cased; None when it is not high risk."""
    if tier in HIGH_RISK_TIERS:
        return tier
    blocks = frameworks if isinstance(frameworks, Mapping) else {}
    for framework, (field, values) in HIGH_RISK_CLASSIFICATIONS.items():
        block = blocks.get(framework)
        value = block.get(field) if isinstance(block, Mapping) else None
        if isinstance(value, str) and value.lower() in values:
            return value.lower()
    return None


def is_high_risk_tier(tier: Optional[str], frameworks: Optional[Mapping[str, Any]]) -> bool:
    """Whether a system with EU AI Act tier `tier` and profile framework
    blocks `frameworks` carries the high-risk floors and duties."""
    return high_risk_classification(tier, frameworks) is not None
