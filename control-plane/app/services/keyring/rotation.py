# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The rules of a rotation's timing, the core's (`crates/brutor-keyring/src/
rotation.rs`), held equal by the published vectors.
"""

from __future__ import annotations

from app.services.keyring.purpose import Purpose

#: The least time between staging a version and its activation: more than
#: two reload intervals (each at most 120 s) of every component, plus skew.
ACTIVATION_FLOOR_SECS = 300


def retirement_wait_secs() -> int:
    """How long a version stays `decrypt_only` before it may be retired: the
    activation floor and the longest overlap any purpose registers."""
    return max([ACTIVATION_FLOOR_SECS, *(p.min_decrypt_only_secs for p in Purpose)])
