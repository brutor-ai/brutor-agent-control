# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The one clock of the partner integrations: every limit, window, expiry
and token time is read from `now()`, so one replacement moves all of them."""

from __future__ import annotations

from datetime import datetime, timezone


def now() -> datetime:
    """The current time, in UTC."""
    return datetime.now(timezone.utc)


def aware(value: datetime) -> datetime:
    """`value` as a UTC-aware time (SQLite gives naive ones back)."""
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
