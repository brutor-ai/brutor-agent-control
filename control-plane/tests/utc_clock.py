# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A clock pinned across a local/UTC date boundary, for the rules about a day.

`pin(monkeypatch, *modules, utc=..., local_offset_hours=...)` replaces the
`date` and `datetime` names of each module (and of
`app.services.llm.availability`, whose `_today()` is the gateway's UTC day)
with classes whose `today()` / `now()` read the pinned instant: `now(tz)`
answers in `tz`, `now()` and `today()` answer in the host's local zone, set
`local_offset_hours` from UTC. Instances of the real classes are still
instances of the pinned ones, so `isinstance(value, date)` holds.
"""

from __future__ import annotations

from datetime import date as real_date, datetime as real_datetime, timedelta, timezone

# The UTC day the suite runs on (`availability._today()`), pinned for every
# test by `pin_the_suite_day` (tests/conftest.py). The seed reads that day: a
# catalog row is `deprecated` when its retire date is within the horizon
# (`init_llms.catalog_deprecated`), and a default model already retired is
# seeded switched off (`init_llms.build_model_config`). On the wall clock the
# seeded rows change with the calendar, with no change to the seed: a model
# of the default-enabled list retires on a fixed date, and from that day a
# test built on the list would see it off. The seed recordings were made on
# this day (`tests/seed_recorder.py`); moving it is re-recording.
SUITE_DAY = real_date(2026, 12, 1)

# Tests that read the live day on purpose: they call real providers or a
# running stack (`live_api`, `live_e2e`), or say so (`wall_clock_day`).
LIVE_DAY_MARKERS = ("live_api", "live_e2e", "wall_clock_day")

_live_day = False


def live_day(on: bool) -> None:
    """Whether the test now running reads the live day (its markers)."""
    global _live_day
    _live_day = on


def pin_the_suite_day() -> None:
    """`availability._today()` answers `SUITE_DAY` for the whole run, also in
    a module's or a session's fixtures, except for a test that reads the live
    day (`live_day`) and one that pins the clock itself: one that replaces
    `availability.datetime` (`pin` below) reads the day from that clock, and
    one that replaces `_today` replaces this too."""
    from app.services.llm import availability

    computed = availability._today

    def today() -> real_date:
        if _live_day or availability.datetime is not real_datetime:
            return computed()
        return SUITE_DAY

    today.computed = computed  # type: ignore[attr-defined]
    availability._today = today


def pin(monkeypatch, *modules, utc: real_datetime, local_offset_hours: int):
    from app.services.llm import availability

    utc = utc.replace(tzinfo=timezone.utc)
    local = utc.replace(tzinfo=None) + timedelta(hours=local_offset_hours)

    class _DateMeta(type):
        def __instancecheck__(cls, instance):
            return isinstance(instance, real_date)

    class _DatetimeMeta(type):
        def __instancecheck__(cls, instance):
            return isinstance(instance, real_datetime)

    class PinnedDate(real_date, metaclass=_DateMeta):
        @classmethod
        def today(cls):
            return local.date()

    class PinnedDatetime(real_datetime, metaclass=_DatetimeMeta):
        @classmethod
        def now(cls, tz=None):
            return utc.astimezone(tz) if tz is not None else local

        @classmethod
        def today(cls):
            return local

        @classmethod
        def utcnow(cls):
            return utc.replace(tzinfo=None)

    for module in (availability, *modules):
        if hasattr(module, "date"):
            monkeypatch.setattr(module, "date", PinnedDate)
        if hasattr(module, "datetime"):
            monkeypatch.setattr(module, "datetime", PinnedDatetime)
    return utc.date(), local.date()
