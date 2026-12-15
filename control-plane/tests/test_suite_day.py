# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The suite reads its own UTC day, not the calendar's (tests/utc_clock.py).

The seed reads the day (`availability._today()`): a default model whose
retire date has come is seeded switched off. `tts-1` is in the default-enabled
list and has a retire date in its catalog entry, so on the wall clock every
test built on the seeded defaults would change on that day. Every test reads `SUITE_DAY` instead,
also in a module's fixtures; a test that reads the live day says so.
"""

from __future__ import annotations

from datetime import date, datetime, timezone

import pytest

from app.database.init_llms import get_default_llm_configurations
from app.services.llm import availability
from tests import utc_clock


def _tts1():
    return next(c for c in get_default_llm_configurations() if c["model_name"] == "tts-1" and c.get("provider") == "openai")


@pytest.fixture(scope="module")
def defaults_built_in_a_module_fixture():
    return {c["model_name"]: c["enabled"] for c in get_default_llm_configurations() if c.get("provider") == "openai"}


def test_the_product_reads_the_suite_day():
    assert availability._today() == utc_clock.SUITE_DAY


def test_a_module_fixture_seeds_on_the_suite_day(defaults_built_in_a_module_fixture):
    assert defaults_built_in_a_module_fixture["tts-1"] is True


def test_the_default_list_depends_on_the_day_and_the_suite_day_holds_it(monkeypatch):
    assert _tts1()["retire_date"] == date(2027, 1, 6)
    assert _tts1()["enabled"] is True
    # The calendar on tts-1's retire date: the seed switches it off.
    utc_clock.pin(monkeypatch, utc=datetime(2027, 1, 6, 12, 0), local_offset_hours=0)
    assert _tts1()["enabled"] is False


@pytest.mark.wall_clock_day
def test_a_test_marked_wall_clock_day_reads_the_calendar():
    assert availability._today() == datetime.now(timezone.utc).date()


def test_a_test_that_replaces_the_day_itself_wins(monkeypatch):
    monkeypatch.setattr(availability, "_today", lambda: date(2030, 1, 1))
    assert availability._today() == date(2030, 1, 1)
