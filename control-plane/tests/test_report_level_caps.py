# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Level caps: a report section may cap the evidence-maturity level.

What is worth defending:

  * **A cap only lowers.** The level is the lower of the level the
    dimensions earn and every cap a section returns; a cap at or above the
    earned level changes the level not at all, and no cap, however written,
    raises it. Every pair of earned level and cap is checked.
  * **The ladder says why.** Rungs above the cap are not held and name the
    section, its rule and its reason (`blocked_by`); `next` names the cap's
    reason as the thing to fix; the conclusion says `Level capped at <label>
    by <title>: <reason>`. The level states the level the dimensions earned
    and every cap.
  * **Only a valid section caps.** A cap the schema refuses (a level above
    the scale) is dropped with its section, and a hook that raises caps
    nothing: a broken extension can never raise a level, and never lowers
    one by accident either.
  * **The Community code names no rule.** The report module and the hook
    point name no rule, threshold or term of any extension: the rule is the
    extension's.
"""

from __future__ import annotations

import itertools
import re
from pathlib import Path

import jsonschema
import pytest

from app import standards
from app.database.models.resource_group import ResourceGroup
from app.services import ai_system_assurance as assurance
from app.services.ai_system_assurance import ASSURANCE_LEVELS, LADDER_STEPS, _assurance_level, build_report
from tests.test_identity_policy_routes import _group, harness_on
from tests.test_report_extension_sections import a_hook, a_section, registered

SCHEMA = standards.load_schema(standards.REPORT_SPEC)
APP = Path(assurance.__file__).resolve().parents[1]

DIMENSION_KEYS = [LADDER_STEPS[i]["dimension"] for i in range(5)]


def dimensions_for(level: int):
    """Dimensions that earn exactly `level` (-1 to 4)."""
    out = {}
    for i, key in enumerate(DIMENSION_KEYS):
        out[key] = {"status": "ok" if i <= level else "missing", "detail": f"{key} detail"}
    return out


def cap(max_level, *, section="zeta_metrics", title="Zeta metrics", rule="zeta_rule/1", reason="One gap."):
    return {"section": section, "title": title, "rule": rule, "max_level": max_level, "reason": reason}


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    yield from harness_on(request.param, "pde_p13rep_caps")


# ---------------------------------------------------------------------------
# The level
# ---------------------------------------------------------------------------


class TestACapOnlyLowers:
    @pytest.mark.parametrize("earned, max_level", list(itertools.product(range(-1, 5), range(-1, 4))))
    def test_every_pair(self, earned, max_level):
        level = _assurance_level(dimensions_for(earned), [cap(max_level)])
        assert level["level"] == min(earned, max_level)
        assert level["level"] <= earned
        assert level["uncapped_level"] == earned
        held = [r["held"] for r in level["rungs"]]
        assert held == [i <= level["level"] for i in range(5)]
        for rung in level["rungs"]:
            if rung["level"] > max_level:
                assert rung["blocked_by"] == {"section": "zeta_metrics", "rule": "zeta_rule/1", "reason": "One gap."}
            else:
                assert "blocked_by" not in rung

    @pytest.mark.parametrize("earned", range(-1, 5))
    def test_a_cap_above_the_level_raises_nothing(self, earned):
        for max_level in (earned, earned + 1, 3, 4, 10):
            if max_level < earned:
                continue
            level = _assurance_level(dimensions_for(earned), [cap(max_level)])
            assert level["level"] == earned
            assert "capped_by" not in level

    @pytest.mark.parametrize("earned", range(-1, 5))
    def test_no_cap_is_the_level_as_before(self, earned):
        level = _assurance_level(dimensions_for(earned))
        assert level == _assurance_level(dimensions_for(earned), [])
        assert set(level) == {"level", "scale", "label", "means", "next", "ladder", "rungs"}
        assert level["level"] == earned

    def test_two_caps_take_the_lower(self):
        level = _assurance_level(dimensions_for(3), [
            cap(2, section="beta_metrics", title="Beta", rule="beta/1", reason="Beta gap."),
            cap(1, section="zeta_metrics"),
        ])
        assert level["level"] == 1
        assert level["capped_by"] == {"section": "zeta_metrics", "title": "Zeta metrics", "rule": "zeta_rule/1",
                                      "max_level": 1, "reason": "One gap."}
        assert [c["section"] for c in level["caps"]] == ["beta_metrics", "zeta_metrics"]
        assert [c["applied"] for c in level["caps"]] == [True, True]
        # Each rung names the lowest cap above which it lies.
        assert level["rungs"][2]["blocked_by"]["section"] == "zeta_metrics"
        assert level["rungs"][3]["blocked_by"]["section"] == "zeta_metrics"

    def test_equal_caps_name_the_first_by_key(self):
        level = _assurance_level(dimensions_for(3), [
            cap(1, section="alpha_metrics", title="Alpha", rule="alpha/1", reason="Alpha gap."),
            cap(1, section="zeta_metrics"),
        ])
        assert level["capped_by"]["section"] == "alpha_metrics"


class TestTheLadderSaysWhy:
    def test_a_level_three_capped_at_one(self):
        level = _assurance_level(dimensions_for(3), [cap(1)])
        assert level["level"] == 1
        assert level["label"] == ASSURANCE_LEVELS[1]["label"] == "Baseline established"
        assert level["means"] == ASSURANCE_LEVELS[1]["means"]
        assert level["uncapped_level"] == 3
        assert level["capped_by"] == {"section": "zeta_metrics", "title": "Zeta metrics", "rule": "zeta_rule/1",
                                      "max_level": 1, "reason": "One gap."}
        assert level["caps"] == [{**cap(1), "applied": True}]
        assert [(r["level"], r["held"]) for r in level["rungs"]] == [
            (0, True), (1, True), (2, False), (3, False), (4, False),
        ]
        # The rungs keep their dimension's own status: the cap, not the
        # dimension, is what blocks them.
        assert level["rungs"][2]["status"] == "ok"
        nxt = level["next"]
        assert nxt["level"] == 2 and nxt["label"] == "Controlled"
        assert nxt["requires"] == LADDER_STEPS[2]["requires"]
        assert nxt["blocker"] == "One gap."
        assert nxt["status"] == "capped"
        assert nxt["action"] == "Resolve what Zeta metrics reports: the level stays capped until it does."
        assert nxt["blocked_by"] == {"section": "zeta_metrics", "rule": "zeta_rule/1", "reason": "One gap."}

    def test_a_cap_at_the_earned_level_still_blocks_the_next_rung(self):
        level = _assurance_level(dimensions_for(1), [cap(1)])
        assert level["level"] == 1 and "capped_by" not in level
        assert level["caps"] == [{**cap(1), "applied": False}]
        assert level["next"]["blocker"] == "One gap." and level["next"]["status"] == "capped"

    def test_a_cap_above_the_next_rung_leaves_next_alone(self):
        plain = _assurance_level(dimensions_for(1))
        level = _assurance_level(dimensions_for(1), [cap(3)])
        assert level["next"] == plain["next"]
        assert level["caps"] == [{**cap(3), "applied": False}]

    def test_a_cap_to_not_observable(self):
        level = _assurance_level(dimensions_for(2), [cap(-1)])
        assert level["level"] == -1 and level["label"] == "Not observable"
        assert all(not r["held"] for r in level["rungs"])
        assert level["next"]["level"] == 0 and level["next"]["blocker"] == "One gap."


# ---------------------------------------------------------------------------
# In the report
# ---------------------------------------------------------------------------


def _report(h, sid):
    s = h.Factory()
    try:
        return build_report(s, s.get(ResourceGroup, sid), period_hours=72)
    finally:
        s.close()


@pytest.fixture()
def level_three(monkeypatch):
    """The dimensions of a system that earned level 3 (Evidence-backed)."""
    monkeypatch.setattr(assurance, "_assurance_dimensions", lambda **kw: dimensions_for(3))


class TestInTheReport:
    def test_a_section_cap_lowers_a_level_three_report_to_one(self, h, level_three):
        sid = _group(h, "sys-cap", ai_system=True, stage="active")
        plain = _report(h, sid)
        assert plain["assurance_summary"]["level"]["level"] == 3
        capped_section = a_section(level_cap={"max_level": 1, "rule": "zeta_rule/1", "reason": "One gap."})
        with registered(a_hook("one", lambda: capped_section)):
            document = _report(h, sid)
        summary = document["assurance_summary"]
        assert summary["level"]["level"] == 1
        assert summary["level"]["next"]["blocker"] == "One gap."
        assert summary["conclusion"] == (
            plain["assurance_summary"]["conclusion"]
            + " Level capped at Baseline established by Zeta metrics: One gap."
        )
        # The other members of the summary say what they said.
        for key in ("status", "what_we_know", "what_prevents_full_assurance", "recommended_action",
                    "why_it_matters", "dimensions"):
            assert summary[key] == plain["assurance_summary"][key]
        assert document["extension_sections"] == [capped_section]
        jsonschema.validate(document, SCHEMA)

    def test_a_reason_without_a_full_stop_gets_one(self, h, level_three):
        sid = _group(h, "sys-stop", ai_system=True, stage="active")
        with registered(a_hook("one", lambda: a_section(
                level_cap={"max_level": 2, "rule": "zeta_rule/1", "reason": "3 runs never checked (limit 0)"}))):
            document = _report(h, sid)
        assert document["assurance_summary"]["conclusion"].endswith(
            " Level capped at Controlled by Zeta metrics: 3 runs never checked (limit 0).")

    def test_a_cap_above_the_scale_changes_nothing(self, h, level_three):
        sid = _group(h, "sys-four", ai_system=True, stage="active")
        plain = _report(h, sid)
        with registered(a_hook("one", lambda: a_section(
                level_cap={"max_level": 4, "rule": "zeta_rule/1", "reason": "r"}))):
            document = _report(h, sid)
        assert document["assurance_summary"]["level"] == plain["assurance_summary"]["level"]
        assert document["assurance_summary"]["conclusion"] == plain["assurance_summary"]["conclusion"]
        assert document["extension_sections"][0]["summary"] == "This section could not be produced: invalid section"

    def test_two_sections_take_the_lower(self, h, level_three):
        sid = _group(h, "sys-twocaps", ai_system=True, stage="active")
        with registered(
            a_hook("z", lambda: a_section(level_cap={"max_level": 2, "rule": "zeta_rule/1", "reason": "Zeta gap."})),
            a_hook("a", lambda: a_section(key="alpha_metrics", title="Alpha", feature="alpha_feature",
                                         level_cap={"max_level": 1, "rule": "alpha/1", "reason": "Alpha gap."}),
                   key="alpha_metrics", title="Alpha", feature="alpha_feature"),
        ):
            document = _report(h, sid)
        level = document["assurance_summary"]["level"]
        assert level["level"] == 1 and level["capped_by"]["section"] == "alpha_metrics"
        assert document["assurance_summary"]["conclusion"].endswith(" Level capped at Baseline established by Alpha: Alpha gap.")
        jsonschema.validate(document, SCHEMA)

    def test_a_hook_that_raises_caps_nothing(self, h, level_three):
        sid = _group(h, "sys-boom", ai_system=True, stage="active")
        plain = _report(h, sid)
        with registered(a_hook("boom", raises=RuntimeError("x"))):
            document = _report(h, sid)
        assert document["assurance_summary"]["level"] == plain["assurance_summary"]["level"]


# ---------------------------------------------------------------------------
# The Community code names no rule
# ---------------------------------------------------------------------------

# Terms of the one extension that caps today: its rule, its thresholds and
# its feature. None belongs in the Community report code.
EXTENSION_TERMS = re.compile(
    r"runtime[_ ]coverage|runtime[_ ]hooks?|coverage/1|unaccounted|unchecked_max|open_critical_max|cap_level|hooked",
    re.IGNORECASE,
)


@pytest.mark.parametrize("path", [
    "services/ai_system_assurance.py",
    "composition/hooks.py",
    "standards/__init__.py",
    "standards/ai_system_assurance_report.schema.json",
])
def test_the_community_report_code_names_no_extension_rule(path):
    found = EXTENSION_TERMS.findall((APP / path).read_text())
    assert found == [], f"{path} names {sorted(set(found))}"
