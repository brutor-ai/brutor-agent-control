# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The sections an extension adds to the AI System Assurance Report (spec 1.13).

What is worth defending:

  * **A section is declared, not guessed.** The hook at
    `assurance_report.sections` is a `ReportSection` with its key, title and
    feature; anything else, a malformed declaration, a key taken twice or
    more sections than a report holds, is refused when the extension is
    composed (at start), never while a report is built.
  * **The member is generic.** `extension_sections` carries key, title,
    feature, summary, facts, not_covered, body, body_schema and level_cap;
    the vendored schema refuses any other member, and the Community code
    validates every returned section by the same rules before it enters
    the report.
  * **A broken extension never breaks the report and never hides.** A
    section that is invalid, or a hook that raises, becomes a section that
    says it could not be produced, with a `not_covered` line; it never
    carries a level cap.
  * **Gaps an extension measures are stated where the reader looks first:**
    each section's `not_covered` lines are appended to the report's own,
    after the Community lines, in key order.
  * **With no section the report is what it was** apart from the version:
    no `extension_sections` member, the same members, the same values.
"""

from __future__ import annotations

import json
import math
from contextlib import contextmanager
from datetime import datetime, timezone

import jsonschema
import pytest

from app import standards
from app.composition import hooks
from app.composition.extensions import EXTENSION_INTERFACE_VERSION, Extension, compose
from app.composition.features import DISCOVERY
from app.composition.hooks import ASSURANCE_REPORT_SECTIONS, HookSpec, ReportSection
from app.database.models.resource_group import ResourceGroup
from app.services import ai_system_assurance as assurance
from app.services.ai_system_assurance import build_report, section_problem
from tests.community_process import fresh_registries
from tests.test_identity_policy_routes import _group, harness_on

SCHEMA = standards.load_schema(standards.REPORT_SPEC)
ITEM_SCHEMA = SCHEMA["properties"]["extension_sections"]["items"]

# The members of a Community report before extension sections existed
# (spec 1.12), as `build_report` writes them.
COMMUNITY_MEMBERS = {
    "spec", "spec_version", "schema_version", "generated_at", "period_hours", "verdict",
    "assurance_summary", "contract_compliance", "exceptions", "changes", "identity",
    "identity_assurance", "health", "signal_basis", "service", "dependency_health", "composition",
    "human_review", "obligation_evidence", "bounded", "baselines", "non_drifting", "doing_its_job",
    "alive", "conformance", "evidence", "recommended_controls", "judgement_exclusions", "coverage",
    "not_covered", "tool_spend", "delegate_outcome_basis",
}


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    yield from harness_on(request.param, "pde_p13rep_sections")


@pytest.fixture(autouse=True)
def _nothing_registers_but_the_test():
    """In an Enterprise run the process holds the Enterprise extension's own
    hooks (and its sections); these tests are about the hook point, so each
    runs in a Community process, as a Community run has it."""
    with fresh_registries():
        yield


@contextmanager
def registered(*specs: HookSpec):
    """Compose an extension with `specs` for the length of one test, in a
    process that holds no other extension, and put the process-wide registry
    back afterwards."""
    with fresh_registries():
        saved = dict(hooks.HOOKS._specs)
        try:
            compose([Extension(name="test-report-sections", interface_version=EXTENSION_INTERFACE_VERSION,
                               hooks=list(specs))])
            yield
        finally:
            hooks.HOOKS._specs = saved


def a_section(key="zeta_metrics", title="Zeta metrics", feature="zeta_feature", **members):
    """A valid section as an extension returns it."""
    section = {
        "key": key,
        "title": title,
        "feature": feature,
        "summary": "12 things measured; 1 gap.",
        "facts": [{"label": "Things measured", "value": 12}, {"label": "Share", "value": 0.5, "unit": "%"}],
        "not_covered": [f"{title}: one thing was not measured"],
        "body": {"available": True, "measured": 12},
        "body_schema": "https://example.com/schemas/zeta/1.json",
    }
    section.update(members)
    return section


def a_hook(name, returned=None, *, key="zeta_metrics", title="Zeta metrics", feature="zeta_feature",
           raises=None, asked=None, hook_feature=None):
    def build(**kwargs):
        if asked is not None:
            asked.append(kwargs)
        if raises is not None:
            raise raises
        return returned() if callable(returned) else returned

    return HookSpec(name, ASSURANCE_REPORT_SECTIONS,
                    ReportSection(key=key, title=title, feature=feature, build=build), feature=hook_feature)


def report(h, sid):
    s = h.Factory()
    try:
        return build_report(s, s.get(ResourceGroup, sid), period_hours=72)
    finally:
        s.close()


def without_clock(document):
    """The report without the members that differ between two builds of
    the same facts: the time it was generated."""
    out = json.loads(json.dumps(document, default=str))
    out.pop("generated_at", None)
    return out


# ---------------------------------------------------------------------------
# The declaration, checked when the extension is composed
# ---------------------------------------------------------------------------


class TestTheDeclaration:
    def test_a_plain_function_is_refused(self):
        spec = HookSpec("plain", ASSURANCE_REPORT_SECTIONS, lambda **kw: None)
        with pytest.raises(ValueError, match="ReportSection"):
            with registered(spec):
                pass

    @pytest.mark.parametrize("key", ["", "a", "Zeta", "zeta-metrics", "zeta1", "_zeta", "z" * 65, " zeta"])
    def test_a_key_of_another_shape_is_refused(self, key):
        with pytest.raises(ValueError, match="key"):
            with registered(a_hook("bad", key=key)):
                pass

    @pytest.mark.parametrize("feature", ["", "Feature", "f", "feature-x", None])
    def test_a_feature_of_another_shape_is_refused(self, feature):
        with pytest.raises(ValueError, match="feature"):
            with registered(a_hook("bad", feature=feature)):
                pass

    @pytest.mark.parametrize("title", ["", "   ", " padded", "x" * 121, None])
    def test_a_title_of_another_shape_is_refused(self, title):
        with pytest.raises(ValueError, match="title"):
            with registered(a_hook("bad", title=title)):
                pass

    def test_the_section_feature_is_the_hook_feature_when_the_hook_has_one(self):
        with pytest.raises(ValueError, match="feature"):
            with registered(a_hook("bad", feature="zeta_feature", hook_feature=DISCOVERY)):
                pass
        with registered(a_hook("good", feature=DISCOVERY, hook_feature=DISCOVERY)):
            pass

    def test_two_sections_may_not_share_a_key(self):
        with pytest.raises(ValueError, match="twice"):
            with registered(a_hook("one"), a_hook("two")):
                pass

    def test_a_report_holds_at_most_sixteen_sections(self):
        keys = [f"section_{chr(ord('a') + i)}" for i in range(17)]
        with registered(*(a_hook(f"h{i}", key=k) for i, k in enumerate(keys[:16]))):
            pass
        with pytest.raises(ValueError, match="16"):
            with registered(*(a_hook(f"h{i}", key=k) for i, k in enumerate(keys))):
                pass

    def test_a_refused_declaration_registers_nothing(self):
        before = hooks.HOOKS.specs()
        with pytest.raises(ValueError):
            with registered(a_hook("good", key="good_one"), a_hook("bad", key="Bad")):
                pass
        assert hooks.HOOKS.specs() == before


class TestTheHookPoint:
    ARGS = dict(db=object(), tenant_id="default", system=object(),
                period={"start": datetime(2026, 11, 1, tzinfo=timezone.utc),
                        "end": datetime(2026, 11, 2, tzinfo=timezone.utc), "hours": 24})

    def test_with_nothing_registered_there_is_no_section(self):
        assert hooks.assurance_report_sections(**self.ARGS) == []

    def test_every_hook_is_asked_with_the_report_it_is_for(self):
        asked = []
        with registered(a_hook("silent", None, key="silent_one", asked=asked),
                        a_hook("one", a_section(), asked=asked)):
            found = hooks.assurance_report_sections(**self.ARGS)
        assert asked == [self.ARGS, self.ARGS]
        (outcome,) = found
        assert outcome.section.key == "zeta_metrics" and outcome.returned == a_section()
        assert outcome.error is None

    def test_a_hook_that_raises_is_an_outcome_not_an_error(self):
        with registered(a_hook("boom", raises=RuntimeError("database gone"))):
            (outcome,) = hooks.assurance_report_sections(**self.ARGS)
        assert isinstance(outcome.error, RuntimeError) and outcome.returned is None


# ---------------------------------------------------------------------------
# The schema and the Community validator agree
# ---------------------------------------------------------------------------


def _invalid_sections():
    """Sections that must not enter a report, each with why."""
    return [
        ("an unknown member", a_section(extra=1)),
        ("no summary", {k: v for k, v in a_section().items() if k != "summary"}),
        ("no body", {k: v for k, v in a_section().items() if k != "body"}),
        ("no title", {k: v for k, v in a_section().items() if k != "title"}),
        ("a key of another shape", a_section(key="Zeta")),
        ("a feature of another shape", a_section(feature="zeta-feature")),
        ("a title too long", a_section(title="t" * 121)),
        ("a summary too long", a_section(summary="s" * 501)),
        ("a body that is not an object", a_section(body=[1, 2])),
        ("a body_schema that is not a string", a_section(body_schema=7)),
        ("too many facts", a_section(facts=[{"label": "x", "value": i} for i in range(25)])),
        ("a fact without a value", a_section(facts=[{"label": "x"}])),
        ("a fact with an unknown member", a_section(facts=[{"label": "x", "value": 1, "note": "n"}])),
        ("a fact label that is not a string", a_section(facts=[{"label": 3, "value": 1}])),
        ("a not_covered line that is not a string", a_section(not_covered=[3])),
        ("a level cap above the scale", a_section(level_cap={"max_level": 4, "rule": "zeta/1", "reason": "r"})),
        ("a level cap below the scale", a_section(level_cap={"max_level": -2, "rule": "zeta/1", "reason": "r"})),
        ("a level cap that is not an integer", a_section(level_cap={"max_level": 1.5, "rule": "zeta/1", "reason": "r"})),
        ("a level cap that is a boolean", a_section(level_cap={"max_level": True, "rule": "zeta/1", "reason": "r"})),
        ("a level cap rule of another shape", a_section(level_cap={"max_level": 1, "rule": "zeta", "reason": "r"})),
        ("a level cap with an unknown member", a_section(level_cap={"max_level": 1, "rule": "zeta/1", "reason": "r", "x": 1})),
        ("a level cap without a reason", a_section(level_cap={"max_level": 1, "rule": "zeta/1"})),
        ("a level cap reason too long", a_section(level_cap={"max_level": 1, "rule": "zeta/1", "reason": "r" * 301})),
    ]


def _valid_sections():
    return [
        ("the full section", a_section()),
        ("the required members only", {k: a_section()[k] for k in ("key", "title", "feature", "summary", "body")}),
        ("with a level cap", a_section(level_cap={"max_level": 1, "rule": "zeta_rule/1", "reason": "One gap."})),
        ("a cap to not observable", a_section(level_cap={"max_level": -1, "rule": "zeta/12", "reason": "r"})),
        ("a fact of any value", a_section(facts=[{"label": "x", "value": None}, {"label": "y", "value": {"a": [1]}}])),
    ]


class TestTheSchema:
    def test_the_member_is_in_the_vendored_schema(self):
        member = SCHEMA["properties"]["extension_sections"]
        assert member["type"] == "array" and member["maxItems"] == 16
        assert ITEM_SCHEMA["additionalProperties"] is False
        assert set(ITEM_SCHEMA["required"]) == {"key", "title", "feature", "summary", "body"}
        assert set(ITEM_SCHEMA["properties"]) == {
            "key", "title", "feature", "summary", "facts", "not_covered", "body", "body_schema", "level_cap",
        }
        assert "extension_sections" not in SCHEMA["required"]

    @pytest.mark.parametrize("why, section", _invalid_sections(), ids=[w for w, _ in _invalid_sections()])
    def test_the_schema_and_the_validator_refuse_it(self, why, section):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(section, ITEM_SCHEMA)
        assert section_problem(section, key="zeta_metrics", feature="zeta_feature") is not None

    @pytest.mark.parametrize("why, section", _valid_sections(), ids=[w for w, _ in _valid_sections()])
    def test_the_schema_and_the_validator_accept_it(self, why, section):
        jsonschema.validate(section, ITEM_SCHEMA)
        assert section_problem(section, key="zeta_metrics", feature="zeta_feature") is None

    @pytest.mark.parametrize("section", [
        a_section(body={"when": datetime(2026, 1, 1)}),
        a_section(body={"x": math.nan}),
        a_section(facts=[{"label": "x", "value": math.inf}]),
        a_section(body={1: "integer key"}),
        "not a section",
        None,
    ])
    def test_a_section_that_is_not_json_is_refused(self, section):
        assert section_problem(section, key="zeta_metrics", feature="zeta_feature") is not None

    def test_a_section_is_the_one_its_hook_declared(self):
        assert section_problem(a_section(key="other_key"), key="zeta_metrics", feature="zeta_feature")
        assert section_problem(a_section(feature="other_feature"), key="zeta_metrics", feature="zeta_feature")

    def test_an_unknown_member_in_a_report_section_fails_the_report_schema(self):
        document = {"extension_sections": [a_section(extra=1)]}
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(document["extension_sections"], SCHEMA["properties"]["extension_sections"])

    def test_seventeen_sections_fail_the_report_schema(self):
        sections = [a_section(key=f"section_{chr(ord('a') + i)}") for i in range(17)]
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(sections, SCHEMA["properties"]["extension_sections"])


# ---------------------------------------------------------------------------
# The report
# ---------------------------------------------------------------------------


class TestACommunityReport:
    def test_the_spec_version(self):
        assert standards.REPORT_SPEC_VERSION == "1.17"
        assert "1.13 extension_sections" in open(standards.__file__).read()

    def test_with_no_section_the_report_is_what_it_was(self, h):
        sid = _group(h, "sys-none", ai_system=True, stage="active")
        plain = report(h, sid)
        assert set(plain) == COMMUNITY_MEMBERS
        assert "extension_sections" not in plain
        assert plain["spec_version"] == "1.17"
        jsonschema.validate(plain, SCHEMA)
        level = plain["assurance_summary"]["level"]
        assert set(level) == {"level", "scale", "label", "means", "next", "ladder", "rungs"}
        assert all("blocked_by" not in r for r in level["rungs"])
        # A hook that has nothing to say for this system leaves no trace.
        with registered(a_hook("silent", None)):
            silent = report(h, sid)
        assert without_clock(silent) == without_clock(plain)

    def test_the_period_the_hook_is_asked_for(self, h):
        sid = _group(h, "sys-period", ai_system=True, stage="active")
        asked = []
        with registered(a_hook("one", None, asked=asked)):
            report(h, sid)
        (kwargs,) = asked
        assert kwargs["tenant_id"] == "t1" and kwargs["system"].id == sid
        period = kwargs["period"]
        assert period["hours"] == 72
        assert (period["end"] - period["start"]).total_seconds() == 72 * 3600
        assert period["start"].tzinfo is not None


class TestSectionsInTheReport:
    def test_a_section_is_reported_and_validates(self, h):
        sid = _group(h, "sys-one", ai_system=True, stage="active")
        plain = report(h, sid)
        with registered(a_hook("one", a_section)):
            document = report(h, sid)
        assert document["extension_sections"] == [a_section()]
        jsonschema.validate(document, SCHEMA)
        # The rest of the report is unchanged, but for the appended line.
        assert document["not_covered"] == plain["not_covered"] + ["Zeta metrics: one thing was not measured"]
        rest = {k: v for k, v in without_clock(document).items() if k not in ("extension_sections", "not_covered")}
        assert rest == {k: v for k, v in without_clock(plain).items() if k != "not_covered"}

    def test_sections_are_sorted_by_key_and_their_lines_follow_the_community_lines(self, h):
        sid = _group(h, "sys-two", ai_system=True, stage="active")
        plain = report(h, sid)
        with registered(
            a_hook("z", lambda: a_section(), key="zeta_metrics"),
            a_hook("a", lambda: a_section(key="alpha_metrics", title="Alpha", feature="alpha_feature",
                                         not_covered=["Alpha: first", "Alpha: second"]),
                   key="alpha_metrics", title="Alpha", feature="alpha_feature"),
        ):
            document = report(h, sid)
        assert [s["key"] for s in document["extension_sections"]] == ["alpha_metrics", "zeta_metrics"]
        assert document["not_covered"] == plain["not_covered"] + [
            "Alpha: first", "Alpha: second", "Zeta metrics: one thing was not measured",
        ]
        jsonschema.validate(document, SCHEMA)

    def test_a_section_is_a_copy_the_extension_cannot_change_afterwards(self, h):
        sid = _group(h, "sys-copy", ai_system=True, stage="active")
        held = a_section()
        with registered(a_hook("one", lambda: held)):
            document = report(h, sid)
        held["body"]["measured"] = 999
        assert document["extension_sections"][0]["body"]["measured"] == 12

    @pytest.mark.parametrize("why, section", _invalid_sections()[:6] + [
        ("another key than declared", a_section(key="other_key")),
        ("a body that is not JSON", a_section(body={"x": math.nan})),
        ("not a dict", ["zeta"]),
    ])
    def test_an_invalid_section_says_it_could_not_be_produced(self, h, why, section):
        sid = _group(h, "sys-bad-" + why.replace(" ", "-")[:40], ai_system=True, stage="active")
        plain = report(h, sid)
        with registered(a_hook("bad", lambda: section)):
            document = report(h, sid)
        (item,) = document["extension_sections"]
        assert item == {
            "key": "zeta_metrics",
            "title": "Zeta metrics",
            "feature": "zeta_feature",
            "summary": "This section could not be produced: invalid section",
            "body": {"available": False},
        }
        assert document["not_covered"] == plain["not_covered"] + [
            "Zeta metrics: this section could not be produced (invalid section), so what it measures "
            "is not evidenced in this report",
        ]
        assert document["assurance_summary"]["level"] == plain["assurance_summary"]["level"]
        jsonschema.validate(document, SCHEMA)

    def test_a_hook_that_raises_says_it_could_not_be_produced(self, h, caplog):
        sid = _group(h, "sys-raise", ai_system=True, stage="active")
        plain = report(h, sid)
        with registered(a_hook("boom", raises=KeyError("secret-value-never-logged"))):
            document = report(h, sid)
        (item,) = document["extension_sections"]
        assert item["summary"] == "This section could not be produced: KeyError"
        assert item["body"] == {"available": False}
        assert document["not_covered"][-1] == (
            "Zeta metrics: this section could not be produced (KeyError), so what it measures "
            "is not evidenced in this report"
        )
        assert document["assurance_summary"]["level"] == plain["assurance_summary"]["level"]
        jsonschema.validate(document, SCHEMA)

    def test_a_broken_section_beside_a_good_one(self, h):
        sid = _group(h, "sys-mixed", ai_system=True, stage="active")
        with registered(
            a_hook("good", a_section),
            a_hook("boom", raises=RuntimeError("x"), key="broken_metrics", title="Broken", feature="broken_feature"),
        ):
            document = report(h, sid)
        assert [s["key"] for s in document["extension_sections"]] == ["broken_metrics", "zeta_metrics"]
        assert document["extension_sections"][1] == a_section()

    def test_the_section_is_inside_the_seal(self, h, monkeypatch):
        sid = _group(h, "sys-seal", ai_system=True, stage="active")
        signed = []
        monkeypatch.setattr(assurance, "sign_manifest", lambda m: signed.append(m) or {**m, "signed": False})
        s = h.Factory()
        try:
            with registered(a_hook("one", a_section)):
                row = assurance.capture(s, s.get(ResourceGroup, sid), period_hours=72)
            stored = row.report_json
        finally:
            s.rollback()
            s.close()
        assert stored["extension_sections"] == [a_section()]
        import hashlib

        from app.database.models.ai_system_contract import canonical_json

        (manifest,) = signed
        assert manifest["report_sha256"] == hashlib.sha256(canonical_json(stored).encode()).hexdigest()
        assert manifest["spec_version"] == "1.17"
