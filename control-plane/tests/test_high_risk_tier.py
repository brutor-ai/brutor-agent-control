# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Which AI Systems are high risk, everywhere in the control plane.

`unacceptable` is stricter than `high` in the law, and Korea's AI Basic Act
classification `high_impact` counts the same, so nothing
may treat either more leniently: every decision that applies to a high-risk
system applies to an unacceptable-risk one and to a Korean high-impact one.
That holds for identity and the lifecycle gate, and equally for the
assurance report's severities and its impact-assessment gap, conformance
severities, the unwitnessed-evidence finding, the evidence options'
high-risk default, the agent rules, and the EU AI Act catalog's high-risk
obligations and retention floor.

The decision is one helper, `app.constants.risk_tier.is_high_risk_tier`
(and `high_risk_classification`, which names what made a system high risk).
It reads the EU tier and the system's profile framework blocks, where
Korea's classification lives. The guard at the end holds the whole plane,
Enterprise included, to it: no module compares a risk tier or the Korean
classification with a value, keeps a set of tier names that leaves
`unacceptable` out (or one that names `high_impact` alone), writes a tier
comparison into a query string, or calls the helper without the framework
blocks.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from types import SimpleNamespace
from typing import List

import pytest

from app.constants.risk_tier import (
    HIGH_RISK_CLASSIFICATIONS,
    HIGH_RISK_TIERS,
    high_risk_classification,
    is_high_risk_tier,
)
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services import ai_system_lifecycle_gate as gate
from tests.source_trees import APP, python_sources

TIERS_BELOW = ("minimal", "limited", None)
HELPER = "app.constants.risk_tier"
#: A system Korea's AI Basic Act classifies high-impact (its profile block).
KOREA_HIGH = {"korea": {"classification": "high_impact"}}
KOREA_NOT_HIGH = {"korea": {"classification": "not_high_impact"}}


def _system(tier, stage="proposed"):
    return ResourceGroup(
        id="g1", tenant_id="t1", name="s", group_type=GroupType.AI_SYSTEM,
        lifecycle_stage=stage, eu_ai_act_risk_tier=tier,
    )


class TestTheTiers:
    def test_high_and_unacceptable_are_the_high_risk_tiers(self):
        assert HIGH_RISK_TIERS == ("high", "unacceptable")

    @pytest.mark.parametrize("tier", HIGH_RISK_TIERS)
    def test_a_high_risk_tier_is_high_risk(self, tier):
        assert is_high_risk_tier(tier, None)
        assert high_risk_classification(tier, KOREA_NOT_HIGH) == tier

    @pytest.mark.parametrize("tier", TIERS_BELOW)
    def test_a_lower_tier_is_not(self, tier):
        assert not is_high_risk_tier(tier, None)
        assert not is_high_risk_tier(tier, KOREA_NOT_HIGH)

    def test_koreas_high_impact_is_the_one_high_risk_classification(self):
        assert dict(HIGH_RISK_CLASSIFICATIONS) == {"korea": ("classification", ("high_impact",))}

    @pytest.mark.parametrize("tier", TIERS_BELOW)
    @pytest.mark.parametrize("value", ["high_impact", "HIGH_IMPACT"])
    def test_a_korean_high_impact_system_is_high_risk_whatever_its_eu_tier(self, tier, value):
        frameworks = {"eu-ai-act": {"risk_tier": tier}, "korea": {"classification": value}}
        assert is_high_risk_tier(tier, frameworks)
        assert high_risk_classification(tier, frameworks) == "high_impact"

    @pytest.mark.parametrize(
        "frameworks",
        [None, {}, KOREA_NOT_HIGH, {"korea": None}, {"korea": "high_impact"}, {"korea": {"classification": None}},
         {"korea": {"risk_tier": "high_impact"}}, {"colorado-sb-24-205": {"classification": "high_impact"}}],
    )
    def test_nothing_else_reads_as_high_impact(self, frameworks):
        assert not is_high_risk_tier(None, frameworks)

    def test_the_korean_catalog_reads_the_same_field_and_value(self):
        from app.services.compliance.catalogs.korea import FRAMEWORK

        field, values = HIGH_RISK_CLASSIFICATIONS[FRAMEWORK.id]
        assert field == FRAMEWORK.classification_field
        assert set(values) <= FRAMEWORK.classifications
        high_impact = [o for o in FRAMEWORK.obligations if o.risk_tiers is not None]
        assert high_impact and all(o.risk_tiers == frozenset(values) for o in high_impact)


class TestTheGateFloor:
    @pytest.mark.parametrize("tier", HIGH_RISK_TIERS)
    @pytest.mark.parametrize(
        "from_stage,to_stage",
        [("proposed", "approved"), ("approved", "active"), ("active", "deprecated"), ("deprecated", "retired")],
    )
    def test_human_approval_is_re_added_on_every_transition(self, tier, from_stage, to_stage):
        keys = gate.required_keys(
            _system(tier, from_stage), to_stage, frameworks=None, tenant_policy={f"{from_stage}->{to_stage}": []},
        )
        assert gate.REQ_HUMAN_APPROVAL in keys

    @pytest.mark.parametrize(
        "from_stage,to_stage",
        [("proposed", "approved"), ("approved", "active"), ("active", "deprecated"), ("deprecated", "retired")],
    )
    def test_a_korean_high_impact_system_carries_the_floor(self, from_stage, to_stage):
        keys = gate.required_keys(
            _system("limited", from_stage), to_stage, frameworks=KOREA_HIGH,
            tenant_policy={f"{from_stage}->{to_stage}": []},
        )
        assert gate.REQ_HUMAN_APPROVAL in keys
        assert (gate.REQ_IMPACT_ASSESSMENT in keys) is (to_stage == "approved")

    @pytest.mark.parametrize("tier", HIGH_RISK_TIERS)
    def test_the_impact_assessment_is_re_added_at_approval(self, tier):
        keys = gate.required_keys(_system(tier), "approved", frameworks=None, tenant_policy={"proposed->approved": []})
        assert gate.REQ_IMPACT_ASSESSMENT in keys

    @pytest.mark.parametrize("tier", TIERS_BELOW)
    def test_a_lower_tier_carries_no_floor(self, tier):
        keys = gate.required_keys(
            _system(tier), "approved", frameworks=KOREA_NOT_HIGH, tenant_policy={"proposed->approved": []},
        )
        assert gate.REQ_HUMAN_APPROVAL not in keys
        assert gate.REQ_IMPACT_ASSESSMENT not in keys

    def test_the_vocabulary_names_every_high_risk_classification(self):
        assert gate.HIGH_RISK_FLOOR_CONDITION == (
            "eu_ai_act_risk_tier in ('high', 'unacceptable') or korea.classification in ('high_impact')"
        )

    def test_the_gate_reads_the_systems_profile(self):
        from app.database.models.ai_system_compliance_profile import AISystemComplianceProfile
        from tests.admin_endpoint_harness import build_admin_harness

        h = build_admin_harness([])
        try:
            s = h.Factory()
            system = ResourceGroup(
                id="kr-1", tenant_id="t1", name="kr-1", description="kr-1", hierarchy_level=0,
                inherit_resources=True, is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM,
                lifecycle_stage="proposed", eu_ai_act_risk_tier="minimal",
            )
            s.add(system)
            s.flush()
            s.add(AISystemComplianceProfile(ai_system_id="kr-1", tenant_id="t1", frameworks=KOREA_HIGH))
            s.flush()
            decision = gate.evaluate(s, system, "approved", tenant_policy={"proposed->approved": []})
            assert gate.REQ_HUMAN_APPROVAL in {r.key for r in decision.requirements}
            s.rollback()
            s.close()
        finally:
            h.close()


# ---------------------------------------------------------------------------
# Every other high-risk decision of the plane
# ---------------------------------------------------------------------------


class TestTheAssuranceReport:
    def _recs(self, tier, frameworks=None):
        from app.services.ai_system_assurance import _recommended_controls

        return _recommended_controls(
            SimpleNamespace(eu_ai_act_risk_tier=tier),
            frameworks=frameworks,
            runs={"total_runs": 10, "asserted_pct": 0.0, "chain_integrity_pct": 1.0},
            contract_compliance={"under_signature": True, "envelope": None},
            contract_in_force=True,
            open_drift=[],
            conf=SimpleNamespace(undeclared_clients=["curl-dev"], unused_resources=[]),
            suite=object(),
            expectation=object(),
            evidence_rows=[SimpleNamespace(kind="impact_assessment", is_expired=False, independent=True)],
        )

    @pytest.mark.parametrize("tier", HIGH_RISK_TIERS)
    def test_a_recommendation_on_a_high_risk_system_is_high(self, tier):
        (rec,) = [r for r in self._recs(tier) if r["control"] == "declare_or_block_client"]
        assert rec["severity"] == "high"

    @pytest.mark.parametrize("tier", TIERS_BELOW)
    def test_a_lower_tier_stays_medium(self, tier):
        (rec,) = [r for r in self._recs(tier, KOREA_NOT_HIGH) if r["control"] == "declare_or_block_client"]
        assert rec["severity"] == "medium"

    def test_a_recommendation_on_a_korean_high_impact_system_is_high(self):
        (rec,) = [r for r in self._recs("limited", KOREA_HIGH) if r["control"] == "declare_or_block_client"]
        assert rec["severity"] == "high"

    @pytest.mark.parametrize(
        "tier,frameworks,named",
        [("high", None, True), ("unacceptable", None, True), ("limited", None, False),
         ("limited", KOREA_HIGH, True), (None, KOREA_HIGH, True), ("limited", KOREA_NOT_HIGH, False)],
    )
    def test_a_missing_impact_assessment_is_named_on_a_high_risk_system(self, tier, frameworks, named):
        from app.services.ai_system_assurance import _not_covered

        gaps = _not_covered(
            {"observed_pct": 1.0, "asserted_pct": 0.0, "total_runs": 5},
            None,
            SimpleNamespace(scope_note="scope"),
            _system(tier),
            [SimpleNamespace(kind="impact_assessment", independent=True, is_expired=True)],
            frameworks=frameworks,
        )
        assert any("no unexpired impact assessment" in g for g in gaps) is named


class TestConformance:
    @pytest.mark.parametrize(
        "tier,frameworks,severity",
        [("high", None, "high"), ("unacceptable", None, "high"), ("limited", None, "medium"), (None, None, "medium"),
         ("limited", KOREA_HIGH, "high"), (None, KOREA_HIGH, "high"), ("limited", KOREA_NOT_HIGH, "medium")],
    )
    def test_an_undeclared_caller_is_escalated_on_a_high_risk_system(self, tier, frameworks, severity):
        from app.services.ai_system_conformance import evaluate

        report = evaluate(
            declared_clients=["known"], observed={"stranger": 3}, granted_resources=[], used=[],
            risk_tier=tier, frameworks=frameworks, declared_client_systems=[], observed_systems={"sys-other": 2},
        )
        severities = {f.kind: f.severity for f in report.findings}
        assert severities["undeclared_client"] == severity
        assert severities["undeclared_client_system"] == severity


class TestEvidenceOptionsDefault:
    """`records.inference_records_on` mirrors the core's `derive_options`:
    an unset switch is on for a system high-risk in any framework."""

    @pytest.mark.parametrize("tier", HIGH_RISK_TIERS)
    def test_the_legacy_column(self, tier):
        from app.services.compliance.resolvers.records import inference_records_on

        ctx = SimpleNamespace(system=SimpleNamespace(eu_ai_act_risk_tier=tier), profile=None)
        assert inference_records_on(ctx) is True

    @pytest.mark.parametrize("tier", [*HIGH_RISK_TIERS, "UNACCEPTABLE"])
    def test_any_framework_block(self, tier):
        from app.services.compliance.resolvers.records import inference_records_on

        ctx = SimpleNamespace(
            system=SimpleNamespace(eu_ai_act_risk_tier=None),
            profile=SimpleNamespace(core={}, frameworks={"colorado-sb-24-205": {"risk_tier": tier}}),
        )
        assert inference_records_on(ctx) is True

    @pytest.mark.parametrize("tier", [None, "limited"])
    def test_a_korean_high_impact_system(self, tier):
        from app.services.compliance.resolvers.records import inference_records_on

        ctx = SimpleNamespace(
            system=SimpleNamespace(eu_ai_act_risk_tier=tier),
            profile=SimpleNamespace(core={}, frameworks=dict(KOREA_HIGH, **{"eu-ai-act": {"risk_tier": tier}})),
        )
        assert inference_records_on(ctx) is True

    def test_a_lower_tier_leaves_it_off(self):
        from app.services.compliance.resolvers.records import inference_records_on

        ctx = SimpleNamespace(
            system=SimpleNamespace(eu_ai_act_risk_tier="limited"),
            profile=SimpleNamespace(core={}, frameworks={"eu-ai-act": {"risk_tier": "minimal"}, **KOREA_NOT_HIGH}),
        )
        assert inference_records_on(ctx) is False


class TestUnwitnessedEvidenceFinding:
    def test_high_risk_systems_include_unacceptable_ones(self):
        from app.database.models.ai_system_compliance_profile import AISystemComplianceProfile
        from app.services.compliance.evidence_findings import high_risk_system_ids
        from tests.admin_endpoint_harness import build_admin_harness

        h = build_admin_harness([])
        try:
            s = h.Factory()
            for gid, tier in (("col-high", "high"), ("col-unacc", "unacceptable"), ("col-limited", "limited"),
                              ("blk-unacc", None), ("blk-minimal", None), ("kr-high", "limited"),
                              ("kr-not-high", "limited")):
                s.add(ResourceGroup(
                    id=gid, tenant_id="t1", name=gid, description=gid, hierarchy_level=0,
                    inherit_resources=True, is_active=True, is_system=False,
                    group_type=GroupType.AI_SYSTEM, eu_ai_act_risk_tier=tier,
                ))
            s.flush()
            s.add(AISystemComplianceProfile(ai_system_id="blk-unacc", tenant_id="t1",
                                            frameworks={"eu-ai-act": {"risk_tier": "unacceptable"}}))
            s.add(AISystemComplianceProfile(ai_system_id="blk-minimal", tenant_id="t1",
                                            frameworks={"eu-ai-act": {"risk_tier": "minimal"}}))
            s.add(AISystemComplianceProfile(ai_system_id="kr-high", tenant_id="t1", frameworks=KOREA_HIGH))
            s.add(AISystemComplianceProfile(ai_system_id="kr-not-high", tenant_id="t1", frameworks=KOREA_NOT_HIGH))
            s.flush()
            assert high_risk_system_ids(s, "t1") == {"col-high", "col-unacc", "blk-unacc", "kr-high"}
            s.rollback()
            s.close()
        finally:
            h.close()


class TestAgentRules:
    @pytest.mark.parametrize(
        "tier,frameworks,high",
        [("high", None, True), ("unacceptable", None, True), ("limited", None, False), (None, None, False),
         ("limited", KOREA_HIGH, True), (None, KOREA_HIGH, True), (None, KOREA_NOT_HIGH, False)],
    )
    def test_an_agent_in_a_high_risk_system(self, tier, frameworks, high):
        from datetime import datetime, timezone

        from app.services.assurance_checks.agent import AgentFacts

        facts = AgentFacts(
            tenant_id="t1", now=datetime.now(timezone.utc), identities={}, memberships={},
            tiers={"s": tier}, frameworks={"s": frameworks}, releases={},
        )
        assert facts.is_high_risk("s") is high


class TestTheEuAiActCatalog:
    def test_every_high_risk_obligation_binds_an_unacceptable_system(self):
        from app.services.compliance.catalogs.eu_ai_act import OBLIGATIONS

        high_risk = [o for o in OBLIGATIONS if o.risk_tiers is not None and "high" in o.risk_tiers]
        assert high_risk
        assert [o.key for o in high_risk if "unacceptable" not in o.risk_tiers] == []

    @pytest.mark.parametrize("tier", HIGH_RISK_TIERS)
    def test_the_retention_floor_applies_to_both(self, tier):
        from app.services.compliance.catalogs.eu_ai_act import FRAMEWORK

        assert FRAMEWORK.retention_floor_for(tier) == 183

    @pytest.mark.parametrize("tier", ("minimal", "limited"))
    def test_no_floor_below(self, tier):
        from app.services.compliance.catalogs.eu_ai_act import FRAMEWORK

        assert FRAMEWORK.retention_floor_for(tier) is None


def test_a_profile_save_reaches_the_cores_identity_floors():
    """The core reads Korea's classification from the profile into the
    cached chain of the group; the save publishes the group's invalidation."""
    path = APP / "api" / "v1" / "endpoints" / "admin" / "compliance_registry.py"
    (handler,) = [
        n for n in ast.walk(ast.parse(path.read_text()))
        if isinstance(n, ast.FunctionDef) and n.name == "put_profile"
    ]
    calls = [
        c for c in ast.walk(handler)
        if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == "invalidate_proxy_cache"
    ]
    assert [ast.literal_eval(c.args[1]) for c in calls] == ["resource_group"]


# ---------------------------------------------------------------------------
# Guard: no code of the plane decides "high risk" by itself
# ---------------------------------------------------------------------------

_HELPER_HOME = APP / "constants" / (HELPER.rsplit(".", 1)[1] + ".py")
_TIER_NAMES = frozenset({"minimal", "limited", "high", "unacceptable"})
_HIGH_TIERS = frozenset({"high", "unacceptable"})
_TIER_CONSTANTS = {
    "HIGH_RISK_TIERS", "HIGH_RISK_TIER", "RISK_TIER_HIGH", "RISK_TIER_UNACCEPTABLE", "HIGH_RISK_CLASSIFICATIONS",
}
#: Values that name a high-risk classification and nothing else.
_ONLY_A_CLASSIFICATION = frozenset({"unacceptable", "high_impact"})
#: The helper's functions: each reads the EU tier AND the framework blocks.
_HELPER_FUNCTIONS = frozenset({"is_high_risk_tier", "high_risk_classification"})
#: A tier comparison written into a query or condition string.
_TIER_IN_TEXT = re.compile(r"risk_tier\s*(?:==?|!=|<>|\bin\b|\bIN\b)\s*\(?\s*'(?:high|unacceptable)'")


def _names_a_tier(node: ast.AST) -> bool:
    """A tier constant anywhere in `node`, or `unacceptable` / `high_impact`
    (classification names and nothing else)."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and sub.value in _ONLY_A_CLASSIFICATION:
            return True
        if isinstance(sub, ast.Name) and sub.id in _TIER_CONSTANTS:
            return True
        if isinstance(sub, ast.Attribute) and sub.attr in _TIER_CONSTANTS:
            return True
    return False


def _says_high(node: ast.AST) -> bool:
    return any(isinstance(s, ast.Constant) and s.value == "high" for s in ast.walk(node))


def _about_risk(nodes) -> bool:
    text = " ".join(ast.unparse(n) for n in nodes).lower()
    return "tier" in text or "risk" in text


def _tier_set(node: ast.AST) -> bool:
    """A literal set of tier names (or a mapping keyed by them) that names
    `high` and leaves `unacceptable` out: a second, narrower high-risk set."""
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        elts = node.elts
    elif isinstance(node, ast.Dict):
        elts = [k for k in node.keys if k is not None]
    else:
        return False
    names = {e.value for e in elts if isinstance(e, ast.Constant) and isinstance(e.value, str)}
    if not elts or len(names) != len(elts):
        return False
    if "high_impact" in names:
        # Korea's vocabulary names both values; `high_impact` alone is a
        # second high-impact set beside the helper's.
        return "not_high_impact" not in names
    return names <= _TIER_NAMES and "high" in names and "unacceptable" not in names


def _helper_call_without_frameworks(node: ast.AST) -> bool:
    """A call of the helper that leaves the framework blocks out, or passes
    a literal None for them: it would decide on the EU tier alone."""
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
    if name not in _HELPER_FUNCTIONS:
        return False
    given = [*node.args[1:2], *(k.value for k in node.keywords if k.arg == "frameworks")]
    return len(given) != 1 or (isinstance(given[0], ast.Constant) and given[0].value is None)


def offences_in(name: str, source: str) -> List[str]:
    tree = ast.parse(source, filename=name)
    found = []
    for node in ast.walk(tree):
        why = None
        if isinstance(node, ast.Compare):
            operands = [node.left, *node.comparators]
            if any(_names_a_tier(o) for o in operands) or (
                any(_says_high(o) for o in operands) and _about_risk(operands)
            ):
                why = ast.unparse(node)
        elif _tier_set(node) or _helper_call_without_frameworks(node):
            why = ast.unparse(node)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and _TIER_IN_TEXT.search(node.value):
            why = repr(node.value)
        if why:
            found.append(f"{name}:{node.lineno}: {why}")
    return found


def _offences() -> List[str]:
    out: List[str] = []
    for path in python_sources(APP):
        if path.resolve() == _HELPER_HOME.resolve():
            continue
        out.extend(offences_in(str(path.relative_to(APP.parent)), path.read_text()))
    return out


def test_no_code_of_the_plane_decides_high_risk_itself():
    """Every "is this high risk" in the control plane is the helper: a
    second, hand-written comparison is how `unacceptable` was once left out
    of the gate's floor, the assurance severities, the unwitnessed-evidence
    finding, the evidence options' default and the EU catalog, and a call
    on the EU tier alone is how Korea's `high_impact` was left out of all of
    them."""
    offences = _offences()
    assert not offences, (
        f"decide high risk with {HELPER}.is_high_risk_tier (the EU tier and the framework blocks), not by hand:\n"
        + "\n".join(offences)
    )


@pytest.mark.parametrize(
    "planted",
    [
        "def f(g):\n    return g.eu_ai_act_risk_tier == 'high'\n",
        "def f(n):\n    return n.get('risk_tier') in HIGH_RISK_TIERS\n",
        "def f(t):\n    return t in ('high', 'unacceptable')\n",
        "def f(b):\n    return str(b.get('risk_tier') or '').lower() == 'high'\n",
        "def f(q, RG):\n    return q.filter(RG.eu_ai_act_risk_tier == 'high')\n",
        "def f(s):\n    return tier_rank(s.tier) >= tier_rank(HIGH_RISK_TIER)\n",
        "HIGH = frozenset({'high'})\n",
        "FLOORS = {'high': 183}\n",
        "SQL = \"SELECT id FROM resource_groups WHERE eu_ai_act_risk_tier = 'high'\"\n",
        "def f(x):\n    return x == 'unacceptable'\n",
        "def f(b):\n    return b['korea']['classification'] == 'high_impact'\n",
        "def f(b):\n    return 'high_impact' == str(b.get('classification')).lower()\n",
        "HIGH_IMPACT = frozenset({'high_impact'})\n",
        "def f(s):\n    return is_high_risk_tier(s.eu_ai_act_risk_tier)\n",
        "def f(s):\n    return is_high_risk_tier(s.eu_ai_act_risk_tier, None)\n",
        "def f(s):\n    return risk_tier.is_high_risk_tier(s.eu_ai_act_risk_tier, frameworks=None)\n",
        "def f(s):\n    return high_risk_classification(s.eu_ai_act_risk_tier)\n",
    ],
)
def test_the_guard_sees_a_hand_written_decision(planted):
    assert len(offences_in("app/planted.py", planted)) == 1, planted


@pytest.mark.parametrize(
    "fine",
    [
        "def f(r):\n    return r['severity'] == 'high'\n",
        "SEVERITIES = ('low', 'medium', 'high', 'critical')\n",
        "ORDER = ('minimal', 'limited', 'high', 'unacceptable')\n",
        "def f(s, fw):\n    return 'high' if is_high_risk_tier(s.tier, fw) else 'medium'\n",
        "def f(s, p):\n    return high_risk_classification(s.tier, frameworks=p.frameworks)\n",
        "CLASSIFICATIONS = frozenset({'high_impact', 'not_high_impact'})\n",
    ],
)
def test_the_guard_leaves_other_highs_alone(fine):
    assert offences_in("app/fine.py", fine) == []


def test_the_helper_is_the_one_every_decider_uses():
    import importlib

    for module in (
        "app.services.identity_policy",
        "app.services.ai_system_lifecycle_gate",
        "app.services.ai_system_assurance",
        "app.services.ai_system_conformance",
        "app.services.assurance_checks.agent",
        "app.services.compliance.evidence_findings",
        "app.services.compliance.resolvers.records",
    ):
        assert importlib.import_module(module).is_high_risk_tier is is_high_risk_tier, module
