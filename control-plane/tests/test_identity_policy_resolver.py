# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The identity policy resolver against the cases the core runs.

The core keeps the one copy of the shared cases
(`tests/fixtures/identity_policy_resolver.json`) and runs them against its
resolver; this file runs the same resolver and validation cases against
`app/services/identity_policy.py`, read from the core's committed HEAD
(`tests/core_repo.py`), so the two planes cannot resolve a policy
differently. The writer's Pydantic models are held to the validation cases
as well: they are what the routes accept.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.api.v1.models.admin.identity_policy import IdentityPolicyDefaultModel, IdentityPolicyModel
from app.constants.identity import CREDENTIAL_LEVELS, NETWORK_CLASSES, POLICY_FIELDS
from app.constants.risk_tier import HIGH_RISK_CLASSIFICATIONS, HIGH_RISK_TIERS
from app.services import identity_policy as ip
from tests.core_repo import core_repo_path, core_revision

SCHEMA = "brutor/identity-policy-resolver-cases/4"

@pytest.fixture(scope="module")
def cases() -> dict:
    path = core_repo_path() / "tests" / "fixtures" / "identity_policy_resolver.json"
    if not path.exists():
        pytest.fail(f"{path} is not in the core ({core_revision()}): the shared cases cannot run")
    data = json.loads(path.read_text())
    assert data["schema"] == SCHEMA
    return data


def _differences(case: dict) -> list:
    given = case["input"]
    got = ip.resolve(
        tenant_default=given.get("tenant_default"),
        chain=given["chain"],
        attributed_ai_system_id=given.get("attributed_ai_system_id"),
        network_bound_keys_in_production=given.get("network_bound_keys_in_production", False),
    )
    expect = case["expect"]
    return [
        f"{case['name']}: {member}: got {got[member]!r}, expected {expect[member]!r}"
        for member in ("effective", "sources", "inherited_floor", "max_user_key_ttl_days", "put_refused_fields")
        if got[member] != expect[member]
    ]


class TestVocabulary:
    def test_the_ladder_and_the_members_are_the_cores(self, cases):
        assert tuple(cases["ladder"]) == CREDENTIAL_LEVELS
        assert tuple(cases["policy_fields"]) == POLICY_FIELDS
        assert tuple(cases["constants"]["network_classes"]) == NETWORK_CLASSES

    def test_the_bound_key_sections_are_there(self, cases):
        assert cases["constants"]["production_bound_key_ttl_days"] == 90
        assert cases["constants"]["bound_key_min_prefix"] == {"ipv4": 28, "ipv6": 64}
        for section in ("key_level_cases", "allowed_cidrs_cases", "tenant_setting_cases"):
            assert cases[section], section
            names = [c["name"] for c in cases[section]]
            assert len(names) == len(set(names)), section

    def test_the_constants_are_the_cores(self, cases):
        constants = cases["constants"]
        assert constants["development_default"] == ip.DEVELOPMENT_DEFAULT
        assert tuple(constants["production_stages"]) == ip.PRODUCTION_STAGES
        assert constants["production_floor"] == ip.PRODUCTION_FLOOR
        assert tuple(constants["high_risk_tiers"]) == HIGH_RISK_TIERS
        assert {
            framework: (block["field"], tuple(block["values"]))
            for framework, block in constants["high_risk_classifications"].items()
        } == dict(HIGH_RISK_CLASSIFICATIONS)
        assert constants["high_risk_floor"] == ip.HIGH_RISK_FLOOR
        assert constants["high_risk_production_floor"] == ip.HIGH_RISK_PRODUCTION_FLOOR
        assert constants["token_lifetime_ceiling_s"] == ip.TOKEN_LIFETIME_CEILING_S
        assert constants["default_max_user_key_ttl_days"] == ip.DEFAULT_MAX_USER_KEY_TTL_DAYS
        assert constants["production_bound_key_ttl_days"] == ip.LOWERED_FLOOR_KEY_TTL_DAYS
        assert constants["bound_key_min_prefix"] == ip.DEFAULT_MIN_PREFIX
        assert constants["strictest"] == ip.STRICTEST
        rule = constants["key_network_class_rule"]
        assert tuple(rule["credential_kinds"]) == ip.KEY_RULE_KINDS
        assert tuple(rule["classes_without_range_data"]) == ip.CLASSES_WITHOUT_RANGE_DATA
        assert tuple(rule["classes_needing_range_data"]) == ip.CLASSES_NEEDING_RANGE_DATA
        assert rule["ranges_stale_after_days"] == ip.RANGES_STALE_AFTER_DAYS
        assert rule["ranges_warning_after_days"] == ip.RANGES_WARNING_AFTER_DAYS
        assert rule["ranges_critical_after_days"] == ip.RANGES_CRITICAL_AFTER_DAYS
        assert rule["ranges_future_slack_seconds"] == ip.RANGES_FUTURE_SLACK_S
        assert rule["outcomes"] == dict(ip.KEY_RULE_OUTCOMES)
        assert rule["codes"] == {ip.REASON_NETWORK_CLASS_REFUSED: ip.CODE_NETWORK_CLASS_REFUSED,
                                 ip.REASON_NETWORK_CLASS_UNVERIFIED: ip.CODE_NETWORK_CLASS_UNVERIFIED}


class TestResolverCases:
    def test_there_are_cases(self, cases):
        assert len(cases["resolver_cases"]) >= 24

    def test_every_case(self, cases):
        failures = []
        for case in cases["resolver_cases"]:
            failures.extend(_differences(case))
        assert not failures, "\n".join(failures)

    def test_the_resolver_does_not_change_its_input(self, cases):
        for case in cases["resolver_cases"]:
            given = copy.deepcopy(case["input"])
            ip.resolve(
                tenant_default=given.get("tenant_default"),
                chain=given["chain"],
                attributed_ai_system_id=given.get("attributed_ai_system_id"),
                network_bound_keys_in_production=given.get("network_bound_keys_in_production", False),
            )
            assert given == case["input"], case["name"]


class TestValidationCases:
    def test_there_are_cases(self, cases):
        assert len(cases["validation_cases"]) >= 12

    def test_the_writer_rules(self, cases):
        for case in cases["validation_cases"]:
            if case["valid"]:
                assert ip.validate_policy(case["policy"]) == case["stored"], case["name"]
            else:
                with pytest.raises(ip.InvalidIdentityPolicy) as refused:
                    ip.validate_policy(case["policy"])
                assert refused.value.field == case["field"], case["name"]

    def test_the_route_model_refuses_what_the_writer_refuses(self, cases):
        for case in cases["validation_cases"]:
            if case["valid"]:
                assert IdentityPolicyModel.model_validate(case["policy"]).model_dump() == case["stored"], case["name"]
                continue
            with pytest.raises(ValidationError) as refused:
                IdentityPolicyModel.model_validate(case["policy"])
            fields = {str(e["loc"][0]) for e in refused.value.errors() if e["loc"]}
            assert case["field"] in fields, (case["name"], refused.value.errors())

    def test_the_tenant_default_takes_the_personal_key_ceiling(self, cases):
        policy = dict(cases["validation_cases"][0]["policy"])
        ip.validate_policy_default(dict(policy, max_user_key_ttl_days=30))
        IdentityPolicyDefaultModel.model_validate(dict(policy, max_user_key_ttl_days=30))
        for bad in (None, 0, 3651, "30", True):
            with pytest.raises(ip.InvalidIdentityPolicy) as refused:
                ip.validate_policy_default(dict(policy, max_user_key_ttl_days=bad))
            assert refused.value.field == "max_user_key_ttl_days"
            with pytest.raises(ValidationError):
                IdentityPolicyDefaultModel.model_validate(dict(policy, max_user_key_ttl_days=bad))
        with pytest.raises(ip.InvalidIdentityPolicy) as refused:
            ip.validate_policy_default(policy)
        assert refused.value.field == "max_user_key_ttl_days"


class TestBeyondTheCases:
    def test_a_stored_invalid_policy_reads_as_the_strictest(self):
        chain = [{"id": "rg", "is_ai_system": False, "lifecycle_stage": None, "risk_tier": None,
                  "identity_policy": {"mode": "loose"}}]
        got = ip.resolve(tenant_default=None, chain=chain)
        assert got["effective"] == ip.STRICTEST
        bad_default = {"mode": "audit"}
        got = ip.resolve(tenant_default=bad_default, chain=[])
        assert got["effective"] == ip.STRICTEST
        assert got["max_user_key_ttl_days"] == 1

    def test_an_empty_chain_is_the_development_default(self):
        got = ip.resolve(tenant_default=None, chain=[])
        assert got["effective"] == ip.DEVELOPMENT_DEFAULT
        assert got["put_refused_fields"] == []

    def test_the_platform_service_key_is_outside_the_ladder(self):
        # Nothing a policy says reaches the platform's own credential.
        assert ip.judged_kind("platform_service") is False
        assert ip.judged_kind("human_session") is False
        for kind in ("api_key", "workload_token", "x509_svid", "brutor_token", "anonymous"):
            assert ip.judged_kind(kind) is True

    def test_level_order(self):
        assert ip.level_rank("key") < ip.level_rank("bound_key") < ip.level_rank("workload") < ip.level_rank("workload_pop")
        assert ip.levels_below("workload") == ["key", "bound_key"]
        assert ip.levels_below("key") == []


class TestKeyLevelCases:
    """The level a key can reach, as the writer computes it for the key
    list and for the refusals at mint (the core computes the level at
    request time from the same cases)."""

    def test_there_are_cases(self, cases):
        assert len(cases["key_level_cases"]) >= 13

    def test_every_case(self, cases):
        now = datetime.now(timezone.utc)
        failures = []
        for case in cases["key_level_cases"]:
            key = case["key"]
            days = key["expires_in_days"]
            got = ip.reachable_level(
                allowed_cidrs=key["allowed_cidrs"],
                expires_at=None if days is None else now + timedelta(days=days),
                effective=case["effective"],
                lowered=case["lowered"],
                min_prefix=case["min_prefix"],
                now=now,
            )
            if got != case["expect"]["reachable_level"]:
                failures.append(f"{case['name']}: got {got}, expected {case['expect']['reachable_level']}")
        assert not failures, "\n".join(failures)


class TestAllowedCidrsCases:
    def test_there_are_cases(self, cases):
        assert len(cases["allowed_cidrs_cases"]) >= 16

    def test_every_case(self, cases):
        failures = []
        for case in cases["allowed_cidrs_cases"]:
            expect = case["expect"]
            problems = ip.allowed_cidrs_problems(case["allowed_cidrs"])
            if problems != expect["problems"]:
                failures.append(f"{case['name']}: got {problems}, expected {expect['problems']}")
            if expect["valid"]:
                assert ip.normalize_allowed_cidrs(case["allowed_cidrs"]) == case["allowed_cidrs"], case["name"]
            else:
                with pytest.raises(ip.InvalidAllowedCidrs) as refused:
                    ip.normalize_allowed_cidrs(case["allowed_cidrs"])
                assert refused.value.problems == expect["problems"], case["name"]
        assert not failures, "\n".join(failures)

    def test_an_entry_that_is_not_a_string_is_not_a_cidr(self):
        assert ip.allowed_cidrs_problems([24]) == [{"index": 0, "value": 24, "problem": "not_a_cidr"}]

    def test_a_valid_entry_is_stored_in_its_canonical_text(self):
        assert ip.normalize_allowed_cidrs(["2001:DB8:0::/48"]) == ["2001:db8::/48"]


class TestTenantSettingCases:
    def test_there_are_cases(self, cases):
        assert len(cases["tenant_setting_cases"]) >= 8

    def test_every_case(self, cases):
        failures = []
        for case in cases["tenant_setting_cases"]:
            expect = case["expect"]
            if expect["valid"]:
                stored = ip.validate_network_bound_setting(case["value"])
                got = ip.setting_min_prefix(stored)
                if got != expect["effective_min_prefix"]:
                    failures.append(f"{case['name']}: got {got}, expected {expect['effective_min_prefix']}")
            else:
                try:
                    ip.validate_network_bound_setting(case["value"])
                    failures.append(f"{case['name']}: accepted")
                except ip.InvalidNetworkBoundSetting as refused:
                    assert refused.code == expect["code"], case["name"]
        assert not failures, "\n".join(failures)

    def test_the_stored_value_keeps_who_enabled_it(self):
        stored = {"min_ipv4_prefix_length": 28, "min_ipv6_prefix_length": 64,
                  "enabled_at": "2026-11-19T10:00:00+00:00", "enabled_by": "admin"}
        assert ip.setting_min_prefix(stored) == {"ipv4": 28, "ipv6": 64}
        assert ip.setting_min_prefix(None) is None


class TestKeyNetworkClassCases:
    """The request-path rule of `key_refused_network_classes`: the core
    decides it on every API key call; this plane decides it from the same
    cases to say whether a rule can be enforced with the ranges the core has
    loaded. The policy's mode applies: `enforce` refuses, `audit` serves the
    call and records that it would have refused it."""

    def test_there_are_cases(self, cases):
        assert len(cases["key_network_class_cases"]) == 40
        modes = {case["mode"] for case in cases["key_network_class_cases"]}
        assert modes == {"audit", "enforce"}

    @staticmethod
    def _decide(case: dict, mode: str) -> dict:
        return ip.key_network_class_decision(
            credential_kind=case["credential_kind"],
            mode=mode,
            refused_classes=case["refused_classes"],
            network_class=case["network_class"],
            classification=case["classification"],
        )

    def test_every_case(self, cases):
        failures = []
        for case in cases["key_network_class_cases"]:
            got = self._decide(case, case["mode"])
            if got != case["expect"]:
                failures.append(f"{case['name']}: got {got}, expected {case['expect']}")
        assert not failures, "\n".join(failures)

    def test_audit_mode_records_exactly_what_enforce_refuses(self, cases):
        # The same decision in the other mode: a refusal in one is a
        # would-be refusal in the other, with the same code and reason, and
        # what one allows the other allows. So a policy moving from audit to
        # enforce refuses exactly the calls its rows recorded.
        counterpart = {"refused": "would_refuse", "would_refuse": "refused", "allowed": "allowed"}
        for case in cases["key_network_class_cases"]:
            other = "enforce" if case["mode"] == "audit" else "audit"
            expect = {**case["expect"], "outcome": counterpart[case["expect"]["outcome"]]}
            assert self._decide(case, other) == expect, (case["name"], other)

    def test_an_unknown_mode_is_enforce(self, cases):
        # Fail closed: a mode that is neither is the stricter one.
        for case in cases["key_network_class_cases"]:
            if case["mode"] == "enforce":
                for mode in ("", "Audit", "observe"):
                    assert self._decide(case, mode) == case["expect"], (case["name"], mode)

    def test_the_mode_is_required(self, cases):
        case = cases["key_network_class_cases"][0]
        with pytest.raises(TypeError):
            ip.key_network_class_decision(  # type: ignore[call-arg]
                credential_kind=case["credential_kind"],
                refused_classes=case["refused_classes"],
                network_class=case["network_class"],
                classification=case["classification"],
            )


class TestRangeAgeCases:
    """How old a cloud range file is, as the core's alert and rule read it:
    each threshold is "older than", and a fetch time more than a day ahead of
    the clock is stale."""

    def test_there_are_cases(self, cases):
        assert len(cases["range_age_cases"]) == 12

    def test_every_case(self, cases):
        failures = []
        for case in cases["range_age_cases"]:
            got = ip.range_age(case["age_seconds"])
            if got != case["expect"]:
                failures.append(f"{case['name']}: got {got}, expected {case['expect']}")
        assert not failures, "\n".join(failures)

    def test_the_levels_are_ordered_and_named_as_the_cores(self, cases):
        assert ip.RANGE_AGE_LEVELS == ("fresh", "warning", "critical", "stale")
        seen = [ip.range_age(case["age_seconds"])["level"]
                for case in sorted(cases["range_age_cases"], key=lambda c: c["age_seconds"])
                if case["age_seconds"] >= 0]
        assert seen == sorted(seen, key=ip.RANGE_AGE_LEVELS.index)

    def test_a_provider_stale_by_its_level_makes_the_ranges_unusable(self):
        def status(level):
            return {"cloud_ranges": {"configured": True, "error": None, "stale": level == "stale",
                                     "providers": [{"provider": "aws", "loaded": True, "error": None,
                                                    "stale": level == "stale", "level": level}]}}
        for level in ("fresh", "warning", "critical"):
            assert ip.ranges_usable(status(level)) is True, level
        assert ip.ranges_usable(status("stale")) is False
        # A level and a stale flag that disagree are read the stricter way.
        disagreeing = status("fresh")
        disagreeing["cloud_ranges"]["providers"][0]["level"] = "stale"
        assert ip.ranges_usable(disagreeing) is False
        unknown = status("fresh")
        unknown["cloud_ranges"]["providers"][0]["level"] = "ancient"
        assert ip.ranges_usable(unknown) is False


class TestTheRefusedClassesMember:
    """What the cases imply for the writer, beyond them."""

    def test_a_relaxing_put_names_the_member(self):
        parent = dict(ip.DEVELOPMENT_DEFAULT, key_refused_network_classes=["cloud", "other"])
        child = dict(ip.DEVELOPMENT_DEFAULT, key_refused_network_classes=["cloud"])
        chain = [
            {"id": "rg", "is_ai_system": False, "lifecycle_stage": None, "risk_tier": None, "identity_policy": parent},
            {"id": "sys", "is_ai_system": True, "lifecycle_stage": "approved", "risk_tier": None,
             "identity_policy": child},
        ]
        got = ip.resolve(tenant_default=None, chain=chain)
        assert got["put_refused_fields"] == ["key_refused_network_classes"]
        assert got["effective"]["key_refused_network_classes"] == ["cloud", "other"]

    def test_field_changes_reads_a_removed_class_as_looser_and_an_added_one_as_stricter(self):
        base = dict(ip.DEVELOPMENT_DEFAULT, key_refused_network_classes=["cloud"])
        assert ip.field_changes(base, dict(base, key_refused_network_classes=[])) == [
            ("key_refused_network_classes", "looser")]
        assert ip.field_changes(base, dict(base, key_refused_network_classes=["cloud", "other"])) == [
            ("key_refused_network_classes", "stricter")]
        # A swap admits a class the other refused: looser.
        assert ip.field_changes(base, dict(base, key_refused_network_classes=["other"])) == [
            ("key_refused_network_classes", "looser")]

    def test_a_stored_policy_with_an_unknown_class_reads_as_the_strictest(self):
        bad = dict(ip.DEVELOPMENT_DEFAULT, key_refused_network_classes=["datacenter"])
        chain = [{"id": "rg", "is_ai_system": False, "lifecycle_stage": None, "risk_tier": None,
                  "identity_policy": bad}]
        assert ip.resolve(tenant_default=None, chain=chain)["effective"] == ip.STRICTEST

    def test_the_development_default_refuses_nothing(self):
        assert ip.DEVELOPMENT_DEFAULT["key_refused_network_classes"] == []
        assert ip.DEVELOPMENT_DEFAULT["network_findings_include_workload"] is False
