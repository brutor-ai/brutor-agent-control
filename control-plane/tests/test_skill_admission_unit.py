# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Admission without a database: the policy is strict.

(The runner's answer, the scan token and the scan request are the Core
Gateway's: `core-gateway/src/services/skill_scan_worker.rs` and its tests.
The Control Plane only queues a scan and never calls the runner.)

* The default policy requires the Cisco scanner for zip and Git, not for a
  skill written in the console, and separation of duties for zip and Git;
  a policy must name every origin and only known scanners.
"""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from app.constants.agent_skill_admission import (
    CISCO_SKILL_SCANNER,
    POLICY_ORIGINS,
    Severity,
    SkillOrigin,
)
from app.services.agent_skill_admission import policy as P

HASH = "a" * 64
DIGEST = "b" * 64
SECRET = "s" * 40


def test_the_default_policy_requires_the_scanner_for_imports_only_and_separation_for_imports():
    d = P.DEFAULT_POLICY
    assert d.rule(SkillOrigin.MANUAL).required_scanners == []
    assert d.rule(SkillOrigin.ZIP).required_scanners == [CISCO_SKILL_SCANNER]
    assert d.rule(SkillOrigin.GIT).required_scanners == [CISCO_SKILL_SCANNER]
    assert not d.rule(SkillOrigin.MANUAL).separation_of_duties
    assert d.rule(SkillOrigin.ZIP).separation_of_duties and d.rule(SkillOrigin.GIT).separation_of_duties
    assert set(d.trusted_origins) == set(POLICY_ORIGINS)
    assert d.block_severity == Severity.HIGH


@pytest.mark.parametrize("origin", ["new_version", "mcp"])
def test_a_policy_has_no_rule_or_trust_for_a_copy_or_the_reserved_mcp(origin):
    """A new version is judged by its lineage's origin and mcp has no import
    yet: a rule or a trust for either is refused, never silently unused."""
    stored = json.loads(json.dumps(P.DEFAULT_POLICY.stored()))
    with_rule = json.loads(json.dumps(stored))
    with_rule["origins"][origin] = stored["origins"]["zip"]
    with pytest.raises(ValidationError):
        P.AdmissionPolicy.model_validate(with_rule)
    with_trust = json.loads(json.dumps(stored))
    with_trust["trusted_origins"] = [*stored["trusted_origins"], origin]
    with pytest.raises(ValidationError):
        P.AdmissionPolicy.model_validate(with_trust)


def test_a_policy_names_every_origin_and_only_known_scanners():
    stored = P.DEFAULT_POLICY.stored()
    P.AdmissionPolicy.model_validate(stored)
    missing = json.loads(json.dumps(stored))
    del missing["origins"]["git"]
    with pytest.raises(ValidationError):
        P.AdmissionPolicy.model_validate(missing)
    unknown = json.loads(json.dumps(stored))
    unknown["origins"]["manual"]["required_scanners"] = ["snyk-agent-scan"]
    with pytest.raises(ValidationError):
        P.AdmissionPolicy.model_validate(unknown)
    extra = json.loads(json.dumps(stored))
    extra["skip_scans"] = True
    with pytest.raises(ValidationError):
        P.AdmissionPolicy.model_validate(extra)
    every = json.loads(json.dumps(stored))
    every["origins"]["manual"]["required_scanners"] = [CISCO_SKILL_SCANNER]
    assert P.AdmissionPolicy.model_validate(every).rule(SkillOrigin.MANUAL).required_scanners == [CISCO_SKILL_SCANNER]
