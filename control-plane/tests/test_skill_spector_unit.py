# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The second scanner, NVIDIA SkillSpector 2.13.7, without a database.

* It is a scanner of its own (`skillspector`, pinned 2.13.7) that a scan
  request may name; the Core Gateway's scan worker has the skill runner run
  it like the Cisco one (the runner's answer, its reason codes and a
  version other than the pinned one are checked there:
  core-gateway `src/services/skill_scan_worker.rs`).
* The default policy requires it nowhere (optional); an administrator may
  require it for any origin, and then its `incomplete` blocks like an error.
"""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from app.constants.agent_skill_admission import (
    CISCO_SKILL_SCANNER,
    POLICY_ORIGINS,
    SCANNER_VERSIONS,
    SKILLSPECTOR,
    SkillOrigin,
)
from app.services.agent_skill_admission import policy as P
from app.services.agent_skill_admission import scan_queue


def test_skillspector_is_the_second_scanner_pinned_at_2_13_7():
    assert SKILLSPECTOR == "skillspector"
    assert SCANNER_VERSIONS == {CISCO_SKILL_SCANNER: "2.3.2", SKILLSPECTOR: "2.13.7"}
    assert scan_queue.SCANNERS == (CISCO_SKILL_SCANNER, SKILLSPECTOR)


def test_the_default_policy_leaves_skillspector_optional_and_an_admin_may_require_it():
    for origin in POLICY_ORIGINS:
        assert SKILLSPECTOR not in P.DEFAULT_POLICY.rule(origin).required_scanners
    stored = json.loads(json.dumps(P.DEFAULT_POLICY.stored()))
    stored["origins"]["zip"]["required_scanners"] = [SKILLSPECTOR, CISCO_SKILL_SCANNER]
    p = P.AdmissionPolicy.model_validate(stored)
    assert p.rule(SkillOrigin.ZIP).required_scanners == sorted([CISCO_SKILL_SCANNER, SKILLSPECTOR])
    stored["origins"]["zip"]["required_scanners"] = [SKILLSPECTOR, SKILLSPECTOR]
    with pytest.raises(ValidationError):
        P.AdmissionPolicy.model_validate(stored)
