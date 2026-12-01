# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Assurance Report's `run_policies` section (spec 1.15).

* A system without run policies and without decisions in the period has no
  section: its report is the 1.14 report.
* Per policy: kind, mode and effect as they are now, and its verdicts in
  the period: enforce denials, holds and warns, and audit hits (audit-mode
  verdicts other than pass). A pass is no hit; a decision before the period
  is not counted; another system's decisions are not this system's.
* A policy deleted since it decided is still shown, marked deleted.
* Per system: the period's runs at the history limit, at its 80 % warning,
  and with lost rows.
* The report validates against the vendored schema.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jsonschema

from app import standards
from app.database.models.ai_system_run import AISystemRun
from app.database.models.run_policy import RunPolicy
from app.database.models.run_policy_decision import RunPolicyDecision
from tests.test_ai_system_envelope_and_standards import _add_system, _report, h  # noqa: F401

SCHEMA = json.loads((Path(standards.__file__).parent / "ai_system_assurance_report.schema.json").read_text())


def _decisions(h, sid, rows, *, root="run-a", days_ago=1):
    now = datetime.now(timezone.utc)

    def fn(s):
        for seq, (policy_id, verdict, mode) in enumerate(rows, start=1):
            s.add(RunPolicyDecision(
                tenant_id="t1", root_task_id=root, seq=seq, proxy_log_id=f"{root}-l{seq}", ai_system_id=sid,
                policy_id=policy_id, policy_version=1, kind="requires", verdict=verdict, mode=mode,
                relied_on_seqs=[], decided_at=now - timedelta(days=days_ago),
            ))

    h.seed(fn)


def test_no_policies_no_section(h):
    sid = _add_system(h, "sys-none", owner="team", intended_use="x")
    report = _report(h, sid)
    assert "run_policies" not in report
    assert report["spec_version"] == "1.17"


#: Stored rules as a save leaves them: the report's contract closure covers
#: each whole (a rule missing a member its kind requires is refused there).
_KYC = {"applies_to": {"action": "mcp:bureau/get_report"},
        "event": {"action": "mcp:bureau/verify_identity", "phase": "response"}}
_QUIET = {"applies_to": {"action": "mcp:bureau/get_report"},
          "event": {"action": "mcp:bureau/get_report", "phase": "request"}, "n": 3}


def test_verdicts_per_policy_over_the_period(h):
    sid = _add_system(h, "sys-rp", owner="team", intended_use="x")
    other = _add_system(h, "sys-other", owner="team", intended_use="x")
    h.seed(lambda s: s.add_all([
        RunPolicy(tenant_id="t1", group_id=sid, id="kyc-first", kind="requires", definition=_KYC, effect="deny",
                  mode="enforce", version=3, enabled=True),
        RunPolicy(tenant_id="t1", group_id=sid, id="quiet-rule", kind="at_most", definition=_QUIET, effect="warn",
                  mode="audit", version=1, enabled=False),
    ]))
    _decisions(h, sid, [("kyc-first", "deny", "enforce"), ("kyc-first", "deny", "enforce"),
                        ("kyc-first", "approval_required", "enforce"), ("kyc-first", "warn", "enforce"),
                        ("kyc-first", "pass", "enforce"), ("quiet-rule", "warn", "audit"),
                        ("quiet-rule", "pass", "audit"), ("gone-rule", "deny", "enforce")])
    _decisions(h, sid, [("kyc-first", "deny", "enforce")], root="run-old", days_ago=40)
    _decisions(h, other, [("kyc-first", "deny", "enforce")], root="run-other")
    now = datetime.now(timezone.utc)
    h.seed(lambda s: s.add_all([
        AISystemRun(id=f"run-{i}", tenant_id="t1", root_task_id=f"root-{i}", ai_system_id=sid, started_at=now,
                    terminal_state="completed", finalized_by="sweeper", run_history_level=level,
                    run_history_incomplete=incomplete)
        for i, (level, incomplete) in enumerate([(100, False), (80, False), (80, True), (0, False)])
    ]))
    report = _report(h, sid)
    section = report["run_policies"]
    assert section["policies"] == [
        {"policy_id": "gone-rule", "kind": "requires", "mode": None, "effect": None, "enabled": False,
         "deleted": True, "denials": 1, "holds": 0, "warns": 0, "audit_hits": 0},
        {"policy_id": "kyc-first", "kind": "requires", "mode": "enforce", "effect": "deny", "enabled": True,
         "deleted": False, "denials": 2, "holds": 1, "warns": 1, "audit_hits": 0},
        {"policy_id": "quiet-rule", "kind": "at_most", "mode": "audit", "effect": "warn", "enabled": False,
         "deleted": False, "denials": 0, "holds": 0, "warns": 0, "audit_hits": 1},
    ]
    assert (section["runs_at_history_limit"], section["runs_at_history_warning"],
            section["runs_history_incomplete"], section["history_limit_events"]) == (1, 2, 1, 100_000)
    assert section["period_hours"] == 720
    jsonschema.validate(report, SCHEMA)


def test_the_version_is_one_constant():
    assert standards.REPORT_SPEC_VERSION == "1.17"
    assert "1.15 run_policies" in Path(standards.__file__).read_text()
    assert SCHEMA["properties"]["run_policies"]["description"].startswith("Spec 1.15.")
