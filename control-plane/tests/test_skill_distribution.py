# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Standard distribution of an Agent Skill version: the switch and admission's clearance.

* Off by default; `PUT /agent-skills/{id}/distribution` switches it and needs
  `agent_skill:publish`; the create and update payloads no longer carry it.
* Switched on, the version's clearance (admission's distribution decision:
  every requirement but separation of duties) is stored for its content hash
  and policy version, with `valid_until` the moment its evidence ages out.
* The database forgets a clearance on new scan evidence, an exception change
  and a new policy version; the Control Plane decides it again where it makes
  those changes (an exception, a policy) and when the state is read.
* A clearance decided with other scanner versions is forgotten at start-up.
* `tenants.skills_mcp_extension` (Beta) is off by default, a boolean, never null.

On Postgres (the triggers and the content hash are the database's).
"""

from __future__ import annotations

import io
import json
import os
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.api.v1.endpoints.admin.agent_skills_admission import create_agent_skills_admission_router
from app.api.v1.endpoints.admin.agent_skills_distribution import create_agent_skills_distribution_router
from app.constants.agent_skill_admission import CISCO_SKILL_SCANNER, ScanStatus, Severity
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.middleware.authorship import AuthorshipContextMiddleware
from app.services import agent_skill_distribution as distribution
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.skill_scan_core_double import CoreDouble, Outcome, findings

BASE = "/v1/admin/agent-skills"
POLICY = "/v1/admin/skill-admission/policy"
PUBLISHER = [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_PUBLISH]
UPDATER = [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_UPDATE]
MANAGER = [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_ADMISSION_MANAGE]
pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
_n = {"i": 0}


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("skills_mcp_dist"):
        log = BrutorLogger("test-skill-distribution")
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=log), create_agent_skills_admission_router(logger=log),
             create_agent_skills_distribution_router(logger=log)], database_url=url)
        harness.app.add_middleware(AuthorshipContextMiddleware)
        # The Core Gateway's scan worker, which settles what is queued (and
        # writes the evidence: the database forgets the clearance).
        harness.core = CoreDouble(harness.engine)
        yield harness
        harness.close()


@pytest.fixture()
def scanner(h):
    """The core's scan worker; its runner answers `outcome` (clean)."""
    h.core.outcome = Outcome()
    h.core.outcomes.clear()
    return h.core


def _scan(h, sid, outcome=None):
    """Queue the version's scans and let the core's worker settle them."""
    r = h.client.post(f"{BASE}/{sid}/scans", json={}, headers=h.headers("t1"))
    assert r.status_code == 202, r.text
    h.core.run(sid, outcome)


def _name() -> str:
    _n["i"] += 1
    return f"dist-skill-{_n['i']}"


def _published_manual(h) -> dict:
    r = h.client.post(BASE, json={"name": _name(), "description": "does a thing",
                                  "skill_md_content": "# Thing\n\nDo it."}, headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    sid = r.json()["skill"]["id"]
    r = h.client.post(f"{BASE}/{sid}/publish", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.json()["skill"]


def _published_zip(h) -> dict:
    name = _name()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(f"{name}/SKILL.md", f"---\nname: {name}\ndescription: imported thing\n---\n# Imported\n")
        z.writestr(f"{name}/scripts/run.py", "print('hi')\n")
    r = h.client.post(f"{BASE}/import", files=[("files", ("skills.zip", buf.getvalue(), "application/zip"))],
                      headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    sid = next(x["skill_id"] for x in r.json()["results"] if x["status"] == "imported")
    assert h.client.post(f"{BASE}/{sid}/validate", headers=h.headers("t1")).json()["valid"]
    _scan(h, sid)
    r = h.client.post(f"{BASE}/{sid}/publish", headers=h.limited_headers("t1", PUBLISHER, username="dist_reviewer"))
    assert r.status_code == 200, r.text
    # An imported version is created off; the operator turns it on.
    r = h.client.patch(f"{BASE}/{sid}", json={"enabled": True}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.json()["skill"]


def _put(h, sid, enabled, headers=None):
    return h.client.put(f"{BASE}/{sid}/distribution", json={"enabled": enabled},
                        headers=headers or h.limited_headers("t1", PUBLISHER))


def _state(h, sid) -> dict:
    r = h.client.get(f"{BASE}/{sid}/distribution", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.json()


def _clearance_row(h, sid):
    with h.engine.begin() as c:
        return c.execute(text("SELECT admitted, content_hash, policy_version, valid_until "
                              "FROM agent_skill_distribution_clearances WHERE skill_id = :s"), {"s": sid}).first()


# --------------------------------------------------------------------------- the switch


def test_distribution_is_off_by_default_and_nothing_is_cleared(h):
    skill = _published_manual(h)
    assert skill["distribution_enabled"] is False
    state = _state(h, skill["id"])
    assert state["distribution_enabled"] is False and state["distributable"] is False
    assert state["blocked_by"] == ["distribution_off"]
    assert state["clearance"] is None
    assert _clearance_row(h, skill["id"]) is None


def test_the_old_export_switch_is_gone_from_create_and_update(h):
    r = h.client.post(BASE, json={"name": _name(), "description": "d", "skill_md_content": "# x",
                                  "allow_local_export": True}, headers=h.headers("t1"))
    assert r.status_code == 422, r.text
    skill = _published_manual(h)
    r = h.client.patch(f"{BASE}/{skill['id']}", json={"allow_local_export": True}, headers=h.headers("t1"))
    assert r.status_code == 422, r.text
    r = h.client.patch(f"{BASE}/{skill['id']}", json={"distribution_enabled": True}, headers=h.headers("t1"))
    assert r.status_code == 422, r.text


def test_switching_needs_the_publish_permission(h):
    skill = _published_manual(h)
    r = _put(h, skill["id"], True, headers=h.limited_headers("t1", UPDATER))
    assert r.status_code == 403 and "agent_skill:publish" in r.text
    assert _put(h, skill["id"], True).status_code == 200


def test_a_hand_written_version_is_cleared_with_no_time_bound(h):
    skill = _published_manual(h)
    state = _put(h, skill["id"], True).json()
    assert state["distribution_enabled"] is True and state["distributable"] is True, state
    c = state["clearance"]
    assert c["admitted"] is True and c["content_hash"] == skill["content_hash"]
    assert c["valid_until"] is None and c["refused"] == []
    assert state["mcp_limits"] == {"resources": 1, "bytes": state["mcp_limits"]["bytes"], "max_resources": 512,
                                   "max_bytes": 16 * 1024 * 1024, "within": True}
    off = _put(h, skill["id"], False).json()
    assert off["distributable"] is False and off["clearance"] is None
    assert _clearance_row(h, skill["id"]) is None


def test_a_draft_holds_no_clearance(h):
    r = h.client.post(BASE, json={"name": _name(), "description": "d", "skill_md_content": "# x"},
                      headers=h.headers("t1"))
    sid = r.json()["skill"]["id"]
    state = _put(h, sid, True).json()
    assert state["clearance"] is None and "not_published" in state["blocked_by"]


# --------------------------------------------------------------------------- admission


def test_an_imported_version_is_cleared_until_its_evidence_ages_out(h, scanner):
    skill = _published_zip(h)
    state = _put(h, skill["id"], True).json()
    assert state["distributable"] is True, state
    until = datetime.fromisoformat(state["clearance"]["valid_until"])
    assert timedelta(days=29) < until - datetime.now(timezone.utc) <= timedelta(days=30)


def test_new_evidence_forgets_the_clearance_and_findings_block_distribution(h, scanner):
    skill = _published_zip(h)
    assert _put(h, skill["id"], True).json()["distributable"] is True
    # The gateway's scan worker records the evidence: the trigger is the
    # database's, whoever writes it.
    _scan(h, skill["id"], findings(Severity.HIGH))
    assert _clearance_row(h, skill["id"]) is None
    state = _state(h, skill["id"])
    assert state["distributable"] is False and state["blocked_by"] == ["admission_blocks"]
    assert state["clearance"]["admitted"] is False
    assert {"requirement": "scanner:cisco-skill-scanner", "state": "findings"}.items() <= \
        state["clearance"]["refused"][0].items()


def test_a_required_scanners_failure_blocks_distribution(h, scanner):
    skill = _published_zip(h)
    assert _put(h, skill["id"], True).json()["distributable"] is True
    _scan(h, skill["id"], Outcome.failure(ScanStatus.TIMEOUT, "timeout"))
    assert _state(h, skill["id"])["blocked_by"] == ["admission_blocks"]


def test_an_exception_clears_and_its_revocation_blocks_again(h, scanner):
    skill = _published_zip(h)
    _put(h, skill["id"], True)
    _scan(h, skill["id"], Outcome.failure(ScanStatus.TIMEOUT, "timeout"))
    expires = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    r = h.client.post(f"{BASE}/{skill['id']}/admission/exceptions",
                      json={"scanner_id": CISCO_SKILL_SCANNER, "kind": "scanner_failure", "reason": "known outage",
                            "expires_at": expires},
                      headers=h.limited_headers("t1", MANAGER, username="dist_granter"))
    assert r.status_code in (200, 201), r.text
    row = _clearance_row(h, skill["id"])
    assert row is not None and row.admitted is True
    assert row.valid_until <= datetime.now(timezone.utc) + timedelta(days=5)
    exc_id = r.json().get("id") or r.json()["exception"]["id"]
    r = h.client.post(f"{BASE}/{skill['id']}/admission/exceptions/{exc_id}/revoke", json={"reason": "fixed"},
                      headers=h.limited_headers("t1", MANAGER, username="dist_granter"))
    assert r.status_code == 200, r.text
    assert _clearance_row(h, skill["id"]).admitted is False


def test_a_new_policy_version_decides_every_clearance_of_the_tenant_again(h, scanner):
    skill = _published_manual(h)
    _put(h, skill["id"], True)
    before = _clearance_row(h, skill["id"])
    cur = h.client.get(POLICY, headers=h.headers("t1")).json()
    pol = cur["policy"]
    pol["trusted_origins"] = [o for o in pol["trusted_origins"] if o != "manual"]
    r = h.client.put(POLICY, json={"expected_version": cur["version"], "policy": pol, "reason": "no manual"},
                     headers=h.limited_headers("t1", MANAGER))
    assert r.status_code == 200, r.text
    after = _clearance_row(h, skill["id"])
    assert after.policy_version == before.policy_version + 1 and after.admitted is False
    pol["trusted_origins"] = sorted(set(pol["trusted_origins"]) | {"manual"})
    r = h.client.put(POLICY, json={"expected_version": r.json()["version"], "policy": pol, "reason": "back"},
                     headers=h.limited_headers("t1", MANAGER))
    assert r.status_code == 200, r.text
    assert _clearance_row(h, skill["id"]).admitted is True


def test_a_clearance_of_other_scanner_versions_is_forgotten_at_start_up(h):
    skill = _published_manual(h)
    _put(h, skill["id"], True)
    with h.engine.begin() as c:
        c.execute(text("UPDATE agent_skill_distribution_clearances SET scanner_versions = '{\"x\": \"1\"}' "
                       "WHERE skill_id = :s"), {"s": skill["id"]})
    h.seed(lambda s: distribution.forget_other_scanner_pins(s))
    assert _clearance_row(h, skill["id"]) is None
    # Reading the state decides it again.
    assert _state(h, skill["id"])["distributable"] is True


def test_the_clearance_check_constraint_refuses_a_bad_digest(h):
    skill = _published_manual(h)
    _put(h, skill["id"], True)
    with pytest.raises(Exception):
        with h.engine.begin() as c:
            c.execute(text("UPDATE agent_skill_distribution_clearances SET content_hash = 'XYZ' "
                           "WHERE skill_id = :s"), {"s": skill["id"]})


def test_a_new_version_copies_the_switch_but_not_the_clearance(h):
    skill = _published_manual(h)
    _put(h, skill["id"], True)
    r = h.client.post(f"{BASE}/{skill['id']}/versions", json={"version": "1.1.0"}, headers=h.headers("t1"))
    assert r.status_code in (200, 201), r.text
    new = r.json()["skill"]
    assert new["distribution_enabled"] is True
    assert _clearance_row(h, new["id"]) is None
    r = h.client.post(f"{BASE}/{new['id']}/publish", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert _clearance_row(h, new["id"]).admitted is True


def test_every_switch_is_audited(h):
    skill = _published_manual(h)
    _put(h, skill["id"], True)
    with h.engine.begin() as c:
        rows = c.execute(text("SELECT action FROM tenant_admin_audit_logs WHERE resource_id = :s"),
                         {"s": skill["id"]}).scalars().all()
    assert "agent_skill_distribution_update" in rows


def _records(h, resource_id: str, action: str) -> list:
    """The details of every admin audit record of `action` on `resource_id`, oldest first."""
    with h.engine.begin() as c:
        rows = c.execute(text("SELECT details FROM tenant_admin_audit_logs WHERE resource_id = :r AND action = :a "
                              "ORDER BY timestamp, id"), {"r": resource_id, "a": action}).scalars().all()
    return [r if isinstance(r, dict) else json.loads(r) for r in rows]


def test_the_records_of_the_switch_and_of_a_decision_hold_the_state_before_and_after(h, scanner):
    skill = _published_manual(h)
    assert _put(h, skill["id"], True).status_code == 200
    (switch,) = _records(h, skill["id"], "agent_skill_distribution_update")
    assert switch["before"] == {"skill_id": skill["id"], "distribution_enabled": False, "clearance": None}
    assert switch["after"]["distribution_enabled"] is True
    assert switch["after"]["clearance"]["admitted"] is True
    assert switch["after"]["clearance"]["content_hash"] == skill["content_hash"]
    assert switch["changes"]["distribution_enabled"] == {"before": False, "after": True}
    r = h.client.post(f"{BASE}/{skill['id']}/distribution/evaluate", headers=h.limited_headers("t1", PUBLISHER))
    assert r.status_code == 200, r.text
    (decision,) = _records(h, skill["id"], "agent_skill_distribution_evaluate")
    assert decision["before"]["clearance"] == switch["after"]["clearance"]
    assert decision["after"]["clearance"]["decided_at"] >= decision["before"]["clearance"]["decided_at"]
    assert _put(h, skill["id"], False).status_code == 200
    _on, off = _records(h, skill["id"], "agent_skill_distribution_update")
    assert off["before"]["distribution_enabled"] is True and off["before"]["clearance"] is not None
    assert off["after"] == {"skill_id": skill["id"], "distribution_enabled": False, "clearance": None}


def test_the_records_of_scans_and_exceptions_hold_the_state_before_and_after(h, scanner):
    skill = _published_zip(h)
    scans = _records(h, skill["id"], "agent_skill_scan")
    assert scans and all(s["before"] is None for s in scans)
    assert {s["after"]["content_hash"] for s in scans} == {skill["content_hash"]}
    assert all(s["after"]["id"] == s["scan_request_id"] for s in scans)
    expires = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    granter = h.limited_headers("t1", MANAGER, username="dist_granter")
    r = h.client.post(f"{BASE}/{skill['id']}/admission/exceptions",
                      json={"scanner_id": CISCO_SKILL_SCANNER, "kind": "scanner_failure", "reason": "known outage",
                            "expires_at": expires}, headers=granter)
    assert r.status_code == 201, r.text
    exc_id = r.json()["exception"]["id"]
    (grant,) = _records(h, skill["id"], "agent_skill_admission_exception_grant")
    assert grant["before"] is None
    assert grant["after"]["id"] == exc_id and grant["after"]["reason"] == "known outage"
    r = h.client.post(f"{BASE}/{skill['id']}/admission/exceptions/{exc_id}/revoke", json={"reason": "fixed"},
                      headers=granter)
    assert r.status_code == 200, r.text
    (revoke,) = _records(h, skill["id"], "agent_skill_admission_exception_revoke")
    assert revoke["before"]["id"] == exc_id and revoke["before"]["revoked_at"] is None
    assert revoke["after"]["revoked_at"] is not None and revoke["after"]["revoke_reason"] == "fixed"
    assert set(revoke["changes"]) >= {"revoked_at", "revoke_reason"}


def test_the_record_of_a_policy_change_holds_the_policy_before_and_after(h):
    cur = h.client.get(POLICY, headers=h.headers("t1")).json()
    pol = dict(cur["policy"])
    pol["max_exception_days"] = cur["policy"]["max_exception_days"] - 1
    r = h.client.put(POLICY, json={"expected_version": cur["version"], "policy": pol, "reason": "shorter"},
                     headers=h.limited_headers("t1", MANAGER))
    assert r.status_code == 200, r.text
    new = r.json()
    (rec,) = _records(h, f"skill-admission-policy:{new['version']}", "agent_skill_admission_policy_update")
    assert rec["before"]["version"] == cur["version"] and rec["after"]["version"] == new["version"]
    assert rec["before"]["policy"]["max_exception_days"] == cur["policy"]["max_exception_days"]
    assert rec["after"]["policy"]["max_exception_days"] == pol["max_exception_days"]
    assert rec["changes"]["version"] == {"before": cur["version"], "after": new["version"]}
    assert rec["reason"] == "shorter"


# --------------------------------------------------------------------------- the tenant's Beta flag


@pytest.fixture()
def tenant_h():
    from app.api.v1.endpoints.admin.tenant_settings import create_tenant_settings_router

    harness = build_admin_harness([create_tenant_settings_router(BrutorLogger("test-skills-mcp-flag"))],
                                  logger_name="test-skills-mcp-flag")
    yield harness
    harness.close()


def test_the_mcp_skills_extension_is_off_by_default_and_switched_by_the_tenant(tenant_h):
    h = tenant_h
    got = h.client.get("/v1/admin/tenants/current", headers=h.headers("t1"))
    assert got.status_code == 200, got.text
    assert got.json()["skills_mcp_extension"] is False
    r = h.client.patch("/v1/admin/tenants/current", json={"skills_mcp_extension": True}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert r.json()["skills_mcp_extension"] is True
    assert h.client.patch("/v1/admin/tenants/current", json={"skills_mcp_extension": None},
                          headers=h.headers("t1")).status_code == 422
    assert h.client.patch("/v1/admin/tenants/current", json={"skills_mcp_extension": "yes"},
                          headers=h.headers("t1")).status_code == 422
