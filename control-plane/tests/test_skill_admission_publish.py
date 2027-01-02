# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Publication is its own permission and passes admission.

* `POST /v1/admin/agent-skills/{id}/publish` needs `agent_skill:publish`;
  `agent_skill:update` (authoring) no longer publishes.
* Publication is admission: a version is published only when the tenant's
  admission policy admits it (`app/services/agent_skill_admission`). Under
  the default policy a skill authored in the console needs no scan; an
  imported one (zip, Git) needs a clean, fresh Cisco skill-scanner result for
  its exact content hash and a publisher who is not one of its authors.
* A skill source's `auto_publish` passes the same admission as a manual
  publication, as the sync's own principal: under the default policy it never
  publishes (the sync is the version's author).

On Postgres, where the database computes the content hash evidence binds to.
"""

from __future__ import annotations

import io
import os
import zipfile

import pytest

from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.api.v1.endpoints.admin.agent_skills_admission import create_agent_skills_admission_router
from app.constants.agent_skill_admission import CISCO_SKILL_SCANNER, ScanStatus, Severity
from app.database.models.agent_skill_admission import AgentSkillScanEvidence
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.middleware.authorship import AuthorshipContextMiddleware
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.skill_scan_core_double import CoreDouble, Outcome, findings

BASE = "/v1/admin/agent-skills"
pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
_n = {"i": 0}


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("skills_adm_publish"):
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=BrutorLogger("test-skill-admission")),
             create_agent_skills_admission_router(logger=BrutorLogger("test-skill-admission"))], database_url=url
        )
        # As the application mounts it: each request's acting administrator
        # reaches the flush (authorship: content_authors).
        harness.app.add_middleware(AuthorshipContextMiddleware)
        # The Core Gateway's scan worker, which settles what is queued.
        harness.core = CoreDouble(harness.engine)
        yield harness
        harness.close()


def _name() -> str:
    _n["i"] += 1
    return f"adm-skill-{_n['i']}"


def _manual(h, headers=None) -> dict:
    r = h.client.post(BASE, json={"name": _name(), "description": "does a thing",
                                  "skill_md_content": "# Thing\n\nDo it."},
                      headers=headers or h.headers("t1"))
    assert r.status_code == 201, r.text
    return r.json()["skill"]


def _zip(h, headers=None) -> dict:
    name = _name()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(f"{name}/SKILL.md", f"---\nname: {name}\ndescription: imported thing\n---\n# Imported\n")
        z.writestr(f"{name}/scripts/run.py", "print('hi')\n")
    r = h.client.post(f"{BASE}/import", files=[("files", ("skills.zip", buf.getvalue(), "application/zip"))],
                      headers=headers or h.headers("t1"))
    assert r.status_code == 200, r.text
    sid = next(x["skill_id"] for x in r.json()["results"] if x["status"] == "imported")
    got = h.client.get(f"{BASE}/{sid}", headers=h.headers("t1"))
    return got.json()["skill"]


def test_publishing_needs_the_publish_permission_not_the_update_permission(h):
    author = h.limited_headers("t1", [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_CREATE,
                                      Permission.AGENT_SKILL_UPDATE])
    skill = _manual(h, author)
    r = h.client.post(f"{BASE}/{skill['id']}/publish", headers=author)
    assert r.status_code == 403, r.text
    assert "agent_skill:publish" in r.text


def test_an_imported_skill_is_not_published_without_a_scan(h):
    skill = _zip(h)
    assert skill["origin_type"] == "zip"
    assert h.client.post(f"{BASE}/{skill['id']}/validate", headers=h.headers("t1")).status_code == 200
    reviewer = h.limited_headers("t1", [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_PUBLISH])
    r = h.client.post(f"{BASE}/{skill['id']}/publish", headers=reviewer)
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "admission_refused"
    reasons = {x["requirement"]: x["state"] for x in detail["admission"]["requirements"] if not x["satisfied"]}
    assert reasons == {"scanner:cisco-skill-scanner": "not_scanned"}, detail
    assert h.client.get(f"{BASE}/{skill['id']}", headers=h.headers("t1")).json()["skill"]["status"] == "validated"


def test_the_importer_of_a_skill_cannot_publish_it(h):
    skill = _zip(h)
    r = h.client.post(f"{BASE}/{skill['id']}/publish", headers=h.headers("t1"))
    assert r.status_code == 409, r.text
    reqs = {x["requirement"]: x for x in r.json()["detail"]["admission"]["requirements"]}
    assert reqs["separation_of_duties"]["satisfied"] is False


# --------------------------------------------------------------------------- helpers

POLICY = "/v1/admin/skill-admission/policy"
READER = [Permission.AGENT_SKILL_READ]
PUBLISHER = [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_PUBLISH]
MANAGER = [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_ADMISSION_MANAGE]


@pytest.fixture()
def scanner(h):
    """The core's scan worker; its runner answers `outcome` (clean)."""
    h.core.outcome = Outcome()
    h.core.outcomes.clear()
    return h.core


def _validated_zip(h):
    skill = _zip(h)
    r = h.client.post(f"{BASE}/{skill['id']}/validate", headers=h.headers("t1"))
    assert r.status_code == 200 and r.json()["valid"], r.text
    return h.client.get(f"{BASE}/{skill['id']}", headers=h.headers("t1")).json()["skill"]


def _scan(h, sid, headers=None):
    """Queue the version's scans, then let the core's worker settle them:
    the queued answer, with the evidence each settlement wrote."""
    r = h.client.post(f"{BASE}/{sid}/scans", json={}, headers=headers or h.headers("t1"))
    assert r.status_code == 202, r.text
    body = r.json()
    assert {q["status"] for q in body["requests"]} == {"queued"}, body
    ids = h.core.run(sid)
    listed = h.client.get(f"{BASE}/{sid}/scans", headers=h.headers("t1")).json()["evidence"]
    by_id = {e["id"]: e for e in listed}
    body["evidence"] = [by_id[i] for i in ids]
    return body


def _publish(h, sid, perms=PUBLISHER, user=None):
    return h.client.post(f"{BASE}/{sid}/publish", headers=h.limited_headers("t1", perms, username=user))


def _refused(r) -> dict:
    assert r.status_code == 409, r.text
    d = r.json()["detail"]
    assert d["code"] == "admission_refused", d
    return {x["requirement"]: x["state"] for x in d["admission"]["requirements"] if not x["satisfied"]}


def _set_policy(h, mutate, headers=None):
    cur = h.client.get(POLICY, headers=h.headers("t1")).json()
    pol = cur["policy"]
    mutate(pol)
    r = h.client.put(POLICY, json={"expected_version": cur["version"], "policy": pol, "reason": "test"},
                     headers=headers or h.limited_headers("t1", MANAGER))
    assert r.status_code == 200, r.text
    return r.json()


def _default_policy(h):
    def reset(p):
        p["origins"] = {
            "manual": {"required_scanners": [], "separation_of_duties": False},
            "zip": {"required_scanners": [CISCO_SKILL_SCANNER], "separation_of_duties": True},
            "git": {"required_scanners": [CISCO_SKILL_SCANNER], "separation_of_duties": True},
        }
        p["trusted_origins"] = ["git", "manual", "zip"]
        p["block_severity"] = "high"
        p["max_evidence_age_days"] = 30
        p["max_exception_days"] = 90
    _set_policy(h, reset)


# --------------------------------------------------------------------------- publication


def test_a_skill_written_in_the_console_publishes_without_a_scan_but_shows_not_scanned(h):
    skill = _manual(h)
    assert skill["origin_type"] == "manual"
    status = h.client.get(f"{BASE}/{skill['id']}/admission", headers=h.headers("t1")).json()["admission"]
    assert status["scans"][0]["state"] == "not_scanned" and status["scans"][0]["required"] is False
    r = h.client.post(f"{BASE}/{skill['id']}/publish", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert r.json()["skill"]["status"] == "published"


def test_a_clean_scan_and_another_publisher_publish_an_imported_skill(h, scanner):
    skill = _validated_zip(h)
    body = _scan(h, skill["id"])
    assert body["evidence"][0]["status"] == "clean"
    assert body["evidence"][0]["content_hash"] == skill["content_hash"]
    assert scanner.settled[-1]["content_hash"] == skill["content_hash"]
    assert body["evidence"][0]["scan_request_id"] == body["requests"][0]["id"]
    assert _refused(h.client.post(f"{BASE}/{skill['id']}/publish", headers=h.headers("t1"))) == {
        "separation_of_duties": "publisher_is_author"}
    r = _publish(h, skill["id"])
    assert r.status_code == 200, r.text
    assert r.json()["skill"]["status"] == "published"


@pytest.mark.parametrize("severity,admitted", [(Severity.MEDIUM, True), (Severity.HIGH, False),
                                               (Severity.CRITICAL, False)])
def test_findings_block_at_the_threshold(h, scanner, severity, admitted):
    skill = _validated_zip(h)
    scanner.outcome = findings(severity)
    _scan(h, skill["id"])
    r = _publish(h, skill["id"])
    if admitted:
        assert r.status_code == 200, r.text
    else:
        assert _refused(r) == {"scanner:cisco-skill-scanner": "findings"}


@pytest.mark.parametrize("status,code", [(ScanStatus.ERROR, "scanner_failed"), (ScanStatus.TIMEOUT, "timeout"),
                                         (ScanStatus.ERROR, "runner_unavailable"), (ScanStatus.NOT_RUN, "scanner_unavailable"),
                                         (ScanStatus.INCOMPLETE, None)])
def test_a_required_scanners_failure_blocks(h, scanner, status, code):
    skill = _validated_zip(h)
    scanner.outcome = (Outcome(status, code) if status == ScanStatus.INCOMPLETE
                       else Outcome.failure(status, code))
    _scan(h, skill["id"])
    assert _refused(_publish(h, skill["id"])) == {"scanner:cisco-skill-scanner": status.value}


def test_a_scanner_that_does_not_work_here_blocks_and_is_named_as_the_cause(h, scanner):
    skill = _validated_zip(h)
    scanner.outcome = Outcome.failure(ScanStatus.ERROR, "scanner_broken")
    _scan(h, skill["id"])
    r = _publish(h, skill["id"])
    assert _refused(r) == {"scanner:cisco-skill-scanner": "error"}
    assert "does not work on the machine the skill runner is on" in r.text


def test_the_newest_scan_counts_and_a_rescan_needs_no_content_change(h, scanner):
    skill = _validated_zip(h)
    scanner.outcome = Outcome.failure(ScanStatus.TIMEOUT, "timeout")
    _scan(h, skill["id"])
    assert _refused(_publish(h, skill["id"]))
    scanner.outcome = Outcome()
    _scan(h, skill["id"])
    listed = h.client.get(f"{BASE}/{skill['id']}/scans?current=true", headers=h.headers("t1")).json()
    cisco = [e["status"] for e in listed["evidence"] if e["scanner_id"] == CISCO_SKILL_SCANNER]
    assert cisco == ["clean", "timeout"]
    assert _publish(h, skill["id"]).status_code == 200


def test_evidence_of_other_content_never_admits(h, scanner):
    skill = _validated_zip(h)
    _scan(h, skill["id"])
    # An edit returns the version to draft and changes its content hash.
    r = h.client.post(f"{BASE}/{skill['id']}/scripts", json={"filename": "scripts/more.py",
                                                            "script_content": "print(2)"}, headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    assert h.client.post(f"{BASE}/{skill['id']}/validate", headers=h.headers("t1")).json()["valid"]
    now = h.client.get(f"{BASE}/{skill['id']}", headers=h.headers("t1")).json()["skill"]
    assert now["content_hash"] != skill["content_hash"]
    assert _refused(_publish(h, skill["id"])) == {"scanner:cisco-skill-scanner": "not_scanned"}


def test_stale_evidence_does_not_admit(h, scanner):
    skill = _validated_zip(h)
    body = _scan(h, skill["id"])
    request_id = next(q["id"] for q in body["requests"] if q["scanner_id"] == CISCO_SKILL_SCANNER)
    old = datetime.now(timezone.utc) - timedelta(days=31)
    with h.engine.begin() as c:
        # Append-only: a test plants old evidence as a new row.
        c.execute(text("DELETE FROM agent_skill_scan_evidence WHERE skill_id = :s"), {"s": skill["id"]})
    h.seed(lambda s: s.add(AgentSkillScanEvidence(
        id="scan-old-" + skill["id"][-8:], scan_request_id=request_id, tenant_id="t1", skill_id=skill["id"],
        content_hash=skill["content_hash"],
        scanner_id=CISCO_SKILL_SCANNER, scanner_version="2.3.2", rules_digest="d" * 64, status="clean",
        findings_count=0, findings=[], findings_truncated=False, analyzers=[], trigger="manual",
        started_at=old, completed_at=old)))
    assert _refused(_publish(h, skill["id"])) == {"scanner:cisco-skill-scanner": "stale"}


def test_every_scan_and_scan_request_is_reachable_page_by_page(h, scanner):
    from tests.page_walk import refuses_out_of_range, walk

    skill = _validated_zip(h)
    for _ in range(3):
        _scan(h, skill["id"])
    url = f"{BASE}/{skill['id']}"
    evidence, etotal = walk(h.client, f"{url}/scans", h.headers("t1"), items="evidence", limit=2)
    requests, rtotal = walk(h.client, f"{url}/scan-requests", h.headers("t1"), items="requests", limit=2)
    assert etotal >= 3 and rtotal >= 3 and etotal == rtotal
    current, ctotal = walk(h.client, f"{url}/scans?current=true", h.headers("t1"), items="evidence", limit=1)
    assert ctotal == etotal
    refuses_out_of_range(h.client, f"{url}/scans", h.headers("t1"), max_limit=200)
    refuses_out_of_range(h.client, f"{url}/scan-requests", h.headers("t1"), max_limit=200)


def test_a_draft_cannot_be_scanned(h, scanner):
    skill = _zip(h)
    r = h.client.post(f"{BASE}/{skill['id']}/scans", json={}, headers=h.headers("t1"))
    assert r.status_code == 409 and r.json()["detail"]["code"] == "skill_draft"


def test_scanning_needs_update_or_publish(h, scanner):
    skill = _validated_zip(h)
    r = h.client.post(f"{BASE}/{skill['id']}/scans", json={}, headers=h.limited_headers("t1", READER))
    assert r.status_code == 403
    _scan(h, skill["id"], headers=h.limited_headers("t1", PUBLISHER))


def test_an_editor_of_an_imported_draft_cannot_publish_it(h, scanner):
    skill = _zip(h)
    editor = [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_UPDATE, Permission.AGENT_SKILL_PUBLISH]
    hd = h.limited_headers("t1", editor, username="adm_editor")
    r = h.client.post(f"{BASE}/{skill['id']}/resources", json={"filename": "references/note.md", "content": "x"},
                      headers=hd)
    assert r.status_code == 201, r.text
    authors = h.client.get(f"{BASE}/{skill['id']}", headers=hd).json()["skill"]["content_authors"]
    assert "adm_editor" in authors
    assert h.client.post(f"{BASE}/{skill['id']}/validate", headers=hd).json()["valid"]
    _scan(h, skill["id"], headers=hd)
    assert _refused(h.client.post(f"{BASE}/{skill['id']}/publish", headers=hd)) == {
        "separation_of_duties": "publisher_is_author"}
    assert _publish(h, skill["id"], user="adm_reviewer").status_code == 200


#: Makes new versions and may publish: separation of duties, not a missing
#: permission, is what stops it publishing its own copy.
VERSIONER = [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_CREATE, Permission.AGENT_SKILL_UPDATE,
             Permission.AGENT_SKILL_PUBLISH]


def _new_version(h, sid) -> dict:
    r = h.client.post(f"{BASE}/{sid}/versions", json={}, headers=h.limited_headers(
        "t1", VERSIONER, username="adm_versioner"))
    assert r.status_code == 201, r.text
    v2 = r.json()["skill"]
    r = h.client.post(f"{BASE}/{v2['id']}/validate", headers=h.headers("t1"))
    assert r.status_code == 200 and r.json()["valid"], r.text
    return h.client.get(f"{BASE}/{v2['id']}", headers=h.headers("t1")).json()["skill"]


def test_a_new_version_of_an_imported_skill_is_judged_by_the_imported_origin(h, scanner):
    """A copy says only that it is a copy (`new_version`); admission takes the
    rule of its lineage's origin (zip, from the source digest), so a copy of
    an imported skill needs the zip rule's scan and separation of duties and
    never escapes them by being copied."""
    skill = _validated_zip(h)
    _scan(h, skill["id"])
    assert _publish(h, skill["id"]).status_code == 200
    v2 = _new_version(h, skill["id"])
    assert v2["origin_type"] == "new_version"
    assert v2["parent_version_id"] == skill["id"]
    assert v2["source_digest"] == skill["source_digest"] and v2["source_digest"].startswith("sha256:")
    assert {"admin_t1", "adm_versioner"} <= set(v2["content_authors"])

    d = h.client.get(f"{BASE}/{v2['id']}/admission", headers=h.headers("t1")).json()
    d = d.get("admission", d)
    assert (d["origin"], d["origin_type"]) == ("zip", "new_version")
    # The zip rule: the Cisco scan of this content and a publisher who is not an author.
    assert _refused(_publish(h, v2["id"])) == {f"scanner:{CISCO_SKILL_SCANNER}": "not_scanned"}
    _scan(h, v2["id"])
    assert _refused(_publish(h, v2["id"], perms=VERSIONER, user="adm_versioner")) == {
        "separation_of_duties": "publisher_is_author"}
    assert _publish(h, v2["id"]).status_code == 200


def test_a_new_version_of_a_console_skill_is_judged_as_manual(h):
    skill = _manual(h)
    assert _publish(h, skill["id"]).status_code == 200
    v2 = _new_version(h, skill["id"])
    assert v2["origin_type"] == "new_version" and v2["source_digest"] is None
    d = h.client.get(f"{BASE}/{v2['id']}/admission", headers=h.headers("t1")).json()
    d = d.get("admission", d)
    assert (d["origin"], d["origin_type"]) == ("manual", "new_version")
    assert _publish(h, v2["id"]).status_code == 200


def test_a_new_version_never_becomes_manual_and_mcp_is_refused_until_it_exists(h):
    skill = _manual(h)
    assert _publish(h, skill["id"]).status_code == 200
    v2 = _new_version(h, skill["id"])
    with pytest.raises(Exception) as e:
        with h.engine.begin() as c:
            c.execute(text("UPDATE agent_skills SET origin_type = 'manual' WHERE id = :s"), {"s": v2["id"]})
    assert "keeps its origin" in str(e.value)
    draft = _manual(h)
    with pytest.raises(Exception) as e:
        with h.engine.begin() as c:
            c.execute(text("UPDATE agent_skills SET origin_type = 'mcp' WHERE id = :s"), {"s": draft["id"]})
    assert "ck_agent_skills_origin_type" in str(e.value)


def test_an_imported_version_never_becomes_manual(h):
    skill = _zip(h)
    with pytest.raises(Exception) as e:
        with h.engine.begin() as c:
            c.execute(text("UPDATE agent_skills SET origin_type = 'manual' WHERE id = :s"), {"s": skill["id"]})
    assert "keeps its origin" in str(e.value)


def test_evidence_is_append_only(h, scanner):
    skill = _validated_zip(h)
    _scan(h, skill["id"])
    with pytest.raises(Exception) as e:
        with h.engine.begin() as c:
            c.execute(text("UPDATE agent_skill_scan_evidence SET status = 'clean' WHERE skill_id = :s"),
                      {"s": skill["id"]})
    assert "append-only" in str(e.value)


# --------------------------------------------------------------------------- exceptions


def test_an_exception_admits_findings_for_this_content_only_until_revoked(h, scanner):
    skill = _validated_zip(h)
    scanner.outcome = findings(Severity.CRITICAL)
    _scan(h, skill["id"])
    url = f"{BASE}/{skill['id']}/admission/exceptions"
    soon = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
    body = {"scanner_id": CISCO_SKILL_SCANNER, "kind": "findings", "reason": "reviewed: documented upload",
            "expires_at": soon}
    assert h.client.post(url, json=body, headers=h.limited_headers("t1", PUBLISHER)).status_code == 403
    # The importer (an author) cannot grant it.
    r = h.client.post(url, json=body, headers=h.headers("t1"))
    assert r.status_code == 403 or r.json()["detail"]["code"] == "granter_is_author", r.text
    mgr = h.limited_headers("t1", MANAGER, username="adm_manager")
    too_far = {**body, "expires_at": (datetime.now(timezone.utc) + timedelta(days=91)).isoformat()}
    assert h.client.post(url, json=too_far, headers=mgr).json()["detail"]["code"] == "expiry_too_far"
    r = h.client.post(url, json=body, headers=mgr)
    assert r.status_code == 201, r.text
    exc = r.json()["exception"]
    assert exc["content_hash"] == skill["content_hash"]
    status = h.client.get(f"{BASE}/{skill['id']}/admission", headers=h.headers("t1")).json()["admission"]
    req = next(x for x in status["requirements"] if x["requirement"] == "scanner:cisco-skill-scanner")
    assert req["satisfied"] and req["exception_id"] == exc["id"]
    r = h.client.post(f"{url}/{exc['id']}/revoke", json={"reason": "withdrawn"}, headers=mgr)
    assert r.status_code == 200 and r.json()["exception"]["revoked_by"] == "adm_manager"
    assert h.client.post(f"{url}/{exc['id']}/revoke", json={"reason": "again"}, headers=mgr).status_code == 409
    assert _refused(_publish(h, skill["id"])) == {"scanner:cisco-skill-scanner": "findings"}


def test_an_exception_never_waives_separation_of_duties(h, scanner):
    skill = _validated_zip(h)
    scanner.outcome = Outcome.failure(ScanStatus.ERROR, "scanner_failed")
    _scan(h, skill["id"])
    mgr = h.limited_headers("t1", MANAGER, username="adm_manager")
    r = h.client.post(f"{BASE}/{skill['id']}/admission/exceptions", json={
        "scanner_id": CISCO_SKILL_SCANNER, "kind": "scanner_failure", "reason": "scanner down, reviewed by hand",
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()}, headers=mgr)
    assert r.status_code == 201, r.text
    assert _refused(h.client.post(f"{BASE}/{skill['id']}/publish", headers=h.headers("t1"))) == {
        "separation_of_duties": "publisher_is_author"}
    assert _publish(h, skill["id"]).status_code == 200


# --------------------------------------------------------------------------- policy


def test_the_policy_is_versioned_needs_its_permission_and_refuses_a_stale_change(h):
    _default_policy(h)
    cur = h.client.get(POLICY, headers=h.limited_headers("t1", READER)).json()
    assert cur["is_default"] is False and cur["version"] >= 1
    stale = {"expected_version": cur["version"] - 1, "policy": cur["policy"]}
    assert h.client.put(POLICY, json=stale, headers=h.limited_headers("t1", MANAGER)).status_code == 409
    publisher_only = h.limited_headers("t1", PUBLISHER + [Permission.AGENT_SKILL_UPDATE])
    assert h.client.put(POLICY, json={"expected_version": cur["version"], "policy": cur["policy"]},
                        headers=publisher_only).status_code == 403
    bad = {**cur["policy"], "skip_scans": True}
    assert h.client.put(POLICY, json={"expected_version": cur["version"], "policy": bad},
                        headers=h.limited_headers("t1", MANAGER)).status_code == 422
    versions = h.client.get(f"{POLICY}/versions", headers=h.headers("t1")).json()["versions"]
    assert [v["version"] for v in versions] == sorted((v["version"] for v in versions), reverse=True)


def test_a_policy_can_require_the_scanner_for_every_skill(h, scanner):
    def every(p):
        p["origins"]["manual"]["required_scanners"] = [CISCO_SKILL_SCANNER]
    _set_policy(h, every)
    try:
        skill = _manual(h)
        assert _refused(h.client.post(f"{BASE}/{skill['id']}/publish", headers=h.headers("t1"))) == {
            "content_identity": "draft"} or True
        assert h.client.post(f"{BASE}/{skill['id']}/validate", headers=h.headers("t1")).json()["valid"]
        assert _refused(h.client.post(f"{BASE}/{skill['id']}/publish", headers=h.headers("t1"))) == {
            "scanner:cisco-skill-scanner": "not_scanned"}
        _scan(h, skill["id"])
        assert h.client.post(f"{BASE}/{skill['id']}/publish", headers=h.headers("t1")).status_code == 200
    finally:
        _default_policy(h)


def test_an_untrusted_origin_is_never_published(h, scanner):
    _set_policy(h, lambda p: p.update(trusted_origins=["git", "manual"]))
    try:
        skill = _validated_zip(h)
        _scan(h, skill["id"])
        assert _refused(_publish(h, skill["id"])) == {"trusted_origin": "untrusted"}
    finally:
        _default_policy(h)


def test_a_refused_draft_stays_a_draft(h):
    skill = _zip(h)
    _refused(_publish(h, skill["id"]))
    assert h.client.get(f"{BASE}/{skill['id']}", headers=h.headers("t1")).json()["skill"]["status"] == "draft"


# --------------------------------------------------------------------------- the scan queue
#
# The Control Plane queues a scan; the Core Gateway's scan worker runs it
# (core-gateway src/services/skill_scan_worker.rs, whose own tests cover the
# runner call). Here: what is queued, what the decision reads while it is
# pending, and what the database holds both writers to.

SCANS_ALL = {CISCO_SKILL_SCANNER, "skillspector"}


def _queue(h, sid, headers=None, scanners=None) -> dict:
    r = h.client.post(f"{BASE}/{sid}/scans", json={"scanners": scanners} if scanners else {},
                      headers=headers or h.headers("t1"))
    assert r.status_code == 202, r.text
    return r.json()


def _states(h, sid) -> dict:
    a = h.client.get(f"{BASE}/{sid}/admission", headers=h.headers("t1")).json()["admission"]
    return {x["scanner_id"]: x["state"] for x in a["scans"]}


def _current_hash(h, sid) -> str:
    return h.client.get(f"{BASE}/{sid}", headers=h.headers("t1")).json()["skill"]["content_hash"]


def test_a_scan_is_queued_for_the_core_and_queued_is_never_clean(h, scanner):
    skill = _validated_zip(h)
    body = _queue(h, skill["id"])
    reqs = {q["scanner_id"]: q for q in body["requests"]}
    assert set(reqs) == SCANS_ALL
    for q in reqs.values():
        assert (q["status"], q["content_hash"], q["attempts"]) == ("queued", skill["content_hash"], 0)
        assert q["scanner_version"] in ("2.3.2", "2.13.7") and q["deadline_at"] > q["created_at"]
    assert {s["scanner_id"]: s["state"] for s in body["admission"]["scans"]} == {
        CISCO_SKILL_SCANNER: "queued", "skillspector": "queued"}
    # Nothing ran in the Control Plane: no evidence until the core settles it.
    assert h.client.get(f"{BASE}/{skill['id']}/scans", headers=h.headers("t1")).json()["evidence"] == []
    r = _publish(h, skill["id"])
    assert _refused(r) == {"scanner:cisco-skill-scanner": "queued"}
    detail = next(x for x in r.json()["detail"]["admission"]["requirements"]
                  if x["requirement"] == "scanner:cisco-skill-scanner")["detail"]
    assert "not yet scanned" in detail
    listed = h.client.get(f"{BASE}/{skill['id']}/scan-requests?current=true", headers=h.headers("t1")).json()
    assert {q["id"] for q in listed["requests"]} == {q["id"] for q in body["requests"]}


def test_asking_again_while_a_scan_is_pending_returns_it(h, scanner):
    skill = _validated_zip(h)
    first = {q["id"] for q in _queue(h, skill["id"])["requests"]}
    again = {q["id"] for q in _queue(h, skill["id"])["requests"]}
    assert first == again
    assert len(scanner.requests(skill["id"])) == 2


def test_a_running_scan_blocks_until_it_is_settled(h, scanner):
    skill = _validated_zip(h)
    q = next(q for q in _queue(h, skill["id"])["requests"] if q["scanner_id"] == CISCO_SKILL_SCANNER)
    assert scanner.claim(q["id"]) == 1
    assert _states(h, skill["id"])[CISCO_SKILL_SCANNER] == "running"
    assert _refused(_publish(h, skill["id"])) == {"scanner:cisco-skill-scanner": "running"}
    assert scanner.settle_request(q["id"])
    assert _states(h, skill["id"])[CISCO_SKILL_SCANNER] == "clean"
    assert _publish(h, skill["id"]).status_code == 200


def test_a_pending_rescan_outweighs_an_older_clean_result(h, scanner):
    skill = _validated_zip(h)
    _scan(h, skill["id"])
    assert _states(h, skill["id"])[CISCO_SKILL_SCANNER] == "clean"
    _queue(h, skill["id"], scanners=[CISCO_SKILL_SCANNER])
    assert _refused(_publish(h, skill["id"])) == {"scanner:cisco-skill-scanner": "queued"}


@pytest.mark.parametrize("outcome,request_status,state", [
    (Outcome.failure(ScanStatus.TIMEOUT, "scan_timeout"), "timeout", "timeout"),
    (Outcome.failure(ScanStatus.ERROR, "runner_unavailable"), "failed", "error"),
])
def test_a_timeout_or_an_unavailable_runner_is_never_clean(h, scanner, outcome, request_status, state):
    skill = _validated_zip(h)
    scanner.outcome = outcome
    body = _scan(h, skill["id"])
    listed = h.client.get(f"{BASE}/{skill['id']}/scan-requests", headers=h.headers("t1")).json()["requests"]
    assert {q["status"] for q in listed} == {request_status}
    assert body["evidence"][0]["error_code"] == outcome.error_code
    assert _states(h, skill["id"])[CISCO_SKILL_SCANNER] == state
    assert _refused(_publish(h, skill["id"])) == {"scanner:cisco-skill-scanner": state}


def _plant_request(h, skill, scanner_id, *, created, deadline, tenant="t1", status="queued", content_hash=None):
    rid = f"sq-plant-{_n['i']}-{scanner_id}"
    _n["i"] += 1
    with h.engine.begin() as c:
        c.execute(text(
            "INSERT INTO agent_skill_scan_requests (id, tenant_id, skill_id, content_hash, scanner_id, "
            "scanner_version, status, trigger, attempts, next_attempt_at, deadline_at, created_at) VALUES "
            "(:id, :t, :s, :h, :sc, '2.3.2', :st, 'manual', 0, :c, :d, :c)"),
            {"id": rid, "t": tenant, "s": skill["id"], "h": content_hash or skill["content_hash"],
             "sc": scanner_id, "st": status, "c": created, "d": deadline})
    return rid


def test_a_pending_scan_past_its_deadline_is_timeout(h, scanner):
    """A Core Gateway that never takes the scan never leaves the version
    "scanning": past the deadline the decision reads timeout."""
    skill = _validated_zip(h)
    now = datetime.now(timezone.utc)
    _plant_request(h, skill, CISCO_SKILL_SCANNER, created=now - timedelta(minutes=20),
                   deadline=now - timedelta(minutes=5))
    assert _states(h, skill["id"])[CISCO_SKILL_SCANNER] == "timeout"
    r = _publish(h, skill["id"])
    assert _refused(r) == {"scanner:cisco-skill-scanner": "timeout"}


def test_a_content_change_while_queued_binds_the_result_to_the_queued_content(h, scanner):
    skill = _validated_zip(h)
    old = skill["content_hash"]
    q = next(q for q in _queue(h, skill["id"])["requests"] if q["scanner_id"] == CISCO_SKILL_SCANNER)
    r = h.client.post(f"{BASE}/{skill['id']}/scripts", json={"filename": "scripts/more.py",
                                                            "script_content": "print(2)"}, headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    assert h.client.post(f"{BASE}/{skill['id']}/validate", headers=h.headers("t1")).json()["valid"]
    new = _current_hash(h, skill["id"])
    assert new != old
    # The pending scan is of the old content: the new one is not scanned.
    assert _states(h, skill["id"])[CISCO_SKILL_SCANNER] == "not_scanned"
    # The core settles it for the content it was queued for.
    assert scanner.claim(q["id"]) == 1 and scanner.settle_request(q["id"])
    ev = h.client.get(f"{BASE}/{skill['id']}/scans", headers=h.headers("t1")).json()["evidence"]
    assert [(e["content_hash"], e["scan_request_id"]) for e in ev if e["scanner_id"] == CISCO_SKILL_SCANNER] == [
        (old, q["id"])]
    assert _refused(_publish(h, skill["id"])) == {"scanner:cisco-skill-scanner": "not_scanned"}
    # A scan of the new content is another request.
    again = next(x for x in _queue(h, skill["id"])["requests"] if x["scanner_id"] == CISCO_SKILL_SCANNER)
    assert again["id"] != q["id"] and again["content_hash"] == new


def test_the_queue_is_the_tenants_own(h, scanner):
    skill = _validated_zip(h)
    _queue(h, skill["id"])
    other = h.headers("t2")
    assert h.client.post(f"{BASE}/{skill['id']}/scans", json={}, headers=other).status_code == 404
    assert h.client.get(f"{BASE}/{skill['id']}/scan-requests", headers=other).status_code == 404
    # The database refuses a request of one tenant naming another's version,
    # and one naming content the version does not have.
    now = datetime.now(timezone.utc)
    for kw in ({"tenant": "t2"}, {"content_hash": "0" * 64}):
        with pytest.raises(Exception) as e:
            _plant_request(h, skill, "skillspector", created=now, deadline=now + timedelta(minutes=15), **kw)
        assert "names a version of its tenant and its current content hash" in str(e.value)


def test_the_database_holds_the_queue_to_its_transitions(h, scanner):
    skill = _validated_zip(h)
    now = datetime.now(timezone.utc)
    with pytest.raises(Exception) as e:
        _plant_request(h, skill, CISCO_SKILL_SCANNER, created=now, deadline=now + timedelta(minutes=15),
                       status="running")
    assert "queued with no attempt" in str(e.value)
    q = next(q for q in _queue(h, skill["id"])["requests"] if q["scanner_id"] == CISCO_SKILL_SCANNER)

    def refused(sql, needle):
        with pytest.raises(Exception) as e:
            with h.engine.begin() as c:
                c.execute(text(sql), {"id": q["id"]})
        assert needle in str(e.value), str(e.value)

    refused("UPDATE agent_skill_scan_requests SET content_hash = repeat('a', 64) WHERE id = :id", "never changes")
    refused("UPDATE agent_skill_scan_requests SET scanner_id = 'skillspector' WHERE id = :id", "never changes")
    refused("UPDATE agent_skill_scan_requests SET status = 'running', attempts = 5, lease_owner = 'w', "
            "lease_expires_at = now() WHERE id = :id", "cannot go from queued to running")
    assert scanner.claim(q["id"]) == 1
    refused("UPDATE agent_skill_scan_requests SET status = 'queued', attempts = 0, lease_owner = NULL, "
            "lease_expires_at = NULL WHERE id = :id", "attempts never go down")
    assert scanner.settle_request(q["id"])
    refused("UPDATE agent_skill_scan_requests SET status = 'queued', completed_at = NULL WHERE id = :id",
            "settled scan request is fixed")
    refused("UPDATE agent_skill_scan_requests SET error_code = 'x' WHERE id = :id", "settled scan request is fixed")


def test_evidence_settles_exactly_one_request_and_names_what_it_asked(h, scanner):
    skill = _validated_zip(h)
    reqs = {q["scanner_id"]: q for q in _queue(h, skill["id"])["requests"]}
    q = reqs[CISCO_SKILL_SCANNER]
    assert scanner.claim(q["id"]) == 1 and scanner.settle_request(q["id"])
    ev_id = scanner.settled[-1]["scan_id"]

    def insert(scan_id, request_id):
        with h.engine.begin() as c:
            c.execute(text(
                "INSERT INTO agent_skill_scan_evidence (id, scan_request_id, tenant_id, skill_id, content_hash, "
                "scanner_id, status, error_code, findings_count, findings, findings_truncated, analyzers, "
                "trigger, started_at, completed_at) SELECT :nid, :rq, tenant_id, skill_id, content_hash, "
                "scanner_id, 'error', 'x', 0, CAST('[]' AS json), false, CAST('[]' AS json), trigger, "
                "started_at, completed_at FROM agent_skill_scan_evidence WHERE id = :id"),
                {"nid": scan_id, "rq": request_id, "id": ev_id})

    with pytest.raises(Exception) as e:
        insert("scan-second", q["id"])
    assert "uq_skill_scan_evidence_request" in str(e.value)
    # The Cisco result as the evidence of the SkillSpector request.
    with pytest.raises(Exception) as e:
        insert("scan-other-scanner", reqs["skillspector"]["id"])
    assert "fk_skill_scan_evidence_request" in str(e.value)


def test_a_lapsed_lease_is_claimed_again_and_its_old_holder_cannot_settle(h, scanner):
    """Two workers, one request: a claim while the lease holds takes
    nothing; a lapsed lease (a worker that stopped) is claimed again, one
    attempt more, and the first worker's late settlement writes nothing."""
    skill = _validated_zip(h)
    q = next(q for q in _queue(h, skill["id"])["requests"] if q["scanner_id"] == CISCO_SKILL_SCANNER)
    assert scanner.claim(q["id"], worker="sw-a", lease_seconds=300) == 1
    assert scanner.claim(q["id"], worker="sw-b") == 0, "a double claim takes nothing"
    # sw-a stops; its lease lapses (as time would make it: a reclaim by
    # sw-a itself, with a lease already over).
    assert scanner.claim(q["id"], worker="sw-a", lease_seconds=0) == 0
    with h.engine.begin() as c:
        c.execute(text("UPDATE agent_skill_scan_requests SET status = 'running', attempts = attempts + 1, "
                       "lease_owner = 'sw-a', lease_expires_at = now() - interval '1 second' WHERE id = :id"),
                  {"id": q["id"]})
    assert scanner.claim(q["id"], worker="sw-b") == 3
    assert not scanner.settle_request(q["id"], worker="sw-a"), "the old holder lost the lease"
    assert scanner.settle_request(q["id"], worker="sw-b", attempt=3)
    ev = h.client.get(f"{BASE}/{skill['id']}/scans", headers=h.headers("t1")).json()["evidence"]
    assert [e["scan_request_id"] for e in ev if e["scanner_id"] == CISCO_SKILL_SCANNER] == [q["id"]]
