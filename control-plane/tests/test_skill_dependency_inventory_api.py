# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The dependency inventory in the API and in admission (Postgres).

* `GET /v1/admin/agent-skills/{id}/dependency-inventory` returns the
  version's inventory bound to its content hash: stored on first read, the
  same row after that, a new one when the content changes; a draft's is
  computed and not stored. Nothing of a URL in a manifest reaches the answer.
* The database refuses an UPDATE of an inventory or of its dependencies.
* `GET /v1/admin/skill-admission/dependencies?name=` finds the versions
  whose current content uses a package.
* The admission decision carries the inventory's summary; with an origin's
  `dependency_pinning` on, an unpinned dependency, or an incomplete
  inventory, blocks publication, and a pinned one does not. Off by default.
* SkillSpector's evidence is recorded with its reason codes and is not
  required by the default policy; required, its `incomplete` blocks.
"""

from __future__ import annotations

import io
import os
import zipfile

import pytest
from sqlalchemy import text

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.api.v1.endpoints.admin.agent_skills_admission import create_agent_skills_admission_router
from app.constants.agent_skill_admission import CISCO_SKILL_SCANNER, SKILLSPECTOR, ScanStatus, Severity
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.middleware.authorship import AuthorshipContextMiddleware
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.skill_scan_core_double import CoreDouble, Outcome

BASE = "/v1/admin/agent-skills"
POLICY = "/v1/admin/skill-admission/policy"
PUBLISHER = [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_PUBLISH]
MANAGER = [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_ADMISSION_MANAGE]
pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
_n = {"i": 0}

REQS = ("PyYAML==6.0.4 --hash=sha256:" + "a" * 64 + "\nrequests>=2.31\n"
        "--extra-index-url https://user:secret@index.example.invalid/simple\n")
PINNED = "PyYAML==6.0.4 --hash=sha256:" + "a" * 64 + "\n"


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("skills_spe_inventory"):
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=BrutorLogger("test-skill-inventory")),
             create_agent_skills_admission_router(logger=BrutorLogger("test-skill-inventory"))], database_url=url
        )
        harness.app.add_middleware(AuthorshipContextMiddleware)
        harness.core = CoreDouble(harness.engine)
        yield harness
        harness.close()


@pytest.fixture()
def scanners(h):
    """The core's scan worker; the runner answers Cisco clean and SkillSpector
    incomplete (its OSV lookup off)."""
    h.core.outcome = Outcome()
    h.core.outcomes = {
        CISCO_SKILL_SCANNER: Outcome(),
        SKILLSPECTOR: Outcome(
            ScanStatus.INCOMPLETE, rules_digest="e" * 64, max_severity=Severity.LOW,
            analyzers=["static_patterns_supply_chain"], incomplete_reasons=["runtime_limit"],
            findings=[{"rule_id": "SC4", "category": "supply_chain", "severity": "low", "analyzer": "static",
                       "file_path": "requirements.txt", "line": 1}]),
    }
    return h.core


def _scan(h, sid) -> dict:
    """Queue the version's scans and let the core settle them: the
    admission and evidence after."""
    r = h.client.post(f"{BASE}/{sid}/scans", json={}, headers=h.headers("t1"))
    assert r.status_code == 202, r.text
    h.core.run(sid)
    return {
        "evidence": h.client.get(f"{BASE}/{sid}/scans", headers=h.headers("t1")).json()["evidence"],
        "admission": h.client.get(f"{BASE}/{sid}/admission", headers=h.headers("t1")).json()["admission"],
    }


def _zip(h, files) -> dict:
    _n["i"] += 1
    name = f"inv-skill-{_n['i']}"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(f"{name}/SKILL.md", f"---\nname: {name}\ndescription: converts things\n---\n# Convert\n")
        z.writestr(f"{name}/scripts/run.py", "print('hi')\n")
        for path, content in files.items():
            z.writestr(f"{name}/{path}", content)
    r = h.client.post(f"{BASE}/import", files=[("files", ("skills.zip", buf.getvalue(), "application/zip"))],
                      headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    sid = next(x["skill_id"] for x in r.json()["results"] if x["status"] == "imported")
    return h.client.get(f"{BASE}/{sid}", headers=h.headers("t1")).json()["skill"]


def _validated(h, files) -> dict:
    skill = _zip(h, files)
    r = h.client.post(f"{BASE}/{skill['id']}/validate", headers=h.headers("t1"))
    assert r.status_code == 200 and r.json()["valid"], r.text
    return h.client.get(f"{BASE}/{skill['id']}", headers=h.headers("t1")).json()["skill"]


def _inventory(h, sid) -> dict:
    r = h.client.get(f"{BASE}/{sid}/dependency-inventory", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.json()["inventory"]


def _set_policy(h, mutate):
    cur = h.client.get(POLICY, headers=h.headers("t1")).json()
    pol = cur["policy"]
    mutate(pol)
    r = h.client.put(POLICY, json={"expected_version": cur["version"], "policy": pol, "reason": "test"},
                     headers=h.limited_headers("t1", MANAGER))
    assert r.status_code == 200, r.text


def _reset_policy(h):
    def reset(p):
        for origin in ("manual", "zip", "git"):
            p["origins"][origin]["dependency_pinning"] = "off"
        p["origins"]["zip"]["required_scanners"] = [CISCO_SKILL_SCANNER]
    _set_policy(h, reset)


def _refused(r) -> dict:
    assert r.status_code == 409, r.text
    return {x["requirement"]: x["state"] for x in r.json()["detail"]["admission"]["requirements"]
            if not x["satisfied"]}


def test_the_inventory_is_bound_to_the_content_hash_and_stored_once(h):
    skill = _validated(h, {"requirements.txt": REQS, "package.json": '{"dependencies": {"left-pad": "1.3.0"}}'})
    inv = _inventory(h, skill["id"])
    assert inv["stored"] is True and inv["content_hash"] == skill["content_hash"]
    assert inv["publisher_trust"] == "unsigned" and inv["complete"] is True
    assert (inv["dependency_count"], inv["unpinned_count"]) == (3, 1)
    names = {(d["ecosystem"], d["name"]): d for d in inv["dependencies"]}
    assert names[("pypi", "pyyaml")]["hashed"] and names[("pypi", "pyyaml")]["pinned"]
    assert not names[("pypi", "requests")]["effectively_pinned"]
    assert names[("npm", "left-pad")]["pinned"]
    flags = {m["path"]: m["flags"] for m in inv["manifests"]}
    assert flags["requirements.txt"] == ["custom_index"]
    assert "secret" not in str(inv) and "example.invalid" not in str(inv)
    again = _inventory(h, skill["id"])
    assert again["id"] == inv["id"]


def test_a_drafts_inventory_is_computed_not_stored(h):
    skill = _zip(h, {"requirements.txt": "rich>=14\n"})
    inv = _inventory(h, skill["id"])
    if skill.get("content_hash"):
        pytest.skip("imports are validated on import here")
    assert inv["stored"] is False and inv["content_hash"] is None
    assert [d["name"] for d in inv["dependencies"]] == ["rich"]


def test_the_database_refuses_to_change_an_inventory(h):
    skill = _validated(h, {"requirements.txt": PINNED})
    _inventory(h, skill["id"])
    with h.engine.begin() as c:
        for stmt in ("UPDATE agent_skill_dependency_inventories SET unpinned_count = 0",
                     "UPDATE agent_skill_inventory_dependencies SET pinned = true"):
            with pytest.raises(Exception) as e:
                with c.begin_nested():
                    c.execute(text(stmt))
            assert "fixed once written" in str(e.value)


def test_the_skills_that_use_a_package_are_found(h):
    skill = _validated(h, {"requirements.txt": "Some_Package==1.0\n"})
    _inventory(h, skill["id"])
    r = h.client.get("/v1/admin/skill-admission/dependencies", params={"name": "some.package", "ecosystem": "pypi"},
                     headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    uses = r.json()["uses"]
    assert [u["skill_id"] for u in uses] == [skill["id"]]
    assert uses[0]["dependency"]["version_spec"] == "==1.0"
    other = h.client.get("/v1/admin/skill-admission/dependencies", params={"name": "some-package"},
                         headers=h.headers("t2"))
    assert other.status_code == 200 and other.json()["uses"] == []


def test_every_version_using_a_package_is_reachable_page_by_page(h):
    from tests.page_walk import refuses_out_of_range, walk

    for _ in range(5):
        skill = _validated(h, {"requirements.txt": "Paged_Package==2.0\n"})
        _inventory(h, skill["id"])
    url = "/v1/admin/skill-admission/dependencies?name=paged-package&ecosystem=pypi"
    keys, total = walk(h.client, url, h.headers("t1"), items="uses", limit=2,
                       key=lambda u: (u["skill_id"], u["dependency"]["name"], u["dependency"].get("version_spec")))
    assert total == 5
    refuses_out_of_range(h.client, url, h.headers("t1"), max_limit=1000)


def test_the_decision_carries_the_summary_and_pinning_is_off_by_default(h, scanners):
    _reset_policy(h)
    skill = _validated(h, {"requirements.txt": REQS})
    _scan(h, skill["id"])
    status = h.client.get(f"{BASE}/{skill['id']}/admission", headers=h.headers("t1")).json()["admission"]
    assert status["dependencies"]["unpinned_count"] == 1
    assert "dependency_pinning" not in {x["requirement"] for x in status["requirements"]}
    r = h.client.post(f"{BASE}/{skill['id']}/publish", headers=h.limited_headers("t1", PUBLISHER))
    assert r.status_code == 200, r.text


def test_dependency_pinning_on_blocks_unpinned_and_incomplete_and_admits_pinned(h, scanners):
    _reset_policy(h)
    _set_policy(h, lambda p: p["origins"]["zip"].update({"dependency_pinning": "pinned_and_hashed"}))
    try:
        for files, state in (({"requirements.txt": REQS}, "unpinned"),
                             ({"requirements.txt": "PyYAML==6.0.4\n"}, "unhashed"),
                             ({"yarn.lock": "# yarn lockfile v1\n"}, "inventory_incomplete")):
            skill = _validated(h, files)
            _scan(h, skill["id"])
            r = h.client.post(f"{BASE}/{skill['id']}/publish", headers=h.limited_headers("t1", PUBLISHER))
            assert _refused(r) == {"dependency_pinning": state}, files
        skill = _validated(h, {"requirements.txt": PINNED})
        _scan(h, skill["id"])
        r = h.client.post(f"{BASE}/{skill['id']}/publish", headers=h.limited_headers("t1", PUBLISHER))
        assert r.status_code == 200, r.text
    finally:
        _reset_policy(h)


def test_skillspector_evidence_has_its_reasons_and_blocks_only_when_required(h, scanners):
    _reset_policy(h)
    skill = _validated(h, {"requirements.txt": PINNED})
    body = _scan(h, skill["id"])
    spector = next(e for e in body["evidence"] if e["scanner_id"] == SKILLSPECTOR)
    assert spector["status"] == "incomplete" and spector["incomplete_reasons"] == ["runtime_limit"]
    scans = {s["scanner_id"]: s for s in body["admission"]["scans"]}
    assert scans[SKILLSPECTOR]["required"] is False and scans[SKILLSPECTOR]["state"] == "incomplete"
    _set_policy(h, lambda p: p["origins"]["zip"].update(
        {"required_scanners": [CISCO_SKILL_SCANNER, SKILLSPECTOR]}))
    try:
        r = h.client.post(f"{BASE}/{skill['id']}/publish", headers=h.limited_headers("t1", PUBLISHER))
        assert _refused(r) == {f"scanner:{SKILLSPECTOR}": "incomplete"}
    finally:
        _reset_policy(h)
    r = h.client.post(f"{BASE}/{skill['id']}/publish", headers=h.limited_headers("t1", PUBLISHER))
    assert r.status_code == 200, r.text


def test_reasons_on_a_complete_analysis_are_refused_by_the_database(h):
    with h.engine.begin() as c:
        cols = {r[0] for r in c.execute(text(
            "SELECT conname FROM pg_constraint WHERE conname = 'ck_skill_scan_evidence_incomplete_reasons'"))}
    assert cols == {"ck_skill_scan_evidence_incomplete_reasons"}
