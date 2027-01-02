# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Who used a skill version (`app/services/agent_skill_use.py`).

* Loads, script runs and distributions are counted on their own; a load that
  has an activation counts once, one without counts from the proxy log; a
  refused call counts as nothing.
* By AI System (a group under one is that system's), by caller (agent, person,
  key) and by run, a page at a time, the latest first.
* By content hash also after the version was deleted.
* One tenant sees its own use alone; no argument, output or address of a
  caller is in an answer.
* The answer says how far back the proxy log goes.

On Postgres (the content hash, the enum and the JSON path are the database's).
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.api.v1.endpoints.admin.agent_skills_block_list import create_agent_skills_block_list_router
from app.api.v1.endpoints.admin.agent_skills_export import create_agent_skills_export_router
from app.core.logging_system import BrutorLogger
from app.core.admin_user.permissions import Permission
from app.database.models.agent_identity import AgentIdentity
from app.database.models.api_key import APIKey
from app.database.models.end_user import EndUser
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services import agent_skill_use
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.test_skill_distribution import BASE, pytestmark  # noqa: F401

USE = "/v1/admin/skill-admission/use"
SECRET = "sk-argument-secret"
_n = {"i": 0}


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("skills_use"):
        log = BrutorLogger("test-skill-use")
        harness = build_admin_harness([create_agent_skills_admin_router(logger=log), create_agent_skills_export_router(logger=log),
                                       create_agent_skills_block_list_router(logger=log)], database_url=url)
        for t in ("t1", "t2"):
            harness.seed(lambda s, t=t: _people(s, t))
        yield harness
        harness.close()


def _people(s, t):
    s.add(ResourceGroup(id=f"{t}-sys", tenant_id=t, name=f"support-{t}", display_name="S", group_type=GroupType.AI_SYSTEM))
    s.flush()
    s.add(ResourceGroup(id=f"{t}-under", tenant_id=t, name=f"under-{t}", display_name="U", group_type=GroupType.TEAM,
                        parent_group_id=f"{t}-sys"))
    s.add(ResourceGroup(id=f"{t}-team", tenant_id=t, name=f"team-{t}", display_name="T", group_type=GroupType.TEAM))
    s.add(AgentIdentity(id=f"agent-{t}", tenant_id=t, name=f"helper-{t}"))
    s.flush()


def _next(prefix) -> str:
    _n["i"] += 1
    return f"{prefix}-{_n['i']}"


def _skill(h, tenant="t1", name=None) -> dict:
    r = h.client.post(BASE, json={"name": name or _next("used"), "description": "d", "skill_md_content": "# x"},
                      headers=h.headers(tenant))
    sid = r.json()["skill"]["id"]
    r = h.client.post(f"{BASE}/{sid}/publish", headers=h.headers(tenant))
    assert r.status_code == 200, r.text
    return r.json()["skill"]


NOW = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)


def _load(h, skill, at, *, tenant="t1", group=None, who="agent:agent-t1", run="run-1"):
    aid = _next("act").rjust(22, "0")
    with h.engine.begin() as c:
        c.execute(text(
            "INSERT INTO agent_skill_activations (id, tenant_id, root_task_id, principal_ref, group_id, skill_id, "
            "skill_name, skill_version, content_hash, depth, origin, issued_at, expires_at) VALUES "
            "(:id, :t, :run, :who, :g, :s, :n, '1.0.0', :h, 1, 'mcp_load', :at, :at)"),
            {"id": aid, "t": tenant, "run": run, "who": who, "g": group, "s": skill["id"], "n": skill["name"],
             "h": skill["content_hash"], "at": at})
    return aid


def _run(h, skill, at, *, tenant="t1", group=None, who="agent:agent-t1", run="run-1", status="COMPLETED"):
    with h.engine.begin() as c:
        c.execute(text(
            "INSERT INTO agent_skill_executions (id, tenant_id, skill_id, group_id, request_id, execution_status, "
            "approval_status, started_at, principal_ref, root_task_id, execution_context, error_message) VALUES "
            "(:id, :t, :s, :g, 'r', :st, 'NOT_REQUIRED', :at, :who, :run, :ctx, :secret)"),
            {"id": _next("exec"), "t": tenant, "s": skill["id"], "g": group, "at": at, "who": who, "run": run,
             "st": status, "secret": SECRET, "ctx": json.dumps({"input_params": SECRET, "client_ip": "203.0.113.9"})})


def _log(h, skill, at, subtype, *, tenant="t1", group=None, run="run-1", activation=None, success=True, **who):
    fact = {"v": 1, "skill_id": skill["id"], "version": "1.0.0", "content_hash": skill["content_hash"]}
    if activation:
        fact["activation_id"] = activation

    def add(s):
        s.add(ProxyLog(id=_next("log"), tenant_id=tenant, timestamp=at, proxy_type="mcp", proxy_subtype=subtype,
                       skill_id=skill["id"], end_user_session_id="x", http_method="POST", endpoint="/x",
                       success=success, resource_group_id=group, root_task_id=run, custom_metadata={"skill": fact},
                       request_body_preview=SECRET, client_ip="203.0.113.9", **who))
    h.seed(add)


def _use(h, skill, tenant="t1") -> dict:
    r = h.client.get(f"{BASE}/{skill['id']}/use", headers=h.headers(tenant))
    assert r.status_code == 200, r.text
    return r.json()


def _by(h, skill, by, tenant="t1", **q) -> dict:
    r = h.client.get(f"{BASE}/{skill['id']}/use/entries", params={"by": by, **q}, headers=h.headers(tenant))
    assert r.status_code == 200, r.text
    return r.json()


def _counts(e):
    return e["loads"], e["script_runs"], e["distributions"]


def test_each_kind_is_counted_on_its_own_with_first_and_last(h):
    skill = _skill(h)
    aid = _load(h, skill, NOW)
    _log(h, skill, NOW, "skill_load", activation=aid, actor_agent_id="agent-t1")  # the same load
    _log(h, skill, NOW + timedelta(hours=1), "skill_load")  # one that got no activation
    _log(h, skill, NOW + timedelta(hours=2), "skill_read", api_key_id="k-1")
    _log(h, skill, NOW + timedelta(hours=3), "skill_load", success=False)
    _log(h, skill, NOW + timedelta(hours=3), "skill_run")  # the execution's own row says it
    _run(h, skill, NOW + timedelta(hours=4))
    _run(h, skill, NOW + timedelta(hours=5), status="FAILED")
    _log(h, skill, NOW + timedelta(hours=6), "skill_distribution", gateway_user_id="77")
    _log(h, skill, NOW + timedelta(hours=7), "skill_distribution", success=False)
    use = _use(h, skill)
    at = lambda n: (NOW + timedelta(hours=n)).isoformat()  # noqa: E731
    assert use["loads"] == {"count": 3, "callers": 2, "first_at": at(0), "last_at": at(2)}
    assert use["script_runs"] == {"count": 2, "callers": 1, "first_at": at(4), "last_at": at(5)}
    assert use["distributions"] == {"count": 1, "callers": 1, "first_at": at(6), "last_at": at(6)}
    assert use["versions"] == [{"skill_id": skill["id"], "name": skill["name"], "version": "1.0.0"}]


def test_an_administrators_exports_are_counted_from_the_audit_trail(h):
    name = _next("exported")
    skill, theirs = _skill(h, "t1", name), _skill(h, "t2", name)
    assert _use(h, skill)["exports"] == {"count": 0, "callers": 0, "first_at": None, "last_at": None}
    for who, tenant, sid in ((h.headers("t1"), "t1", skill), (h.headers("t1"), "t1", skill), (h.headers("t2"), "t2", theirs)):
        assert h.client.post(f"{BASE}/{sid['id']}/export", headers=who).status_code == 200
    use = _use(h, skill)
    assert (use["exports"]["count"], use["exports"]["callers"]) == (2, 1) and use["distributions"]["count"] == 0
    assert _by(h, skill, "caller")["total"] == 0 and _use(h, theirs, "t2")["exports"]["count"] == 1


def test_by_ai_system_a_group_under_one_is_the_systems(h):
    skill = _skill(h)
    _run(h, skill, NOW, group="t1-under")
    _load(h, skill, NOW + timedelta(hours=1), group="t1-sys")
    _run(h, skill, NOW + timedelta(hours=2), group="t1-team")
    _run(h, skill, NOW - timedelta(hours=1), group=None)
    page = _by(h, skill, "system")
    assert page["total"] == 3
    team, system, none = page["entries"]
    assert team["system"] == {"id": "t1-team", "name": "team-t1", "is_ai_system": False}
    assert system["system"] == {"id": "t1-sys", "name": "support-t1", "is_ai_system": True}
    assert _counts(system) == (1, 1, 0) and none["system"] is None


def test_by_caller_agents_people_and_keys(h):
    skill = _skill(h)
    ids = {}

    def people(s):
        user = EndUser(tenant_id="t1", username="kim", email="kim@t1.example", password_hash="x", is_active=True)
        s.add(user)
        s.flush()
        ids["user"] = user.id
        s.add(APIKey(id="key-t1", tenant_id="t1", name="nightly job", key_hash="h" * 20, key_prefix="p"))
    h.seed(people)
    kim = str(ids["user"])
    _run(h, skill, NOW)
    _run(h, skill, NOW + timedelta(hours=1), who=f"session:portal:{kim}")
    _load(h, skill, NOW + timedelta(hours=2), who=f"session:mcp:{kim}")
    _log(h, skill, NOW + timedelta(hours=3), "skill_distribution", gateway_user_id=kim)
    _run(h, skill, NOW + timedelta(hours=4), who="api_key:key-t1")
    _run(h, skill, NOW + timedelta(hours=5), who="agent:agent-gone")
    _run(h, skill, NOW + timedelta(hours=6), who="oauth:subject")
    _run(h, skill, NOW + timedelta(hours=7), who=None)
    entries = _by(h, skill, "caller")["entries"]
    assert [e["caller"] for e in entries] == [
        None,
        {"kind": "other", "id": "oauth:subject", "name": None},
        {"kind": "agent", "id": "agent-gone", "name": None},
        {"kind": "api_key", "id": "key-t1", "name": "nightly job"},
        {"kind": "user", "id": kim, "name": "kim"},
        {"kind": "agent", "id": "agent-t1", "name": "helper-t1"},
    ]
    assert _counts(entries[4]) == (1, 1, 1)


def test_by_run_to_open_a_page_at_a_time(h):
    skill = _skill(h)
    for i in range(5):
        _run(h, skill, NOW + timedelta(minutes=i), run=f"run-{i}", group="t1-under")
    _run(h, skill, NOW + timedelta(hours=1), run=None)
    first = _by(h, skill, "run", limit=2)
    assert first["total"] == 5 and [e["run_id"] for e in first["entries"]] == ["run-4", "run-3"]
    assert first["entries"][0]["system"]["id"] == "t1-sys" and first["entries"][0]["caller"]["name"] == "helper-t1"
    assert [e["run_id"] for e in _by(h, skill, "run", limit=2, offset=4)["entries"]] == ["run-0"]
    past = _by(h, skill, "run", limit=2, offset=10)
    assert past["entries"] == [] and past["total"] == 5
    for bad in ({"by": "user"}, {"limit": 201}, {"offset": -1}):
        assert h.client.get(f"{BASE}/{skill['id']}/use/entries", params=bad, headers=h.headers("t1")).status_code == 422


def test_the_use_of_a_deleted_version_is_found_by_its_content(h):
    skill = _skill(h)
    _run(h, skill, NOW)
    _load(h, skill, NOW)
    _log(h, skill, NOW, "skill_distribution", actor_agent_id="agent-t1")
    with h.engine.begin() as c:
        c.execute(text("UPDATE agent_skills SET status = 'ARCHIVED' WHERE id = :i"), {"i": skill["id"]})
        c.execute(text("DELETE FROM agent_skills WHERE id = :i"), {"i": skill["id"]})
    assert h.client.get(f"{BASE}/{skill['id']}/use", headers=h.headers("t1")).status_code == 404
    use = h.client.get(USE, params={"content_hash": skill["content_hash"]}, headers=h.headers("t1")).json()
    assert [use[k]["count"] for k in ("loads", "script_runs", "distributions")] == [1, 1, 1] and use["versions"] == []
    r = h.client.get(f"{USE}/entries", params={"content_hash": skill["content_hash"], "by": "caller"}, headers=h.headers("t1"))
    assert _counts(r.json()["entries"][0]) == (1, 1, 1)


def test_one_tenant_sees_its_own_use_alone(h):
    name = _next("shared")
    mine, theirs = _skill(h, "t1", name), _skill(h, "t2", name)
    assert mine["content_hash"] == theirs["content_hash"]
    _run(h, theirs, NOW, tenant="t2", who="agent:agent-t2", group="t2-sys", run="run-t2")
    _load(h, theirs, NOW, tenant="t2", who="agent:agent-t2", group="t2-sys", run="run-t2")
    _log(h, theirs, NOW, "skill_distribution", tenant="t2", actor_agent_id="agent-t2", group="t2-sys", run="run-t2")
    _run(h, mine, NOW)
    use = _use(h, mine)
    assert [use[k]["count"] for k in ("loads", "script_runs", "distributions")] == [0, 1, 0]
    for by in ("system", "caller", "run"):
        page = _by(h, mine, by)
        assert page["total"] == 1 and "t2" not in json.dumps(page)
    assert h.client.get(f"{BASE}/{theirs['id']}/use", headers=h.headers("t1")).status_code == 404
    assert h.client.get(f"{BASE}/{theirs['id']}/use/entries", headers=h.headers("t1")).status_code == 404
    assert _counts(_by(h, theirs, "system", "t2")["entries"][0]) == (1, 1, 1)


def test_another_tenants_names_are_not_read(h):
    """A row that names an agent or a group of another tenant (it cannot, by
    the keys that hold it; the proxy log has none) shows an id and no name."""
    skill = _skill(h)
    _log(h, skill, NOW, "skill_distribution", actor_agent_id="agent-t2", group="t2-sys")
    assert _by(h, skill, "caller")["entries"][0]["caller"] == {"kind": "agent", "id": "agent-t2", "name": None}
    assert _by(h, skill, "system")["entries"][0]["system"] == {"id": "t2-sys", "name": None, "is_ai_system": False}


def test_never_arguments_output_or_addresses(h):
    skill = _skill(h)
    _run(h, skill, NOW)
    _log(h, skill, NOW, "skill_distribution", actor_agent_id="agent-t1")
    answers = json.dumps([_use(h, skill)] + [_by(h, skill, by) for by in ("system", "caller", "run")])
    assert SECRET not in answers and "203.0.113.9" not in answers


def test_a_draft_and_an_unused_version_have_no_record_and_say_how_far_back(h):
    r = h.client.post(BASE, json={"name": _next("draft"), "description": "d", "skill_md_content": "# x"},
                      headers=h.headers("t1"))
    draft = _use(h, r.json()["skill"])
    assert draft["content_hash"] is None and draft["loads"]["count"] == 0
    assert _by(h, r.json()["skill"], "system") == {"by": "system", "entries": [], "total": 0, "limit": 20, "offset": 0}
    skill = _skill(h)
    assert _use(h, skill)["records"] == {"log_days": None}
    with h.engine.begin() as c:
        c.execute(text("UPDATE tenants SET data_retention = '{\"log_days\": 90}' WHERE id = 't1'"))
    assert _use(h, skill)["records"] == {"log_days": 90}


def test_it_needs_the_permission_to_read_skills(h):
    skill = _skill(h)
    for path in (f"{BASE}/{skill['id']}/use", f"{BASE}/{skill['id']}/use/entries",
                 f"{USE}?content_hash={skill['content_hash']}", f"{USE}/entries?content_hash={skill['content_hash']}"):
        assert h.client.get(path, headers=h.limited_headers("t1", [Permission.AI_MODEL_READ])).status_code == 403
        assert h.client.get(path, headers=h.limited_headers("t1", [Permission.AGENT_SKILL_READ])).status_code == 200
    assert h.client.get(f"{USE}?content_hash=nope", headers=h.headers("t1")).status_code == 422


def test_recent_use_is_of_the_window(h):
    skill = _skill(h)
    _run(h, skill, NOW - timedelta(days=31))
    with h.Factory() as s:
        assert agent_skill_use.recent(s, "t1", [skill["content_hash"]], now=NOW) == {}
    _run(h, skill, NOW - timedelta(days=29))
    with h.Factory() as s:
        found = agent_skill_use.recent(s, "t1", [skill["content_hash"]], now=NOW)[skill["content_hash"]]
        assert found["script_runs"] == 1 and found["days"] == 30
        assert agent_skill_use.recent(s, "t2", [skill["content_hash"]], now=NOW) == {}


def test_the_indexes_serve_it(h):
    """With many rows of other contents, every branch reads its index."""
    skill, other = _skill(h), _skill(h)
    with h.engine.begin() as c:
        c.execute(text(
            "INSERT INTO agent_skill_executions (id, tenant_id, skill_id, request_id, execution_status, approval_status, "
            "started_at) SELECT 'many-' || n, 't1', :s, 'r', 'COMPLETED', 'NOT_REQUIRED', "
            "CAST(:at AS timestamptz) + n * interval '1 second' FROM generate_series(1, 3000) n"), {"s": other["id"], "at": NOW})
        c.execute(text(
            "INSERT INTO agent_skill_activations (id, tenant_id, root_task_id, principal_ref, skill_id, skill_name, "
            "skill_version, content_hash, depth, origin, issued_at, expires_at) SELECT lpad(n::text, 22, 'm'), 't1', "
            "'r', 'agent:x', :s, 'n', '1.0.0', :h, 1, 'mcp_load', CAST(:at AS timestamptz) + n * interval '1 second', "
            "CAST(:at AS timestamptz) FROM generate_series(1, 3000) n"),
            {"s": other["id"], "h": other["content_hash"], "at": NOW})
        c.execute(text("ANALYZE agent_skill_executions, agent_skill_activations"))
        c.execute(text("SET LOCAL enable_seqscan = off"))
        sql = (f"EXPLAIN WITH {agent_skill_use._USES} SELECT count(*) FROM uses").replace("IN :hashes", "IN (:hash)")
        plan = "\n".join(c.execute(text(sql), {"tenant": "t1", "hash": skill["content_hash"], "since": NOW}).scalars())
    for index in ("ix_skill_exec_tenant_content_started", "ix_agent_skill_activations_tenant_content",
                  "ix_proxy_logs_skill_content"):
        assert index in plan, plan
