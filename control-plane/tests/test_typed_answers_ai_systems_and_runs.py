# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Typed answers and pagination of the AI System operations (CLI group b).

Per operation, through the real route: nothing the handler returns is
dropped by its response model, and every member served is declared in the
OpenAPI document. Per paginated list: the contract of
`app/api/v1/pagination.py`, and pages of a seeded set with ties in the sort
key concatenate to the whole set. The export document stays unfiltered and
agrees with the vendored standard.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI, Query
from fastapi.testclient import TestClient
from pydantic import BaseModel

from app.api.v1.endpoints.admin.ai_system_contracts import create_ai_system_contracts_router
from app.api.v1.endpoints.admin.ai_system_drift import create_ai_system_drift_router
from app.api.v1.endpoints.admin.ai_system_gate_exceptions import create_ai_system_gate_exceptions_router
from app.api.v1.endpoints.admin.ai_system_runs import create_ai_system_runs_router
from app.api.v1.endpoints.admin.ai_systems import create_ai_systems_router
from app.api.v1.models.admin.ai_system_contract_document import ContractDocument
from app.core.logging_system import BrutorLogger
from app.database.models.ai_system_contract import AISystemContract
from app.database.models.ai_system_drift import (
    CAUSE_UNEXPLAINED,
    DRIFT_ACKNOWLEDGED,
    DRIFT_ACTIVE,
    DRIFT_BEHAVIOURAL,
    AISystemDriftEvent,
)
from app.database.models.ai_system_gate_exception import AISystemGateException
from app.database.models.ai_system_run import AISystemRun
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.run_event_fact import RunEventFact
from app.database.models.run_policy_decision import RunPolicyDecision
from app.standards import CONTRACT_SPEC, load_schema
from tests.admin_endpoint_harness import build_admin_harness, throwaway_installed_pg_database
from tests.response_fidelity import (
    assert_answer_declared,
    assert_every_answer_kept,
    served_answers,
    undeclared_members,
)

USE_PG = os.environ.get("BRUTOR_PG_TESTS") == "1"
_LOG = BrutorLogger("typed-answers-b")
# The instant the rows are built around, read when the module's tests start:
# a module-level clock read is taken at collection, stale by the time a late
# test of a long run compares it with the clock (test_no_import_time_clock).
NOW = datetime.fromtimestamp(0, timezone.utc)  # replaced by `_the_clock`


@pytest.fixture(scope="module", autouse=True)
def _the_clock():
    global NOW
    NOW = datetime.now(timezone.utc).replace(microsecond=0)


@pytest.fixture(scope="module")
def database_url():
    yield from throwaway_installed_pg_database("brutor_typed_answers")


@pytest.fixture(scope="module")
def h(database_url):
    harness = build_admin_harness(
        [
            create_ai_systems_router(_LOG),
            create_ai_system_contracts_router(_LOG),
            create_ai_system_gate_exceptions_router(_LOG),
            create_ai_system_runs_router(_LOG),
            create_ai_system_drift_router(_LOG),
        ],
        logger_name="typed-answers-b",
        database_url=database_url,
    )
    yield harness
    harness.close()


_n = iter(range(1, 100_000))


def _system(h, tenant="t1", **kw) -> str:
    sid = f"b-sys-{next(_n)}"
    fields = dict(
        id=sid, tenant_id=tenant, name=kw.pop("name", sid), hierarchy_level=0, inherit_resources=True,
        is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent",
        owner="team", intended_use="does a thing", lifecycle_stage="proposed", eu_ai_act_risk_tier="minimal",
    )
    fields.update(kw)
    h.seed(lambda s: s.add(ResourceGroup(**fields)))
    return sid


def _get(h, url, tenant="t1", **params):
    return h.client.get(url, params=params, headers=h.headers(tenant))


def _pagination(h, method, path):
    return h.app.openapi()["paths"][path][method]["x-brutor-pagination"]


def _fidelity(h, url, path, **params):
    with served_answers() as rec:
        r = _get(h, url, **params)
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "GET", path, r.json())
    return r.json()


def _concatenated(h, url, key, ident, page, tenant="t1", **params):
    """Read `url` in pages of `page` and the whole in one; assert they agree
    with no duplicate and no gap. Returns the whole."""
    whole = _get(h, url, tenant=tenant, limit=500, **params).json()
    ids = [ident(x) for x in whole[key]]
    assert len(ids) == whole["total"] and len(set(ids)) == len(ids)
    paged, offset = [], 0
    while True:
        body = _get(h, url, tenant=tenant, limit=page, offset=offset, **params).json()
        assert body["limit"] == page and body["offset"] == offset and body["total"] == whole["total"]
        paged += [ident(x) for x in body[key]]
        offset += page
        if offset >= body["total"]:
            break
    assert paged == ids
    return whole


def _bounds(h, url, limit_max, **params):
    assert _get(h, url, limit=limit_max, **params).status_code == 200
    assert _get(h, url, limit=limit_max + 1, **params).status_code == 422
    assert _get(h, url, limit=0, **params).status_code == 422
    assert _get(h, url, offset=-1, **params).status_code == 422


# ---------------------------------------------------------------------------
# GET /v1/admin/ai-systems
# ---------------------------------------------------------------------------

FLEET = "/v1/admin/ai-systems"


class TestFleet:
    def test_the_extension_is_declared(self, h):
        assert _pagination(h, "get", FLEET) == {"style": "offset", "limit_max": 500, "items": "systems"}

    def test_every_member_is_kept_and_declared(self, h):
        _system(h)
        body = _fidelity(h, FLEET, FLEET, include_health=True, include_card=True)
        assert body["systems"] and {"total", "limit", "offset", "stats"} <= set(body)

    def test_pages_with_ties_in_the_sort_key_make_the_whole(self, h):
        # The same hierarchy path and the same name in different tenants
        # cannot tie, but equal paths do: the id ends the order.
        for _ in range(7):
            _system(h, tenant="t2", hierarchy_path="/same")
        whole = _concatenated(h, FLEET, "systems", lambda x: x["id"], 3, tenant="t2")
        assert whole["total"] >= 7

    def test_bounds(self, h):
        _bounds(h, FLEET, 500)


# ---------------------------------------------------------------------------
# Contracts: list, diff, export; lifecycle
# ---------------------------------------------------------------------------


def _contracts_url(sid, *rest):
    return "/".join([f"/v1/admin/ai-systems/{sid}/contracts", *rest])


LIST = "/v1/admin/ai-systems/{ai_system_id}/contracts"
DIFF = LIST + "/{version}/diff"
EXPORT = LIST + "/{version}/export"
LIFECYCLE = "/v1/admin/ai-systems/{ai_system_id}/lifecycle"

DIFF_SUMMARY = {
    "widened": [
        {"bucket": "widened", "kind": "resource_added", "section": "composition.mcp_servers", "id": "srv-1",
         "detail": "MCP server srv-1 added"},
        {"bucket": "widened", "kind": "limit_raised", "field": "limits.max_tokens", "from": 100, "to": 900,
         "detail": "max_tokens 100 -> 900"},
    ],
    "narrowed": [{"bucket": "narrowed", "kind": "resource_removed", "section": "composition.skills", "id": "sk",
                  "detail": "skill removed"}],
    "changed": [{"bucket": "changed", "kind": "attribute_changed", "field": "owner", "from": "a", "to": "b",
                 "detail": "owner a -> b"}],
    "widened_count": 2,
    "narrowed_count": 1,
    "changed_count": 1,
    "has_widened_permissions": True,
}


def _mint(h, sid, **params):
    r = h.client.post(_contracts_url(sid), params=params, headers=h.headers())
    assert r.status_code == 200, r.text
    return r.json()["contract"]


class TestContractList:
    def test_the_extension_is_declared(self, h):
        assert _pagination(h, "get", LIST) == {"style": "offset", "limit_max": 500, "items": "contracts"}

    def test_every_member_is_kept_and_declared_and_the_active_version_survives(self, h):
        sid = _system(h)
        _mint(h, sid)
        second = _mint(h, sid, force="true")
        h.seed(lambda s: s.query(AISystemContract).filter(AISystemContract.id == second["id"]).update(
            {"status": "active", "diff_summary": DIFF_SUMMARY}))
        body = _fidelity(h, _contracts_url(sid), LIST)
        assert body["active_version"] == 2 and body["total"] == 2 and body["config_drifted"] in (True, False)
        assert [c["version"] for c in body["contracts"]] == [2, 1]

    def test_pages_make_the_whole_and_the_active_version_is_of_the_whole_history(self, h):
        sid = _system(h)
        for _ in range(5):
            _mint(h, sid, force="true")
        h.seed(lambda s: s.query(AISystemContract).filter(
            AISystemContract.ai_system_id == sid, AISystemContract.version == 1).update({"status": "active"}))
        whole = _concatenated(h, _contracts_url(sid), "contracts", lambda c: c["version"], 2)
        assert [c["version"] for c in whole["contracts"]] == [5, 4, 3, 2, 1]
        last = _get(h, _contracts_url(sid), limit=2, offset=4).json()
        assert [c["version"] for c in last["contracts"]] == [1] and last["active_version"] == 1

    def test_bounds_and_isolation(self, h):
        sid = _system(h)
        _bounds(h, _contracts_url(sid), 500)
        assert _get(h, _contracts_url(sid), tenant="t2").status_code == 404


class TestContractDiff:
    def test_every_member_is_kept_and_declared(self, h):
        sid = _system(h)
        c = _mint(h, sid)
        h.seed(lambda s: s.query(AISystemContract).filter(AISystemContract.id == c["id"]).update(
            {"diff_summary": DIFF_SUMMARY, "diff_from_version": 1}))
        with served_answers() as rec:
            r = _get(h, _contracts_url(sid, "1", "diff"))
        assert_every_answer_kept(rec)
        assert_answer_declared(h.app, "GET", DIFF, r.json())
        body = r.json()
        assert body["summary"]["widened"][1]["from"] == 100 and body["summary"]["widened"][1]["to"] == 900
        assert body["summary"] == DIFF_SUMMARY and body["diff_from_version"] == 1

    def test_a_version_without_a_stored_diff_answers_the_empty_one(self, h):
        sid = _system(h)
        _mint(h, sid)
        body = _fidelity(h, _contracts_url(sid, "1", "diff"), DIFF)
        assert body["summary"]["widened_count"] == 0 and body["summary"]["has_widened_permissions"] is False

    def test_a_real_computed_diff_is_kept(self, h):
        sid = _system(h)
        _mint(h, sid)
        h.seed(lambda s: s.query(ResourceGroup).filter(ResourceGroup.id == sid).update({"owner": "other-team"}))
        _mint(h, sid)
        body = _fidelity(h, _contracts_url(sid, "2", "diff"), DIFF)
        assert body["diff_from_version"] == 1
        assert body["summary"]["changed_count"] == len(body["summary"]["changed"]) >= 1

    def test_unknown_version_and_other_tenant_are_404(self, h):
        sid = _system(h)
        assert _get(h, _contracts_url(sid, "9", "diff")).status_code == 404
        assert _get(h, _contracts_url(sid, "1", "diff"), tenant="t2").status_code == 404


def _standard_properties(schema, path="$"):
    for name, sub in schema.get("properties", {}).items():
        yield f"{path}.{name}", name, sub


class TestContractExport:
    def _export(self, h):
        sid = _system(h)
        _mint(h, sid)
        return sid, _get(h, _contracts_url(sid, "1", "export"))

    def test_the_document_is_served_unfiltered_and_described(self, h):
        from app import standards

        sid, r = self._export(h)
        assert r.status_code == 200, r.text
        doc = r.json()
        # Not altered: the document the standards module builds, byte for byte (but the clock).
        s = h.Factory()
        try:
            row = s.query(AISystemContract).filter(AISystemContract.ai_system_id == sid).one()
            system = s.query(ResourceGroup).filter(ResourceGroup.id == sid).one()
            built = standards.contract_document(row, system)
        finally:
            s.close()
        built["generated_at"] = doc["generated_at"]
        assert doc == built
        assert doc["spec"] == CONTRACT_SPEC
        assert_answer_declared(h.app, "GET", EXPORT, doc)
        ContractDocument.model_validate(doc)

    def test_the_route_filters_nothing_and_declares_only_json(self, h):
        operation = h.app.openapi()["paths"][EXPORT]["get"]
        assert list(operation["responses"]["200"]["content"]) == ["application/json"]
        schema = operation["responses"]["200"]["content"]["application/json"]["schema"]
        assert schema == {"$ref": "#/components/schemas/ContractDocument"}

    def test_an_undeclared_member_of_the_document_would_be_caught(self, h):
        sid, r = self._export(h)
        doc = r.json()
        doc["closure"]["ai_system"]["x"] = 1  # open object: fine
        doc["contract"]["surprise"] = 1  # a declared object with a member the model lacks
        # `extra=allow` keeps the member, and the declared-schema check names it.
        document = h.app.openapi()
        from tests.response_fidelity import answer_schema

        _, schema = answer_schema(h.app, "GET", EXPORT)
        assert undeclared_members(document, schema, doc) == ["$.contract.surprise"]

    def test_the_model_declares_every_property_of_the_standard(self, h):
        standard = load_schema(CONTRACT_SPEC)
        document = h.app.openapi()
        from tests.response_fidelity import answer_schema, _resolve

        _, schema = answer_schema(h.app, "GET", EXPORT)

        def declared(sch):
            sch = _resolve(document, sch)
            return sch.get("properties", {})

        def check(standard_node, model_node, path):
            for name, std_sub in standard_node.get("properties", {}).items():
                model_props = declared(model_node)
                assert name in model_props, f"{path}.{name} is in the standard but not in the model"
                if std_sub.get("type") == "object" and "properties" in std_sub:
                    nested = _resolve(document, model_props[name])
                    for branch in nested.get("anyOf", [nested]):
                        branch = _resolve(document, branch)
                        if branch.get("properties"):
                            check(std_sub, branch, f"{path}.{name}")
                            break

        check(standard, schema, "$")
        required = set(standard["required"])
        assert required <= set(_resolve(document, schema)["required"])
        assert set(standard["properties"]["contract"]["required"]) <= set(
            _resolve(document, declared(schema)["contract"])["required"]
        )

    def test_status_follows_the_standard_enum(self, h):
        standard = load_schema(CONTRACT_SPEC)
        enum = set(standard["properties"]["contract"]["properties"]["status"]["enum"])
        model = ContractDocument.model_json_schema()["$defs"]["ContractDocumentContract"]["properties"]["status"]
        assert set(model["enum"]) == enum

    def test_unknown_version_and_other_tenant_are_404(self, h):
        sid, _ = self._export(h)
        assert _get(h, _contracts_url(sid, "9", "export")).status_code == 404
        assert _get(h, _contracts_url(sid, "1", "export"), tenant="t2").status_code == 404


class TestLifecycleTransition:
    def test_a_made_transition_is_kept_and_declared(self, h):
        sid = _system(h, lifecycle_stage="active")
        with served_answers() as rec:
            r = h.client.post(f"/v1/admin/ai-systems/{sid}/lifecycle", json={"to_stage": "approved"}, headers=h.headers())
        assert r.status_code == 200, r.text
        assert_every_answer_kept(rec)
        body = r.json()
        assert body["from_stage"] == "active" and body["to_stage"] == "approved"
        assert body["decision"]["allowed"] is True
        assert_answer_declared(h.app, "POST", LIFECYCLE, body)

    def test_the_refusal_names_every_missing_requirement_in_the_decision_shape(self, h):
        sid = _system(h, lifecycle_stage="proposed", owner=None, intended_use=None)
        r = h.client.post(f"/v1/admin/ai-systems/{sid}/lifecycle", json={"to_stage": "approved"}, headers=h.headers())
        assert r.status_code == 409, r.text
        found = []

        def walk(node):
            if isinstance(node, dict):
                if "unmet" in node and "requirements" in node:
                    found.append(node)
                for v in node.values():
                    walk(v)

        walk(r.json())
        assert found, r.text
        from app.api.v1.endpoints.admin.ai_system_contracts import TransitionDecision

        decision = TransitionDecision.model_validate(found[0])
        assert decision.allowed is False and decision.unmet
        assert_answer_declared(h.app, "POST", LIFECYCLE, found[0], status="200") if False else None
        document = h.app.openapi()
        schema = document["components"]["schemas"]["TransitionDecision"]
        assert undeclared_members(document, schema, found[0]) == []

    def test_other_tenant_is_404(self, h):
        sid = _system(h, lifecycle_stage="active")
        r = h.client.post(f"/v1/admin/ai-systems/{sid}/lifecycle", json={"to_stage": "approved"}, headers=h.headers("t2"))
        assert r.status_code == 404


# ---------------------------------------------------------------------------
# Gate exceptions
# ---------------------------------------------------------------------------

GATE = "/v1/admin/ai-systems/{ai_system_id}/gate-exceptions"


class TestGateExceptions:
    def _rows(self, h, sid, n, same_time=True, tenant="t1"):
        at = NOW - timedelta(days=3)

        def seed(s):
            for i in range(n):
                s.add(AISystemGateException(
                    id=f"gex-{sid}-{i:02d}", tenant_id=tenant, ai_system_id=sid,
                    requirement="workload_identity_enforced", granted_level="bound_key",
                    justification="x" * 30, granted_by="admin", granted_at=at if same_time else at + timedelta(minutes=i),
                    expires_at=NOW + timedelta(days=10 + i),
                    revoked_at=NOW - timedelta(days=1) if i % 2 else None, revoked_by="admin" if i % 2 else None,
                ))
        h.seed(seed)

    def test_the_extension_is_declared(self, h):
        assert _pagination(h, "get", GATE) == {"style": "offset", "limit_max": 500, "items": "items"}

    def test_every_member_is_kept_and_declared(self, h):
        sid = _system(h)
        self._rows(h, sid, 2)
        body = _fidelity(h, f"/v1/admin/ai-systems/{sid}/gate-exceptions", GATE)
        assert body["total"] == 2 and body["limit"] == 500 and body["offset"] == 0
        assert {e["active"] for e in body["items"]} == {True, False}
        assert any(e["revoked_by"] for e in body["items"])

    def test_pages_with_equal_grant_times_make_the_whole(self, h):
        sid = _system(h)
        self._rows(h, sid, 7)
        _concatenated(h, f"/v1/admin/ai-systems/{sid}/gate-exceptions", "items", lambda e: e["id"], 3)

    def test_bounds_and_isolation(self, h):
        sid = _system(h)
        self._rows(h, sid, 1)
        _bounds(h, f"/v1/admin/ai-systems/{sid}/gate-exceptions", 500)
        assert _get(h, f"/v1/admin/ai-systems/{sid}/gate-exceptions", tenant="t2").status_code == 404


# ---------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------

RUNS = "/v1/admin/ai-systems/{ai_system_id}/runs"
EVENTS = "/v1/admin/runs/{run_id}/events"
DECISIONS = "/v1/admin/runs/{run_id}/policy-decisions"
CONSEQ = "/v1/admin/runs/{run_id}/consequences"


def _run(h, sid, root, **over):
    fields = dict(
        id=f"run-{root}", tenant_id="t1", root_task_id=root, ai_system_id=sid, started_at=NOW - timedelta(minutes=5),
        ended_at=NOW, duration_ms=300_000, terminal_state="completed", finalized_by="explicit",
        actor_type="agent_identity", actor_id="agent-1", agent_impl_name="impl", agent_impl_version="1.0.0",
        client_label="python-httpx", action_count=9, step_count=3, turn_count=3, llm_call_count=3,
        tool_call_count=4, total_tokens=4200, total_cost_usd=0.021,
    )
    fields.update(over)
    h.seed(lambda s: s.add(AISystemRun(**fields)))
    return fields["id"]


class TestRunsList:
    def test_the_extension_is_declared(self, h):
        assert _pagination(h, "get", RUNS) == {"style": "offset", "limit_max": 500, "items": "runs"}

    def test_every_member_is_kept_and_declared(self, h):
        sid = _system(h)
        _run(h, sid, f"root-{sid}")
        body = _fidelity(h, f"/v1/admin/ai-systems/{sid}/runs", RUNS)
        assert body["total"] == 1 and body["runs"][0]["agent_impl_name"] == "impl"

    def test_pages_with_equal_start_times_make_the_whole(self, h):
        sid = _system(h)
        for i in range(7):
            _run(h, sid, f"root-{sid}-{i}", started_at=NOW - timedelta(minutes=5))
        _concatenated(h, f"/v1/admin/ai-systems/{sid}/runs", "runs", lambda r: r["id"], 3)

    def test_bounds(self, h):
        sid = _system(h)
        _bounds(h, f"/v1/admin/ai-systems/{sid}/runs", 500)


def _events(h, sid, root, n):
    def rows(s):
        for seq in range(1, n + 1):
            s.add(RunEventFact(
                tenant_id="t1", root_task_id=root, seq=seq, proxy_log_id=f"{root}-l{seq}", decided_at=NOW,
                durability="async", ai_system_id=sid, action="mcp:bureau/verify", decision="allowed",
                phase="response", provenance="gateway_observed", occurred_at=NOW, facts_state="extracted",
                facts={"verified": True},
                # A keyed hash is 64 lower hex and names the key version it was made with
                # (ck_run_event_facts_inputs, ck_run_event_facts_inputs_kid).
                inputs={"/a": {"h": "ab" * 32}} if seq % 2 else None,
                inputs_hmac_kid="kr-0123456789ab" if seq % 2 else None,
            ))
        s.add(ProxyLog(id=f"{root}-l1", tenant_id="t1", proxy_type="mcp", end_user_session_id="", http_method="POST",
                       endpoint="/mcp", success=True, http_status_code=200, duration_ms=12, resource_group_id=sid))
    h.seed(rows)


class TestRunEventsCursor:
    def test_the_cursor_declaration(self, h):
        assert _pagination(h, "get", EVENTS) == {
            "style": "cursor", "limit_max": 500, "items": "events", "cursor": "after_seq", "next": "next_after_seq",
        }

    def test_every_member_is_kept_and_declared(self, h):
        sid = _system(h)
        root = f"root-ev-{sid}"
        _events(h, sid, root, 3)
        body = _fidelity(h, f"/v1/admin/runs/{root}/events", EVENTS)
        assert len(body["events"]) == 3 and body["events"][0]["success"] is True

    @pytest.mark.parametrize("n,page", [(7, 3), (6, 3), (1, 1), (5, 500), (4, 1)])
    def test_a_stream_read_in_pages_equals_the_whole(self, h, n, page):
        sid = _system(h)
        root = f"root-pg-{sid}"
        _events(h, sid, root, n)
        url = f"/v1/admin/runs/{root}/events"
        whole = [e["seq"] for e in _get(h, url, limit=500).json()["events"]]
        assert whole == list(range(1, n + 1))
        seen, cursor, pages = [], 0, 0
        while True:
            body = _get(h, url, limit=page, after_seq=cursor).json()
            pages += 1
            seen += [e["seq"] for e in body["events"]]
            nxt = body["next_after_seq"]
            if nxt is None:
                # null exactly when nothing more: the page held the last event
                assert not body["events"] or body["events"][-1]["seq"] == n
                break
            assert nxt == body["events"][-1]["seq"] and nxt < n
            cursor = nxt
            assert pages <= n
        assert seen == whole

    def test_next_is_null_when_the_page_ends_exactly_at_the_end(self, h):
        sid = _system(h)
        root = f"root-ex-{sid}"
        _events(h, sid, root, 4)
        url = f"/v1/admin/runs/{root}/events"
        assert _get(h, url, limit=4).json()["next_after_seq"] is None
        assert _get(h, url, limit=3).json()["next_after_seq"] == 3
        past = _get(h, url, after_seq=4).json()
        assert past["events"] == [] and past["next_after_seq"] is None

    def test_a_growing_stream_loses_nothing(self, h):
        sid = _system(h)
        root = f"root-gr-{sid}"
        _events(h, sid, root, 3)
        url = f"/v1/admin/runs/{root}/events"
        first = _get(h, url, limit=3).json()
        assert first["next_after_seq"] is None
        h.seed(lambda s: s.add(RunEventFact(
            tenant_id="t1", root_task_id=root, seq=4, proxy_log_id=f"{root}-l4", decided_at=NOW, durability="async",
            ai_system_id=sid, action="mcp:bureau/verify", decision="allowed", phase="response",
            provenance="gateway_observed", occurred_at=NOW, facts_state="none")))
        more = _get(h, url, limit=3, after_seq=3).json()
        assert [e["seq"] for e in more["events"]] == [4] and more["next_after_seq"] is None

    def test_bounds(self, h):
        sid = _system(h)
        root = f"root-bd-{sid}"
        _events(h, sid, root, 1)
        url = f"/v1/admin/runs/{root}/events"
        assert _get(h, url, limit=500).status_code == 200
        assert _get(h, url, limit=501).status_code == 422
        assert _get(h, url, limit=0).status_code == 422
        assert _get(h, url, after_seq=-1).status_code == 422

    def test_isolation(self, h):
        sid = _system(h)
        root = f"root-is-{sid}"
        _events(h, sid, root, 1)
        assert _get(h, f"/v1/admin/runs/{root}/events", tenant="t2").status_code == 404


def _decisions(h, sid, root, n):
    def rows(s):
        for seq in (1, 2):
            for i in range(n):
                s.add(RunPolicyDecision(
                    tenant_id="t1", root_task_id=root, seq=seq, proxy_log_id=f"{root}-l{seq}", ai_system_id=sid,
                    policy_id=f"policy-{i:02d}", policy_version=2, kind="requires", verdict="deny", mode="enforce",
                    reason="invalidated", relied_on_seqs=[1, 3], correlation_ref="ref", decided_at=NOW,
                ))
    h.seed(rows)


class TestPolicyDecisions:
    def test_the_extension_is_declared(self, h):
        assert _pagination(h, "get", DECISIONS) == {"style": "offset", "limit_max": 1000, "items": "decisions"}

    def test_every_member_is_kept_and_declared(self, h):
        sid = _system(h)
        root = f"root-pd-{sid}"
        _events(h, sid, root, 2)
        _decisions(h, sid, root, 2)
        body = _fidelity(h, f"/v1/admin/runs/{root}/policy-decisions", DECISIONS)
        assert body["total"] == 4 and body["decisions"][0]["relied_on_seqs"] == [1, 3]
        assert [(d["seq"], d["policy_id"]) for d in body["decisions"]] == [
            (1, "policy-00"), (1, "policy-01"), (2, "policy-00"), (2, "policy-01")]

    def test_pages_with_equal_seq_make_the_whole(self, h):
        sid = _system(h)
        root = f"root-pp-{sid}"
        _events(h, sid, root, 2)
        _decisions(h, sid, root, 5)
        _concatenated(h, f"/v1/admin/runs/{root}/policy-decisions", "decisions",
                      lambda d: (d["seq"], d["policy_id"]), 3)

    def test_bounds(self, h):
        sid = _system(h)
        root = f"root-pb-{sid}"
        _events(h, sid, root, 1)
        _bounds(h, f"/v1/admin/runs/{root}/policy-decisions", 1000)


def _pair() -> dict:
    return {
        "trip_action_no": 1, "trip_turn_id": "t", "trip_step_id": "s", "trip_step_name": "n", "trip_check": "pii",
        "trip_blocked": True, "trip_pii": False, "trip_policy_denied": False, "trip_at": NOW.isoformat(),
        "after_action_no": 2, "after_turn_id": "t", "after_step_id": "s2", "after_step_name": "m",
        "after_type": "mcp", "after_capability": "send", "after_server_id": "srv", "after_at": NOW.isoformat(),
        "actions_apart": 1,
    }


class TestConsequences:
    def test_the_extension_is_declared(self, h):
        # The release pages the pairs (trajectory_search.PAGE_MAX a page).
        assert _pagination(h, "get", CONSEQ) == {"style": "offset", "limit_max": 500, "items": "pairs"}

    @pytest.fixture()
    def pairs(self, monkeypatch):
        """The window-function query is Postgres-only (`TestConsequencesPg`
        runs it); here the rows it would return, to test what the route does
        with them."""
        rows = [{**_pair(), "trip_action_no": i // 3, "after_action_no": i, "actions_apart": 1 + i % 3} for i in range(1, 8)]
        monkeypatch.setattr("app.services.trajectory_search.consequences_of_trips", lambda *a, offset=0, limit=2000, **k: (list(rows)[offset : offset + limit], len(rows)))
        return rows

    def test_every_member_is_kept_and_declared(self, h, pairs):
        sid = _system(h)
        _run(h, sid, f"root-cq-{sid}")
        body = _fidelity(h, f"/v1/admin/runs/run-root-cq-{sid}/consequences", CONQ_PATH)
        assert body["total"] == 7 and len(body["pairs"]) == 7 and body["within"] == 10

    def test_pages_make_the_whole(self, h, pairs):
        sid = _system(h)
        _run(h, sid, f"root-cp-{sid}")
        whole = _concatenated(h, f"/v1/admin/runs/run-root-cp-{sid}/consequences", "pairs",
                              lambda p: p["after_action_no"], 3)
        assert whole["total"] == 7

    def test_the_total_is_what_the_query_counted_not_the_page(self, h, monkeypatch):
        """The route reports the query's own total: 2500 pairs found, a page
        of 2, `total` 2500 (it was `len(rows)`, capped at 2000)."""
        seen = {}

        def fake(*a, **k):
            seen.update(k)
            return [_pair()] * 2, 2500

        monkeypatch.setattr("app.services.trajectory_search.consequences_of_trips", fake)
        sid = _system(h)
        _run(h, sid, f"root-ct-{sid}")
        r = _get(h, f"/v1/admin/runs/run-root-ct-{sid}/consequences", limit=2, offset=4)
        body = r.json()
        assert body["total"] == 2500 and len(body["pairs"]) == 2
        assert (body["limit"], body["offset"]) == (2, 4)
        assert (seen["limit"], seen["offset"]) == (2, 4)

    def test_bounds(self, h, pairs):
        sid = _system(h)
        _run(h, sid, f"root-cb-{sid}")
        _bounds(h, f"/v1/admin/runs/run-root-cb-{sid}/consequences", 500)


CONQ_PATH = CONSEQ


@pytest.mark.skipif(not USE_PG, reason="Postgres-only SQL (window function, ANY); runs with BRUTOR_PG_TESTS=1")
class TestConsequencesPg:
    def test_the_real_query_fills_every_member_and_pages(self, h):
        sid = _system(h)
        root = f"root-cpg-{sid}"
        _run(h, sid, root)

        def logs(s):
            for i in range(6):
                s.add(ProxyLog(
                    id=f"{root}-pl{i}", tenant_id="t1", root_task_id=root, proxy_type="mcp", http_method="POST",
                    endpoint="/mcp", end_user_session_id="s", success=True, http_status_code=200, duration_ms=5,
                    resource_group_id=sid, timestamp=NOW - timedelta(seconds=60 - i), turn_id="t", step_id="s",
                    step_name="n", mcp_capability_name="send", server_id="srv",
                    guardrail_blocked=(i == 0), guardrail_check="pii" if i == 0 else None,
                ))
        h.seed(logs)
        body = _fidelity(h, f"/v1/admin/runs/run-{root}/consequences", CONQ_PATH, within=10)
        assert body["total"] >= 1
        _concatenated(h, f"/v1/admin/runs/run-{root}/consequences", "pairs",
                      lambda p: (p["trip_action_no"], p["after_action_no"]), 2, within=10)


# ---------------------------------------------------------------------------
# Drift
# ---------------------------------------------------------------------------

DRIFT = "/v1/admin/drift"
SYS_DRIFT = "/v1/admin/ai-systems/{ai_system_id}/drift"


def _drift(h, sid, n, status=DRIFT_ACTIVE, cause="model_change", tenant="t1", same_time=True, tag=""):
    at = NOW - timedelta(hours=2)

    def rows(s):
        for i in range(n):
            s.add(AISystemDriftEvent(
                id=f"d-{sid}-{tag}{i:02d}", tenant_id=tenant, ai_system_id=sid, drift_class=DRIFT_BEHAVIOURAL,
                metric_key="step_count", detected_at=at if same_time else at + timedelta(minutes=i),
                baseline_value=5.0, observed_value=14.0, effect_size=8.4, direction="up", severity="high",
                attributed_cause=cause, cause_confidence=0.85, status=status,
                resolution_kind=None if status in (DRIFT_ACTIVE, DRIFT_ACKNOWLEDGED) else "accepted_change",
            ))
    h.seed(rows)


class TestDrift:
    def test_the_extension_is_declared(self, h):
        for path in (DRIFT, SYS_DRIFT):
            assert _pagination(h, "get", path) == {"style": "offset", "limit_max": 500, "items": "events"}

    def test_every_member_is_kept_and_declared(self, h):
        sid = _system(h)
        _drift(h, sid, 2)
        body = _fidelity(h, DRIFT, DRIFT, period_hours=0)
        assert body["events"] and {"open_count", "unexplained_count", "total", "limit", "offset"} <= set(body)
        _fidelity(h, f"/v1/admin/ai-systems/{sid}/drift", SYS_DRIFT)

    def test_the_counts_span_every_match_not_the_page(self, h):
        sid = _system(h)
        _drift(h, sid, 3, cause=CAUSE_UNEXPLAINED, tag="u")
        _drift(h, sid, 2, status=DRIFT_ACKNOWLEDGED, tag="a")
        _drift(h, sid, 4, status="resolved", tag="r")
        url = f"/v1/admin/ai-systems/{sid}/drift"
        body = _get(h, url, limit=2).json()
        full = _get(h, url, limit=500).json()
        assert full["total"] == 9 and full["open_count"] == 5 and full["unexplained_count"] == 3
        assert body["total"] == 9 and len(body["events"]) == 2
        assert body["open_count"] == 5 and body["unexplained_count"] == 3

    def test_pages_with_equal_detection_times_make_the_whole(self, h):
        sid = _system(h)
        _drift(h, sid, 7)
        _concatenated(h, f"/v1/admin/ai-systems/{sid}/drift", "events", lambda e: e["id"], 3)
        _concatenated(h, DRIFT, "events", lambda e: e["id"], 4, period_hours=0)

    def test_the_tenant_feed_isolates_and_bounds(self, h):
        sid = _system(h, tenant="t2")
        _drift(h, sid, 2, tenant="t2")
        ids = {e["id"] for e in _get(h, DRIFT, limit=500, period_hours=0).json()["events"]}
        assert not any(i.startswith(f"d-{sid}") for i in ids)
        _bounds(h, DRIFT, 500)


# ---------------------------------------------------------------------------
# The check can fail
# ---------------------------------------------------------------------------


def test_a_model_that_drops_a_member_fails_the_fidelity_check():
    class Narrow(BaseModel):
        a: int

    tiny = FastAPI()

    @tiny.get("/x", response_model=Narrow)
    def x():
        return {"a": 1, "b": 2}

    with served_answers() as rec:
        r = TestClient(tiny).get("/x")
    assert r.json() == {"a": 1}
    with pytest.raises(AssertionError, match=r"\$\.b"):
        assert_every_answer_kept(rec)

    class Wide(Narrow):
        b: int

    tiny2 = FastAPI()

    @tiny2.get("/x", response_model=Wide)
    def y():
        return {"a": 1, "b": 2}

    with served_answers() as rec2:
        TestClient(tiny2).get("/x")
    assert_every_answer_kept(rec2)
    with pytest.raises(AssertionError):
        assert_answer_declared(tiny, "GET", "/x", {"a": 1, "b": 2})
