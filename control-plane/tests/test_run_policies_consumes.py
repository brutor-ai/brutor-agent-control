# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`consumes`, `sum_at_most`, `exclusive` and `once_per` at save, against the database.

* A `consumes` policy is validated against the system's own dependency
  edges, the delegate's outcome catalogue now and the guarded tool's input
  schema (read from the stored MCP server), and the answer to a create or an
  update carries the advice that did not stop the save (`warnings`).
* A `sum_at_most` refuses a pointer another policy of the system keeps
  sensitive (it is recorded as a keyed hash and cannot be added).
* An `exclusive` and a `once_per` policy name their actions, so their steps
  are written before they act.
* Nothing is advice on a read: only a write carries `warnings`.
"""

from __future__ import annotations

import pytest

from app.database.models.agent_card import AgentCard
from app.database.models.ai_system_dependency import AISystemDependency
from app.database.models.mcp_server import MCPServer
from app.database.models.resource_group import ResourceGroup
from tests.test_run_policy_routes import EXTRACTOR, _named, _system, _url, _with_extractor, h, published  # noqa: F401

COMMIT = "mcp:brutor-demo-applications/applications_set_recommendation"
CARD = "brutor-demo-fraud-screener"
CATALOGUE = [
    {"id": "screening_completed", "label": "Screening completed", "counts_toward_baseline": True,
     "variants": [{"id": "clear", "label": "Clear"}, {"id": "review", "label": "Review"}],
     "basis": {"require": ["record", "as_of", "ruleset"], "max_validity_seconds": 900}},
]
BASE = {
    "id": "recommend-on-fresh-screening",
    "kind": "consumes",
    "applies_to": {"action": COMMIT},
    "outcome": {"dependency": "dep-screener", "id": "screening_completed"},
    "match": {"record": {"kind": "application", "action_arg": "/application_id",
                         "version_arg": "/application_version"}, "ruleset": ["fc-rules@2026.11.*"]},
    "max_age_seconds": 600,
    "effect": "deny",
    "mode": "enforce",
    "message": "Screen the application again.",
}


def _consumes(sid, server="brutor-demo-applications", **over):
    """The rule of `BASE` for the system's own edge and a tool of `server`."""
    rule = {**BASE, **over}
    rule["applies_to"] = {"action": f"mcp:{server}/applications_set_recommendation"}
    rule["outcome"] = {**rule["outcome"], "dependency": f"dep-{sid}"}
    return rule


def _wire(h, caller, *, catalogue=CATALOGUE, role="shared_service", expected=("screening_completed",)):
    """The caller's edge to a delegate system that declares `catalogue`."""
    delegate = _system(h)
    card_id = f"card-{caller}"
    card_name = f"{CARD}-{caller}"

    def seed(s):
        group = s.query(ResourceGroup).filter_by(id=delegate).one()
        group.declared_outcomes = catalogue
        s.add(AgentCard(id=card_id, tenant_id="t1", name=card_name, version="1.0.0",
                        card_json={"name": card_name, "capabilities": []}))
        s.flush()
        s.add(AISystemDependency(
            id=f"dep-{caller}", tenant_id="t1", ai_system_id=caller, role=role,
            depends_on_system_id=delegate if role == "shared_service" else None,
            agent_card_id=card_id, criticality="critical", contributes_to_decision=True,
            expected_outcomes=list(expected), assumptions={}, declared_by="admin",
        ))

    h.seed(seed)
    return delegate


def _tool(h, properties):
    """An MCP server (unique name) whose tool takes `properties`; returns its name."""
    h.counter += 1
    name = f"applications-{h.counter}"
    h.seed(lambda s: s.add(MCPServer(
        id=f"srv-{h.counter}", tenant_id="t1", name=name, base_url="http://x", mcp_endpoint_path="/mcp",
        capabilities={"tools": [{"name": "applications_set_recommendation",
                                 "inputSchema": {"type": "object", "properties": {p: {} for p in properties}}}]},
    )))
    return name


def _post(h, sid, rule):
    return h.client.post(_url(sid, "run-policies"), json=rule, headers=h.headers())


class TestConsumes:
    def test_a_valid_policy_is_saved_without_warnings(self, h, published):
        sid = _system(h)
        _wire(h, sid)
        srv = _tool(h, ["application_id", "application_version", "recommendation"])
        r = _post(h, sid, _consumes(sid, srv))
        assert r.status_code == 201, r.text
        body = r.json()
        assert (body["kind"], body["mode"], body["max_age_seconds"]) == ("consumes", "enforce", 600)
        assert body["outcome"] == _consumes(sid, srv)["outcome"] and body["match"] == _consumes(sid, srv)["match"]
        assert body["warnings"] == []
        # Only the guarded action is named: the delegate's own step is written by the delegate path.
        assert set(_named(h, sid)) == {_consumes(sid, srv)["applies_to"]["action"]}

    def test_an_unknown_tool_schema_is_a_warning_on_create_and_update(self, h, published):
        sid = _system(h)
        _wire(h, sid)
        created = _post(h, sid, _consumes(sid))
        assert created.status_code == 201, created.text
        assert created.json()["warnings"] == [
            {"path": "/match/record/action_arg", "warning": "argument_not_in_schema:/application_id"},
            {"path": "/match/record/version_arg", "warning": "argument_not_in_schema:/application_version"},
        ]
        updated = h.client.put(_url(sid, "run-policies", "recommend-on-fresh-screening"), json=_consumes(sid), headers=h.headers())
        assert updated.status_code == 200, updated.text
        assert len(updated.json()["warnings"]) == 2
        # A read is not a write: no advice.
        got = h.client.get(_url(sid, "run-policies", "recommend-on-fresh-screening"), headers=h.headers()).json()
        assert got["warnings"] is None

    def test_a_pointer_outside_the_schema_is_refused_when_the_schema_is_known(self, h):
        sid = _system(h)
        _wire(h, sid)
        srv = _tool(h, ["application_id"])
        r = _post(h, sid, _consumes(sid, srv))
        assert r.status_code == 422
        assert r.json()["detail"]["problems"] == [
            {"path": "/match/record/version_arg", "problem": "argument_not_in_schema:/application_version"}]

    def test_freshness_resting_on_expires_alone_is_a_warning(self, h):
        sid = _system(h)
        catalogue = [{**CATALOGUE[0], "basis": {"require": ["record", "ruleset"], "max_validity_seconds": 900}}]
        _wire(h, sid, catalogue=catalogue)
        srv = _tool(h, ["application_id", "application_version"])
        rule = {k: v for k, v in _consumes(sid, srv).items() if k != "max_age_seconds"}
        r = _post(h, sid, rule)
        assert r.status_code == 201, r.text
        assert r.json()["warnings"] == [{"path": "/max_age_seconds", "warning": "freshness_from_expires_only"}]

    def test_the_edge_must_be_a_shared_service_of_this_system(self, h):
        sid = _system(h)
        other = _system(h)
        _wire(h, other)
        r = _post(h, sid, _consumes(sid))
        assert r.status_code == 422
        assert {"path": "/outcome/dependency", "problem": "dependency_not_shared_service"} in r.json()["detail"]["problems"]

    def test_an_external_edge_is_not_a_shared_service(self, h):
        sid = _system(h)
        _wire(h, sid, role="external")
        r = _post(h, sid, _consumes(sid))
        assert {"path": "/outcome/dependency", "problem": "dependency_not_shared_service"} in r.json()["detail"]["problems"]

    def test_the_outcome_must_be_expected_declared_and_carry_its_basis(self, h):
        sid = _system(h)
        _wire(h, sid, expected=("other_outcome",), catalogue=[
            {**CATALOGUE[0], "basis": {"require": ["record"], "max_validity_seconds": 900}}])
        problems = _post(h, sid, _consumes(sid)).json()["detail"]["problems"]
        assert {"path": "/outcome/id", "problem": "outcome_not_expected"} in problems
        assert {"path": "/outcome/id", "problem": "basis_not_required:as_of"} in problems
        assert {"path": "/outcome/id", "problem": "basis_not_required:ruleset"} in problems

    def test_the_outcome_must_be_in_the_delegates_catalogue(self, h):
        sid = _system(h)
        _wire(h, sid, catalogue=[])
        problems = _post(h, sid, _consumes(sid)).json()["detail"]["problems"]
        assert {"path": "/outcome/id", "problem": "outcome_not_declared"} in problems

    def test_a_variant_id_is_checked_against_the_catalogue_variants(self, h):
        sid = _system(h)
        _wire(h, sid)
        srv = _tool(h, ["application_id", "application_version"])
        good = {**_consumes(sid, srv), "outcome": {**_consumes(sid, srv)["outcome"], "id": "screening_completed.clear"}}
        assert _post(h, sid, good).status_code == 201
        bad = {**good, "id": "second-one", "outcome": {**_consumes(sid, srv)["outcome"], "id": "screening_completed.maybe"}}
        assert {"path": "/outcome/id", "problem": "outcome_not_declared"} in _post(h, sid, bad).json()["detail"]["problems"]

    def test_warn_is_not_an_effect_of_consumes(self, h):
        sid = _system(h)
        _wire(h, sid)
        r = _post(h, sid, {**_consumes(sid), "effect": "warn"})
        assert {"path": "/effect", "problem": "warn_not_allowed"} in r.json()["detail"]["problems"]


class TestSumAtMost:
    SUM = {
        "id": "transfer-total", "kind": "sum_at_most", "applies_to": {"action": "mcp:payments/transfer_funds"},
        "event": {"action": "mcp:payments/transfer_funds", "phase": "request"}, "sum": "/amount", "max": 25000,
        "within": "PT24H", "effect": "deny", "mode": "enforce",
    }

    def test_it_is_saved_and_read_back_as_written(self, h, published):
        sid = _system(h)
        r = _post(h, sid, self.SUM)
        assert r.status_code == 201, r.text
        body = r.json()
        assert (body["sum"], body["max"], body["within"], body["warnings"]) == ("/amount", "25000", "PT24H", [])

    def test_max_is_stored_as_its_canonical_decimal_string(self, h):
        sid = _system(h)
        body = _post(h, sid, {**self.SUM, "max": "25000.500"}).json()
        assert body["max"] == "25000.5"

    def test_a_sum_over_a_pointer_another_policy_keeps_sensitive_is_refused(self, h):
        sid = _system(h)
        keeper = {
            "id": "one-per-amount", "kind": "at_most", "applies_to": {"action": "mcp:payments/transfer_funds"},
            "event": {"action": "mcp:payments/transfer_funds", "phase": "request"}, "n": 3,
            "correlate": {"event_input": "/amount", "action_arg": "/amount", "sensitive": True},
            "effect": "deny",
        }
        assert _post(h, sid, keeper).status_code == 201
        r = _post(h, sid, self.SUM)
        assert r.status_code == 422
        assert r.json()["detail"]["problems"] == [{"path": "/sum", "problem": "sum_sensitive"}]

    def test_a_sum_over_a_pointer_another_systems_policy_keeps_sensitive_is_fine(self, h):
        mine, other = _system(h), _system(h)
        keeper = {
            "id": "one-per-amount", "kind": "at_most", "applies_to": {"action": "mcp:payments/transfer_funds"},
            "event": {"action": "mcp:payments/transfer_funds", "phase": "request"}, "n": 3,
            "correlate": {"event_input": "/amount", "action_arg": "/amount", "sensitive": True}, "effect": "deny",
        }
        assert _post(h, other, keeper).status_code == 201
        assert _post(h, mine, self.SUM).status_code == 201


class TestExclusiveAndOncePer:
    def test_exclusive_names_both_sides_and_applies_to_none(self, h, published):
        sid = _system(h)
        rule = {
            "id": "approve-or-decline", "kind": "exclusive",
            "sides": [{"action": "mcp:lending/approve_loan", "phase": "request"},
                      {"action": "mcp:lending/decline_loan", "phase": "request"}],
            "correlate": {"event_input": "/application_id", "action_arg": "/application_id"},
            "effect": "deny", "mode": "enforce",
        }
        r = _post(h, sid, rule)
        assert r.status_code == 201, r.text
        assert r.json()["applies_to"] is None and len(r.json()["sides"]) == 2
        assert set(_named(h, sid)) == {"mcp:lending/approve_loan", "mcp:lending/decline_loan"}
        assert _post(h, sid, {**rule, "id": "second", "applies_to": {"action": "mcp:lending/x"}}).status_code == 422

    def test_once_per_names_its_enabling_action_and_reads_its_fresh_timestamp(self, h, published):
        sid = _system(h)
        extractor = {"action": "mcp:underwriter/approve", "phase": "response", "facts": [
            {"name": "decision", "path": "/structuredContent/decision", "type": "string"},
            {"name": "case_id", "path": "/structuredContent/case_id", "type": "string"},
            {"name": "valid_until", "path": "/structuredContent/valid_until", "type": "timestamp"}]}
        assert h.client.post(_url(sid, "fact-extractors"), json=extractor, headers=h.headers()).status_code == 201
        rule = {
            "id": "one-wire-per-approval", "kind": "once_per", "applies_to": {"action": "mcp:bank/wire_out"},
            "per": {"action": "mcp:underwriter/approve", "phase": "response",
                    "where": {"fact": "decision", "eq": "approved"}, "fresh_until": {"fact": "valid_until"}},
            "correlate": {"event_fact": "case_id", "action_arg": "/case_id"}, "within": "PT1H",
            # In audit: neither server is bound to the system, so the
            # enabling event can never happen and enforce is refused.
            "effect": "deny", "mode": "audit",
        }
        r = _post(h, sid, rule)
        assert r.status_code == 201, r.text
        assert r.json()["per"]["fresh_until"] == {"fact": "valid_until"}
        assert ("unreachable_prerequisite", "action_not_bound") in {
            (c["code"], c["reason"]) for c in r.json()["checks"]}
        assert set(_named(h, sid)) == {"mcp:bank/wire_out", "mcp:underwriter/approve"}
        bad = {**rule, "id": "second", "per": {**rule["per"], "fresh_until": {"fact": "decision"}}}
        assert _post(h, sid, bad).json()["detail"]["problems"] == [
            {"path": "/per/fresh_until/fact", "problem": "fresh_until_not_timestamp"}]
