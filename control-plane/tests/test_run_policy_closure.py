# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Run policies, fact extractors and fact-source trust in an AI System's contract.

* The closure carries `run_policies` (by id: id, kind, effect, mode, enabled
  and the definition; never the version or a time) and `fact_extractors` (by
  action and phase), each only when the system has one, so a system without
  them keeps its contract hash.
* A source's trust is in the closure where the source is listed, only when
  it is trusted: `trusted_fact_source` on an MCP server and a skill entry,
  the server's per-tool overrides as `tool_fact_trust`, and the agent cards
  the system calls or reads facts from as `trusted_agent_cards`.
* The diff of two closures classifies every change: the shared fixture's
  widening cases through the real diff, and the same items in the contract
  diff an approver reads.
"""

from __future__ import annotations

import json

import pytest

from app.database.models.agent_card import AgentCard
from app.database.models.agent_identity import AgentGrant, AgentIdentity, ResourceGroupAgentMember
from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills
from app.database.models.ai_system_contract import hash_closure
from app.database.models.mcp_server import MCPServer
from app.database.models.mcp_server_tool_fact_trust import MCPServerToolFactTrust
from app.database.models.resource_group import resource_group_server_configs
from app.database.models.run_fact_extractor import RunFactExtractor
from app.database.models.run_policy import RunPolicy
from app.database.models.server_config import ServerConfig
from app.services import ai_system_contract_service as contracts
from app.services.ai_system_closure import resolve_closure
from app.services.run_policy_widening import compare_applies_to, diff_run_policy_terms, terms_of_closure
from tests.test_ai_system_contract_services import make_system, open_db

DEMO = {
    "kind": "requires",
    "applies_to": {"action": "mcp:bureau/get_report"},
    "event": {"action": "mcp:bureau/verify_identity", "phase": "response", "where": {"fact": "verified", "eq": True}},
    "correlate": {"event_fact": "applicant_id", "action_arg": "/applicant_id"},
    "within": "PT30M",
}
FACTS = [
    {"name": "verified", "path": "/structuredContent/verified", "type": "boolean"},
    {"name": "applicant_id", "path": "/structuredContent/applicant_id", "type": "string", "sensitive": True},
]


def _fixture():
    from tests.core_repo import core_repo_path

    path = core_repo_path() / "tests" / "fixtures" / "run_policy_cases.json"
    if not path.exists():
        pytest.fail(f"{path} is not in the core: the run policy fixture is required")
    return json.loads(path.read_text())


@pytest.fixture()
def db():
    # A server config may name a virtual server or an OAuth client.
    yield from open_db(extra_tables=("virtual_servers", "oauth_app_clients", "skill_sources"))


def _policy(db, pid, group="sys", **over):
    definition = {k: v for k, v in DEMO.items() if k != "kind"}
    row = RunPolicy(tenant_id="t1", group_id=group, id=pid, kind=over.pop("kind", "requires"),
                    definition=over.pop("definition", definition), effect=over.pop("effect", "deny"),
                    mode=over.pop("mode", "enforce"), version=over.pop("version", 1),
                    enabled=over.pop("enabled", True))
    db.add(row)
    db.flush()
    return row


def _extractor(db, rid, action, phase="response", facts=FACTS, group="sys"):
    db.add(RunFactExtractor(id=rid, tenant_id="t1", group_id=group, name=rid.replace("_", "-").lower(), action=action,
                            phase=phase, facts=facts))
    db.flush()


def _server(db, sid="srv-1", name="bureau", trusted=False, group="sys"):
    db.add(MCPServer(id=sid, tenant_id="t1", name=name, base_url="http://x", mcp_endpoint_path="/mcp",
                     trusted_fact_source=trusted))
    db.add(ServerConfig(id=f"cfg-{sid}", tenant_id="t1", name=f"{name} config", mcp_server_id=sid, enabled=True))
    db.flush()
    db.execute(resource_group_server_configs.insert().values(
        id=f"b-{sid}", resource_group_id=group, server_config_id=f"cfg-{sid}"))
    db.flush()


def _skill(db, sid="skill-1", name="credit-score", trusted=False, group="sys"):
    db.add(AgentSkill(id=sid, tenant_id="t1", name=name, description="d", version="1.0.0",
                      skill_md_content="# body", skill_md_hash="h",
                      trusted_fact_source=trusted))
    db.flush()
    db.execute(resource_group_agent_skills.insert().values(
        id=f"b-{sid}", resource_group_id=group, agent_skill_id=sid))
    db.flush()


def _card(db, cid, name, trusted):
    db.add(AgentCard(id=cid, tenant_id="t1", name=name, card_json={}, trusted_fact_source=trusted))
    db.flush()


def _a2a_grant(db, target, group="sys"):
    db.add(AgentIdentity(id="agent-1", tenant_id="t1", name="agent"))
    db.flush()
    db.add(ResourceGroupAgentMember(tenant_id="t1", group_id=group, agent_id="agent-1"))
    db.add(AgentGrant(id="g-1", tenant_id="t1", agent_id="agent-1", action_type="a2a_call", target=target,
                      effect="allow", enabled=True))
    db.flush()


#: A value planted in a corrupt member: the refusal never echoes it.
SECRET = "planted-value-7f3a"
_EVENT = {"action": "mcp:bureau/verify_identity", "phase": "response"}
_APPLIES = {"action": "mcp:bureau/get_report"}
_WELL_FORMED = {
    "requires": {"kind": "requires", "applies_to": _APPLIES, "event": _EVENT},
    "forbids_after": {"kind": "forbids_after", "applies_to": _APPLIES, "event": _EVENT},
    "at_most": {"kind": "at_most", "applies_to": _APPLIES, "event": _EVENT, "n": 3},
    "sum_at_most": {"kind": "sum_at_most", "applies_to": _APPLIES, "event": _EVENT, "sum": "/amount", "max": "10"},
    "exclusive": {"kind": "exclusive", "sides": [_EVENT, {"action": "mcp:bureau/other", "phase": "request"}]},
    "once_per": {"kind": "once_per", "applies_to": _APPLIES, "per": _EVENT},
    "consumes": {"kind": "consumes", "applies_to": _APPLIES, "outcome": {"dependency": "dep", "id": "screened"},
                 "match": {"record": {"kind": "application", "action_arg": "/application_id"}}},
    "confines": {"kind": "confines", "applies_to": {"action": "*"}, "during": {"skill": "crm-export"},
                 "allow": ["mcp:crm/read_*"]},
}


def _rule(kind, **over):
    rule = {"id": "p1", "effect": "deny", "mode": "enforce", **json.loads(json.dumps(_WELL_FORMED[kind]))}
    for key, value in over.items():
        if value is _ABSENT:
            rule.pop(key, None)
        else:
            rule[key] = value
    return rule


_ABSENT = object()

#: (kind, member, the corrupt value or _ABSENT): every required member
#: missing, and every member the closure normalises with a value of the
#: wrong shape.
CORRUPT = [
    *[(kind, member, _ABSENT) for kind, members in {
        "requires": ("applies_to", "event"), "forbids_after": ("applies_to", "event"),
        "at_most": ("applies_to", "event", "n"), "sum_at_most": ("applies_to", "event", "sum", "max"),
        "exclusive": ("sides",), "once_per": ("applies_to", "per"),
        "consumes": ("applies_to", "outcome", "match"),
        "confines": ("applies_to", "allow", "during"),
    }.items() for member in members],
    ("requires", "applies_to", SECRET),
    ("requires", "applies_to", {"action": 7}),
    ("requires", "event", SECRET),
    ("requires", "event", {"action": SECRET}),
    ("requires", "event", {"action": "a", "phase": "response", "where": [SECRET]}),
    ("requires", "event", {"action": "a", "phase": "response", "where": {"fact": "f", "in": SECRET}}),
    ("requires", "event", {"action": "a", "phase": "response", "provenance": SECRET}),
    ("requires", "invalidated_by", [SECRET]),
    ("at_most", "n", SECRET),
    ("at_most", "n", True),
    ("sum_at_most", "sum", 5),
    ("sum_at_most", "max", SECRET),
    ("sum_at_most", "max", "-1"),
    ("exclusive", "sides", SECRET),
    ("exclusive", "sides", [_EVENT]),
    ("exclusive", "sides", [_EVENT, SECRET]),
    ("once_per", "per", [SECRET]),
    ("consumes", "outcome", SECRET),
    ("consumes", "outcome", {"dependency": "dep"}),
    ("consumes", "outcome", {"dependency": "dep", "id": 9}),
    ("consumes", "match", SECRET),
    ("consumes", "match", {}),
    ("consumes", "match", {"record": SECRET}),
    ("consumes", "match", {"record": {"kind": "application"}}),
    ("consumes", "match", {"record": {"kind": "application", "action_arg": "/a"}, "ruleset": SECRET}),
    ("consumes", "match", {"record": {"kind": "application", "action_arg": "/a"}, "ruleset": [7]}),
    ("consumes", "max_age_seconds", SECRET),
    ("consumes", "max_age_seconds", True),
    ("requires", "correlate", SECRET),
    ("requires", "correlate", [SECRET]),
    ("requires", "within", SECRET),
    ("requires", "within", "PT25H"),
    ("requires", "message", 7),
    ("requires", "id", 7),
    ("requires", "effect", _ABSENT),
    ("requires", "mode", 7),
    ("requires", "enabled", SECRET),
    # `allow`, `during` and `condition`: the digest covers them, so a value
    # of another shape fails the closure as every other member does.
    ("confines", "allow", SECRET),
    ("confines", "allow", []),
    ("confines", "allow", None),
    ("confines", "allow", [7]),
    ("confines", "allow", [SECRET]),
    ("confines", "allow", ["mcp:crm/read_*", "mcp:crm/read_*"]),
    ("requires", "allow", ["mcp:crm/read_*"]),
    ("confines", "during", SECRET),
    ("confines", "during", None),
    ("confines", "during", {}),
    ("confines", "during", {"skill": 7}),
    ("confines", "during", {"skill": SECRET.upper()}),
    ("confines", "during", {"skill": "crm-export", "content_hash": None}),
    ("confines", "during", {"skill": "crm-export", "content_hash": SECRET}),
    ("confines", "during", {"skill": "crm-export", "version": SECRET}),
    ("requires", "during", [SECRET]),
    ("requires", "condition", 7),
    ("requires", "condition", None),
    ("requires", "condition", "   "),
    ("requires", "condition", "x" * 4097),
    ("confines", "condition", "action.args.amount > 1"),
    ("requires", "event", {**_EVENT, "condition": 7}),
    ("requires", "event", {**_EVENT, "condition": None}),
    ("requires", "event", {**_EVENT, "condition": ""}),
    ("requires", "event", {**_EVENT, "provenance": []}),
    ("requires", "event", {**_EVENT, "where": []}),
    ("requires", "invalidated_by", {**_EVENT, "condition": 7}),
    ("exclusive", "sides", [_EVENT, {"action": "mcp:bureau/other", "phase": "request", "condition": None}]),
    ("once_per", "per", {**_EVENT, "condition": 7}),
    ("consumes", "match", {"record": {"kind": "application", "action_arg": "/a"}, "ruleset": []}),
]


class TestACorruptStoredRuleFailsClosed:
    """A stored rule the closure cannot normalise whole is refused, never
    left out of the digest: a contract that does not cover a rule the
    gateway enforces would approve terms it never showed. The refusal names
    the member from a closed vocabulary and never echoes its value."""

    @pytest.mark.parametrize("kind", sorted(_WELL_FORMED))
    def test_every_well_formed_kind_normalises(self, kind):
        from app.services.ai_system_closure import run_policy_entry

        assert run_policy_entry(_rule(kind))["kind"] == kind

    @pytest.mark.parametrize(
        "kind, member, value", CORRUPT,
        ids=[f"{k}-{m}-{'absent' if v is _ABSENT else i}" for i, (k, m, v) in enumerate(CORRUPT)],
    )
    def test_a_corrupt_member_is_refused_by_name(self, kind, member, value):
        from app.services.ai_system_closure import RUN_POLICY_CLOSURE_MEMBERS, RunPolicyCorrupt, run_policy_entry

        with pytest.raises(RunPolicyCorrupt) as refused:
            run_policy_entry(_rule(kind, **{member: value}))
        assert refused.value.code == "run_policy_corrupt"
        assert refused.value.member == member
        assert member in RUN_POLICY_CLOSURE_MEMBERS
        assert str(refused.value) == (
            f"run_policy_corrupt: a stored run policy has no well-formed {member}; no contract can cover it"
        )
        assert SECRET not in str(refused.value) and SECRET not in repr(refused.value.args)

    @pytest.mark.parametrize("kind", [7, None, "no_such_kind"])
    def test_an_unknown_kind_is_refused(self, kind):
        from app.services.ai_system_closure import RunPolicyCorrupt, run_policy_entry

        with pytest.raises(RunPolicyCorrupt) as refused:
            run_policy_entry({**_rule("requires"), "kind": kind})
        assert refused.value.member == "kind"

    def test_the_closure_of_a_system_with_a_corrupt_stored_rule_is_refused(self, db):
        from app.services.ai_system_closure import RunPolicyCorrupt

        sys = make_system(db)
        _policy(db, "kyc-first")
        _policy(db, "broken", definition={"applies_to": _APPLIES, "event": SECRET})
        with pytest.raises(RunPolicyCorrupt) as refused:
            resolve_closure(db, sys)
        assert refused.value.member == "event" and refused.value.policy_id == "broken"
        assert SECRET not in str(refused.value)


class TestClosure:
    def test_a_system_without_them_keeps_its_hash(self, db):
        sys = make_system(db)
        _server(db)
        _skill(db)
        closure = resolve_closure(db, sys)
        for key in ("run_policies", "fact_extractors", "trusted_agent_cards"):
            assert key not in closure
        (server,) = closure["composition"]["mcp_servers"]
        (skill,) = closure["composition"]["skills"]
        for key in ("trusted_fact_source", "tool_fact_trust", "mcp_server_name"):
            assert key not in server
        assert "trusted_fact_source" not in skill
        # An untrusted override-free source and nothing else: the hash is the
        # one the system had before run policies existed.
        before = hash_closure(closure)
        db.expire_all()
        assert hash_closure(resolve_closure(db, sys)) == before

    def test_policies_are_sorted_terms_without_version_or_time(self, db):
        sys = make_system(db)
        _policy(db, "zeta-rule", version=7)
        _policy(db, "alpha-rule", mode="audit", enabled=False, effect="warn")
        policies = resolve_closure(db, sys)["run_policies"]
        assert [p["id"] for p in policies] == ["alpha-rule", "zeta-rule"]
        assert policies[0] == {
            "id": "alpha-rule", "kind": "requires", "effect": "warn", "mode": "audit", "enabled": False,
            "definition": {
                "applies_to": DEMO["applies_to"],
                "correlate": [DEMO["correlate"]],
                "event": {**DEMO["event"], "provenance": ["gateway_observed"], "where": [DEMO["event"]["where"]]},
                "within": "PT30M",
            },
        }

    def test_a_version_bump_alone_does_not_move_the_hash(self, db):
        sys = make_system(db)
        row = _policy(db, "kyc-first")
        before = hash_closure(resolve_closure(db, sys))
        row.version = 2
        db.flush()
        db.expire_all()
        assert hash_closure(resolve_closure(db, sys)) == before

    def test_a_policy_change_moves_the_hash(self, db):
        sys = make_system(db)
        row = _policy(db, "kyc-first")
        before = hash_closure(resolve_closure(db, sys))
        row.mode = "audit"
        db.flush()
        db.expire_all()
        assert hash_closure(resolve_closure(db, sys)) != before

    def test_another_systems_policies_are_not_in_it(self, db):
        sys = make_system(db)
        make_system(db, "other")
        _policy(db, "kyc-first", group="other")
        assert "run_policies" not in resolve_closure(db, sys)

    def test_extractors_are_sorted_by_action_then_phase(self, db):
        sys = make_system(db)
        _extractor(db, "rfx_2", "skill:score")
        _extractor(db, "rfx_3", "mcp:bureau/verify_identity", phase="response")
        _extractor(db, "rfx_1", "mcp:bureau/verify_identity", phase="error")
        extractors = resolve_closure(db, sys)["fact_extractors"]
        assert [(e["action"], e["phase"]) for e in extractors] == [
            ("mcp:bureau/verify_identity", "error"), ("mcp:bureau/verify_identity", "response"),
            ("skill:score", "response")]
        assert extractors[0] == {"action": "mcp:bureau/verify_identity", "phase": "error", "facts": FACTS}

    def test_a_trusted_server_and_its_overrides(self, db):
        sys = make_system(db)
        _server(db, trusted=True)
        db.add(MCPServerToolFactTrust(tenant_id="t1", mcp_server_id="srv-1", tool_name="zz_export", trusted=False))
        db.add(MCPServerToolFactTrust(tenant_id="t1", mcp_server_id="srv-1", tool_name="aa_lookup", trusted=True))
        db.flush()
        (server,) = resolve_closure(db, sys)["composition"]["mcp_servers"]
        assert server["trusted_fact_source"] is True
        assert server["mcp_server_name"] == "bureau"
        assert server["tool_fact_trust"] == [
            {"tool_name": "aa_lookup", "trusted": True}, {"tool_name": "zz_export", "trusted": False}]

    def test_an_untrusted_server_with_an_override_lists_the_override_only(self, db):
        sys = make_system(db)
        _server(db, trusted=False)
        db.add(MCPServerToolFactTrust(tenant_id="t1", mcp_server_id="srv-1", tool_name="lookup", trusted=True))
        db.flush()
        (server,) = resolve_closure(db, sys)["composition"]["mcp_servers"]
        assert "trusted_fact_source" not in server
        assert server["tool_fact_trust"] == [{"tool_name": "lookup", "trusted": True}]

    def test_a_trusted_skill(self, db):
        sys = make_system(db)
        _skill(db, trusted=True)
        (skill,) = resolve_closure(db, sys)["composition"]["skills"]
        assert skill["trusted_fact_source"] is True

    def test_trusted_cards_the_system_calls_or_reads(self, db):
        sys = make_system(db)
        _card(db, "c1", "fraud-screener", True)
        _card(db, "c2", "kyc-agent", True)
        _card(db, "c3", "untrusted-agent", False)
        _card(db, "c4", "unrelated-agent", True)
        # An a2a_call grant names the card by its id (the gateway decides on card.id).
        _a2a_grant(db, "c1")
        _extractor(db, "rfx_1", "a2a:kyc-agent")
        _extractor(db, "rfx_2", "a2a:untrusted-agent")
        assert resolve_closure(db, sys)["trusted_agent_cards"] == ["fraud-screener", "kyc-agent"]

    def test_a_grant_reaches_a_card_by_its_id_not_its_name(self, db):
        sys = make_system(db)
        _card(db, "c1", "fraud-screener", True)
        _a2a_grant(db, "fraud-screener")
        assert "trusted_agent_cards" not in resolve_closure(db, sys)

    def test_trust_granted_moves_the_hash(self, db):
        sys = make_system(db)
        _server(db, trusted=False)
        before = hash_closure(resolve_closure(db, sys))
        db.get(MCPServer, "srv-1").trusted_fact_source = True
        db.flush()
        db.expire_all()
        assert hash_closure(resolve_closure(db, sys)) != before


class TestWideningFixture:
    def test_every_case(self):
        cases = _fixture()["widening_cases"]
        assert len(cases) >= 48
        for case in cases:
            assert diff_run_policy_terms(case["before"], case["after"]) == case["expect"], case["name"]

    def test_every_case_through_a_closure_round_trip(self):
        # A rule stored in a closure (definition beside its columns) diffs
        # the same as the rule the operator wrote.
        for case in _fixture()["widening_cases"]:
            sides = []
            for side in (case["before"], case["after"]):
                sides.append(terms_of_closure(_closure_of(side)))
            got = diff_run_policy_terms(*sides)
            assert got == case["expect"], case["name"]

    @pytest.mark.parametrize(("before", "after", "expect"), [
        ("mcp:crm/*", "mcp:crm/export", "narrowed"),
        ("mcp:crm/export", "mcp:crm/*", "broadened"),
        ("mcp:crm/*", "mcp:crm/export_*", "narrowed"),
        ("mcp:crm/export_*", "mcp:crm/*", "broadened"),
        ("mcp:crm/export_?", "mcp:crm/export_*", "broadened"),
        ("mcp:crm/export_*", "mcp:crm/ex?ort_*", "changed"),
        ("mcp:crm/a", "mcp:crm/b", "changed"),
        ("mcp:crm/a", "mcp:crm/a", "same"),
    ])
    def test_applies_to(self, before, after, expect):
        assert compare_applies_to(before, after) == expect


def _closure_of(side):
    """A closure carrying a fixture side's terms."""
    columns = ("id", "kind", "effect", "mode", "enabled")
    closure = {
        "run_policies": [
            {"id": r["id"], "kind": r["kind"], "effect": r["effect"], "mode": r.get("mode", "audit"),
             "enabled": r.get("enabled", True), "definition": {k: v for k, v in r.items() if k not in columns}}
            for r in side.get("run_policies") or []
        ],
        "fact_extractors": side.get("fact_extractors") or [],
        "composition": {"mcp_servers": [], "skills": []},
        "trusted_agent_cards": [],
    }
    for s in side.get("sources") or []:
        if s["kind"] == "mcp":
            entry = {"id": f"cfg-{s['name']}", "name": f"{s['name']} config"}
            if s.get("trusted_fact_source") or s.get("tool_fact_trust"):
                entry["mcp_server_name"] = s["name"]
            if s.get("trusted_fact_source"):
                entry["trusted_fact_source"] = True
            if s.get("tool_fact_trust"):
                entry["tool_fact_trust"] = [{"tool_name": t, "trusted": v}
                                            for t, v in sorted(s["tool_fact_trust"].items())]
            closure["composition"]["mcp_servers"].append(entry)
        elif s["kind"] == "skill":
            entry = {"id": f"id-{s['name']}", "name": s["name"]}
            if s.get("trusted_fact_source"):
                entry["trusted_fact_source"] = True
            closure["composition"]["skills"].append(entry)
        elif s.get("trusted_fact_source"):
            closure["trusted_agent_cards"].append(s["name"])
    return closure


class TestContractDiff:
    def test_the_items_are_in_the_contract_diff(self):
        before = _closure_of({"run_policies": [{"id": "kyc-first", "effect": "deny", "mode": "enforce", **DEMO}]})
        after = _closure_of({"run_policies": [{"id": "kyc-first", "effect": "warn", "mode": "audit", **DEMO}]})
        diff = contracts.diff_closures(before, after)
        items = [(d["kind"], d["subject"], d["change"]) for d in diff["widened"]]
        assert ("run_policy", "policy:kyc-first", "effect_relaxed") in items
        assert ("run_policy", "policy:kyc-first", "mode_relaxed") in items
        assert diff["has_widened_permissions"] is True
        assert all(d["detail"] for d in diff["widened"])

    def test_a_narrowing_and_a_change(self):
        rule = {"id": "kyc-first", "effect": "warn", "mode": "audit", **DEMO}
        before = _closure_of({"run_policies": [rule]})
        after = _closure_of({"run_policies": [{**rule, "effect": "deny", "message": "Verify first."}]})
        diff = contracts.diff_closures(before, after)
        assert diff["widened_count"] == 0 and diff["has_widened_permissions"] is False
        assert [(d["subject"], d["change"]) for d in diff["narrowed"]] == [("policy:kyc-first", "effect_tightened")]
        assert [(d["subject"], d["change"]) for d in diff["changed"]] == [("policy:kyc-first", "message_changed")]

    def test_extractor_and_trust_items(self):
        before = _closure_of({"fact_extractors": [{"action": "mcp:bureau/v", "phase": "response", "facts": FACTS}]})
        after = _closure_of({"sources": [{"kind": "mcp", "name": "bureau", "trusted_fact_source": True}]})
        diff = contracts.diff_closures(before, after)
        # The server itself also enters the composition: that item is the
        # composition's, not a run-policy term.
        kinds = {(d["kind"], d["change"]) for d in diff["widened"] if "change" in d}
        assert ("fact_extractor", "extractor_removed") in kinds
        assert ("fact_source", "trust_granted") in kinds

    def test_closures_without_terms_diff_to_nothing(self):
        diff = contracts.diff_closures({"composition": {}}, {"composition": {}})
        assert diff["widened_count"] == diff["narrowed_count"] == diff["changed_count"] == 0

    def test_a_minted_contract_carries_the_items(self, db):
        sys = make_system(db)
        row = _policy(db, "kyc-first")
        v1, _ = contracts.mint(db, sys)
        row.mode = "audit"
        db.flush()
        db.expire_all()
        v2, created = contracts.mint(db, sys)
        assert created and v2.version == 2
        diff = v2.diff_summary or {}
        assert any(d.get("change") == "mode_relaxed" for d in diff.get("widened", [])), diff


# ---------------------------------------------------------------------------
# allow, during and condition are contract terms
# ---------------------------------------------------------------------------

#: A skill-scoped allow-list, and a `requires` with a rule condition and an
#: event condition: the three members the closure once left out.
CONFINES = {
    "kind": "confines", "applies_to": {"action": "*"}, "during": {"skill": "crm-*"},
    "allow": ["mcp:crm/read_*", "mcp:crm/export"],
}
CONDITIONED = {
    "kind": "requires",
    "applies_to": {"action": "mcp:payments/transfer_funds"},
    "event": {"action": "mcp:risk/approve_limit", "phase": "response",
              "condition": "event.facts.limit_eur >= action.args.amount"},
    "condition": "has(action.args.amount) && action.args.amount > 10000",
    "within": "PT1H",
}
PIN = "ab" * 32


@pytest.fixture(params=["sqlite", "postgres"])
def any_db(request):
    """The closure of rules stored in either dialect: Postgres stores a
    definition as JSONB (its own key order), SQLite as text."""
    if request.param == "sqlite":
        yield from open_db(extra_tables=("virtual_servers", "oauth_app_clients", "skill_sources"))
        return
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.database import Base
    from app.database.models.tenant import Tenant
    import app.database.models  # noqa: F401
    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("closure_terms"):
        if url is None:
            pytest.skip("BRUTOR_PG_TESTS is not 1: no Postgres for the closure's postgres case")
        engine = create_engine(url, future=True)
        Base.metadata.create_all(engine)
        session = sessionmaker(bind=engine, future=True)()
        session.add(Tenant(id="t1", name="t1", display_name="T1", organization_name="T1",
                           primary_contact_email="a@b.c", is_active=True, is_default=False, is_trial=False,
                           suspended=False, billing_plan="self_hosted", features={}))
        session.commit()
        try:
            yield session
        finally:
            session.rollback()
            session.close()
            engine.dispose()


def _store(db, pid, rule, **columns):
    definition = {k: v for k, v in rule.items() if k not in ("id", "kind", "effect", "mode")}
    return _policy(db, pid, kind=rule["kind"], definition=definition, **columns)


def _closure_after(db, sys, row, **definition):
    """The closure once `row`'s definition has the members given (None
    removes one)."""
    new = {**row.definition, **definition}
    row.definition = {k: v for k, v in new.items() if v is not None}
    db.flush()
    db.expire_all()
    return resolve_closure(db, sys)


def _named(diff, bucket="widened"):
    return [(d["subject"], d["change"]) for d in diff[bucket]]


class TestAllowDuringAndConditionAreContractTerms:
    """A `confines`' allow-list, the `during`
    skill selector and every condition are in the contract digest, so a
    widened run policy is a contract change an approver reads, each changed
    field named."""

    def test_a_wider_allow_list_moves_the_digest_and_is_named(self, any_db):
        sys = make_system(any_db)
        row = _store(any_db, "crm-only", CONFINES)
        before = resolve_closure(any_db, sys)
        (entry,) = before["run_policies"]
        assert entry["definition"]["allow"] == ["mcp:crm/export", "mcp:crm/read_*"]
        assert entry["definition"]["during"] == {"skill": "crm-*"}
        after = _closure_after(any_db, sys, row, allow=[*CONFINES["allow"], "mcp:crm/delete_*"])
        assert hash_closure(after) != hash_closure(before)
        diff = contracts.diff_closures(before, after)
        assert _named(diff) == [("policy:crm-only", "allow_added")]
        assert diff["widened"][0]["detail"] == "crm-only: a confines policy's allow list gained an action"
        assert diff["has_widened_permissions"] is True

    def test_a_removed_condition_moves_the_digest_and_is_named(self, any_db):
        sys = make_system(any_db)
        row = _store(any_db, "limit-first", CONDITIONED)
        before = resolve_closure(any_db, sys)
        (entry,) = before["run_policies"]
        assert entry["definition"]["condition"] == CONDITIONED["condition"]
        assert entry["definition"]["event"]["condition"] == CONDITIONED["event"]["condition"]
        after = _closure_after(any_db, sys, row, event={k: v for k, v in CONDITIONED["event"].items()
                                                         if k != "condition"})
        assert hash_closure(after) != hash_closure(before)
        diff = contracts.diff_closures(before, after)
        assert _named(diff) == [("policy:limit-first", "event.condition_removed")]
        assert diff["widened"][0]["detail"] == "limit-first: a run policy's event condition was removed"

    def test_a_changed_rule_condition_moves_the_digest_and_is_named(self, any_db):
        sys = make_system(any_db)
        row = _store(any_db, "limit-first", CONDITIONED)
        before = resolve_closure(any_db, sys)
        after = _closure_after(any_db, sys, row, condition="has(action.args.amount) && action.args.amount > 50000")
        assert hash_closure(after) != hash_closure(before)
        diff = contracts.diff_closures(before, after)
        assert _named(diff) == [("policy:limit-first", "condition_changed")]
        assert diff["widened"][0]["detail"] == "limit-first: a run policy's condition was changed"

    @pytest.mark.parametrize(("during", "change", "text"), [
        # The selector names fewer activations: the policy applies to fewer steps.
        ({"skill": "crm-export"}, "during_skill_changed", "a run policy applies while another skill is active"),
        ({"skill": "crm-*", "content_hash": PIN}, "during_version_changed",
         "a run policy applies while another version of its skill is active"),
    ])
    def test_a_narrower_during_selector_moves_the_digest_and_is_named(self, any_db, during, change, text):
        sys = make_system(any_db)
        row = _store(any_db, "crm-only", CONFINES)
        before = resolve_closure(any_db, sys)
        after = _closure_after(any_db, sys, row, during=during)
        assert hash_closure(after) != hash_closure(before)
        diff = contracts.diff_closures(before, after)
        assert _named(diff) == [("policy:crm-only", change)]
        assert diff["widened"][0]["detail"] == f"crm-only: {text}"

    def test_a_baseline_policy_scoped_to_a_skill_is_named(self, any_db):
        sys = make_system(any_db)
        row = _store(any_db, "limit-first", CONDITIONED)
        before = resolve_closure(any_db, sys)
        after = _closure_after(any_db, sys, row, during={"skill": "payments-*"})
        assert hash_closure(after) != hash_closure(before)
        assert _named(contracts.diff_closures(before, after)) == [("policy:limit-first", "during_added")]

    def test_every_changed_field_is_named_once(self, any_db):
        sys = make_system(any_db)
        crm = _store(any_db, "crm-only", CONFINES)
        limit = _store(any_db, "limit-first", CONDITIONED)
        before = resolve_closure(any_db, sys)
        crm.definition = {**crm.definition, "allow": [*CONFINES["allow"], "mcp:crm/delete_*"],
                          "during": {"skill": "crm-*", "content_hash": PIN}}
        limit.definition = {**{k: v for k, v in limit.definition.items() if k != "condition"},
                            "event": {k: v for k, v in CONDITIONED["event"].items() if k != "condition"}}
        any_db.flush()
        any_db.expire_all()
        diff = contracts.diff_closures(before, resolve_closure(any_db, sys))
        assert sorted(_named(diff)) == [("policy:crm-only", "allow_added"),
                                        ("policy:crm-only", "during_version_changed"),
                                        ("policy:limit-first", "event.condition_removed")]
        # The rule condition removed: the rule applies to more steps.
        assert _named(diff, "narrowed") == [("policy:limit-first", "condition_removed")]
        assert diff["narrowed"][0]["detail"] == "limit-first: a run policy's condition was removed"

    def test_the_same_terms_hash_alike_in_both_dialects(self, any_db):
        sys = make_system(any_db)
        _store(any_db, "crm-only", CONFINES)
        _store(any_db, "limit-first", CONDITIONED)
        entries = resolve_closure(any_db, sys)["run_policies"]
        from app.services.ai_system_closure import run_policy_entry

        expected = [run_policy_entry({**CONDITIONED, "id": "limit-first", "effect": "deny", "mode": "enforce"}),
                    run_policy_entry({**CONFINES, "id": "crm-only", "effect": "deny", "mode": "enforce"})]
        assert entries == sorted(expected, key=lambda e: e["id"])


def _entry(rule):
    from app.services.ai_system_closure import run_policy_entry

    return run_policy_entry({"id": "p1", "effect": "deny", "mode": "enforce", **rule})


def _digest(entry) -> str:
    import hashlib

    from app.services.run_policy_grammar import jcs

    return hashlib.sha256(jcs(entry).encode()).hexdigest()


class TestCanonicalisationOfTheNewTerms:
    """One normal form: key order never moves the digest, an absent member
    is omitted (never written as null), and a null or an empty list where
    the grammar wants a value is a corrupt rule, never the absent member."""

    def test_key_order_does_not_move_the_digest(self):
        reordered = {k: CONDITIONED[k] for k in reversed(list(CONDITIONED))}
        reordered["event"] = {k: CONDITIONED["event"][k] for k in reversed(list(CONDITIONED["event"]))}
        assert _digest(_entry(reordered)) == _digest(_entry(CONDITIONED))
        pinned = {**CONFINES, "during": {"skill": "crm-*", "content_hash": PIN}}
        swapped = {**CONFINES, "during": {"content_hash": PIN, "skill": "crm-*"}}
        assert _digest(_entry(swapped)) == _digest(_entry(pinned))

    def test_allow_order_does_not_move_the_digest(self):
        a = _entry(CONFINES)
        b = _entry({**CONFINES, "allow": list(reversed(CONFINES["allow"]))})
        assert a == b and a["definition"]["allow"] == ["mcp:crm/export", "mcp:crm/read_*"]

    def test_every_member_moves_the_digest(self):
        base = _digest(_entry(CONFINES))
        for other in ({**CONFINES, "allow": ["mcp:crm/read_*"]},
                      {**CONFINES, "during": {"skill": "crm-export"}},
                      {**CONFINES, "during": {"skill": "crm-*", "content_hash": PIN}}):
            assert _digest(_entry(other)) != base
        base = _digest(_entry(CONDITIONED))
        for other in ({**CONDITIONED, "condition": CONDITIONED["condition"] + " "},
                      {k: v for k, v in CONDITIONED.items() if k != "condition"},
                      {**CONDITIONED, "event": {**CONDITIONED["event"], "condition": "true"}},
                      {**CONDITIONED, "during": {"skill": "payments-*"}}):
            assert _digest(_entry(other)) != base

    def test_an_absent_member_is_omitted_never_null(self):
        plain = {k: v for k, v in CONDITIONED.items() if k != "condition"}
        plain["event"] = {k: v for k, v in CONDITIONED["event"].items() if k != "condition"}
        d = _entry(plain)["definition"]
        assert "condition" not in d and "during" not in d and "allow" not in d
        assert "condition" not in d["event"]
        assert "content_hash" not in _entry(CONFINES)["definition"]["during"]

    @pytest.mark.parametrize(("rule", "member"), [
        ({**CONDITIONED, "condition": None}, "condition"),
        ({**CONDITIONED, "event": {**CONDITIONED["event"], "condition": None}}, "event"),
        ({**CONFINES, "during": None}, "during"),
        ({**CONFINES, "during": {"skill": "crm-*", "content_hash": None}}, "during"),
        ({**CONFINES, "allow": None}, "allow"),
    ], ids=["rule-condition", "event-condition", "during", "content-hash", "allow"])
    def test_null_is_not_absent(self, rule, member):
        from app.services.ai_system_closure import RunPolicyCorrupt

        with pytest.raises(RunPolicyCorrupt) as refused:
            _entry(rule)
        assert refused.value.member == member

    @pytest.mark.parametrize(("rule", "member"), [
        ({**CONFINES, "allow": []}, "allow"),
        ({**CONDITIONED, "event": {**CONDITIONED["event"], "provenance": []}}, "event"),
        ({**CONDITIONED, "event": {**CONDITIONED["event"], "where": []}}, "event"),
        ({**CONDITIONED, "correlate": []}, "correlate"),
    ], ids=["allow", "provenance", "where", "correlate"])
    def test_an_empty_list_is_not_absent(self, rule, member):
        from app.services.ai_system_closure import RunPolicyCorrupt

        with pytest.raises(RunPolicyCorrupt) as refused:
            _entry(rule)
        assert refused.value.member == member
        # Absent, the member is the default (provenance) or simply not there.
        absent = {k: v for k, v in rule.items() if k != member} if member != "event" else {
            **rule, "event": {k: v for k, v in rule["event"].items() if v != []}}
        if member == "allow":
            return  # a confines without its allow-list is corrupt as well (required)
        _entry(absent)
