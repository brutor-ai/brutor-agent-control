# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An AgentIdentity document names a `skill_exec` grant's skill and an
`a2a_call` grant's agent card by their NAMES.

The gateway matches a `skill_exec` grant against the id of the skill version
that runs and an `a2a_call` grant against the card's id. A document's target
was stored as written, so a grant naming `refunds` or `refund-agent` matched
nothing: a deny or a hold by name was skipped beside an allow of `*` (fail
open), and an id written instead tied the file to one installation (and,
for a skill, to one of its versions).

Now the target is a reference (a document of the same apply or a live
resource): an unknown name is a plan problem and nothing is written, a
pattern other than `*` is refused, a card's name is stored as its id and
exported as its name, a skill's name is stored as the name (its identity
across versions, matched by the gateway against every version), and a
stored target a document cannot write is exported as stored with a warning.

With `BRUTOR_PG_TESTS=1` the module runs on an empty Postgres database.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from app.api.v1.endpoints.admin.agent_identities import create_agent_identities_router
from app.api.v1.endpoints.admin.config import create_config_router
from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.core.logging_system import BrutorLogger
from app.database.models.agent_card import AgentCard
from app.database.models.agent_identity import AgentGrant, AgentIdentity
from app.database.models.agent_skill import AgentSkill
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/config"
CARD, CARD_ID = "refund-agent", "agentcard-01JREFUND000000000000000000"
SKILL = "refunds"
MODEL = "support-chat"
VERSIONS = ("skill-01JREFUNDSV1000000000000000", "skill-01JREFUNDSV2000000000000000")
_n = {"i": 0}


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-config-grant-names")
    for url in throwaway_pg_database("config_as_code_grant_names"):
        harness = build_admin_harness([
            create_config_router(log),
            create_resource_groups_router(MagicMock(), log),
            create_agent_identities_router(log),
        ], database_url=url)

        def seed(s):
            s.add(LlmProvider(id="prov-openai-t1", tenant_id="t1", key="openai", display_name="OpenAI",
                              is_system=True, default_api_url="https://api.openai.com/v1"))
            s.add(LLModel(id="llm-support-t1", tenant_id="t1", name=MODEL, provider_id="prov-openai-t1",
                          model_name="gpt-5.2", mode="chat"))
            for skill_id, version in zip(VERSIONS, ("1.0.0", "2.0.0")):
                s.add(AgentSkill(id=skill_id, tenant_id="t1", name=SKILL, version=version, description="d",
                                 skill_md_content="# r", skill_md_hash="h", status="draft"))
            s.add(AgentCard(id=CARD_ID, tenant_id="t1", name=CARD, card_json={"name": CARD}))
            # Another tenant's names never resolve for t1.
            s.add(AgentCard(id="agentcard-01JOTHER0000000000000000000", tenant_id="t2", name="other-agent",
                            card_json={"name": "other-agent"}))
            s.add(AgentSkill(id="skill-01JOTHER00000000000000000000", tenant_id="t2", name="other-skill",
                             version="1.0.0", description="d", skill_md_content="# o", skill_md_hash="h",
                             status="draft"))

        harness.seed(seed)
        yield harness
        harness.close()


def _stack() -> str:
    _n["i"] += 1
    return f"gn-{_n['i']}"


def _agent(name, grants):
    return {"apiVersion": "ai.brutor/config/v1", "kind": "AgentIdentity", "metadata": {"name": name},
            "spec": {"grants": grants}}


def _grant(action_type, target, effect="deny"):
    return {"actionType": action_type, "target": target, "effect": effect}


def _post(h, what, docs, stack, **extra):
    return h.client.post(f"{BASE}/{what}", json={"documents": docs, "stack": stack, **extra}, headers=h.headers("t1"))


def _ok(r):
    assert r.status_code == 200, r.text
    return r.json()


def _problems(r) -> list:
    assert r.status_code == 422, r.text
    return [(p["document"], p["path"], p["code"]) for p in r.json()["detail"]["problems"]]


def _export(h, stack):
    return _ok(h.client.get(f"{BASE}/export", params=[("kind", "AgentIdentity"), ("stack", stack)],
                            headers=h.headers("t1")))


def _stored(h, name):
    with h.Factory() as s:
        agent = s.query(AgentIdentity).filter_by(tenant_id="t1", name=name, deleted_at=None).one()
        return sorted((g.action_type, g.target, g.effect) for g in s.query(AgentGrant).filter_by(agent_id=agent.id))


def test_a_skill_by_name_is_stored_by_name_and_a_card_by_name_by_its_id(h):
    stack = _stack()
    bot = f"bot-{stack}"
    docs = [_agent(bot, [_grant("skill_exec", "*", "allow"), _grant("skill_exec", SKILL),
                         _grant("skill_exec", f"{SKILL}/scripts/report.py", "approval_required"),
                         _grant("a2a_call", "*", "allow"), _grant("a2a_call", CARD)])]
    _ok(_post(h, "apply", docs, stack))
    assert _stored(h, bot) == sorted([
        ("a2a_call", "*", "allow"), ("a2a_call", CARD_ID, "deny"),
        ("skill_exec", "*", "allow"), ("skill_exec", SKILL, "deny"),
        ("skill_exec", f"{SKILL}/scripts/report.py", "approval_required")])
    exported = _export(h, stack)
    assert exported["warnings"] == []
    (doc,) = exported["documents"]
    assert sorted((g["actionType"], g.get("target", "*")) for g in doc["spec"]["grants"]) == sorted([
        ("a2a_call", "*"), ("a2a_call", CARD), ("skill_exec", "*"), ("skill_exec", SKILL),
        ("skill_exec", f"{SKILL}/scripts/report.py")])
    assert CARD_ID not in str(exported) and not any(v in str(exported) for v in VERSIONS)
    assert {r["action"] for r in _ok(_post(h, "plan", exported["documents"], stack))["resources"]} == {"noop"}
    assert {r["action"] for r in _ok(_post(h, "plan", docs, stack))["resources"]} == {"noop"}


@pytest.mark.parametrize("action_type, target", [
    ("skill_exec", "nowhere"), ("skill_exec", "nowhere/scripts/x.py"), ("skill_exec", VERSIONS[0]),
    ("skill_exec", "other-skill"), ("a2a_call", "nowhere"), ("a2a_call", CARD_ID), ("a2a_call", "other-agent"),
])
def test_a_grant_naming_what_the_installation_does_not_have_is_a_plan_problem(h, action_type, target):
    stack = _stack()
    bot = f"bot-{stack}"
    r = _post(h, "apply", [_agent(bot, [_grant(action_type, target)])], stack)
    assert _problems(r) == [(f"AgentIdentity/{bot}", "spec.grants[0].target", "reference_unresolved")]
    with h.Factory() as s:
        assert s.query(AgentIdentity).filter_by(tenant_id="t1", name=bot).first() is None


@pytest.mark.parametrize("action_type, target", [
    ("skill_exec", "ref*"), ("skill_exec", "*/scripts/x.py"), ("skill_exec", "refund?"), ("skill_exec", "refunds/"),
    ("a2a_call", "refund-*"), ("a2a_call", "agentcard-*"),
])
def test_a_pattern_other_than_any_is_refused(h, action_type, target):
    stack = _stack()
    r = _post(h, "plan", [_agent(f"bot-{stack}", [_grant(action_type, target)])], stack)
    assert (f"AgentIdentity/bot-{stack}", "spec.grants[0].target", "grant_target_invalid") in _problems(r)


def test_a_card_of_the_same_apply_is_resolved_to_the_id_it_is_created_with_and_cannot_be_pruned_under_it(h):
    stack = _stack()
    card, bot = f"card-{stack}", f"bot-{stack}"
    card_doc = {"apiVersion": "ai.brutor/config/v1", "kind": "AgentCard", "metadata": {"name": card},
                "spec": {"version": "1.0.0", "card": {
                    "name": card, "description": "d", "version": "1.0.0",
                    "supportedInterfaces": [{"url": "https://agents.example.com/x", "protocolBinding": "JSONRPC",
                                             "protocolVersion": "1.0"}],
                    "capabilities": {}, "defaultInputModes": ["text/plain"], "defaultOutputModes": ["text/plain"],
                    "skills": [{"id": "x", "name": "X", "description": "x", "tags": ["t"]}]}}}
    docs = [card_doc, _agent(bot, [_grant("a2a_call", card, "allow")])]
    _ok(_post(h, "apply", docs, stack))
    with h.Factory() as s:
        card_id = s.query(AgentCard).filter_by(tenant_id="t1", name=card).one().id
    assert _stored(h, bot) == [("a2a_call", card_id, "allow")]
    assert {r["action"] for r in _ok(_post(h, "plan", docs, stack))["resources"]} == {"noop"}
    r = _post(h, "plan", [docs[1]], stack, prune=True)
    assert r.status_code == 422 and "reference_deleted" in r.text


def test_a_stored_target_a_document_cannot_write_is_exported_as_stored_with_a_warning(h):
    stack = _stack()
    bot = f"bot-{stack}"
    _ok(_post(h, "apply", [_agent(bot, [_grant("skill_exec", SKILL), _grant("a2a_call", CARD)])], stack))
    with h.Factory() as s:
        agent = s.query(AgentIdentity).filter_by(tenant_id="t1", name=bot).one()
        for g in s.query(AgentGrant).filter_by(agent_id=agent.id):
            # A version's id (one version, the admin API's form) and a card
            # the installation no longer has.
            g.target = VERSIONS[0] if g.action_type == "skill_exec" else "agentcard-01JGONE000000000000000000"
        s.commit()
    exported = _export(h, stack)
    (doc,) = exported["documents"]
    assert sorted(g["target"] for g in doc["spec"]["grants"]) == sorted(
        ["agentcard-01JGONE000000000000000000", VERSIONS[0]])
    assert sum("names no" in w for w in exported["warnings"]) == 2
    assert sorted(_problems(_post(h, "plan", exported["documents"], stack))) == [
        (f"AgentIdentity/{bot}", "spec.grants[0].target", "reference_unresolved"),
        (f"AgentIdentity/{bot}", "spec.grants[1].target", "reference_unresolved")]


def test_an_llm_grant_names_the_model_by_its_name(h):
    """Stored as the Model's name (the gateway matches it against the model's
    name and the provider model it calls); an unknown name is a plan problem;
    a pattern other than `*` is refused; a stored provider model name (the
    admin API's) is exported as stored with a warning and refused by a plan."""
    stack = _stack()
    bot = f"bot-{stack}"
    docs = [_agent(bot, [_grant("llm_call", "*", "allow"), _grant("llm_call", MODEL)])]
    _ok(_post(h, "apply", docs, stack))
    assert _stored(h, bot) == [("llm_call", "*", "allow"), ("llm_call", MODEL, "deny")]
    assert {r["action"] for r in _ok(_post(h, "plan", docs, stack))["resources"]} == {"noop"}
    assert _problems(_post(h, "plan", [_agent(f"x-{stack}", [_grant("llm_call", "gpt-5.2")])], stack)) == [
        (f"AgentIdentity/x-{stack}", "spec.grants[0].target", "reference_unresolved")]
    assert (f"AgentIdentity/y-{stack}", "spec.grants[0].target", "grant_target_invalid") in _problems(
        _post(h, "plan", [_agent(f"y-{stack}", [_grant("llm_call", "gpt-*")])], stack))
    with h.Factory() as s:
        agent = s.query(AgentIdentity).filter_by(tenant_id="t1", name=bot).one()
        g = s.query(AgentGrant).filter_by(agent_id=agent.id, target=MODEL).one()
        g.target = "gpt-5.2"
        s.commit()
    exported = _export(h, stack)
    assert any("names no Model" in w for w in exported["warnings"])
    assert (f"AgentIdentity/{bot}", "spec.grants[1].target", "reference_unresolved") in _problems(
        _post(h, "plan", exported["documents"], stack))
