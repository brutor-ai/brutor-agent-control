# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A skill's price per invocation and an agent card's price per A2A task,
through the admin API.

Skills (`pricing`):
* create and PATCH store the normalised table and answer it; a refused
  table is a 422 `skill_pricing_invalid` naming `field` and `problem`;
* the price belongs to the skill, not to a published version: a published
  skill's price can be changed (its content cannot), and the change is in
  the skill's update audit entry as `{old, new}`; null removes it;
* the skills Brutor ships are declared free.

Agent cards (`task_pricing`):
* create and PATCH store the normalised table; a refused one is a 422
  `task_pricing_invalid`; null on PATCH removes it, a PATCH that does not
  name it keeps it; the change is in the card's update audit entry;
* card skill ids the table prices that the card does not publish are
  answered as `task_pricing_unknown_skills`;
* the price is not part of the card: setting it never invalidates the
  card's signature.
"""

from __future__ import annotations

import os

import pytest

from app.api.v1.endpoints.admin.agent_cards import create_agent_cards_router
from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.agent_card import AgentCard, TRUST_TIER_TENANT_SIGNED
from app.database.models.agent_skill import AgentSkill
from app.services.pricing import skill_pricing
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

SKILLS = "/v1/admin/agent-skills"
CARDS = "/v1/admin/agent-cards"
ON_PG = os.environ.get("BRUTOR_PG_TESTS") == "1"
#: Publication passes admission, whose first requirement is the version's
#: content identity: the hash only the database computes, on Postgres.
publishes = pytest.mark.skipif(not ON_PG, reason="publication needs the content hash Postgres computes "
                                                 "(admission; BRUTOR_PG_TESTS=1)")


@pytest.fixture()
def h():
    log = BrutorLogger("test-skill-task-pricing")
    harness = build_admin_harness(
        [create_agent_skills_admin_router(logger=log), create_agent_cards_router(log)],
        logger_name="test-skill-task-pricing",
    )
    yield harness
    harness.close()


@pytest.fixture()
def h_pg():
    """The harness on a throwaway Postgres database (`BRUTOR_PG_TESTS=1`)."""
    log = BrutorLogger("test-skill-task-pricing")
    for url in throwaway_pg_database("skill_pricing"):
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=log), create_agent_cards_router(log)],
            logger_name="test-skill-task-pricing", database_url=url,
        )
        yield harness
        harness.close()


def _audit(h, action, resource_id):
    s = h.Factory()
    try:
        return [
            a.details for a in s.query(TenantAdminAuditLog)
            .filter(TenantAdminAuditLog.action == action, TenantAdminAuditLog.resource_id == resource_id)
        ]
    finally:
        s.close()


#: The fields every change moves by itself; an audit's `changes` is held exact without them.
_BOOKKEEPING = frozenset({"updated_at"})


def _changes(h, action, resource_id):
    """The `changes` of the resource's last `action` audit, bookkeeping fields aside."""
    changes = _audit(h, action, resource_id)[-1]["changes"]
    return {k: v for k, v in changes.items() if k not in _BOOKKEEPING}


# -- skills -------------------------------------------------------------------

def _create_skill(h, **over):
    body = {
        "name": "sanctions-lookup",
        "description": "Looks a name up on the sanctions lists",
        "skill_md_content": "# Sanctions lookup\n\nCall the lookup script.",
    }
    body.update(over)
    return h.client.post(SKILLS, json=body, headers=h.headers())


def test_a_skill_is_created_with_its_normalised_price(h):
    r = _create_skill(h, pricing={"source": " Sanctions API metered ", "per_invocation": 0.150,
                                  "currency": "USD", "charge_on": "success"})
    assert r.status_code == 201, r.text
    skill = r.json()["skill"]
    assert skill["pricing"] == {"currency": "USD", "per_invocation": 0.15, "charge_on": "success",
                                "source": "Sanctions API metered"}
    assert list(skill["pricing"]) == ["currency", "per_invocation", "charge_on", "source"]
    assert _audit(h, "agent_skill_create", skill["id"])[0]["pricing"] == skill["pricing"]


@pytest.mark.parametrize("pricing,field,problem", [
    ([0.15], "", "not_an_object"),
    ({"currency": "EUR", "per_invocation": 0.15}, "currency", "currency_rate_missing"),
    ({"currency": "USD", "per_invocation": True}, "per_invocation", "not_a_number"),
    ({"currency": "USD", "per_invocation": -0.15}, "per_invocation", "out_of_range"),
    # $1000 is the tenant's default maximum price per call.
    ({"currency": "USD", "per_invocation": 1000.5}, "per_invocation", "above_price_limit"),
    ({"currency": "USD", "per_call": 0.15}, "per_call", "unknown_member"),
    ({"currency": "USD", "charge_on": "success"}, "charge_on", "charge_on_without_price"),
])
def test_a_refused_skill_price_is_a_coded_422(h, pricing, field, problem):
    r = _create_skill(h, pricing=pricing)
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "skill_pricing_invalid"
    assert (detail["field"], detail["problem"]) == (field, problem)
    s = h.Factory()
    try:
        assert s.query(AgentSkill).filter(AgentSkill.name == "sanctions-lookup").count() == 0
    finally:
        s.close()


@publishes
def test_a_published_skills_price_can_change_and_is_audited(h_pg):
    h = h_pg
    skill = _create_skill(h).json()["skill"]
    assert skill["pricing"] is None
    r = h.client.post(f"{SKILLS}/{skill['id']}/publish", json={"skill_id": skill["id"]}, headers=h.headers())
    assert r.status_code == 200, r.text

    # Its content stays frozen ...
    r = h.client.patch(f"{SKILLS}/{skill['id']}", json={"description": "changed"}, headers=h.headers())
    assert r.status_code == 409
    # ... its price does not.
    priced = {"currency": "USD", "per_invocation": 0.15}
    r = h.client.patch(f"{SKILLS}/{skill['id']}", json={"pricing": priced}, headers=h.headers())
    assert r.status_code == 200, r.text
    assert r.json()["skill"]["pricing"] == priced
    assert r.json()["skill"]["status"] == "published"
    assert _changes(h, "agent_skill_update", skill["id"]) == {
        "pricing": {"before": None, "after": priced},
        "pricing_normalised": {"before": None, "after": priced},
    }

    r = h.client.patch(f"{SKILLS}/{skill['id']}", json={"pricing": {"currency": "USD", "per_invocation": -1}},
                       headers=h.headers())
    assert r.status_code == 422 and r.json()["detail"]["code"] == "skill_pricing_invalid"

    r = h.client.patch(f"{SKILLS}/{skill['id']}", json={"pricing": None}, headers=h.headers())
    assert r.status_code == 200 and r.json()["skill"]["pricing"] is None


def test_the_skills_brutor_ships_are_declared_free(h):
    from app.database.seed_agent_skills import seed_agent_skills

    def seed(s):
        seed_agent_skills(s, "t1", None, BrutorLogger("seed"))

    h.seed(seed)
    s = h.Factory()
    try:
        shipped = s.query(AgentSkill).filter(AgentSkill.tenant_id == "t1").all()
        assert shipped
        for skill in shipped:
            assert skill.pricing == skill_pricing.BUILT_IN_PRICING, skill.name
            assert skill_pricing.resolve_skill(skill.pricing)[:2] == (0, "dispatch")
    finally:
        s.close()


# -- agent cards --------------------------------------------------------------

CARD = {
    "name": "fraud-screener",
    "description": "Screens applications for fraud",
    "version": "1.0.0",
    "supportedInterfaces": [{"url": "http://fraud.internal:9000", "protocolBinding": "JSONRPC",
                             "protocolVersion": "1.0"}],
    "capabilities": {},
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [{"id": "fraud_screen", "name": "Fraud screen", "description": "Screens", "tags": ["fraud"]},
               {"id": "ping", "name": "Ping", "description": "Pings", "tags": ["ops"]}],
}
TASK_TABLE = {"skills": {"ping": {}, "fraud_screen": {"per_task": 1.20, "charge_on": "success"},
                         "kyc_check": {"per_task": 0.8}},
              "default_per_task": 0.50, "currency": "USD", "source": "Partner rate card 2026"}
TASK_STORED = {"currency": "USD", "default_per_task": 0.5,
               "skills": {"fraud_screen": {"per_task": 1.2, "charge_on": "success"}, "kyc_check": {"per_task": 0.8},
                          "ping": {}},
               "source": "Partner rate card 2026"}


def _create_card(h, **over):
    body = {"name": "fraud-screener", "card_json": CARD}
    body.update(over)
    return h.client.post(CARDS, json=body, headers=h.headers())


def test_a_card_is_created_with_its_task_prices_and_unknown_skills(h):
    r = _create_card(h, task_pricing=TASK_TABLE)
    assert r.status_code == 201, r.text
    card = r.json()
    assert card["task_pricing"] == TASK_STORED
    assert card["task_pricing_unknown_skills"] == ["kyc_check"]
    listed = h.client.get(CARDS, headers=h.headers()).json()["cards"][0]
    assert listed["task_pricing"] == TASK_STORED
    assert listed["task_pricing_unknown_skills"] == ["kyc_check"]


@pytest.mark.parametrize("table,field,problem", [
    ({"currency": "USD", "skills": ["fraud_screen"]}, "skills", "skills_not_an_object"),
    ({"currency": "USD", "skills": {"fraud_screen": {"per_call": 1}}}, "skills.fraud_screen.per_call",
     "skill_entry_invalid"),
    ({"currency": "USD", "tools": {}}, "tools", "unknown_member"),
    ({"default_per_task": 0.5}, "currency", "currency_invalid"),
])
def test_a_refused_task_price_is_a_coded_422(h, table, field, problem):
    r = _create_card(h, task_pricing=table)
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "task_pricing_invalid"
    assert (detail["field"], detail["problem"]) == (field, problem)
    assert h.client.get(CARDS, headers=h.headers()).json()["cards"] == []


def test_patching_task_prices_keeps_the_signature_and_is_audited(h):
    card = _create_card(h).json()
    r = h.client.post(f"{CARDS}/{card['id']}/sign", headers=h.headers(), json={})
    assert r.status_code == 200 and r.json()["trust_tier"] == TRUST_TIER_TENANT_SIGNED

    r = h.client.patch(f"{CARDS}/{card['id']}", json={"task_pricing": TASK_TABLE}, headers=h.headers())
    assert r.status_code == 200, r.text
    assert r.json()["task_pricing"] == TASK_STORED
    assert r.json()["trust_tier"] == TRUST_TIER_TENANT_SIGNED
    assert r.json()["signature_valid"] is True
    assert _changes(h, "a2a.card.update", card["id"]) == {
        "task_pricing": {"before": None, "after": TASK_STORED},
        "task_pricing_normalised": {"before": None, "after": TASK_STORED},
        "task_pricing_unknown_skills": {"before": [], "after": ["kyc_check"]},
    }

    # A PATCH that does not name it keeps it.
    r = h.client.patch(f"{CARDS}/{card['id']}", json={"description": "new"}, headers=h.headers())
    assert r.json()["task_pricing"] == TASK_STORED
    assert _changes(h, "a2a.card.update", card["id"]) == {"description": {"before": None, "after": "new"}}

    # A refused PATCH changes nothing.
    r = h.client.patch(f"{CARDS}/{card['id']}", json={"task_pricing": {"currency": "USD", "default_per_task": "1"}},
                       headers=h.headers())
    assert r.status_code == 422 and r.json()["detail"]["problem"] == "not_a_number"

    r = h.client.patch(f"{CARDS}/{card['id']}", json={"task_pricing": None}, headers=h.headers())
    assert r.status_code == 200 and r.json()["task_pricing"] is None
    s = h.Factory()
    try:
        assert s.get(AgentCard, card["id"]).task_pricing is None
    finally:
        s.close()


def test_the_signed_payload_is_the_card_body_only():
    from app.services.a2a import card_signing

    card = AgentCard(id="c", tenant_id="t1", name="n", version="1", card_json=CARD, task_pricing=TASK_STORED,
                     trust_tier="unsigned")
    body = card_signing.canonical_json(card.card_json)
    assert b"per_task" not in body and b"task_pricing" not in body
