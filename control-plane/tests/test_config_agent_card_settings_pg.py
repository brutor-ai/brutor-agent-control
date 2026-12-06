# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `AgentCard` kind states the gateway's settings beside the card, as the
admin API keeps them (throwaway Postgres):

* `spec.skillSettings` (keyed by skill id, camelCase) and `spec.region` are
  written to `agent_cards.skill_settings` and `agent_cards.region`, the
  capability rows derived from them; the export writes them back and a
  second plan is empty;
* a key that is no skill id of the card, and a skill handler that names no
  Agent Skill of the tenant, are refused at their path;
* a change of the settings or the region leaves a tenant signature
  standing; the published card carries neither.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.agent_cards import create_agent_cards_router
from app.api.v1.endpoints.admin.config import create_config_router
from app.core.logging_system import BrutorLogger
from app.database.models.agent_card import AgentCard
from app.database.models.agent_card_capability import AgentCardCapability
from app.database.models.tenant import Tenant
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/config"
CARD = {
    "name": "Refund agent",
    "description": "Issues refunds within policy",
    "supportedInterfaces": [{"url": "https://agents.example.com/refund", "protocolBinding": "JSONRPC",
                             "protocolVersion": "1.0"}],
    "version": "1.0.0",
    "capabilities": {},
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [{"id": "billing.refund", "name": "Refund", "description": "Refund an order", "tags": ["payments"]},
               {"id": "lookup", "name": "Lookup", "description": "Look an order up", "tags": []}],
}
_n = {"i": 0}


def _encryption():
    from app.services.config_manager import ConfigManager
    from app.services.oauth.encryption_service import EncryptionService

    return EncryptionService(config_manager=ConfigManager(logger=BrutorLogger("t"), validate=False))


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-config-agent-card-settings")
    for url in throwaway_pg_database("config_agent_card_settings"):
        harness = build_admin_harness([create_config_router(log, encryption_service=_encryption()),
                                       create_agent_cards_router(log)], database_url=url)

        def seed(s):
            s.query(Tenant).filter_by(id="t1").one().features = {"a2a": True}

        harness.seed(seed)
        yield harness
        harness.close()


def _stack() -> str:
    _n["i"] += 1
    return f"cardset-{_n['i']}"


def _card(name: str, **spec) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": "AgentCard", "metadata": {"name": name},
            "spec": {"card": CARD, **spec}}


def _post(h, what, docs, stack, **extra):
    return h.client.post(f"{BASE}/{what}", json={"documents": docs, "stack": stack, **extra}, headers=h.headers("t1"))


def _ok(r) -> dict:
    assert r.status_code == 200, r.text
    return r.json()


def _problems(r) -> set:
    return {(p["path"], p["code"]) for p in r.json()["detail"]["problems"]}


SETTINGS = {"billing.refund": {"timeoutSecs": 30, "rateLimitPerHour": 600, "dataClassification": ["pii"],
                               "riskClasses": ["read_only", "idempotent"]},
            "lookup": {"enabled": False}}


def test_the_settings_and_the_region_round_trip(h):
    stack = _stack()
    name = f"refund-{stack}"
    docs = [_card(name, skillSettings=SETTINGS, region="eu-west-1", signing="tenant")]
    _ok(_post(h, "apply", docs, stack))
    with h.Factory() as s:
        row = s.query(AgentCard).filter_by(tenant_id="t1", name=name).one()
        assert row.region == "eu-west-1"
        assert row.skill_settings == {
            "billing.refund": {"timeout_secs": 30, "rate_limit_per_hour": 600, "data_classification": ["pii"],
                               "risk_classes": ["idempotent", "read_only"], "enabled": True},
            "lookup": {"enabled": False}}
        caps = {c.capability_name: c for c in s.query(AgentCardCapability).filter_by(agent_card_id=row.id)}
        assert caps["Refund"].timeout_secs == 30 and caps["Lookup"].enabled is False
        assert "region" not in row.signed_card_json
        assert not {"timeout_secs", "timeoutSecs"} & set(row.signed_card_json["skills"][0])
        signed = row.signed_card_json
    # The second plan is empty (risk classes as stored: distinct, sorted).
    plan = _ok(_post(h, "plan", docs, stack))
    assert {r["action"] for r in plan["resources"]} == {"noop"}, plan
    exported = _ok(h.client.get(f"{BASE}/export", params=[("kind", "AgentCard"), ("stack", stack)],
                                headers=h.headers("t1")))
    spec = next(d for d in exported["documents"] if d["metadata"]["name"] == name)["spec"]
    assert spec["region"] == "eu-west-1"
    assert spec["skillSettings"]["billing.refund"]["riskClasses"] == ["idempotent", "read_only"]
    assert spec["skillSettings"]["lookup"] == {"enabled": False}
    # A change of the settings and the region leaves the signature standing.
    docs = [_card(name, skillSettings={"lookup": {"timeoutSecs": 5}}, region="us-east-1", signing="tenant")]
    _ok(_post(h, "apply", docs, stack))
    with h.Factory() as s:
        row = s.query(AgentCard).filter_by(tenant_id="t1", name=name).one()
        assert row.trust_tier == "tenant_signed" and row.signed_card_json == signed
        assert row.skill_settings == {"lookup": {"timeout_secs": 5, "enabled": True}} and row.region == "us-east-1"
    # Left out: removed.
    _ok(_post(h, "apply", [_card(name, signing="tenant")], stack))
    with h.Factory() as s:
        row = s.query(AgentCard).filter_by(tenant_id="t1", name=name).one()
        assert row.skill_settings is None and row.region is None


@pytest.mark.parametrize("sigs", [None, []])
def test_a_card_without_signatures_is_stored_without_the_member(h, sigs):
    # The gateway reads the stored body as an A2A v1.0 AgentCard, whose
    # `signatures` is an array (serde refuses `null`): a card with none is
    # stored without the member, and the next plan is empty.
    stack = _stack()
    name = f"nosig-{stack}"
    docs = [_card(name, extendedCard={**CARD, "signatures": sigs})]
    docs[0]["spec"]["card"] = {**CARD, "signatures": sigs}
    _ok(_post(h, "apply", docs, stack))
    with h.Factory() as s:
        row = s.query(AgentCard).filter_by(tenant_id="t1", name=name).one()
        assert row.card_json == CARD and row.extended_card_json == CARD
    plan = _ok(_post(h, "plan", docs, stack))
    assert {r["action"] for r in plan["resources"]} == {"noop"}, plan


def test_a_key_that_is_no_skill_id_and_a_handler_with_no_skill_are_refused(h):
    stack = _stack()
    r = _post(h, "plan", [_card(f"c-{stack}", skillSettings={"refund": {"timeoutSecs": 5}})], stack)
    assert r.status_code == 422 and _problems(r) == {("spec.skillSettings.refund", "unknown_skill")}, r.text
    r = _post(h, "plan", [_card(f"c-{stack}", skillSettings={
        "lookup": {"handlerType": "skill", "handlerRef": "no-such-skill"}})], stack)
    assert r.status_code == 422 and _problems(r) == {("spec.skillSettings", "skill_settings_invalid")}, r.text


def test_a_gateway_setting_in_the_card_is_refused_at_plan(h):
    stack = _stack()
    card = {**CARD, "region": "eu-west-1",
            "skills": [{**CARD["skills"][0], "handler_type": "skill"}, CARD["skills"][1]]}
    r = _post(h, "plan", [{**_card(f"c-{stack}"), "spec": {"card": card}}], stack)
    assert r.status_code == 422
    assert _problems(r) == {("spec.card.region", "gateway_setting_in_card"),
                            ("spec.card.skills[0].handler_type", "gateway_setting_in_card")}, r.text
