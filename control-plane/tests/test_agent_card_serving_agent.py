# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An agent card names the agent identity that serves it.

The gateway binds a delegation to a card to that identity's principal, so
the delegate is held to the depth it was called at; where a depth limit
applies, a card that names none is refused as a target. So the identity a
card names must be one the gateway can bind: an identity of the card's
tenant, neither deleted nor revoked. Anything else is refused 422
`serving_agent_invalid`, naming the reason; a PATCH that omits the field
leaves it, one that sends null unbinds it. Responses and `to_dict()` carry
it.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.api.v1.endpoints.admin.agent_cards import create_agent_cards_router
from app.api.v1.models.admin.agent_card import AgentCardDetailResponse, AgentCardListItem
from app.core.logging_system import BrutorLogger
from app.database.models.agent_card import AgentCard
from app.database.models.agent_identity import AgentIdentity
from app.database.models.tenant import Tenant
from tests.admin_endpoint_harness import build_admin_harness

CARD = {"name": "billing-agent", "description": "d", "version": "1.0.0",
        "supportedInterfaces": [{"url": "https://agents.example/billing", "protocolBinding": "JSONRPC",
                                 "protocolVersion": "1.0"}],
        "capabilities": {}, "defaultInputModes": ["text/plain"], "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "billing.refund", "name": "billing.refund", "description": "Issue refunds",
                    "tags": ["billing"]}]}
BASE = "/v1/admin/agent-cards"


@pytest.fixture()
def h():
    harness = build_admin_harness([create_agent_cards_router(BrutorLogger("t"))])
    now = datetime.now(timezone.utc)

    def seed(s):
        for tid in ("t1", "t2"):
            s.query(Tenant).filter_by(id=tid).one().features = {"a2a": True}
        s.add(AgentIdentity(id="ag-live", tenant_id="t1", name="live"))
        s.add(AgentIdentity(id="ag-suspended", tenant_id="t1", name="suspended", status="suspended"))
        s.add(AgentIdentity(id="ag-revoked", tenant_id="t1", name="revoked", revoked_at=now))
        s.add(AgentIdentity(id="ag-deleted", tenant_id="t1", name="deleted", status="deleted", deleted_at=now,
                            enabled=False))
        s.add(AgentIdentity(id="ag-other", tenant_id="t2", name="other"))

    harness.seed(seed)
    yield harness
    harness.close()


def _create(h, **extra):
    return h.client.post(BASE, json={"name": "billing", "card_json": CARD, **extra}, headers=h.headers("t1"))


def _stored(h, card_id):
    s = h.Factory()
    try:
        return s.query(AgentCard).filter_by(id=card_id).one().serving_agent_id
    finally:
        s.close()


def test_a_card_names_a_live_identity_of_its_tenant(h):
    r = _create(h, serving_agent_id="ag-live")
    assert r.status_code == 201, r.text
    assert r.json()["serving_agent_id"] == "ag-live" and _stored(h, r.json()["id"]) == "ag-live"
    listed = h.client.get(BASE, headers=h.headers("t1")).json()["cards"][0]
    assert listed["serving_agent_id"] == "ag-live"


def test_a_suspended_identity_is_still_its_serving_agent(h):
    assert _create(h, serving_agent_id="ag-suspended").status_code == 201


def test_a_card_without_one_is_unbound(h):
    r = _create(h)
    assert r.status_code == 201 and r.json()["serving_agent_id"] is None


@pytest.mark.parametrize("agent_id, reason", [
    ("ag-other", "not_found"), ("nope", "not_found"), ("ag-revoked", "revoked"), ("ag-deleted", "deleted"),
])
def test_an_identity_the_gateway_cannot_bind_is_refused_with_the_reason(h, agent_id, reason):
    r = _create(h, serving_agent_id=agent_id)
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "serving_agent_invalid" and detail["reason"] == reason
    assert detail["serving_agent_id"] == agent_id and detail["message"]
    assert h.client.get(BASE, headers=h.headers("t1")).json()["total"] == 0


def test_an_update_binds_keeps_and_unbinds(h):
    card_id = _create(h).json()["id"]
    url = f"{BASE}/{card_id}"
    assert h.client.patch(url, json={"serving_agent_id": "ag-live"}, headers=h.headers("t1")).json()[
        "serving_agent_id"] == "ag-live"
    assert h.client.patch(url, json={"description": "x"}, headers=h.headers("t1")).json()["serving_agent_id"] == "ag-live"
    bad = h.client.patch(url, json={"serving_agent_id": "ag-revoked"}, headers=h.headers("t1"))
    assert bad.status_code == 422 and bad.json()["detail"]["reason"] == "revoked"
    assert _stored(h, card_id) == "ag-live"
    assert h.client.patch(url, json={"serving_agent_id": None}, headers=h.headers("t1")).json()[
        "serving_agent_id"] is None
    assert _stored(h, card_id) is None


def test_the_response_models_and_the_dict_carry_it():
    assert "serving_agent_id" in AgentCardListItem.model_fields
    assert "serving_agent_id" in AgentCardDetailResponse.model_fields
    card = AgentCard(id="c", tenant_id="t1", name="c", card_json={}, serving_agent_id="ag-live")
    assert card.to_dict()["serving_agent_id"] == "ag-live"


def test_a_card_created_with_its_serving_agent_tells_every_gateway(h):
    from tests.test_run_continuity_routes import _Redis

    h.app.state.redis = redis = _Redis()
    assert _create(h, serving_agent_id="ag-revoked").status_code == 422
    assert redis.published == []
    r = _create(h, serving_agent_id="ag-live")
    assert r.status_code == 201
    assert [(m["type"], m["id"]) for _c, m in redis.published] == [("agent_card", r.json()["id"])]
    redis.published.clear()
    h.client.patch(f"{BASE}/{r.json()['id']}", json={"serving_agent_id": None}, headers=h.headers("t1"))
    assert [m["type"] for _c, m in redis.published] == ["agent_card"]
