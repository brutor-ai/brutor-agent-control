# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# System overview: the unsigned Agent Cards warning

Signed cards are not required by default, so an unsigned card is trusted only
because of that. The overview lists them as a warning: count, names and a link
to each card. A card the gateway does not trust (a rule requires a signature),
a signed card, a revoked card and another tenant's card are not listed.
"""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from ulid import ULID

from app.api.v1.models.admin.system_ops import OverviewResponse
from app.database import Base
from app.database.models.a2a_card_signing_key import TenantA2ASettings
from app.database.models.agent_card import (
    TRUST_TIER_PARTNER_SIGNED,
    TRUST_TIER_REVOKED,
    TRUST_TIER_TENANT_SIGNED,
    TRUST_TIER_UNSIGNED,
    AgentCard,
)
from app.database.models.tenant import Tenant
from app.services.system_ops.overview import unsigned_card_warning


@pytest.fixture()
def db() -> Session:
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(bind=engine, tables=[Tenant.__table__, AgentCard.__table__,
                                                  TenantA2ASettings.__table__])
    s = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)()
    for tid in ("t1", "t2"):
        s.add(Tenant(id=tid, name=tid, display_name=tid, primary_contact_email=f"a@{tid}.example",
                     is_active=True, is_default=False, is_trial=False, suspended=False,
                     billing_plan="self_hosted"))
    s.commit()
    yield s
    s.close()
    engine.dispose()


def _card(db, name, *, tenant="t1", tier=TRUST_TIER_UNSIGNED, rule=None, enabled=True):
    c = AgentCard(id=f"agentcard-{ULID()}", tenant_id=tenant, name=name, version="1.0.0",
                  card_json={"name": name}, trust_tier=tier, enabled=enabled,
                  require_signed_cards=rule)
    db.add(c)
    db.commit()
    return c


def test_no_unsigned_cards_is_no_warning(db):
    _card(db, "signed", tier=TRUST_TIER_TENANT_SIGNED)
    assert unsigned_card_warning(db, "t1") is None


def test_lists_count_names_and_links(db):
    a = _card(db, "zeta")
    b = _card(db, "alpha")
    w = unsigned_card_warning(db, "t1")
    assert w["code"] == "unsigned_agent_cards"
    assert w["count"] == 2
    assert [i["name"] for i in w["items"]] == ["alpha", "zeta"]
    assert w["items"][0]["id"] == b.id
    assert w["items"][0]["target_route"] == "a2a-agent-cards"
    assert w["setting_route"] == "a2a-tenant-key"
    assert "not required" in w["detail"]
    assert a.id in {i["id"] for i in w["items"]}


def test_ignores_signed_revoked_disabled_and_other_tenants(db):
    _card(db, "p", tier=TRUST_TIER_PARTNER_SIGNED)
    _card(db, "r", tier=TRUST_TIER_REVOKED)
    _card(db, "off", enabled=False)
    _card(db, "other", tenant="t2")
    keep = _card(db, "keep")
    w = unsigned_card_warning(db, "t1")
    assert [i["id"] for i in w["items"]] == [keep.id]


def test_a_required_signature_removes_the_card_from_the_warning(db):
    db.add(TenantA2ASettings(tenant_id="t1", require_signed_cards=True))
    db.commit()
    gated = _card(db, "gated")                    # inherits the tenant's rule: not trusted
    allowed = _card(db, "allowed", rule=False)    # its own rule allows it: still warned
    w = unsigned_card_warning(db, "t1")
    assert [i["id"] for i in w["items"]] == [allowed.id]
    assert gated.id not in {i["id"] for i in w["items"]}


def test_card_rule_requiring_signature_is_not_listed(db):
    _card(db, "strict", rule=True)
    assert unsigned_card_warning(db, "t1") is None


def test_the_response_model_carries_the_warning(db):
    _card(db, "one")
    w = unsigned_card_warning(db, "t1")
    resp = OverviewResponse(tenant_id="t1", generated_at="x",
                            counters={"healthy": 0, "degraded": 0, "down": 0, "unknown": 0, "disabled": 0},
                            maintenance={"mode": "off"}, cards=[], warnings=[w])
    assert resp.warnings[0].count == 1
    assert resp.warnings[0].items[0].name == "one"
