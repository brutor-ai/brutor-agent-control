# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The public keys an agent signs its outcome basis with (`outcome_signing_jwks`
on its agent card), through the admin API.

* create and PATCH store the normalised JWK Set and answer it; a refused set
  is a 422 `outcome_signing_jwks_invalid` naming `field` and `problem`, and
  changes nothing;
* only public Ed25519 and P-256 keys are stored: private key material, any
  other key type, member or a point off the curve is refused; key ids are
  unique and grammar-bound (a sealed verdict may carry one);
* null on PATCH removes the keys, a PATCH that does not name them keeps
  them; every change is in the card's audit entry as `{old, new}`;
* the keys are not part of the card: setting them never invalidates the
  card's signature.
"""

from __future__ import annotations

import base64

import pytest

from app.api.v1.endpoints.admin.agent_cards import create_agent_cards_router
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.agent_card import AgentCard, TRUST_TIER_TENANT_SIGNED
from app.services.a2a import outcome_signing_keys as osk
from tests.admin_endpoint_harness import build_admin_harness

CARDS = "/v1/admin/agent-cards"
CARD = {"name": "fraud-screener", "description": "Screens applications for fraud", "version": "1.0.0",
        "supportedInterfaces": [{"url": "http://fraud.internal:9000", "protocolBinding": "JSONRPC",
                                 "protocolVersion": "1.0"}],
        "capabilities": {}, "defaultInputModes": ["text/plain"], "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "fraud_screen", "name": "Fraud screen", "description": "Screens", "tags": ["fraud"]}]}


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _ed_key(kid="delegate-ed-1", seed=b"\x40" * 32):
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    pub = ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key()
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": _b64u(pub.public_bytes(Encoding.Raw, PublicFormat.Raw))}


def _es_key(kid="delegate-es-1", d=7):
    from cryptography.hazmat.primitives.asymmetric import ec

    nums = ec.derive_private_key(d, ec.SECP256R1()).public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256", "kid": kid, "x": _b64u(nums.x.to_bytes(32, "big")),
            "y": _b64u(nums.y.to_bytes(32, "big"))}


ED, ES = _ed_key(), _es_key()
JWKS = {"keys": [ED, ES]}


# ---------------------------------------------------------------- the validation


def test_a_set_of_public_keys_normalises_to_itself():
    assert osk.normalise(JWKS) == JWKS
    assert osk.normalise(None) is None
    with_alg = {"keys": [dict(ED, alg="EdDSA", use="sig"), dict(ES, alg="ES256")]}
    assert osk.normalise(with_alg) == with_alg


def _off_curve():
    k = dict(ES)
    k["y"] = _b64u((int.from_bytes(base64.urlsafe_b64decode(ES["y"] + "="), "big") ^ 1).to_bytes(32, "big"))
    return k


@pytest.mark.parametrize("value,field,problem", [
    ([ED], "outcome_signing_jwks", "not_a_jwk_set"),
    ({"keys": [ED], "issuer": "x"}, "outcome_signing_jwks", "not_a_jwk_set"),
    ({"keys": []}, "outcome_signing_jwks.keys", "key_count"),
    ({"keys": [_ed_key(f"k{i}") for i in range(9)]}, "outcome_signing_jwks.keys", "key_count"),
    ({"keys": ["k1"]}, "outcome_signing_jwks.keys[0]", "not_an_object"),
    ({"keys": [dict(ED, d=_b64u(b"\x40" * 32))]}, "outcome_signing_jwks.keys[0].d", "private_key_material"),
    ({"keys": [dict(ES, d="AA")]}, "outcome_signing_jwks.keys[0].d", "private_key_material"),
    ({"keys": [{"kty": "oct", "kid": "h", "k": "AAAA"}]}, "outcome_signing_jwks.keys[0].k", "private_key_material"),
    ({"keys": [{"kty": "RSA", "kid": "r", "n": "AQAB", "e": "AQAB"}]}, "outcome_signing_jwks.keys[0].kty",
     "unsupported_key_type"),
    ({"keys": [dict(ES, crv="P-384")]}, "outcome_signing_jwks.keys[0].kty", "unsupported_key_type"),
    ({"keys": [dict(ED, x5u="https://x")]}, "outcome_signing_jwks.keys[0].x5u", "unknown_member"),
    ({"keys": [dict(ED, y="AA")]}, "outcome_signing_jwks.keys[0].y", "unknown_member"),
    ({"keys": [dict(ED, kid="a b")]}, "outcome_signing_jwks.keys[0].kid", "bad_kid"),
    ({"keys": [dict(ED, kid="k" * 65)]}, "outcome_signing_jwks.keys[0].kid", "bad_kid"),
    ({"keys": [{k: v for k, v in ED.items() if k != "kid"}]}, "outcome_signing_jwks.keys[0].kid", "bad_kid"),
    ({"keys": [dict(ED, alg="ES256")]}, "outcome_signing_jwks.keys[0].alg", "alg_does_not_fit_the_key"),
    ({"keys": [dict(ES, alg="none")]}, "outcome_signing_jwks.keys[0].alg", "alg_does_not_fit_the_key"),
    ({"keys": [dict(ED, use="enc")]}, "outcome_signing_jwks.keys[0].use", "bad_use"),
    ({"keys": [dict(ED, x=ED["x"] + "=")]}, "outcome_signing_jwks.keys[0].x", "bad_coordinate"),
    ({"keys": [dict(ED, x=_b64u(b"\x01" * 31))]}, "outcome_signing_jwks.keys[0].x", "bad_coordinate"),
    ({"keys": [{k: v for k, v in ES.items() if k != "y"}]}, "outcome_signing_jwks.keys[0].y", "bad_coordinate"),
    ({"keys": [_off_curve()]}, "outcome_signing_jwks.keys[0]", "not_a_public_key"),
    ({"keys": [ED, _ed_key(seed=b"\x41" * 32)]}, "outcome_signing_jwks.keys[1].kid", "duplicate_kid"),
])
def test_a_refused_set_names_its_field_and_problem(value, field, problem):
    with pytest.raises(osk.SigningKeysRefused) as refused:
        osk.normalise(value)
    assert (refused.value.field, refused.value.problem) == (field, problem)


def test_a_refusal_names_no_private_key_material():
    secret = _b64u(b"\x40" * 32)
    with pytest.raises(osk.SigningKeysRefused) as refused:
        osk.normalise({"keys": [dict(ED, d=secret)]})
    assert secret not in refused.value.message


# ---------------------------------------------------------------- the admin API


@pytest.fixture()
def h():
    log = BrutorLogger("test-outcome-signing-keys")
    harness = build_admin_harness([create_agent_cards_router(log)], logger_name="test-outcome-signing-keys")
    yield harness
    harness.close()


def _create(h, **over):
    body = {"name": "fraud-screener", "card_json": CARD}
    body.update(over)
    return h.client.post(CARDS, json=body, headers=h.headers())


def _audit(h, action, resource_id):
    s = h.Factory()
    try:
        return [a.details for a in s.query(TenantAdminAuditLog)
                .filter(TenantAdminAuditLog.action == action, TenantAdminAuditLog.resource_id == resource_id)]
    finally:
        s.close()


#: The fields every change moves by itself; an audit's `changes` is held exact without them.
_BOOKKEEPING = frozenset({"updated_at"})


def _changes(h, card_id):
    """The `changes` of the card's last update audit, bookkeeping fields aside."""
    changes = _audit(h, "a2a.card.update", card_id)[-1]["changes"]
    return {k: v for k, v in changes.items() if k not in _BOOKKEEPING}


def test_a_card_is_created_with_its_keys_and_answers_them(h):
    r = _create(h, outcome_signing_jwks=JWKS)
    assert r.status_code == 201, r.text
    card = r.json()
    assert card["outcome_signing_jwks"] == JWKS
    assert _audit(h, "a2a.card.create", card["id"])[-1]["outcome_signing_jwks"] == JWKS
    assert h.client.get(f"{CARDS}/{card['id']}", headers=h.headers()).json()["outcome_signing_jwks"] == JWKS
    listed = h.client.get(CARDS, headers=h.headers()).json()["cards"][0]
    assert listed["outcome_signing_jwks"] == JWKS


def test_a_refused_set_is_a_coded_422_and_creates_nothing(h):
    r = _create(h, outcome_signing_jwks={"keys": [dict(ED, d="AA")]})
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "outcome_signing_jwks_invalid"
    assert (detail["field"], detail["problem"]) == ("outcome_signing_jwks.keys[0].d", "private_key_material")
    assert h.client.get(CARDS, headers=h.headers()).json()["cards"] == []


def test_rotating_the_keys_keeps_the_signature_and_is_audited(h):
    card = _create(h, outcome_signing_jwks={"keys": [ED]}).json()
    r = h.client.post(f"{CARDS}/{card['id']}/sign", headers=h.headers(), json={})
    assert r.status_code == 200 and r.json()["trust_tier"] == TRUST_TIER_TENANT_SIGNED

    # Rotation: add the new key beside the old one, later remove the old one.
    new = _ed_key("delegate-ed-2", seed=b"\x42" * 32)
    r = h.client.patch(f"{CARDS}/{card['id']}", json={"outcome_signing_jwks": {"keys": [ED, new]}},
                       headers=h.headers())
    assert r.status_code == 200, r.text
    assert r.json()["trust_tier"] == TRUST_TIER_TENANT_SIGNED and r.json()["signature_valid"] is True
    assert _changes(h, card["id"]) == {
        "outcome_signing_jwks": {"before": {"keys": [ED]}, "after": {"keys": [ED, new]}},
    }
    r = h.client.patch(f"{CARDS}/{card['id']}", json={"outcome_signing_jwks": {"keys": [new]}}, headers=h.headers())
    assert r.json()["outcome_signing_jwks"] == {"keys": [new]}

    # A PATCH that does not name them keeps them.
    r = h.client.patch(f"{CARDS}/{card['id']}", json={"description": "new"}, headers=h.headers())
    assert r.json()["outcome_signing_jwks"] == {"keys": [new]}
    assert _changes(h, card["id"]) == {"description": {"before": None, "after": "new"}}

    # A refused PATCH changes nothing.
    r = h.client.patch(f"{CARDS}/{card['id']}", json={"outcome_signing_jwks": {"keys": [dict(new, kty="RSA")]}},
                       headers=h.headers())
    assert r.status_code == 422 and r.json()["detail"]["problem"] == "unsupported_key_type"

    # null removes them: the agent then signs nothing.
    r = h.client.patch(f"{CARDS}/{card['id']}", json={"outcome_signing_jwks": None}, headers=h.headers())
    assert r.status_code == 200 and r.json()["outcome_signing_jwks"] is None
    s = h.Factory()
    try:
        assert s.get(AgentCard, card["id"]).outcome_signing_jwks is None
    finally:
        s.close()
