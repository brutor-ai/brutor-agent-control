# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Agent Card signatures (`app/services/a2a/card_signing.py`) and the
tenant's card keys (`app/services/a2a/card_keys.py`):

* a tenant card is signed in its published A2A v1.0 form, as a JWS over the
  RFC 8785 form of the document without `signatures`, and verifies with an
  independent verifier that reads only the tenant's JWK Set;
* the keys rotate with an overlap: the JWK Set publishes staged, active and
  retiring keys, never a retired one; every key change re-signs the cards
  (one signature per key that can sign, the current key's first); the
  background loop writes activations and retirements down and tells the core;
* the private half is sealed for its row with the purpose `card-signing-key`
  and erased when the key retires;
* a partner card verifies with EdDSA, ES256/384/512, RS256/384/512 and
  PS256/384/512, from a key source the tenant trusts, and every forgery is
  refused with its reason (alg confusion, `none`, a wrong key, a key the card
  brings, a weak RSA key, a tampered body);
* handler bindings the gateway cannot carry out are refused, never stored as
  a capability that acknowledges calls it does not run.
"""

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from ulid import ULID

from app.database import Base
from app.database.models.a2a_card_signing_key import A2ACardSigningKey
from app.database.models.agent_card import (
    AgentCard,
    TRUST_TIER_PARTNER_SIGNED,
    TRUST_TIER_REVOKED,
    TRUST_TIER_TENANT_SIGNED,
    TRUST_TIER_UNSIGNED,
)
from app.database.models.agent_card_capability import AgentCardCapability
from app.services.a2a_v1.models import AgentCard as StrictAgentCard
from app.database.models.agent_skill import AgentSkill
from app.database.models.mcp_catalog_entry import MCPCatalogEntry
from app.database.models.tenant import Tenant
from app.services.a2a import card_keys
from app.services.a2a import card_signing as cs
from app.services.audit_chain_canonical import jcs_canonicalize
from app.services.keyring import audit as key_audit
from app.services.keyring import staged_keys
from app.services.keyring.purpose import Purpose


REQUIRED_TABLES = [
    Tenant.__table__,
    AgentCard.__table__,
    AgentCardCapability.__table__,
    A2ACardSigningKey.__table__,
    AgentSkill.__table__,
    MCPCatalogEntry.__table__,
]


@pytest.fixture()
def db() -> Session:
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False},
                           poolclass=StaticPool, future=True)
    Base.metadata.create_all(bind=engine, tables=REQUIRED_TABLES)
    s = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)()
    for tid in ("t1", "t2"):
        s.add(Tenant(id=tid, name=tid, display_name=tid, primary_contact_email=f"admin@{tid}.example",
                     is_active=True, is_default=False, is_trial=False, suspended=False,
                     billing_plan="self_hosted"))
    s.commit()
    try:
        yield s
    finally:
        s.close()
        engine.dispose()


@pytest.fixture()
def events():
    seen = []
    remove = key_audit.add_sink(lambda event, fields: seen.append((event, fields)))
    yield seen
    remove()


def _card_json(name="billing-agent", skills=None):
    return {
        "name": name,
        "description": "Test agent",
        "version": "1.0.0",
        "supportedInterfaces": [
            {"url": "https://agents.example/billing", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "capabilities": {},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": skills if skills is not None else [
            {"id": "refund", "name": "billing.refund", "description": "Issue refunds", "tags": ["billing"]},
        ],
    }


def _card(db, *, tenant="t1", name="billing-agent", card_json=None) -> AgentCard:
    card = AgentCard(id=f"agentcard-{ULID()}", tenant_id=tenant, name=name, version="1.0.0",
                     card_json=card_json or _card_json(name), trust_tier=TRUST_TIER_UNSIGNED, enabled=True)
    db.add(card)
    db.flush()
    return card


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _independent_verify(document: dict, jwks: dict) -> list:
    """A verifier that knows only the A2A rules and the JWK Set: the kids
    whose signatures verify."""
    payload = jcs_canonicalize({k: v for k, v in document.items() if k != "signatures"}).encode()
    good = []
    for sig in document["signatures"]:
        header = json.loads(base64.urlsafe_b64decode(sig["protected"] + "=="))
        assert header["typ"] == "JOSE" and header["alg"] == "ES256"
        [jwk] = [k for k in jwks["keys"] if k["kid"] == header["kid"]]
        key = jwt.algorithms.ECAlgorithm.from_jwk(json.dumps(jwk))
        compact = f"{sig['protected']}.{_b64url(payload)}.{sig['signature']}"
        jwt.api_jws.PyJWS().decode_complete(compact, key=key, algorithms=["ES256"])
        good.append(header["kid"])
    return good


def _activate_staged(db, tenant="t1"):
    """Move the staged key's activation, and the end of the overlap it set,
    into the past by the same amount (a clock jump)."""
    staged = db.query(A2ACardSigningKey).filter_by(tenant_id=tenant, status="staged").one()
    shift = staged_keys.aware(staged.activate_at) - (datetime.now(timezone.utc) - timedelta(seconds=1))
    staged.activate_at = staged_keys.aware(staged.activate_at) - shift
    for row in db.query(A2ACardSigningKey).filter_by(tenant_id=tenant, status="active"):
        if row.retire_after is not None:
            row.retire_after = staged_keys.aware(row.retire_after) - shift
    db.flush()
    return staged


# =============================================================================
# The tenant's keys
# =============================================================================


class TestCardKeys:
    def test_a_tenants_first_key_is_active_es256_and_its_kid_is_the_thumbprint(self, db):
        row = card_keys.ensure_key(db, "t1")
        assert row.status == "active" and row.algorithm == "ES256"
        from app.services.brutor_token_keys import jwk_thumbprint

        assert row.kid == jwk_thumbprint(row.public_jwk)
        assert card_keys.ensure_key(db, "t1") is None

    def test_the_private_half_is_sealed_for_its_row_and_purpose(self, db):
        row = card_keys.ensure_key(db, "t1")
        assert "PRIVATE KEY" not in row.private_key_encrypted
        assert card_keys._open("t1", row.kid, row.private_key_encrypted).startswith("-----BEGIN PRIVATE KEY")
        enc = card_keys._encryption()
        with pytest.raises(Exception):
            card_keys._open("t2", row.kid, row.private_key_encrypted)
        with pytest.raises(Exception):
            enc.decrypt_for(Purpose.TOKEN_SIGNING_KEY, card_keys.private_key_context("t1", row.kid),
                            row.private_key_encrypted)

    def test_the_jwk_set_publishes_staged_active_and_retiring_never_retired(self, db):
        first = card_keys.ensure_key(db, "t1")
        staged = card_keys.stage(db, "t1", "admin", overlap_secs=3600)
        kids = [k["kid"] for k in card_keys.jwk_set(db, "t1")["keys"]]
        assert kids == [first.kid, staged.kid]
        _activate_staged(db)
        staged_keys.activate_due(db, card_keys.key_set("t1"))
        assert [k["kid"] for k in card_keys.jwk_set(db, "t1")["keys"]] == [staged.kid, first.kid]
        card_keys.retire(db, "t1", first.kid)
        assert [k["kid"] for k in card_keys.jwk_set(db, "t1")["keys"]] == [staged.kid]
        retired = db.query(A2ACardSigningKey).filter_by(kid=first.kid).one()
        assert retired.status == "retired" and retired.private_key_encrypted is None

    def test_every_published_jwk_is_public_and_for_signing(self, db):
        card_keys.ensure_key(db, "t1")
        for jwk in card_keys.jwk_set(db, "t1")["keys"]:
            assert set(jwk) == {"kty", "crv", "x", "y", "kid", "alg", "use"}
            assert (jwk["alg"], jwk["use"], jwk["crv"]) == ("ES256", "sig", "P-256")

    def test_a_replaced_key_lapses_at_the_end_of_its_overlap(self, db):
        first = card_keys.ensure_key(db, "t1")
        card_keys.stage(db, "t1", "admin", overlap_secs=0)
        _activate_staged(db)
        # Overlap 0: the old key is not published from the activation on.
        assert first.kid not in [k["kid"] for k in card_keys.jwk_set(db, "t1")["keys"]]

    @pytest.mark.parametrize("delay", [0, 119, 7 * 24 * 3600 + 1])
    def test_an_activation_sooner_than_two_minutes_or_later_than_a_week_is_refused(self, db, delay):
        card_keys.ensure_key(db, "t1")
        with pytest.raises(card_keys.Refused):
            card_keys.stage(db, "t1", "admin", activation_delay_secs=delay)

    @pytest.mark.parametrize("overlap", [-1, card_keys.MAX_OVERLAP_SECS + 1])
    def test_an_overlap_outside_zero_to_ninety_days_is_refused(self, db, overlap):
        card_keys.ensure_key(db, "t1")
        with pytest.raises(card_keys.Refused):
            card_keys.stage(db, "t1", "admin", overlap_secs=overlap)

    def test_the_default_overlap_is_seven_days(self, db):
        first = card_keys.ensure_key(db, "t1")
        staged = card_keys.stage(db, "t1", "admin")
        assert staged.previous_kid == first.kid
        assert staged.previous_retire_after - staged.activate_at == timedelta(days=7)

    def test_a_second_stage_is_refused_while_one_is_staged(self, db):
        card_keys.ensure_key(db, "t1")
        card_keys.stage(db, "t1", "admin")
        with pytest.raises(card_keys.Refused):
            card_keys.stage(db, "t1", "admin")

    def test_the_only_key_that_signs_is_never_retired(self, db):
        first = card_keys.ensure_key(db, "t1")
        with pytest.raises(card_keys.Refused):
            card_keys.retire(db, "t1", first.kid)
        with pytest.raises(card_keys.UnknownKey):
            card_keys.retire(db, "t1", "no-such-kid")

    def test_another_tenants_key_is_never_touched(self, db):
        other = card_keys.ensure_key(db, "t2")
        card_keys.ensure_key(db, "t1")
        with pytest.raises(card_keys.UnknownKey):
            card_keys.retire(db, "t1", other.kid)
        assert [k["kid"] for k in card_keys.jwk_set(db, "t1")["keys"]] != [other.kid]

    def test_describe_never_carries_a_private_half(self, db):
        card_keys.ensure_key(db, "t1")
        card_keys.stage(db, "t1", "admin")
        text = json.dumps(card_keys.describe(db, "t1"))
        assert "private" not in text and '"d"' not in text


# =============================================================================
# Signing the tenant's cards
# =============================================================================


class TestSignCard:
    def test_a_card_is_signed_in_its_published_v1_form_and_verifies_independently(self, db):
        card_keys.ensure_key(db, "t1")
        card = _card(db)
        cs.sign_card(db, card, signed_by="alice")
        doc = card.signed_card_json
        assert card.trust_tier == TRUST_TIER_TENANT_SIGNED and card.signed_by == "alice"
        assert doc["supportedInterfaces"][0]["url"] == "https://agents.example/billing"
        assert "url" not in doc
        StrictAgentCard.model_validate(doc)
        assert any(e["uri"] == cs.DELEGATION_EXTENSION_URI for e in doc["capabilities"]["extensions"])
        assert _independent_verify(doc, card_keys.jwk_set(db, "t1")) == [card.signature_kid]
        assert cs.verify_card_signature(db, card) is True

    def test_the_delegation_extension_is_the_cores(self):
        from pathlib import Path

        core = Path(__file__).resolve().parents[2] / "core-gateway" / "src" / "services" / "a2a_v1"
        if not core.exists():
            pytest.skip("the Core Gateway's source is not beside this checkout")
        assert f'"{cs.DELEGATION_EXTENSION_URI}"' in (core / "mod.rs").read_text()
        assert cs._DELEGATION_EXTENSION["description"] in (core / "translator.rs").read_text()

    def test_a_tampered_published_document_does_not_verify(self, db):
        card_keys.ensure_key(db, "t1")
        card = _card(db)
        cs.sign_card(db, card, signed_by="alice")
        card.signed_card_json = {**card.signed_card_json, "description": "changed"}
        assert cs.verify_card_signature(db, card) is False

    def test_a_card_without_an_interface_is_refused_with_the_reason(self, db):
        card_keys.ensure_key(db, "t1")
        card = _card(db, card_json={"name": "x", "description": "y", "version": "1"})
        with pytest.raises(cs.InvalidCardError, match="v1.0"):
            cs.sign_card(db, card, signed_by="alice")

    def test_an_edit_unsigns(self, db):
        card_keys.ensure_key(db, "t1")
        card = _card(db)
        cs.sign_card(db, card, signed_by="alice")
        cs.unsign(card)
        assert (card.trust_tier, card.signed_card_json, card.signature_kid) == (TRUST_TIER_UNSIGNED, None, None)
        assert card.signed_by == "alice"  # kept for audit

    def test_a_revoked_card_is_never_signed_again(self, db):
        card_keys.ensure_key(db, "t1")
        card = _card(db)
        cs.sign_card(db, card, signed_by="alice")
        cs.revoke_card(db, card, reason="compromised", revoked_by="bob")
        assert card.trust_tier == TRUST_TIER_REVOKED and card.enabled is False
        assert cs.verify_card_signature(db, card) is False
        with pytest.raises(cs.A2ASigningError):
            cs.sign_card(db, card, signed_by="alice")

    def test_without_a_key_that_signs_nothing_is_signed(self, db):
        card = _card(db)
        with pytest.raises(card_keys.SigningUnavailable):
            cs.sign_card(db, card, signed_by="alice")
        assert card.trust_tier == TRUST_TIER_UNSIGNED


class TestRotationResigns:
    def test_a_staged_key_signs_second_then_first_then_alone(self, db):
        first = card_keys.ensure_key(db, "t1")
        card = _card(db)
        cs.sign_card(db, card, signed_by="alice")
        assert _independent_verify(card.signed_card_json, card_keys.jwk_set(db, "t1")) == [first.kid]

        staged = card_keys.stage(db, "t1", "admin")
        card_keys.resign(db, "t1")
        assert _independent_verify(card.signed_card_json, card_keys.jwk_set(db, "t1")) == [first.kid, staged.kid]
        assert card.signature_kid == first.kid

        _activate_staged(db)
        assert card_keys.lifecycle_tick(db, publish=lambda *a: None)["activated"] == [("t1", staged.kid)]
        db.refresh(card)
        assert _independent_verify(card.signed_card_json, card_keys.jwk_set(db, "t1")) == [staged.kid, first.kid]
        assert card.signature_kid == staged.kid

        card_keys.retire(db, "t1", first.kid)
        card_keys.resign(db, "t1")
        assert _independent_verify(card.signed_card_json, card_keys.jwk_set(db, "t1")) == [staged.kid]
        assert card.signed_by == "alice"

    def test_the_lifecycle_tells_the_core_and_records_the_events(self, db, events):
        card_keys.ensure_key(db, "t1")
        card = _card(db)
        cs.sign_card(db, card, signed_by="alice")
        staged = card_keys.stage(db, "t1", "admin", overlap_secs=0)
        db.commit()
        _activate_staged(db)
        db.commit()
        published = []
        out = card_keys.lifecycle_tick(db, publish=lambda *a: published.append(a))
        assert out["activated"] == [("t1", staged.kid)] and len(out["retired"]) == 1
        assert ("agent_card", "t1", card.id, "update") in published
        names = [e for e, _ in events]
        assert "version_activated" in names and "state_changed" in names
        assert all(f["purpose"] == "card-signing-key" and f["tenant_id"] == "t1" for _, f in events)

    def test_a_tick_with_nothing_due_changes_nothing(self, db):
        card_keys.ensure_key(db, "t1")
        assert card_keys.lifecycle_tick(db, publish=lambda *a: pytest.fail("published")) == {
            "activated": [], "retired": []}

    def test_an_unsigned_or_partner_card_is_never_resigned(self, db):
        card_keys.ensure_key(db, "t1")
        unsigned = _card(db, name="a")
        partner = _card(db, name="b")
        partner.trust_tier = TRUST_TIER_PARTNER_SIGNED
        assert card_keys.resign(db, "t1")["agent_cards"] == []
        assert unsigned.signed_card_json is None and partner.signed_card_json is None

    def test_catalog_entries_are_signed_with_the_same_keys_and_resigned(self, db):
        from app.services.mcp import catalog_signing

        first = card_keys.ensure_key(db, "t1")
        entry = MCPCatalogEntry(id=f"mce-{ULID()}", tenant_id="t1", name="Files", slug="files",
                                runtime="remote", source="manual")
        db.add(entry)
        db.flush()
        catalog_signing.sign_catalog_entry(db, entry, signed_by="alice")
        assert catalog_signing.verify_catalog_entry_signature(db, entry) is True
        staged = card_keys.stage(db, "t1", "admin")
        assert card_keys.resign(db, "t1")["catalog_entries"] == [entry.id]
        kids = [cs._kid_of(s) for s in json.loads(entry.signature)]
        assert kids == [first.kid, staged.kid]
        entry.description = "tampered"
        assert catalog_signing.verify_catalog_entry_signature(db, entry) is False


# =============================================================================
# Partner cards
# =============================================================================


def _jwk(public_key, kid, alg=None) -> dict:
    algo = {
        rsa.RSAPublicKey: jwt.algorithms.RSAAlgorithm,
        ec.EllipticCurvePublicKey: jwt.algorithms.ECAlgorithm,
        ed25519.Ed25519PublicKey: jwt.algorithms.OKPAlgorithm,
    }
    for kind, cls in algo.items():
        if isinstance(public_key, kind):
            jwk = json.loads(cls.to_jwk(public_key))
            break
    jwk["kid"] = kid
    if alg:
        jwk["alg"] = alg
    return jwk


def _partner_sign(card_json: dict, private_key, alg: str, kid: str, extra_header=None) -> dict:
    payload = jcs_canonicalize({k: v for k, v in card_json.items() if k != "signatures"}).encode()
    header = {"alg": alg, "kid": kid, "typ": "JOSE", **(extra_header or {})}
    protected = _b64url(json.dumps(header, separators=(",", ":")).encode())
    signing_input = f"{protected}.{_b64url(payload)}".encode()
    algo = jwt.algorithms.get_default_algorithms()[alg]
    signature = algo.sign(signing_input, algo.prepare_key(private_key) if alg.startswith("HS") else private_key)
    return {**card_json, "signatures": [{"protected": protected, "signature": _b64url(signature)}]}


_KEYS = {
    "EdDSA": lambda: ed25519.Ed25519PrivateKey.generate(),
    "ES256": lambda: ec.generate_private_key(ec.SECP256R1()),
    "ES384": lambda: ec.generate_private_key(ec.SECP384R1()),
    "RS256": lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
    "PS256": lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
}


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class TestPartnerVerification:
    @pytest.mark.parametrize("alg", ["EdDSA", "ES256", "ES384", "RS256", "RS384", "RS512",
                                     "PS256", "PS384", "PS512"])
    def test_every_spec_algorithm_verifies(self, alg, rsa_key):
        key = rsa_key if alg[:2] in ("RS", "PS") else _KEYS[alg]()
        card = _partner_sign(_card_json(), key, alg, "p-1")
        verified = cs.verify_any(card, [_jwk(key.public_key(), "p-1")])
        assert (verified.kid, verified.alg) == ("p-1", alg)

    def test_none_is_refused(self):
        card = _card_json()
        protected = _b64url(b'{"alg":"none","kid":"p-1"}')
        card["signatures"] = [{"protected": protected, "signature": ""}]
        key = _KEYS["ES256"]()
        with pytest.raises(cs.SignatureRefused, match="not one a card may be signed with"):
            cs.verify_any(card, [_jwk(key.public_key(), "p-1")])

    def test_hmac_with_the_public_key_as_secret_is_refused(self, rsa_key):
        """The classic alg confusion: HS256 keyed with the public key's bytes."""
        import hashlib
        import hmac

        jwk = _jwk(rsa_key.public_key(), "p-1")
        card = _card_json()
        payload = jcs_canonicalize(card).encode()
        protected = _b64url(b'{"alg":"HS256","kid":"p-1","typ":"JOSE"}')
        mac = hmac.new(json.dumps(jwk).encode(), f"{protected}.{_b64url(payload)}".encode(), hashlib.sha256)
        card["signatures"] = [{"protected": protected, "signature": _b64url(mac.digest())}]
        with pytest.raises(cs.SignatureRefused, match="not one a card may be signed with"):
            cs.verify_any(card, [jwk])

    def test_an_rsa_header_on_an_ec_key_is_refused(self, rsa_key):
        ec_key = _KEYS["ES256"]()
        card = _partner_sign(_card_json(), rsa_key, "RS256", "p-1")
        with pytest.raises(cs.SignatureRefused, match="needs RSA"):
            cs.verify_any(card, [_jwk(ec_key.public_key(), "p-1")])

    def test_an_es384_header_on_a_p256_key_is_refused(self):
        key = _KEYS["ES256"]()
        card = _partner_sign(_card_json(), key, "ES256", "p-1")
        header = json.loads(base64.urlsafe_b64decode(card["signatures"][0]["protected"] + "=="))
        header["alg"] = "ES384"
        card["signatures"][0]["protected"] = _b64url(json.dumps(header).encode())
        with pytest.raises(cs.SignatureRefused, match="needs P-384"):
            cs.verify_any(card, [_jwk(key.public_key(), "p-1")])

    def test_a_jwk_for_another_algorithm_is_refused(self, rsa_key):
        card = _partner_sign(_card_json(), rsa_key, "RS256", "p-1")
        with pytest.raises(cs.SignatureRefused, match="is for 'PS256'"):
            cs.verify_any(card, [_jwk(rsa_key.public_key(), "p-1", alg="PS256")])

    def test_a_wrong_key_is_refused(self):
        signer, other = _KEYS["ES256"](), _KEYS["ES256"]()
        card = _partner_sign(_card_json(), signer, "ES256", "p-1")
        with pytest.raises(cs.SignatureRefused, match="does not verify"):
            cs.verify_any(card, [_jwk(other.public_key(), "p-1")])

    def test_a_tampered_body_is_refused(self):
        key = _KEYS["EdDSA"]()
        card = _partner_sign(_card_json(), key, "EdDSA", "p-1")
        card["description"] = "now refunds anything"
        with pytest.raises(cs.SignatureRefused, match="does not verify"):
            cs.verify_any(card, [_jwk(key.public_key(), "p-1")])

    def test_an_unknown_or_missing_kid_is_refused(self):
        key = _KEYS["ES256"]()
        card = _partner_sign(_card_json(), key, "ES256", "p-1")
        with pytest.raises(cs.SignatureRefused, match="no trusted key"):
            cs.verify_any(card, [_jwk(key.public_key(), "p-2")])
        card = _partner_sign(_card_json(), key, "ES256", "")
        with pytest.raises(cs.SignatureRefused, match="no key id"):
            cs.verify_any(card, [_jwk(key.public_key(), "")])

    def test_two_keys_with_one_kid_are_refused(self):
        key = _KEYS["ES256"]()
        card = _partner_sign(_card_json(), key, "ES256", "p-1")
        jwk = _jwk(key.public_key(), "p-1")
        with pytest.raises(cs.SignatureRefused, match="more than one key"):
            cs.verify_any(card, [jwk, dict(jwk)])

    @pytest.mark.parametrize("extra", [{"jwk": {"kty": "EC"}}, {"x5c": ["MII"]}, {"x5u": "https://x"},
                                       {"crit": ["exp"]}, {"b64": False}])
    def test_a_header_that_brings_a_key_or_a_critical_extension_is_refused(self, extra):
        key = _KEYS["ES256"]()
        card = _partner_sign(_card_json(), key, "ES256", "p-1", extra_header=extra)
        with pytest.raises(cs.SignatureRefused, match="the header carries"):
            cs.verify_any(card, [_jwk(key.public_key(), "p-1")])

    def test_an_unprotected_alg_is_refused(self):
        key = _KEYS["ES256"]()
        card = _partner_sign(_card_json(), key, "ES256", "p-1")
        card["signatures"][0]["header"] = {"alg": "none"}
        with pytest.raises(cs.SignatureRefused, match="unprotected header"):
            cs.verify_any(card, [_jwk(key.public_key(), "p-1")])

    def test_a_short_rsa_key_is_refused(self):
        weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        card = _partner_sign(_card_json(), weak, "RS256", "p-1")
        with pytest.raises(cs.SignatureRefused, match="1024 bits"):
            cs.verify_any(card, [_jwk(weak.public_key(), "p-1")])

    def test_a_private_jwk_in_the_key_set_is_refused(self):
        key = _KEYS["ES256"]()
        card = _partner_sign(_card_json(), key, "ES256", "p-1")
        private = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key))
        private["kid"] = "p-1"
        with pytest.raises(cs.SignatureRefused, match="not a public key"):
            cs.verify_any(card, [private])

    def test_one_good_signature_among_bad_ones_verifies(self):
        key = _KEYS["ES256"]()
        card = _partner_sign(_card_json(), key, "ES256", "p-1")
        card["signatures"].insert(0, {"protected": _b64url(b'{"alg":"none"}'), "signature": ""})
        assert cs.verify_any(card, [_jwk(key.public_key(), "p-1")]).kid == "p-1"

    def test_a_card_without_signatures_is_reported(self):
        with pytest.raises(cs.SignatureRefused, match="carries no signatures"):
            cs.verify_any(_card_json(), [])

    def test_the_tenants_own_cards_never_name_a_key_set(self, db):
        key = _KEYS["ES256"]()
        card = _partner_sign(_card_json(), key, "ES256", "p-1", extra_header={"jku": "https://x/jwks"})
        with pytest.raises(cs.SignatureRefused, match="gateway's own cards"):
            cs.verify_any(card, [_jwk(key.public_key(), "p-1")], allow_jku=False)

    def test_a_jku_other_than_the_pinned_key_set_is_refused(self):
        key = _KEYS["ES256"]()
        card = _partner_sign(_card_json(), key, "ES256", "p-1", extra_header={"jku": "https://evil.example/j"})
        with pytest.raises(cs.SignatureRefused, match="other than the trusted one"):
            cs.verify_partner_signatures(card, {"keys": [_jwk(key.public_key(), "p-1")]},
                                         "https://agents.example/jwks", pinned=True)


class TestPartnerKeySource:
    def _signed(self, jku=None):
        key = _KEYS["ES256"]()
        return _partner_sign(_card_json(), key, "ES256", "p-1", extra_header={"jku": jku} if jku else None)

    def test_a_pinned_https_key_set_is_the_source(self):
        assert cs.partner_key_source(self._signed(), "http://x", "https://keys.example/jwks") == \
            "https://keys.example/jwks"

    def test_a_pinned_key_set_over_http_is_refused(self):
        with pytest.raises(cs.SignatureRefused, match="HTTPS"):
            cs.partner_key_source(self._signed(), "https://x", "http://keys.example/jwks")

    def test_a_jku_on_the_cards_own_https_origin_is_the_source(self):
        card = self._signed("https://agents.example/.well-known/jwks.json")
        assert cs.partner_key_source(card, "https://agents.example/.well-known/agent-card.json", None) == \
            "https://agents.example/.well-known/jwks.json"

    @pytest.mark.parametrize("jku", ["https://evil.example/jwks", "http://agents.example/jwks",
                                     "https://agents.example:8443/jwks"])
    def test_a_jku_elsewhere_is_refused(self, jku):
        with pytest.raises(cs.SignatureRefused, match="own HTTPS origin"):
            cs.partner_key_source(self._signed(jku), "https://agents.example/.well-known/agent-card.json", None)

    def test_a_card_fetched_over_http_needs_a_pinned_key_set(self):
        with pytest.raises(cs.SignatureRefused, match="not fetched over HTTPS"):
            cs.partner_key_source(self._signed("http://agents.example/jwks"), "http://agents.example/card", None)

    def test_a_partner_result_is_recorded_and_a_failure_leaves_the_card_unsigned(self, db):
        card = _card(db)
        # A partner's signature is recorded on a card published as received.
        card.received_card = json.dumps(card.card_json).encode()
        cs.apply_partner_result(card, cs.Verified("p-1", "ES256"), "https://k/jwks", None)
        assert (card.trust_tier, card.signature_kid) == (TRUST_TIER_PARTNER_SIGNED, "p-1")
        assert "p-1" in card.signed_by and "https://k/jwks" in card.signed_by
        cs.apply_partner_result(card, None, None, "https://k/jwks")
        assert (card.trust_tier, card.signature_kid, card.partner_jwks_url) == (
            TRUST_TIER_UNSIGNED, None, "https://k/jwks")


# =============================================================================
# Capabilities and their handlers
# =============================================================================


def _with_skills(*skills):
    return _card_json(skills=list(skills))


def _skill(sid, name=None, **extra):
    return {"id": sid, "name": name or sid, "description": "d", "tags": ["t"], **extra}


class TestHandlers:
    """The gateway's handler of a skill is `AgentCard.skill_settings`, never a
    member of the card's body."""

    @pytest.mark.parametrize("member,value", [
        ("handler_type", "noop"), ("handler_type", "skill"), ("handler_ref", "skill-1"),
        ("handler_type", {"kind": "skill"}), ("handler_ref", 7),
    ])
    def test_a_binding_in_the_card_body_is_refused(self, member, value):
        with pytest.raises(cs.InvalidCardError, match="not an A2A v1.0 AgentCard"):
            cs.validate_card_json(_with_skills(_skill("a", **{member: value})))

    def test_a_capability_without_a_handler_is_a_declaration(self):
        cs.validate_card_json(_with_skills(_skill("a")))

    def test_a_skill_the_tenant_does_not_have_is_refused(self, db):
        from app.core.refusal import Refusal
        from app.services.a2a import skill_settings as ss

        with pytest.raises(Refusal) as caught:
            ss.checked(db, "t1", ["a"], {"a": {"handler_type": "skill", "handler_ref": "missing"}})
        assert caught.value.detail["problem"] == ss.UNKNOWN_HANDLER_SKILL

    def test_a_skill_of_another_tenant_is_refused(self, db):
        from app.core.refusal import Refusal
        from app.services.a2a import skill_settings as ss

        db.add(AgentSkill(id="skill-x", tenant_id="t2", name="refunds", description="d", skill_md_content="# r", skill_md_hash="h"))
        db.flush()
        with pytest.raises(Refusal) as caught:
            ss.checked(db, "t1", ["a"], {"a": {"handler_type": "skill", "handler_ref": "skill-x"}})
        assert caught.value.detail["problem"] == ss.UNKNOWN_HANDLER_SKILL

    def test_a_skill_named_by_id_or_name_is_accepted(self, db):
        from app.services.a2a import skill_settings as ss

        db.add(AgentSkill(id="skill-y", tenant_id="t1", name="refunds", description="d", skill_md_content="# r", skill_md_hash="h"))
        db.flush()
        for ref in ("skill-y", "refunds"):
            ss.checked(db, "t1", ["a"], {"a": {"handler_type": "skill", "handler_ref": ref}})

    def test_sync_stores_the_bindings(self, db):
        card = _card(db, card_json=_with_skills(
            _skill("refund", "billing.refund"), _skill("read", "billing.read")))
        card.skill_settings = {"refund": {"handler_type": "skill", "handler_ref": "refunds"}}
        rows = {r.capability_name: r for r in cs.sync_capabilities(db, card)}
        assert (rows["billing.refund"].handler_type, rows["billing.refund"].handler_ref) == ("skill", "refunds")
        assert (rows["billing.read"].handler_type, rows["billing.read"].handler_ref) == (None, None)

    def test_sync_never_drops_a_binding_silently(self, db):
        card = _card(db, card_json=_with_skills(_skill("a")))
        card.skill_settings = {"a": {"handler_type": "noop", "handler_ref": "x"}}
        with pytest.raises(ValueError, match="Invalid handler_type"):
            cs.sync_capabilities(db, card)

    def test_noop_is_no_handler_type(self):
        from app.database.models.agent_card_capability import VALID_HANDLER_TYPES

        assert "noop" not in VALID_HANDLER_TYPES


class TestValidateCardJSON:
    def test_valid_card_passes(self):
        cs.validate_card_json(_card_json())

    def test_missing_name_rejected(self):
        body = _card_json()
        del body["name"]
        with pytest.raises(cs.InvalidCardError, match="name"):
            cs.validate_card_json(body)

    def test_non_dict_rejected(self):
        with pytest.raises(cs.InvalidCardError, match="JSON object"):
            cs.validate_card_json(["not", "a", "dict"])

    def test_non_object_capabilities_rejected(self):
        for bad in ("oops", [{"name": "billing.refund"}]):
            with pytest.raises(cs.InvalidCardError, match="capabilities"):
                cs.validate_card_json({**_card_json(), "capabilities": bad})


# =============================================================================
# Risk classes (the administrator's, in skill_settings)
# =============================================================================


class TestRiskClasses:
    def test_a_declaration_reaches_its_capability_row(self, db):
        card = _card(db, card_json=_with_skills(_skill("refund"), _skill("read"), _skill("other")))
        card.skill_settings = {"refund": {"risk_classes": ["destructive", "open_world"]},
                               "read": {"risk_classes": []}}
        rows = {r.capability_name: r.risk_classes for r in cs.sync_capabilities(db, card)}
        assert rows == {"refund": ["destructive", "open_world"], "read": [], "other": None}

    @pytest.mark.parametrize("value", [
        "destructive", {"destructive": True}, ["destructive", "dangerous"], [1], ["READ_ONLY"],
    ])
    def test_a_malformed_declaration_is_refused(self, value):
        from pydantic import ValidationError

        from app.api.v1.models.admin.agent_card import AgentCardSkillSettings

        # The route validates each entry as the entry model
        # (`skill_settings.checked`), so its id is never in the refusal.
        with pytest.raises(ValidationError):
            AgentCardSkillSettings.model_validate({"risk_classes": value})

    @pytest.mark.parametrize("member", ["risk_classes", "handler_type"])
    def test_a_declaration_in_the_card_body_is_refused(self, member):
        with pytest.raises(cs.InvalidCardError, match="not an A2A v1.0 AgentCard"):
            cs.validate_card_json(_with_skills(_skill("refund", **{member: ["read_only"]})))

    def test_the_check_constraint_is_the_models_and_lists_every_class(self):
        from app.database.models.agent_card_capability import RISK_CLASSES, RISK_CLASSES_CHECK

        for c in RISK_CLASSES:
            assert f'\\"{c}\\"' in RISK_CLASSES_CHECK or f'"{c}"' in RISK_CLASSES_CHECK
        import importlib.util
        from pathlib import Path

        path = next((Path(__file__).resolve().parents[1] / "alembic" / "versions").glob("*_fxb_cards_signing.py"))
        spec = importlib.util.spec_from_file_location("rev", path)
        rev = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rev)
        assert rev._RISK_CLASSES == RISK_CLASSES_CHECK


# =============================================================================
# The cross-language vector: the Core Gateway verifies what this side signs
# =============================================================================

VECTOR = Path(__file__).resolve().parents[2] / "core-gateway" / "tests" / "fixtures" / "a2a_card_signatures.json"


def _vector_cases(db):
    """A tenant-signed card (this control plane's own signing path) and
    partner cards of every algorithm family, with their key sets, and
    forgeries each verifier must refuse."""
    card_keys.ensure_key(db, "t1")
    card = _card(db, card_json={**_card_json(), "description": "Zahlungen — 返金 ✓", "skills": [
        {"id": "refund", "name": "billing.refund", "description": "x", "tags": ["€"],
         "examples": ["1.5", "1e21"]}],
        "capabilities": {"extensions": [
            {"uri": "urn:example:numbers", "params": {"ratio": 0.1, "big": 1e21, "tiny": 1e-7}}]}})
    cs.sign_card(db, card, signed_by="vector")
    cases = [{"name": "tenant ES256", "card": card.signed_card_json,
              "keys": card_keys.jwk_set(db, "t1")["keys"], "verifies": True}]
    for alg, make in (("EdDSA", _KEYS["EdDSA"]), ("ES384", _KEYS["ES384"]),
                      ("RS256", _KEYS["RS256"]), ("PS256", _KEYS["PS256"])):
        key = make()
        signed = _partner_sign(_card_json(name=f"partner-{alg}"), key, alg, f"p-{alg}")
        keys = [_jwk(key.public_key(), f"p-{alg}")]
        cases.append({"name": f"partner {alg}", "card": signed, "keys": keys, "verifies": True})
        tampered = json.loads(json.dumps(signed))
        tampered["description"] = "tampered"
        cases.append({"name": f"partner {alg} tampered", "card": tampered, "keys": keys, "verifies": False})
    ec_key = _KEYS["ES256"]()
    signed = _partner_sign(_card_json(name="confused"), ec_key, "ES256", "p-1")
    header = {"alg": "none", "kid": "p-1"}
    none = json.loads(json.dumps(signed))
    none["signatures"][0]["protected"] = _b64url(json.dumps(header).encode())
    cases.append({"name": "alg none", "card": none, "keys": [_jwk(ec_key.public_key(), "p-1")], "verifies": False})
    other = _KEYS["ES256"]()
    cases.append({"name": "wrong key", "card": signed, "keys": [_jwk(other.public_key(), "p-1")], "verifies": False})
    rsa_key = _KEYS["RS256"]()
    cases.append({"name": "RS256 header on an EC key",
                  "card": _partner_sign(_card_json(name="c"), rsa_key, "RS256", "p-1"),
                  "keys": [_jwk(ec_key.public_key(), "p-1")], "verifies": False})
    return cases


def _verified(case) -> bool:
    try:
        cs.verify_any(case["card"], case["keys"])
        return True
    except cs.SignatureRefused:
        return False


def test_the_vector_the_core_verifies_is_current(db):
    """`BRUTOR_WRITE_CARD_VECTOR=1` writes the vector; otherwise this side's
    verifier agrees with every case of the committed one (the core's
    `a2a_card_signature_vector` test reads the same file)."""
    if os.environ.get("BRUTOR_WRITE_CARD_VECTOR") == "1":
        cases = _vector_cases(db)
        assert all(_verified(c) == c["verifies"] for c in cases)
        VECTOR.write_text(json.dumps({"cases": cases}, indent=2, ensure_ascii=False) + "\n")
    if not VECTOR.exists():
        pytest.skip("the Core Gateway's source is not beside this checkout")
    cases = json.loads(VECTOR.read_text())["cases"]
    assert len(cases) == 12
    for case in cases:
        assert _verified(case) == case["verifies"], case["name"]
