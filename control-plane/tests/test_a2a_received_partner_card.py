# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""An imported partner card that carries signatures is kept exactly as it was
received (`agent_cards.received_card`), so the gateway publishes the bytes the
partner signed; the administrator's record (`card_json`, the settings) stays
beside it.

The fetch runs for real over an `httpx.MockTransport`: what is stored is the
response body, every byte (whitespace, member order, escapes, number
spellings). An unsigned card is imported as before. A card whose
`signatures` is malformed, or a signed card that is not exactly an A2A v1.0
AgentCard as received, is refused: it could only be published by changing
the bytes its signatures cover. An edit of the card's body, a version set,
or the tenant's own signature removes the received bytes.
"""

import base64
import json

import httpx
import pytest

import app.api.v1.endpoints.admin.agent_cards as ep
from app.database.models.agent_card import AgentCard
from app.services.a2a import card_signing
from app.services.audit_chain_canonical import jcs_canonicalize

from tests.test_a2a_card_endpoints import harness  # noqa: F401  (fixture)

SOURCE = "https://partner.example"
CARD_URL = "https://partner.example/.well-known/agent-card.json"
JWKS_URL = "https://partner.example/jwks.json"

#: The partner's card as its server sends it. `__SIGS__` is the place of its
#: `signatures` array.
TEMPLATE = (
    "\r\n \t{\"version\" : \"2.0.0\",\t\"name\":\"partner\",\n   "
    "\"description\":\"Caf\\u00e9 \\u2014 café \\/ \\ud83d\\ude00 \\\"q\\\"\",\n   "
    "\"supportedInterfaces\":[{\"protocolVersion\":\"1.0\",\"url\":\"https://partner.example/a2a\","
    "\"protocolBinding\":\"JSONRPC\"}],\n   "
    "\"capabilities\":{\"extensions\":[{\"uri\":\"https://partner.example/ext\","
    "\"params\":{\"n\":1.0,\"e\":1e2,\"neg\":-0,\"f\":0.1000}}]},\n   "
    "\"defaultOutputModes\":[\"text/plain\"],\"defaultInputModes\":[\"text/plain\"],\n   "
    "\"skills\":[{\"tags\":[\"t\"],\"id\":\"s1\",\"name\":\"S\",\"description\":\"d\"}],\n   "
    "\"signatures\":__SIGS__}\r\n"
)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _key():
    from cryptography.hazmat.primitives.asymmetric import ec

    return ec.derive_private_key(0x5EED, ec.SECP256R1())


def _jwks() -> dict:
    import jwt as _jwt

    jwk = json.loads(_jwt.algorithms.ECAlgorithm.to_jwk(_key().public_key()))
    jwk["kid"] = "p1"
    return {"keys": [jwk]}


def signed_bytes(template: str = TEMPLATE) -> bytes:
    """The partner's card, ES256-signed over the RFC 8785 form of the card
    without `signatures`, as A2A signs a card."""
    import jwt as _jwt

    unsigned = json.loads(template.replace("__SIGS__", "[]"))
    unsigned.pop("signatures")
    protected = _b64(json.dumps({"alg": "ES256", "kid": "p1", "typ": "JOSE", "jku": JWKS_URL}).encode())
    payload = jcs_canonicalize(unsigned).encode()
    sig = _jwt.algorithms.ECAlgorithm(_jwt.algorithms.ECAlgorithm.SHA256).sign(
        f"{protected}.{_b64(payload)}".encode(), _key())
    sigs = f"[ {{\"signature\":\"{_b64(sig)}\", \"protected\":\"{protected}\"}} ]"
    return template.replace("__SIGS__", sigs).encode("utf-8")


@pytest.fixture()
def remote(monkeypatch):
    """The partner's server: `remote.body` at the card URL, its JWK Set."""

    class _Remote:
        body: bytes = b""

    state = _Remote()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == JWKS_URL:
            return httpx.Response(200, json=_jwks())
        if url.startswith(SOURCE):
            return httpx.Response(200, content=state.body, headers={"content-type": "application/json"})
        return httpx.Response(404)

    def client(*, purpose, answer_of=None, **kwargs):
        # The keys' address is the card's: it leads only where a page of the partner may.
        assert (purpose, answer_of) in (("a2a", None), ("identity", None), ("identity", f"{SOURCE}/.well-known/agent-card.json"))
        return httpx.AsyncClient(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(ep, "outbound_async_client", client)
    return state


def _import(harness, body: bytes, remote, **extra):
    remote.body = body
    return harness.client.post("/v1/admin/agent-cards/import", headers=harness.login("t1"),
                               json={"source_url": SOURCE, **extra})


def _row(harness, card_id: str) -> AgentCard:
    s = harness.Factory()
    try:
        return s.get(AgentCard, card_id)
    finally:
        s.close()


def _only_card(harness):
    s = harness.Factory()
    try:
        return s.query(AgentCard).filter(AgentCard.tenant_id == "t1").all()
    finally:
        s.close()


class TestReceivedBytes:
    def test_a_signed_card_is_stored_byte_for_byte(self, harness, remote):
        raw = signed_bytes()
        r = _import(harness, raw, remote)
        assert r.status_code == 201, r.text
        assert r.json()["trust_tier"] == "partner_signed"
        row = _row(harness, r.json()["id"])
        assert bytes(row.received_card) == raw
        assert row.signed_card_json is None
        # The administrator's record is the parsed card, beside the bytes.
        assert row.card_json == json.loads(raw)

    def test_the_partners_signature_verifies_over_the_stored_bytes(self, harness, remote):
        r = _import(harness, signed_bytes(), remote)
        assert r.status_code == 201, r.text
        stored = json.loads(bytes(_row(harness, r.json()["id"]).received_card))
        verified = card_signing.verify_partner_signatures(stored, _jwks(), JWKS_URL, pinned=False)
        assert verified.kid == "p1"
        # Nothing of Brutor's is in it: no delegation extension.
        uris = [e["uri"] for e in stored["capabilities"]["extensions"]]
        assert card_signing.DELEGATION_EXTENSION_URI not in uris

    def test_a_card_whose_signatures_do_not_verify_is_still_kept_as_received(self, harness, remote):
        # The tenant could not verify it (tampered here); a partner checking
        # it must see what was served, not a Brutor rewrite of it.
        raw = signed_bytes().replace(b"\"description\":\"Caf", b"\"description\":\"Kaf")
        r = _import(harness, raw, remote)
        assert r.status_code == 201, r.text
        assert r.json()["trust_tier"] == "unsigned"
        assert bytes(_row(harness, r.json()["id"]).received_card) == raw

    def test_bulk_import_stores_the_bytes_too(self, harness, remote):
        raw = signed_bytes()
        remote.body = raw
        r = harness.client.post("/v1/admin/agent-cards/import-bulk", headers=harness.login("t1"),
                                json={"imports": [{"source_url": SOURCE}]})
        assert r.status_code == 200 and r.json()["succeeded"] == 1, r.text
        assert bytes(_row(harness, r.json()["results"][0]["card_id"]).received_card) == raw

    def test_the_detail_says_the_card_is_published_as_received(self, harness, remote):
        r = _import(harness, signed_bytes(), remote)
        assert r.json()["published_as_received"] is True
        assert "received_card" not in r.json()


class TestUnsigned:
    @pytest.mark.parametrize("sigs", [None, "[]", "null"])
    def test_an_unsigned_card_is_imported_as_before(self, harness, remote, sigs):
        if sigs is None:
            body = TEMPLATE.replace(",\n   \"signatures\":__SIGS__", "")
        else:
            body = TEMPLATE.replace("__SIGS__", sigs)
        r = _import(harness, body.encode(), remote)
        assert r.status_code == 201, r.text
        assert r.json()["trust_tier"] == "unsigned"
        assert r.json()["published_as_received"] is False
        assert _row(harness, r.json()["id"]).received_card is None

    @pytest.mark.parametrize("sigs", ["[]", "null"])
    def test_an_unsigned_cards_stored_body_has_no_signatures(self, harness, remote, sigs):
        # The gateway reads the stored body as an A2A v1.0 AgentCard, whose
        # `signatures` is an array (serde refuses `null` for it): a card
        # without signatures is stored without the member. An unsigned card
        # has no bytes to keep, so nothing else of it changes.
        body = TEMPLATE.replace("__SIGS__", sigs)
        r = _import(harness, body.encode(), remote)
        assert r.status_code == 201, r.text
        stored = _row(harness, r.json()["id"]).card_json
        expected = json.loads(body)
        expected.pop("signatures")
        assert stored == expected
        assert r.json()["card_json"] == expected


class TestStoredWithoutSignatures:
    """Every card body is stored without a `signatures` member when it has
    none, however it arrives (the admin API, configuration as code), and
    so is the extended card."""

    @pytest.mark.parametrize("sigs", [None, []])
    def test_a_created_card(self, harness, sigs):
        from tests.test_a2a_card_endpoints import strict_card

        body = strict_card("plain", signatures=sigs)
        extended = strict_card("plain", signatures=sigs)
        r = harness.client.post("/v1/admin/agent-cards", headers=harness.login("t1"),
                                json={"name": "plain", "card_json": body, "extended_card_json": extended})
        assert r.status_code == 201, r.text
        row = _row(harness, r.json()["id"])
        assert "signatures" not in row.card_json
        assert "signatures" not in row.extended_card_json

    def test_an_updated_card_and_a_save_of_the_same_body_is_no_edit(self, harness):
        from tests.test_a2a_card_endpoints import strict_card

        h = harness.login("t1")
        cid = harness.client.post("/v1/admin/agent-cards", headers=h,
                                  json={"name": "plain", "card_json": strict_card("plain")}).json()["id"]
        r = harness.client.patch(f"/v1/admin/agent-cards/{cid}", headers=h,
                                 json={"card_json": strict_card("plain", signatures=None),
                                       "extended_card_json": strict_card("plain", signatures=None)})
        assert r.status_code == 200, r.text
        row = _row(harness, cid)
        assert "signatures" not in row.card_json
        assert "signatures" not in row.extended_card_json
        assert harness.client.post(f"/v1/admin/agent-cards/{cid}/sign", headers=h, json={}).status_code == 200
        r = harness.client.patch(f"/v1/admin/agent-cards/{cid}", headers=h,
                                 json={"card_json": strict_card("plain", signatures=None)})
        assert r.status_code == 200, r.text
        assert _row(harness, cid).trust_tier == "tenant_signed"

    def test_the_model_itself(self):
        card = AgentCard(card_json={"name": "n", "signatures": None},
                         extended_card_json={"name": "n", "signatures": []})
        assert card.card_json == {"name": "n"}
        assert card.extended_card_json == {"name": "n"}
        signed = [{"protected": "p", "signature": "s"}]
        assert AgentCard(card_json={"name": "n", "signatures": signed}).card_json["signatures"] == signed
        assert AgentCard(extended_card_json=None).extended_card_json is None


class TestRefused:
    @pytest.mark.parametrize("sigs", [
        "\"x\"", "{}", "1", "true", "[1]", "[{}]", "[{\"protected\":\"p\"}]",
        "[{\"protected\":\"p\",\"signature\":\"s\",\"extra\":1}]",
    ])
    def test_malformed_signatures_are_refused(self, harness, remote, sigs):
        r = _import(harness, TEMPLATE.replace("__SIGS__", sigs).encode(), remote)
        assert r.status_code == 400, r.text
        assert "signatures" in r.json()["detail"]
        assert _only_card(harness) == []

    def test_a_signed_card_in_the_v0_3_shape_is_refused(self, harness, remote):
        v03 = ("{\"name\":\"partner\",\"description\":\"d\",\"version\":\"1\",\"url\":\"https://partner.example/a2a\","
               "\"protocolVersion\":\"0.3.0\",\"capabilities\":{},\"defaultInputModes\":[\"text/plain\"],"
               "\"defaultOutputModes\":[\"text/plain\"],\"skills\":[],\"signatures\":__SIGS__}")
        r = _import(harness, signed_bytes(v03), remote)
        assert r.status_code == 400, r.text
        assert "as received" in r.json()["detail"]
        assert _only_card(harness) == []

    @pytest.mark.parametrize("what,body", [
        ("byte order mark", b"\xef\xbb\xbf" + signed_bytes().lstrip()),
        ("duplicate member", signed_bytes().replace(b"{\"version\" :", b"{\"name\":\"other\",\"version\" :", 1)),
        ("non-finite number", signed_bytes().replace(b"\"n\":1.0", b"\"n\":NaN")),
        ("number out of range", signed_bytes().replace(b"\"n\":1.0", b"\"n\":1e400")),
        ("negative number out of range", signed_bytes().replace(b"\"n\":1.0", b"\"n\":-1E+400")),
        ("fraction out of range", signed_bytes().replace(b"\"n\":1.0", b"\"n\":1.5e309")),
        ("lone surrogate", signed_bytes().replace(b"\\ud83d\\ude00", b"\\ud83d")),
        ("not UTF-8", signed_bytes().replace(b"caf\xc3\xa9", b"caf\xe9")),
    ])
    def test_bytes_that_cannot_be_published_as_received_are_refused(self, harness, remote, what, body):
        r = _import(harness, body, remote)
        assert r.status_code in (400, 502), f"{what}: {r.text}"
        assert _only_card(harness) == [], what


class TestTheBytesGoWhenTheCardChanges:
    def _imported(self, harness, remote) -> str:
        r = _import(harness, signed_bytes(), remote)
        assert r.status_code == 201, r.text
        return r.json()["id"]


    def test_an_edit_of_the_body_removes_them(self, harness, remote):
        cid = self._imported(harness, remote)
        body = json.loads(signed_bytes())
        body["description"] = "edited"
        r = harness.client.patch(f"/v1/admin/agent-cards/{cid}", headers=harness.login("t1"),
                                 json={"card_json": body})
        assert r.status_code == 200, r.text
        row = _row(harness, cid)
        assert row.received_card is None and row.trust_tier == "unsigned"
        assert r.json()["published_as_received"] is False

    def test_a_save_of_the_same_body_keeps_them(self, harness, remote):
        cid = self._imported(harness, remote)
        r = harness.client.patch(f"/v1/admin/agent-cards/{cid}", headers=harness.login("t1"),
                                 json={"card_json": json.loads(remote.body), "enabled": True})
        assert r.status_code == 200, r.text
        assert bytes(_row(harness, cid).received_card) == remote.body

    def test_a_version_set_removes_them(self, harness, remote):
        cid = self._imported(harness, remote)
        r = harness.client.patch(f"/v1/admin/agent-cards/{cid}", headers=harness.login("t1"),
                                 json={"version": "9.9.9"})
        assert r.status_code == 200, r.text
        assert _row(harness, cid).received_card is None

    def test_a_setting_beside_the_card_keeps_them(self, harness, remote):
        cid = self._imported(harness, remote)
        r = harness.client.patch(f"/v1/admin/agent-cards/{cid}", headers=harness.login("t1"),
                                 json={"region": "eu-west-1"})
        assert r.status_code == 200, r.text
        assert bytes(_row(harness, cid).received_card) == remote.body

    def test_the_tenants_signature_replaces_them(self, harness, remote):
        cid = self._imported(harness, remote)
        r = harness.client.post(f"/v1/admin/agent-cards/{cid}/sign", headers=harness.login("t1"))
        assert r.status_code == 200, r.text
        row = _row(harness, cid)
        assert row.received_card is None and row.signed_card_json is not None
        assert row.trust_tier == "tenant_signed"


def _verify_partner(harness, cid: str):
    return harness.client.post(f"/v1/admin/agent-cards/{cid}/verify-partner", headers=harness.login("t1"))


#: The closed refusal of a verification with no card as received to vouch for.
NOTHING_TO_VERIFY = ("This card holds no partner card as received, so there is nothing a partner's "
                     "signature could vouch for: import the card again from its source")


class TestVerifyPartnerVouchesOnlyForTheBytesReceived:
    """A partner's signatures are verified, and the card is `partner_signed`,
    only over the card the gateway serves as received: never over a record
    that is published translated (where they cover nothing served)."""

    def test_a_card_as_received_is_verified_again(self, harness, remote):
        # Imported unverified (the key set was down), verified once it is up.
        remote.body = signed_bytes()
        r = _import(harness, signed_bytes(), remote, partner_jwks_url="https://partner.example/missing.json")
        assert r.status_code == 201, r.text
        cid = r.json()["id"]
        assert r.json()["trust_tier"] == "unsigned"
        s = harness.Factory()
        try:
            s.get(AgentCard, cid).partner_jwks_url = None
            s.commit()
        finally:
            s.close()
        r = _verify_partner(harness, cid)
        assert r.status_code == 200, r.text
        assert r.json()["trust_tier"] == "partner_signed"
        assert bytes(_row(harness, cid).received_card) == remote.body

    def test_an_edit_saved_back_to_the_original_is_not_vouched_for(self, harness, remote):
        r = _import(harness, signed_bytes(), remote)
        assert r.status_code == 201, r.text
        cid = r.json()["id"]
        original = json.loads(remote.body)
        edited = {**original, "description": "edited"}
        for body in (edited, original):
            r = harness.client.patch(f"/v1/admin/agent-cards/{cid}", headers=harness.login("t1"),
                                     json={"card_json": body})
            assert r.status_code == 200, r.text
        row = _row(harness, cid)
        assert row.received_card is None and row.trust_tier == "unsigned"
        r = _verify_partner(harness, cid)
        assert r.status_code == 409, r.text
        assert r.json()["detail"] == NOTHING_TO_VERIFY
        row = _row(harness, cid)
        assert row.trust_tier == "unsigned" and row.received_card is None

    def test_a_hand_created_signed_body_is_not_vouched_for(self, harness, remote):
        remote.body = signed_bytes()
        r = harness.client.post("/v1/admin/agent-cards", headers=harness.login("t1"),
                                json={"name": "hand", "source_url": CARD_URL,
                                      "card_json": json.loads(remote.body)})
        assert r.status_code == 201, r.text
        cid = r.json()["id"]
        r = _verify_partner(harness, cid)
        assert r.status_code == 409, r.text
        assert r.json()["detail"] == NOTHING_TO_VERIFY
        # Nothing the card holds is repeated.
        for held in ("hand", CARD_URL, cid, "Caf"):
            assert held not in r.json()["detail"]
        assert _row(harness, cid).trust_tier == "unsigned"

    def test_an_unsigned_import_has_nothing_to_verify(self, harness, remote):
        r = _import(harness, TEMPLATE.replace("__SIGS__", "[]").encode(), remote)
        assert r.status_code == 201, r.text
        r = _verify_partner(harness, r.json()["id"])
        assert r.status_code == 409, r.text
        assert r.json()["detail"] == NOTHING_TO_VERIFY

    def test_the_row_never_records_a_partner_signature_without_the_bytes(self, harness):
        # The service refuses it as well, whatever its caller checked.
        card = AgentCard(id="agentcard-x", tenant_id="t1", name="x", card_json={}, received_card=None)
        with pytest.raises(card_signing.A2ASigningError):
            card_signing.apply_partner_result(card, card_signing.Verified(kid="p1", alg="ES256"),
                                              JWKS_URL, None)
        assert card.trust_tier != "partner_signed"


class TestNoSignedDocumentIsJsonNull:
    def test_an_unsigned_cards_signed_document_is_sql_null(self, harness, remote):
        # The gateway reads a JSON `null` as a signed document (and serves
        # nothing for it); the one-signed-document check counts it as one.
        from sqlalchemy import text

        r = _import(harness, TEMPLATE.replace("__SIGS__", "[]").encode(), remote)
        assert r.status_code == 201, r.text
        s = harness.Factory()
        try:
            is_null = s.execute(text("SELECT signed_card_json IS NULL FROM agent_cards WHERE id = :i"),
                                {"i": r.json()["id"]}).scalar()
        finally:
            s.close()
        assert is_null == 1
