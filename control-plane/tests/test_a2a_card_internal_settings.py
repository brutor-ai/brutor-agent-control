# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The gateway's own settings of an agent card are the administrator's record,
never the card the agent publishes.

* A card body (`card_json`, `extended_card_json`) is exactly an A2A v1.0
  AgentCard, closed at every level: a member the specification does not
  define is refused, a gateway setting (`handler_type`, `handler_ref`,
  `timeout_secs`, `rate_limit_per_hour`, `data_classification`,
  `risk_classes`, `enabled`, a root `region`) among them.
* The settings are `skill_settings`, keyed by the card's skill id, and the
  card's `region`: set, read and cleared through the admin API, and the
  capability rows the gateway enforces from are derived from them.
* Settings for a skill the card does not declare are refused with 422,
  without the submitted id.
* What the gateway publishes (the signed document included) validates as the
  strict A2A v1.0 type and holds none of them.
"""

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import copy
import json
from typing import Any, Dict, Iterator

import pytest

from app.core import validation_errors
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.agent_card import AgentCard
from app.database.models.agent_skill import AgentSkill
from app.services.a2a import card_signing
from app.services.a2a_v1.models import AgentCard as StrictAgentCard
from tests.test_a2a_card_endpoints import harness as _base_harness  # noqa: F401  (fixture)

#: Member names that are the gateway's, never the card's.
INTERNAL_NAMES = ("region", "handler", "rate", "timeout", "classification", "risk", "enabled")

CARD: Dict[str, Any] = {
    "name": "invoice-agent",
    "description": "Reads and disputes invoices",
    "version": "1.0.0",
    "supportedInterfaces": [
        {"url": "https://agents.example/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"},
    ],
    "capabilities": {"streaming": True},
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [
        {"id": "invoice.lookup", "name": "Look up an invoice", "description": "Reads one invoice",
         "tags": ["billing"]},
        {"id": "invoice.dispute", "name": "Dispute an invoice", "description": "Opens a dispute",
         "tags": ["billing"]},
    ],
}

SETTINGS: Dict[str, Any] = {
    "invoice.lookup": {
        "handler_type": "skill", "handler_ref": "lookup-skill", "timeout_secs": 20,
        "rate_limit_per_hour": 60, "data_classification": ["pii", "finance"],
        "risk_classes": ["read_only"], "enabled": True,
    },
    "invoice.dispute": {"handler_type": "multi_turn_demo", "handler_ref": "dispute-dialog",
                        "risk_classes": ["destructive"], "enabled": False},
}


def keys_anywhere(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from keys_anywhere(v)
    elif isinstance(value, list):
        for v in value:
            yield from keys_anywhere(v)


def assert_public(doc: Dict[str, Any]) -> None:
    """`doc` is exactly a strict A2A v1.0 AgentCard and names no gateway setting."""
    assert_closed_schema()
    import jsonschema

    jsonschema.validate(doc, StrictAgentCard.model_json_schema(by_alias=True))
    parsed = StrictAgentCard.model_validate(doc)
    assert parsed.model_dump(by_alias=True, exclude_unset=True, mode="json") == doc
    leaked = sorted(k for k in keys_anywhere(doc) if any(n in k.lower() for n in INTERNAL_NAMES))
    assert not leaked, leaked


def assert_closed_schema() -> None:
    """Every object the strict schema describes refuses a member it does not
    define; the only open maps are the specification's own (extension
    params, signature header, scheme maps, metadata)."""
    schema = StrictAgentCard.model_json_schema(by_alias=True)
    defs = schema.get("$defs", {})
    for name, definition in [("AgentCard", schema), *defs.items()]:
        if definition.get("type") == "object" and "properties" in definition:
            assert definition.get("additionalProperties") is False, name


@pytest.fixture()
def harness(_base_harness):
    validation_errors.install(_base_harness.client.app)
    from app.database.models.skill_source import SkillSource

    SkillSource.__table__.create(bind=_base_harness.Factory.kw["bind"], checkfirst=True)
    s = _base_harness.Factory()
    try:
        s.add(AgentSkill(id="skill-lookup-1", tenant_id="t1", name="lookup-skill", version="1.0.0",
                         description="d", skill_md_content="# lookup", skill_md_hash="x", status="draft"))
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()
    return _base_harness


def _create(harness, h, **extra):
    return harness.client.post("/v1/admin/agent-cards", headers=h,
                               json={"name": "invoices", "card_json": CARD, **extra})


# =============================================================================
# The card body is a strict A2A v1.0 AgentCard
# =============================================================================


SKILL_MEMBERS = [
    ("handler_type", "skill"), ("handler_ref", "lookup-skill"), ("timeout_secs", 20),
    ("rate_limit_per_hour", 60), ("data_classification", ["pii"]), ("risk_classes", ["read_only"]),
    ("enabled", True),
]


class TestBodyIsStrict:
    @pytest.mark.parametrize("member,value", SKILL_MEMBERS)
    def test_a_skill_carrying_a_gateway_setting_is_refused(self, harness, member, value):
        h = harness.login("t1")
        body = copy.deepcopy(CARD)
        body["skills"][0][member] = value
        r = _create(harness, h, card_json=body)
        assert r.status_code == 400, r.text
        assert f"skills.0.{member}" in r.json()["detail"] and "skill_settings" in r.json()["detail"]
        patched = _create(harness, h)
        assert patched.status_code == 201, patched.text
        r = harness.client.patch(f"/v1/admin/agent-cards/{patched.json()['id']}", headers=h,
                                 json={"card_json": body})
        assert r.status_code == 400, r.text

    def test_a_root_region_is_refused(self, harness):
        h = harness.login("t1")
        r = _create(harness, h, card_json={**CARD, "region": "eu-west-1"})
        assert r.status_code == 400 and "region" in r.json()["detail"], r.text

    @pytest.mark.parametrize("mutate", [
        lambda c: c.update({"x-vendor": 1}),
        lambda c: c["capabilities"].update({"x": True}),
        lambda c: c["supportedInterfaces"][0].update({"weight": 1}),
        lambda c: c.update({"protocolVersion": "1.0"}),  # an interface member, not the card's
        lambda c: c.update({"default_input_modes": c.pop("defaultInputModes")}),  # not the wire name
    ])
    def test_any_member_the_specification_does_not_define_is_refused(self, harness, mutate):
        h = harness.login("t1")
        body = copy.deepcopy(CARD)
        mutate(body)
        assert _create(harness, h, card_json=body).status_code == 400

    def test_the_extended_card_is_strict_too(self, harness):
        h = harness.login("t1")
        ext = copy.deepcopy(CARD)
        ext["skills"][1]["timeout_secs"] = 5
        r = _create(harness, h, extended_card_json=ext)
        assert r.status_code == 400 and r.json()["detail"].startswith("extended_card_json: "), r.text
        ok = _create(harness, h, extended_card_json=CARD)
        assert ok.status_code == 201, ok.text

    def test_a_refusal_does_not_repeat_the_value(self, harness):
        h = harness.login("t1")
        body = copy.deepcopy(CARD)
        body["skills"][0]["handler_ref"] = "sk-secret-zz91"
        r = _create(harness, h, card_json=body)
        assert r.status_code == 400 and "sk-secret-zz91" not in r.text


# =============================================================================
# The settings, keyed by skill id
# =============================================================================


class TestSkillSettings:
    def test_settings_round_trip_by_skill_id_and_drive_the_capability_rows(self, harness):
        h = harness.login("t1")
        r = _create(harness, h, skill_settings=SETTINGS, region="eu-west-1")
        assert r.status_code == 201, r.text
        card = r.json()
        assert card["skill_settings"] == SETTINGS and card["region"] == "eu-west-1"
        assert card["card_json"] == CARD  # never written into the body
        caps = {c["capability_name"]: c for c in card["capabilities"]}
        lookup = caps["Look up an invoice"]
        assert lookup["skill_id"] == "invoice.lookup"
        assert (lookup["handler_type"], lookup["handler_ref"], lookup["timeout_secs"],
                lookup["rate_limit_per_hour"], lookup["data_classification"], lookup["risk_classes"],
                lookup["enabled"]) == ("skill", "lookup-skill", 20, 60, ["pii", "finance"], ["read_only"], True)
        dispute = caps["Dispute an invoice"]
        assert (dispute["handler_type"], dispute["risk_classes"], dispute["enabled"]) == (
            "multi_turn_demo", ["destructive"], False)
        got = harness.client.get(f"/v1/admin/agent-cards/{card['id']}", headers=h).json()
        assert got["skill_settings"] == SETTINGS and got["region"] == "eu-west-1"

    def test_a_skill_without_settings_is_declared_and_not_bound(self, harness):
        h = harness.login("t1")
        card = _create(harness, h).json()
        assert card["skill_settings"] is None and card["region"] is None
        for c in card["capabilities"]:
            assert (c["handler_type"], c["timeout_secs"], c["risk_classes"], c["enabled"]) == (None, None, None, True)

    def test_patch_replaces_clears_or_leaves_them(self, harness):
        h = harness.login("t1")
        card = _create(harness, h, skill_settings=SETTINGS, region="eu-west-1").json()
        url = f"/v1/admin/agent-cards/{card['id']}"
        harness.client.post(f"{url}/sign", headers=h, json={})
        left = harness.client.patch(url, headers=h, json={"description": "x"}).json()
        assert left["skill_settings"] == SETTINGS and left["region"] == "eu-west-1"
        new = {"invoice.dispute": {"timeout_secs": 9}}
        r = harness.client.patch(url, headers=h, json={"skill_settings": new, "region": "us-east-1"})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["skill_settings"] == {"invoice.dispute": {"timeout_secs": 9, "enabled": True}}
        assert body["region"] == "us-east-1"
        # Not the card's body: the signature stands.
        assert body["trust_tier"] == "tenant_signed"
        caps = {c["skill_id"]: c for c in body["capabilities"]}
        assert caps["invoice.lookup"]["handler_type"] is None and caps["invoice.dispute"]["timeout_secs"] == 9
        cleared = harness.client.patch(url, headers=h, json={"skill_settings": None, "region": None}).json()
        assert cleared["skill_settings"] is None and cleared["region"] is None
        s = harness.Factory()
        try:
            rows = s.query(TenantAdminAuditLog).filter_by(action="a2a.card.update").all()
            assert any("skill_settings" in (r.details or {}).get("changes", {}) for r in rows)
            assert any("region" in (r.details or {}).get("changes", {}) for r in rows)
        finally:
            s.close()

    def test_settings_of_a_skill_the_new_body_drops_go_with_it(self, harness):
        h = harness.login("t1")
        card = _create(harness, h, skill_settings=SETTINGS).json()
        body = {**CARD, "skills": [CARD["skills"][1]]}
        r = harness.client.patch(f"/v1/admin/agent-cards/{card['id']}", headers=h, json={"card_json": body})
        assert r.status_code == 200, r.text
        assert set(r.json()["skill_settings"]) == {"invoice.dispute"}

    def test_settings_for_an_unknown_skill_are_refused_without_the_id(self, harness):
        h = harness.login("t1")
        r = _create(harness, h, skill_settings={"sk-secret-zz91": {"timeout_secs": 5}})
        assert r.status_code == 422, r.text
        detail = r.json()["detail"]
        assert detail["code"] == "skill_settings_invalid" and detail["problem"] == "unknown_skill"
        assert "sk-secret-zz91" not in r.text
        card = _create(harness, h).json()
        r = harness.client.patch(f"/v1/admin/agent-cards/{card['id']}", headers=h,
                                 json={"skill_settings": {"sk-secret-zz91": {}}})
        assert r.status_code == 422 and "sk-secret-zz91" not in r.text
        # Settings for the new body's skills are judged against the new body.
        new_body = {**CARD, "skills": [{**CARD["skills"][0], "id": "renamed"}]}
        r = harness.client.patch(f"/v1/admin/agent-cards/{card['id']}", headers=h,
                                 json={"card_json": new_body, "skill_settings": {"renamed": {"timeout_secs": 3}}})
        assert r.status_code == 200 and r.json()["skill_settings"] == {"renamed": {"timeout_secs": 3, "enabled": True}}

    @pytest.mark.parametrize("entry", [
        {"timeout": 5},                              # not a member
        {"handler_type": "noop"},                    # not a handler
        {"timeout_secs": 0},
        {"rate_limit_per_hour": 0},
        {"rate_limit_per_hour": True},
        {"risk_classes": ["dangerous"]},
        {"data_classification": "pii"},
        {"handler_ref": "lookup-skill"},             # a reference without a handler
        {"handler_type": "skill"},                   # a skill handler names its skill
        {"handler_type": "multi_turn_demo"},         # every handler is bound with its reference
    ])
    def test_a_malformed_entry_is_refused_without_its_value(self, harness, entry):
        h = harness.login("t1")
        r = _create(harness, h, skill_settings={"invoice.lookup": entry})
        assert r.status_code == 422, r.text
        for v in entry.values():
            if isinstance(v, str) and v not in {"skill", "noop"}:
                assert v not in r.text

    def test_a_skill_handler_must_name_a_skill_of_the_tenant(self, harness):
        h = harness.login("t1")
        r = _create(harness, h, skill_settings={"invoice.lookup": {"handler_type": "skill", "handler_ref": "sk-gone-77"}})
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["problem"] == "unknown_handler_skill" and "sk-gone-77" not in r.text

    def test_a_malformed_region_is_refused(self, harness):
        h = harness.login("t1")
        assert _create(harness, h, region="EU West 1").status_code == 422


# =============================================================================
# A refused settings entry repeats neither a skill id nor a value sent
# =============================================================================

#: A skill id that looks like a secret: a card's skill ids are the request's
#: text, never a word of the schema.
SECRET_ID = "sk-secret-zz91"
SECRET_CARD: Dict[str, Any] = {**CARD, "skills": [
    CARD["skills"][1], {**CARD["skills"][0], "id": SECRET_ID},
]}


def _entry_refusal(r, *locs):
    """The 422 of malformed entries: coded, each problem located by the
    entry's position in the map sent, never by its skill id."""
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "skill_settings_invalid", detail
    assert detail["problem"] == "invalid_entry" and detail["field"] == "skill_settings", detail
    assert sorted(p["loc"] for p in detail["problems"]) == sorted(list(loc) for loc in locs), detail
    for p in detail["problems"]:
        assert p["input"] == validation_errors.REDACTED and isinstance(p["msg"], str) and p["type"]
    return detail


class TestEntryRefusalRepeatsNothing:
    def _send(self, harness, h, how, card_json, settings):
        if how == "create":
            return harness.client.post("/v1/admin/agent-cards", headers=h,
                                       json={"name": "secret-card", "card_json": card_json, "skill_settings": settings})
        card = harness.client.post("/v1/admin/agent-cards", headers=h,
                                   json={"name": "secret-card", "card_json": card_json}).json()
        return harness.client.patch(f"/v1/admin/agent-cards/{card['id']}", headers=h,
                                    json={"skill_settings": settings})

    @pytest.mark.parametrize("how", ["create", "patch"])
    def test_an_unknown_member_under_a_secret_looking_id(self, harness, how):
        h = harness.login("t1")
        r = self._send(harness, h, how, SECRET_CARD, {SECRET_ID: {"timeout": 5}})
        _entry_refusal(r, ["body", "skill_settings", 0, validation_errors.REDACTED])
        assert SECRET_ID not in r.text and "timeout\"" not in r.text

    @pytest.mark.parametrize("how", ["create", "patch"])
    def test_an_unknown_id_with_a_bad_entry_is_refused_as_unknown_first(self, harness, how):
        h = harness.login("t1")
        r = self._send(harness, h, how, CARD,
                       {"invoice.lookup": {"timeout_secs": 5}, SECRET_ID: {"timeout": "sk-value-q1", "timeout_secs": 0}})
        assert r.status_code == 422, r.text
        detail = r.json()["detail"]
        assert (detail["code"], detail["problem"], detail["count"]) == ("skill_settings_invalid", "unknown_skill", 1)
        assert SECRET_ID not in r.text and "sk-value-q1" not in r.text and "timeout\"" not in r.text

    @pytest.mark.parametrize("how", ["create", "patch"])
    def test_a_valid_id_with_bad_values_names_its_position(self, harness, how):
        h = harness.login("t1")
        settings = {
            "invoice.dispute": {"timeout_secs": 9},
            SECRET_ID: {"timeout_secs": 987654, "rate_limit_per_hour": 0, "handler_type": "sk-handler-v7",
                        "handler_ref": "sk-ref-v8"},
        }
        r = self._send(harness, h, how, SECRET_CARD, settings)
        _entry_refusal(r, ["body", "skill_settings", 1, "timeout_secs"],
                       ["body", "skill_settings", 1, "rate_limit_per_hour"],
                       ["body", "skill_settings", 1, "handler_type"])
        for sent in (SECRET_ID, "invoice.dispute", "987654", "sk-handler-v7", "sk-ref-v8"):
            assert sent not in r.text, sent

    @pytest.mark.parametrize("how", ["create", "patch"])
    def test_nested_bad_members_and_keys(self, harness, how):
        h = harness.login("t1")
        settings = {SECRET_ID: {
            "data_classification": ["pii", 5, "sk-tag-" + "x" * 80],
            "risk_classes": ["read_only", "sk-risk-v3"],
            "sk-nested-key-q7": {"sk-deeper-key-q8": "sk-deep-value-q9"},
        }}
        r = self._send(harness, h, how, SECRET_CARD, settings)
        _entry_refusal(r, ["body", "skill_settings", 0, "data_classification", 1],
                       ["body", "skill_settings", 0, "data_classification", 2],
                       ["body", "skill_settings", 0, "risk_classes", 1],
                       ["body", "skill_settings", 0, validation_errors.REDACTED])
        for sent in (SECRET_ID, "sk-tag-", "sk-risk-v3", "sk-nested-key-q7", "sk-deeper-key-q8", "sk-deep-value-q9"):
            assert sent not in r.text, sent

    def test_a_binding_error_of_an_entry(self, harness):
        h = harness.login("t1")
        r = self._send(harness, h, "create", SECRET_CARD, {SECRET_ID: {"handler_ref": "sk-ref-v8"}})
        _entry_refusal(r, ["body", "skill_settings", 0])
        assert SECRET_ID not in r.text and "sk-ref-v8" not in r.text

    @pytest.mark.parametrize("entry", ["sk-entry-v5", 5, ["sk-entry-v6"], None, True])
    def test_an_entry_that_is_not_an_object(self, harness, entry):
        h = harness.login("t1")
        r = self._send(harness, h, "create", SECRET_CARD, {SECRET_ID: entry})
        _entry_refusal(r, ["body", "skill_settings", 0])
        assert SECRET_ID not in r.text and "sk-entry-v" not in r.text

    @pytest.mark.parametrize("settings", [["sk-list-v1"], "sk-text-v2", 7])
    def test_settings_that_are_not_an_object(self, harness, settings):
        h = harness.login("t1")
        r = self._send(harness, h, "create", SECRET_CARD, settings)
        assert r.status_code == 422, r.text
        assert "sk-list-v1" not in r.text and "sk-text-v2" not in r.text

    def test_more_than_256_entries(self, harness):
        h = harness.login("t1")
        r = self._send(harness, h, "create", SECRET_CARD, {f"sk-many-{i:03d}": {} for i in range(257)})
        assert r.status_code == 422, r.text
        assert "sk-many-" not in r.text

    def test_the_schema_still_publishes_the_entry_model(self, harness):
        schema = harness.client.app.openapi()["components"]["schemas"]
        for model in ("AgentCardCreateRequest", "AgentCardUpdateRequest"):
            prop = schema[model]["properties"]["skill_settings"]
            obj = next(b for b in prop["anyOf"] if b.get("type") == "object")
            assert obj["additionalProperties"] == {"$ref": "#/components/schemas/AgentCardSkillSettings"}, prop
            assert obj["maxProperties"] == 256, prop

    def test_every_number_of_an_entry_has_a_published_bound_inside_int32(self, harness):
        # Each is stored in a 32-bit column and read by the gateway as i32.
        entry = harness.client.app.openapi()["components"]["schemas"]["AgentCardSkillSettings"]["properties"]
        numbers = {name: next(b for b in p["anyOf"] if b.get("type") == "integer")
                   for name, p in entry.items() if any(b.get("type") == "integer" for b in p.get("anyOf", [p]))}
        assert {n: (b["minimum"], b["maximum"]) for n, b in numbers.items()} == {
            "timeout_secs": (1, 3600), "rate_limit_per_hour": (1, 1_000_000)}
        assert all(b["maximum"] < 2**31 for b in numbers.values())


# =============================================================================
# What the gateway publishes
# =============================================================================


class TestPublished:
    def test_the_signed_document_is_strict_and_carries_no_setting(self, harness):
        h = harness.login("t1")
        card = _create(harness, h, skill_settings=SETTINGS, region="eu-west-1").json()
        signed = harness.client.post(f"/v1/admin/agent-cards/{card['id']}/sign", headers=h, json={}).json()
        doc = signed["signed_card_json"]
        assert_public(doc)
        assert_public({k: v for k, v in doc.items() if k != "signatures"})

    def test_the_published_document_of_any_stored_card_is_strict(self, harness):
        h = harness.login("t1")
        card = _create(harness, h, skill_settings=SETTINGS, region="eu-west-1").json()
        s = harness.Factory()
        try:
            row = s.query(AgentCard).filter_by(id=card["id"]).one()
            assert_public(card_signing.published_document(row.card_json))
        finally:
            s.close()

    def test_a_stored_body_with_a_setting_is_never_published_or_signed(self):
        body = copy.deepcopy(CARD)
        body["skills"][0]["handler_type"] = "skill"
        with pytest.raises(card_signing.InvalidCardError):
            card_signing.published_document(body)
        with pytest.raises(card_signing.InvalidCardError):
            card_signing.published_document({**CARD, "region": "eu-west-1"})

    def test_the_delegation_extension_is_published_without_defaults(self):
        """The member the published document adds is in the strict type's
        own form, the one the Core Gateway adds to an unsigned card: a
        default (`required: false`) is left out, so the gateway's strict
        type re-serialises a signed document to the bytes signed."""
        doc = card_signing.published_document(copy.deepcopy(CARD))
        ext = [e for e in doc["capabilities"]["extensions"]
               if e["uri"] == card_signing.DELEGATION_EXTENSION_URI]
        assert ext == [{"uri": card_signing.DELEGATION_EXTENSION_URI,
                        "description": "Brutor HMAC-signed delegation chain — anti-spoofing primitive "
                                       "across gateways."}]
        parsed = StrictAgentCard.model_validate(doc)
        assert parsed.model_dump(by_alias=True, exclude_defaults=True, mode="json") == doc

    def test_the_strict_schema_is_closed_at_every_level(self):
        assert_closed_schema()
        assert_public(json.loads(json.dumps(CARD | {"capabilities": {
            "streaming": True,
            "extensions": [{"uri": card_signing.DELEGATION_EXTENSION_URI, "required": False}]}})))
