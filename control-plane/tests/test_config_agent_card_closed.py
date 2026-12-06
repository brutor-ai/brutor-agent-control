# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `AgentCard` kind's blocks, closed (no database):

* `spec.card` and `spec.extendedCard` are the A2A card exactly as A2A writes
  it: the A2A v1.0 AgentCard (and, for `spec.card`, the v0.3 card the
  gateway translates), closed at every level, the dialect chosen by the
  gateway's rules; an A2A v0.2 card and a card of no dialect are refused
  (`card_dialect_unsupported`) with the form to write; the Python models
  are the gateway's own types, member for member (read from its source);
* a gateway setting written into a card (a skill's handler, limits,
  classification or risk classes, the root `region`) is refused, naming
  where it belongs: `spec.skillSettings` (keyed by skill id) and
  `spec.region`;
* an extension's `params` and a signature's `header` are open by design and
  bounded, in the kind, the admin API and a partner card's import alike;
* `spec.outcomeSigningJwks` publishes exactly what `normalise` stores, and
  refuses at the key's member (`spec.outcomeSigningJwks.keys[0].x`);
* the admin API checks a card by the same model, and publishes the same key
  set schema.
"""

from __future__ import annotations

import base64
import re
from typing import Any, Dict, List, Set, Tuple

import jsonschema
import pytest
from pydantic import ValidationError

from app.api.v1.models.admin.agent_card import AgentCardCreateRequest, AgentCardUpdateRequest
from app.services.a2a import card_signing, outcome_signing_keys
from app.services.a2a_v1 import bounded, dialect, models
from app.services.config_as_code.kinds import closed
from app.services.config_as_code.kinds.agent_card import AgentCardKind, AgentCardSpec
from tests.core_repo import core_revision, core_source

V1_CARD: Dict[str, Any] = {
    "name": "Refund agent",
    "description": "Issues refunds within policy",
    "supportedInterfaces": [{"url": "https://agents.example.com/refund", "protocolBinding": "JSONRPC",
                             "protocolVersion": "1.0"}],
    "version": "1.0.0",
    "capabilities": {"streaming": True},
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [{"id": "refund", "name": "Refund", "description": "Refund an order", "tags": ["payments"]}],
}
V03_CARD: Dict[str, Any] = {
    "name": "Refund agent",
    "description": "Issues refunds within policy",
    "url": "https://agents.example.com/refund",
    "protocolVersion": "0.3.0",
    "version": "1.0.0",
    "capabilities": {"streaming": True},
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [{"id": "refund", "name": "Refund", "description": "Refund an order", "tags": ["payments"]}],
}


def _spec_problems(spec: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """(path, code, message) of each problem of a spec, as a plan reads them."""
    try:
        AgentCardSpec.model_validate(spec)
    except ValidationError as e:
        out = []
        for err in e.errors():
            path = "spec"
            for part in err["loc"]:
                path += f"[{part}]" if isinstance(part, int) else f".{part}"
            out.append((path, closed.problem_code(err["type"]), err["msg"]))
        return out
    return []


def _deep(levels: int) -> Dict[str, Any]:
    node: Dict[str, Any] = {"leaf": 1}
    for _ in range(levels - 1):
        node = {"level": node}
    return node


# ── the gateway's types ──────────────────────────────────────────────────

#: The card's types: the gateway's struct, the Python model.
CARD_TYPES = {
    "AgentCard": models.AgentCard, "AgentInterface": models.AgentInterface, "AgentProvider": models.AgentProvider,
    "AgentExtension": models.AgentExtension, "AgentCapabilities": models.AgentCapabilities,
    "AgentSkill": models.AgentSkill, "AgentCardSignature": models.AgentCardSignature,
    "SecurityRequirement": models.SecurityRequirement, "StringList": models.StringList,
    "APIKeySecurityScheme": models.APIKeySecurityScheme, "HTTPAuthSecurityScheme": models.HTTPAuthSecurityScheme,
    "OAuth2SecurityScheme": models.OAuth2SecurityScheme,
    "OpenIdConnectSecurityScheme": models.OpenIdConnectSecurityScheme,
    "MutualTlsSecurityScheme": models.MutualTlsSecurityScheme,
    "AuthorizationCodeOAuthFlow": models.AuthorizationCodeOAuthFlow,
    "ClientCredentialsOAuthFlow": models.ClientCredentialsOAuthFlow,
    "ImplicitOAuthFlow": models.ImplicitOAuthFlow, "PasswordOAuthFlow": models.PasswordOAuthFlow,
    "DeviceCodeOAuthFlow": models.DeviceCodeOAuthFlow,
}
#: The gateway's oneofs (enums of variants), the Python model.
CARD_ONEOFS = {"SecurityScheme": models.SecurityScheme, "OAuthFlows": models.OAuthFlows}


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(p[:1].upper() + p[1:] for p in rest)


def _rust_struct(source: str, name: str) -> Dict[str, bool]:
    """Each member of a `deny_unknown_fields` struct, by its wire name: True
    when the gateway requires it (neither `Option` nor `default`)."""
    at = source.index(f"pub struct {name} {{")
    head = source[source.rindex("#[derive", 0, at):at]
    assert "deny_unknown_fields" in head and 'rename_all = "camelCase"' in head, name
    body = source[at:source.index("\n}", at)]
    out: Dict[str, bool] = {}
    attrs = ""
    for line in body.splitlines()[1:]:
        line = line.strip()
        if line.startswith("#[serde"):
            attrs += line
            continue
        m = re.match(r"pub ([a-z0-9_]+): (.+),$", line)
        if m:
            renamed = re.search(r'rename = "([^"]+)"', attrs)
            wire = renamed.group(1) if renamed else _camel(m.group(1))
            out[wire] = not (m.group(2).startswith("Option<") or "default" in attrs)
            attrs = ""
        elif not line.startswith("//"):
            attrs = ""
    return out


def _rust_enum(source: str, name: str) -> Set[str]:
    at = source.index(f"pub enum {name} {{")
    head = source[source.rindex("#[derive", 0, at):at]
    assert "deny_unknown_fields" in head, name
    return set(re.findall(r'rename = "([^"]+)"', source[at:source.index("\n}", at)]))


def _python_members(model: Any) -> Dict[str, bool]:
    return {(f.alias or n): f.is_required() for n, f in model.model_fields.items()}


def test_the_card_models_are_the_gateways_own_types():
    source = core_source("services", "a2a_v1", "mod.rs").read_text(encoding="utf-8")
    read = f" [the gateway's source read: {core_revision()}]"
    for struct, model in CARD_TYPES.items():
        assert _python_members(model) == _rust_struct(source, struct), struct + read
        assert model.model_config.get("extra") == "forbid", struct
    for enum, model in CARD_ONEOFS.items():
        assert set(_python_members(model)) == _rust_enum(source, enum), enum + read


def test_the_v03_card_is_the_one_the_gateway_translates():
    source = core_source("services", "a2a_v1", "translator.rs").read_text(encoding="utf-8")
    body = source[source.index("fn translate_v03("):source.index("\nfn ensure_capabilities_object")]
    legacy = re.search(r"for legacy in \[([^\]]*)\]", body).group(1)
    removed = set(re.findall(r'out\.remove\("([A-Za-z]+)"\)', body)) | set(re.findall(r'"([A-Za-z]+)"', legacy))
    defaulted = set(re.findall(r'out\.entry\("([A-Za-z]+)"\.to_string\(\)\)', body))
    own = {"url", "protocolVersion", "preferredTransport", "additionalInterfaces", "supportsAuthenticatedExtendedCard"}
    # What the translator reads of a v0.3 card: its interface members, and
    # Brutor's legacy flat signature, which no A2A card has (refused).
    assert removed == own | dialect.LEGACY_SIGNATURE_MEMBERS
    v03 = _python_members(dialect.V03AgentCard)
    v1 = _python_members(models.AgentCard)
    assert set(v03) == (set(v1) - {"supportedInterfaces"}) | own
    # What the translator defaults is optional; the rest as v1.0 has it.
    assert defaulted >= {"signatures", "defaultInputModes", "defaultOutputModes", "skills", "description", "version"}
    for member, required in v03.items():
        if member in own or member in defaulted or member == "capabilities":
            assert not required, member
        else:
            assert required == v1[member], member
    # The gateway's dialect rules, as the control plane reads them.
    rules = source[source.index("pub fn detect_dialect("):source.index("/// Error returned")]
    assert 'contains_key("supportedInterfaces")' in rules and 'contains_key("url")' in rules
    assert 'contains_key("additionalInterfaces")' in rules and 'starts_with("0.")' in rules


# ── the dialects ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("card", [V1_CARD, V03_CARD,
                                  {"name": "A", "additionalInterfaces": [{"url": "https://a", "transport": "GRPC"}]}],
                         ids=["v1.0", "v0.3", "v0.3-interfaces"])
def test_a_card_of_either_dialect_is_taken(card):
    assert _spec_problems({"card": card}) == []
    card_signing.validate_card_json(card)


@pytest.mark.parametrize("card", [
    {**V03_CARD, "capabilities": [{"name": "refund"}]},
    {"name": "A", "description": "no interface", "skills": []},
    {"name": "A", "protocolVersion": "1.0"},
], ids=["v0.2-capabilities-list", "no-dialect", "v1-version-without-interfaces"])
def test_a_card_of_no_dialect_the_gateway_serves_is_refused_with_the_form_to_write(card):
    found = _spec_problems({"card": card})
    assert [(p, c) for p, c, _ in found] == [("spec.card", "card_dialect_unsupported")]
    assert "supportedInterfaces" in found[0][2] and "v0.3" in found[0][2]
    with pytest.raises(card_signing.InvalidCardError) as refused:
        card_signing.validate_card_json(card)
    assert refused.value.code == "card_dialect_unsupported"


def test_a_v03_card_without_an_interface_is_refused():
    found = _spec_problems({"card": {"name": "A", "protocolVersion": "0.3.0"}})
    assert [(p, c) for p, c, _ in found] == [("spec.card", "invalid_card")]
    assert "url" in found[0][2]


@pytest.mark.parametrize("member", sorted(dialect.LEGACY_SIGNATURE_MEMBERS))
def test_a_legacy_flat_signature_is_no_member_of_a_card(member):
    assert [(p, c) for p, c, _ in _spec_problems({"card": {**V03_CARD, member: "x"}})] == [
        (f"spec.card.{member}", "invalid_card")]


def test_the_extended_card_is_a2a_v1_only():
    assert _spec_problems({"card": V1_CARD, "extendedCard": V1_CARD}) == []
    found = _spec_problems({"card": V1_CARD, "extendedCard": V03_CARD})
    assert found and all(p.startswith("spec.extendedCard") for p, _, _ in found)
    with pytest.raises(card_signing.InvalidCardError):
        card_signing.validate_extended_card_json(V03_CARD)


def test_null_signatures_are_none():
    """proto3 JSON reads null as a repeated field's default: an unsigned
    partner card may state `signatures: null`."""
    for card in (V1_CARD, V03_CARD):
        assert _spec_problems({"card": {**card, "signatures": None}}) == []
        card_signing.validate_card_json({**card, "signatures": None})
    assert models.AgentCard.model_validate({**V1_CARD, "signatures": None}).signatures == []


def test_members_are_the_wire_names_only():
    card = {**V1_CARD, "default_input_modes": ["text/plain"]}
    del card["defaultInputModes"]
    paths = {p for p, _, _ in _spec_problems({"card": card})}
    assert paths == {"spec.card.default_input_modes", "spec.card.defaultInputModes"}


def test_two_skills_of_one_id_are_refused():
    skill = V1_CARD["skills"][0]
    for card in ({**V1_CARD, "skills": [skill, skill]}, {**V03_CARD, "skills": [skill, skill]}):
        assert [(p, c) for p, c, _ in _spec_problems({"card": card})] == [("spec.card.skills", "invalid_card")]


# ── the gateway's settings belong beside the card ────────────────────────


@pytest.mark.parametrize("member", ["handler_type", "handlerType", "timeout_secs", "rateLimitPerHour",
                                    "data_classification", "risk_classes", "enabled"])
def test_a_gateway_setting_planted_in_a_card_skill_names_where_it_belongs(member):
    for card in (V1_CARD, V03_CARD):
        planted = {**card, "skills": [{**card["skills"][0], member: "skill"}]}
        assert _spec_problems({"card": planted}) == [(
            f"spec.card.skills[0].{member}", "gateway_setting_in_card",
            "a skill's handler, timeout, rate, classification and risk classes are the gateway's settings, not "
            "the card's: state them in spec.skillSettings, keyed by the skill id")]
        with pytest.raises(card_signing.InvalidCardError, match="skill_settings") as refused:
            card_signing.validate_card_json(planted)
        assert refused.value.code == "gateway_setting_in_card"


def test_a_region_at_the_cards_root_names_spec_region():
    assert _spec_problems({"card": {**V1_CARD, "region": "eu-west-1"}}) == [(
        "spec.card.region", "gateway_setting_in_card",
        "where the agent is hosted is the gateway's setting, not the card's: state it in spec.region")]
    with pytest.raises(card_signing.InvalidCardError, match="set it in region"):
        card_signing.validate_card_json({**V03_CARD, "region": "eu-west-1"})


def test_the_published_card_carries_no_gateway_setting():
    """What discovery serves: exactly an A2A v1.0 AgentCard, with no member of
    the gateway's settings at any depth."""
    for card in (V1_CARD, V03_CARD):
        published = card_signing.published_document(card)
        models.AgentCard.model_validate(published, by_alias=True, by_name=False)

        def names(node: Any) -> Set[str]:
            if isinstance(node, dict):
                return set(node) | {n for v in node.values() for n in names(v)}
            if isinstance(node, list):
                return {n for v in node for n in names(v)}
            return set()

        found = names(published)
        assert not found & (dialect.GATEWAY_SKILL_MEMBERS | {"region", "handlerType", "timeoutSecs"})


def test_skill_settings_are_keyed_by_skill_id_in_camel_case():
    spec = {"card": V1_CARD, "region": "eu-west-1", "skillSettings": {"billing.refund_v2": {
        "handlerType": "skill", "handlerRef": "refunds", "timeoutSecs": 30, "rateLimitPerHour": 600,
        "dataClassification": ["pii"], "riskClasses": ["read_only", "idempotent"], "enabled": False}}}
    assert _spec_problems(spec) == []
    # A member in the product's spelling: the form to write.
    found = _spec_problems({"card": V1_CARD, "skillSettings": {"refund": {"timeout_secs": 30}}})
    assert found == [("spec.skillSettings.refund.timeout_secs", "skill_settings_invalid",
                      "write it as 'timeoutSecs' (files name members in camelCase)")]
    for entry, path in (({"handlerType": "skill"}, "spec.skillSettings.refund"),
                        ({"timeoutSecs": 0}, "spec.skillSettings.refund.timeoutSecs"),
                        ({"riskClasses": ["harmless"]}, "spec.skillSettings.refund.riskClasses[0]"),
                        ({"secretSauce": 1}, "spec.skillSettings.refund.secretSauce")):
        assert [p for p, _, _ in _spec_problems({"card": V1_CARD, "skillSettings": {"refund": entry}})] == [path], entry
    too_many = {f"s{i}": {} for i in range(257)}
    assert _spec_problems({"card": V1_CARD, "skillSettings": too_many})


@pytest.mark.parametrize("region", ["EU-West-1", "eu west", "", "x" * 33, "-eu"])
def test_the_region_is_a_region_token(region):
    assert [p for p, _, _ in _spec_problems({"card": V1_CARD, "region": region})] == ["spec.region"]


# ── the two open objects, bounded ────────────────────────────────────────


def _with_params(card: Dict[str, Any], params: Any) -> Dict[str, Any]:
    return {**card, "capabilities": {"extensions": [{"uri": "https://example.com/ext", "params": params}]}}


def _with_header(card: Dict[str, Any], header: Any) -> Dict[str, Any]:
    return {**card, "signatures": [{"protected": "e30", "signature": "c2ln", "header": header}]}


@pytest.mark.parametrize("plant", [_with_params, _with_header], ids=["params", "header"])
def test_an_open_object_of_the_format_is_bounded_everywhere(plant):
    for value in ({"m": 1}, _deep(bounded.MAX_DEPTH), {f"m{i}": i for i in range(bounded.MAX_MEMBERS)}):
        assert _spec_problems({"card": plant(V1_CARD, value)}) == [], value
    for value in (_deep(bounded.MAX_DEPTH + 1), {f"m{i}": i for i in range(bounded.MAX_MEMBERS + 1)},
                  {"a": "x" * bounded.MAX_BYTES}):
        for card in (V1_CARD, V03_CARD):
            found = _spec_problems({"card": plant(card, value), "extendedCard": plant(V1_CARD, value)})
            assert {c for _, c, _ in found} == {"open_object_bound"}, found
            assert {p.split(".", 2)[1] for p, _, _ in found} == {"card", "extendedCard"}
            with pytest.raises(card_signing.InvalidCardError, match="open_object_bound"):
                card_signing.validate_card_json(plant(card, value))


# ── the outcome-signing keys ─────────────────────────────────────────────


def _ed25519() -> Dict[str, Any]:
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    raw = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode()}


def _p256() -> Dict[str, Any]:
    from cryptography.hazmat.primitives.asymmetric import ec

    n = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    enc = lambda i: base64.urlsafe_b64encode(i.to_bytes(32, "big")).rstrip(b"=").decode()  # noqa: E731
    return {"kty": "EC", "crv": "P-256", "kid": "k2", "x": enc(n.x), "y": enc(n.y), "alg": "ES256", "use": "sig"}


def _jwks_accepted(value: Any) -> bool:
    try:
        outcome_signing_keys.normalise(value)
        return True
    except outcome_signing_keys.SigningKeysRefused:
        return False


def _schema_accepts(value: Any) -> bool:
    try:
        jsonschema.validate(value, outcome_signing_keys.JWK_SET_SCHEMA)
        return True
    except jsonschema.ValidationError:
        return False


def test_the_published_key_set_is_what_normalise_stores():
    okp, ec = _ed25519(), _p256()
    corpus = [
        {"keys": [okp]}, {"keys": [okp, ec]}, {"keys": [{**okp, "alg": "EdDSA", "use": "sig"}]},
        {"keys": []}, {"keys": [{**okp, "kid": f"k{i}"} for i in range(9)]}, {"keys": [okp], "extra": 1}, {},
        {"keys": [{**okp, "d": okp["x"]}]}, {"keys": [{**okp, "kid": "bad kid"}]}, {"keys": [{**okp, "kid": ""}]},
        {"keys": [{**okp, "alg": "ES256"}]}, {"keys": [{**ec, "alg": "EdDSA"}]}, {"keys": [{**okp, "use": "enc"}]},
        {"keys": [{**okp, "x": okp["x"] + "="}]}, {"keys": [{**okp, "x": okp["x"][:-1] + "B"}]},
        {"keys": [{**okp, "x": okp["x"][:-2]}]}, {"keys": [{**okp, "y": ec["y"]}]},
        {"keys": [{k: v for k, v in ec.items() if k != "y"}]}, {"keys": [{**okp, "crv": "P-256"}]},
        {"keys": [{**okp, "kty": "RSA"}]}, {"keys": [{**okp, "x5c": ["a"]}]}, {"keys": "k1"},
    ]
    for value in corpus:
        assert _schema_accepts(value) == _jwks_accepted(value), value
    # What JSON Schema cannot check, the schema states and `normalise` refuses.
    assert "unique" in outcome_signing_keys.JWK_SET_SCHEMA["description"]
    assert "point on P-256" in outcome_signing_keys.JWK_SET_SCHEMA["description"]
    assert not _jwks_accepted({"keys": [okp, {**ec, "kid": "k1"}]})
    assert not _jwks_accepted({"keys": [{**ec, "y": ec["x"]}]})


def test_a_refused_key_set_is_refused_at_the_keys_member():
    okp, ec = _ed25519(), _p256()
    cases = [
        ({"keys": [{**okp, "d": okp["x"]}]}, "spec.outcomeSigningJwks.keys[0].d", "private_key_material"),
        ({"keys": [okp, {**ec, "kid": "k1"}]}, "spec.outcomeSigningJwks.keys[1].kid", "duplicate_kid"),
        ({"keys": [{**okp, "x": "AAAA"}]}, "spec.outcomeSigningJwks.keys[0].x", "bad_coordinate"),
        ({"keys": []}, "spec.outcomeSigningJwks.keys", "key_count"),
        ({"jwks": []}, "spec.outcomeSigningJwks", "not_a_jwk_set"),
    ]
    for value, path, code in cases:
        found = _spec_problems({"card": V1_CARD, "outcomeSigningJwks": value})
        assert [(p, c) for p, c, _ in found] == [(path, code)], value
        assert "outcome_signing_jwks" not in found[0][2]
    assert _spec_problems({"card": V1_CARD, "outcomeSigningJwks": {"keys": [okp, ec]}}) == []


def test_the_admin_api_publishes_the_same_key_set():
    for model in (AgentCardCreateRequest, AgentCardUpdateRequest):
        published = model.model_json_schema()["properties"]["outcome_signing_jwks"]
        assert published["anyOf"][0] == outcome_signing_keys.JWK_SET_SCHEMA, model.__name__
    kind = AgentCardSpec.model_json_schema(by_alias=True)["properties"]["outcomeSigningJwks"]
    assert kind["anyOf"][0] == outcome_signing_keys.JWK_SET_SCHEMA


# ── what the kind publishes ──────────────────────────────────────────────


def _open(node: Any, path: str = "") -> List[str]:
    out = []
    if isinstance(node, dict):
        if (node.get("type") == "object" or "properties" in node) and node.get("additionalProperties") is not False:
            extra = node.get("additionalProperties")
            if not (isinstance(extra, dict) and extra and extra.get("additionalProperties") is not True):
                out.append(path)
        for key, item in node.items():
            if key not in ("examples", "default", "const", "enum"):
                out += _open(item, f"{path}/{key}")
    elif isinstance(node, list):
        for i, item in enumerate(node):
            out += _open(item, f"{path}/{i}")
    return out


def test_the_card_is_published_closed_but_for_the_formats_open_objects():
    schema = AgentCardSpec.model_json_schema(by_alias=True)
    card = schema["properties"]["card"]
    assert [v["title"] for v in card["oneOf"]] == ["AgentCard", "V03AgentCard"]
    assert "supportedInterfaces" in card["oneOf"][0]["required"]
    assert "supportedInterfaces" not in card["oneOf"][1]["properties"]
    assert card["oneOf"][1]["allOf"] == [{"anyOf": [{"required": ["url"]}, {"required": ["additionalInterfaces"]}]}]
    found = sorted(_open(schema["properties"]["card"])) + sorted(_open(schema["properties"]["extendedCard"]))
    assert all(p.endswith(("/params/anyOf/0", "/header/anyOf/0")) for p in found), found
    assert len(found) == 6, found
    # The skill settings and the key set are closed.
    assert _open(schema["properties"]["skillSettings"]) == []
    assert _open(schema["properties"]["outcomeSigningJwks"]) == []
    # Every card the schema takes the kind takes (and offline `validate`).
    for good in (V1_CARD, V03_CARD):
        jsonschema.validate(good, card)
    for bad in ({**V03_CARD, "capabilities": []}, {**V1_CARD, "url": "https://a"},
                {**V1_CARD, "skills": [{**V1_CARD["skills"][0], "handlerType": "skill"}]}):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(bad, card)


def test_the_kinds_example_states_the_settings_beside_the_card():
    example = AgentCardKind.examples[0]["spec"]
    assert _spec_problems(example) == []
    assert "supportedInterfaces" in example["card"] and example["skillSettings"] and example["region"]
