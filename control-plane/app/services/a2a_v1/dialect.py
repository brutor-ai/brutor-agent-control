# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The card a tenant stores, in either dialect the gateway serves: an A2A v1.0
AgentCard (`models.AgentCard`), or an A2A v0.3 card, which the gateway
translates to v1.0 on read (core `services/a2a_v1/translator.rs`
`translate_v03`; `translator.translate_v03_to_v1` here).

The dialect is chosen by the gateway's own rules (`detect_dialect`):

1. a card with `supportedInterfaces` is v1.0;
2. one with `url` or `additionalInterfaces` is v0.3;
3. one whose `protocolVersion` starts with `0.` is v0.3;
4. any other is refused (`card_dialect_unsupported`), and so is a card whose
   `capabilities` is a list (A2A v0.2), which no gateway serves.

`V03AgentCard` is closed, exactly the cards the translator turns into a
valid v1.0 card: the v1.0 members except `supportedInterfaces`, the ones the
translator defaults (`description`, `version`, `capabilities`, the default
modes, `skills`) optional, plus v0.3's interface members (`url`,
`protocolVersion` 0.x, `preferredTransport`, `additionalInterfaces` of
`{url, transport}`, `supportsAuthenticatedExtendedCard`). A v0.3 card needs
`url` or an additional interface. The legacy flat signature members the
translator drops (`signature`, `signatureAlgorithm`, `signedBy`,
`signedAt`) are no member of an A2A card and are refused.

One `TypeAdapter` (`CARD`) checks a card for the admin API
(`card_signing.validate_card_json`, a partner card's import too) and for the
`AgentCard` kind, by the wire names only, and its JSON Schema is the one the
kind publishes.
"""

from __future__ import annotations

from typing import Annotated, Any, Dict, List, Optional, Tuple, Union

from pydantic import BeforeValidator, ConfigDict, Discriminator, Field, Tag, TypeAdapter, ValidationError, field_validator, model_validator
from pydantic_core import PydanticCustomError

from app.services.a2a_v1.models import (
    AgentCapabilities,
    AgentCard,
    CardSignatures,
    AgentProvider,
    AgentSkill,
    SecurityRequirement,
    SecurityScheme,
    _A2AModel,
    distinct_skill_ids,
)

V1 = "v1.0"
V03 = "v0.3"
UNSUPPORTED = "card_dialect_unsupported"

#: How to write a card the gateway serves (the refusal's advice).
FORM = ("write the card as A2A v1.0 (`supportedInterfaces: [{url, protocolBinding, protocolVersion}]`, "
        "`capabilities` an object) or as A2A v0.3 (`url`, `protocolVersion` 0.x)")
_V02 = f"an A2A v0.2 card (`capabilities` a list) is not served; {FORM}"
_UNKNOWN = f"the card's A2A dialect is not one the gateway serves; {FORM}"

#: The members the v0.3 translator drops: Brutor's flat signature of old,
#: no member of an A2A card.
LEGACY_SIGNATURE_MEMBERS = frozenset({"signature", "signatureAlgorithm", "signedBy", "signedAt"})


class V03AgentInterface(_A2AModel):
    """An additional interface of an A2A v0.3 card."""

    url: str = Field(..., min_length=1)
    transport: Optional[str] = Field(None, description="The interface's transport; omitted: JSONRPC")


class V03AgentCard(_A2AModel):
    """An A2A v0.3 card as the gateway translates it to v1.0."""

    model_config = ConfigDict(json_schema_extra={"allOf": [{"anyOf": [{"required": ["url"]},
                                                                     {"required": ["additionalInterfaces"]}]}]})

    protocol_version: Optional[str] = Field(None, pattern=r"^0\.", description="The A2A version, 0.x; omitted: 0.3")
    name: str
    description: str = ""
    url: Optional[str] = Field(None, description="The primary interface's URL")
    preferred_transport: Optional[str] = Field(None, description="The primary interface's transport; omitted: JSONRPC")
    additional_interfaces: Optional[List[V03AgentInterface]] = None
    provider: Optional[AgentProvider] = None
    version: str = "0.0.0"
    documentation_url: Optional[str] = None
    capabilities: AgentCapabilities = Field(default_factory=AgentCapabilities)
    supports_authenticated_extended_card: Optional[bool] = None
    security_schemes: Dict[str, SecurityScheme] = Field(default_factory=dict)
    security_requirements: List[SecurityRequirement] = Field(default_factory=list)
    default_input_modes: List[str] = Field(default_factory=list)
    default_output_modes: List[str] = Field(default_factory=list)
    skills: List[AgentSkill] = Field(default_factory=list)
    signatures: CardSignatures = Field(default_factory=list)
    icon_url: Optional[str] = None

    @field_validator("skills")
    @classmethod
    def _distinct_skill_ids(cls, v: List[AgentSkill]) -> List[AgentSkill]:
        return distinct_skill_ids(v)

    @model_validator(mode="after")
    def _an_interface(self) -> "V03AgentCard":
        if not self.url and not self.additional_interfaces:
            raise ValueError("an A2A v0.3 card states its interface: `url` (or `additionalInterfaces`)")
        return self


def dialect_of(card: Any) -> Optional[str]:
    """The dialect the gateway reads `card` in (`detect_dialect`); None: none."""
    if not isinstance(card, dict):
        return None
    if "supportedInterfaces" in card:
        return V1
    if "url" in card or "additionalInterfaces" in card:
        return V03
    version = card.get("protocolVersion")
    if isinstance(version, str) and version.startswith("0."):
        return V03
    return None


def _not_v02(card: Any) -> Any:
    if not isinstance(card, dict):
        raise PydanticCustomError(UNSUPPORTED, "a card is a JSON object; " + FORM)
    if isinstance(card, dict) and isinstance(card.get("capabilities"), list):
        raise PydanticCustomError(UNSUPPORTED, _V02)
    if isinstance(card, dict) and dialect_of(card) is None:
        raise PydanticCustomError(UNSUPPORTED, _UNKNOWN)
    return card


#: A stored card: v1.0 or v0.3, by the gateway's rules.
StoredCard = Annotated[
    Union[Annotated[AgentCard, Tag(V1)], Annotated[V03AgentCard, Tag(V03)]],
    Discriminator(dialect_of, custom_error_type=UNSUPPORTED, custom_error_message=_UNKNOWN),
    BeforeValidator(_not_v02),
]

CARD = TypeAdapter(StoredCard)
#: The extended card is served as stored: A2A v1.0 only.
EXTENDED_CARD = TypeAdapter(AgentCard)

#: The gateway's settings of a skill, never members of a card skill
#: (`agent_cards.skill_settings`).
GATEWAY_SKILL_MEMBERS = frozenset({
    "handler_type", "handler_ref", "timeout_secs", "rate_limit_per_hour", "data_classification",
    "risk_classes", "enabled",
})
GATEWAY_SETTING = "gateway_setting_in_card"


def _snake(name: str) -> str:
    return "".join("_" + c.lower() if c.isupper() else c for c in name)


def gateway_member(loc: Tuple[Any, ...]) -> Optional[str]:
    """`skill` or `region` when `loc` (a location in a card) is a gateway
    setting written into the card: a skill's binding, limits,
    classification or risk classes, or the card's region."""
    tail = [p for p in loc if p not in (V1, V03)]
    if len(tail) == 3 and tail[0] == "skills" and isinstance(tail[1], int) and isinstance(tail[2], str) \
            and _snake(tail[2]) in GATEWAY_SKILL_MEMBERS:
        return "skill"
    if tail == ["region"]:
        return "region"
    return None


def problems(card: Any, *, extended: bool = False) -> List[Dict[str, Any]]:
    """The problems of `card` as a stored card (`extended`: an extended
    card, v1.0 only), by the wire names only: each `{loc, type, msg}` (never a value the card holds), a gateway
    setting typed `gateway_setting_in_card`. Empty: the card is one."""
    from app.core import validation_errors

    adapter, annotation = (EXTENDED_CARD, AgentCard) if extended else (CARD, StoredCard)
    try:
        adapter.validate_python(card, by_alias=True, by_name=False)
    except ValidationError as e:
        found = validation_errors.problems(e, card, annotation)
        out = []
        for err in found:
            loc = tuple(p for p in err.get("loc", ()) if p not in (V1, V03))
            kind = err.get("type", "invalid")
            if err.get("type") == "extra_forbidden" and gateway_member(loc):
                kind = GATEWAY_SETTING
            out.append({"loc": loc, "type": kind, "msg": str(err.get("msg", "")).removeprefix("Value error, ")})
        return out
    return []


__all__ = ["CARD", "EXTENDED_CARD", "FORM", "GATEWAY_SETTING", "GATEWAY_SKILL_MEMBERS", "LEGACY_SIGNATURE_MEMBERS",
           "UNSUPPORTED", "V03", "V03AgentCard", "V03AgentInterface", "V1", "dialect_of", "gateway_member",
           "problems"]
