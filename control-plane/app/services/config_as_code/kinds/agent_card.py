# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `AgentCard` kind: an A2A agent card of the tenant's registry
(`/v1/admin/agent-cards`), applied after `Skill` and before the groups, so a
`ResourceGroup` or `AISystem` binds it by name (`agentCards`) and an
`AgentIdentity` grant names it.

    apiVersion: ai.brutor/config/v1
    kind: AgentCard
    metadata: {name: refund-agent, description: Issues refunds within policy}
    spec:
      version: 2.4.0
      card:                                   # the A2A AgentCard, exactly as A2A writes it
        name: Refund agent
        description: Issues refunds within policy
        supportedInterfaces:
          - {url: https://agents.example.com/refund, protocolBinding: JSONRPC, protocolVersion: "1.0"}
        version: 2.4.0
        capabilities: {streaming: true}
        defaultInputModes: [text/plain]
        defaultOutputModes: [text/plain]
        skills:
          - {id: refund, name: Refund, description: Refund an order, tags: [payments]}
      skillSettings:                          # the gateway's settings, keyed by skill id
        refund: {handlerType: skill, handlerRef: refunds, timeoutSecs: 30, riskClasses: [idempotent]}
      region: eu-west-1
      signing: tenant                         # unsigned | tenant | partner
      requireSignedCards: true
      servingAgentRef: {name: refund-bot}     # an AgentIdentity
      tenantLimits: {invocations: {dailyLimit: 500}}

`metadata.name` is the card's name in the registry (unique in the tenant;
the name a group binds and a grant targets), `metadata.description` its
description. `spec.card` (and `spec.extendedCard`, served by
GetExtendedAgentCard) is the card the agent publishes, exactly as the A2A
specification writes it and closed at every level (`a2a_v1.dialect`): an
A2A v1.0 AgentCard, or for `spec.card` an A2A v0.3 card, which the gateway
translates (the dialect chosen by the gateway's rules; an A2A v0.2 card is
refused, `card_dialect_unsupported`, with the form to write). Two objects
of the format are open by design and bounded: an extension's `params` and
a signature's unprotected `header`. Nothing in a card is secret; a card
carries no credential, and no setting of the gateway: a skill's handler,
timeout, rate, classification and risk classes are `spec.skillSettings`,
keyed by the id of a skill of the card, and where the agent is hosted is
`spec.region` (a gateway setting written into the card is refused,
`gateway_setting_in_card`, naming where it belongs).

The rest are the registry's settings as the admin API takes them: `version`
(written into the body too), `iconUrl`, `sourceUrl`, `enabled`,
`requireSignedCards` (omitted: the tenant's rule), `trustedFactSource`
(changing it also needs `run_policy:manage`),
`tenantLimits` and `tenantGovernance` (a group's closed A2A documents, in
camelCase), `taskPricing` (as declared: its currency and amounts, in
camelCase, card skill ids as they are),
`outcomeSigningJwks` (public keys, a JWK Set as stored), and
`servingAgentRef`, the agent identity that serves the card (written once
the apply's identities are).

`signing` is how the card is published: `unsigned`; `tenant`, signed with
the tenant's card keys (an apply signs it again whenever its body changes,
and a change of the card's body otherwise leaves it unsigned); `partner`, a
partner's signature, which only an import gives (`POST
/v1/admin/agent-cards/import`): a document states it of a card imported so,
and an apply never changes its body. The skill settings and the region are
not the card's body, so a change of them leaves a signature standing.
Revocation is an action (`POST
.../revoke`) and terminal: a revoked card is not a document. Writes go
through `app/services/agent_cards.py`, as the admin API's do; a prune deletes
the card, refused while a group the apply keeps binds it.
"""

from __future__ import annotations

import json
from typing import Annotated, Any, Dict, List, Literal, Optional, Tuple

from fastapi import HTTPException
from pydantic import AfterValidator, Field, ValidationError, WithJsonSchema

from app.api.v1.models.admin.agent_card import (
    SKILL_SETTINGS_MAX_ENTRIES,
    AgentCardCreateRequest,
    AgentCardSkillSettings,
    AgentCardUpdateRequest,
)
from app.api.v1.models.admin.residency import _REGION_RE
from app.core.admin_user.permissions import Permission
from app.database.models.agent_card import (
    TRUST_TIER_PARTNER_SIGNED,
    TRUST_TIER_REVOKED,
    TRUST_TIER_TENANT_SIGNED,
    AgentCard,
    card_as_stored,
)
from app.services import agent_cards as service
from app.services.a2a import outcome_signing_keys
from app.services.a2a_v1 import bounded, dialect
from app.api.v1.models.admin.governance_documents import A2AGovernanceDocument
from app.api.v1.models.admin.limits_documents import A2ALimitsDocument
from app.services.config_as_code.kinds import closed, doc_case, references
from app.services.config_as_code.kinds.price_tables import TASK_PRICING
from app.services.config_as_code.kinds.base import (
    Context,
    KindHandler,
    KindPermissions,
    NameRef,
    Problem,
    Reference,
    SpecModel,
    Unplannable,
    dump,
)

Signing = Literal["unsigned", "tenant", "partner"]
_TIER = {TRUST_TIER_TENANT_SIGNED: "tenant", TRUST_TIER_PARTNER_SIGNED: "partner"}

#: Where a gateway setting written into a card belongs, in a document.
_SETTING_HINTS = {
    "skill": ("a skill's handler, timeout, rate, classification and risk classes are the gateway's settings, "
              "not the card's: state them in spec.skillSettings, keyed by the skill id"),
    "region": "where the agent is hosted is the gateway's setting, not the card's: state it in spec.region",
}


#: The problems of a card named as they are; any other is `invalid_card`.
_OWN_CODES = frozenset({dialect.UNSUPPORTED, dialect.GATEWAY_SETTING, bounded.ERROR_TYPE})


def _card_block(description: str, *, extended: bool) -> Any:
    """A card body as a document states it: exactly the A2A card the
    gateway serves (`a2a_v1.dialect`; `extended`: A2A v1.0 only), each
    problem at its path in the card, published as the dialects' schema."""
    adapter = dialect.EXTENDED_CARD if extended else dialect.CARD
    published = closed.inline(adapter.json_schema(by_alias=True))
    published["description"] = description
    if extended:
        published = {"anyOf": [published, {"type": "null"}], "description": description}

    def validate(value: Any) -> Any:
        if value is None and extended:
            return None
        found = dialect.problems(value, extended=extended)
        if not found:
            return value
        details = []
        for problem in found:
            kind, message = problem["type"], problem["msg"]
            if kind == dialect.GATEWAY_SETTING:
                # The hint of the gateway setting named there (never a sent value).
                member = dialect.gateway_member(problem["loc"])
                message = _SETTING_HINTS[member]
            code = kind if kind in _OWN_CODES else "invalid_card"
            details.append(closed._error(problem["loc"], closed.CODE_PREFIX + code, message, value))
        raise ValidationError.from_exception_data("card", details)

    annotation = Optional[Any] if extended else Any
    return Annotated[annotation, AfterValidator(validate), WithJsonSchema(published)]


_SKILL_SETTINGS_DESCRIPTION = (
    "The gateway's settings of the card's skills, keyed by the id of a skill in the card's skills (never in the "
    "card the agent publishes, nor in its signature): handlerType (skill, or multi_turn_demo) with its handlerRef "
    "(a skill handler's: the tenant's Agent Skill, by name or id), timeoutSecs (1 to 3600), rateLimitPerHour "
    "(1 to 1,000,000), dataClassification (tags), riskClasses (destructive, idempotent, open_world, read_only; "
    "[] = no risk, omitted: unknown) and enabled (false: published and never called). A key that is no skill id "
    f"of the card is refused; at most {SKILL_SETTINGS_MAX_ENTRIES} entries"
)


def _skill_settings_schema() -> Dict[str, Any]:
    """The map's schema: entries in camelCase, a handler set with its
    reference."""
    from pydantic import TypeAdapter

    schema = closed.inline(TypeAdapter(_SkillSettingsMap).json_schema(), doc_case.camel)
    schema["additionalProperties"]["dependentRequired"] = {"handlerType": ["handlerRef"],
                                                           "handlerRef": ["handlerType"]}
    return schema


_SkillSettingsMap = Annotated[Dict[str, AgentCardSkillSettings], Field(max_length=SKILL_SETTINGS_MAX_ENTRIES)]
SkillSettingsDoc = closed.block(_SkillSettingsMap, _SKILL_SETTINGS_DESCRIPTION, camel=True, top_verbatim=True,
                                schema=_skill_settings_schema(), code="skill_settings_invalid")


#: The card's limits and A2A policy for the whole tenant: a group's closed
#: A2A documents, in camelCase.
A2ATenantLimitsDoc = closed.block(
    A2ALimitsDocument, "The card's limits for the whole tenant (camelCase): invocations (dailyLimit, monthlyLimit, "
    "the warning percentages, hardStop), frequency (maxCallsPerMinute, maxCallsPerHour, maxCallsPerDay, burstLimit, "
    "cooldownSeconds) and chain (maxDelegationDepth)", camel=True)
A2ATenantGovernanceDoc = closed.block(
    A2AGovernanceDocument, "The card's A2A policy for the whole tenant (camelCase): capability (defaultAccess, "
    "approvalTimeoutSeconds), data (denyClassifications) and remote (allowedGlobs)", camel=True)


class AgentCardSpec(SpecModel):
    """An A2A agent card and its registry settings."""

    card: _card_block(
        "The card the agent publishes, exactly as A2A writes it: an A2A v1.0 AgentCard, or an A2A v0.3 card (the "
        "gateway serves it translated to v1.0); closed at every level, an extension's params and a signature's "
        "header open by design and bounded. No setting of the gateway (spec.skillSettings, spec.region)",
        extended=False) = Field(...)
    extended_card: _card_block(
        "The A2A v1.0 AgentCard GetExtendedAgentCard serves to authenticated callers, as stored; omitted: none",
        extended=True) = Field(None)
    version: str = Field("1.0.0", min_length=1, max_length=64,
                         description="The card's version (written into the body's `version` too)")
    icon_url: Optional[str] = Field(None, max_length=2048,
                                    description="The avatar shown in the console; omitted: the body's iconUrl")
    source_url: Optional[str] = Field(None, max_length=1024, description="Where the card was fetched from")
    enabled: bool = Field(True, description="Whether the gateway and the policy engine consider the card")
    signing: Signing = Field("unsigned", description="How the card is published: unsigned, tenant (signed with the "
                                                     "tenant's card keys) or partner (an imported partner signature)")
    require_signed_cards: Optional[bool] = Field(
        None, description="The card's own rule for an unsigned card; omitted: the tenant's")
    trusted_fact_source: bool = Field(False, description="Run policies may rely on the agent's task results as facts")
    tenant_limits: A2ATenantLimitsDoc = Field(None)
    tenant_governance: A2ATenantGovernanceDoc = Field(None)
    task_pricing: TASK_PRICING.annotation = Field(None)
    outcome_signing_jwks: outcome_signing_keys.file_annotation(closed.CODE_PREFIX) = Field(None)
    skill_settings: SkillSettingsDoc = Field(None)
    region: Optional[str] = Field(
        None, max_length=32, pattern=_REGION_RE.pattern,
        description="Where the agent is hosted (us-east-1, eu-west-1, ..., or global for no commitment): read by "
                    "the data-residency check of an outbound call to the agent; omitted: unspecified. Lowercase "
                    "letters, digits, - and _. Never in the card the agent publishes")
    serving_agent_ref: Optional[NameRef] = Field(
        None, description="The AgentIdentity that serves the card's agent; omitted: none")


def _own_icon(icon: Optional[str], body: Dict[str, Any]) -> Optional[str]:
    """The card's icon when it is its own (not the body's iconUrl)."""
    return None if not icon or icon == service.icon_of(body) else icon


def _canon(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def _settings_stored(spec: "AgentCardSpec") -> Optional[Dict[str, Dict[str, Any]]]:
    """The document's skill settings in their stored form (the admin API's):
    each entry in the product's names, without its unset members, its risk
    classes distinct and sorted."""
    from app.services.a2a import skill_settings

    if spec.skill_settings is None:
        return None
    return skill_settings.stored({skill_id: AgentCardSkillSettings.model_validate(doc_case.to_product(entry))
                                  for skill_id, entry in spec.skill_settings.items()})


def _settings_file(stored: Optional[Dict[str, Dict[str, Any]]]) -> Optional[Dict[str, Dict[str, Any]]]:
    """Stored skill settings as a document states them: the skill ids as
    they are, each entry in camelCase."""
    return {skill_id: doc_case.to_file(entry) for skill_id, entry in stored.items()} if stored else None


class AgentCardKind(KindHandler):
    kind = "AgentCard"
    description = "An A2A agent card of the tenant's registry, with its trust settings (/v1/admin/agent-cards)"
    spec_model = AgentCardSpec
    #: The serving identity applies after the card: written by `after_writes`.
    deferred_references_to = ("AgentIdentity",)
    permissions = KindPermissions(
        read=Permission.A2A_CARD_READ.value,
        create=Permission.A2A_CARD_CREATE.value,
        update=Permission.A2A_CARD_UPDATE.value,
        delete=Permission.A2A_CARD_DELETE.value,
    )
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "AgentCard",
        "metadata": {"name": "refund-agent", "description": "Issues refunds within policy"},
        "spec": {
            "version": "2.4.0",
            "card": {
                "name": "Refund agent",
                "description": "Issues refunds within policy",
                "supportedInterfaces": [{"url": "https://agents.example.com/refund", "protocolBinding": "JSONRPC",
                                         "protocolVersion": "1.0"}],
                "version": "2.4.0",
                "capabilities": {"streaming": True},
                "defaultInputModes": ["text/plain"],
                "defaultOutputModes": ["text/plain"],
                "skills": [{"id": "refund", "name": "Refund", "description": "Refund an order",
                            "tags": ["payments"]}],
            },
            "skillSettings": {"refund": {"timeoutSecs": 30, "rateLimitPerHour": 600, "riskClasses": ["idempotent"]}},
            "region": "eu-west-1",
            "requireSignedCards": False,
            "tenantLimits": {"invocations": {"dailyLimit": 500}},
        },
    },)

    # -- documents ---------------------------------------------------------

    def references(self, spec: AgentCardSpec) -> List[Reference]:
        if spec.serving_agent_ref is None:
            return []
        return [Reference("AgentIdentity", spec.serving_agent_ref.name, "spec.servingAgentRef")]

    def _card_body(self, spec: AgentCardSpec) -> Dict[str, Any]:
        """The body as stored: the document's, with `version` applied and no
        `signatures` member when it has none (`card_as_stored`)."""
        return card_as_stored(service.apply_version_to_card_json(spec.card, spec.version) or spec.card)

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: AgentCardSpec) -> Dict[str, Any]:
        from app.services import currency_rates
        from app.services.a2a import card_signing
        from app.services.pricing import task_pricing as pricing

        document = f"{self.kind}/{name}"
        problems: List[Problem] = []

        def check(path: str, fn: Any) -> Any:
            try:
                return fn()
            except card_signing.InvalidCardError as e:
                problems.append(Problem(document, path, str(e), getattr(e, "code", "invalid_card")))
            except HTTPException as e:
                detail = e.detail if isinstance(e.detail, dict) else {"message": e.detail}
                if detail.get("code") == pricing.REFUSAL_CODE:
                    problems.append(TASK_PRICING.problem(document, path, detail))
                    return None
                problems.append(Problem(document, path, str(detail.get("message") or detail),
                                        str(detail.get("code") or "invalid")))
            except ValueError as e:
                problems.append(Problem(document, path, str(e)))
            return None

        try:
            service.require_a2a(ctx.db, ctx.tenant_id)
        except HTTPException as e:
            raise Unplannable([Problem(document, "kind", str(e.detail), "feature_not_enabled")])
        live = self.find_by_name(ctx, name, False)
        if live is not None and live.trust_tier == TRUST_TIER_REVOKED:
            raise Unplannable([Problem(document, "metadata.name", f"the agent card {name!r} is revoked: revocation "
                                       "is terminal, give the new card another name", "card_revoked")])
        body = self._card_body(spec)
        check("spec.card", lambda: card_signing.validate_card_json(body))
        if spec.extended_card is not None:
            check("spec.extendedCard", lambda: card_signing.validate_extended_card_json(spec.extended_card))
        limits = doc_case.to_product(spec.tenant_limits, document=document, path="spec.tenantLimits",
                                     problems=problems) if spec.tenant_limits is not None else None
        if limits is not None:
            check("spec.tenantLimits", lambda: service.check_tenant_limits(limits))
        governance = doc_case.to_product(spec.tenant_governance, document=document, path="spec.tenantGovernance",
                                         problems=problems) if spec.tenant_governance is not None else None
        if governance is not None:
            check("spec.tenantGovernance", lambda: service.check_tenant_governance(governance))
        priced = None
        if spec.task_pricing is not None:
            from app.api.v1.models.admin.agent_card import _normalised_task_pricing

            stored = check("spec.taskPricing", lambda: currency_rates.normalise_table(
                ctx.db, ctx.tenant_id, currency_rates.KIND_AGENT_CARD, _normalised_task_pricing(
                TASK_PRICING.to_product(spec.task_pricing))))
            priced = TASK_PRICING.to_file(pricing.declared_view(stored)) if stored is not None else None
        jwks = None
        if spec.outcome_signing_jwks is not None:
            jwks = check("spec.outcomeSigningJwks",
                         lambda: outcome_signing_keys.normalised_or_refused(spec.outcome_signing_jwks))
        settings = None
        if spec.skill_settings is not None and not any(p.path.startswith("spec.card") for p in problems):
            from app.services.a2a import skill_settings as settings_service

            known = set(service.skill_ids(body))
            for skill_id in spec.skill_settings:
                if skill_id not in known:
                    problems.append(Problem(document, f"spec.skillSettings.{skill_id}", "no skill of the card has "
                                            "this id: settings are keyed by the id of a skill in spec.card.skills",
                                            settings_service.UNKNOWN_SKILL))
            settings = _settings_stored(spec)
            check("spec.skillSettings", lambda: settings_service._handlers_exist(ctx.db, ctx.tenant_id, settings))
        if spec.signing == "partner" and (live is None or live.trust_tier != TRUST_TIER_PARTNER_SIGNED
                                          or _canon(live.card_json) != _canon(body)):
            problems.append(Problem(document, "spec.signing", "a partner's signature comes only with an import "
                                    "(POST /v1/admin/agent-cards/import): `partner` states a card imported so, "
                                    "its body unchanged", "partner_signature_unavailable"))
        if problems:
            raise Unplannable(problems)
        out = dump(spec)
        out.update({
            "card": body,
            "extendedCard": card_as_stored(spec.extended_card),
            "tenantLimits": doc_case.to_file(limits) if limits is not None else None,
            "tenantGovernance": doc_case.to_file(governance) if governance is not None else None,
            "taskPricing": priced,
            "outcomeSigningJwks": jwks,
            "skillSettings": _settings_file(settings),
            "iconUrl": _own_icon(spec.icon_url, body),
        })
        return out

    # -- live state --------------------------------------------------------

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[AgentCard]:
        return service.find_by_name(ctx.db, ctx.tenant_id, name, lock)

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[AgentCard]:
        return service.find(ctx.db, ctx.tenant_id, resource_id, lock)

    def list_live(self, ctx: Context) -> List[AgentCard]:
        return (ctx.db.query(AgentCard).filter(AgentCard.tenant_id == ctx.tenant_id)
                .order_by(AgentCard.name).all())

    def live_document(self, ctx: Context, row: AgentCard) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        from app.services.pricing import task_pricing as pricing

        warnings: List[str] = []
        serving = None
        if row.serving_agent_id:
            serving_name = references.name_of(ctx, "AgentIdentity", row.serving_agent_id)
            if serving_name is None:
                warnings.append(f"AgentCard/{row.name}: its serving agent {row.serving_agent_id} is not a live "
                                "identity")
            else:
                serving = {"name": serving_name}
        if row.trust_tier == TRUST_TIER_REVOKED:
            warnings.append(f"AgentCard/{row.name}: revoked (terminal): not a document an apply can state")
        signing = _TIER.get(row.trust_tier, "unsigned")
        if signing == "tenant":
            from app.services.a2a.card_signing import verify_card_signature

            if not verify_card_signature(ctx.db, row):
                # Published with a signature that no longer verifies: an
                # apply that states `tenant` signs it again.
                signing = "unsigned"
                warnings.append(f"AgentCard/{row.name}: its tenant signature does not verify with the tenant's "
                                "keys")
        spec = {
            "card": row.card_json,
            "extendedCard": row.extended_card_json,
            "version": row.version,
            "iconUrl": _own_icon(row.icon_url, row.card_json or {}),
            "sourceUrl": row.source_url,
            "enabled": bool(row.enabled),
            "signing": signing,
            "requireSignedCards": row.require_signed_cards,
            "trustedFactSource": bool(row.trusted_fact_source),
            "tenantLimits": doc_case.to_file(row.tenant_limits) if row.tenant_limits else None,
            "tenantGovernance": doc_case.to_file(row.tenant_governance) if row.tenant_governance else None,
            "taskPricing": TASK_PRICING.to_file(pricing.declared_view(row.task_pricing)) if row.task_pricing else None,
            "outcomeSigningJwks": row.outcome_signing_jwks,
            "skillSettings": _settings_file(row.skill_settings),
            "region": row.region,
            "servingAgentRef": serving,
        }
        return row.name, row.description, spec, warnings

    def dependents(self, ctx: Context, row: AgentCard) -> List[Tuple[str, str]]:
        from app.database.models.resource_group import GroupType

        return [("AISystem" if g.group_type == GroupType.AI_SYSTEM else "ResourceGroup", g.name)
                for g in service.bound_groups(ctx.db, ctx.tenant_id, row) if not g.is_system]

    def delete_effects(self, ctx: Context, row: AgentCard) -> List[str]:
        return [f"its {len(row.capabilities)} capability row(s) are removed"] if row.capabilities else []

    # -- permissions -------------------------------------------------------

    def extra_permissions(self, ctx: Context, name: str, desired: Optional[Dict[str, Any]],
                          live: Optional[Dict[str, Any]]) -> List[str]:
        desired = desired or {}
        live = live or {}
        out = []
        # Signing the card (again, after a body change), or removing its
        # signature, is the sign permission's decision.
        if desired and ((desired.get("signing") == "tenant" and (
                live.get("signing") != "tenant" or _canon(live.get("card")) != _canon(desired.get("card"))))
                or (live.get("signing") == "tenant" and desired.get("signing") == "unsigned")):
            out.append(Permission.A2A_CARD_SIGN.value)
        if desired and bool(desired.get("trustedFactSource")) != bool(live.get("trustedFactSource")):
            out.append(Permission.RUN_POLICY_MANAGE.value)
        return out

    # -- writes ------------------------------------------------------------

    def _governance(self, spec: AgentCardSpec) -> Tuple[Any, Any]:
        limits = doc_case.to_product(spec.tenant_limits) if spec.tenant_limits is not None else None
        governance = doc_case.to_product(spec.tenant_governance) if spec.tenant_governance is not None else None
        return limits, governance

    def create(self, ctx: Context, name: str, description: Optional[str], spec: AgentCardSpec) -> AgentCard:
        body = AgentCardCreateRequest.model_validate({
            "name": name, "version": spec.version, "description": description, "source_url": spec.source_url,
            "icon_url": spec.icon_url, "card_json": self._card_body(spec), "extended_card_json": spec.extended_card,
            "enabled": spec.enabled, "trusted_fact_source": spec.trusted_fact_source,
            "require_signed_cards": spec.require_signed_cards, "task_pricing": TASK_PRICING.to_product(spec.task_pricing),
            "outcome_signing_jwks": spec.outcome_signing_jwks,
            "skill_settings": _settings_stored(spec), "region": spec.region,
        })
        card = service.create(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, body)
        limits, governance = self._governance(spec)
        if limits is not None or governance is not None:
            service.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, card,
                           AgentCardUpdateRequest.model_validate({
                               "tenant_limits": limits, "tenant_governance": governance}))
        self._sign(ctx, card, spec)
        return card

    def update(self, ctx: Context, row: AgentCard, name: str, description: Optional[str],
               spec: AgentCardSpec) -> AgentCard:
        limits, governance = self._governance(spec)
        fields: Dict[str, Any] = {
            "name": name, "version": spec.version, "description": description,
            "icon_url": spec.icon_url or service.icon_of(self._card_body(spec)) or "",
            "card_json": self._card_body(spec),
            "extended_card_json": spec.extended_card, "enabled": spec.enabled,
            "trusted_fact_source": spec.trusted_fact_source,
            "tenant_limits": limits, "tenant_governance": governance,
            "task_pricing": TASK_PRICING.to_product(spec.task_pricing), "outcome_signing_jwks": spec.outcome_signing_jwks,
            "skill_settings": _settings_stored(spec), "region": spec.region,
        }
        if spec.require_signed_cards is None:
            fields["clear_require_signed_cards"] = True
        else:
            fields["require_signed_cards"] = spec.require_signed_cards
        clear = {f for f, v in (("description", description), ("extended_card_json", spec.extended_card),
                                ("tenant_limits", limits), ("tenant_governance", governance),
                                ("source_url", spec.source_url)) if v is None}
        if spec.source_url is not None and spec.source_url != row.source_url:
            row.source_url = spec.source_url
        card = service.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row,
                              AgentCardUpdateRequest.model_validate(fields), clear=clear)
        self._sign(ctx, card, spec)
        return card

    def _sign(self, ctx: Context, card: AgentCard, spec: AgentCardSpec) -> None:
        """Publish the card as `signing` states: signed again when its body
        changed (an update unsigns it), unsigned when the document says so."""
        if spec.signing == "tenant" and card.trust_tier != TRUST_TIER_TENANT_SIGNED:
            service.sign(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, card, ctx.audit)
        elif spec.signing == "tenant":
            from app.services.a2a.card_signing import verify_card_signature

            if not verify_card_signature(ctx.db, card):
                service.sign(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, card, ctx.audit)
        elif spec.signing == "unsigned" and card.trust_tier == TRUST_TIER_TENANT_SIGNED:
            service.unsign(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, card, ctx.audit)

    def after_writes(self, ctx: Context, written: List[Tuple[str, Any, Any]]) -> None:
        """The serving identities, once the apply's identities are written."""
        for name, spec, row in written:
            want = (references.resolve_id(ctx, "AgentIdentity", spec.serving_agent_ref.name, "spec.servingAgentRef")
                    if spec.serving_agent_ref is not None else None)
            if row.serving_agent_id != want:
                service.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row,
                               AgentCardUpdateRequest.model_validate({"serving_agent_id": want}))

    def delete(self, ctx: Context, row: AgentCard) -> None:
        service.delete(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, ctx.audit,
                       detach_groups=False)

    def followups(self, resource: Any) -> List[str]:
        return ["proxy_cache_invalidation"]


__all__ = ["AgentCardKind", "AgentCardSpec"]
