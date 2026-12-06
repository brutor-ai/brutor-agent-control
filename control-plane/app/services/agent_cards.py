# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The writes of an A2A agent card (`agent_cards`) and of its resource-group
bindings (`resource_group_agent_cards`): create, update, sign, unsign,
delete, and the binding sets of a card and of a group.

One write path for every way a change arrives: the admin API
(`/v1/admin/agent-cards`, `PUT /v1/admin/resource-groups/{id}/agent-cards`)
and configuration as code (the `AgentCard` kind, the `agentCards` binding
list of a `ResourceGroup` or `AISystem`, `/v1/admin/config/apply`) both call
these, so the save-time checks (the card body, its handlers, the extended
card, the serving agent, the tenant's quota, the trusted-fact-source
permission, the limits and policy documents the gateway reads), the audit
records and the proxy-cache invalidation are the same. A function flushes
and audits; the caller owns the transaction (the invalidations and the
audit entries wait for its commit and are dropped on a rollback).
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Set

from fastapi import HTTPException
from sqlalchemy.orm import Session
from ulid import ULID

from app.core.admin_user.permissions import Permission
from app.core.refusal import Refusal
from app.core.sync_bridge import block_on
from app.database.models.agent_card import (
    TRUST_TIER_REVOKED,
    TRUST_TIER_TENANT_SIGNED,
    TRUST_TIER_UNSIGNED,
    AgentCard,
    card_as_stored,
)
from app.database.models.tenant import Tenant
from app.services import admin_audit, currency_rates, fact_source_trust
from app.services.a2a import card_keys, card_signing
from app.services.a2a.card_signing import (
    A2ASigningError,
    InvalidCardError,
    card_skills,
    sync_capabilities,
    validate_card_json,
    validate_extended_card_json,
)
from app.services.a2a import skill_settings as skill_settings_service
from app.services.cache_invalidation import invalidate_proxy_cache

#: The tenant feature the card surface needs.
A2A_FEATURE_FLAG = "a2a"
#: The cache-invalidation type of a card change.
AGENT_CARD_INVALIDATION = "agent_card"


def invalid_card(e: InvalidCardError, prefix: str = "") -> HTTPException:
    """The refusal of a card body the gateway cannot publish: a 400 that
    says where, never what the card holds."""
    return HTTPException(400, prefix + str(e))


def skill_ids(card_json: Dict[str, Any]) -> List[str]:
    """The ids of the card's skills, the keys of its `skill_settings`."""
    return [s["id"] for s in card_skills(card_json) if isinstance(s.get("id"), str)]


def require_a2a(db: Session, tenant_id: str) -> Tenant:
    """The tenant; 404 when it is missing or has the A2A feature off (the
    surface is invisible to a tenant that has not opted in)."""
    tenant = db.query(Tenant).filter(Tenant.id == tenant_id).first()
    if tenant is None:
        raise HTTPException(404, f"Tenant {tenant_id!r} not found")
    if not tenant.has_feature(A2A_FEATURE_FLAG):
        raise HTTPException(404, "A2A feature is not enabled for this tenant")
    return tenant


def find(db: Session, tenant_id: str, card_id: str, lock: bool = False) -> Optional[AgentCard]:
    q = db.query(AgentCard).filter(AgentCard.tenant_id == tenant_id, AgentCard.id == card_id)
    return (q.with_for_update() if lock else q).first()


def find_by_name(db: Session, tenant_id: str, name: str, lock: bool = False) -> Optional[AgentCard]:
    q = db.query(AgentCard).filter(AgentCard.tenant_id == tenant_id, AgentCard.name == name)
    return (q.with_for_update() if lock else q).first()


def check_serving_agent(db: Session, tenant_id: str, agent_id: Optional[str]) -> Optional[str]:
    """The agent identity a card names as its serving agent, refused 422
    `serving_agent_invalid` (with the `reason`) unless it is an identity of
    this tenant that is neither deleted nor revoked."""
    from app.database.models.agent_identity import AGENT_STATUS_DELETED, AgentIdentity

    if agent_id is None:
        return None
    agent = (
        db.query(AgentIdentity)
        .filter(AgentIdentity.id == agent_id, AgentIdentity.tenant_id == tenant_id)
        .first()
    )
    if agent is None:
        reason, message = "not_found", f"No agent identity {agent_id!r} in this tenant"
    elif agent.status == AGENT_STATUS_DELETED or agent.deleted_at is not None:
        reason, message = "deleted", f"The agent identity {agent_id!r} is deleted"
    elif agent.revoked_at is not None:
        reason, message = "revoked", f"The agent identity {agent_id!r} is revoked"
    else:
        return agent_id
    raise Refusal(422, "serving_agent_invalid", f"{message}: a card's serving agent must be a live identity",
                  reason=reason, serving_agent_id=agent_id)


def check_tenant_limits(value: Any) -> None:
    """422 for a card limits document the gateway cannot read."""
    from app.database.models.resource_group import validate_a2a_limits

    ok, problem = validate_a2a_limits(value)[:2]
    if not ok:
        raise HTTPException(422, f"tenant_limits: {problem}")


def check_tenant_governance(value: Any) -> None:
    """422 for a card policy document the gateway cannot read."""
    from app.database.models.resource_group import validate_a2a_governance

    ok, problem = validate_a2a_governance(value)[:2]
    if not ok:
        raise HTTPException(422, f"tenant_governance: {problem}")


def apply_version_to_card_json(card_json: Optional[Dict[str, Any]], version: Optional[str]
                               ) -> Optional[Dict[str, Any]]:
    """`card_json` with `version` applied, or None if nothing changed.

    `card_json` is the source of truth and the denormalised columns are
    derived from it, so a version set through the Audit Info tab has to land
    in the document too: the card is what clients trust. None (rather than
    the unchanged document) tells "no edit" from "edited", which decides
    whether an existing signature is invalidated."""
    if version is None or not isinstance(card_json, dict):
        return None
    if card_json.get("version") == version:
        return None
    return {**card_json, "version": version}


def icon_of(card_json: Dict[str, Any]) -> Optional[str]:
    raw = card_json.get("iconUrl") or card_json.get("icon_url")
    return raw.strip()[:2048] if isinstance(raw, str) and raw.strip() else None


def _actor(admin: Any) -> Optional[str]:
    return getattr(admin, "username", None) or getattr(admin, "id", None)


# ── The card ────────────────────────────────────────────────────────────────


def create(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, body: Any) -> AgentCard:
    """Create a card from an `AgentCardCreateRequest`. 409 when the tenant
    has a card of that name."""
    from app.constants.tenant import TenantResourceTypes
    from app.services.tenant.tenant_service import TenantService

    require_a2a(db, tenant_id)
    TenantService.check_quota(db, tenant_id, TenantResourceTypes.AGENT_CARDS)
    if body.trusted_fact_source:
        fact_source_trust.require_trust_permission(admin, Permission.A2A_CARD_UPDATE)
    try:
        validate_card_json(body.card_json)
    except InvalidCardError as e:
        raise invalid_card(e)
    # The extended card (if supplied) is served as stored, through the
    # proxy's typed model: it is itself exactly an A2A v1.0 AgentCard.
    if body.extended_card_json is not None:
        try:
            validate_extended_card_json(body.extended_card_json)
        except InvalidCardError as e:
            raise invalid_card(e, "extended_card_json: ")
    # The gateway's settings of the card's skills, keyed by skill id.
    new_settings = skill_settings_service.checked(db, tenant_id, skill_ids(body.card_json), body.skill_settings)
    if find_by_name(db, tenant_id, body.name) is not None:
        raise HTTPException(409, f"An agent card named {body.name!r} already exists in this tenant")

    # The explicit icon is the override; else the body's.
    icon = body.icon_url or icon_of(body.card_json)
    card = AgentCard(
        id=f"agentcard-{ULID()}",
        tenant_id=tenant_id,
        name=body.name,
        version=body.version,
        description=body.description,
        source_url=body.source_url,
        icon_url=icon,
        card_json=body.card_json,
        extended_card_json=body.extended_card_json,
        skill_settings=new_settings,
        region=body.region,
        trust_tier=TRUST_TIER_UNSIGNED,
        enabled=body.enabled,
        trusted_fact_source=bool(body.trusted_fact_source),
        # The operator's price per task (normalised by the request model);
        # never part of the card the agent publishes or signs.
        task_pricing=currency_rates.normalise_table(db, tenant_id, currency_rates.KIND_AGENT_CARD,
                                                    body.task_pricing),
        # The keys the agent signs its outcome basis with; never part of
        # the card it publishes.
        outcome_signing_jwks=body.outcome_signing_jwks,
        serving_agent_id=check_serving_agent(db, tenant_id, body.serving_agent_id),
        require_signed_cards=body.require_signed_cards,
        created_by=_actor(admin),
    )
    db.add(card)
    db.flush()
    sync_capabilities(db, card)
    if card.trusted_fact_source:
        fact_source_trust.record_change(request, db, admin, admin_type, source_kind=fact_source_trust.SOURCE_A2A,
                                        source_id=card.id, before=False, after=True, tenant_id=tenant_id)
        block_on(fact_source_trust.publish(request, tenant_id))
    admin_audit.record(
        request, db, admin, admin_type, action="a2a.card.create", resource_type="agent_card",
        resource_id=card.id, tenant_id=tenant_id, after=card,
        details={"name": card.name, "trust_tier": card.trust_tier, "task_pricing": card.task_pricing,
                 "outcome_signing_jwks": card.outcome_signing_jwks, "serving_agent_id": card.serving_agent_id,
                 "skill_settings": card.skill_settings, "region": card.region},
    )
    # A replica that looked the card up before it existed reads it again.
    block_on(invalidate_proxy_cache(request, AGENT_CARD_INVALIDATION, tenant_id, card.id, "create"))
    return card


#: The fields `update` can clear (`clear=`): the admin API's PATCH reads a
#: null of these as "unchanged", a configuration document states them whole.
CLEARABLE = frozenset({"description", "extended_card_json", "tenant_limits", "tenant_governance",
                       "source_url"})


def update(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, card: AgentCard, body: Any,
           *, clear: Iterable[str] = ()) -> AgentCard:
    """Apply an `AgentCardUpdateRequest` to `card` (each field only when
    set), and clear the `CLEARABLE` fields named in `clear`. 409 for a
    revoked card. A change of the body removes the signature."""
    require_a2a(db, tenant_id)
    clear = set(clear)
    unknown = clear - CLEARABLE
    if unknown:
        raise ValueError(f"agent cards: not clearable: {sorted(unknown)}")
    if card.trust_tier == TRUST_TIER_REVOKED:
        raise HTTPException(409, "Cannot update a revoked card — create a new one")

    before_state = admin_audit.snapshot(card)
    changed_body = False
    changes: Dict[str, Any] = {}
    fields = body.model_fields_set
    # The price per task: explicit null removes it. The operator's term,
    # not the card's body: it never touches the signature.
    if "task_pricing" in fields:
        new_pricing = currency_rates.normalise_table(db, tenant_id, currency_rates.KIND_AGENT_CARD,
                                                     body.task_pricing)
        if new_pricing != card.task_pricing:
            changes["task_pricing"] = {"old": card.task_pricing, "new": new_pricing}
            card.task_pricing = new_pricing
    # The outcome-signing keys: explicit null removes them (public keys).
    if "outcome_signing_jwks" in fields and body.outcome_signing_jwks != card.outcome_signing_jwks:
        changes["outcome_signing_jwks"] = {"old": card.outcome_signing_jwks, "new": body.outcome_signing_jwks}
        card.outcome_signing_jwks = body.outcome_signing_jwks
    if body.name is not None and body.name != card.name:
        if find_by_name(db, tenant_id, body.name) is not None:
            raise HTTPException(409, f"An agent card named {body.name!r} already exists in this tenant")
        # A rule naming the card by its name would match nothing.
        from app.services import named_rules

        named_rules.refuse_if_named(f"agent card {card.name!r}", "rename",
                                    named_rules.agent_card(db, tenant_id, card.id, card.name, by_id=False))
        card.name = body.name
    if body.version is not None:
        card.version = body.version
    if body.description is not None:
        card.description = body.description
    elif "description" in clear:
        card.description = None
    if "source_url" in clear:
        card.source_url = None
    if body.icon_url is not None:
        card.icon_url = body.icon_url.strip()[:2048] or None
    if body.enabled is not None:
        card.enabled = body.enabled
    trust_change = None
    if body.trusted_fact_source is not None and bool(body.trusted_fact_source) != bool(card.trusted_fact_source):
        fact_source_trust.require_trust_permission(admin, Permission.A2A_CARD_UPDATE)
        trust_change = (bool(card.trusted_fact_source), bool(body.trusted_fact_source))
        card.trusted_fact_source = trust_change[1]
        fact_source_trust.record_change(request, db, admin, admin_type, source_kind=fact_source_trust.SOURCE_A2A,
                                        source_id=card.id, before=trust_change[0], after=trust_change[1],
                                        tenant_id=tenant_id)
    serving_before = card.serving_agent_id
    if "serving_agent_id" in fields:
        card.serving_agent_id = check_serving_agent(db, tenant_id, body.serving_agent_id)
    if body.clear_require_signed_cards:
        card.require_signed_cards = None
    elif body.require_signed_cards is not None:
        card.require_signed_cards = body.require_signed_cards
    # The gateway refuses every call of a card whose policy document it
    # cannot read: such a document is not saved.
    if body.tenant_limits is not None:
        check_tenant_limits(body.tenant_limits)
        card.tenant_limits = body.tenant_limits
    elif "tenant_limits" in clear:
        card.tenant_limits = None
    if body.tenant_governance is not None:
        check_tenant_governance(body.tenant_governance)
        card.tenant_governance = body.tenant_governance
    elif "tenant_governance" in clear:
        card.tenant_governance = None
    if body.extended_card_json is not None:
        try:
            validate_extended_card_json(body.extended_card_json)
        except InvalidCardError as e:
            raise invalid_card(e, "extended_card_json: ")
        card.extended_card_json = body.extended_card_json
    elif "extended_card_json" in clear:
        card.extended_card_json = None
    if body.card_json is not None:
        try:
            validate_card_json(body.card_json)
        except InvalidCardError as e:
            raise invalid_card(e)
        # A save that sends the body unchanged (the console sends it on
        # every save) is no edit of it: a signature stands.
        changed_body = card_as_stored(body.card_json) != card.card_json
        card.card_json = body.card_json
        # Re-derive the icon from the new body unless the same update also
        # pinned an explicit override.
        if body.icon_url is None:
            card.icon_url = icon_of(body.card_json)

    # The card's region: the gateway's setting, not the card's body, so a
    # signature stands.
    if "region" in fields and body.region != card.region:
        changes["region"] = {"old": card.region, "new": body.region}
        card.region = body.region

    # An explicit `version` lands in the body too (after a body replaced in
    # the same update: the operator typed the version).
    synced = apply_version_to_card_json(card.card_json, body.version)
    if synced is not None:
        card.card_json = synced
        changed_body = True

    # Any body change removes the signature: the signed document no longer
    # is the card. `signed_by` / `signed_at` stay for audit.
    if changed_body:
        card_signing.unsign(card)

    # The gateway's settings of the card's skills: not the card's body, so a
    # signature stands. Replaced whole when sent (null removes them), judged
    # against the body as it is now; the settings of a skill the body no
    # longer has go with the skill.
    ids = skill_ids(card.card_json)
    if "skill_settings" in fields:
        new_settings = skill_settings_service.checked(db, tenant_id, ids, body.skill_settings)
    else:
        new_settings = skill_settings_service.kept_for(card.skill_settings, ids)
    changed_settings = new_settings != card.skill_settings
    if changed_settings:
        changes["skill_settings"] = {"old": card.skill_settings, "new": new_settings}
        card.skill_settings = new_settings
    if changed_body or changed_settings:
        sync_capabilities(db, card)
    db.flush()

    admin_audit.record(
        request, db, admin, admin_type, action="a2a.card.update", resource_type="agent_card",
        resource_id=card.id, tenant_id=tenant_id, before=before_state, after=card,
        details={
            "body_changed": changed_body,
            "trust_tier_after": card.trust_tier,
            **({"changes": changes} if changes else {}),
            **({"serving_agent_id": {"before": serving_before, "after": card.serving_agent_id}}
               if card.serving_agent_id != serving_before else {}),
        },
    )
    # Limits and trust changes take effect now, not at the cache's TTL.
    block_on(invalidate_proxy_cache(request, AGENT_CARD_INVALIDATION, tenant_id, card.id, "update"))
    if trust_change is not None:
        block_on(fact_source_trust.publish(request, tenant_id))
    return card


def sign(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, card: AgentCard,
         audit: Any) -> AgentCard:
    """Sign the card with the tenant's card keys (making the tenant's first
    key when it has none). 503 when signing is unavailable, 409 for a
    revoked card."""
    require_a2a(db, tenant_id)
    signer = _actor(admin) or "unknown"
    card_keys.ensure_key(db, tenant_id, actor="first key use")
    try:
        card_signing.sign_card(db, card, signed_by=signer)
    except InvalidCardError as e:
        raise invalid_card(e)
    except card_keys.SigningUnavailable as e:
        raise HTTPException(503, str(e))
    except A2ASigningError as e:
        raise HTTPException(409, str(e))
    db.flush()
    audit.log(action="a2a.card.sign", db=db, admin=admin, resource_type="agent_card", resource_id=card.id,
              tenant_id=tenant_id, details={"signed_by": signer, "trust_tier": card.trust_tier,
                                            "kid": card.signature_kid})
    block_on(invalidate_proxy_cache(request, AGENT_CARD_INVALIDATION, tenant_id, card.id, "update"))
    return card


def unsign(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, card: AgentCard,
           audit: Any) -> AgentCard:
    """Publish a tenant-signed card unsigned (its signature removed;
    `signed_by` / `signed_at` stay for audit)."""
    require_a2a(db, tenant_id)
    if card.trust_tier != TRUST_TIER_TENANT_SIGNED:
        raise HTTPException(409, f"Agent card {card.name!r} is not signed by the tenant")
    card_signing.unsign(card)
    db.flush()
    audit.log(action="a2a.card.unsign", db=db, admin=admin, resource_type="agent_card", resource_id=card.id,
              tenant_id=tenant_id, details={"trust_tier": card.trust_tier})
    block_on(invalidate_proxy_cache(request, AGENT_CARD_INVALIDATION, tenant_id, card.id, "update"))
    return card


def bound_groups(db: Session, tenant_id: str, card: AgentCard) -> List[Any]:
    """The groups of the tenant that bind the card, by name."""
    from app.database.models.resource_group import ResourceGroup, resource_group_agent_cards as t

    return (db.query(ResourceGroup).join(t, t.c.resource_group_id == ResourceGroup.id)
            .filter(t.c.agent_card_id == card.id, ResourceGroup.tenant_id == tenant_id)
            .order_by(ResourceGroup.name).all())


def delete(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, card: AgentCard, audit: Any,
           *, detach_groups: bool = True) -> None:
    """Delete the card (its capabilities and bindings cascade). Unless
    `detach_groups` (the admin API's delete, which takes the bindings with
    it as the console says), 409 `in_use` while a group binds it."""
    from app.api.v1.models.admin.in_use import in_use

    require_a2a(db, tenant_id)
    if not detach_groups:
        groups = [g for g in bound_groups(db, tenant_id, card) if not g.is_system]
        if groups:
            raise in_use(f"Cannot delete agent card {card.name!r}: {len(groups)} resource group(s) or AI "
                         "System(s) bind it. Remove it from their agentCards first.", resource_groups=groups)
    card_id, name = card.id, card.name
    # A rule naming the card (by its id or its name) would match nothing.
    from app.services import named_rules

    named_rules.refuse_if_named(f"agent card {name!r}", "delete",
                                named_rules.agent_card(db, tenant_id, card_id, name, by_id=True))
    db.delete(card)
    db.flush()
    audit.log(action="a2a.card.delete", db=db, admin=admin, resource_type="agent_card", resource_id=card_id,
              tenant_id=tenant_id, details={"name": name})
    block_on(invalidate_proxy_cache(request, AGENT_CARD_INVALIDATION, tenant_id, card_id, "delete"))


# ── The bindings ────────────────────────────────────────────────────────────


def set_card_groups(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, card: AgentCard,
                    group_ids: Iterable[str], audit: Any) -> AgentCard:
    """Bind the card to exactly `group_ids` (groups of the tenant; 400
    naming the others)."""
    from app.database.models.resource_group import ResourceGroup

    require_a2a(db, tenant_id)
    ids = sorted({str(g) for g in group_ids})
    groups = db.query(ResourceGroup).filter(ResourceGroup.id.in_(ids), ResourceGroup.tenant_id == tenant_id).all() \
        if ids else []
    missing = set(ids) - {g.id for g in groups}
    if missing:
        raise HTTPException(400, f"Groups not found in tenant: {', '.join(sorted(missing))}")
    card.resource_groups = groups
    db.flush()
    audit.log(action="a2a.card.set_groups", db=db, admin=admin, resource_type="agent_card", resource_id=card.id,
              tenant_id=tenant_id, details={"group_ids": ids})
    # The binding feeds the gateway's `effective_agent_card_ids` of each
    # group: the "agent_card" message drops the card and the tenant's
    # materialised groups.
    block_on(invalidate_proxy_cache(request, AGENT_CARD_INVALIDATION, tenant_id, card.id, "assign"))
    return card


def set_group_cards(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, group: Any,
                    card_ids: Iterable[str], audit: Any) -> List[str]:
    """Bind the group to exactly `card_ids` (cards of the tenant; 400
    naming the others). Returns the ids, sorted."""
    from app.constants.tenant import TenantResourceTypes
    from app.middleware.trusted_proxies import client_ip

    ids = sorted({str(c) for c in card_ids})
    cards = db.query(AgentCard).filter(AgentCard.id.in_(ids), AgentCard.tenant_id == tenant_id).all() if ids else []
    missing = set(ids) - {c.id for c in cards}
    if missing:
        raise HTTPException(400, f"Agent cards not found in tenant: {', '.join(sorted(missing))}")
    group.agent_cards = cards
    db.flush()
    audit.log(
        action="resource_group_set_agent_cards", admin=admin, admin_type=admin_type, tenant_id=tenant_id,
        success=True, resource_type=TenantResourceTypes.RESOURCE_GROUPS.value, resource_id=group.id,
        details={"group_name": group.name, "agent_card_ids": ids, "agent_card_count": len(ids)},
        ip_address=client_ip(request) if request is not None else None,
        user_agent=request.headers.get("user-agent") if request is not None else None,
        request_method=request.method if request is not None else None,
        request_path=str(request.url.path) if request is not None else None,
        db=db,
    )
    # The binding feeds `EffectiveGroupData.effective_agent_card_ids`.
    block_on(invalidate_proxy_cache(request, "resource_group", tenant_id, group.id, action="update"))
    return ids


def card_ids_of(db: Session, group_id: str) -> Set[str]:
    from sqlalchemy import select

    from app.database.models.resource_group import resource_group_agent_cards as t

    return {r[0] for r in db.execute(select(t.c.agent_card_id).where(t.c.resource_group_id == group_id))}


__all__ = ["create", "delete", "find", "find_by_name", "set_card_groups", "set_group_cards", "sign", "unsign",
           "update"]
