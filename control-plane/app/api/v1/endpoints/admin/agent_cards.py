# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A2A Agent Card admin API.

Endpoints under `/v1/admin/agent-cards/*`:

  GET    /                 — list cards for the caller's tenant
  POST   /                 — create a new card
  GET    /{id}             — detail view (verbatim JSON + signature)
  PATCH  /{id}             — update metadata or body (invalidates signature)
  DELETE /{id}             — hard-delete (capabilities cascade)
  POST   /{id}/sign        — sign with the tenant's card keys
  POST   /{id}/verify-partner — re-read a partner card's keys and verify it again
  POST   /{id}/revoke      — terminal revocation
  POST   /import           — fetch an external .well-known card (verifying its signatures)
  GET    /tenant-keys      — the tenant's card keys and JWK Set
  POST   /tenant-keys/rotate          — stage the next key (overlap, re-signing)
  POST   /tenant-keys/{kid}/retire    — end a key now
  GET    /settings, PUT /settings     — the tenant's card trust settings

All endpoints are gated by both:
  * RBAC permission (A2A_CARD_* / A2A_TENANT_KEY_* / A2A_SETTINGS_UPDATE), and
  * Tenant feature flag (`features.a2a`) — returns 404 if disabled,
    so the surface is invisible to tenants that haven't opted in.
"""

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple, Union

import httpx

from app.services.outbound_http import OutboundRefused, outbound_async_client
from app.services.outbound_policy import refusal_message
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session
from ulid import ULID

from app.core.sync_bridge import block_on, block_on_all
from app.api.v1.models.admin.agent_card import (
    AgentCardBulkHealthResponse,
    AgentCardBulkImportRequest,
    AgentCardBulkImportResponse,
    AgentCardCapabilityResponse,
    AgentCardCreateRequest,
    AgentCardDetailResponse,
    AgentCardDiscoverRequest,
    AgentCardDiscoverResponse,
    AgentCardHealthResult,
    AgentCardImportRequest,
    AgentCardListItem,
    AgentCardListResponse,
    AgentCardRevokeRequest,
    AgentCardSignRequest,
    AgentCardGroupsRequest,
    AgentCardUpdateRequest,
    BulkImportResult,
    CardKeyRetireResponse,
    CardKeyRotateRequest,
    CardKeyRotateResponse,
    CardSignatureCheck,
    CardSigningKeyResponse,
    CatalogAgent,
    CatalogAgentSkill,
    CatalogResponse,
    DiscoveredCapability,
    DiscoverySkip,
    TenantA2ASettingsResponse,
    TenantA2ASettingsUpdateRequest,
    TenantCardKeysResponse,
)
from app.core.admin_user.dependencies import (
    get_audit_logger,
    get_current_admin,
    require_permission,
)
from app.core.admin_user.permissions import Permission
from app.constants.tenant import TenantResourceTypes
from app.services.tenant import address, outgoing
from app.services.tenant.tenant_service import TenantService
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.logging_system import BrutorLogger
from app.database import get_db
from app.database.models.admin import TenantAdmin
from app.core.admin_user.admin_principal import AdminPrincipal
from app.database.models.agent_card import (
    AgentCard,
    HEALTH_HEALTHY,
    HEALTH_UNHEALTHY,
    HEALTH_UNKNOWN,
    TRUST_TIER_REVOKED,
    TRUST_TIER_TENANT_SIGNED,
    TRUST_TIER_UNSIGNED,
)
from app.database.models.a2a_card_signing_key import TenantA2ASettings
from app.services.a2a import card_keys
from app.services.a2a import card_signing
from app.services.a2a.card_signing import (
    InvalidCardError,
    SignatureRefused,
    card_skills,
    revoke_card as service_revoke_card,
    sync_capabilities,
    validate_card_json,
    validate_extended_card_json,
    verify_card_signature,
)
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services import admin_audit, agent_cards
from app.services.keyring import staged_keys


A2A_FEATURE_FLAG = agent_cards.A2A_FEATURE_FLAG
# One write path with configuration as code (`app/services/agent_cards.py`).
_invalid_card = agent_cards.invalid_card
_enforce_a2a_enabled = agent_cards.require_a2a
_check_serving_agent = agent_cards.check_serving_agent


#: The largest partner JWK Set the gateway reads.
_PARTNER_JWKS_MAX_BYTES = 64 * 1024


# One tenant-scoping rule for every admin route — see
# app/core/admin_user/dependencies.py::resolve_tenant_id. This was a
# five-line copy in twenty-five modules and had already drifted into two
# behaviours; the shared one refuses a mismatched ?tenant_id= rather than
# silently answering about a different tenant.
from app.core.admin_user.dependencies import resolve_tenant_id as _resolve_tenant_id


def _get_card_or_404(
    db: Session, card_id: str, tenant_id: str
) -> AgentCard:
    card = db.query(AgentCard).filter(
        AgentCard.id == card_id,
        AgentCard.tenant_id == tenant_id,
    ).first()
    if card is None:
        raise HTTPException(404, f"Agent card {card_id!r} not found")
    return card


# =============================================================================
# Well-known agent-card fetch
# =============================================================================
#
# A2A spec 0.3 standardised on /.well-known/agent-card.json. Earlier 0.2.x
# agents (and many still in the wild) use /.well-known/agent.json. The
# official Python and JS SDKs try the new path first then fall back, and
# we mirror that so importing works against either generation.
#
# We accept three URL shapes from the admin:
#   1. Bare base ("https://example.com") — try both well-known suffixes.
#   2. Explicit .json URL — try as-is, fall back from -card to legacy.
#   3. Explicit non-.json URL — treat as base.

_WELL_KNOWN_PRIMARY = ".well-known/agent-card.json"   # spec ≥0.3
_WELL_KNOWN_LEGACY  = ".well-known/agent.json"         # spec ≤0.2


def _candidate_urls(source_url: str) -> List[str]:
    """Return the ordered list of URLs to try for a given input.

    Always returns at least one URL. Duplicates are filtered while
    preserving order (so a user who pastes the legacy path doesn't get
    the primary path tried first against an agent that doesn't speak it).
    """
    src = (source_url or "").strip()
    if not src:
        return []

    # Treat anything ending in `.json` as an explicit endpoint.
    if src.lower().endswith(".json"):
        # If they typed the new path, also try the legacy as a fallback.
        if src.endswith("/" + _WELL_KNOWN_PRIMARY):
            base = src[: -len(_WELL_KNOWN_PRIMARY)]
            return [src, base + _WELL_KNOWN_LEGACY]
        # If they typed the legacy path, no point trying the new one.
        return [src]

    base = src.rstrip("/") + "/"
    return [base + _WELL_KNOWN_PRIMARY, base + _WELL_KNOWN_LEGACY]


async def _fetch_well_known_card(
    source_url: str,
    timeout_secs: float,
) -> tuple[dict, str, bytes]:
    """Fetch the first reachable A2A card for a URL.

    Returns `(card_json, resolved_url, body)` where `resolved_url` is the URL
    that actually worked (so we can record it on `agent_cards.source_url`)
    and `body` the response body's bytes, unchanged: a signed partner card
    is published exactly as received (`card_signing.received_card`).
    Raises `HTTPException` directly on failure — the caller is always an
    endpoint, so propagating the right status keeps the call sites tight.

    `follow_redirects=False` is deliberate: an admin typing a redirected
    host should see the redirect, not have us silently fan into wherever
    the remote points (SSRF defence in depth).
    """
    candidates = _candidate_urls(source_url)
    if not candidates:
        raise HTTPException(400, "source_url is required")

    last_status: Optional[int] = None
    last_url: str = candidates[-1]
    try:
        async with outbound_async_client(
            timeout=timeout_secs, follow_redirects=False, purpose="a2a"
        ) as client:
            for url in candidates:
                try:
                    resp = await client.get(url)
                except OutboundRefused as refused:
                    # The outbound policy refused the destination: the
                    # next candidate is the same host, and the admin is told.
                    raise HTTPException(400, refusal_message(url, "Agent card URL", refused.reason))
                except httpx.RequestError:
                    last_url = url
                    continue
                last_status = resp.status_code
                last_url = url
                if resp.status_code == 404 and len(candidates) > 1:
                    # Walk to the next candidate; the spec fallback exists
                    # precisely for this case.
                    continue
                if resp.status_code != 200:
                    raise HTTPException(
                        502,
                        f"Remote returned HTTP {resp.status_code} when fetching {url}",
                    )
                try:
                    return resp.json(), url, resp.content
                except ValueError as e:
                    raise HTTPException(
                        502,
                        f"Remote returned non-JSON body ({e}); expected an A2A Agent Card",
                    )
    except httpx.TimeoutException:
        raise HTTPException(504, f"Timed out fetching {last_url}")

    # Every candidate 404'd.
    raise HTTPException(
        502,
        (
            f"No agent card found at {source_url} — tried {len(candidates)} "
            f"well-known path(s); last status was {last_status}"
        ),
    )


def _persist_imported_card(
    db: Session,
    *,
    tenant_id: str,
    admin: AdminPrincipal,
    card_json: dict,
    resolved_url: str,
    received: Optional[bytes],
    name_override: Optional[str],
    description_override: Optional[str] = None,
    enabled: bool = True,
    signature_check: Optional["_PartnerCheck"] = None,
    require_signed_cards: Optional[bool] = None,
) -> AgentCard:
    """Validate + persist a fetched card. Mirrors `create_card` but for
    imports; pulled out so single-import and bulk-import share one path.

    Captures `iconUrl` from the card body onto the denormalised
    `icon_url` column so the list view can render avatars without
    parsing the full body.

    `received` is what `_admitted` answered for the card: the bytes a signed
    partner card is published as, or None.
    """
    name = (name_override or card_json.get("name") or "").strip()
    if not name:
        raise HTTPException(
            400,
            "Imported card has no `name` field and no name_override was provided",
        )

    dup = db.query(AgentCard).filter(
        AgentCard.tenant_id == tenant_id,
        AgentCard.name == name,
    ).first()
    if dup is not None:
        raise HTTPException(
            409,
            f"An agent card named {name!r} already exists in this tenant",
        )

    # One more card of the tenant's quota, asked as `create_card` asks it
    # and before the row is written.
    TenantService.check_quota(db, tenant_id, TenantResourceTypes.AGENT_CARDS)

    icon_url = card_json.get("iconUrl") or card_json.get("icon_url")
    if isinstance(icon_url, str):
        icon_url = icon_url.strip()[:2048] or None
    else:
        icon_url = None

    description = (
        description_override.strip() if description_override and description_override.strip()
        else card_json.get("description")
    )

    card = AgentCard(
        id=f"agentcard-{ULID()}",
        tenant_id=tenant_id,
        name=name,
        version=str(card_json.get("version", "1.0.0"))[:64],
        description=description,
        source_url=resolved_url,
        icon_url=icon_url,
        card_json=card_json,
        received_card=received,
        trust_tier=TRUST_TIER_UNSIGNED,
        enabled=enabled,
        require_signed_cards=require_signed_cards,
        created_by=getattr(admin, "username", None) or getattr(admin, "id", None),
    )
    check = signature_check or _PartnerCheck(CardSignatureCheck(status="unsigned"), None, None, None)
    card_signing.apply_partner_result(card, check.verified, check.jwks_url, check.pinned_jwks_url)
    db.add(card)
    db.flush()
    sync_capabilities(db, card)
    return card


def _admitted(card_json: dict, body: bytes) -> Optional[bytes]:
    """A fetched card the gateway can publish: a signed one exactly as it
    was received (its bytes are returned), any other in its A2A v1.0 form
    (None). Raises the 400 of a card that is neither, before its signatures
    are read."""
    if not isinstance(card_json, dict):
        raise HTTPException(400, "The remote's agent card is not a JSON object")
    try:
        return card_signing.received_card(card_json, body)
    except InvalidCardError as e:
        raise _invalid_card(e)


@dataclass
class _PartnerCheck:
    """A fetched card's signatures, as verified: the report and what is recorded."""

    report: CardSignatureCheck
    verified: Optional[card_signing.Verified]
    jwks_url: Optional[str]
    pinned_jwks_url: Optional[str]


async def _fetch_partner_jwks(url: str, timeout_secs: float, named_by: Optional[str] = None) -> dict:
    """A partner's JWK Set, read through the outbound policy (no redirects,
    at most `_PARTNER_JWKS_MAX_BYTES`). `named_by`: where the card is that names
    it; None: an administrator pinned it. Raises `SignatureRefused`."""
    try:
        async with outbound_async_client(
            timeout=timeout_secs, follow_redirects=False, purpose="identity", answer_of=named_by
        ) as client:
            async with client.stream("GET", url, headers={"Accept": "application/jwk-set+json, application/json"}) as resp:
                if resp.status_code != 200:
                    raise SignatureRefused(f"the partner's key set {url} answered HTTP {resp.status_code}")
                body = b""
                async for chunk in resp.aiter_bytes():
                    body += chunk
                    if len(body) > _PARTNER_JWKS_MAX_BYTES:
                        raise SignatureRefused(f"the partner's key set {url} is larger than "
                                               f"{_PARTNER_JWKS_MAX_BYTES} bytes")
    except OutboundRefused as refused:
        raise SignatureRefused(refusal_message(url, "Partner key set URL", refused.reason))
    except httpx.TimeoutException:
        raise SignatureRefused(f"timed out reading the partner's key set {url}")
    except httpx.RequestError as e:
        raise SignatureRefused(f"the partner's key set {url} could not be read: {type(e).__name__}")
    try:
        return json.loads(body)
    except ValueError:
        raise SignatureRefused(f"the partner's key set {url} is not JSON")


async def _check_partner_signatures(card_json: dict, resolved_url: str, pinned_jwks_url: Optional[str],
                                    timeout_secs: float) -> _PartnerCheck:
    """Verify a fetched card's signatures with a key source the tenant trusts
    (`card_signing.partner_key_source`). Never raises: a card whose
    signatures do not verify is reported and recorded `unsigned`."""
    if not card_json.get("signatures"):
        return _PartnerCheck(CardSignatureCheck(status="unsigned"), None, None, pinned_jwks_url)
    jwks_url = None
    try:
        jwks_url = card_signing.partner_key_source(card_json, resolved_url, pinned_jwks_url)
        jwks = await _fetch_partner_jwks(jwks_url, timeout_secs, None if pinned_jwks_url else resolved_url)
        verified = card_signing.verify_partner_signatures(card_json, jwks, jwks_url, pinned=bool(pinned_jwks_url))
    except SignatureRefused as e:
        return _PartnerCheck(
            CardSignatureCheck(status="unverified", jwks_url=jwks_url, reason=str(e)), None, None, pinned_jwks_url,
        )
    return _PartnerCheck(
        CardSignatureCheck(status="verified", kid=verified.kid, algorithm=verified.alg, jwks_url=jwks_url),
        verified, jwks_url, pinned_jwks_url,
    )


def _extract_discovered_capabilities(card_json: dict) -> Tuple[List[DiscoveredCapability], List[DiscoverySkip]]:
    """Parse skills/capabilities out of a fetched card body.

    Uses the shared dialect-aware extractor: A2A v0.3+ cards put
    dispatchable units under `skills[]`; v0.2.x put them under
    `capabilities[]`. v1.0 cards keep `capabilities` but as the
    feature-flag *object* — never the dispatchable list.

    An entry the preview cannot show is not dropped silently: it is
    returned among the skips, with its position and the reason, so the
    operator sees what the card holds that the gateway will not use.
    """
    raw = card_json.get("skills")
    if not isinstance(raw, list):
        legacy = card_json.get("capabilities")
        raw = legacy if isinstance(legacy, list) else []

    out: List[DiscoveredCapability] = []
    skipped: List[DiscoverySkip] = []
    seen: set = set()
    for index, entry in enumerate(raw):
        if not isinstance(entry, dict):
            skipped.append(DiscoverySkip(index=index, reason=f"the entry is a {type(entry).__name__}, not an object"))
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            skipped.append(DiscoverySkip(index=index, reason="the entry has no name, so it cannot be called"))
            continue
        if name.strip() in seen:
            skipped.append(DiscoverySkip(
                index=index, reason=f"a second entry named {name.strip()!r}; the first one is kept"))
            continue
        seen.add(name.strip())
        tags_raw = entry.get("tags")
        tags: List[str] = []
        if isinstance(tags_raw, list):
            tags = [t.strip() for t in tags_raw if isinstance(t, str) and t.strip()]
        out.append(DiscoveredCapability(
            id=entry.get("id") if isinstance(entry.get("id"), str) else None,
            name=name.strip(),
            description=entry.get("description") if isinstance(entry.get("description"), str) else None,
            tags=tags,
        ))
    return out, skipped


# =============================================================================
# a2aregistry.org catalog cache
# =============================================================================
#
# The registry exposes a public catalog at
# https://a2aregistry.org/api/agents?conformance=standard. We proxy it
# server-side (CORS would block the browser) and cache the result for a
# few minutes so an operator opening the Import modal repeatedly doesn't
# hammer the upstream — the registry's own health checks run on a
# 30-minute cadence so a 5-minute cache is well below the data-freshness
# floor anyway.

_REGISTRY_URL = "https://a2aregistry.org/api/agents?conformance=standard"
_REGISTRY_CACHE: Dict[str, object] = {"at": 0.0, "payload": None}
_REGISTRY_CACHE_TTL_SECS = 300.0


def _normalise_catalog_entry(raw: Dict[str, object]) -> CatalogAgent:
    """Translate one registry row into our `CatalogAgent` shape.

    The registry's payload is loosely-typed and has shifted shape across
    minor releases; we read only the fields we display, leave the rest
    untouched, and tolerate misses with `None`. Anything missing surfaces
    as a blank cell in the UI rather than throwing — the operator can
    still tick the row to import.
    """
    def _s(*keys: str) -> Optional[str]:
        for k in keys:
            v = raw.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
        return None

    skills_raw = raw.get("skills")
    skills: List[CatalogAgentSkill] = []
    if isinstance(skills_raw, list):
        for s in skills_raw:
            if isinstance(s, dict):
                skills.append(
                    CatalogAgentSkill(
                        id=s.get("id") if isinstance(s.get("id"), str) else None,
                        name=s.get("name") if isinstance(s.get("name"), str) else None,
                        description=s.get("description")
                        if isinstance(s.get("description"), str) else None,
                    )
                )

    provider = raw.get("provider")
    provider_name = None
    provider_url = None
    if isinstance(provider, dict):
        if isinstance(provider.get("organization"), str):
            provider_name = provider["organization"]
        elif isinstance(provider.get("name"), str):
            provider_name = provider["name"]
        if isinstance(provider.get("url"), str):
            provider_url = provider["url"]

    healthy: Optional[bool] = None
    h = raw.get("health") or raw.get("status")
    if isinstance(h, dict):
        s = h.get("status")
        if isinstance(s, str):
            healthy = s.lower() in {"healthy", "alive", "ok", "up"}
    elif isinstance(h, str):
        healthy = h.lower() in {"healthy", "alive", "ok", "up"}
    elif isinstance(raw.get("healthy"), bool):
        healthy = raw["healthy"]

    uptime_pct: Optional[float] = None
    u = raw.get("uptime") or (h.get("uptime") if isinstance(h, dict) else None)
    if isinstance(u, (int, float)):
        uptime_pct = float(u)
    elif isinstance(u, dict) and isinstance(u.get("percentage"), (int, float)):
        uptime_pct = float(u["percentage"])

    return CatalogAgent(
        id=_s("id", "_id", "slug"),
        name=_s("name", "title"),
        description=_s("description", "summary"),
        base_url=_s("url", "baseUrl", "base_url", "endpoint"),
        well_known_url=_s("agentCardUrl", "agent_card_url", "wellKnownUrl"),
        icon_url=_s("iconUrl", "icon_url", "icon", "logoUrl"),
        protocol_version=_s("protocolVersion", "protocol_version"),
        provider_name=provider_name,
        provider_url=provider_url,
        skills=skills,
        skill_count=len(skills),
        healthy=healthy,
        uptime_pct=uptime_pct,
    )


async def _fetch_registry_catalog(
    timeout_secs: float = 10.0,
    force_refresh: bool = False,
) -> tuple[List[CatalogAgent], bool]:
    """Return `(agents, cached)` from the public A2A registry.

    `cached=True` when served from the in-memory cache. Network errors
    surface as HTTP 502/504 — the catalog is read-only and the operator
    can retry without side effects.
    """
    import time as _time
    now = _time.time()
    if not force_refresh:
        cached_at = float(_REGISTRY_CACHE.get("at") or 0)
        cached_payload = _REGISTRY_CACHE.get("payload")
        if cached_payload is not None and (now - cached_at) < _REGISTRY_CACHE_TTL_SECS:
            return list(cached_payload), True  # type: ignore[arg-type]

    try:
        async with outbound_async_client(timeout=timeout_secs, follow_redirects=True) as client:
            resp = await client.get(_REGISTRY_URL)
    except httpx.TimeoutException:
        raise HTTPException(504, f"Timed out fetching A2A registry at {_REGISTRY_URL}")
    except httpx.RequestError as e:
        raise HTTPException(502, f"Network error fetching A2A registry: {e}")

    if resp.status_code != 200:
        raise HTTPException(
            502, f"A2A registry returned HTTP {resp.status_code}"
        )
    try:
        payload = resp.json()
    except ValueError as e:
        raise HTTPException(502, f"A2A registry returned non-JSON body: {e}")

    # Registry shape has varied: sometimes `{"agents": [...]}`,
    # sometimes a bare array. Handle both.
    if isinstance(payload, dict):
        rows = payload.get("agents") or payload.get("data") or payload.get("results")
        if rows is None:
            rows = []
    elif isinstance(payload, list):
        rows = payload
    else:
        rows = []

    agents = [_normalise_catalog_entry(r) for r in rows if isinstance(r, dict)]

    _REGISTRY_CACHE["at"] = now
    _REGISTRY_CACHE["payload"] = agents
    return agents, False


def _extract_card_target_url(card: AgentCard) -> Optional[str]:
    """Pull the first usable interface URL from a card.

    A2A v1.0 puts interfaces under `supportedInterfaces[]`; v0.3 has
    a top-level `url`. Tries v1.0 first, then v0.3, then nothing —
    in which case the probe returns `unknown` rather than failing.
    """
    body = card.card_json or {}

    interfaces = body.get("supportedInterfaces")
    if isinstance(interfaces, list):
        for iface in interfaces:
            if isinstance(iface, dict):
                url = iface.get("url")
                if isinstance(url, str) and url.strip():
                    return url.strip()

    # v0.3 fallback
    url = body.get("url")
    if isinstance(url, str) and url.strip():
        return url.strip()

    return None


def _docker_host_fallback_urls(discovery_url: str) -> List[str]:
    """Build a list of URLs to try, accommodating mixed network topology.

    Cards typically advertise `host.docker.internal:9100` so the
    *gateway core* (running inside Docker) can reach an agent on the
    host. The *control plane* health probe, however, may itself be
    running on the host where `host.docker.internal` doesn't resolve
    — in which case we transparently retry against `localhost` /
    `127.0.0.1` so the operator gets a meaningful health result either
    way. The advertised URL is left untouched so outbound proxy
    routing keeps working from inside the gateway container.
    """
    urls = [discovery_url]
    fallbacks = ("localhost", "127.0.0.1")
    if "host.docker.internal" in discovery_url:
        for replacement in fallbacks:
            urls.append(
                discovery_url.replace("host.docker.internal", replacement)
            )
    return urls


async def _probe_agent_card(
    card: AgentCard,
    timeout_seconds: float,
) -> Tuple[str, Optional[str], Optional[str]]:
    """Probe a single card's interface URL.

    Returns ``(status, error, target_url)``:
      * ``healthy``    — `/.well-known/agent-card.json` returned 2xx,
                         and (when JSON-parseable) at least claims to be
                         an A2A card.
      * ``unhealthy``  — connection/timeout/non-2xx/non-JSON.
      * ``unknown``    — card has no advertised URL to probe.

    A 200 with malformed JSON is still treated as healthy — some
    minimal A2A servers respond on root with non-JSON; the goal here
    is liveness, not strict spec validation.
    """
    target_url = _extract_card_target_url(card)
    if not target_url:
        return HEALTH_UNKNOWN, "Card has no advertised interface URL", None

    advertised_url = target_url.rstrip("/") + "/.well-known/agent-card.json"
    candidates = _docker_host_fallback_urls(advertised_url)

    last_error: Optional[str] = None
    last_url = advertised_url
    async with outbound_async_client(
        timeout=timeout_seconds, follow_redirects=True, purpose="a2a"
    ) as client:
        for candidate in candidates:
            last_url = candidate
            try:
                resp = await client.get(candidate)
            except httpx.TimeoutException:
                last_error = "Timed out contacting agent"
                continue
            except httpx.HTTPError as exc:
                last_error = f"Connection error: {exc!s}"
                # DNS failure on `host.docker.internal` from the host —
                # try the next candidate.
                continue
            except Exception as exc:
                last_error = f"Probe failed: {exc!s}"
                continue

            if 200 <= resp.status_code < 300:
                # Report the URL that actually succeeded so the operator
                # can tell whether the docker-host fallback fired.
                return HEALTH_HEALTHY, None, candidate
            last_error = f"Discovery returned HTTP {resp.status_code}"

    return HEALTH_UNHEALTHY, last_error, last_url


def _record_health(
    card: AgentCard,
    status: str,
    error: Optional[str],
) -> None:
    """Persist probe result on the card row. Caller commits."""
    card.health_status = status
    card.last_health_check_at = datetime.now(timezone.utc)
    card.health_check_error = error if status == HEALTH_UNHEALTHY else None




def _card_to_detail(
    db: Session, card: AgentCard
) -> AgentCardDetailResponse:
    """Assemble the detail response including signature validity check.

    `signature_valid` semantics:
      * None  — not a tenant-signed card (unsigned, partner-signed: its
                signature was verified when it was imported or last
                verified, or revoked).
      * True  — the published document verifies with a key of the
                tenant's JWK Set now.
      * False — a tenant-signed card whose published document does not
                verify: the red-flag state.
    """
    signature_valid: Optional[bool]
    if card.trust_tier == TRUST_TIER_TENANT_SIGNED:
        signature_valid = verify_card_signature(db, card)
    else:
        signature_valid = None

    skill_of = {}
    for skill in card_skills(card.card_json):
        skill_of.setdefault(skill.get("name"), skill.get("id"))
    caps = [
        AgentCardCapabilityResponse(
            id=c.id,
            capability_name=c.capability_name,
            skill_id=skill_of.get(c.capability_name),
            description=c.description,
            timeout_secs=c.timeout_secs,
            rate_limit_per_hour=c.rate_limit_per_hour,
            data_classification=c.data_classification,
            handler_type=c.handler_type,
            handler_ref=c.handler_ref,
            risk_classes=c.risk_classes,
            enabled=c.enabled,
        )
        for c in card.capabilities
    ]
    return AgentCardDetailResponse(
        **card.to_dict(include_card_json=True),
        capabilities=caps,
        signature_valid=signature_valid,
    )


def _request_tenant(
    tenant_id: Optional[str] = Query(None),
    admin_and_type: tuple = Depends(get_current_admin),
) -> str:
    """The tenant the request acts on, as a dependency: answered before a
    route's body is validated."""
    admin, admin_type = admin_and_type
    return _resolve_tenant_id(admin, admin_type, tenant_id)


def create_agent_cards_router(logger: BrutorLogger) -> APIRouter:
    """Build the `/admin/agent-cards/*` router."""

    router = APIRouter(prefix="/admin/agent-cards", tags=["A2A Agent Cards"])

    # ────────────────────────────────────────────────────────────────────
    # List
    # ────────────────────────────────────────────────────────────────────
    @router.get(
        "",
        response_model=AgentCardListResponse,
        summary="List A2A agent cards",
    )
    def list_cards(
        tenant_id: Optional[str] = Query(None),
        enabled_only: bool = Query(False),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.A2A_CARD_READ)),
    ) -> AgentCardListResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)

        q = db.query(AgentCard).filter(AgentCard.tenant_id == resolved_tenant)
        if enabled_only:
            q = q.filter(AgentCard.enabled.is_(True))
        rows = q.order_by(AgentCard.created_at.desc()).all()

        return AgentCardListResponse(
            cards=[AgentCardListItem(**r.to_dict(include_card_json=False)) for r in rows],
            total=len(rows),
        )

    # ────────────────────────────────────────────────────────────────────
    # Tenant public key — for external verifiers.
    # Declared BEFORE the /{card_id} GET so FastAPI's first-match
    # routing doesn't try to resolve 'tenant-key' as a card_id.
    # ────────────────────────────────────────────────────────────────────
    def _keys_response(db: Session, tenant: str) -> TenantCardKeysResponse:
        return TenantCardKeysResponse(
            tenant_id=tenant,
            jwks_path=f"/.well-known/a2a-jwks/{tenant if address.current() is None else address.SELF}",
            jwks=card_keys.jwk_set(db, tenant),
            keys=[CardSigningKeyResponse(**k) for k in card_keys.describe(db, tenant)],
            default_overlap_secs=card_keys.DEFAULT_OVERLAP_SECS,
            max_overlap_secs=card_keys.MAX_OVERLAP_SECS,
            activation_delay_min_secs=staged_keys.ACTIVATION_DELAY_MIN_SECS,
            activation_delay_max_secs=staged_keys.ACTIVATION_DELAY_MAX_SECS,
        )

    def _ensure_tenant_key(db: Session, tenant: str) -> None:
        if card_keys.ensure_key(db, tenant, actor="first key use") is not None:
            db.commit()

    def _tell_core(request: Request, tenant: str, resigned: Dict[str, List[str]]) -> None:
        # The core caches cards and serves their signed documents; it reads
        # no catalog entry.
        for card_id in resigned.get("agent_cards", []):
            block_on(invalidate_proxy_cache(request, "agent_card", tenant, card_id, "update"))

    # ────────────────────────────────────────────────────────────────────
    # Tenant card keys — rotation with an overlap.
    # Declared BEFORE the /{card_id} GET so FastAPI's first-match
    # routing doesn't try to resolve 'tenant-keys' as a card_id.
    # ────────────────────────────────────────────────────────────────────
    @router.get(
        "/tenant-keys",
        response_model=TenantCardKeysResponse,
        summary="The tenant's Agent Card signing keys and the JWK Set partners verify with",
    )
    def get_tenant_keys(
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.A2A_TENANT_KEY_READ)),
    ) -> TenantCardKeysResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)
        # A tenant whose provisioning could not make its key gets it here.
        _ensure_tenant_key(db, resolved_tenant)
        return _keys_response(db, resolved_tenant)

    @router.post(
        "/tenant-keys/rotate",
        response_model=CardKeyRotateResponse,
        summary="Stage the tenant's next card signing key, with an overlap for the current one",
    )
    def rotate_tenant_key(
        body: CardKeyRotateRequest,
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.A2A_TENANT_KEY_ROTATE)),
    ) -> CardKeyRotateResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)
        _ensure_tenant_key(db, resolved_tenant)
        actor = getattr(admin, "username", None) or getattr(admin, "id", "unknown")
        try:
            staged = card_keys.stage(db, resolved_tenant, actor, body.activation_delay_secs, body.overlap_secs)
            # The new key's signature joins every signed card now: a
            # partner holds the key before it signs first.
            resigned = card_keys.resign(db, resolved_tenant)
        except staged_keys.Refused as e:
            db.rollback()
            raise HTTPException(409, str(e))
        except card_keys.SigningUnavailable as e:
            db.rollback()
            raise HTTPException(503, str(e))
        # The staged key is a new key: no state before, its own after.
        admin_audit.record(
            request, db, admin, admin_type,
            action="a2a.card_key.rotate",
            resource_type="a2a_card_signing_key",
            resource_id=staged.kid,
            tenant_id=resolved_tenant,
            before=None,
            after={
                "id": staged.kid,
                "tenant_id": resolved_tenant,
                "kid": staged.kid,
                "status": "staged",
                "activate_at": staged.activate_at.isoformat(),
            },
            details={
                "staged_kid": staged.kid,
                "activate_at": staged.activate_at.isoformat(),
                "previous_kid": staged.previous_kid,
                "previous_retire_after": staged_keys.isoformat(staged.previous_retire_after),
                "resigned_cards": len(resigned["agent_cards"]),
                "resigned_catalog_entries": len(resigned["catalog_entries"]),
            },
        )
        db.commit()
        card_keys.committed(
            resolved_tenant, actor, staged=[(staged.kid, staged.activate_at)],
            activated=[staged.activated] if staged.activated else [],
        )
        _tell_core(request, resolved_tenant, resigned)
        return CardKeyRotateResponse(
            staged_kid=staged.kid,
            activate_at=staged.activate_at.isoformat(),
            previous_kid=staged.previous_kid,
            previous_retire_after=staged_keys.isoformat(staged.previous_retire_after),
            resigned_cards=len(resigned["agent_cards"]),
            resigned_catalog_entries=len(resigned["catalog_entries"]),
        )

    @router.post(
        "/tenant-keys/{kid}/retire",
        response_model=CardKeyRetireResponse,
        summary="End one of the tenant's card signing keys now (it leaves the JWK Set)",
    )
    def retire_tenant_key(
        kid: str,
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.A2A_TENANT_KEY_ROTATE)),
    ) -> CardKeyRetireResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)
        actor = getattr(admin, "username", None) or getattr(admin, "id", "unknown")
        try:
            key = card_keys.retire(db, resolved_tenant, kid)
            was = key.status
            resigned = card_keys.resign(db, resolved_tenant)
        except staged_keys.UnknownKey as e:
            db.rollback()
            raise HTTPException(404, str(e))
        except staged_keys.Refused as e:
            db.rollback()
            raise HTTPException(409, str(e))
        except card_keys.SigningUnavailable as e:
            db.rollback()
            raise HTTPException(503, str(e))
        admin_audit.record(
            request, db, admin, admin_type,
            action="a2a.card_key.retire",
            resource_type="a2a_card_signing_key",
            resource_id=kid,
            tenant_id=resolved_tenant,
            before={"id": kid, "tenant_id": resolved_tenant, "kid": kid, "status": was},
            after={"id": kid, "tenant_id": resolved_tenant, "kid": kid, "status": staged_keys.STATUS_RETIRED},
            details={
                "kid": kid,
                "resigned_cards": len(resigned["agent_cards"]),
                "resigned_catalog_entries": len(resigned["catalog_entries"]),
            },
        )
        db.commit()
        card_keys.committed(resolved_tenant, actor, retired=[(kid, was)])
        _tell_core(request, resolved_tenant, resigned)
        return CardKeyRetireResponse(
            kid=kid, status=staged_keys.STATUS_RETIRED,
            resigned_cards=len(resigned["agent_cards"]),
            resigned_catalog_entries=len(resigned["catalog_entries"]),
        )

    # ────────────────────────────────────────────────────────────────────
    # Tenant card trust settings
    # ────────────────────────────────────────────────────────────────────
    def _settings_response(tenant: str, row: Optional[TenantA2ASettings]) -> TenantA2ASettingsResponse:
        return TenantA2ASettingsResponse(
            tenant_id=tenant,
            require_signed_cards=bool(row.require_signed_cards) if row else False,
            updated_at=staged_keys.isoformat(row.updated_at) if row else None,
            updated_by=row.updated_by if row else None,
        )

    @router.get(
        "/settings",
        response_model=TenantA2ASettingsResponse,
        summary="The tenant's Agent Card trust settings",
    )
    def get_a2a_settings(
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.A2A_CARD_READ)),
    ) -> TenantA2ASettingsResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)
        return _settings_response(resolved_tenant, db.get(TenantA2ASettings, resolved_tenant))

    @router.put(
        "/settings",
        response_model=TenantA2ASettingsResponse,
        summary="Change the tenant's Agent Card trust settings",
    )
    def put_a2a_settings(
        body: TenantA2ASettingsUpdateRequest,
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.A2A_SETTINGS_UPDATE)),
    ) -> TenantA2ASettingsResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)
        row = db.get(TenantA2ASettings, resolved_tenant)
        before = bool(row.require_signed_cards) if row else False
        if row is None:
            row = TenantA2ASettings(tenant_id=resolved_tenant)
            db.add(row)
        row.require_signed_cards = body.require_signed_cards
        row.updated_by = getattr(admin, "username", None) or getattr(admin, "id", None)
        row.updated_at = datetime.now(timezone.utc)
        admin_audit.record(
            request, db, admin, admin_type,
            action="a2a.settings.update",
            resource_type="tenant_a2a_settings",
            resource_id=resolved_tenant,
            tenant_id=resolved_tenant,
            before={"id": resolved_tenant, "tenant_id": resolved_tenant, "require_signed_cards": before},
            after={
                "id": resolved_tenant, "tenant_id": resolved_tenant,
                "require_signed_cards": bool(row.require_signed_cards),
            },
        )
        db.commit()
        db.refresh(row)
        # Every card of the tenant follows the rule (unless its own says
        # otherwise): each one's cached entry in the gateway is dropped.
        card_ids = [r[0] for r in db.query(AgentCard.id).filter(AgentCard.tenant_id == resolved_tenant).all()]
        _tell_core(request, resolved_tenant, {"agent_cards": card_ids})
        return _settings_response(resolved_tenant, row)

    # ────────────────────────────────────────────────────────────────────
    # Catalog (a2aregistry.org)
    #
    # Declared BEFORE /{card_id} so FastAPI's first-match routing
    # doesn't try to resolve 'catalog' as a card_id.
    # ────────────────────────────────────────────────────────────────────
    @router.get(
        "/catalog",
        response_model=CatalogResponse,
        summary="List public A2A agents from a2aregistry.org",
    )
    def get_registry_catalog(
        tenant_id: Optional[str] = Query(None),
        force_refresh: bool = Query(
            False,
            description="Bypass the in-memory cache and re-fetch from the registry",
        ),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.A2A_CARD_IMPORT)),
    ) -> CatalogResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)

        agents, cached = block_on(_fetch_registry_catalog(force_refresh=force_refresh))
        return CatalogResponse(
            agents=agents,
            total=len(agents),
            fetched_at=datetime.now(timezone.utc).isoformat(),
            cached=cached,
        )

    # ────────────────────────────────────────────────────────────────────
    # Detail
    # ────────────────────────────────────────────────────────────────────
    @router.get(
        "/{card_id}",
        response_model=AgentCardDetailResponse,
        summary="Get an A2A agent card by id",
    )
    def get_card(
        card_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.A2A_CARD_READ)),
    ) -> AgentCardDetailResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)
        card = _get_card_or_404(db, card_id, resolved_tenant)
        return _card_to_detail(db, card)

    # ────────────────────────────────────────────────────────────────────
    # Create
    # ────────────────────────────────────────────────────────────────────
    @router.post(
        "",
        response_model=AgentCardDetailResponse,
        status_code=201,
        summary="Create an A2A agent card",
    )
    def create_card(
        body: AgentCardCreateRequest,
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        _perm=Depends(require_permission(Permission.A2A_CARD_CREATE)),
    ) -> AgentCardDetailResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        card = agent_cards.create(request, db, admin, admin_type, resolved_tenant, body)
        db.commit()
        db.refresh(card)
        logger.info("A2A agent card created", context={
            "card_id": card.id, "tenant_id": resolved_tenant, "name": card.name,
            "capability_count": len(card.capabilities),
        })
        return _card_to_detail(db, card)

    # ────────────────────────────────────────────────────────────────────
    # Update
    # ────────────────────────────────────────────────────────────────────
    @router.patch(
        "/{card_id}",
        response_model=AgentCardDetailResponse,
        summary="Update an A2A agent card",
    )
    def update_card(
        card_id: str,
        body: AgentCardUpdateRequest,
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        _perm=Depends(require_permission(Permission.A2A_CARD_UPDATE)),
    ) -> AgentCardDetailResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)
        card = _get_card_or_404(db, card_id, resolved_tenant)
        card = agent_cards.update(request, db, admin, admin_type, resolved_tenant, card, body)
        db.commit()
        db.refresh(card)
        return _card_to_detail(db, card)

    # ────────────────────────────────────────────────────────────────────
    # Delete
    # ────────────────────────────────────────────────────────────────────
    @router.delete(
        "/{card_id}",
        status_code=204,
        summary="Delete an A2A agent card",
    )
    def delete_card(
        card_id: str,
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        _perm=Depends(require_permission(Permission.A2A_CARD_DELETE)),
    ):
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)
        card = _get_card_or_404(db, card_id, resolved_tenant)
        agent_cards.delete(request, db, admin, admin_type, resolved_tenant, card, audit)
        db.commit()

    # ────────────────────────────────────────────────────────────────────
    # Sign
    # ────────────────────────────────────────────────────────────────────
    @router.post(
        "/{card_id}/sign",
        response_model=AgentCardDetailResponse,
        summary="Sign an A2A agent card with the tenant's card signing keys",
    )
    def sign_card_endpoint(
        card_id: str,
        request: Request,
        _body: AgentCardSignRequest = AgentCardSignRequest(),
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        _perm=Depends(require_permission(Permission.A2A_CARD_SIGN)),
    ) -> AgentCardDetailResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)
        card = _get_card_or_404(db, card_id, resolved_tenant)
        card = agent_cards.sign(request, db, admin, admin_type, resolved_tenant, card, audit)
        db.commit()
        db.refresh(card)
        return _card_to_detail(db, card)

    # ────────────────────────────────────────────────────────────────────
    # Verify a partner card again: a partner rotates its keys too.
    # ────────────────────────────────────────────────────────────────────
    @router.post(
        "/{card_id}/verify-partner",
        response_model=AgentCardDetailResponse,
        summary="Read a partner card's key set again and verify its signatures",
    )
    def verify_partner_card(
        card_id: str,
        request: Request,
        timeout: float = Query(10.0, ge=1.0, le=60.0, allow_inf_nan=False),
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.A2A_CARD_UPDATE)),
    ) -> AgentCardDetailResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)
        card = _get_card_or_404(db, card_id, resolved_tenant)
        if card.trust_tier in (TRUST_TIER_REVOKED, TRUST_TIER_TENANT_SIGNED):
            raise HTTPException(409, "Only a partner card is verified with the partner's keys")
        # The signatures are verified over the card the gateway serves as
        # received, and only there: a card served in its A2A v1.0 form (an
        # edited one, even saved back to its first body; one created by
        # hand; one imported unsigned) is not what a partner signed.
        received = card_signing.received_document(card)
        if received is None:
            raise HTTPException(409, card_signing.NOTHING_TO_VERIFY)
        before = card.trust_tier
        check = block_on(_check_partner_signatures(
            received, card.source_url or "", card.partner_jwks_url, timeout))
        card_signing.apply_partner_result(card, check.verified, check.jwks_url, check.pinned_jwks_url)
        admin_audit.record(
            request, db, admin, admin_type,
            action="a2a.card.verify_partner",
            resource_type="agent_card",
            resource_id=card.id,
            tenant_id=resolved_tenant,
            before={"id": card.id, "tenant_id": resolved_tenant, "trust_tier": before},
            after={"id": card.id, "tenant_id": resolved_tenant, "trust_tier": card.trust_tier},
            details=check.report.model_dump(),
        )
        db.commit()
        db.refresh(card)
        block_on(invalidate_proxy_cache(request, "agent_card", resolved_tenant, card.id, "update"))
        return _card_to_detail(db, card)

    # ────────────────────────────────────────────────────────────────────
    # Revoke
    # ────────────────────────────────────────────────────────────────────
    @router.post(
        "/{card_id}/revoke",
        response_model=AgentCardDetailResponse,
        summary="Revoke an A2A agent card (terminal)",
    )
    def revoke_card_endpoint(
        card_id: str,
        body: AgentCardRevokeRequest,
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        _perm=Depends(require_permission(Permission.A2A_CARD_REVOKE)),
    ) -> AgentCardDetailResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)
        card = _get_card_or_404(db, card_id, resolved_tenant)

        if card.trust_tier == TRUST_TIER_REVOKED:
            # Idempotent — a second revoke is a no-op success, not a 409.
            return _card_to_detail(db, card)

        revoker_id = getattr(admin, "username", None) or getattr(admin, "id", "unknown")
        service_revoke_card(db, card, reason=body.reason, revoked_by=revoker_id)
        db.commit()
        db.refresh(card)

        audit.log(
            action="a2a.card.revoke",
            db=db,
            admin=admin,
            resource_type="agent_card",
            resource_id=card.id,
            tenant_id=resolved_tenant,
            details={"reason": body.reason, "revoked_by": revoker_id},
        )
        # Revocation must reach the gateway immediately — do not wait
        # out the card cache TTL.
        block_on(invalidate_proxy_cache(request, "agent_card", resolved_tenant, card.id, "update"))
        return _card_to_detail(db, card)

    # ────────────────────────────────────────────────────────────────────
    # Health check (single + bulk)
    #
    # Mirrors LLM model + MCP server health-check endpoints. We
    # GET each card's `/.well-known/agent-card.json` discovery URL
    # and write `healthy` / `unhealthy` / `unknown` back to the card
    # row. Permission: A2A_CARD_UPDATE — non-destructive but mutates
    # state (health_status + last_health_check_at).
    # ────────────────────────────────────────────────────────────────────
    @router.post(
        "/{card_id}/health-check",
        response_model=AgentCardHealthResult,
        summary="Probe a single agent card and record liveness",
    )
    def health_check_card(
        card_id: str,
        timeout: float = Query(
            5.0, ge=1.0, le=30.0,
            description="Per-card probe timeout in seconds",
            allow_inf_nan=False,
        ),
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.A2A_CARD_UPDATE)),
    ) -> AgentCardHealthResult:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)
        card = _get_card_or_404(db, card_id, resolved_tenant)

        status, error, target_url = block_on(_probe_agent_card(card, timeout))
        _record_health(card, status, error)
        db.commit()
        db.refresh(card)

        return AgentCardHealthResult(
            card_id=card.id,
            name=card.name,
            status=status,
            error=error,
            checked_at=card.last_health_check_at.isoformat()
            if card.last_health_check_at else None,
            target_url=target_url,
        )

    @router.post(
        "/health-check/bulk",
        response_model=AgentCardBulkHealthResponse,
        summary="Probe every registered agent card in parallel",
    )
    def bulk_health_check_cards(
        enabled_only: bool = Query(
            False,
            description="Limit probing to cards with `enabled=true`.",
        ),
        timeout: float = Query(
            5.0, ge=1.0, le=30.0,
            description="Per-card probe timeout in seconds",
            allow_inf_nan=False,
        ),
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.A2A_CARD_UPDATE)),
    ) -> AgentCardBulkHealthResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)

        query = db.query(AgentCard).filter(
            AgentCard.tenant_id == resolved_tenant,
            AgentCard.trust_tier != TRUST_TIER_REVOKED,
        )
        if enabled_only:
            query = query.filter(AgentCard.enabled == True)  # noqa: E712
        cards = query.all()
        outgoing.more(len(cards))

        async def _probe(card: AgentCard) -> AgentCardHealthResult:
            status, error, target_url = await _probe_agent_card(card, timeout)
            return AgentCardHealthResult(
                card_id=card.id,
                name=card.name,
                status=status,
                error=error,
                target_url=target_url,
            )

        if cards:
            probe_results = block_on_all(
                *(_probe(c) for c in cards), return_exceptions=False,
            )
        else:
            probe_results = []

        # Persist outcomes — sequential SQLAlchemy mutations are fine
        # since the network probes already ran in parallel above.
        now_iso: Optional[str] = None
        for card, result in zip(cards, probe_results):
            _record_health(card, result.status, result.error)
            if card.last_health_check_at and now_iso is None:
                now_iso = card.last_health_check_at.isoformat()
            result.checked_at = (
                card.last_health_check_at.isoformat()
                if card.last_health_check_at else None
            )
        db.commit()

        healthy = sum(1 for r in probe_results if r.status == HEALTH_HEALTHY)
        unhealthy = sum(1 for r in probe_results if r.status == HEALTH_UNHEALTHY)
        unknown = sum(1 for r in probe_results if r.status == HEALTH_UNKNOWN)

        logger.info(
            "Agent card bulk health check complete",
            context={
                "tenant_id": resolved_tenant,
                "total": len(probe_results),
                "healthy": healthy,
                "unhealthy": unhealthy,
                "unknown": unknown,
            },
        )

        return AgentCardBulkHealthResponse(
            total=len(probe_results),
            healthy=healthy,
            unhealthy=unhealthy,
            unknown=unknown,
            results=probe_results,
        )

    # ────────────────────────────────────────────────────────────────────
    # Discover (URL → preview, no DB write)
    #
    # The "Add Agent Card" dialog mirrors MCP's "Add Server" flow:
    # operator pastes a URL, hits **Connect**, the gateway fetches the
    # card and parses skills, and the UI renders a preview before the
    # operator clicks **Create**. This endpoint is the Connect step.
    #
    # Permission: A2A_CARD_IMPORT (same as /import, since the network
    # round-trip leaves the same trail and the same SSRF surface as
    # final create).
    # ────────────────────────────────────────────────────────────────────
    @router.post(
        "/discover",
        response_model=AgentCardDiscoverResponse,
        summary="Fetch + parse a remote A2A agent card without persisting it",
    )
    def discover_card(
        body: AgentCardDiscoverRequest,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.A2A_CARD_IMPORT)),
    ) -> AgentCardDiscoverResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)

        card_json, resolved_url, raw = block_on(_fetch_well_known_card(
            body.source_url, body.timeout_secs
        ))
        # validate so the operator gets the same 400 they'd get on
        # final create — preview lying about validity would be worse
        # than failing fast.
        _admitted(card_json, raw)

        # Provider name lives at card_json.provider.organization in
        # v0.3 / v1.0; tolerate either shape and a few alternates we've
        # seen in the wild.
        provider_name = None
        provider = card_json.get("provider")
        if isinstance(provider, dict):
            provider_name = (
                provider.get("organization")
                or provider.get("name")
                or None
            )

        capabilities, skipped = _extract_discovered_capabilities(card_json)
        check = block_on(_check_partner_signatures(card_json, resolved_url, body.partner_jwks_url,
                                                   body.timeout_secs))

        # Surface name conflict so the UI can pre-populate a
        # name_override field — saves a round-trip 409 on Create.
        candidate_name = (card_json.get("name") or "").strip()
        name_conflict = False
        if candidate_name:
            existing = db.query(AgentCard).filter(
                AgentCard.tenant_id == resolved_tenant,
                AgentCard.name == candidate_name,
            ).first()
            name_conflict = existing is not None

        icon_url = card_json.get("iconUrl") or card_json.get("icon_url")
        if isinstance(icon_url, str):
            icon_url = icon_url.strip()[:2048] or None
        else:
            icon_url = None

        return AgentCardDiscoverResponse(
            source_url=body.source_url,
            resolved_url=resolved_url,
            name=candidate_name or None,
            description=card_json.get("description"),
            version=str(card_json.get("version", "")) or None,
            icon_url=icon_url,
            protocol_version=str(card_json.get("protocolVersion", "")) or None,
            provider_name=provider_name,
            capabilities=capabilities,
            capability_count=len(capabilities),
            skipped=skipped,
            signature=check.report,
            card_json=card_json,
            name_conflict=name_conflict,
        )

    # ────────────────────────────────────────────────────────────────────
    # Import from URL — single
    # ────────────────────────────────────────────────────────────────────
    @router.post(
        "/import",
        response_model=AgentCardDetailResponse,
        status_code=201,
        summary="Import an A2A agent card from a .well-known URL",
    )
    def import_card(
        body: AgentCardImportRequest,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        _perm=Depends(require_permission(Permission.A2A_CARD_IMPORT)),
    ) -> AgentCardDetailResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)

        card_json, resolved_url, raw = block_on(_fetch_well_known_card(
            body.source_url, body.timeout_secs
        ))
        received = _admitted(card_json, raw)
        check = block_on(_check_partner_signatures(card_json, resolved_url, body.partner_jwks_url,
                                                   body.timeout_secs))
        card = _persist_imported_card(
            db,
            tenant_id=resolved_tenant,
            admin=admin,
            card_json=card_json,
            resolved_url=resolved_url,
            received=received,
            name_override=body.name_override,
            description_override=body.description_override,
            enabled=body.enabled,
            signature_check=check,
            require_signed_cards=body.require_signed_cards,
        )
        db.commit()
        db.refresh(card)

        audit.log(
            action="a2a.card.import",
            db=db,
            admin=admin,
            resource_type="agent_card",
            resource_id=card.id,
            tenant_id=resolved_tenant,
            details={
                "source_url": body.source_url,
                "resolved_url": resolved_url,
                "name": card.name,
                "signature": check.report.model_dump(),
            },
        )
        return _card_to_detail(db, card)

    # ────────────────────────────────────────────────────────────────────
    # Import from URL — bulk
    #
    # The catalog modal uses this. One bad URL doesn't fail the whole
    # batch — every row gets its own outcome so the UI can render
    # partial success. Each row is committed in its own transaction so
    # a duplicate-name 409 on row 7 doesn't roll back the first six
    # successful imports.
    # ────────────────────────────────────────────────────────────────────
    @router.post(
        "/import-bulk",
        response_model=AgentCardBulkImportResponse,
        summary="Import multiple A2A agent cards from external URLs",
    )
    def import_cards_bulk(
        body: AgentCardBulkImportRequest,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        _perm=Depends(require_permission(Permission.A2A_CARD_IMPORT)),
    ) -> AgentCardBulkImportResponse:
        admin, admin_type = admin_and_type
        resolved_tenant = _resolve_tenant_id(admin, admin_type, tenant_id)
        _enforce_a2a_enabled(db, resolved_tenant)

        results: List[BulkImportResult] = []
        succeeded = 0
        failed = 0

        for number, item in enumerate(body.imports):
            try:
                if number:
                    outgoing.more(1, typed_now=True)
                card_json, resolved_url, raw = block_on(_fetch_well_known_card(
                    item.source_url, body.timeout_secs
                ))
                received = _admitted(card_json, raw)
                check = block_on(_check_partner_signatures(card_json, resolved_url, item.partner_jwks_url,
                                                           body.timeout_secs))
                card = _persist_imported_card(
                    db,
                    tenant_id=resolved_tenant,
                    admin=admin,
                    card_json=card_json,
                    resolved_url=resolved_url,
                    received=received,
                    name_override=item.name_override,
                    description_override=None,
                    enabled=item.enabled,
                    signature_check=check,
                )
                db.commit()
                db.refresh(card)
                audit.log(
                    action="a2a.card.import",
                    db=db,
                    admin=admin,
                    resource_type="agent_card",
                    resource_id=card.id,
                    tenant_id=resolved_tenant,
                    details={
                        "source_url": item.source_url,
                        "resolved_url": resolved_url,
                        "name": card.name,
                        "bulk": True,
                        "signature": check.report.model_dump(),
                    },
                )
                results.append(BulkImportResult(
                    source_url=item.source_url,
                    success=True,
                    card_id=card.id,
                    name=card.name,
                ))
                succeeded += 1
            except HTTPException as e:
                db.rollback()
                results.append(BulkImportResult(
                    source_url=item.source_url,
                    success=False,
                    # A refusal whose detail is structured (a licence
                    # limit) is reported by its sentence.
                    error=TenantService.quota_refusal_reason(e),
                ))
                failed += 1
            except Exception as e:  # last-ditch — never let one row kill the batch
                db.rollback()
                logger.error(
                    "Bulk import row failed unexpectedly",
                    context={"source_url": item.source_url, "error": str(e)},
                )
                results.append(BulkImportResult(
                    source_url=item.source_url,
                    success=False,
                    error=f"Unexpected error: {e}",
                ))
                failed += 1

        return AgentCardBulkImportResponse(
            results=results,
            total=len(results),
            succeeded=succeeded,
            failed=failed,
        )

    # ────────────────────────────────────────────────────────────────────
    # Resource-group bindings
    # ────────────────────────────────────────────────────────────────────
    @router.put(
        "/{card_id}/resource-groups",
        summary="Replace the set of resource groups bound to this agent card",
    )
    def set_card_resource_groups(
        card_id: str,
        body: AgentCardGroupsRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        # Decided before the body is read: a caller that may not act on the
        # tenant is refused, whatever it sent.
        resolved_tenant: str = Depends(_request_tenant),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        _perm=Depends(require_permission(Permission.A2A_CARD_UPDATE)),
    ):
        admin, admin_type = admin_and_type
        _enforce_a2a_enabled(db, resolved_tenant)
        card = _get_card_or_404(db, card_id, resolved_tenant)
        card = agent_cards.set_card_groups(request, db, admin, admin_type, resolved_tenant, card, body.group_ids,
                                           audit)
        db.commit()
        db.refresh(card)
        return _card_to_detail(db, card)

    return router
