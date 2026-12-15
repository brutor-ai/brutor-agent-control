# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The writes of an LLM model (a configured instance, `llm_model`): create,
update, delete.

One write path for every way a change arrives: the admin API
(`/v1/admin/llms`) and configuration as code (`/v1/admin/config/apply`) both
call these, so the save-time checks (destination, provider config, cloud
credential, routing-group mode, forwardability, the extensions' save
checks), the sealing of credentials, the group binding, the audit record
and the proxy-cache invalidation are the same. A function flushes and
audits; the caller owns the transaction (the invalidation and the audit
record wait for its commit, and are dropped on a rollback:
`app/services/cache_invalidation.py`).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from fastapi import HTTPException
from sqlalchemy.orm import Session
from ulid import ULID

from app.api.v1.models.admin.in_use import in_use
from app.api.v1.models.admin.llm_model import LLModelCreate, LLModelUpdate
from app.constants.proxy import gateway_service_api_key, proxy_internal_url
from app.constants.tenant import TenantResourceTypes
from app.core.logging_system import BrutorLogger
from app.core.sync_bridge import block_on
from app.database.models.llm_model import LLModel
from app.database.models.resource_group import resource_group_llm_models
from app.middleware.trusted_proxies import client_ip
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services.first_party_http import first_party_async_client
from app.services.keyring.context import Row
from app.services.llm.model.llm_access_service import DEFAULT_GROUP_SENTINEL, LLMAccessService
from app.services.tenant.tenant_service import TenantService


#: The `supports_*` flags a routing group's `required_capabilities` read, with
#: the value a model has when a create does not say.
_CAPABILITY_FLAG_DEFAULTS = {"supports_streaming": True, "supports_function_calling": False, "supports_vision": False}


def find(db: Session, tenant_id: str, model_id: str) -> Optional[LLModel]:
    return db.query(LLModel).filter(LLModel.id == model_id, LLModel.tenant_id == tenant_id).first()


def find_by_name(db: Session, tenant_id: str, name: str) -> Optional[LLModel]:
    return db.query(LLModel).filter(LLModel.tenant_id == tenant_id, LLModel.name == name).first()


# ── Fallback chains ────────────────────────────────────────────────────────


def fallback_targets(db: Session, tenant_id: str, entry: Any) -> List[LLModel]:
    """The models an entry of a fallback chain names, as the gateway
    resolves it (`llm_router::resolve_fallback_chain`): a model by id, else
    the models of that `model_name`."""
    if not isinstance(entry, str) or not entry:
        return []
    row = find(db, tenant_id, entry)
    if row is not None:
        return [row]
    return db.query(LLModel).filter(LLModel.tenant_id == tenant_id, LLModel.model_name == entry).order_by(LLModel.name).all()


def fallback_graph(db: Session, tenant_id: str) -> Dict[str, List[str]]:
    """Every model's fallback chain, resolved: model id -> the ids its chain
    names, in order."""
    rows = db.query(LLModel.id, LLModel.model_name, LLModel.fallback_models).filter(LLModel.tenant_id == tenant_id).all()
    ids = {r.id for r in rows}
    by_model_name: Dict[str, List[str]] = {}
    for r in rows:
        by_model_name.setdefault(r.model_name, []).append(r.id)
    graph: Dict[str, List[str]] = {}
    for r in rows:
        out: List[str] = []
        for entry in r.fallback_models if isinstance(r.fallback_models, list) else []:
            if not isinstance(entry, str):
                continue
            out += [entry] if entry in ids else sorted(by_model_name.get(entry, []))
        graph[r.id] = out
    return graph


def _require_acyclic_chain(db: Session, tenant_id: str, model_id: str, name: str, fallback_models: Any) -> None:
    """Refuse (422) a fallback chain that leads back to the model itself,
    directly or through the chains of the models it names: a model is
    never its own fallback."""
    graph = fallback_graph(db, tenant_id)
    graph[model_id] = [t.id for e in (fallback_models or []) for t in fallback_targets(db, tenant_id, e)]
    names = dict(db.query(LLModel.id, LLModel.name).filter(LLModel.tenant_id == tenant_id).all())
    names[model_id] = name
    path: List[str] = [model_id]
    seen = set()

    def walk(node: str) -> Optional[List[str]]:
        for nxt in graph.get(node, []):
            if nxt == model_id:
                return path + [nxt]
            if nxt in seen:
                continue
            seen.add(nxt)
            path.append(nxt)
            found = walk(nxt)
            if found:
                return found
            path.pop()
        return None

    cycle = walk(model_id)
    if cycle:
        raise HTTPException(
            status_code=422,
            detail="fallback_models: the chain leads back to this model ("
            + " -> ".join(names.get(i, i) for i in cycle) + "): a model is never its own fallback",
        )


def resolve_provider_id(
    db: Session,
    tenant_id: str,
    *,
    provider_id: Optional[str],
    provider: Optional[str],
) -> str:
    """Resolve a model row's `provider_id`.

    Providers are first-class entities. The admin
    endpoint accepts EITHER `provider_id` (preferred — admin UI
    dropdown emits this) OR the legacy `provider` slug. This
    helper normalises both into a `provider_id`, looking up the
    slug in `llm_providers` if needed and lazy-creating the row
    via `upsert_provider_for_key` for slugs we haven't seen.

    Raises HTTPException(400) if neither field is set; raises
    HTTPException(404) if `provider_id` is supplied but doesn't
    map to a row in this tenant.
    """
    from app.database.init_llm_providers import upsert_provider_for_key
    from app.database.models.llm_provider import LlmProvider

    if provider_id:
        row = (
            db.query(LlmProvider)
            .filter(
                LlmProvider.tenant_id == tenant_id,
                LlmProvider.id == provider_id,
            )
            .first()
        )
        if row is None:
            raise HTTPException(
                status_code=404,
                detail=f"Provider {provider_id!r} not found",
            )
        return row.id

    if not provider:
        raise HTTPException(
            status_code=400,
            detail=(
                "Either `provider_id` or `provider` (legacy slug) "
                "must be supplied."
            ),
        )

    row = upsert_provider_for_key(
        db, tenant_id=tenant_id, key=provider.lower(),
        is_system=False,
    )
    return row.id


# Model fields that hold a credential: `provider_config` carries a
# provider's own (AWS keys, a service-account document).
_SECRET_FIELDS = frozenset({"api_key", "provider_config"})


def _require_destination(
    db: Session,
    *,
    provider_id: str,
    mode: Optional[str],
    model_name: Optional[str],
    api_url: Optional[str],
) -> None:
    """Refuse (422) a row the gateway would refuse every request for: no
    `api_url` and a provider it knows no base URL of for the row's mode
    or an Amazon Bedrock model it does not
    implement in the row's mode. `app/services/llm/destination.py`."""
    from app.database.models.llm_provider import LlmProvider
    from app.services.llm.destination import destination_problem

    provider = db.get(LlmProvider, provider_id)
    problem = destination_problem(
        provider.key if provider is not None else None, mode, model_name, api_url
    )
    if problem:
        raise HTTPException(status_code=422, detail=problem)


def _require_tenant_limits(mode: Optional[str], limits: Any) -> None:
    """Refuse (422) tenant-wide limits that are not the closed limits
    document of the mode the row will have
    (`limits_documents.model_tenant_limits`): an update that changes only
    the mode is held to it as much as one that changes the limits."""
    from app.api.v1.models.admin import limits_documents

    problem = limits_documents.model_tenant_limits_problem(mode or "chat", limits)
    if problem:
        raise HTTPException(status_code=422, detail=f"tenant_limits: {problem}")


def _require_tenant_governance(mode: Optional[str], governance: Any) -> None:
    """Refuse (422) tenant-wide governance that is not the closed governance
    document of the mode the row will have
    (`governance_documents.model_tenant_governance`)."""
    from app.api.v1.models.admin import governance_documents

    problem = governance_documents.model_tenant_governance_problem(mode or "chat", governance)
    if problem:
        raise HTTPException(status_code=422, detail=f"tenant_governance: {problem}")


def _provider_key(db: Session, provider_id: Optional[str]) -> Optional[str]:
    from app.database.models.llm_provider import LlmProvider

    provider = db.get(LlmProvider, provider_id) if provider_id else None
    return provider.key if provider is not None else None


def _stored_provider_config(
    db: Session, encryption_service: Any, *, provider_id: Optional[str], config: Optional[dict],
    model_id: str, tenant_id: str,
) -> Optional[str]:
    """`config` as the row `model_id` stores it: encrypted JSON sealed for
    the row, or None for no config.

    Refuses a config the gateway could not use for the row's provider (422;
    `app/services/llm/provider_config.py`), and any config where there is no
    encryption service to store it with (503)."""
    import json

    from app.services.llm import provider_config as provider_config_rules

    if not config:
        return None
    problem = provider_config_rules.problem(_provider_key(db, provider_id), config)
    if problem:
        raise HTTPException(status_code=422, detail=problem)
    if encryption_service is None:
        raise HTTPException(
            status_code=503,
            detail=(
                "provider_config cannot be stored: this control plane has no encryption service "
                "(ENCRYPTION_KEY), and a cloud credential is never stored in clear. Nothing was saved."
            ),
        )
    return encryption_service.seal_row(provider_config_rules.model_row(model_id, tenant_id), json.dumps(config))


def _stored_api_key(encryption_service: Any, api_key: Any, model_id: str, tenant_id: str) -> Any:
    """`api_key` as the row `model_id` stores it: encrypted for the row.
    Empty stays as it is (no key). Refused where there is nothing to
    encrypt it with (503)."""
    if not api_key:
        return api_key
    if encryption_service is None:
        raise HTTPException(
            status_code=503,
            detail=(
                "api_key cannot be stored: this control plane has no encryption service "
                "(ENCRYPTION_KEY), and a credential is never stored in clear. Nothing was saved."
            ),
        )
    return encryption_service.seal_row(Row("llm_model", "api_key", model_id, tenant_id), api_key)


def _run_save_checks(provider: Optional[str], row: dict) -> None:
    """What an extension asks of a row that is about to be saved
    (`LLM_MODEL_SAVE_CHECKS`): a hook refuses by raising `HTTPException`."""
    from app.composition.hooks import HOOKS, LLM_MODEL_SAVE_CHECKS

    for check in HOOKS.all(LLM_MODEL_SAVE_CHECKS):
        check(provider=provider, row=row)


def _require_forwardable(
    db: Session,
    tenant_id: str,
    *,
    provider: Optional[str],
    model_name: Optional[str],
    mode: Optional[str],
    routing_group_id: Optional[str],
    fallback_models: Any,
    check_member: bool,
    check_chain: bool,
    provider_id: Optional[str] = None,
    retire_date: Any = None,
) -> None:
    """Refuse (422) a row the gateway would drop where this save puts it:
    a member of a routing group, or an entry of the row's own fallback
    chain, that the forwarder has no backend for
    (`app/services/llm/forward_candidates.py`) or that the gateway does
    not serve at all: a retired model, or one of a disabled provider
    (`app/services/llm/availability.py`)."""
    from app.services.llm import availability, forward_candidates

    problem = None
    if check_member and routing_group_id:
        not_served = availability.not_served_reason(
            retire_date=retire_date,
            provider_enabled=availability.provider_enabled(db, provider_id),
            mode=mode,
        )
        problem = forward_candidates.member_problem(provider, model_name, mode, not_served)
    if not problem and check_chain and fallback_models:
        problem = forward_candidates.fallback_problem(db, tenant_id, fallback_models, mode, "fallback_models")
    if problem:
        raise HTTPException(status_code=422, detail=problem)


def _require_cloud_credential(
    provider: Optional[str],
    *,
    model_name: Optional[str],
    api_url: Optional[str],
    api_key: Any,
    config: Optional[dict],
    enabled: bool,
    auth_type: Optional[str] = None,
    mode: Optional[str] = None,
    check_auth_type: bool = True,
) -> None:
    """Refuse (422) a cloud row the gateway would refuse at dispatch for
    its credential: one carrying an `api_key`, which the gateway reads
    nowhere on such a row, and an enabled one without its own
    credential, or on Vertex AI without a project; a Google row with a
    service account that is no Speech-to-Text row.
    `app/services/llm/provider_config.py`."""
    from app.services.llm import provider_config as provider_config_rules

    problem = provider_config_rules.api_key_problem(provider, api_key)
    if not problem and check_auth_type:
        problem = provider_config_rules.auth_type_problem(provider, auth_type, mode)
    if not problem and enabled:
        problem = provider_config_rules.enabled_row_problem(
            provider, model_name, api_url, config, auth_type=auth_type, mode=mode
        )
    if problem:
        raise HTTPException(status_code=422, detail=problem)


async def sync_invalidate_proxy_model_cache(model_id: str, tenant_id: str) -> None:
    """
    Synchronously instruct the Rust proxy to drop its in-memory
    ModelCache entry for the given model and clear the tenant's
    group cache.

    Called from the admin endpoints that mutate an llm_model row
    (update, copy) so that immediately-following admin actions
    (notably the "Test Connection" button firing right after a save)
    always see the fresh row with the new api_key instead of a
    stale cache hit. Redis pub/sub still fans out to any other pods
    asynchronously.

    Best-effort: timeouts and 4xx/5xx propagate to the caller as
    exceptions so the caller can log them but NOT fail the admin
    request — the DB write has already succeeded and the Redis
    pub/sub will eventually converge.
    """
    proxy_url = proxy_internal_url()
    headers = {
        "Content-Type": "application/json",
        "X-Tenant-ID": tenant_id,
    }
    key = gateway_service_api_key()
    if key:
        headers["Authorization"] = f"Bearer {key}"
        headers["X-API-Key"] = key

    url = f"{proxy_url}/v1/proxy/llm/admin/{model_id}/invalidate-cache"
    async with first_party_async_client("core-gateway", timeout=3.0) as client:
        resp = await client.post(url, headers=headers)
        resp.raise_for_status()


def drop_proxy_model_cache(model_id: str, tenant_id: str, logger: BrutorLogger) -> None:
    """After the commit: have the canonical proxy drop the model at once
    (`sync_invalidate_proxy_model_cache`), best effort; the pub/sub
    invalidation published at the commit reaches every other pod."""
    try:
        block_on(sync_invalidate_proxy_model_cache(model_id, tenant_id))
    except Exception as inv_err:  # noqa: BLE001 — best-effort
        logger.warning(
            "Synchronous proxy cache invalidation failed (pub/sub still issued)",
            context={"model_id": model_id, "tenant_id": tenant_id, "error": str(inv_err)},
        )


def create(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, model_data: LLModelCreate,
           audit: Any, logger: BrutorLogger, encryption_service: Any) -> LLModel:
    """Create a model; 400 for a name the tenant has, 422 for a row the
    gateway would refuse, 503 for a credential nothing can seal."""
    admin_id = admin.id
    TenantService.check_feature_access(db, tenant_id, 'models')
    TenantService.check_quota(db, tenant_id, TenantResourceTypes.LLM_MODELS)
    # Check for duplicate names within tenant
    existing = db.query(LLModel).filter(
        LLModel.tenant_id == tenant_id,
        LLModel.name == model_data.name
    ).first()

    if existing:
        raise HTTPException(
            status_code=400,
            detail=f"LLM with name '{model_data.name}' already exists"
        )

    # Create model with all fields
    model_fields = model_data.model_dump(exclude={'group_ids'})

    # Resolve `provider_id` from either the FK the admin UI
    # sends or the legacy slug. Drop the legacy slug from
    # the splat — the LLModel constructor doesn't accept it.
    resolved_provider_id = resolve_provider_id(
        db,
        tenant_id,
        provider_id=model_fields.pop("provider_id", None),
        provider=model_fields.pop("provider", None),
    )
    model_fields["provider_id"] = resolved_provider_id

    _require_destination(
        db,
        provider_id=resolved_provider_id,
        mode=model_fields.get("mode"),
        model_name=model_fields.get("model_name"),
        api_url=model_fields.get("api_url"),
    )
    _require_tenant_limits(model_fields.get("mode"), model_fields.get("tenant_limits"))
    _require_tenant_governance(model_fields.get("mode"), model_fields.get("tenant_governance"))

    # Mode-consistency gate before building the row.
    # Same invariant as `update_llm`: a model going into a
    # routing group must share the group's declared mode.
    # Validating pre-construction means we don't run the
    # encryption / DB insert work for a request that's
    # going to 400 anyway.
    from app.services.llm.router.llm_router_service import LLMRouterService
    try:
        LLMRouterService.assert_model_mode_matches_group(
            db=db,
            tenant_id=tenant_id,
            routing_group_id=model_fields.get("routing_group_id"),
            model_mode=model_fields.get("mode"),
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    from app.services import routing_groups

    routing_groups.require_member_capabilities(
        db, tenant_id, model_fields.get("routing_group_id"), model_fields.get("name") or "",
        {f: model_fields.get(f, default) for f, default in _CAPABILITY_FLAG_DEFAULTS.items()})

    # A cloud row: no `api_key`, and its own credential if it is
    # enabled. Before anything is encrypted or stored.
    provider_key = _provider_key(db, resolved_provider_id)
    from app.services.llm import provider_config as provider_config_rules

    config_problem = provider_config_rules.problem(provider_key, model_fields.get('provider_config'))
    if config_problem:
        raise HTTPException(status_code=422, detail=config_problem)
    _require_cloud_credential(
        provider_key,
        model_name=model_fields.get("model_name"),
        api_url=model_fields.get("api_url"),
        api_key=model_fields.get("api_key"),
        config=model_fields.get("provider_config"),
        enabled=bool(model_fields.get("enabled", True)),
        auth_type=model_fields.get("auth_type"),
        mode=model_fields.get("mode"),
    )

    _run_save_checks(provider_key, {"supports_batch": model_fields.get("supports_batch")})
    _require_forwardable(
        db,
        tenant_id,
        provider=provider_key,
        model_name=model_fields.get("model_name"),
        mode=model_fields.get("mode"),
        routing_group_id=model_fields.get("routing_group_id"),
        fallback_models=model_fields.get("fallback_models"),
        check_member=True,
        check_chain=True,
        provider_id=resolved_provider_id,
        retire_date=model_fields.get("retire_date"),
    )

    # `llm-` prefix matches the seed + kserve-poller + catalog
    # formats so operators and tooling can scan IDs without having
    # to juggle multiple shapes. Chosen first: the row's secrets are
    # sealed for it.
    model_id = f"llm-{ULID()}"
    if model_fields.get("fallback_models"):
        _require_acyclic_chain(db, tenant_id, model_id, model_data.name, model_fields["fallback_models"])

    # Encrypt api_key at rest
    model_fields['api_key'] = _stored_api_key(
        encryption_service, model_fields.get('api_key'), model_id, tenant_id
    )

    # `provider_config` at rest: validated for the row's provider,
    # then JSON, encrypted. Refused where it cannot be encrypted.
    model_fields['provider_config'] = _stored_provider_config(
        db,
        encryption_service,
        provider_id=resolved_provider_id,
        config=model_fields.get('provider_config'),
        model_id=model_id,
        tenant_id=tenant_id,
    )

    model = LLModel(
        id=model_id,
        tenant_id=tenant_id,
        **model_fields,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc)
    )

    db.add(model)
    db.flush()

    # Bind the model to its groups. No group named (absent, null or
    # []) is the tenant's Default group, as the request model
    # documents; explicit ids are taken as given ('default' is the
    # sentinel for the Default group).
    effective_group_ids = LLMAccessService.resolve_group_ids(
        db, model_data.group_ids or [DEFAULT_GROUP_SENTINEL], tenant_id
    )

    LLMAccessService.assign_model_to_groups(
        db=db,
        model_id=model.id,
        group_ids=effective_group_ids,
        tenant_id=tenant_id
    )
    if model.routing_group_id:
        # A new member of a routing group: bound wherever the group is.
        from app.services import routing_group_bindings

        routing_group_bindings.sync(db, tenant_id, request=request, actor=str(admin_id))

    logger.info("LLM created", context={
        "model_id": model.id,
        "tenant_id": tenant_id,
        "admin_id": admin_id,
        "model_name": model.name,
        "provider_id": model.provider_id,
        "provider": model.provider.key if model.provider else None,
        "group_ids": effective_group_ids,
        "auto_default": not model_data.group_ids
    })

    # Audit success
    audit.log(
        action="llm_create",
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=TenantResourceTypes.LLM_MODELS.value,
        resource_id=model.id,
        details={
            "model_name": model.name,
            # Slug from the provider relationship.
            "provider": model.provider.key if model.provider else None,
            "model_name_value": model.model_name,
            "group_ids": effective_group_ids
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    # The pub/sub invalidation, published at the commit; the caller drops
    # the canonical proxy's entry after it (`drop_proxy_model_cache`).
    block_on(invalidate_proxy_cache(request, "model", tenant_id, model.id, "create"))
    return model


def update(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, model: LLModel,
           model_data: LLModelUpdate, audit: Any, logger: BrutorLogger, encryption_service: Any,
           *, replace_provider_config: bool = False) -> LLModel:
    """Set the fields `model_data` carries. `provider_config` is a patch of
    what is stored (a key present replaces, a key sent as null removes, a key
    absent is kept), or with `replace_provider_config` the whole value."""
    admin_id = admin.id
    model_id = model.id
    # The model quota counts enabled rows: switching a row on is
    # one more of them, and is asked as a creation is.
    if model_data.enabled is True and not model.enabled:
        TenantService.check_quota(db, tenant_id, TenantResourceTypes.LLM_MODELS)

    # Check for duplicate names if name is being changed
    if model_data.name and model_data.name != model.name:
        existing = db.query(LLModel).filter(
            LLModel.tenant_id == tenant_id,
            LLModel.name == model_data.name,
            LLModel.id != model_id
        ).first()

        if existing:
            raise HTTPException(
                status_code=400,
                detail=f"LLM with name '{model_data.name}' already exists"
            )
        # An llm_call grant naming the model by its name would match nothing.
        from app.services import named_rules

        named_rules.refuse_if_named(f"model {model.name!r}", "rename",
                                    named_rules.model(db, tenant_id, model.name))

    # Track changes for audit
    changes = {}

    # Update all fields
    # Use exclude_unset to allow empty strings and None values
    # Exclude group_ids as it's handled separately
    update_data = model_data.model_dump(exclude_unset=True, exclude={'group_ids'})

    # `provider` is a relationship to LlmProvider,
    # not a string column. The admin UI still serialises the
    # slug (and may eventually emit `provider_id` from the new
    # dropdown). Translate either into a `provider_id` and drop
    # the legacy keys before the generic setattr loop — passing
    # a string into `setattr(model, "provider", "openai")` would
    # try to assign it as the relationship object and crash.
    incoming_provider_id = update_data.pop("provider_id", None)
    incoming_provider_slug = update_data.pop("provider", None)
    if incoming_provider_id is not None or incoming_provider_slug is not None:
        resolved_provider_id = resolve_provider_id(
            db,
            tenant_id=tenant_id,
            provider_id=incoming_provider_id,
            provider=incoming_provider_slug,
        )
    else:
        resolved_provider_id = model.provider_id

    if "mode" in update_data or "tenant_limits" in update_data:
        _require_tenant_limits(
            update_data["mode"] if "mode" in update_data else model.mode,
            update_data["tenant_limits"] if "tenant_limits" in update_data else model.tenant_limits,
        )
    if "mode" in update_data or "tenant_governance" in update_data:
        _require_tenant_governance(
            update_data["mode"] if "mode" in update_data else model.mode,
            update_data["tenant_governance"] if "tenant_governance" in update_data else model.tenant_governance,
        )

    # The row as it will be: it has a destination, or it is not
    # saved. Checked before anything is set on the row.
    _require_destination(
        db,
        provider_id=resolved_provider_id,
        mode=update_data["mode"] if "mode" in update_data else model.mode,
        model_name=(
            update_data["model_name"] if "model_name" in update_data else model.model_name
        ),
        api_url=update_data["api_url"] if "api_url" in update_data else model.api_url,
    )

    # `provider_config` is a patch of what is stored: a key present replaces, a key sent as null
    # removes, a key absent is kept; null itself clears the value.
    # What is validated is the result, for the provider the row
    # will have. Decided before anything is set on the row.
    from app.services.llm import provider_config as provider_config_rules

    # The config the row will have, in clear, for the cloud rule
    # below: what is stored unless this update changes it.
    final_config = None
    config_known = True
    if "provider_config" not in update_data or update_data["provider_config"] is not None:
        final_config = provider_config_rules.read(
            model.provider_config, encryption_service,
            provider_config_rules.model_row(model.id, model.tenant_id),
        )
        config_known = final_config is not None or not model.provider_config

    if update_data.get("provider_config") is not None:
        if model.provider_config and encryption_service is None:
            # Refused below: nothing can be stored without it.
            stored_config = None
        else:
            stored_config = provider_config_rules.read(
                model.provider_config, encryption_service,
                provider_config_rules.model_row(model.id, model.tenant_id),
            )
            if model.provider_config and stored_config is None and not replace_provider_config:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "provider_config: the stored value cannot be read with this control plane's "
                        "encryption key, so it cannot be changed key by key. Send "
                        "provider_config: null to clear it, then the whole value."
                    ),
                )
        merged_config = (
            dict(update_data["provider_config"]) if replace_provider_config
            else provider_config_rules.merge(stored_config, update_data["provider_config"])
        )
        final_config, config_known = merged_config, True
        if merged_config == (stored_config or {}) and model.provider_id == resolved_provider_id:
            # Nothing changes: the stored bytes stay as they are.
            del update_data["provider_config"]
        else:
            update_data["provider_config"] = _stored_provider_config(
                db, encryption_service, provider_id=resolved_provider_id, config=merged_config,
                model_id=model.id, tenant_id=model.tenant_id,
            )
    elif resolved_provider_id != model.provider_id and model.provider_config:
        # The row moves to another provider with the config it has.
        problem = provider_config_rules.problem(
            _provider_key(db, resolved_provider_id),
            provider_config_rules.read(
            model.provider_config, encryption_service,
            provider_config_rules.model_row(model.id, model.tenant_id),
        ),
        )
        if problem and "provider_config" not in update_data:
            raise HTTPException(status_code=422, detail=problem)

    # A cloud row as it will be: no `api_key`, and its own
    # credential if it is enabled. Asked when the update touches
    # what the answer depends on, so that a row from before the
    # rule can still be described, grouped or switched off; and
    # not asked of a stored config this process cannot read.
    final = lambda field: update_data[field] if field in update_data else getattr(model, field)  # noqa: E731
    if "allowed_fails" in update_data or "cooldown_time" in update_data:
        from app.api.v1.models.admin.llm_model import circuit_breaker_pair_problem

        pair_problem = circuit_breaker_pair_problem(final("allowed_fails"), final("cooldown_time"))
        if pair_problem:
            raise HTTPException(status_code=422, detail=pair_problem)
    final_provider = _provider_key(db, resolved_provider_id)
    moves = resolved_provider_id != model.provider_id
    touched = moves or any(
        field in update_data
        for field in ("provider_config", "enabled", "model_name", "api_url", "auth_type", "mode")
    )
    _require_cloud_credential(
        final_provider,
        model_name=final("model_name"),
        api_url=final("api_url"),
        api_key=final("api_key") if (moves or "api_key" in update_data) else None,
        config=final_config,
        enabled=bool(final("enabled")) and touched and config_known,
        auth_type=final("auth_type"),
        mode=final("mode"),
        check_auth_type=moves or "auth_type" in update_data or "mode" in update_data,
    )

    if moves or "supports_batch" in update_data:
        _run_save_checks(final_provider, {"supports_batch": final("supports_batch")})

    stored_api_key = _stored_api_key(encryption_service, update_data.get("api_key"), model.id, model.tenant_id)

    # Where the row will be forwarded to: asked when the update
    # changes what the row is or where it is put.
    what_changes = moves or "model_name" in update_data or "mode" in update_data
    _require_forwardable(
        db,
        tenant_id,
        provider=final_provider,
        model_name=final("model_name"),
        mode=final("mode"),
        routing_group_id=final("routing_group_id"),
        fallback_models=final("fallback_models"),
        check_member=what_changes or "routing_group_id" in update_data or "retire_date" in update_data,
        check_chain="mode" in update_data or "fallback_models" in update_data,
        provider_id=resolved_provider_id,
        retire_date=final("retire_date"),
    )
    if update_data.get("fallback_models"):
        _require_acyclic_chain(db, tenant_id, model.id, final("name"), update_data["fallback_models"])

    if resolved_provider_id != model.provider_id:
        changes["provider_id"] = {
            "old": model.provider_id,
            "new": resolved_provider_id,
        }
        model.provider_id = resolved_provider_id

    # A member keeps the capabilities its group requires: joining a group,
    # or turning a flag off while in one, is refused (`required_capabilities`).
    if "routing_group_id" in update_data or any(f in update_data for f in _CAPABILITY_FLAG_DEFAULTS):
        from app.services import routing_groups

        routing_groups.require_member_capabilities(
            db, tenant_id, final("routing_group_id"), final("name"),
            {f: final(f) for f in _CAPABILITY_FLAG_DEFAULTS})

    # Mode-consistency gate for routing-group membership.
    # Only fires when the patch actually touches `mode` or
    # `routing_group_id` — otherwise an unrelated PATCH on
    # a legacy row (whose persisted pair pre-dates this
    # column and may already mismatch) would be blocked
    # forever. The validator's job is to prevent NEW
    # mismatches, not retro-validate pre-existing rows.
    #
    # When the patch DOES touch one of these fields, we
    # compute the post-update pair from incoming ∪
    # existing values — both fields can change in the
    # same PATCH and we need the final combination.
    #
    # Detach (routing_group_id None / empty) is always
    # accepted: the helper short-circuits on falsy
    # routing_group_id, which is also the operator's
    # escape hatch out of a legacy mismatch.
    touches_mode_or_group = (
        "mode" in update_data or "routing_group_id" in update_data
    )
    if touches_mode_or_group:
        from app.services.llm.router.llm_router_service import LLMRouterService
        post_update_routing_group_id = (
            update_data["routing_group_id"]
            if "routing_group_id" in update_data
            else model.routing_group_id
        )
        # Treat "" as None so the frontend can submit an
        # empty-string detach without hitting the
        # validator's "not found" branch.
        if post_update_routing_group_id == "":
            post_update_routing_group_id = None
        post_update_mode = (
            update_data["mode"] if "mode" in update_data else model.mode
        )
        try:
            LLMRouterService.assert_model_mode_matches_group(
                db=db,
                tenant_id=tenant_id,
                routing_group_id=post_update_routing_group_id,
                model_mode=post_update_mode,
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    for field, value in update_data.items():
        if hasattr(model, field):
            # Encrypt api_key at rest (encrypted, or refused, before
            # anything was set on the row: `stored_api_key`).
            if field == 'api_key':
                value = stored_api_key

            # `provider_config` was merged, validated and
            # encrypted above.

            old_value = getattr(model, field)
            # Allow empty strings - they're valid values
            if old_value != value:
                # A credential is never in the audit record, in
                # clear or as stored: that it changed is.
                secret = field in _SECRET_FIELDS
                changes[field] = {"old": "[REDACTED]" if secret else old_value,
                                  "new": "[REDACTED]" if secret else value}
                setattr(model, field, value)

    model.updated_at = datetime.now(timezone.utc)
    if "routing_group_id" in update_data:
        # A model that leaves a group leaves its tier map: the gateway would
        # otherwise route a complexity tier to a model outside the group.
        from app.services import routing_groups

        dropped = routing_groups.drop_member_tiers(db, tenant_id, model.id, keep_group=model.routing_group_id)
        if dropped:
            changes["routing_group_tiers"] = {"removed": dropped}

    # Handle group assignments only if explicitly included in request
    # Using model_fields_set ensures we don't accidentally clear groups
    # when the frontend sends an update without group_ids
    if 'group_ids' in model_data.model_fields_set:
        LLMAccessService.assign_model_to_groups(
            db=db,
            model_id=model.id,
            group_ids=model_data.group_ids if model_data.group_ids is not None else [],
            tenant_id=tenant_id
        )
        changes['group_ids'] = {"new": model_data.group_ids}

    db.flush()
    if "routing_group_id" in update_data or 'group_ids' in model_data.model_fields_set:
        # Joined or left a routing group, or its group rows were rewritten:
        # the members bound through routing groups follow
        # (`app/services/routing_group_bindings.py`).
        from app.services import routing_group_bindings

        routing_group_bindings.sync(db, tenant_id, request=request, actor=str(admin_id))

    logger.info("LLM updated", context={
        "model_id": model_id,
        "tenant_id": tenant_id,
        "admin_id": admin_id,
        "changes": list(changes.keys())
    })

    # Audit success
    audit.log(
        action="llm_update",
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=TenantResourceTypes.LLM_MODELS.value,
        resource_id=model_id,
        details={
            "model_name": model.name,
            "changes": changes
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    # The pub/sub invalidation, published at the commit; the caller drops
    # the canonical proxy's entry after it (`drop_proxy_model_cache`): an
    # immediately following "Test Connection" must see the new row.
    block_on(invalidate_proxy_cache(request, "model", tenant_id, model_id, "update"))
    return model


def delete(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, model: LLModel,
           audit: Any, logger: BrutorLogger, *, keep_groups: Iterable[str] = ()) -> None:
    """Delete a model; 409 for a routing-group model, one in a resource
    group besides Default, one in another model's fallback chain, one a
    routing group's fallback lists name (but those in `keep_groups`,
    deleted with it), or a member of a routing group."""
    admin_id = admin.id
    model_id = model.id
    server_name = model.name
    # Slug from the provider relationship.
    server_provider = model.provider.key if model.provider else None

    # An llm_call grant naming the model by its name would match nothing.
    from app.services import named_rules

    named_rules.refuse_if_named(f"model {server_name!r}", "delete", named_rules.model(db, tenant_id, server_name))

    # ── Guard: virtual routing models are managed by the router ──
    if model.is_routing:
        msg = (
            f"Model \"{server_name}\" is a virtual routing-group model. "
            f"Delete the routing group instead."
        )
        logger.warning("Cannot delete virtual routing-group model", context={
            "model_id": model_id, "model_name": server_name,
            "tenant_id": tenant_id, "reason": msg
        })
        raise HTTPException(status_code=409, detail=msg)

    # ── Guard: model still assigned to resource groups ──
    # Get the groups this model is assigned to
    assigned_groups = db.query(
        resource_group_llm_models.c.resource_group_id
    ).filter(
        resource_group_llm_models.c.llm_model_id == model_id
    ).all()

    assigned_group_ids = [row[0] for row in assigned_groups]

    if assigned_group_ids:
        # Resolve the Default group to distinguish it from real groups
        try:
            real_default_id = LLMAccessService.resolve_default_group_id(db, tenant_id)
        except ValueError:
            real_default_id = None

        # Non-Default groups assigned to this model
        non_default_groups = [
            gid for gid in assigned_group_ids
            if gid != real_default_id
        ]

        if non_default_groups:
            # Model is in non-Default groups → block deletion
            msg = (
                f"Cannot delete model \"{server_name}\": still assigned to "
                f"{len(non_default_groups)} resource group(s) besides Default. "
                f"Remove the model from all non-Default resource groups first."
            )
            logger.warning("Cannot delete model - non-default resource groups assigned", context={
                "model_id": model_id, "model_name": server_name,
                "tenant_id": tenant_id,
                "non_default_group_count": len(non_default_groups),
                "reason": msg
            })
            raise HTTPException(status_code=409, detail=msg)

        # Only Default group → auto-disassociate before deletion
        db.query(resource_group_llm_models).filter(
            resource_group_llm_models.c.llm_model_id == model_id
        ).delete(synchronize_session=False)
        # The rows are gone: a loaded `resource_groups` must not delete them again.
        db.expire(model, ["resource_groups"])

    # ── Guard: model still in another model's fallback chain ──
    referrers = [i for i, chain in fallback_graph(db, tenant_id).items() if i != model_id and model_id in chain]
    fallback_of = (db.query(LLModel).filter(LLModel.tenant_id == tenant_id, LLModel.id.in_(referrers))
                   .order_by(LLModel.name).all() if referrers else [])
    if fallback_of:
        raise in_use(
            f"Cannot delete model \"{server_name}\": it is in the fallback chain of {len(fallback_of)} "
            "model(s). Remove it from their fallback chains first.",
            models=fallback_of,
        )

    # ── Guard: model still a fallback of a routing group ──
    from app.services import routing_groups

    skip = set(keep_groups)
    groups = [g for g in routing_groups.fallback_referrers(db, tenant_id, model_id) if g.id not in skip]
    if groups:
        raise in_use(
            f"Cannot delete model \"{server_name}\": it is a fallback of {len(groups)} routing group(s). Remove it "
            "from their fallback lists first.",
            routing_groups=groups,
        )

    # ── Guard: model still belongs to a routing group ──
    if model.routing_group_id:
        msg = (
            f"Cannot delete model \"{server_name}\": still assigned to "
            f"routing group \"{model.routing_group_id}\". Remove the model "
            f"from the routing group first."
        )
        logger.warning("Cannot delete model - routing group assigned", context={
            "model_id": model_id, "model_name": server_name,
            "tenant_id": tenant_id,
            "routing_group_id": model.routing_group_id,
            "reason": msg
        })
        raise HTTPException(status_code=409, detail=msg)

    db.delete(model)
    db.flush()

    logger.info("LLM deleted", context={
        "model_id": model_id,
        "tenant_id": tenant_id,
        "admin_id": admin_id,
        "model_name": server_name
    })

    # Audit deletion
    audit.log(
        action="llm_delete",
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=TenantResourceTypes.LLM_MODELS.value,
        resource_id=model_id,
        details={
            "model_name": server_name,
            "provider": server_provider
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    # Invalidate proxy cache
    block_on(invalidate_proxy_cache(request, "model", tenant_id, model_id, "delete"))
