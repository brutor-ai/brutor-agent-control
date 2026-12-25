# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The writes of a guardrail configuration: create, update, delete and the
group bindings.

One write path for every way a change arrives: the admin API
(`/v1/admin/guardrails/configs`) and configuration as code
(`/v1/admin/config/apply`) both call these, so the feature gate, the
provider-completeness gate, the surfaces a save may name, the revision, the
sealing of every provider secret, the audit record and the proxy-cache
invalidation are the same. A function flushes and audits; the caller owns
the transaction (the invalidation is published after its commit, and
dropped on a rollback: `app/services/cache_invalidation.py`).

`keep_omitted_secrets` is the one difference between the two callers. The
admin API answers without secrets, so a form saves an unchanged provider
without them and they are kept (`provider_secrets.keep_omitted`). A
configuration document states every secret a provider has (by reference),
so a secret it does not state is not stored: configuration as code passes
False.
"""

from __future__ import annotations

from typing import Any, List, Optional

from fastapi import HTTPException
from sqlalchemy.orm import Session
from ulid import ULID

from app.api.v1.models.admin.guardrail import (
    GuardrailBuiltinConfig,
    GuardrailBuiltinResponse,
    GuardrailConfigResponse,
    GuardrailGroupInfo,
    GuardrailJailbreakResponse,
    GuardrailPiiResponse,
    GuardrailPromptInjectionResponse,
    GuardrailProviderResponse,
    GuardrailSecretsResponse,
    GuardrailSurfaceResponse,
    GuardrailToxicContentResponse,
    GuardrailConfigCreateRequest,
    GuardrailConfigUpdate,
    refuse_surfaces_not_kept,
)
from app.constants.tenant import TenantResourceTypes
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.core.sync_bridge import block_on
from app.database.models.guardrail_config import (
    ALL_SURFACES,
    DEFAULT_SECRETS_CATEGORIES,
    INPUT_SURFACES,
    LLM_MCP_SURFACES,
    GuardrailConfig,
)
from app.database.models.mcp_server import MCPServer
from app.database.models.resource_group import ResourceGroup
from app.middleware.trusted_proxies import client_ip
from app.services import policy_revisions
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services.guardrails import provider_secrets
from app.services.keyring.context import Row
from app.services.oauth.encryption_service import EncryptionService, has_ciphertext_shape
from app.services.policy_revisions import GUARDRAIL_CONFIG, StaleRevision
from app.services.tenant.tenant_service import TenantService
from app.services.tenant_references import require_in_tenant


def stored_secret_unreadable(field: str) -> Refusal:
    """The stored secret of a saved provider does not decrypt: refused,
    never used."""
    return Refusal(
        409,
        "guardrail_stored_secret_unreadable",
        f"The stored `{field}` of this provider cannot be decrypted with this installation's keyring: "
        "enter it again on the Providers tab.",
        field=field,
    )


def find(db: Session, tenant_id: str, config_id: str) -> Optional[GuardrailConfig]:
    return db.query(GuardrailConfig).filter(
        GuardrailConfig.id == config_id,
        GuardrailConfig.tenant_id == tenant_id,
    ).first()


def find_by_name(db: Session, tenant_id: str, name: str) -> Optional[GuardrailConfig]:
    return db.query(GuardrailConfig).filter(
        GuardrailConfig.tenant_id == tenant_id,
        GuardrailConfig.name == name,
    ).first()


def providers_row(config) -> Row:
    """The row every secret of a guardrail configuration's providers is
    sealed for (the gateway opens them for the same row)."""
    return Row("guardrail_configs", "providers", config.id, config.tenant_id)

def _keep_omitted_api_keys(new_providers, old_providers):
    """Give each entry that sent no ``api_key`` the stored one of the
    entry of the same provider, in place: the GET response strips
    api_key, so an unchanged provider arrives without it; it is not
    cleared to null. The stored value is sealed for its old place, and
    `provider_secrets.seal_for_row` moves it to its new one."""
    if not new_providers:
        return
    prev_by_provider = {}
    for e in (old_providers or []):
        if isinstance(e, dict) and e.get("provider"):
            prev_by_provider[e["provider"].lower()] = e
    for entry in new_providers:
        if not isinstance(entry, dict):
            continue
        if not entry.get("api_key"):
            prev = prev_by_provider.get((entry.get("provider") or "").lower()) or {}
            entry["api_key"] = prev.get("api_key")

def refuse_unread_settings(providers) -> None:
    """422 `guardrail_provider_config_invalid` for an entry whose `config`
    is not the settings the gateway reads for its provider (a member it
    does not read, a value of another type); one issue per entry, naming
    the member and never its value."""
    from app.api.v1.models.admin.guardrail_provider_settings import provider_settings_problems

    issues = provider_settings_problems(providers)
    if issues:
        raise Refusal(
            422,
            "guardrail_provider_config_invalid",
            "A provider's config holds a setting the gateway does not read for it: " + "; ".join(issues),
            issues=issues,
        )


def store_ready_providers(new_providers, old_providers, config, encryption_service, *, keep_omitted: bool = True):
    """`new_providers` as they are stored, in place: each entry with
    the secrets the request left out (no response carries them), a
    Bedrock entry complete if it is enabled (400
    `guardrail_provider_incomplete`), each entry's `config` the settings
    of its provider (422 `guardrail_provider_config_invalid`), every secret sealed for the
    configuration's row and its place (503 where there is nothing to
    encrypt with; 400 for a sealed value the configuration does not
    store; 409 for a stored secret that does not open)."""
    if keep_omitted:
        provider_secrets.keep_omitted(new_providers, old_providers)
        _keep_omitted_api_keys(new_providers, old_providers)
    issues = provider_secrets.bedrock_problems(new_providers)
    if issues:
        raise Refusal(
            400,
            "guardrail_provider_incomplete",
            "Selected external providers are missing configuration.",
            issues=issues,
        )
    refuse_unread_settings(new_providers)
    # No secret is stored in clear: without an
    # encryption service a provider that carries one is not saved.
    if encryption_service is None and provider_secrets.has_secret(new_providers):
        raise HTTPException(
            status_code=503,
            detail=(
                "A guardrail provider's credential cannot be stored: this control plane has no "
                "encryption service (ENCRYPTION_KEY), and a credential is never stored in clear. "
                "Nothing was saved."
            ),
        )
    if encryption_service is None:
        return
    # Every secret (each `api_key`, a Bedrock entry's secret access key
    # and session token) sealed for the configuration's row and its
    # place in the list; the gateway opens each for the same.
    try:
        provider_secrets.seal_for_row(
            new_providers, old_providers, providers_row(config), encryption_service, has_ciphertext_shape
        )
    except provider_secrets.SealedElsewhere as elsewhere:
        raise Refusal(
            400,
            "guardrail_provider_secret_sealed_elsewhere",
            f"The value at providers{elsewhere.pointer} has the form of a stored secret, but "
            "not one this configuration stores: a stored secret opens only where it was "
            "stored. Send the secret in clear, or leave it out to keep the stored one. "
            "Nothing was saved.",
            pointer=f"providers{elsewhere.pointer}",
        ) from None
    except provider_secrets.StoredSecretUnreadable as unreadable:
        raise stored_secret_unreadable(unreadable.field) from None

def _provider_present_with_key(
    providers: Optional[list],
    provider_aliases: tuple[str, ...],
) -> bool:
    """
    Return True iff the request's `providers` list (whatever the
    admin sent on save) contains an enabled entry matching one of
    ``provider_aliases`` AND that entry carries a non-empty
    ``api_key``. The orchestrator's runtime build will refuse to
    instantiate the detector otherwise — this validator front-loads
    that to save-time so the admin sees the error before the policy
    becomes live.
    """
    if not providers:
        return False
    for entry in providers:
        data = entry.model_dump() if hasattr(entry, "model_dump") else dict(entry)
        if data.get("enabled") is False:
            continue
        if data.get("provider") in provider_aliases:
            key = data.get("api_key") or ""
            if isinstance(key, str) and key.strip():
                return True
    return False

def _enabled_provider_entries(
    providers: Optional[list],
    provider_id: str,
) -> List[dict]:
    """All enabled `providers[]` entries of a given provider id, as
    plain dicts. Used to validate the standalone providers (Bedrock,
    Custom Webhook) which have no per-check selector field."""
    if not providers:
        return []
    out: List[dict] = []
    for entry in providers:
        data = entry.model_dump() if hasattr(entry, "model_dump") else dict(entry)
        if data.get("enabled") is False:
            continue
        if data.get("provider") == provider_id:
            out.append(data)
    return out

def _provider_present_with_endpoint(
    providers: Optional[list],
    provider_aliases: tuple[str, ...],
) -> bool:
    """Like ``_provider_present_with_key`` but for providers that
    authenticate by reachable URL rather than an api_key (Presidio
    is self-hosted — it needs an ``endpoint``, not a key)."""
    if not providers:
        return False
    for entry in providers:
        data = entry.model_dump() if hasattr(entry, "model_dump") else dict(entry)
        if data.get("enabled") is False:
            continue
        if data.get("provider") in provider_aliases:
            endpoint = data.get("endpoint") or ""
            if isinstance(endpoint, str) and endpoint.strip():
                return True
    return False

def validate_provider_completeness(
    builtin: Optional["GuardrailBuiltinConfig"],
    providers: Optional[list],
) -> None:
    """
    Cross-field check: when an external provider is selected for a
    check, the corresponding ``providers`` entry must exist and
    carry an ``api_key``. Raises HTTPException(400) on failure.

    Runs in addition to the field-level Pydantic validators on
    ``GuardrailBuiltinConfig`` (allowed enum values, threshold
    ranges, regex compile, etc.).
    """
    errors: List[str] = []

    # Per-check provider selectors live on `builtin`; the standalone
    # providers (Bedrock, Custom Webhook) are validated by their
    # presence in providers[] regardless of whether `builtin` was
    # supplied — so the builtin-dependent checks are guarded, but
    # the standalone loop below always runs.
    if builtin is not None:
        if builtin.prompt_injection_enabled and builtin.prompt_injection_provider == "lakera_guard":
            if not _provider_present_with_key(providers, ("lakera", "lakera_guard")):
                errors.append(
                    "prompt_injection_provider='lakera_guard' requires an enabled "
                    "Lakera entry in providers[] with a non-empty api_key."
                )

        if builtin.jailbreak_enabled and builtin.jailbreak_provider == "lakera_guard":
            if not _provider_present_with_key(providers, ("lakera", "lakera_guard")):
                errors.append(
                    "jailbreak_provider='lakera_guard' requires an enabled "
                    "Lakera entry in providers[] with a non-empty api_key."
                )

        # toxic_content default selector is openai_moderation (None
        # treated as default). built_in selector requires no key.
        tc_provider = builtin.toxic_content_provider or "openai_moderation"
        if builtin.toxic_content_enabled and tc_provider == "openai_moderation":
            if not _provider_present_with_key(providers, ("openai_moderation",)):
                errors.append(
                    "toxic_content_provider='openai_moderation' requires an enabled "
                    "OpenAI Moderation entry in providers[] with a non-empty api_key. "
                    "Switch toxic_content_provider to 'built_in' for the wordlist fallback."
                )

        # PII via Presidio — needs an enabled Presidio entry with an
        # endpoint (Presidio is self-hosted; it has no api_key).
        if builtin.pii_enabled and builtin.pii_provider == "presidio":
            if not _provider_present_with_endpoint(providers, ("presidio",)):
                errors.append(
                    "pii_provider='presidio' requires an enabled Presidio entry in "
                    "providers[] with a non-empty endpoint (the Analyzer URL). "
                    "Leave pii_provider unset to use the built-in regex detector."
                )

    # Standalone providers — Bedrock and Custom Webhook are wired by
    # their presence in providers[], not a per-check selector, so
    # every enabled entry is validated for its required config.
    # (A Bedrock entry is validated as it will be stored, with the
    # secrets the request left out: `_store_ready_providers`.)
    for entry in _enabled_provider_entries(providers, "custom"):
        endpoint = entry.get("endpoint") or ""
        if not (isinstance(endpoint, str) and endpoint.strip()):
            errors.append(
                "An enabled Custom Webhook provider requires a non-empty "
                "endpoint — the URL the gateway POSTs content to."
            )

    if errors:
        raise Refusal(
            400,
            "guardrail_provider_incomplete",
            "Selected external providers are missing configuration.",
            issues=errors,
        )


def expect_revision(config: GuardrailConfig, revision: Optional[int]) -> None:
    """A change to an existing configuration states the revision it was made
    against: 422 `revision_required` without one, 409 `stale_revision` when
    the configuration has moved on since."""
    if revision is None:
        raise Refusal(
            422, "revision_required",
            f"A change to the guardrail configuration {config.id} states the revision it was made against",
        )
    try:
        policy_revisions.expect_revision(config, revision, GUARDRAIL_CONFIG)
    except StaleRevision as e:
        raise policy_revisions.http_conflict(e) from e


def flush_revision(db: Session, config: GuardrailConfig) -> None:
    """Flush the change, raising the revision; a concurrent writer that won
    is the same 409."""
    try:
        policy_revisions.flush(db, GUARDRAIL_CONFIG, config)
    except StaleRevision as e:
        raise policy_revisions.http_conflict(e) from e


def clear_other_defaults(db: Session, tenant_id: str, config_id: Optional[str]) -> None:
    """Another configuration that stops being the tenant default is changed
    too: its revision rises with it."""
    others = db.query(GuardrailConfig).filter(
        GuardrailConfig.tenant_id == tenant_id,
        GuardrailConfig.is_default == True,  # noqa: E712
    )
    if config_id is not None:
        others = others.filter(GuardrailConfig.id != config_id)
    others.update(
        {"is_default": False, "revision": GuardrailConfig.revision + 1},
        synchronize_session="fetch",
    )


def _set_if_changed(config: GuardrailConfig, attr: str, new_value, changes: dict):
    """Set attribute on config and record change if value differs."""
    old_value = getattr(config, attr, None)
    if old_value != new_value:
        changes[attr] = {"old": old_value, "new": new_value}
        setattr(config, attr, new_value)


# Per-surface override fields. Listed here once so each PATCH
# call site stays a single line.
_PER_SURFACE_FIELDS = (
    "pii_per_surface",
    "prompt_injection_per_surface",
    "jailbreak_per_surface",
    "toxic_content_per_surface",
    "secrets_per_surface",
    "banned_words_per_surface",
    "banned_patterns_per_surface",
)


def _set_per_surface_if_present(builtin, config: GuardrailConfig, changes: dict):
    """Wire the per-surface override columns on PATCH.

    Distinguishes 'absent in body' (legacy client / partial PATCH —
    leave column unchanged) from 'explicit value' (write through,
    including null to clear) via Pydantic's ``model_fields_set``.
    Without this distinction an older admin UI omitting per_surface
    would silently wipe the operator's existing overrides.
    """
    sent = getattr(builtin, "model_fields_set", set())
    for attr in _PER_SURFACE_FIELDS:
        if attr in sent:
            _set_if_changed(config, attr, getattr(builtin, attr), changes)


def create(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    create_data: GuardrailConfigCreateRequest,
    audit: UnifiedAdminAuditLogger,
    logger: BrutorLogger,
    encryption_service: Optional[EncryptionService],
    *,
    keep_omitted_secrets: bool = True,
) -> GuardrailConfig:
    """Create a configuration (409 for a name the tenant has)."""
    admin_id = admin.id
    # Feature gate.
    TenantService.check_feature_access(db, tenant_id, 'guardrails')

    # Provider-completeness gate.
    validate_provider_completeness(create_data.builtin, create_data.providers)

    refuse_surfaces_not_kept(create_data.builtin)
    # Check name uniqueness
    existing = db.query(GuardrailConfig).filter(
        GuardrailConfig.tenant_id == tenant_id,
        GuardrailConfig.name == create_data.name,
    ).first()
    if existing:
        raise HTTPException(
            status_code=409,
            detail=f"A guardrail config named '{create_data.name}' already exists"
        )
    require_in_tenant(db, MCPServer, [create_data.scope_mcp_server_id], tenant_id, "MCP server")

    # If setting as default, clear other defaults
    if create_data.is_default:
        clear_other_defaults(db, tenant_id, None)

    config = GuardrailConfig(
        id=str(ULID()),
        tenant_id=tenant_id,
        name=create_data.name,
        description=create_data.description,
        is_default=create_data.is_default,
        priority=create_data.priority,
        # Per-call scope filters (default NULL =
        # applies to all calls).
        scope_mcp_server_id=create_data.scope_mcp_server_id,
        scope_tool_name=(
            create_data.scope_tool_name.strip()
            if create_data.scope_tool_name else None
        ),
        enabled=create_data.enabled,
        # Streaming output guardrail posture.
        streaming_output_mode=(create_data.streaming_output_mode or "auto"),
        max_check_timeout_ms=create_data.max_check_timeout_ms,
        fail_open=create_data.fail_open,
        fail_open_overrides=create_data.fail_open_overrides,
        log_all_checks=create_data.log_all_checks,
    )

    # Every surface, as sent (the request names all of them).
    s = create_data.surfaces
    # Per-mode LLM surfaces. All 14 columns track the
    # admin UI's Surfaces table 1:1.
    config.chat_input_enabled = s.chat_input
    config.chat_output_enabled = s.chat_output
    config.embeddings_input_enabled = s.embeddings_input
    config.image_gen_input_enabled = s.image_gen_input
    config.image_gen_output_enabled = s.image_gen_output
    config.audio_tts_input_enabled = s.audio_tts_input
    config.audio_tts_output_enabled = s.audio_tts_output
    config.audio_stt_input_enabled = s.audio_stt_input
    config.audio_stt_output_enabled = s.audio_stt_output
    config.video_gen_input_enabled = s.video_gen_input
    config.video_gen_output_enabled = s.video_gen_output
    config.batch_input_enabled = s.batch_input
    config.batch_output_enabled = s.batch_output
    config.moderation_input_enabled = s.moderation_input
    # MCP / skill / A2A surfaces.
    config.mcp_input_enabled = s.mcp_input
    config.mcp_output_enabled = s.mcp_output
    config.skill_input_enabled = s.skill_input
    config.skill_output_enabled = s.skill_output
    config.a2a_inbound_enabled = s.a2a_inbound
    config.a2a_outbound_enabled = s.a2a_outbound

    # Apply builtin checks
    if create_data.builtin:
        b = create_data.builtin
        config.pii_detection_enabled = b.pii_enabled
        config.pii_action = b.pii_action
        config.pii_provider = b.pii_provider
        config.pii_categories = b.pii_categories
        config.pii_threshold = b.pii_threshold
        config.prompt_injection_enabled = b.prompt_injection_enabled
        config.prompt_injection_action = b.prompt_injection_action
        config.prompt_injection_sensitivity = b.prompt_injection_sensitivity
        config.prompt_injection_provider = b.prompt_injection_provider
        config.jailbreak_detection_enabled = b.jailbreak_enabled
        config.jailbreak_action = b.jailbreak_action
        config.jailbreak_provider = b.jailbreak_provider
        config.toxic_content_enabled = b.toxic_content_enabled
        config.toxic_content_action = b.toxic_content_action
        config.toxic_content_threshold = b.toxic_content_threshold
        config.toxic_content_provider = b.toxic_content_provider
        config.toxic_content_category_thresholds = b.toxic_content_category_thresholds
        config.banned_words = b.banned_words
        config.banned_patterns = b.banned_patterns
        config.banned_words_match_mode = b.banned_words_match_mode
        # Per-check surfaces. Null on
        # create means "let the migration default backfill on
        # first read" (DB default is null → to_dict() emits
        # the module-level default constants).
        config.pii_surfaces = b.pii_surfaces
        config.prompt_injection_surfaces = b.prompt_injection_surfaces
        config.jailbreak_surfaces = b.jailbreak_surfaces
        config.toxic_content_surfaces = b.toxic_content_surfaces
        config.banned_words_surfaces = b.banned_words_surfaces
        config.banned_patterns_surfaces = b.banned_patterns_surfaces
        # Secrets detection.
        config.secrets_detection_enabled = b.secrets_enabled
        config.secrets_action = b.secrets_action
        config.secrets_categories = b.secrets_categories
        config.secrets_surfaces = b.secrets_surfaces
        config.secrets_threshold = b.secrets_threshold
        # Per-surface override maps. NULL columns are
        # the no-overrides baseline; the form serializes
        # null for unset and a dict when the operator added
        # cards. Persist as-is on create.
        config.pii_per_surface = b.pii_per_surface
        config.prompt_injection_per_surface = b.prompt_injection_per_surface
        config.jailbreak_per_surface = b.jailbreak_per_surface
        config.toxic_content_per_surface = b.toxic_content_per_surface
        config.secrets_per_surface = b.secrets_per_surface
        config.banned_words_per_surface = b.banned_words_per_surface
        config.banned_patterns_per_surface = b.banned_patterns_per_surface

    # Apply providers
    if create_data.providers:
        new_providers = [p.model_dump() for p in create_data.providers]
        store_ready_providers(new_providers, None, config, encryption_service, keep_omitted=keep_omitted_secrets)
        config.providers = new_providers

    db.add(config)

    # Apply group associations
    if create_data.group_ids:
        groups = db.query(ResourceGroup).filter(
            ResourceGroup.id.in_(create_data.group_ids),
            ResourceGroup.tenant_id == tenant_id,
        ).all()
        config.groups = groups

    db.flush()

    logger.info("Guardrail config created", context={
        "tenant_id": tenant_id,
        "admin_id": admin_id,
        "config_id": config.id,
        "config_name": config.name,
    })

    audit.log(
        action="guardrail_config_create",
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=TenantResourceTypes.GUARDRAILS.value,
        resource_id=config.id,
        details={"name": config.name, "enabled": config.enabled},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    block_on(invalidate_proxy_cache(request, "guardrail", tenant_id, config.id))
    return config


def update(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    config: GuardrailConfig,
    update_data: GuardrailConfigUpdate,
    audit: UnifiedAdminAuditLogger,
    logger: BrutorLogger,
    encryption_service: Optional[EncryptionService],
    *,
    keep_omitted_secrets: bool = True,
) -> GuardrailConfig:
    """Change a configuration, at the revision `update_data` states."""
    config_id = config.id
    # Provider-completeness gate.
    validate_provider_completeness(update_data.builtin, update_data.providers)

    refuse_surfaces_not_kept(update_data.builtin, config)
    expect_revision(config, update_data.revision)

    # Check name uniqueness if changing
    if update_data.name is not None and update_data.name != config.name:
        dup = db.query(GuardrailConfig).filter(
            GuardrailConfig.tenant_id == tenant_id,
            GuardrailConfig.name == update_data.name,
            GuardrailConfig.id != config_id,
        ).first()
        if dup:
            raise HTTPException(
                status_code=409,
                detail=f"A guardrail config named '{update_data.name}' already exists"
            )

    changes = {}
    old_enabled = config.enabled

    # ── Identity fields ────────────────────────────────────────
    if update_data.name is not None:
        _set_if_changed(config, "name", update_data.name, changes)
    if "description" in update_data.model_fields_set:
        # An explicit null clears the description; an omitted one keeps it.
        _set_if_changed(config, "description", update_data.description, changes)
    if update_data.is_default is not None:
        if update_data.is_default and not config.is_default:
            clear_other_defaults(db, tenant_id, config.id)
        _set_if_changed(config, "is_default", update_data.is_default, changes)
    if update_data.priority is not None:
        _set_if_changed(config, "priority", update_data.priority, changes)

    # Per-call scope filters. PATCH semantics:
    # explicit `null` clears the scope; absent field is
    # left untouched. We use model_dump(exclude_unset=True)
    # to detect deliberate presence-of-key vs absence.
    update_payload_dict = update_data.model_dump(exclude_unset=True)
    if "scope_mcp_server_id" in update_payload_dict:
        require_in_tenant(db, MCPServer, [update_data.scope_mcp_server_id], tenant_id, "MCP server")
        _set_if_changed(
            config, "scope_mcp_server_id",
            update_data.scope_mcp_server_id, changes,
        )
    if "scope_tool_name" in update_payload_dict:
        new_tool = (
            update_data.scope_tool_name.strip()
            if update_data.scope_tool_name else None
        )
        _set_if_changed(
            config, "scope_tool_name", new_tool, changes,
        )

    # ── Group associations ─────────────────────────────────────
    if update_data.group_ids is not None:
        old_ids = set(config.group_ids)
        new_ids = set(update_data.group_ids)
        if old_ids != new_ids:
            groups = db.query(ResourceGroup).filter(
                ResourceGroup.id.in_(update_data.group_ids),
                ResourceGroup.tenant_id == tenant_id,
            ).all()
            config.groups = groups
            changes["group_ids"] = {"old": list(old_ids), "new": update_data.group_ids}

    # ── Master toggle ──────────────────────────────────────────
    config.enabled = update_data.enabled
    if old_enabled != update_data.enabled:
        changes["enabled"] = {"old": old_enabled, "new": update_data.enabled}

    # ── Streaming output posture ───────────────────────────────
    # None = field omitted; leave the existing value (legacy
    # clients that don't send it don't clobber the operator's
    # choice).
    if update_data.streaming_output_mode:
        _set_if_changed(
            config,
            "streaming_output_mode",
            update_data.streaming_output_mode,
            changes,
        )

    # ── Surface toggles ────────────────────────────────────────
    # Per-mode LLM + MCP/skill/A2A. Every column tracks
    # one row in the admin UI's Surfaces table; missing any here
    # silently drops the operator's edit on save.
    if update_data.surfaces:
        s = update_data.surfaces
        _set_if_changed(config, "chat_input_enabled", s.chat_input, changes)
        _set_if_changed(config, "chat_output_enabled", s.chat_output, changes)
        _set_if_changed(config, "embeddings_input_enabled", s.embeddings_input, changes)
        _set_if_changed(config, "image_gen_input_enabled", s.image_gen_input, changes)
        _set_if_changed(config, "image_gen_output_enabled", s.image_gen_output, changes)
        _set_if_changed(config, "audio_tts_input_enabled", s.audio_tts_input, changes)
        _set_if_changed(config, "audio_tts_output_enabled", s.audio_tts_output, changes)
        _set_if_changed(config, "audio_stt_input_enabled", s.audio_stt_input, changes)
        _set_if_changed(config, "audio_stt_output_enabled", s.audio_stt_output, changes)
        _set_if_changed(config, "video_gen_input_enabled", s.video_gen_input, changes)
        _set_if_changed(config, "video_gen_output_enabled", s.video_gen_output, changes)
        _set_if_changed(config, "batch_input_enabled", s.batch_input, changes)
        _set_if_changed(config, "batch_output_enabled", s.batch_output, changes)
        _set_if_changed(config, "moderation_input_enabled", s.moderation_input, changes)
        _set_if_changed(config, "mcp_input_enabled", s.mcp_input, changes)
        _set_if_changed(config, "mcp_output_enabled", s.mcp_output, changes)
        _set_if_changed(config, "skill_input_enabled", s.skill_input, changes)
        _set_if_changed(config, "skill_output_enabled", s.skill_output, changes)
        _set_if_changed(config, "a2a_inbound_enabled", s.a2a_inbound, changes)
        _set_if_changed(config, "a2a_outbound_enabled", s.a2a_outbound, changes)

    # ── Built-in checks ────────────────────────────────────────
    if update_data.builtin:
        b = update_data.builtin
        _set_if_changed(config, "pii_detection_enabled", b.pii_enabled, changes)
        _set_if_changed(config, "pii_action", b.pii_action, changes)
        _set_if_changed(config, "pii_provider", b.pii_provider, changes)
        _set_if_changed(config, "pii_categories", b.pii_categories, changes)
        # Only write threshold when the caller explicitly
        # set it (model_fields_set), so legacy clients that omit
        # the field don't clobber an existing value.
        if "pii_threshold" in getattr(b, "model_fields_set", set()):
            _set_if_changed(config, "pii_threshold", b.pii_threshold, changes)
        _set_if_changed(config, "prompt_injection_enabled", b.prompt_injection_enabled, changes)
        _set_if_changed(config, "prompt_injection_action", b.prompt_injection_action, changes)
        _set_if_changed(config, "prompt_injection_sensitivity", b.prompt_injection_sensitivity, changes)
        _set_if_changed(config, "prompt_injection_provider", b.prompt_injection_provider, changes)
        _set_if_changed(config, "jailbreak_detection_enabled", b.jailbreak_enabled, changes)
        _set_if_changed(config, "jailbreak_action", b.jailbreak_action, changes)
        _set_if_changed(config, "jailbreak_provider", b.jailbreak_provider, changes)
        _set_if_changed(config, "toxic_content_enabled", b.toxic_content_enabled, changes)
        _set_if_changed(config, "toxic_content_action", b.toxic_content_action, changes)
        _set_if_changed(config, "toxic_content_threshold", b.toxic_content_threshold, changes)
        _set_if_changed(config, "toxic_content_provider", b.toxic_content_provider, changes)
        _set_if_changed(config, "toxic_content_category_thresholds", b.toxic_content_category_thresholds, changes)
        _set_if_changed(config, "banned_words", b.banned_words, changes)
        _set_if_changed(config, "banned_patterns", b.banned_patterns, changes)
        _set_if_changed(config, "banned_words_match_mode", b.banned_words_match_mode, changes)
        # Per-check surfaces. Null means
        # "leave the row unchanged" so PATCH semantics still
        # work the same way the rest of this block uses
        # _set_if_changed (null skips, value writes).
        if b.pii_surfaces is not None:
            _set_if_changed(config, "pii_surfaces", b.pii_surfaces, changes)
        if b.prompt_injection_surfaces is not None:
            _set_if_changed(config, "prompt_injection_surfaces", b.prompt_injection_surfaces, changes)
        if b.jailbreak_surfaces is not None:
            _set_if_changed(config, "jailbreak_surfaces", b.jailbreak_surfaces, changes)
        if b.toxic_content_surfaces is not None:
            _set_if_changed(config, "toxic_content_surfaces", b.toxic_content_surfaces, changes)
        if b.banned_words_surfaces is not None:
            _set_if_changed(config, "banned_words_surfaces", b.banned_words_surfaces, changes)
        if b.banned_patterns_surfaces is not None:
            _set_if_changed(config, "banned_patterns_surfaces", b.banned_patterns_surfaces, changes)
        # Secrets detection.
        _set_if_changed(config, "secrets_detection_enabled", b.secrets_enabled, changes)
        _set_if_changed(config, "secrets_action", b.secrets_action, changes)
        if b.secrets_categories is not None:
            _set_if_changed(config, "secrets_categories", b.secrets_categories, changes)
        if b.secrets_surfaces is not None:
            _set_if_changed(config, "secrets_surfaces", b.secrets_surfaces, changes)
        _set_if_changed(config, "secrets_threshold", b.secrets_threshold, changes)
        # Per-surface overrides (see PATCH endpoint above).
        _set_per_surface_if_present(b, config, changes)

    # ── External providers ─────────────────────────────────────
    if update_data.providers is not None:
        new_providers = [p.model_dump() for p in update_data.providers]
        old_providers = config.providers
        store_ready_providers(new_providers, old_providers, config, encryption_service, keep_omitted=keep_omitted_secrets)
        config.providers = new_providers
        if old_providers != new_providers:
            changes["providers"] = {
                "old_count": len(old_providers or []),
                "new_count": len(new_providers),
            }

    # ── Performance settings ───────────────────────────────────
    _set_if_changed(config, "max_check_timeout_ms", update_data.max_check_timeout_ms, changes)
    _set_if_changed(config, "fail_open", update_data.fail_open, changes)
    _set_if_changed(config, "fail_open_overrides", update_data.fail_open_overrides, changes)
    _set_if_changed(config, "log_all_checks", update_data.log_all_checks, changes)

    # A save is one change, whatever it changed (the bindings alone too).
    policy_revisions.touch(config)
    flush_revision(db, config)
    audit.log(
        action="guardrail_config_update",
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=TenantResourceTypes.GUARDRAILS.value,
        resource_id=config.id,
        details={"changes": list(changes.keys())},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    block_on(invalidate_proxy_cache(request, "guardrail", tenant_id, config_id))
    return config


def delete(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    config: GuardrailConfig,
    audit: UnifiedAdminAuditLogger,
    logger: BrutorLogger,
) -> str:
    """Delete a configuration; returns its name."""
    admin_id = admin.id
    config_id = config.id
    config_name = config.name

    # Clear group associations before delete
    config.groups = []
    db.delete(config)
    db.flush()

    logger.info("Guardrail config deleted", context={
        "tenant_id": tenant_id,
        "admin_id": admin_id,
        "config_id": config_id,
        "config_name": config_name,
    })

    audit.log(
        action="guardrail_config_delete",
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=TenantResourceTypes.GUARDRAILS.value,
        resource_id=config_id,
        details={"name": config_name},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    block_on(invalidate_proxy_cache(request, "guardrail", tenant_id, config_id))
    return config_name


def set_groups(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    config: GuardrailConfig,
    group_data: Any,
    audit: UnifiedAdminAuditLogger,
) -> GuardrailConfig:
    """Replace the configuration's resource groups, at the revision stated."""
    config_id = config.id
    expect_revision(config, group_data.revision)
    old_ids = config.group_ids

    groups = db.query(ResourceGroup).filter(
        ResourceGroup.id.in_(group_data.group_ids),
        ResourceGroup.tenant_id == tenant_id,
    ).all() if group_data.group_ids else []

    # Unknown ids — including another tenant's — are refused rather
    # than dropped while binding nothing. A typo'd group id
    # deserves an error, and matching the agent-skills semantics
    # keeps the admin surface consistent.
    if group_data.group_ids:
        missing = set(group_data.group_ids) - {g.id for g in groups}
        if missing:
            raise HTTPException(
                status_code=404,
                detail=(
                    "Resource group(s) not found: "
                    + ", ".join(sorted(missing))
                ),
            )

    config.groups = groups
    # The bindings alone are a change of the configuration too.
    policy_revisions.touch(config)
    flush_revision(db, config)

    audit.log(
        action="guardrail_groups_update",
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=TenantResourceTypes.GUARDRAILS.value,
        resource_id=config_id,
        details={
            "old_group_ids": old_ids,
            "new_group_ids": group_data.group_ids,
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    block_on(invalidate_proxy_cache(request, "guardrail", tenant_id, config_id, "assign"))
    return config


def to_response(config: GuardrailConfig) -> GuardrailConfigResponse:
    """
    Convert a GuardrailConfig DB model to the Pydantic response model.

    Mirrors the pattern of model_manager.to_response() in LLM endpoints,
    but since GuardrailConfig is a singleton per tenant, we use a plain
    function rather than a manager class.
    """
    return GuardrailConfigResponse(
        id=config.id,
        tenant_id=config.tenant_id,
        name=config.name or "Default Guardrails",
        description=config.description,
        is_default=config.is_default if config.is_default is not None else False,
        priority=config.priority or 0,
        revision=config.revision,
        # Per-call scope filters
        scope_mcp_server_id=getattr(config, "scope_mcp_server_id", None),
        scope_tool_name=getattr(config, "scope_tool_name", None),
        group_ids=config.group_ids if hasattr(config, 'group_ids') else [],
        groups=[
            GuardrailGroupInfo(
                id=g.id,
                name=g.name,
                display_name=getattr(g, 'display_name', None),
                parent_group_id=getattr(g, 'parent_group_id', None),
                is_active=getattr(g, 'is_active', None),
            )
            for g in (config.groups or [])
        ] if hasattr(config, 'groups') and config.groups else [],
        enabled=config.enabled or False,
        # Streaming output posture (auto|sync|async). MUST flow through —
        # omitting it pins the response to the Pydantic default ("auto")
        # regardless of the stored value, so an operator's sync/async choice
        # silently reverts on the next admin-form load.
        streaming_output_mode=config.streaming_output_mode or "auto",

        # Every surface column on the row flows through this response.
        # Missing any here loses the operator's edit on the next form
        # load: the admin UI falls back to its hard-coded defaults and
        # the toggle appears un-saved even when the DB persisted
        # correctly. Aligned 1:1 with GuardrailSurfaceResponse and
        # GuardrailSurfaceToggles.
        surfaces=GuardrailSurfaceResponse(
            chat_input=config.chat_input_enabled if config.chat_input_enabled is not None else True,
            chat_output=config.chat_output_enabled if config.chat_output_enabled is not None else False,
            embeddings_input=config.embeddings_input_enabled if config.embeddings_input_enabled is not None else True,
            image_gen_input=config.image_gen_input_enabled if config.image_gen_input_enabled is not None else True,
            image_gen_output=config.image_gen_output_enabled if config.image_gen_output_enabled is not None else False,
            audio_tts_input=config.audio_tts_input_enabled if config.audio_tts_input_enabled is not None else True,
            audio_tts_output=config.audio_tts_output_enabled if config.audio_tts_output_enabled is not None else False,
            audio_stt_input=config.audio_stt_input_enabled if config.audio_stt_input_enabled is not None else True,
            audio_stt_output=config.audio_stt_output_enabled if config.audio_stt_output_enabled is not None else True,
            video_gen_input=config.video_gen_input_enabled if config.video_gen_input_enabled is not None else True,
            video_gen_output=config.video_gen_output_enabled if config.video_gen_output_enabled is not None else False,
            batch_input=config.batch_input_enabled if config.batch_input_enabled is not None else True,
            batch_output=config.batch_output_enabled if config.batch_output_enabled is not None else False,
            moderation_input=config.moderation_input_enabled if config.moderation_input_enabled is not None else True,
            mcp_input=config.mcp_input_enabled if config.mcp_input_enabled is not None else True,
            mcp_output=config.mcp_output_enabled if config.mcp_output_enabled is not None else True,
            skill_input=config.skill_input_enabled if config.skill_input_enabled is not None else True,
            skill_output=config.skill_output_enabled if config.skill_output_enabled is not None else True,
            a2a_inbound=getattr(config, "a2a_inbound_enabled", None) or False,
            a2a_outbound=getattr(config, "a2a_outbound_enabled", None) or False,
        ),

        builtin=GuardrailBuiltinResponse(
            pii=GuardrailPiiResponse(
                enabled=config.pii_detection_enabled if config.pii_detection_enabled is not None else True,
                action=config.pii_action or "redact",
                provider=config.pii_provider or "built_in",
                categories=config.pii_categories,
                # Presidio score_threshold. NULL → use Presidio's
                # default; built-in provider ignores this field.
                threshold=config.pii_threshold,
                surfaces=config.pii_surfaces if config.pii_surfaces is not None else list(ALL_SURFACES),
                # Forward the per-surface override map verbatim
                # so the admin UI preload reflects what the operator
                # last saved.
                per_surface=config.pii_per_surface,
            ),
            prompt_injection=GuardrailPromptInjectionResponse(
                enabled=config.prompt_injection_enabled if config.prompt_injection_enabled is not None else True,
                action=config.prompt_injection_action or "block",
                sensitivity=config.prompt_injection_sensitivity,
                provider=config.prompt_injection_provider or "built_in",
                surfaces=config.prompt_injection_surfaces if config.prompt_injection_surfaces is not None else list(INPUT_SURFACES),
                per_surface=config.prompt_injection_per_surface,
            ),
            jailbreak=GuardrailJailbreakResponse(
                enabled=config.jailbreak_detection_enabled if config.jailbreak_detection_enabled is not None else True,
                action=config.jailbreak_action or "block",
                provider=config.jailbreak_provider or "built_in",
                surfaces=config.jailbreak_surfaces if config.jailbreak_surfaces is not None else list(INPUT_SURFACES),
                per_surface=config.jailbreak_per_surface,
            ),
            toxic_content=GuardrailToxicContentResponse(
                enabled=config.toxic_content_enabled if config.toxic_content_enabled is not None else False,
                action=config.toxic_content_action or "warn",
                threshold=config.toxic_content_threshold,
                provider=config.toxic_content_provider or "openai_moderation",
                category_thresholds=config.toxic_content_category_thresholds,
                surfaces=config.toxic_content_surfaces if config.toxic_content_surfaces is not None else list(ALL_SURFACES),
                per_surface=config.toxic_content_per_surface,
            ),
            banned_words=config.banned_words or [],
            banned_patterns=config.banned_patterns or [],
            banned_words_match_mode=config.banned_words_match_mode or "substring",
            banned_words_surfaces=config.banned_words_surfaces if config.banned_words_surfaces is not None else list(LLM_MCP_SURFACES),
            banned_patterns_surfaces=config.banned_patterns_surfaces if config.banned_patterns_surfaces is not None else list(LLM_MCP_SURFACES),
            banned_words_per_surface=config.banned_words_per_surface,
            banned_patterns_per_surface=config.banned_patterns_per_surface,
            secrets=GuardrailSecretsResponse(
                enabled=config.secrets_detection_enabled if config.secrets_detection_enabled is not None else False,
                action=config.secrets_action or "redact",
                categories=config.secrets_categories if config.secrets_categories is not None else list(DEFAULT_SECRETS_CATEGORIES),
                surfaces=config.secrets_surfaces if config.secrets_surfaces is not None else list(ALL_SURFACES),
                threshold=config.secrets_threshold if config.secrets_threshold is not None else 0.8,
                per_surface=config.secrets_per_surface,
            ),
        ),

        providers=[
            GuardrailProviderResponse(
                provider=p.get("provider", "unknown"),
                enabled=p.get("enabled", False),
                endpoint=p.get("endpoint"),
                config=p.get("config"),
                config_secrets_stored=p.get("config_secrets_stored", {}),
                # NOTE: api_key and the secrets of `config` are excluded
                # from the response (`provider_secrets.public_entry`).
            )
            for p in map(provider_secrets.public_entry, config.providers or [])
        ],

        max_check_timeout_ms=config.max_check_timeout_ms or 2000.0,
        fail_open=config.fail_open if config.fail_open is not None else False,
        fail_open_overrides=config.fail_open_overrides,
        log_all_checks=config.log_all_checks if config.log_all_checks is not None else False,

        created_at=config.created_at.isoformat() if config.created_at else None,
        updated_at=config.updated_at.isoformat() if config.updated_at else None,
    )
