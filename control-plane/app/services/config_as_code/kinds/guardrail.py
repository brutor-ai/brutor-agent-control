# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `Guardrail` kind: a guardrail configuration (`/v1/admin/guardrails/configs`).

    apiVersion: ai.brutor/config/v1
    kind: Guardrail
    metadata: {name: pii-strict, description: Block PII on the way in}
    spec:
      enabled: true
      surfaces: [chat_input, chat_output, mcp_input]   # the surfaces it runs on; every other is off
      builtin:
        pii: {enabled: true, action: block}
        promptInjection: {sensitivity: 0.8}
      providers:
        - provider: lakera
          apiKey: {secretRef: {env: LAKERA_API_KEY}}

Field names are camelCase, a provider's `config` too (Brutor's settings for
the provider, closed per provider: `guardrailId`, `timeoutMs`); identifiers
(surface names, categories, the keys of a per-surface override map) are
written as the product names them. `surfaces` is required, like the admin
API's complete map: a default would turn on surfaces nobody named. Every
other field has the admin API's default. A provider's secrets are
references only (`apiKey`, and for Bedrock `secrets.awsSecretAccessKey` and
`secrets.awsSessionToken`); a secret a document does not state is not
stored. The configuration's resource groups are not part of it: a
`ResourceGroup` document binds its guardrails. Writes go through
`app/services/guardrails/configs.py`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, Tuple

from fastapi import HTTPException
from pydantic import ConfigDict, Field, ValidationError, field_validator, model_validator

from app.core import validation_errors
from pydantic.alias_generators import to_camel

from app.api.v1.models.admin.guardrail import (
    ALLOWED_PROVIDERS,
    GuardrailBuiltinConfig,
    GuardrailConfigCreateRequest,
    GuardrailConfigUpdate,
    PER_SURFACE_OVERRIDES,
    GuardrailSurfaceToggles,
    refuse_surfaces_not_kept,
    stored_check_surfaces,
)
from app.api.v1.models.admin.guardrail_provider_settings import PROVIDER_SETTINGS
from app.core.admin_user.permissions import Permission
from app.database.models.guardrail_config import (
    ALL_SURFACES,
    DEFAULT_SECRETS_CATEGORIES,
    INPUT_SURFACES,
    LLM_MCP_SURFACES,
    GuardrailConfig,
)
from app.services.config_as_code.kinds import closed, doc_case, references
from app.services.config_as_code.kinds.base import (
    FINGERPRINT,
    Context,
    KindHandler,
    KindPermissions,
    NameRef,
    Problem,
    Reference,
    SecretRef,
    SpecModel,
    Unplannable,
    dump,
    resolve_secret,
)
from app.services.guardrails import configs, provider_secrets
from app.services.keyring.context import json_pointer

#: Every surface of the configuration's switches, in the admin API's order.
SURFACES = tuple(GuardrailSurfaceToggles.model_fields)
#: A secret the live configuration stores that does not decrypt.
UNREADABLE = "unreadable"


def _per_surface(check: str) -> Any:
    """A check's overrides by surface: each surface's closed override (its
    members as the admin API takes them), keyed by the surface token."""
    return closed.block(Dict[str, PER_SURFACE_OVERRIDES[check]],
                        "Overrides by surface token (chat_input, mcp_output, ...): "
                        + ", ".join(PER_SURFACE_OVERRIDES[check].model_fields), camel=True, top_verbatim=True)


PiiPerSurface = _per_surface("pii")
PromptInjectionPerSurface = _per_surface("prompt_injection")
JailbreakPerSurface = _per_surface("jailbreak")
ToxicContentPerSurface = _per_surface("toxic_content")
SecretsPerSurface = _per_surface("secrets")
BannedWordsPerSurface = _per_surface("banned_words")
BannedPatternsPerSurface = _per_surface("banned_patterns")


def _ordered(values: Optional[List[str]], order: Optional[List[str]] = None) -> Optional[List[str]]:
    """A list of names in one order, each once (the order of `order`, then by name)."""
    if values is None:
        return None
    rank = {name: i for i, name in enumerate(order or [])}
    return sorted(set(values), key=lambda v: (rank.get(v, len(rank)), v))


def _check_surfaces(values: Optional[List[str]]) -> Optional[List[str]]:
    return _ordered(values, stored_check_surfaces())


def _empty_is_none(value: Any) -> Any:
    return value or None


class PiiCheck(SpecModel):
    enabled: bool = True
    action: str = "redact"
    provider: str = "built_in"
    categories: Optional[List[str]] = Field(None, description="The categories to run; omitted: all")
    threshold: Optional[float] = Field(None, ge=0.0, le=1.0, description="Presidio's score threshold")
    surfaces: List[str] = Field(default_factory=lambda: list(ALL_SURFACES))
    per_surface: PiiPerSurface = None

    _c = field_validator("categories")(classmethod(lambda cls, v: _ordered(v) if v else None))
    _s = field_validator("surfaces")(classmethod(lambda cls, v: _check_surfaces(v)))
    _p = field_validator("per_surface")(classmethod(lambda cls, v: _empty_is_none(v)))


class PromptInjectionCheck(SpecModel):
    enabled: bool = True
    action: str = "block"
    sensitivity: float = Field(0.7, ge=0.0, le=1.0)
    provider: str = "built_in"
    surfaces: List[str] = Field(default_factory=lambda: list(INPUT_SURFACES))
    per_surface: PromptInjectionPerSurface = None

    _s = field_validator("surfaces")(classmethod(lambda cls, v: _check_surfaces(v)))
    _p = field_validator("per_surface")(classmethod(lambda cls, v: _empty_is_none(v)))


class JailbreakCheck(SpecModel):
    enabled: bool = True
    action: str = "block"
    provider: str = "built_in"
    surfaces: List[str] = Field(default_factory=lambda: list(INPUT_SURFACES))
    per_surface: JailbreakPerSurface = None

    _s = field_validator("surfaces")(classmethod(lambda cls, v: _check_surfaces(v)))
    _p = field_validator("per_surface")(classmethod(lambda cls, v: _empty_is_none(v)))


class ToxicContentCheck(SpecModel):
    enabled: bool = False
    action: str = "warn"
    threshold: float = Field(0.8, ge=0.0, le=1.0)
    provider: str = "openai_moderation"
    category_thresholds: Optional[Dict[str, float]] = None
    surfaces: List[str] = Field(default_factory=lambda: list(ALL_SURFACES))
    per_surface: ToxicContentPerSurface = None

    _t = field_validator("category_thresholds")(classmethod(lambda cls, v: _empty_is_none(v)))
    _s = field_validator("surfaces")(classmethod(lambda cls, v: _check_surfaces(v)))
    _p = field_validator("per_surface")(classmethod(lambda cls, v: _empty_is_none(v)))


class SecretsCheck(SpecModel):
    enabled: bool = False
    action: str = "redact"
    categories: List[str] = Field(default_factory=lambda: sorted(DEFAULT_SECRETS_CATEGORIES))
    surfaces: List[str] = Field(default_factory=lambda: list(ALL_SURFACES))
    threshold: float = Field(0.8, ge=0.0, le=1.0)
    per_surface: SecretsPerSurface = None

    _c = field_validator("categories")(classmethod(lambda cls, v: _ordered(v)))
    _s = field_validator("surfaces")(classmethod(lambda cls, v: _check_surfaces(v)))
    _p = field_validator("per_surface")(classmethod(lambda cls, v: _empty_is_none(v)))


class BannedWordsCheck(SpecModel):
    words: List[str] = Field(default_factory=list)
    match_mode: Literal["substring", "word_boundary"] = "substring"
    surfaces: List[str] = Field(default_factory=lambda: list(LLM_MCP_SURFACES))
    per_surface: BannedWordsPerSurface = None

    _s = field_validator("surfaces")(classmethod(lambda cls, v: _check_surfaces(v)))
    _p = field_validator("per_surface")(classmethod(lambda cls, v: _empty_is_none(v)))


class BannedPatternsCheck(SpecModel):
    patterns: List[str] = Field(default_factory=list)
    surfaces: List[str] = Field(default_factory=lambda: list(LLM_MCP_SURFACES))
    per_surface: BannedPatternsPerSurface = None

    _s = field_validator("surfaces")(classmethod(lambda cls, v: _check_surfaces(v)))
    _p = field_validator("per_surface")(classmethod(lambda cls, v: _empty_is_none(v)))


class GuardrailBuiltin(SpecModel):
    pii: PiiCheck = Field(default_factory=PiiCheck)
    prompt_injection: PromptInjectionCheck = Field(default_factory=PromptInjectionCheck)
    jailbreak: JailbreakCheck = Field(default_factory=JailbreakCheck)
    toxic_content: ToxicContentCheck = Field(default_factory=ToxicContentCheck)
    secrets: SecretsCheck = Field(default_factory=SecretsCheck)
    banned_words: BannedWordsCheck = Field(default_factory=BannedWordsCheck)
    banned_patterns: BannedPatternsCheck = Field(default_factory=BannedPatternsCheck)


class GuardrailProviderSecrets(SpecModel):
    """The secrets of a Bedrock entry's credential, by reference."""

    aws_secret_access_key: Optional[SecretRef] = None
    aws_session_token: Optional[SecretRef] = None


#: A provider's settings as a file writes them: Brutor's settings for the
#: provider the entry names, closed per provider, in camelCase, without its
#: secrets (a Bedrock entry's are under `secrets`).
ProviderSettingsDoc = closed.Tied(
    "provider", PROVIDER_SETTINGS,
    "Brutor's settings for the provider (camelCase), closed per provider: lakera and openai_moderation take "
    "timeoutMs; presidio language, scoreThreshold, entities and timeoutMs; bedrock guardrailId, "
    "guardrailVersion, region, awsAccessKeyId and timeoutMs (its secrets under `secrets`); custom authHeader "
    "and timeoutMs. The API key is the entry's `apiKey`", what="the provider")

#: A Bedrock secret as a file might misplace it in `config`, in either form.
_CONFIG_SECRETS = {name: key for key in provider_secrets.CONFIG_SECRET_KEYS for name in (key, to_camel(key))}


def _provider_ties(schema: Dict[str, Any]) -> None:
    schema["allOf"] = ProviderSettingsDoc.ties("config", "provider")


class GuardrailProvider(SpecModel):
    provider: Literal[tuple(ALLOWED_PROVIDERS)]  # type: ignore[valid-type]
    enabled: bool = True
    endpoint: Optional[str] = None
    config: ProviderSettingsDoc.annotation = Field(None)
    api_key: Optional[SecretRef] = None
    secrets: Optional[GuardrailProviderSecrets] = None

    model_config = ConfigDict(json_schema_extra=_provider_ties)

    @field_validator("config", mode="before")
    @classmethod
    def _config(cls, v):
        if isinstance(v, dict):
            stated = sorted(to_camel(_CONFIG_SECRETS[k]) for k in v if k in _CONFIG_SECRETS)
            if stated:
                raise ValueError(
                    f"config states the secret {', '.join(stated)}: state it under `secrets` as a secretRef"
                )
        return v or None

    @model_validator(mode="after")
    def _secrets_are_bedrocks(self):
        if self.secrets is not None and self.provider != "bedrock":
            raise ValueError("only a bedrock provider has `secrets`")
        if self.secrets is not None and self.secrets.aws_secret_access_key is None and self.secrets.aws_session_token is None:
            self.secrets = None
        return self


class GuardrailScope(SpecModel):
    mcp_server_ref: Optional[NameRef] = Field(None, description="Only calls on this MCPServer")
    tool_name: Optional[str] = Field(None, max_length=255, description="Only tools/call of this tool")

    @field_validator("tool_name")
    @classmethod
    def _tool(cls, v):
        return v.strip() or None if v else None


class GuardrailSpec(SpecModel):
    enabled: bool = Field(False, description="The master switch")
    is_default: bool = Field(False, description="The tenant's default configuration (one at most)")
    priority: int = Field(0, ge=0, le=1000, description="Higher runs first")
    scope: Optional[GuardrailScope] = None
    streaming_output_mode: Literal["auto", "sync", "async"] = "auto"
    surfaces: List[Literal[SURFACES]] = Field(  # type: ignore[valid-type]
        ..., description="The surfaces the configuration runs on; every surface not named is off"
    )
    builtin: GuardrailBuiltin = Field(default_factory=GuardrailBuiltin)
    providers: List[GuardrailProvider] = Field(default_factory=list)
    max_check_timeout_ms: float = Field(2000.0, ge=100.0, le=30000.0)
    fail_open: bool = False
    fail_open_overrides: Optional[Dict[str, bool]] = None
    log_all_checks: bool = False

    @field_validator("surfaces")
    @classmethod
    def _surfaces(cls, v):
        return _ordered(v, list(SURFACES))

    @field_validator("scope")
    @classmethod
    def _scope(cls, v):
        return None if v is None or (v.mcp_server_ref is None and v.tool_name is None) else v

    @field_validator("fail_open_overrides")
    @classmethod
    def _overrides(cls, v):
        return v or None


# What each REST builtin field is in the spec: (check, field).
_BUILTIN = {
    "pii": ("pii", {"enabled": "pii_enabled", "action": "pii_action", "provider": "pii_provider",
                    "categories": "pii_categories", "threshold": "pii_threshold", "surfaces": "pii_surfaces",
                    "per_surface": "pii_per_surface"}),
    "prompt_injection": ("prompt_injection", {
        "enabled": "prompt_injection_enabled", "action": "prompt_injection_action",
        "sensitivity": "prompt_injection_sensitivity", "provider": "prompt_injection_provider",
        "surfaces": "prompt_injection_surfaces", "per_surface": "prompt_injection_per_surface"}),
    "jailbreak": ("jailbreak", {"enabled": "jailbreak_enabled", "action": "jailbreak_action",
                                "provider": "jailbreak_provider", "surfaces": "jailbreak_surfaces",
                                "per_surface": "jailbreak_per_surface"}),
    "toxic_content": ("toxic_content", {
        "enabled": "toxic_content_enabled", "action": "toxic_content_action",
        "threshold": "toxic_content_threshold", "provider": "toxic_content_provider",
        "category_thresholds": "toxic_content_category_thresholds", "surfaces": "toxic_content_surfaces",
        "per_surface": "toxic_content_per_surface"}),
    "secrets": ("secrets", {"enabled": "secrets_enabled", "action": "secrets_action",
                            "categories": "secrets_categories", "surfaces": "secrets_surfaces",
                            "threshold": "secrets_threshold", "per_surface": "secrets_per_surface"}),
    "banned_words": ("banned_words", {"words": "banned_words", "match_mode": "banned_words_match_mode",
                                      "surfaces": "banned_words_surfaces",
                                      "per_surface": "banned_words_per_surface"}),
    "banned_patterns": ("banned_patterns", {"patterns": "banned_patterns", "surfaces": "banned_patterns_surfaces",
                                            "per_surface": "banned_patterns_per_surface"}),
}
#: A REST builtin field → its path in the spec.
_REST_TO_SPEC = {
    rest: f"spec.builtin.{to_camel(check)}.{to_camel(field)}"
    for check, (_, fields) in _BUILTIN.items()
    for field, rest in fields.items()
}
_TOP = {"name": "metadata.name", "description": "metadata.description",
        "scope_mcp_server_id": "spec.scope.mcpServerRef", "scope_tool_name": "spec.scope.toolName"}


def _spec_path(loc: Tuple[Any, ...]) -> str:
    """The spec path of a REST request's validation error."""
    if not loc:
        return "spec"
    head = str(loc[0])
    if head in _TOP:
        return _TOP[head]
    if head in _REST_TO_SPEC:
        return _REST_TO_SPEC[head]
    if head == "builtin" and len(loc) > 1:
        return _REST_TO_SPEC.get(str(loc[1]), "spec.builtin")
    if head == "surfaces":
        return "spec.surfaces"
    path = f"spec.{to_camel(head)}"
    for part in loc[1:]:
        path += f"[{part}]" if isinstance(part, int) else f".{to_camel(str(part))}"
    return path


def _found(document: str, found: List[Dict[str, Any]]) -> List[Problem]:
    """The problems of a validation error, as `validation_errors.problems`
    answered them (where and what, never the value)."""
    return [Problem(document, _spec_path(tuple(e["loc"])), e["msg"].removeprefix("Value error, ")) for e in found]


def _problems(document: str, error: Exception) -> List[Problem]:
    """The problems of a refusal (an HTTPException, a Refusal)."""
    detail = getattr(error, "detail", None)
    if isinstance(detail, dict):
        issues = detail.get("issues")
        if issues:
            return [Problem(document, "spec.providers", str(i), str(detail.get("code") or "invalid")) for i in issues]
        return [Problem(document, "spec", str(detail.get("message")), str(detail.get("code") or "invalid"))]
    return [Problem(document, "spec", str(detail if detail is not None else error))]


class GuardrailKind(KindHandler):
    kind = "Guardrail"
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "Guardrail",
        "metadata": {"name": "pii-strict"},
        "spec": {
            "surfaces": ["chat_input", "mcp_input"],
            "builtin": {"pii": {"enabled": True}},
            "providers": [{"provider": "lakera", "apiKey": {"secretRef": {"env": "LAKERA_API_KEY"}}}],
        },
    },)
    description = "A guardrail configuration: built-in checks and external providers (/v1/admin/guardrails/configs)"
    spec_model = GuardrailSpec
    references_to = ("MCPServer",)
    permissions = KindPermissions(
        read=Permission.GUARDRAIL_READ.value,
        create=Permission.GUARDRAIL_UPDATE.value,
        update=Permission.GUARDRAIL_UPDATE.value,
        delete=Permission.GUARDRAIL_UPDATE.value,
    )

    # -- documents ---------------------------------------------------------

    def references(self, spec: GuardrailSpec) -> List[Reference]:
        if spec.scope is not None and spec.scope.mcp_server_ref is not None:
            return [Reference("MCPServer", spec.scope.mcp_server_ref.name, "spec.scope.mcpServerRef")]
        return []

    def _builtin_fields(self, spec: GuardrailSpec) -> Dict[str, Any]:
        """The document's built-in checks in the admin API's flat form."""
        flat: Dict[str, Any] = {}
        for check, (attr, fields) in _BUILTIN.items():
            part = getattr(spec.builtin, attr)
            for field, rest in fields.items():
                flat[rest] = getattr(part, field)
        return flat

    def _builtin(self, spec: GuardrailSpec) -> GuardrailBuiltinConfig:
        return GuardrailBuiltinConfig(**self._builtin_fields(spec))

    def _providers(self, ctx: Context, spec: GuardrailSpec, document: str, problems: List[Problem]) -> List[Dict[str, Any]]:
        out = []
        for i, p in enumerate(spec.providers):
            entry: Dict[str, Any] = {"provider": p.provider, "enabled": p.enabled, "endpoint": p.endpoint,
                                     "config": doc_case.to_product(p.config) if p.config else None,
                                     "api_key": None}
            if p.api_key is not None:
                entry["api_key"] = resolve_secret(ctx, p.api_key, document, f"spec.providers[{i}].apiKey", problems)
            if p.secrets is not None:
                config = entry["config"] or {}
                for key in provider_secrets.CONFIG_SECRET_KEYS:
                    ref = getattr(p.secrets, key)
                    if ref is not None:
                        config[key] = resolve_secret(
                            ctx, ref, document, f"spec.providers[{i}].secrets.{to_camel(key)}", problems
                        )
                entry["config"] = config or None
            out.append(entry)
        return out

    def _request(self, ctx: Context, name: str, description: Optional[str], spec: GuardrailSpec,
                 problems: List[Problem], *, resolve_refs: bool) -> Dict[str, Any]:
        document = f"{self.kind}/{name}"
        scope_server = None
        if spec.scope is not None and spec.scope.mcp_server_ref is not None and resolve_refs:
            scope_server = references.resolve_id(ctx, "MCPServer", spec.scope.mcp_server_ref.name, "spec.scope.mcpServerRef")
        return {
            "name": name,
            "description": description,
            "is_default": spec.is_default,
            "priority": spec.priority,
            "scope_mcp_server_id": scope_server,
            "scope_tool_name": spec.scope.tool_name if spec.scope is not None else None,
            "enabled": spec.enabled,
            "surfaces": {s: s in spec.surfaces for s in SURFACES},
            "streaming_output_mode": spec.streaming_output_mode,
            "builtin": self._builtin(spec),
            "providers": self._providers(ctx, spec, document, problems),
            "max_check_timeout_ms": spec.max_check_timeout_ms,
            "fail_open": spec.fail_open,
            "fail_open_overrides": spec.fail_open_overrides,
            "log_all_checks": spec.log_all_checks,
        }

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: GuardrailSpec) -> Dict[str, Any]:
        document = f"{self.kind}/{name}"
        problems: List[Problem] = []
        flat = self._builtin_fields(spec)
        try:
            GuardrailBuiltinConfig(**flat)
        except ValidationError as e:
            # Where and what, never what the document holds (app/core/validation_errors.py).
            raise Unplannable(_found(document, validation_errors.problems(e, flat, GuardrailBuiltinConfig))) from None
        fields = self._request(ctx, name, description, spec, problems, resolve_refs=False)
        if problems:
            raise Unplannable(problems)
        live = self.find_by_name(ctx, name, False)
        # The admin API's save-time checks, on the configuration as it will
        # be stored (a secret the document names stands in with its value).
        try:
            request = GuardrailConfigCreateRequest(**fields)
        except ValidationError as e:
            raise Unplannable(_found(document, validation_errors.problems(e, fields, GuardrailConfigCreateRequest))) \
                from None
        try:
            configs.validate_provider_completeness(request.builtin, request.providers)
            issues = provider_secrets.bedrock_problems([dict(p) for p in fields["providers"]])
            if issues:
                problems += [Problem(document, "spec.providers", i, "guardrail_provider_incomplete") for i in issues]
            refuse_surfaces_not_kept(request.builtin, live)
            if live is None:
                from app.services.tenant.tenant_service import TenantService

                TenantService.check_feature_access(ctx.db, ctx.tenant_id, "guardrails")
        except HTTPException as e:
            problems += _problems(document, e)
        if problems:
            raise Unplannable(problems)
        out = dump(spec)
        out["providers"] = [self._normalized_provider(ctx, p, entry) for p, entry in zip(spec.providers, fields["providers"])]
        return out

    def _normalized_provider(self, ctx: Context, p: GuardrailProvider, entry: Dict[str, Any]) -> Dict[str, Any]:
        config = entry.get("config") or {}
        secrets = {
            to_camel(key): {FINGERPRINT: ctx.fingerprint(config[key])}
            for key in provider_secrets.CONFIG_SECRET_KEYS
            if config.get(key)
        }
        return {
            "provider": p.provider,
            "enabled": p.enabled,
            "endpoint": p.endpoint,
            "config": dict(p.config) if p.config else None,
            "apiKey": {FINGERPRINT: ctx.fingerprint(entry["api_key"])} if entry.get("api_key") else None,
            "secrets": secrets or None,
        }

    def cross_check(self, documents: List[Tuple[str, GuardrailSpec]]) -> List[Problem]:
        defaults = [name for name, spec in documents if spec.is_default]
        if len(defaults) > 1:
            return [Problem(f"{self.kind}/{n}", "spec.isDefault", "more than one Guardrail is the tenant default: "
                            + ", ".join(defaults)) for n in defaults]
        return []

    def effects(self, ctx: Context, name: str, spec: Dict[str, Any], row: Optional[GuardrailConfig]) -> List[str]:
        if not spec.get("isDefault"):
            return []
        others = ctx.db.query(GuardrailConfig).filter(
            GuardrailConfig.tenant_id == ctx.tenant_id,
            GuardrailConfig.is_default == True,  # noqa: E712
            GuardrailConfig.name != name,
        ).all()
        return [f"Guardrail/{o.name} stops being the tenant default" for o in others]

    # -- live state --------------------------------------------------------

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[GuardrailConfig]:
        q = ctx.db.query(GuardrailConfig).filter(GuardrailConfig.tenant_id == ctx.tenant_id, GuardrailConfig.name == name)
        return (q.with_for_update() if lock else q).first()

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[GuardrailConfig]:
        q = ctx.db.query(GuardrailConfig).filter(
            GuardrailConfig.tenant_id == ctx.tenant_id, GuardrailConfig.id == resource_id
        )
        return (q.with_for_update() if lock else q).first()

    def list_live(self, ctx: Context) -> List[GuardrailConfig]:
        return (
            ctx.db.query(GuardrailConfig)
            .filter(GuardrailConfig.tenant_id == ctx.tenant_id)
            .order_by(GuardrailConfig.name)
            .all()
        )

    def _live_secrets(self, ctx: Context, row: GuardrailConfig) -> Dict[Tuple[Any, ...], Dict[str, str]]:
        """The fingerprint of every stored secret, by its place."""
        out: Dict[Tuple[Any, ...], Dict[str, str]] = {}
        place = configs.providers_row(row)
        for tokens, holder, key in provider_secrets.secret_places(row.providers or []):
            value = holder[key]
            try:
                if ctx.encryption_service is not None and provider_secrets_is_sealed(value):
                    value = ctx.encryption_service.open_row(place.at(json_pointer(tokens)), value)
                out[tokens] = {FINGERPRINT: ctx.fingerprint(value)}
            except Exception:  # noqa: BLE001 - a secret that does not open is "changed", never shown
                out[tokens] = {FINGERPRINT: UNREADABLE}
        return out

    def live_document(self, ctx: Context, row: GuardrailConfig) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        warnings: List[str] = []
        r = configs.to_response(row)
        b = r.builtin
        scope = None
        if r.scope_mcp_server_id or r.scope_tool_name:
            server = None
            if r.scope_mcp_server_id:
                server_name = references.name_of(ctx, "MCPServer", r.scope_mcp_server_id)
                if server_name is None:
                    warnings.append(f"Guardrail/{r.name}: its scope's MCP server {r.scope_mcp_server_id} no longer exists")
                else:
                    server = {"name": server_name}
            scope = {"mcpServerRef": server, "toolName": r.scope_tool_name}
        secrets_ = b.secrets
        spec = GuardrailSpec.model_validate({
            "enabled": r.enabled,
            "isDefault": r.is_default,
            "priority": r.priority,
            "scope": scope,
            "streamingOutputMode": r.streaming_output_mode,
            "surfaces": [s for s in SURFACES if getattr(r.surfaces, s)],
            "builtin": {
                "pii": {"enabled": b.pii.enabled, "action": b.pii.action, "provider": b.pii.provider,
                        "categories": b.pii.categories, "threshold": b.pii.threshold,
                        "surfaces": b.pii.surfaces, "perSurface": b.pii.per_surface},
                "promptInjection": {"enabled": b.prompt_injection.enabled, "action": b.prompt_injection.action,
                                    "sensitivity": 0.7 if b.prompt_injection.sensitivity is None
                                    else b.prompt_injection.sensitivity,
                                    "provider": b.prompt_injection.provider,
                                    "surfaces": b.prompt_injection.surfaces,
                                    "perSurface": b.prompt_injection.per_surface},
                "jailbreak": {"enabled": b.jailbreak.enabled, "action": b.jailbreak.action,
                              "provider": b.jailbreak.provider, "surfaces": b.jailbreak.surfaces,
                              "perSurface": b.jailbreak.per_surface},
                "toxicContent": {"enabled": b.toxic_content.enabled, "action": b.toxic_content.action,
                                 "threshold": 0.8 if b.toxic_content.threshold is None else b.toxic_content.threshold,
                                 "provider": b.toxic_content.provider,
                                 "categoryThresholds": b.toxic_content.category_thresholds,
                                 "surfaces": b.toxic_content.surfaces, "perSurface": b.toxic_content.per_surface},
                "secrets": {"enabled": secrets_.enabled, "action": secrets_.action,
                            "categories": secrets_.categories, "surfaces": secrets_.surfaces,
                            "threshold": 0.8 if secrets_.threshold is None else secrets_.threshold,
                            "perSurface": secrets_.per_surface} if secrets_ is not None else {},
                "bannedWords": {"words": b.banned_words, "matchMode": b.banned_words_match_mode,
                                "surfaces": b.banned_words_surfaces, "perSurface": b.banned_words_per_surface},
                "bannedPatterns": {"patterns": b.banned_patterns, "surfaces": b.banned_patterns_surfaces,
                                   "perSurface": b.banned_patterns_per_surface},
            },
            "providers": [
                {"provider": p.provider, "enabled": p.enabled, "endpoint": p.endpoint,
                 "config": doc_case.to_file(p.config) if p.config else None}
                for p in r.providers
            ],
            "maxCheckTimeoutMs": r.max_check_timeout_ms,
            "failOpen": r.fail_open,
            "failOpenOverrides": r.fail_open_overrides,
            "logAllChecks": r.log_all_checks,
        })
        out = dump(spec)
        fingerprints = self._live_secrets(ctx, row)
        for i, provider in enumerate(out["providers"]):
            provider["apiKey"] = fingerprints.get((i, "api_key"))
            secrets = {to_camel(key): fingerprints[(i, "config", key)]
                       for key in provider_secrets.CONFIG_SECRET_KEYS if (i, "config", key) in fingerprints}
            provider["secrets"] = secrets or None
        return r.name, r.description, out, warnings

    def dependents(self, ctx: Context, row: GuardrailConfig) -> List[Tuple[str, str]]:
        return [("ResourceGroup", g.name) for g in (row.groups or [])]

    def placeholder_part(self, spec: Dict[str, Any], path: Tuple[Any, ...]) -> str:
        # providers.<i>.apiKey → <PROVIDER>_API_KEY; secrets.<key> → <PROVIDER>_<KEY>
        if len(path) >= 3 and path[0] == "providers" and isinstance(path[1], int):
            provider = spec["providers"][path[1]]["provider"]
            return "_".join([provider, *[str(p) for p in path[2:] if p != "secrets"]])
        return super().placeholder_part(spec, path)

    # -- writes ------------------------------------------------------------

    def _fields(self, ctx: Context, name: str, description: Optional[str], spec: GuardrailSpec) -> Dict[str, Any]:
        problems: List[Problem] = []
        fields = self._request(ctx, name, description, spec, problems, resolve_refs=True)
        if problems:
            raise HTTPException(422, "; ".join(f"{p.path}: {p.message}" for p in problems))
        return fields

    def create(self, ctx: Context, name: str, description: Optional[str], spec: GuardrailSpec) -> GuardrailConfig:
        body = GuardrailConfigCreateRequest(**self._fields(ctx, name, description, spec))
        return configs.create(
            ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, body, ctx.audit, ctx.logger,
            ctx.encryption_service, keep_omitted_secrets=False,
        )

    def update(self, ctx: Context, row: GuardrailConfig, name: str, description: Optional[str],
               spec: GuardrailSpec) -> GuardrailConfig:
        # Every field set, the groups left out, at the revision the apply
        # holds the row at; a secret the document does not state is removed.
        body = GuardrailConfigUpdate(**self._fields(ctx, name, description, spec), revision=row.revision)
        return configs.update(
            ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, body, ctx.audit, ctx.logger,
            ctx.encryption_service, keep_omitted_secrets=False,
        )

    def delete(self, ctx: Context, row: GuardrailConfig) -> None:
        configs.delete(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, ctx.audit, ctx.logger)


def provider_secrets_is_sealed(value: str) -> bool:
    from app.services.oauth.encryption_service import has_ciphertext_shape

    return has_ciphertext_shape(value)
