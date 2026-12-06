# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `Model` kind: an LLM model the tenant configured (`/v1/admin/llms`).

    apiVersion: ai.brutor/config/v1
    kind: Model
    metadata: {name: gpt-main, description: The default chat model}
    spec:
      providerRef: {name: openai}            # a Provider (the tenant's or the catalogue's), by key
      modelName: gpt-5.2
      mode: chat
      apiKey: {secretRef: {env: OPENAI_API_KEY}}
      defaultTemperature: 0.2
      rateLimitRpm: 600
      fallbackModels: [{name: claude-bedrock}]   # tried in order when this model's call fails
      routingGroup: {name: chat-pool}            # a RoutingGroup: this model is one of its members
      routingWeight: 3
    ---
    kind: Model
    metadata: {name: claude-bedrock}
    spec:
      providerRef: {name: bedrock}
      modelName: anthropic.claude-sonnet-5-5
      mode: chat
      authType: aws_iam
      providerConfig: {awsRegion: eu-west-1}
      providerSecrets:
        awsAccessKeyId: {secretRef: {env: MODEL_CLAUDE_BEDROCK_AWS_ACCESS_KEY_ID}}
        awsSecretAccessKey: {secretRef: {env: MODEL_CLAUDE_BEDROCK_AWS_SECRET_ACCESS_KEY}}

A configured instance only (the global model catalogue is browsed and
imported, never declared). The name is the model's natural key, unique per
tenant. The settings are those of the admin API's create request, camelCase,
with its defaults. The credentials are references only: `apiKey`, and a
cloud provider's secret keys under `providerSecrets` (its other keys under
`providerConfig`); a credential a document does not state is not stored.

The fallback chain (`fallbackModels`) names other models, in order; a
model stated in the same documents is written before the models whose
chains name it, and a chain that leads back to its model (directly or
through the chains of the models it names, stated or live) is refused at
plan time, as the admin API refuses it at save time.

Its routing-group membership is the model's: `routingGroup` names a
`RoutingGroup` (applied before models) and `routingWeight` is its weight in
the group's balancing. The model's mode is the group's, and the gateway must
be able to forward to it as a member (both refused at plan time, as the admin
API refuses them at save time). A model that leaves a group leaves the
group's tier map. A model deleted by a prune leaves its group first; one a
kept group's tier map or fallback lists name is refused (409 `in_use`).

Not part of a Model: its resource groups (a `ResourceGroup` document binds
models; a model created here joins the Default group, as one created in the
console does) and the virtual model of a routing group (refused: the
routing group owns it). Writes go through `app/services/llm_models.py`.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated, Any, Dict, List, Optional, Tuple, get_args

from fastapi import HTTPException
from pydantic import AfterValidator, ConfigDict, Field, TypeAdapter, ValidationError, ValidationInfo, WithJsonSchema, create_model

from app.core import validation_errors
from pydantic.alias_generators import to_camel

from app.api.v1.models.admin import governance_documents, limits_documents
from app.api.v1.models.admin.llm_model import LLModelCreate, LLModelUpdate
from app.api.v1.models.admin.model_capabilities import ModelCapabilitiesDocument
from app.api.v1.models.admin.model_request_defaults import (
    JSON_SCHEMA_BOUND,
    MAX_TOOLS,
    ResponseFormatDocument,
    StreamOptionsDocument,
    ToolsDocument,
)
from app.core.admin_user.permissions import Permission
from app.database.models.llm_model import LLModel
from app.services import llm_models
from app.services.config_as_code.kinds import closed, doc_case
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
    camel_path,
    dump,
    resolve_secret,
    spec_from_request,
    stored_value,
)
from app.services.llm import provider_config as rules

#: A stored credential that does not open with this control plane's key
#: (its fingerprint says so; it is never shown).
UNREADABLE = "unreadable"
_UNOPENED = object()
#: The request fields a Model document does not state as settings (its own
#: envelope, its references, its credentials, its bindings, its fallback
#: chain, and its routing-group membership, stated by reference).
NOT_SETTINGS = frozenset({
    "name", "description", "provider_id", "provider", "api_key", "provider_config", "group_ids",
    "routing_group_id", "routing_weight", "fallback_models", "version",
})
SETTINGS = tuple(f for f in LLModelCreate.model_fields if f not in NOT_SETTINGS)
#: The settings that are product documents, written in camelCase in files.
FILE_DOCUMENTS = ("tenant_limits", "tenant_governance", "capabilities", "response_format", "stream_options", "tools")
#: The members of those documents that are JSON Schema documents, kept as
#: written: a response format's schema, a function's parameters.
OPAQUE = {"response_format": frozenset({"schema"}), "tools": frozenset({"parameters"})}
SECRET_KEYS = (*rules.AWS_SECRET_KEYS, *rules.GCP_SECRET_KEYS, *rules.AZURE_SECRET_KEYS)
PUBLIC_KEYS = tuple(k for k in rules.KNOWN_KEYS if k not in SECRET_KEYS)

ModelProviderConfig = create_model(
    "ModelProviderConfig", __base__=SpecModel,
    __doc__="A cloud provider's settings of the model (not its secrets)",
    **{k: (Optional[str], Field(None, min_length=1)) for k in PUBLIC_KEYS},
)
ModelProviderSecrets = create_model(
    "ModelProviderSecrets", __base__=SpecModel,
    __doc__="A cloud provider's credentials of the model, by reference",
    **{k: (Optional[SecretRef], None) for k in SECRET_KEYS},
)

TENANT_LIMITS_DESCRIPTION = (
    "The model's limits across the tenant (camelCase): every group's limits on the model are folded with them, "
    "the most restrictive applying. An LLM limits document (budget, tokens, requests, throughput, "
    "concurrency); a media model's (audio_speech, audio_transcription, image_generation, video_generation) also "
    "holds its mode's media limits beside those sections: dailyRequests, monthlyRequests, dailyBudgetUsd, "
    "monthlyBudgetUsd, the mode's units a day and a month (dailyCharacters, dailyAudioSeconds, dailyImages, "
    "dailyVideoSeconds and their monthly ones) and the warning percentages."
)


def _tenant_limits_of_the_mode(value: Any, info: ValidationInfo) -> Any:
    """The document's tenant limits, held in the file's form to the closed
    limits document of the document's mode (a chat model's when it states
    none)."""
    if value is None:
        return None
    return closed.check(limits_documents.model_tenant_limits(info.data.get("mode") or "chat"), value, camel=True)


def _limits_schema(model: type) -> Dict[str, Any]:
    return closed.inline(TypeAdapter(model).json_schema(), doc_case.camel)


#: A model's tenant limits as a file writes them: one of the closed
#: documents (which one is the mode's: `_MODE_TIES`).
ModelTenantLimitsDoc = Annotated[Optional[Any], AfterValidator(_tenant_limits_of_the_mode), WithJsonSchema({
    "anyOf": [*(_limits_schema(m) for m in (limits_documents.ModelLlmLimits, *limits_documents.MODEL_LIMITS.values())),
              {"type": "null"}],
    "description": TENANT_LIMITS_DESCRIPTION,
})]


#: A model's tenant-wide governance as a file writes it (camelCase); the
#: admin API's check (the model's mode's) holds it at plan time.
ModelTenantGovernanceDoc = closed.Tied(
    "mode", governance_documents.MEDIA_GOVERNANCE,
    "The model's governance across the tenant (camelCase), folded with every group's, the most restrictive "
    "applying: an LLM governance document (temperature, contextWindow, toolUse, systemPrompt); a media model's "
    "(and an embedding model's) is its mode's media governance, flat (for example maxInputCharacters, "
    "sizeWhitelist, maxDurationSeconds, dimWhitelist)",
    default=governance_documents.LlmGovernanceDocument, what="the mode")


def _mode_ties(schema: Dict[str, Any]) -> None:
    """The tenant limits of a document are its mode's: a media mode's
    document, or (any other mode, or none stated) the LLM limits one."""
    media = sorted(limits_documents.MODEL_LIMITS)

    def limits(model: type) -> Dict[str, Any]:
        return {"properties": {"tenantLimits": {"anyOf": [_limits_schema(model), {"type": "null"}]}}}

    schema["allOf"] = [
        *({"if": {"properties": {"mode": {"const": mode}}, "required": ["mode"]},
           "then": limits(limits_documents.MODEL_LIMITS[mode])} for mode in media),
        {"if": {"not": {"properties": {"mode": {"enum": media}}, "required": ["mode"]}},
         "then": limits(limits_documents.ModelLlmLimits)},
        # Its tenant governance is its mode's.
        *ModelTenantGovernanceDoc.ties("tenantGovernance", "mode"),
    ]


_ModelSpecFields = spec_from_request(
    "ModelSpec",
    LLModelCreate,
    exclude=NOT_SETTINGS,
    doc="An LLM model the tenant configured; `metadata.name` is its name.",
    provider_ref=(NameRef, Field(..., description="The Provider, by key (the tenant's or the catalogue's)")),
    api_key=(Optional[SecretRef], Field(None, description="The model's API key, by reference")),
    provider_config=(Optional[ModelProviderConfig], Field(None, description="A cloud provider's settings")),
    provider_secrets=(Optional[ModelProviderSecrets], Field(None, description="A cloud provider's secrets")),
    fallback_models=(List[NameRef], Field(
        default_factory=list,
        description="The failover chain: other models, by name, tried in order when this model's call fails "
                    "with a retryable error. A chain never leads back to its model.")),
    routing_group=(Optional[NameRef], Field(
        None, description="The RoutingGroup this model is a member of, by name; the group's mode is the model's")),
    routing_weight=(int, Field(
        1, ge=0, description="The model's weight in its routing group (0 = fallback-only under weighted shuffle)")),
    tenant_limits=(ModelTenantLimitsDoc, Field(None, description=TENANT_LIMITS_DESCRIPTION)),
    tenant_governance=(ModelTenantGovernanceDoc.annotation, Field(None)),
    capabilities=(closed.block(
        ModelCapabilitiesDocument,
        "What the model is and supports, as the catalogue describes it (camelCase): contextWindow, "
        "maxOutputTokens, modalities, and the flags the gateway forwards by (supportsFunctionCalling, "
        "supportsReasoning, supportsResponseSchema, requiresResponsesApi, temperatureLocked, "
        "toolsRequireReasoningEffortNone), among others", camel=True), Field(None)),
    response_format=(closed.block(
        ResponseFormatDocument,
        "The response format of a request that sets none (camelCase, sent in the provider's names): "
        "{type: text}, {type: json_object}, or {type: json_schema, jsonSchema: {name, description, schema, "
        f"strict}}; the schema is a JSON Schema document, kept as written ({JSON_SCHEMA_BOUND})",
        camel=True, opaque=OPAQUE["response_format"]), Field(None)),
    stream_options=(closed.block(
        StreamOptionsDocument,
        "The stream options of a streamed request that sets none (camelCase, sent in the provider's names): "
        "includeUsage, includeObfuscation", camel=True), Field(None)),
    tools=(closed.block(
        ToolsDocument,
        f"The functions offered to a request that offers none (at most {MAX_TOOLS}, each named once): "
        "{type: function, function: {name, description, parameters, strict}}; the parameters are a JSON "
        f"Schema document, kept as written ({JSON_SCHEMA_BOUND})",
        camel=True, opaque=OPAQUE["tools"]), Field(None)),
)


class ModelSpec(_ModelSpecFields):
    """An LLM model the tenant configured; `metadata.name` is its name."""

    model_config = ConfigDict(json_schema_extra=_mode_ties, title="ModelSpec")


def _optional(annotation: Any) -> bool:
    return type(None) in get_args(annotation)


def _found(document: str, found: List[Dict[str, Any]]) -> List[Problem]:
    """The problems of a validation error, as `validation_errors.problems`
    answered them (where and what, never the value)."""
    aliases = {"provider_config": "providerConfig", "api_key": "apiKey"}
    return [Problem(document, camel_path(e["loc"], aliases), e["msg"].removeprefix("Value error, ")) for e in found]


def _problems(document: str, error: Exception) -> List[Problem]:
    """The problems of a refusal (an HTTPException)."""
    detail = getattr(error, "detail", error)
    return [Problem(document, "spec", str(detail))]


class ModelKind(KindHandler):
    kind = "Model"
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "Model",
        "metadata": {"name": "support-chat", "labels": {"team": "support"}},
        "spec": {
            "providerRef": {"name": "vllm-internal"},
            "modelName": "llama-4-scout",
            "mode": "chat",
            "apiUrl": "https://vllm.internal.example.com/v1",
            "apiKey": {"secretRef": {"env": "VLLM_API_KEY"}},
            "defaultMaxTokens": 2048,
        },
    },)
    description = "An LLM model the tenant configured, with its credentials by reference (/v1/admin/llms)"
    spec_model = ModelSpec
    references_to = ("Provider", "RoutingGroup", "Model")
    permissions = KindPermissions(
        read=Permission.AI_MODEL_READ.value,
        create=Permission.AI_MODEL_CREATE.value,
        update=Permission.AI_MODEL_UPDATE.value,
        delete=Permission.AI_MODEL_DELETE.value,
    )

    # -- documents ---------------------------------------------------------

    def references(self, spec: Any) -> List[Reference]:
        return [Reference("Provider", spec.provider_ref.name, "spec.providerRef"),
                *([Reference("RoutingGroup", spec.routing_group.name, "spec.routingGroup")] if spec.routing_group else []),
                *(Reference("Model", ref.name, f"spec.fallbackModels[{i}]") for i, ref in enumerate(spec.fallback_models))]

    def live_references(self, ctx: Context) -> Dict[str, List[str]]:
        graph = llm_models.fallback_graph(ctx.db, ctx.tenant_id)
        names = dict(ctx.db.query(LLModel.id, LLModel.name).filter(LLModel.tenant_id == ctx.tenant_id).all())
        return {names[i]: [names[t] for t in chain if t in names] for i, chain in graph.items() if i in names}

    def _chain_problems(self, ctx: Context, document: str, spec: Any, mode: Optional[str]) -> List[Problem]:
        """The admin API's save-time check of a fallback chain (each entry a
        model the gateway forwards to as a fallback), on each entry as it
        will be: as its document states it, or as it is."""
        problems: List[Problem] = []
        for i, ref in enumerate(spec.fallback_models):
            found = self.fallback_problem(ctx, ref.name, mode)
            if found:
                problems.append(Problem(document, f"spec.fallbackModels[{i}]", *found))
        return problems

    def fallback_problem(self, ctx: Context, name: str, mode: Optional[str]) -> Optional[Tuple[str, str]]:
        """Why the model `name` (as its document of this plan states it, or
        as it is) cannot be a fallback of a `mode` model or routing group, as
        (message, code); None when it can, or when it does not exist (the
        engine refuses the reference)."""
        from app.services.llm import availability
        from app.services.llm.destination import forward_problem
        from app.services.llm.forward_candidates import FALLBACK

        planned = ctx.planned.get(("Model", name))
        if planned is not None:
            provider, model_name = planned.provider_ref.name, planned.model_name
            not_served = availability.not_served_reason(
                retire_date=planned.retire_date, provider_enabled=self._provider_enabled(ctx, provider),
                mode=planned.mode)
        else:
            row = self.find_by_name(ctx, name, False)
            if row is None:
                return None
            if row.is_routing:
                return (f"{name!r} is the virtual model of routing group {row.routing_group_id}: name the group "
                        "(routingGroupRef)", "fallback_is_routing_group")
            provider, model_name = (row.provider.key if row.provider else None), row.model_name
            not_served = availability.row_not_served_reason(row)
        problem = forward_problem(provider, model_name, mode, FALLBACK)
        if problem:
            return problem, "fallback_not_forwardable"
        if not_served:
            return (f"{name!r} ({model_name}) cannot be a fallback: {not_served}, and the gateway does not serve it",
                    "fallback_not_served")
        return None

    @staticmethod
    def _provider_enabled(ctx: Context, key: str) -> Optional[bool]:
        planned = ctx.planned.get(("Provider", key))
        if planned is not None:
            return bool(getattr(planned, "enabled", True))
        from app.database.models.llm_provider import LlmProvider

        row = ctx.db.query(LlmProvider.enabled).filter(LlmProvider.tenant_id == ctx.tenant_id,
                                                       LlmProvider.key == key).first()
        return bool(row[0]) if row is not None else None

    def _credentials(self, ctx: Context, document: str, spec: Any,
                     problems: List[Problem]) -> Tuple[Optional[str], Optional[Dict[str, str]]]:
        """The API key and the provider config (in clear) the document states."""
        api_key = resolve_secret(ctx, spec.api_key, document, "spec.apiKey", problems) if spec.api_key else None
        config: Dict[str, str] = {}
        if spec.provider_config is not None:
            config.update({k: v for k, v in dump(spec.provider_config).items() if v is not None})
            config = {k: config[to_camel(k)] for k in PUBLIC_KEYS if to_camel(k) in config}
        if spec.provider_secrets is not None:
            for key in SECRET_KEYS:
                ref = getattr(spec.provider_secrets, key)
                if ref is not None:
                    value = resolve_secret(ctx, ref, document, f"spec.providerSecrets.{to_camel(key)}", problems)
                    if value is not None:
                        config[key] = value
        return api_key, (config or None)

    def _request_fields(self, name: str, description: Optional[str], spec: Any, api_key: Optional[str],
                        config: Optional[Dict[str, str]], provider_id: Optional[str] = None) -> Dict[str, Any]:
        """The admin API's create request of the document, as its fields."""
        return dict(
            name=name, description=description, provider_id=provider_id, api_key=api_key, provider_config=config,
            **{f: getattr(spec, f) for f in SETTINGS if f not in FILE_DOCUMENTS},
            **{f: doc_case.to_product(getattr(spec, f), opaque=OPAQUE.get(f, frozenset())) for f in FILE_DOCUMENTS},
        )

    def _request(self, name: str, description: Optional[str], spec: Any, api_key: Optional[str],
                 config: Optional[Dict[str, str]], provider_id: Optional[str] = None) -> LLModelCreate:
        return LLModelCreate(**self._request_fields(name, description, spec, api_key, config, provider_id))

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> Dict[str, Any]:
        document = f"{self.kind}/{name}"
        problems: List[Problem] = []
        api_key, config = self._credentials(ctx, document, spec, problems)
        if problems:
            raise Unplannable(problems)
        provider = spec.provider_ref.name
        live = self.find_by_name(ctx, name, False)
        if live is not None and live.is_routing:
            raise Unplannable([Problem(document, "metadata.name", "the virtual model of a routing group: its routing "
                                       "group manages it", "routing_group_model")])
        # The admin API's save-time checks, on the model as it will be stored.
        fields = self._request_fields(name, description, spec, api_key, config)
        try:
            request = LLModelCreate(**fields)
        except ValidationError as e:
            raise Unplannable(_found(document, validation_errors.problems(e, fields, LLModelCreate))) from None
        try:
            from app.services.llm.destination import destination_problem

            for problem in (
                destination_problem(provider, request.mode, request.model_name, request.api_url),
                rules.problem(provider, config),
            ):
                if problem:
                    raise HTTPException(422, problem)
            llm_models._require_cloud_credential(
                provider, model_name=request.model_name, api_url=request.api_url, api_key=api_key, config=config,
                enabled=bool(request.enabled), auth_type=request.auth_type, mode=request.mode,
            )
            llm_models._run_save_checks(provider, {"supports_batch": request.supports_batch})
            if live is None:
                from app.services.tenant.tenant_service import TenantService

                TenantService.check_feature_access(ctx.db, ctx.tenant_id, "models")
        except HTTPException as e:
            raise Unplannable(_problems(document, e)) from None
        chain = self._chain_problems(ctx, document, spec, request.mode) + self._member_problems(
            ctx, document, spec, request, provider, live)
        if chain:
            raise Unplannable(chain)
        return self._normalized(ctx, request, provider, api_key, config, [r.name for r in spec.fallback_models],
                                spec.routing_group.name if spec.routing_group else None, spec.routing_weight,
                                document)

    def _member_problems(self, ctx: Context, document: str, spec: Any, request: Any, provider: str,
                         live: Optional[LLModel]) -> List[Problem]:
        """The admin API's save-time checks of a membership: the group's mode
        is the model's, and the gateway can forward to the model as a member."""
        from app.services.llm import availability
        from app.services.llm.forward_candidates import member_problem

        if spec.routing_group is None:
            return []
        group = spec.routing_group.name
        planned = ctx.planned.get(("RoutingGroup", group))
        if planned is not None:
            mode = getattr(planned.mode, "value", planned.mode)
        else:
            from app.services import routing_groups

            row = routing_groups.find(ctx.db, ctx.tenant_id, group)
            if row is None:
                return []  # the engine refused the reference
            mode = row.mode or "chat"
        out: List[Problem] = []
        model_mode = getattr(request.mode, "value", request.mode)
        if mode != model_mode:
            out.append(Problem(document, "spec.routingGroup", f"the routing group {group!r} serves {mode}, this model "
                               f"{model_mode}: a group's models share its mode", "routing_group_mode_mismatch"))
            return out
        not_served = availability.not_served_reason(
            retire_date=request.retire_date, provider_enabled=self._provider_enabled(ctx, provider), mode=model_mode)
        problem = member_problem(provider, request.model_name, model_mode, not_served)
        if problem:
            out.append(Problem(document, "spec.routingGroup", problem, "member_not_forwardable"))
        return out

    def _normalized(self, ctx: Context, request: Any, provider: str, api_key: Optional[str],
                    config: Optional[Dict[str, Any]], fallbacks: List[str], routing_group: Optional[str],
                    routing_weight: Optional[int], document: str = "Model") -> Dict[str, Any]:
        """The normalized spec of a model as stored: its settings, its
        provider by key, its fallback chain by name, every credential as its
        fingerprint."""
        values = {to_camel(f): stored_value(LLModel.__table__, f, getattr(request, f)) for f in SETTINGS}
        for f in FILE_DOCUMENTS:
            values[to_camel(f)] = doc_case.to_file(values[to_camel(f)], opaque=OPAQUE.get(f, frozenset()))
        sent = {
            **values, "providerRef": {"name": provider}, "fallbackModels": [{"name": n} for n in fallbacks],
            "routingGroup": {"name": routing_group} if routing_group else None,
            "routingWeight": 1 if routing_weight is None else routing_weight}
        try:
            out = dump(ModelSpec.model_validate(sent))
        except ValidationError as e:
            raise Unplannable(_found(document, validation_errors.problems(e, sent, ModelSpec))) \
                from None
        out["apiKey"] = self._fingerprint(ctx, api_key)
        config = config or {}
        public = {to_camel(k): config[k] for k in PUBLIC_KEYS if config.get(k)}
        secrets = {to_camel(k): self._fingerprint(ctx, config[k]) for k in SECRET_KEYS if config.get(k)}
        out["providerConfig"] = public or None
        out["providerSecrets"] = secrets or None
        return out

    @staticmethod
    def _fingerprint(ctx: Context, value: Any) -> Optional[Dict[str, str]]:
        if value is None or value == "":
            return None
        if value is _UNOPENED:
            return {FINGERPRINT: UNREADABLE}
        return {FINGERPRINT: ctx.fingerprint(value)}

    # -- live state --------------------------------------------------------

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[LLModel]:
        q = ctx.db.query(LLModel).filter(LLModel.tenant_id == ctx.tenant_id, LLModel.name == name)
        return (q.with_for_update() if lock else q).first()

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[LLModel]:
        q = ctx.db.query(LLModel).filter(LLModel.tenant_id == ctx.tenant_id, LLModel.id == resource_id)
        return (q.with_for_update() if lock else q).first()

    def list_live(self, ctx: Context) -> List[LLModel]:
        """The tenant's configured models, without the routing groups' virtual ones."""
        rows = ctx.db.query(LLModel).filter(LLModel.tenant_id == ctx.tenant_id).order_by(LLModel.name).all()
        return [r for r in rows if not r.is_routing]

    def live_document(self, ctx: Context, row: LLModel) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        warnings: List[str] = []
        values: Dict[str, Any] = {}
        for f in SETTINGS:
            value = getattr(row, f)
            info = LLModelCreate.model_fields[f]
            if value is None and not _optional(info.annotation):
                # A column a row of before a default left empty: the default.
                value = info.get_default(call_default_factory=True)
            values[f] = value
        request = LLModelCreate.model_construct(**values)
        enc = ctx.encryption_service
        api_key, unreadable_key = rules.opened(row.api_key, enc, rules.api_key_row(row.id, row.tenant_id))
        if unreadable_key:
            warnings.append(f"Model/{row.name}: its stored API key does not open with this control plane's key")
            api_key = _UNOPENED
        config = None
        if row.provider_config:
            config = rules.read(row.provider_config, enc, rules.model_row(row.id, row.tenant_id))
            if config is None:
                warnings.append(f"Model/{row.name}: its stored provider config does not open with this control "
                                "plane's key")
                config = {k: _UNOPENED for k in SECRET_KEYS}
        provider = row.provider.key if row.provider is not None else ""
        fallbacks: List[str] = []
        for entry in row.fallback_models if isinstance(row.fallback_models, list) else []:
            targets = llm_models.fallback_targets(ctx.db, ctx.tenant_id, entry)
            if len(targets) == 1:
                fallbacks.append(targets[0].name)
                continue
            # Kept as stored: a document naming it is refused until it names one model.
            fallbacks.append(str(entry))
            warnings.append(f"Model/{row.name}: its fallback entry {entry!r} " + (
                "names no model (the gateway skips it)" if not targets else
                f"names {len(targets)} models by their model name; name one"))
        spec = self._normalized(ctx, request, provider, api_key, config, fallbacks, row.routing_group_id,
                                row.routing_weight, f"Model/{row.name}")
        return row.name, row.description, spec, warnings

    def dependents(self, ctx: Context, row: LLModel) -> List[Tuple[str, str]]:
        names = dict(ctx.db.query(LLModel.id, LLModel.name).filter(LLModel.tenant_id == ctx.tenant_id).all())
        referrers = sorted(names[i] for i, chain in llm_models.fallback_graph(ctx.db, ctx.tenant_id).items()
                           if i != row.id and row.id in chain and i in names)
        from app.services import routing_groups

        groups = {g.id for g in routing_groups.tier_referrers(ctx.db, ctx.tenant_id, row.id)}
        groups |= {g.id for g in routing_groups.fallback_referrers(ctx.db, ctx.tenant_id, row.id)}
        return ([("ResourceGroup", g.name) for g in (row.resource_groups or [])] + [("Model", n) for n in referrers]
                + [("RoutingGroup", g) for g in sorted(groups)])

    def effects(self, ctx: Context, name: str, spec: Dict[str, Any], row: Optional[LLModel]) -> List[str]:
        if row is None or not row.routing_group_id:
            return []
        wanted = (spec.get("routingGroup") or {}).get("name")
        if wanted == row.routing_group_id:
            return []
        from app.services import routing_groups

        return [f"leaves the tier map of routing group {g.id}" for g in
                routing_groups.tier_referrers(ctx.db, ctx.tenant_id, row.id) if g.id == row.routing_group_id]

    def placeholder_part(self, spec: Dict[str, Any], path: Tuple[Any, ...]) -> str:
        # providerSecrets.awsSecretAccessKey → MODEL_<NAME>_AWS_SECRET_ACCESS_KEY; apiKey → MODEL_<NAME>_API_KEY
        return str(path[-1])

    # -- writes ------------------------------------------------------------

    def _write_request(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> LLModelCreate:
        from app.services.config_as_code.kinds import references

        problems: List[Problem] = []
        api_key, config = self._credentials(ctx, f"{self.kind}/{name}", spec, problems)
        if problems:
            raise HTTPException(422, "; ".join(f"{p.path}: {p.message}" for p in problems))
        provider_id = references.resolve_id(ctx, "Provider", spec.provider_ref.name, "spec.providerRef")
        request = self._request(name, description, spec, api_key, config, provider_id)
        request.routing_group_id = spec.routing_group.name if spec.routing_group else None
        request.routing_weight = spec.routing_weight
        # The chain as the gateway reads it: the models' ids (each written
        # before this one when the documents state it).
        request.fallback_models = [references.resolve_id(ctx, "Model", ref.name, f"spec.fallbackModels[{i}]")
                                   for i, ref in enumerate(spec.fallback_models)] or None
        return request

    def create(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> LLModel:
        return llm_models.create(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id,
                                 self._write_request(ctx, name, description, spec), ctx.audit, ctx.logger,
                                 ctx.encryption_service)

    def update(self, ctx: Context, row: LLModel, name: str, description: Optional[str], spec: Any) -> LLModel:
        # Every setting, both credentials (a credential not stated is
        # removed), the fallback chain (an empty one cleared) and the
        # routing-group membership (none stated: out of its group) set; the
        # resource groups are left out, so they stay as they are.
        request = self._write_request(ctx, name, description, spec)
        fields = {f: getattr(request, f) for f in LLModelUpdate.model_fields
                  if f in LLModelCreate.model_fields and f not in ("group_ids", "routing_group_id", "routing_weight",
                                                                  "fallback_models", "version", "provider")}
        membership = {}
        if request.routing_group_id != row.routing_group_id:
            membership["routing_group_id"] = request.routing_group_id
        if request.routing_weight != row.routing_weight:
            membership["routing_weight"] = request.routing_weight
        body = LLModelUpdate(**fields, **membership, fallback_models=request.fallback_models)
        return llm_models.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, body,
                                 ctx.audit, ctx.logger, ctx.encryption_service, replace_provider_config=True)

    def delete(self, ctx: Context, row: LLModel) -> None:
        from app.api.v1.models.admin.in_use import in_use
        from app.services import routing_groups

        if row.routing_group_id:
            # The membership is the document's own: it goes with the model.
            # A tier map of a group this apply keeps that names the model is
            # that group's, and is never changed silently.
            keep = [g for g in routing_groups.tier_referrers(ctx.db, ctx.tenant_id, row.id)
                    if ("RoutingGroup", g.id) not in ctx.deleting]
            if keep:
                raise in_use(f"Cannot delete model \"{row.name}\": the tier map of {len(keep)} routing group(s) names "
                             "it. Remove it from their tiers first.", routing_groups=keep)
            llm_models.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row,
                              LLModelUpdate(routing_group_id=None), ctx.audit, ctx.logger, ctx.encryption_service)
        llm_models.delete(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, ctx.audit, ctx.logger,
                          keep_groups={n for (k, n) in ctx.deleting if k == "RoutingGroup"})

