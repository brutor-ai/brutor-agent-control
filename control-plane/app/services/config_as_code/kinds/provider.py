# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `Provider` kind: an LLM provider of the tenant (`/v1/admin/providers`).

    apiVersion: ai.brutor/config/v1
    kind: Provider
    metadata: {name: internal-vllm}       # the provider's key (slug)
    spec:
      displayName: Internal vLLM
      category: self_hosted
      region: eu-west-1
      defaultApiUrl: https://vllm.internal.example/v1
      defaultAuthType: api_key
      enabled: true

The name is the provider's key, the slug the gateway dispatches on
(`[a-z0-9][a-z0-9_-]{0,63}`, unique per tenant). A provider holds no
credential: a model carries its own (`Model.spec.apiKey`). The providers
seeded from the catalogue (`openai`, `anthropic`, ...) are part of the
catalogue, not configured instances: a `Model` references them by name, a
`Provider` document may not name one (it is refused), and an export leaves
them out. Writes go through `app/services/llm_providers.py`.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from fastapi import HTTPException
from pydantic import Field, ValidationError

from app.core import validation_errors

from app.api.v1.models.admin.llm_provider import LLProviderCreate, LLProviderUpdate
from app.core.admin_user.permissions import Permission
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.services import llm_providers
from app.services.config_as_code.kinds.base import (
    Context,
    KindHandler,
    KindPermissions,
    Problem,
    Unplannable,
    camel_path,
    dump,
    spec_from_request,
)

_KEY = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")

ProviderSpec = spec_from_request(
    "ProviderSpec",
    LLProviderCreate,
    exclude=("key", "version"),
    doc="A tenant LLM provider; `metadata.name` is its key.",
    display_name=(str, Field(..., min_length=1, max_length=255, description="Human-readable name for the admin UI")),
)


class ProviderKind(KindHandler):
    kind = "Provider"
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "Provider",
        "metadata": {"name": "vllm-internal"},
        "spec": {
            "displayName": "Internal vLLM",
            "notes": "The vLLM cluster of the platform team",
            "category": "self_hosted",
            "defaultApiUrl": "https://vllm.internal.example.com/v1",
        },
    },)
    description = "An LLM provider of the tenant, by its key (/v1/admin/providers)"
    spec_model = ProviderSpec
    permissions = KindPermissions(
        read=Permission.AI_MODEL_READ.value,
        create=Permission.AI_MODEL_CREATE.value,
        update=Permission.AI_MODEL_UPDATE.value,
        delete=Permission.AI_MODEL_DELETE.value,
    )

    # -- documents ---------------------------------------------------------

    def _request(self, name: str, spec: Any) -> LLProviderCreate:
        return LLProviderCreate(key=name, **{f: getattr(spec, f) for f in type(spec).model_fields})

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> Dict[str, Any]:
        document = f"{self.kind}/{name}"
        problems: List[Problem] = []
        if not _KEY.fullmatch(name):
            problems.append(Problem(document, "metadata.name", "a provider's name is its key: lower-case letters, "
                                    "digits, '_' and '-', starting with a letter or digit, at most 64"))
        if description is not None:
            problems.append(Problem(document, "metadata.description", "a provider has no description: use spec.notes"))
        live = self.find_by_name(ctx, name, False)
        if live is not None and live.is_system:
            problems.append(Problem(document, "metadata.name", f"{name!r} is a provider of the catalogue, not a "
                                    "configured one: a Model references it by name; it is not a Provider document",
                                    "catalogue_provider"))
        if problems:
            raise Unplannable(problems)
        fields = {"key": name, **{f: getattr(spec, f) for f in type(spec).model_fields}}
        try:
            request = LLProviderCreate(**fields)
        except ValidationError as e:
            # Where and what, never what the document holds (app/core/validation_errors.py).
            raise Unplannable([Problem(document, camel_path(err["loc"]), err["msg"].removeprefix("Value error, "))
                               for err in validation_errors.problems(e, fields, LLProviderCreate)]) from None
        try:
            if live is None:
                from app.services.tenant.tenant_service import TenantService

                TenantService.check_feature_access(ctx.db, ctx.tenant_id, "models")
        except HTTPException as e:
            raise Unplannable([Problem(document, "spec", str(e.detail))]) from None
        return self._normalized(request)

    def _normalized(self, request: LLProviderCreate) -> Dict[str, Any]:
        return dump(ProviderSpec.model_validate(
            {f: getattr(request, f) for f in ProviderSpec.model_fields}, by_name=True,
        ))

    # -- live state --------------------------------------------------------

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[LlmProvider]:
        # The catalogue's providers too: a Model references them.
        q = ctx.db.query(LlmProvider).filter(LlmProvider.tenant_id == ctx.tenant_id, LlmProvider.key == name)
        return (q.with_for_update() if lock else q).first()

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[LlmProvider]:
        q = ctx.db.query(LlmProvider).filter(LlmProvider.tenant_id == ctx.tenant_id, LlmProvider.id == resource_id)
        return (q.with_for_update() if lock else q).first()

    def list_live(self, ctx: Context) -> List[LlmProvider]:
        """The tenant's configured providers (never the catalogue's)."""
        return (
            ctx.db.query(LlmProvider)
            .filter(LlmProvider.tenant_id == ctx.tenant_id, LlmProvider.is_system == False)  # noqa: E712
            .order_by(LlmProvider.key)
            .all()
        )

    def live_document(self, ctx: Context, row: LlmProvider) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        values = {f: getattr(row, "metadata_" if f == "metadata" else f) for f in ProviderSpec.model_fields}
        return row.key, None, dump(ProviderSpec.model_validate(values, by_name=True)), []

    def dependents(self, ctx: Context, row: LlmProvider) -> List[Tuple[str, str]]:
        models = ctx.db.query(LLModel.name).filter(LLModel.tenant_id == ctx.tenant_id, LLModel.provider_id == row.id)
        return [("Model", m.name) for m in models.order_by(LLModel.name).all()]

    # -- writes ------------------------------------------------------------

    def create(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> LlmProvider:
        return llm_providers.create(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id,
                                    self._request(name, spec), ctx.audit, ctx.logger)

    def update(self, ctx: Context, row: LlmProvider, name: str, description: Optional[str], spec: Any) -> LlmProvider:
        # Every field set: the document states the whole provider.
        request = self._request(name, spec)
        body = LLProviderUpdate(**{f: getattr(request, f) for f in LLProviderUpdate.model_fields if f != "version"})
        return llm_providers.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, body,
                                    ctx.audit, ctx.logger)

    def delete(self, ctx: Context, row: LlmProvider) -> None:
        llm_providers.delete(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, ctx.audit, ctx.logger)
