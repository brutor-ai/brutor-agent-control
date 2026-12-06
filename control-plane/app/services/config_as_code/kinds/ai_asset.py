# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `AIAsset` kind: the governance an operator records of an AI asset in
the asset register (`/v1/admin/assets`).

    apiVersion: ai.brutor/config/v1
    kind: AIAsset
    metadata: {name: support-chat}        # the governed resource's name
    spec:
      subjectKind: Model                  # the governed resource's kind
      owner: ml-platform
      lifecycleStage: approved            # proposed | approved | active | deprecated | retired
      intendedUse: Answers customer questions about orders
      gpaiClassification: gpai            # a Model's only: none | gpai | gpai_systemic_risk
      operatedBy: third_party             # self | third_party
      tags: [customer-facing]

The register holds one asset per resource of the tenant (a provider, a
model, an MCP server, a skill, an AI System, a routing group, an agent
identity, an agent card), found by its sync. A document names the resource
by kind and name: the engine knows the asset as `<subjectKind>/<name>`, and
the resource's kind must be a configuration kind of the server. A manual asset, one with no resource of the tenant
(an externally hosted model the tenant governs without proxying it), is
written with `spec.external` instead (`{assetKind: llm_model}`), its
reference as `metadata.name` and its `displayName`; the engine knows it as
`external:<assetKind>/<reference>`.

The document states the operator's governance fields, every one: an
omitted field is the register's default (no owner, `active`, untiered,
`off`), never "leave it as it is". A discovered asset's display name and
presentation are the sync's, and its review status is the register's
workflow: neither is part of the document. `riskTier` is an AI System's
only (a component's exposure derives from the systems that bind it),
`gpaiClassification` a model's only, and `enforcementMode` only `off` in
this release. Writes go through `app/services/asset_registry_service.py`;
an asset whose resource the same apply creates is made the way the sync
makes it, then given its governance. A prune deletes the asset; the next
sync finds the resource again with the register's defaults.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, Tuple

from fastapi import HTTPException
from pydantic import Field, PrivateAttr, field_validator, model_validator

from app.core.admin_user.permissions import Permission
from app.database.models.ai_asset import (
    ASSET_KIND_AGENT_CARD,
    ASSET_KIND_AGENT_IDENTITY,
    ASSET_KIND_AI_SYSTEM,
    ASSET_KIND_LLM_MODEL,
    ASSET_KIND_LLM_PROVIDER,
    ASSET_KIND_MCP_SERVER,
    ASSET_KIND_ROUTING_GROUP,
    ASSET_KIND_SKILL,
    ASSET_KINDS,
    ENFORCEMENT_OFF,
    LIFECYCLE_ACTIVE,
    LIFECYCLE_STAGES,
    RISK_TIERS,
    SOURCE_MANUAL,
    STATUS_OK,
    AiAsset,
)
from app.services.asset_registry_service import AssetRegistryError, AssetRegistryService
from app.services.config_as_code.kinds import references, scoped
from app.services.config_as_code.kinds.base import (
    Context,
    KindHandler,
    KindPermissions,
    Problem,
    Reference,
    SpecModel,
    Unplannable,
    dump,
)

#: The configuration kind of each asset kind's resource.
SUBJECT_KINDS: Dict[str, str] = {
    "Provider": ASSET_KIND_LLM_PROVIDER,
    "Model": ASSET_KIND_LLM_MODEL,
    "MCPServer": ASSET_KIND_MCP_SERVER,
    "Skill": ASSET_KIND_SKILL,
    "AISystem": ASSET_KIND_AI_SYSTEM,
    "RoutingGroup": ASSET_KIND_ROUTING_GROUP,
    "AgentIdentity": ASSET_KIND_AGENT_IDENTITY,
    "AgentCard": ASSET_KIND_AGENT_CARD,
}
_KIND_OF = {asset_kind: kind for kind, asset_kind in SUBJECT_KINDS.items()}

#: The prefix of a manual asset's qualified name.
EXTERNAL = "external:"

SubjectKind = Literal[tuple(SUBJECT_KINDS)]  # type: ignore[valid-type]
AssetKind = Literal[tuple(sorted(ASSET_KINDS))]  # type: ignore[valid-type]
LifecycleStage = Literal[tuple(sorted(LIFECYCLE_STAGES))]  # type: ignore[valid-type]
RiskTier = Literal[tuple(sorted(RISK_TIERS))]  # type: ignore[valid-type]

_service = AssetRegistryService()


class ExternalAsset(SpecModel):
    """A manual asset: no resource of the tenant stands behind it."""

    asset_kind: AssetKind = Field(..., description="What kind of AI asset it is")


class AIAssetSpec(SpecModel):
    """The governance of one AI asset; `metadata.name` is its resource's name
    (or a manual asset's reference)."""

    subject_kind: Optional[SubjectKind] = Field(
        None, description="The kind of the governed resource, named by metadata.name; not with `external`")
    external: Optional[ExternalAsset] = Field(
        None, description="A manual asset (no resource of the tenant): metadata.name is its reference; not with "
                          "`subjectKind`")
    display_name: Optional[str] = Field(
        None, max_length=255, description="A manual asset's display name (a discovered asset's is its resource's)")
    owner: Optional[str] = Field(None, max_length=255, description="Who is accountable for the asset")
    lifecycle_stage: LifecycleStage = Field(LIFECYCLE_ACTIVE, description="The asset's governance lifecycle")
    risk_tier: Optional[RiskTier] = Field(
        None, description="An AI System's risk tier (EU AI Act aligned); a component's derives from its systems")
    intended_use: Optional[str] = Field(None, max_length=10000, description="What the asset is used for")
    gpai_classification: Optional[Literal["none", "gpai", "gpai_systemic_risk"]] = Field(
        None, description="A model's general-purpose AI track; `none` and an omitted value both read as unassessed")
    operated_by: Optional[Literal["self", "third_party"]] = Field(
        None, description="Who operates the asset: `third_party` for a constituent you do not control")
    enforcement_mode: Literal["off"] = Field(
        ENFORCEMENT_OFF, description="Only `off` in this release: the gateway does not read the asset register")
    tags: List[str] = Field(default_factory=list, max_length=100, description="The asset's tags (a set)")
    #: The resource's name (`metadata.name`), set when the engine names the document.
    _subject_name: Optional[str] = PrivateAttr(None)

    @field_validator("tags")
    @classmethod
    def _tags(cls, value: List[str]) -> List[str]:
        for tag in value:
            if not tag or not tag.strip() or len(tag) > 100:
                raise ValueError("a tag is 1 to 100 characters, not blank")
        # A set: listed once each, in one order.
        return sorted(set(value))

    @field_validator("gpai_classification")
    @classmethod
    def _gpai(cls, value: Optional[str]) -> Optional[str]:
        # The register stores "not a GPAI model" and "unassessed" alike.
        return None if value == "none" else value

    @model_validator(mode="after")
    def _one_subject(self) -> "AIAssetSpec":
        if (self.subject_kind is None) == (self.external is None):
            raise ValueError("state one of `subjectKind` (a resource of the tenant) and `external` (a manual asset)")
        if self.display_name is not None and self.external is None:
            raise ValueError("`displayName` is a manual asset's: a discovered asset's is its resource's name")
        return self


def _http(e: AssetRegistryError) -> HTTPException:
    return HTTPException(status_code={"not_found": 404, "duplicate": 409}.get(e.code, 422), detail=e.message)


def _split(qualified: str) -> Tuple[str, str]:
    """`(prefix, name)`: the subject's kind, or `external:<assetKind>`."""
    prefix, _, name = qualified.partition("/")
    return prefix, name


def _asset_kind(prefix: str) -> str:
    return prefix[len(EXTERNAL):] if prefix.startswith(EXTERNAL) else SUBJECT_KINDS[prefix]


def _subject_available(kind: str) -> bool:
    from app.composition.config_kinds import CONFIG_KINDS

    spec = CONFIG_KINDS.get(kind)
    return spec is not None and spec.applies


class AIAssetKind(KindHandler):
    kind = "AIAsset"
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "AIAsset",
        "metadata": {"name": "support-chat"},
        "spec": {
            "subjectKind": "Model",
            "owner": "ml-platform",
            "lifecycleStage": "approved",
            "intendedUse": "Answers customer questions about their orders",
            "gpaiClassification": "gpai",
            "operatedBy": "third_party",
            "tags": ["customer-facing"],
        },
    }, {
        "apiVersion": "ai.brutor/config/v1",
        "kind": "AIAsset",
        "metadata": {"name": "vendor-x/claims-scorer"},
        "spec": {
            "external": {"assetKind": "llm_model"},
            "displayName": "Claims scorer (hosted by the vendor)",
            "owner": "claims-team",
            "lifecycleStage": "proposed",
            "operatedBy": "third_party",
        },
    })
    description = "The governance of an AI asset in the asset register (/v1/admin/assets)"
    spec_model = AIAssetSpec
    references_to = tuple(SUBJECT_KINDS)
    unmanaged_fields = {
        "displayName": "a discovered asset's display name is its resource's, refreshed by the register's sync",
        "status": "the review status is the register's workflow (the sync flags an asset whose resource is gone)",
    }
    permissions = KindPermissions(
        read=Permission.AI_ASSET_READ.value,
        create=Permission.AI_ASSET_WRITE.value,
        update=Permission.AI_ASSET_WRITE.value,
        delete=Permission.AI_ASSET_WRITE.value,
    )

    # -- documents ---------------------------------------------------------

    natural_key = f"{EXTERNAL}{{spec.external.assetKind}}/{{metadata.name}} | {{spec.subjectKind}}/{{metadata.name}}"

    def qualified_name(self, name: str, spec: AIAssetSpec) -> str:
        if spec.external is not None:
            return f"{EXTERNAL}{spec.external.asset_kind}/{name}"
        if not _subject_available(spec.subject_kind):
            raise Unplannable([Problem(f"{self.kind}/{name}", "spec.subjectKind", f"{spec.subject_kind} is not a "
                                       "configuration kind of this server: its assets are governed in the console",
                                       "subject_kind_unavailable")])
        spec._subject_name = name
        return f"{spec.subject_kind}/{name}"

    def metadata_name(self, qualified: str) -> str:
        return _split(qualified)[1]

    def references(self, spec: AIAssetSpec) -> List[Reference]:
        # The resource, by the document's own name (named by `qualified_name`).
        if spec.subject_kind is None or spec._subject_name is None:
            return []
        return [Reference(spec.subject_kind, spec._subject_name, "metadata.name")]

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: AIAssetSpec) -> Dict[str, Any]:
        document = f"{self.kind}/{name}"
        prefix, _ = _split(name)
        problems = scoped.refuse_description(self.kind, name, description)
        try:
            _service._checked_governance(
                _asset_kind(prefix), lifecycle_stage=spec.lifecycle_stage, risk_tier=spec.risk_tier,
                gpai_classification=spec.gpai_classification, operated_by=spec.operated_by,
                enforcement_mode=spec.enforcement_mode,
            )
        except AssetRegistryError as e:
            path = {"risk_tier_system_only": "spec.riskTier", "gpai_llm_model_only": "spec.gpaiClassification"}
            problems.append(Problem(document, path.get(e.code, "spec"), e.message, e.code))
        if problems:
            raise Unplannable(problems)
        return dump(spec)

    # -- live state --------------------------------------------------------

    def _query(self, ctx: Context):
        return ctx.db.query(AiAsset).filter(AiAsset.tenant_id == ctx.tenant_id)

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[AiAsset]:
        prefix, own = _split(name)
        q = self._query(ctx)
        if prefix.startswith(EXTERNAL):
            q = q.filter(AiAsset.asset_kind == prefix[len(EXTERNAL):], AiAsset.ref_id == own,
                         AiAsset.source == SOURCE_MANUAL)
        else:
            created = ctx.created.get((prefix, own))
            ids = [created] if created is not None else references.resolve_live(ctx, prefix, own)
            if len(ids) != 1:
                return None
            q = q.filter(AiAsset.asset_kind == SUBJECT_KINDS[prefix], AiAsset.ref_id == ids[0],
                         AiAsset.source != SOURCE_MANUAL)
        return (q.with_for_update() if lock else q).first()

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[AiAsset]:
        q = self._query(ctx).filter(AiAsset.id == resource_id)
        return (q.with_for_update() if lock else q).first()

    def _name(self, ctx: Context, row: AiAsset) -> Optional[str]:
        """The qualified name of a live asset; None for one that cannot be
        named (its resource's kind is not a configuration kind here, or the
        resource is gone)."""
        if row.source == SOURCE_MANUAL:
            return f"{EXTERNAL}{row.asset_kind}/{row.ref_id}"
        kind = _KIND_OF.get(row.asset_kind)
        if kind is None or not _subject_available(kind):
            return None
        subject = references.name_of(ctx, kind, row.ref_id)
        return None if subject is None else f"{kind}/{subject}"

    def list_live(self, ctx: Context) -> List[AiAsset]:
        named = [(self._name(ctx, row), row) for row in self._query(ctx).all()]
        return [row for name, row in sorted((p for p in named if p[0] is not None), key=lambda p: p[0])]

    def live_document(self, ctx: Context, row: AiAsset) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        warnings: List[str] = []
        name = self._name(ctx, row)
        manual = row.source == SOURCE_MANUAL
        if name is None:
            # Its resource is gone (the sync flags it): named by the id it had.
            kind = _KIND_OF.get(row.asset_kind, row.asset_kind)
            name = f"{kind}/{row.ref_id}"
            warnings.append(f"{self.kind}/{name}: its resource no longer exists")
        prefix, _ = _split(name)
        spec = AIAssetSpec.model_validate({
            **({"external": {"assetKind": row.asset_kind}, "displayName": row.display_name} if manual
               else {"subjectKind": prefix}),
            "owner": row.owner,
            "lifecycleStage": row.lifecycle_stage or LIFECYCLE_ACTIVE,
            "riskTier": row.risk_tier,
            "intendedUse": row.intended_use,
            "gpaiClassification": row.gpai_classification,
            "operatedBy": row.operated_by,
            "enforcementMode": row.enforcement_mode or ENFORCEMENT_OFF,
            "tags": list(row.tags or []),
        })
        return name, None, dump(spec), warnings

    def unmanaged(self, ctx: Context, row: AiAsset) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        if row.source != SOURCE_MANUAL and row.display_name:
            out["displayName"] = row.display_name
        if row.status and row.status != STATUS_OK:
            out["status"] = row.status
        return out

    def followups(self, resource: Any) -> List[str]:
        # Nothing reads the register at runtime in this release.
        return []

    # -- writes ------------------------------------------------------------

    def _governance(self, spec: AIAssetSpec) -> Dict[str, Any]:
        return {
            "owner": spec.owner,
            "lifecycle_stage": spec.lifecycle_stage,
            "risk_tier": spec.risk_tier,
            "intended_use": spec.intended_use,
            "gpai_classification": spec.gpai_classification,
            "operated_by": spec.operated_by,
            "enforcement_mode": spec.enforcement_mode,
            "tags": spec.tags or None,
        }

    def _audit(self, ctx: Context, action: str, asset: AiAsset, details: Dict[str, Any]) -> None:
        ctx.audit.log(action=action, db=ctx.db, admin=ctx.admin, resource_type="ai_asset", resource_id=asset.id,
                      tenant_id=ctx.tenant_id, details=details)

    def create(self, ctx: Context, name: str, description: Optional[str], spec: AIAssetSpec) -> AiAsset:
        prefix, own = _split(name)
        try:
            if spec.external is not None:
                asset = _service.create_asset(ctx.db, ctx.tenant_id, asset_kind=spec.external.asset_kind, ref_id=own,
                                              display_name=spec.display_name, source=SOURCE_MANUAL,
                                              **self._governance(spec))
            else:
                subject = references.resolve_id(ctx, prefix, own, "metadata.name")
                # The asset the sync would make of the resource, then its governance.
                asset = _service.discover(ctx.db, ctx.tenant_id, SUBJECT_KINDS[prefix], subject)
                if asset is None:
                    raise HTTPException(422, f"metadata.name: {prefix} {own!r} has no asset in the register")
                _service.replace_governance(ctx.db, ctx.tenant_id, asset, **self._governance(spec))
        except AssetRegistryError as e:
            raise _http(e) from None
        self._audit(ctx, "ai_asset.create", asset, {"asset_kind": asset.asset_kind, "ref_id": asset.ref_id})
        return asset

    def update(self, ctx: Context, row: AiAsset, name: str, description: Optional[str], spec: AIAssetSpec) -> AiAsset:
        fields = self._governance(spec)
        manual = row.source == SOURCE_MANUAL
        try:
            _service.replace_governance(ctx.db, ctx.tenant_id, row, display_name=spec.display_name,
                                        set_display_name=manual, **fields)
        except AssetRegistryError as e:
            raise _http(e) from None
        if manual:
            fields["display_name"] = spec.display_name
        self._audit(ctx, "ai_asset.update", row, {k: v for k, v in fields.items() if v is not None})
        return row

    def delete(self, ctx: Context, row: AiAsset) -> None:
        try:
            _service.delete_asset(ctx.db, ctx.tenant_id, row.id)
        except AssetRegistryError as e:
            raise _http(e) from None
        self._audit(ctx, "ai_asset.delete", row, {})
