# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Declarative Configuration API: `/v1/admin/config`.

Configuration as code (Community): a client sends `ai.brutor/config/v1`
documents and the server plans and applies them in one transaction through
the same service functions its REST endpoints use
(`app/services/config_as_code/engine.py`).

* `GET  /config/kinds`            the kinds, their apply order and permissions
* `GET  /config/schema`           each kind's JSON Schema, and the plan and apply documents' (the provider contract)
* `POST /config/plan`             a plan; nothing is written
* `POST /config/apply`            an apply, optionally of a saved plan
* `GET  /config/export`           the live resources as documents
* `GET  /config/stacks`           the stacks and what they own
* `GET  /config/stacks/{name}`    one stack
* `DELETE /config/stacks/{name}`  release a stack: it owns nothing any more, its Stack document is deleted, no resource is

The stacks routes are the `Stack` kind's (`config_stack:read`, and
`config_stack:manage` to release): a stack's own document is stored
(`config_stacks`), planned, applied and exported like any kind's.

A stack a feature keeps itself (a policy bundle's, in the Enterprise
Edition: `composition/config_stacks.py`) is refused to an apply and a
release here (409 `stack_managed`); its listing names its manager.
* `GET  /config/ownership`        which resources stacks own (the Admin Console's "Managed as code")

A plan or an apply is JSON, or `multipart/form-data` when its documents
carry bundles (a `Skill`'s): the request document as the `request` part and
each bundle as a `bundle` part named `<name>.zip`.

No permission of its own: a route asks for any permission of the kinds it
serves (read for the reads and the plan, a write for the apply and the
release), and each change needs exactly the permission its kind's REST
endpoint asks for, checked per document. An apply never grants more than
the endpoints would.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Optional, Type

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ValidationError
from sqlalchemy.orm import Session

from app.composition.config_kinds import CONFIG_KINDS
from app.composition.config_stacks import CONFIG_STACK_MANAGERS
from app.core.admin_user.dependencies import (
    get_audit_logger,
    get_current_admin,
    limit_exports,
    require_permission,
    resolve_tenant_id,
)
from app.core.admin_user.permissions import Permission
from app.constants import agent_skill as skill_constants
from app.core.logging_system import BrutorLogger
from app.core import validation_errors
from app.core.refusal import Refusal
from app.database import get_db
from app.database.models.config_ownership import ConfigOwnership
from app.services.config_as_code import engine
from app.services.config_as_code.documents import (
    API_VERSION,
    STACK_KIND,
    ConfigApplyRequest,
    ConfigApplyResult,
    ConfigExport,
    ConfigKind,
    ConfigKindList,
    ConfigKindPermissions,
    MAX_BUNDLES,
    ConfigMetadata,
    ConfigOwnedResource,
    ConfigOwnershipList,
    ConfigPlan,
    ConfigPlanRequest,
    ConfigSchema,
    ConfigStackDetail,
    ConfigStack,
    ConfigStackList,
    ConfigStackReleased,
    ConfigStackMember,
)
from app.services.config_as_code.keys import Keys
from app.services.config_as_code.kinds import doc_case
from app.services.config_as_code.kinds.base import Bundle, Context

#: The largest `request` part of a multipart plan or apply (its documents).
_REQUEST_PART_MAX_BYTES = 32 * 1024 * 1024


def _kind_permissions(read: bool) -> tuple:
    """The Community kinds' permissions (read or write), and the Enterprise
    kinds' by kind (registered by the Enterprise extension: none in a
    Community composition)."""
    community, enterprise = set(), {}
    for spec in CONFIG_KINDS.applied():
        h = CONFIG_KINDS.handler(spec.kind)
        permissions = set(h.read_permissions() if read else h.write_permissions())
        if spec.feature is None:
            community |= permissions
        else:
            enterprise[spec.kind] = tuple(sorted(permissions))
    return tuple(sorted(community)), enterprise


def _any_kind_permission(read: bool):
    """A dependency: the caller holds a permission of a configuration kind
    (a read one, or a write one), a Community kind's or an Enterprise kind's.
    The per-document checks come after. The document names the Community
    kinds' permissions as the requirement and the Enterprise kinds' as what
    the Enterprise Edition adds (`app/core/operation_permissions.py`)."""
    community, enterprise = _kind_permissions(read)
    permissions = tuple(sorted(set(community).union(*enterprise.values())))

    def dependency(request: Request, admin_and_type: tuple = Depends(get_current_admin)):
        admin, admin_type = admin_and_type
        # The tenant first: a principal that acts on no tenant is refused
        # before anything else is read (`resolve_tenant_id`).
        resolve_tenant_id(admin, admin_type, request.query_params.get("tenant_id"))
        if not any(admin.has_permission(p) for p in permissions):
            raise HTTPException(403, "Permission required: one of " + ", ".join(permissions))
        limit_exports(request, admin, admin_type)
        return admin

    dependency.required_permissions = community  # type: ignore[attr-defined]
    dependency.enterprise_permissions = enterprise  # type: ignore[attr-defined]
    return dependency


def _inline(schema: Dict[str, Any]) -> Dict[str, Any]:
    """A model's JSON Schema with its `$defs` written in place (a request
    body's schema in `openapi_extra` cannot name components)."""
    defs = schema.pop("$defs", {})

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str) and ref.startswith("#/$defs/"):
                return walk(dict(defs[ref.split("/")[-1]]))
            return {k: walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    return walk(schema)


def _request_body(model: Type[BaseModel]) -> Dict[str, Any]:
    """The `openapi_extra` of a plan or apply: JSON, or multipart with bundles."""
    schema = _inline(model.model_json_schema())
    return {"requestBody": {"required": True, "content": {
        "application/json": {"schema": schema},
        "multipart/form-data": {
            "schema": {
                "type": "object",
                "required": ["request"],
                "properties": {
                    "request": {**schema, "description": "The request document (JSON)"},
                    "bundle": {"type": "array", "maxItems": MAX_BUNDLES,
                               "items": {"type": "string", "format": "binary"},
                               "description": "A bundle per document that carries one (a Skill's `spec.source`, "
                                              "packed): a zip named `<metadata.name>.zip`"},
                },
            },
            "encoding": {"request": {"contentType": "application/json"}, "bundle": {"contentType": "application/zip"}},
        },
    }}}


@dataclass
class _Received:
    body: Any
    bundles: Dict[str, Bundle]


def _bundle_refusal(message: str, **details: Any) -> Refusal:
    return Refusal(422, "bundle_invalid", message, **details)


async def _receive(request: Request, model: Type[BaseModel]) -> _Received:
    """The request document and its bundles: a JSON body, or a multipart one
    (`request` and `bundle` parts). Each bundle at most the skill import's
    archive limit, all of them together too, at most `MAX_BUNDLES`."""
    content_type = request.headers.get("content-type", "")
    bundles: Dict[str, Bundle] = {}
    if content_type.startswith("multipart/form-data"):
        try:
            form = await request.form(max_files=MAX_BUNDLES, max_fields=4, max_part_size=_REQUEST_PART_MAX_BYTES)
        except HTTPException:
            raise
        except Exception as e:
            raise _bundle_refusal(f"The multipart body cannot be read ({type(e).__name__})") from None
        unknown = sorted(set(form.keys()) - {"request", "bundle"})
        if unknown:
            raise _bundle_refusal("A multipart plan or apply has a `request` part and `bundle` parts only",
                                  parts=unknown)
        raw = form.getlist("request")
        if len(raw) != 1 or not isinstance(raw[0], str):
            raise _bundle_refusal("A multipart plan or apply has one `request` part (the request document, JSON)")
        text = raw[0]
        total = 0
        for part in form.getlist("bundle"):
            if isinstance(part, str):
                raise _bundle_refusal("A `bundle` part is a file (a zip)")
            filename = part.filename or ""
            if not filename.endswith(".zip") or "/" in filename or "\\" in filename or len(filename) <= len(".zip"):
                raise _bundle_refusal(f"A bundle is named `<metadata.name>.zip`, not {filename!r}", filename=filename)
            data = await part.read(skill_constants.ARCHIVE_MAX_BYTES + 1)
            total += len(data)
            if len(data) > skill_constants.ARCHIVE_MAX_BYTES or total > skill_constants.ARCHIVE_MAX_BYTES:
                raise Refusal(413, "bundle_too_large", "The bundles are larger than the skill archive limit "
                              f"({skill_constants.ARCHIVE_MAX_BYTES} bytes, all of them together)",
                              limit=skill_constants.ARCHIVE_MAX_BYTES)
            bundle = Bundle(filename=filename, data=data, sha256="sha256:" + hashlib.sha256(data).hexdigest())
            if bundle.name in bundles:
                raise _bundle_refusal(f"Two bundles are named {filename}", filename=filename)
            bundles[bundle.name] = bundle
    else:
        text = (await request.body()).decode("utf-8", errors="replace")
    # A number JSON has not is refused as any text that is not JSON is, and
    # a refusal says where and what, never the value (app/core/validation_errors.py).
    try:
        sent = validation_errors.loads(text)
    except json.JSONDecodeError as e:
        raise validation_errors.json_refused(e) from None
    try:
        body = model.model_validate(sent)
    except ValidationError as e:
        raise validation_errors.body_refused(validation_errors.problems(e, sent, model)) from None
    return _Received(body=body, bundles=bundles)


async def _plan_request(request: Request) -> _Received:
    return await _receive(request, ConfigPlanRequest)


async def _apply_request(request: Request) -> _Received:
    return await _receive(request, ConfigApplyRequest)


def _iso(value) -> Optional[str]:
    return value.isoformat() if value is not None else None


def make_context(request: Request, db: Session, admin_and_type: tuple, tenant_id: Optional[str], *,
                 logger: BrutorLogger, encryption_service=None, mcp_server_manager=None, secrets=None,
                 fingerprint_kid: Optional[str] = None, bundles=None, stack_manager: Optional[str] = None) -> Context:
    """The engine's context of a request: the caller, the tenant it acts on
    (a system administrator's `tenant_id`), the tenant's keys and what the
    client sent. A stack manager (`composition/config_stacks.py`) names
    itself as `stack_manager`."""
    admin, admin_type = admin_and_type
    tid = resolve_tenant_id(admin, admin_type, tenant_id)
    keys = Keys(tid, engine.unix_now())
    return Context(
        request=request, db=db, admin=admin, admin_type=admin_type, tenant_id=tid,
        audit=get_audit_logger(), logger=logger, encryption_service=encryption_service, keys=keys,
        secrets=dict(secrets or {}), fingerprint_kid=fingerprint_kid or keys.current_kid(),
        mcp_server_manager=mcp_server_manager, bundles=dict(bundles or {}), stack_manager=stack_manager,
    )


def create_config_router(logger: BrutorLogger, encryption_service=None, mcp_server_manager=None) -> APIRouter:
    router = APIRouter(prefix="/admin/config", tags=["Configuration as code"])
    reads = _any_kind_permission(read=True)
    writes = _any_kind_permission(read=False)

    def _context(request: Request, db: Session, admin_and_type: tuple, tenant_id: Optional[str],
                 secrets=None, fingerprint_kid: Optional[str] = None, bundles=None) -> Context:
        return make_context(request, db, admin_and_type, tenant_id, logger=logger,
                            encryption_service=encryption_service, mcp_server_manager=mcp_server_manager,
                            secrets=secrets, fingerprint_kid=fingerprint_kid, bundles=bundles)

    @router.get("/kinds", response_model=ConfigKindList, summary="The configuration kinds")
    def list_kinds(
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(reads),
    ) -> ConfigKindList:
        kinds = []
        for spec in CONFIG_KINDS.specs():
            if spec.applies:
                h = CONFIG_KINDS.handler(spec.kind)
                kinds.append(ConfigKind(
                    kind=spec.kind, order=spec.order, description=h.description, feature=spec.feature,
                    natural_key=h.natural_key, references=list(h.references_to), applies=True,
                    permissions=ConfigKindPermissions(read=h.permissions.read, create=h.permissions.create,
                                                update=h.permissions.update, delete=h.permissions.delete),
                ))
        return ConfigKindList(kinds=kinds)

    @router.get("/schema", response_model=ConfigSchema, summary="The JSON Schema of each kind and of the plan documents")
    def get_schema(
        kind: Optional[str] = Query(None, description="One kind only"),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(reads),
    ) -> ConfigSchema:
        specs = [s for s in CONFIG_KINDS.applied() if kind is None or s.kind == kind]
        if kind is not None and not specs:
            raise HTTPException(404, f"No configuration kind {kind!r}")
        kinds = {}
        for spec in specs:
            h = CONFIG_KINDS.handler(spec.kind)
            spec_schema = h.spec_model.model_json_schema(by_alias=True)
            defs = spec_schema.pop("$defs", {})
            kinds[spec.kind] = {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$id": f"https://docs.brutor.ai/schemas/config/v1/{spec.kind}.json",
                "title": spec.kind,
                "description": h.description,
                "type": "object",
                "additionalProperties": False,
                "required": ["apiVersion", "kind", "metadata", "spec"],
                "properties": {
                    "apiVersion": {"const": API_VERSION},
                    "kind": {"const": spec.kind},
                    "metadata": ConfigMetadata.model_json_schema(),
                    "spec": spec_schema,
                },
                "$defs": defs,
            }
            doc_case.file_schema_prose(kinds[spec.kind])
            if h.examples:
                kinds[spec.kind]["examples"] = copy.deepcopy(list(h.examples))
            if h.unmanaged_fields:
                # What files do not manage, and the writer that does.
                kinds[spec.kind]["x-brutor-unmanaged"] = {f"spec.{k}": v for k, v in sorted(h.unmanaged_fields.items())}
        contract = {
            name: m.model_json_schema()
            for name, m in (("PlanRequest", ConfigPlanRequest), ("ApplyRequest", ConfigApplyRequest),
                            ("Plan", ConfigPlan), ("ApplyResult", ConfigApplyResult), ("Export", ConfigExport))
        }
        return ConfigSchema(kinds=kinds, contract=contract)

    @router.post("/plan", response_model=ConfigPlan, summary="Plan a set of configuration documents (writes nothing)",
                 openapi_extra=_request_body(ConfigPlanRequest))
    def plan(
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(reads),
        # Read after the caller is known: an unauthorised body is never parsed.
        received: _Received = Depends(_plan_request),
    ) -> ConfigPlan:
        body = received.body
        ctx = _context(request, db, admin_and_type, tenant_id, body.secrets, bundles=received.bundles)
        try:
            return engine.build_plan(ctx, body, lock=False).plan
        finally:
            # A plan writes nothing, whatever a check did on the way.
            db.rollback()

    @router.post("/apply", response_model=ConfigApplyResult, summary="Apply a set of configuration documents",
                 openapi_extra=_request_body(ConfigApplyRequest))
    def apply(
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(writes),
        # Read after the caller is known: an unauthorised body is never parsed.
        received: _Received = Depends(_apply_request),
    ) -> ConfigApplyResult:
        body = received.body
        kid = body.plan.fingerprint_kid if body.plan is not None else None
        ctx = _context(request, db, admin_and_type, tenant_id, body.secrets, kid, received.bundles)
        result = engine.apply(ctx, body)
        if result.committed:
            db.commit()
            # Discovery and the like, through their own paths, after the commit.
            result = engine.run_followups(ctx, result)
        return result

    @router.get("/export", response_model=ConfigExport, summary="Export the live configuration as documents")
    def export(
        request: Request,
        kind: Optional[List[str]] = Query(None, description="The kinds to export (repeat); all readable ones by default"),
        stack: Optional[str] = Query(None, description="Only the resources this stack owns"),
        full: bool = Query(False, description="Every field, defaults included"),
        generated: Literal["all", "only", "exclude"] = Query(
            "all", description="Documents a tool generated (`ai.brutor/generated-by`): all, only them, or none of them"
        ),
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(reads),
    ) -> ConfigExport:
        ctx = _context(request, db, admin_and_type, tenant_id)
        return engine.export(ctx, kind, stack, full, generated)

    def _managers(ctx: Context, stacks) -> dict:
        """`{stack: manager name}` of the stacks a manager keeps."""
        return {stack: specs[0].name for stack, specs in
                CONFIG_STACK_MANAGERS.managers_of(ctx.db, ctx.tenant_id, set(stacks)).items()}

    def _info(ctx: Context, name: str, rows, managed_by: Optional[str] = None) -> ConfigStack:
        members = [r for r in rows if r.kind != STACK_KIND]
        kinds = {}
        for r in members:
            kinds[r.kind] = kinds.get(r.kind, 0) + 1
        last = max(rows, key=lambda r: r.applied_at) if rows else None
        stored = engine.stored_stack(ctx, name)
        return ConfigStack(
            name=name, managed_by=managed_by,
            document=engine.stack_document(ctx, stored) if stored is not None else None,
            resources=len(members), kinds=kinds,
            last_applied_at=_iso(last.applied_at) if last else None,
            last_applied_by=last.applied_by if last else None,
            generated_by=sorted({r.generated_by for r in members if r.generated_by}),
        )

    @router.get("/stacks", response_model=ConfigStackList, summary="The stacks and what they own")
    def list_stacks(
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.CONFIG_STACK_READ)),
    ) -> ConfigStackList:
        ctx = _context(request, db, admin_and_type, tenant_id)
        by_stack: dict = {name: [] for name in engine.stack_names(ctx)}
        for r in engine.stack_rows(ctx):
            by_stack[r.stack].append(r)
        managed = _managers(ctx, by_stack)
        stacks = [_info(ctx, name, rows, managed.get(name)) for name, rows in sorted(by_stack.items())]
        return ConfigStackList(stacks=stacks, total=len(stacks))

    @router.get("/stacks/{name}", response_model=ConfigStackDetail, summary="One stack")
    def get_stack(
        name: str,
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.CONFIG_STACK_READ)),
    ) -> ConfigStackDetail:
        ctx = _context(request, db, admin_and_type, tenant_id)
        rows = engine.stack_rows(ctx, name)
        if not rows and engine.stored_stack(ctx, name) is None:
            raise HTTPException(404, f"No stack {name!r}")
        members = [
            ConfigStackMember(kind=r.kind, name=r.name, resource_id=r.resource_id, exists=engine.exists(ctx, r),
                          applied_digest=r.applied_digest, applied_at=_iso(r.applied_at), applied_by=r.applied_by,
                          channel=r.channel, generated_by=r.generated_by)
            for r in rows if r.kind != STACK_KIND
        ]
        return ConfigStackDetail(**_info(ctx, name, rows, _managers(ctx, [name]).get(name)).model_dump(), members=members)

    @router.get("/ownership", response_model=ConfigOwnershipList,
                summary="The resources configuration stacks own (\"Managed as code\")")
    def ownership(
        request: Request,
        kind: Optional[str] = Query(None, description="One kind only (the caller needs its read permission)"),
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(reads),
    ) -> ConfigOwnershipList:
        """What the Admin Console marks "Managed as code (stack ...)" and warns
        about before an edit: an edit in the console is a change outside the
        stack, which its next plan reports (`changed_outside`) and its next
        apply puts back. Without `kind`, the kinds the caller may read."""
        ctx = _context(request, db, admin_and_type, tenant_id)
        if kind is not None:
            spec = CONFIG_KINDS.get(kind)
            if spec is None or not spec.applies:
                raise HTTPException(404, f"No configuration kind {kind!r}")
            permission = CONFIG_KINDS.handler(kind).permissions.read
            if not ctx.admin.has_permission(permission):
                raise Refusal(403, "permissions_missing", "Reading what stacks own of a kind needs its read permission",
                              permissions=[permission])
            kinds = [kind]
        else:
            kinds = [s.kind for s in CONFIG_KINDS.applied()
                     if ctx.admin.has_permission(CONFIG_KINDS.handler(s.kind).permissions.read)]
        rows = (db.query(ConfigOwnership).filter(ConfigOwnership.tenant_id == ctx.tenant_id,
                                                 ConfigOwnership.kind.in_(kinds))
                .order_by(ConfigOwnership.kind, ConfigOwnership.name).all()) if kinds else []
        managed = _managers(ctx, {r.stack for r in rows})
        resources = [ConfigOwnedResource(kind=r.kind, name=r.name, resource_id=r.resource_id, stack=r.stack,
                                         managed_by=managed.get(r.stack), applied_at=_iso(r.applied_at), applied_by=r.applied_by,
                                         generated_by=r.generated_by) for r in rows]
        return ConfigOwnershipList(resources=resources, total=len(resources))

    @router.delete("/stacks/{name}", response_model=ConfigStackReleased,
                   summary="Release a stack (deletes its Stack document, no resource)")
    def release_stack(
        name: str,
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.CONFIG_STACK_MANAGE)),
    ) -> ConfigStackReleased:
        ctx = _context(request, db, admin_and_type, tenant_id)
        had_document = engine.stored_stack(ctx, name) is not None
        released = engine.release(ctx, name)
        db.commit()
        return ConfigStackReleased(name=name, released=released, document_deleted=had_document)

    return router
