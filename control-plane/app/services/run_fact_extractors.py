# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Fact extractors: validation and storage.

An extractor names the facts the core reads out of one action's result, per
phase (`response` or `error`):

    {"action": "mcp:<server>/<tool>", "phase": "response",
     "facts": [{"name": "verified", "path": "/structuredContent/verified", "type": "boolean"},
               {"name": "applicant_id", "path": "/structuredContent/applicant_id",
                "type": "string", "sensitive": true}]}

* `action`: exact (no glob), of a family that can be a fact source: an MCP
  tool (`mcp:`), a skill (`skill:`) or an A2A agent (`a2a:`), or one an
  extension registers with its run-step provenance (the Enterprise runtime
  hooks: a host tool, `host:`, whose facts carry the host's provenance). Any other
  family is refused alone (`422 fact_source_unsupported`); in the Community
  Edition `host:` is not an action at all (`422 fact_extractor_invalid`).
* `name`: `^[a-z][a-z0-9_]{0,63}$`, unique in the extractor; `path`: a JSON
  Pointer into the result; `type`: string, integer, number, boolean or
  timestamp; `sensitive`: kept only as a keyed hash.
* 1 to 16 facts; at most 32 extractors per AI System and one per action and
  phase (`409 fact_extractor_exists`); unknown members anywhere are refused.

Every problem is reported at once (`422 fact_extractor_invalid`).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sqlalchemy.orm import Session
from ulid import ULID

from app.constants.run_policies import FACT_EXTRACTOR_NAME_PATTERN, FACT_EXTRACTOR_PHASES
from app.database.models.run_fact_extractor import RunFactExtractor
from app.services.run_policies import RunPolicyRefusal
from app.services.run_policy_grammar import (
    ACTION_PREFIXES,
    FACT_NAME_PATTERN,
    FACT_SOURCE_PREFIXES,
    FACT_TYPES,
    byte_order,
    has_wildcard,
    is_canonical_action,
    is_pointer,
)
from app.core.sync_bridge import block_on
from app.services import admin_audit
from app.services.cache_invalidation import INVALIDATION_RUN_POLICY, invalidate_proxy_cache

FACTS_PER_EXTRACTOR = (1, 16)
EXTRACTORS_PER_SYSTEM = 32

CODE_INVALID = "fact_extractor_invalid"
CODE_SOURCE_UNSUPPORTED = "fact_source_unsupported"
CODE_EXISTS = "fact_extractor_exists"
CODE_NAME_EXISTS = "fact_extractor_name_exists"
CODE_NOT_FOUND = "fact_extractor_not_found"

PROBLEMS: Dict[str, str] = {
    "unknown_member": "unknown member",
    "required": "required",
    "object": "must be an object",
    "string": "must be a string",
    "boolean": "must be a boolean",
    "action": (
        "must be a canonical action: mcp:<server>/<tool>, system:<tool>, skill:<name>, a2a:<card>, "
        "llm:<model> or model:<function>"
    ),
    "action_exact": "must be an exact action (no * or ?)",
    "pointer": "must be a JSON Pointer: starting with /, at most 256 characters and 16 tokens, no - token",
    "fact_name": "must match ^[a-z][a-z0-9_]{0,63}$",
    "fact_name_dup": "duplicate fact name",
    "fact_type": "must be string, integer, number, boolean or timestamp",
    "facts_count": "must hold 1 to 16 facts",
    "extractor_phase": "must be response or error",
    "extractor_limit": "an AI System has at most 32 fact extractors",
    "fact_source": "facts come only from mcp:, skill: and a2a: actions",
    "extractor_name": "must match ^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$",
}

_MEMBERS = ("name", "action", "phase", "facts")
_NAME = re.compile(FACT_EXTRACTOR_NAME_PATTERN)
NAME_MAX = 64
_FACT_MEMBERS = ("name", "path", "type", "sensitive")


def registered_fact_sources() -> Tuple[str, ...]:
    """The fact sources the composition registers beyond the Community three:
    the action prefix of each registered run-step provenance (the runtime
    hooks: `host:`); none in the Community Edition."""
    from app.composition.hooks import run_policy_action_prefixes

    return tuple(sorted(set(run_policy_action_prefixes().values())))


def require_in_plan(db: Session, tenant_id: str, extractor: Any, *, reads: bool = False, request: Any = None,
                    admin: Any = None, admin_type: Any = None) -> None:
    """Refuse (403 `not_in_plan`) an extractor of an Enterprise feature's
    action the tenant's plan does not have on. `reads`: nothing is stored."""
    from app.composition.edition import feature_of_action
    from app.services.tenant import plan as tenant_plan

    action = extractor.get("action") if isinstance(extractor, dict) else None
    feature = feature_of_action(action) if isinstance(action, str) else None
    if feature is not None:
        tenant_plan.require(db, tenant_id, feature, what=f"the action {action}", reads=reads, request=request,
                            admin=admin, admin_type=admin_type)


def validate_extractor(extractor: Any, others: Sequence[Dict[str, Any]],
                       registered_sources: Sequence[str] = ()) -> Dict[str, Any]:
    """The extractor as stored, or a refusal. `others` are the system's other
    extractors (`{action, phase, name}` each); `registered_sources` the fact
    sources an extension registers (`registered_fact_sources()`). `name` is
    optional: the stored dict carries it only when the extractor gives it
    (a create derives one, `default_name`; an update keeps the stored one)."""
    registered = tuple(registered_sources)
    found: List[Tuple[str, str]] = []

    def add(path: str, key: str) -> None:
        found.append((path, PROBLEMS[key]))

    if not isinstance(extractor, dict):
        raise RunPolicyRefusal(422, CODE_INVALID, "The fact extractor is not valid.", [("", PROBLEMS["object"])])
    for key in extractor:
        if key not in _MEMBERS:
            add(f"/{key}", "unknown_member")
    action = extractor.get("action")
    if "action" not in extractor:
        add("/action", "required")
    elif not isinstance(action, str):
        add("/action", "string")
    elif has_wildcard(action):
        add("/action", "action_exact")
    elif not is_canonical_action(action, ACTION_PREFIXES + registered):
        add("/action", "action")
    elif not action.startswith(FACT_SOURCE_PREFIXES + registered):
        raise RunPolicyRefusal(
            422, CODE_SOURCE_UNSUPPORTED, f"{action!r} cannot be a fact source.", [("/action", PROBLEMS["fact_source"])]
        )
    ext_name = extractor.get("name")
    if ext_name is not None and (not isinstance(ext_name, str) or not _NAME.fullmatch(ext_name)):
        add("/name", "extractor_name")
    phase = extractor.get("phase")
    if "phase" not in extractor:
        add("/phase", "required")
    elif phase not in FACT_EXTRACTOR_PHASES:
        add("/phase", "extractor_phase")
    facts = extractor.get("facts")
    if "facts" not in extractor:
        add("/facts", "required")
    elif not isinstance(facts, list) or not FACTS_PER_EXTRACTOR[0] <= len(facts) <= FACTS_PER_EXTRACTOR[1]:
        add("/facts", "facts_count")
    else:
        seen = set()
        for i, fact in enumerate(facts):
            base = f"/facts/{i}"
            if not isinstance(fact, dict):
                add(base, "object")
                continue
            for key in fact:
                if key not in _FACT_MEMBERS:
                    add(f"{base}/{key}", "unknown_member")
            for key in ("name", "path", "type"):
                if key not in fact:
                    add(f"{base}/{key}", "required")
            if "name" in fact:
                name = fact["name"]
                if not isinstance(name, str) or not FACT_NAME_PATTERN.fullmatch(name):
                    add(f"{base}/name", "fact_name")
                elif name in seen:
                    add(f"{base}/name", "fact_name_dup")
                else:
                    seen.add(name)
            if "path" in fact and not is_pointer(fact["path"]):
                add(f"{base}/path", "pointer")
            if "type" in fact and fact["type"] not in FACT_TYPES:
                add(f"{base}/type", "fact_type")
            if "sensitive" in fact and not isinstance(fact["sensitive"], bool):
                add(f"{base}/sensitive", "boolean")
    if not found:
        if any(o.get("action") == action and o.get("phase") == phase for o in others):
            raise RunPolicyRefusal(
                409, CODE_EXISTS, f"This AI System already has a fact extractor for {action} ({phase}).",
            )
        if ext_name is not None and any(o.get("name") == ext_name for o in others):
            raise RunPolicyRefusal(
                409, CODE_NAME_EXISTS, f"This AI System already has a fact extractor named {ext_name!r}.",
            )
        if len(others) + 1 > EXTRACTORS_PER_SYSTEM:
            add("", "extractor_limit")
    if found:
        raise RunPolicyRefusal(422, CODE_INVALID, "The fact extractor is not valid.", found)
    return {
        **({"name": ext_name} if ext_name is not None else {}),
        "action": action,
        "phase": phase,
        "facts": [
            {"name": f["name"], "path": f["path"], "type": f["type"], **({"sensitive": True} if f.get("sensitive") else {})}
            for f in facts
        ],
    }


def list_extractors(db: Session, tenant_id: str, system_id: str) -> List[RunFactExtractor]:
    rows = (
        db.query(RunFactExtractor)
        .filter(RunFactExtractor.tenant_id == tenant_id, RunFactExtractor.group_id == system_id)
        .all()
    )
    return sorted(rows, key=lambda r: (byte_order(r.action), r.phase))


def get_extractor(db: Session, tenant_id: str, system_id: str, extractor_id: str) -> Optional[RunFactExtractor]:
    return (
        db.query(RunFactExtractor)
        .filter(
            RunFactExtractor.tenant_id == tenant_id,
            RunFactExtractor.group_id == system_id,
            RunFactExtractor.id == extractor_id,
        )
        .first()
    )


def _others(db: Session, tenant_id: str, system_id: str, excluding: Optional[str]) -> List[Dict[str, Any]]:
    return [
        {"action": r.action, "phase": r.phase, "name": r.name}
        for r in list_extractors(db, tenant_id, system_id)
        if r.id != excluding
    ]


def default_name(action: str, phase: str) -> str:
    """The name of an extractor whose request names none: its action and its
    phase as a slug (`mcp:crm/get_order`, `response` ->
    `mcp-crm-get-order-response`), the action cut so the phase always fits."""
    head = re.sub(r"[^a-z0-9]+", "-", str(action).lower()).strip("-")
    head = head[: NAME_MAX - len(phase) - 1].rstrip("-")
    return f"{head}-{phase}" if head else phase


def _named(db: Session, tenant_id: str, system_id: str, excluding: Optional[str], name: str) -> None:
    if any(o["name"] == name for o in _others(db, tenant_id, system_id, excluding)):
        raise RunPolicyRefusal(409, CODE_NAME_EXISTS, f"This AI System already has a fact extractor named {name!r}.")


def create_extractor(db: Session, tenant_id: str, system_id: str, body: Any) -> RunFactExtractor:
    valid = validate_extractor(body, _others(db, tenant_id, system_id, None), registered_fact_sources())
    if "name" not in valid:
        valid["name"] = default_name(valid["action"], valid["phase"])
        _named(db, tenant_id, system_id, None, valid["name"])
    now = datetime.now(timezone.utc)
    row = RunFactExtractor(id=f"rfx_{ULID()}", tenant_id=tenant_id, group_id=system_id, version=1,
                           created_at=now, updated_at=now, **valid)
    db.add(row)
    db.flush()
    return row


def update_extractor(db: Session, tenant_id: str, system_id: str, extractor_id: str, body: Any) -> RunFactExtractor:
    """Replace an extractor whole; a body without `name` keeps the stored one."""
    row = get_extractor(db, tenant_id, system_id, extractor_id)
    if row is None:
        raise RunPolicyRefusal(404, CODE_NOT_FOUND, f"Fact extractor {extractor_id!r} not found.")
    valid = validate_extractor(body, _others(db, tenant_id, system_id, extractor_id), registered_fact_sources())
    name = valid.get("name", row.name)
    if (row.action, row.phase, row.facts) != (valid["action"], valid["phase"], valid["facts"]):
        row.action, row.phase, row.facts = valid["action"], valid["phase"], valid["facts"]
        row.version = (row.version or 0) + 1
        row.updated_at = datetime.now(timezone.utc)
    if name != row.name:
        row.name = name
        row.updated_at = datetime.now(timezone.utc)
    db.flush()
    return row


def delete_extractor(db: Session, tenant_id: str, system_id: str, extractor_id: str) -> RunFactExtractor:
    row = get_extractor(db, tenant_id, system_id, extractor_id)
    if row is None:
        raise RunPolicyRefusal(404, CODE_NOT_FOUND, f"Fact extractor {extractor_id!r} not found.")
    db.delete(row)
    db.flush()
    return row


# --- the writes of the admin API and of configuration as code ----------------


def create(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, system: Any,
           extractor: Any) -> RunFactExtractor:
    """Create a fact extractor of `system`, audited, the gateway told at the
    commit. The caller commits. A refusal is the admin API's (`Refusal`)."""
    from app.services.run_policies import refusal_of

    require_in_plan(db, tenant_id, extractor, request=request, admin=admin, admin_type=admin_type)
    try:
        row = create_extractor(db, tenant_id, system.id, extractor)
    except RunPolicyRefusal as refusal:
        raise refusal_of(refusal) from None
    admin_audit.record(request, db, admin, admin_type, action="fact_extractor_create",
                       resource_type="fact_extractor", resource_id=row.id, after=row)
    block_on(invalidate_proxy_cache(request, INVALIDATION_RUN_POLICY, tenant_id, system.id, "create"))
    return row


def update(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, system: Any,
           extractor_id: str, extractor: Any) -> RunFactExtractor:
    """Replace a fact extractor of `system` whole, audited, the gateway told
    at the commit. The caller commits."""
    from app.services.run_policies import refusal_of

    require_in_plan(db, tenant_id, extractor, request=request, admin=admin, admin_type=admin_type)
    before = admin_audit.snapshot(get_extractor(db, tenant_id, system.id, extractor_id))
    try:
        row = update_extractor(db, tenant_id, system.id, extractor_id, extractor)
    except RunPolicyRefusal as refusal:
        raise refusal_of(refusal) from None
    admin_audit.record(request, db, admin, admin_type, action="fact_extractor_update",
                       resource_type="fact_extractor", resource_id=row.id, before=before, after=row)
    block_on(invalidate_proxy_cache(request, INVALIDATION_RUN_POLICY, tenant_id, system.id, "update"))
    return row


def delete(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, system: Any,
           extractor_id: str) -> None:
    """Delete a fact extractor of `system`, audited, the gateway told at the
    commit. The caller commits."""
    from app.services.run_policies import refusal_of

    before = admin_audit.snapshot(get_extractor(db, tenant_id, system.id, extractor_id))
    try:
        delete_extractor(db, tenant_id, system.id, extractor_id)
    except RunPolicyRefusal as refusal:
        raise refusal_of(refusal) from None
    admin_audit.record(request, db, admin, admin_type, action="fact_extractor_delete",
                       resource_type="fact_extractor", resource_id=extractor_id, before=before)
    block_on(invalidate_proxy_cache(request, INVALIDATION_RUN_POLICY, tenant_id, system.id, "delete"))


__all__ = [
    "CODE_EXISTS", "CODE_INVALID", "CODE_NAME_EXISTS", "CODE_NOT_FOUND", "CODE_SOURCE_UNSUPPORTED",
    "EXTRACTORS_PER_SYSTEM", "create", "default_name", "delete", "update",
    "PROBLEMS", "create_extractor", "delete_extractor", "get_extractor", "list_extractors", "update_extractor",
    "validate_extractor",
]
