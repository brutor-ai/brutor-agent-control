# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The admin audit event: one record per change an administrator makes.

`record()` is the one call an admin route makes for a change. It files the
event in the acting administrator's trail through `UnifiedAdminAuditLogger`
(`app/core/admin_user/services/audit_logger.py`), which decides whose trail
that is. The row's columns carry the actor, the tenant, the target
(`resource_type`, `resource_id`), the action, the request line and whether
it succeeded; `details` carries the event:

    {
      "request_id": "...",          # the caller's X-Request-ID, or one given to the request
      "outcome": "succeeded",
      "before": {...} | null,       # the target before the change (null: it was created)
      "after":  {...} | null,       # the target after the change (null: it was deleted)
      "changes": {"field": {"before": ..., "after": ...}, ...},
      ...                           # what the route adds (`details=`)
    }

A value under a secret's key (`SENSITIVE_PAYLOAD_KEYS`) is replaced by
`REDACTED` everywhere in the event, at any depth. A changed secret is still
listed under `changes`, with both values redacted: the trail says that it
changed, never what it was.

When the record is written. Call `record()` after the change is made and
before the route commits. The session is flushed first, so that a new row
has its id and its defaults. The record of a success then waits for the
commit of the change it reports and goes with a rollback (the logger's
rule): a change that was refused or failed after the call leaves no record
that it succeeded.
"""

from __future__ import annotations

import re
import uuid
from contextvars import ContextVar
from typing import Any, Dict, Mapping, Optional

from fastapi.encoders import jsonable_encoder
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.orm import Session

from app.services.system_ops.audit_row import SENSITIVE_PAYLOAD_KEYS, redact_payload

REDACTED = "[REDACTED]"

SUCCEEDED = "succeeded"

#: The request header a caller names its request with, and the response
#: header the control plane answers it in.
REQUEST_ID_HEADER = "X-Request-ID"

# A caller's request id is kept when it is a short printable token: it is
# stored, and shown in the console.
_REQUEST_ID = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_STATE_KEY = "brutor_request_id"

#: The id of the request being served (`app/middleware/request_id.py` sets
#: it), for a record written without the request at hand.
CURRENT_REQUEST_ID: ContextVar[Optional[str]] = ContextVar("brutor_admin_request_id", default=None)

FAILED = "failed"


def _sensitive(key: Any) -> bool:
    lowered = str(key).lower()
    return any(needle in lowered for needle in SENSITIVE_PAYLOAD_KEYS)


def request_id(request: Any) -> str:
    """The id of `request`: the caller's `X-Request-ID` when it is
    well-formed, otherwise one given to the request the first time it is
    asked for. The same for every record of one request."""
    state = getattr(request, "state", None)
    known = getattr(state, _STATE_KEY, None) if state is not None else None
    if known:
        return known
    sent = request.headers.get(REQUEST_ID_HEADER.lower()) if request is not None else None
    value = sent if isinstance(sent, str) and _REQUEST_ID.match(sent) else uuid.uuid4().hex
    if state is not None:
        setattr(state, _STATE_KEY, value)
    return value


def stamp(details: Optional[Mapping[str, Any]], *, success: bool) -> Dict[str, Any]:
    """`details` with the request id of the request being served and the
    outcome, for every record of the trail, however it was written. What
    the details already say is kept."""
    out = dict(details or {})
    out.setdefault("request_id", CURRENT_REQUEST_ID.get())
    out.setdefault("outcome", SUCCEEDED if success else FAILED)
    return out


def snapshot(row: Any) -> Optional[Dict[str, Any]]:
    """The state of `row` as a JSON-shaped mapping: its `to_dict()`, or the
    columns of a mapped row that has none. None for None."""
    if row is None:
        return None
    if isinstance(row, Mapping):
        data = dict(row)
    elif callable(getattr(row, "to_dict", None)):
        data = row.to_dict()
    else:
        mapper = sa_inspect(type(row))
        data = {c.key: getattr(row, c.key) for c in mapper.column_attrs}
    return jsonable_encoder(data)


def changes(before: Optional[Mapping[str, Any]], after: Optional[Mapping[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """The fields whose value differs between `before` and `after`. A field
    one side does not have is null on that side."""
    before = before or {}
    after = after or {}
    out: Dict[str, Dict[str, Any]] = {}
    for key in list(before) + [k for k in after if k not in before]:
        old, new = before.get(key), after.get(key)
        if old != new:
            out[key] = {"before": old, "after": new}
    return out


def _redacted_changes(diff: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    return {
        key: (
            {"before": REDACTED, "after": REDACTED}
            if _sensitive(key)
            else {"before": redact_payload(change["before"]), "after": redact_payload(change["after"])}
        )
        for key, change in diff.items()
    }


def event(
    *,
    before: Optional[Mapping[str, Any]],
    after: Optional[Mapping[str, Any]],
    request_id: Optional[str],
    outcome: str = SUCCEEDED,
    details: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """The `details` of one admin audit record, secrets redacted."""
    before = jsonable_encoder(before) if before is not None else None
    after = jsonable_encoder(after) if after is not None else None
    out: Dict[str, Any] = dict(redact_payload(jsonable_encoder(dict(details or {}))))
    out.update({
        "request_id": request_id,
        "outcome": outcome,
        "before": redact_payload(before),
        "after": redact_payload(after),
        "changes": _redacted_changes(changes(before, after)),
    })
    return out


def record(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    *,
    action: str,
    resource_type: str,
    before: Optional[Mapping[str, Any]] = None,
    after: Any = None,
    resource_id: Any = None,
    tenant_id: Optional[str] = None,
    details: Optional[Mapping[str, Any]] = None,
    outcome: str = SUCCEEDED,
) -> str:
    """File one admin change in the acting administrator's trail. Returns
    the record's id.

    `before` is the target's state before the change (`snapshot()`, taken
    before it), None for a creation. `after` is the target itself (a row or
    a mapping), None for a deletion: its state is read after the flush, so
    that it holds what the database gave it. `resource_id` and `tenant_id`
    default to the target's `id` and `tenant_id`. Call it after the change
    and before the commit (see the module docstring)."""
    # Imported here: the logger's module imports the principal registry,
    # which imports the services that import this one.
    from app.core.admin_user.dependencies import get_audit_logger
    from app.middleware.trusted_proxies import client_ip

    db.flush()
    after = snapshot(after)
    state = after if after is not None else (before or {})
    if resource_id is None:
        resource_id = state.get("id")
    if tenant_id is None:
        tenant_id = state.get("tenant_id")
    return get_audit_logger().log(
        action=action,
        db=db,
        admin=admin,
        admin_type=admin_type,
        success=outcome == SUCCEEDED,
        resource_type=resource_type,
        resource_id=None if resource_id is None else str(resource_id),
        tenant_id=tenant_id,
        affected_tenant_id=tenant_id,
        details=event(before=before, after=after, request_id=request_id(request), outcome=outcome, details=details),
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        request_method=request.method,
        request_path=str(request.url.path),
    )
