# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Tool metadata is scanned before a catalog is stored, and metadata that breaks
the injection baseline is stored only when an administrator reviewed exactly
that metadata.

A tool's name, title and description, and a resource's or prompt's, reach
every client model that lists them, before any call: an instruction hidden
there is an injection no per-request guardrail sees. One service, for the
two places a catalog is written:

* an upstream MCP server's discovered catalog (registration with discovery,
  the capability refresh, a background probe);
* a virtual server's catalog (create, an update of its capabilities, every
  added tool, resource or prompt).

Every scanned field ([`catalog_entries`]) is checked against the built-in
baseline (`metadata_baseline`), with no switch and no guardrail
configuration. When nothing breaks it, the catalog is stored. When something
does, a Mission Control alert is raised per field, and the write is refused
([`ToolMetadataRefused`], `422 tool_metadata_injection`) with every finding
and the [`metadata_hash`] of the catalog's metadata, unless:

* an administrator reviewed this very metadata before: a
  `tool_metadata_reviews` row of the server with the same hash; or
* the write carries a review ([`MetadataReview`]: the hash and a reason). The
  hash must be the one of the metadata now being written (`409
  tool_metadata_review_stale` otherwise: the metadata changed after it was
  read), and the acceptance is stored and audited by the caller.

Any change of the metadata is a new hash: it is scanned again and a hit needs
a new review.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, NamedTuple, Optional

from sqlalchemy.orm import Session
from ulid import ULID

from app.database.models.system_alert import SystemAlert
from app.database.models.tool_metadata_review import RESOURCE_TYPES, ToolMetadataReview
from app.services.guardrails import metadata_baseline
from app.services.guardrails.metadata_baseline import Finding

log = logging.getLogger("brutor-tool-metadata-review")

ERROR_CODE = "mcp_tool_description_poisoned"
ALERT_CATEGORY = "infrastructure_threshold"
ALERT_SEVERITY = "high"

#: The longest excerpt of a field a finding quotes.
EXCERPT_CHARS = 500

REFUSED = "tool_metadata_injection"
STALE = "tool_metadata_review_stale"


class Entry(NamedTuple):
    """One scanned field of a catalog."""

    capability: str  # tool, resource or prompt
    name: str        # the name a client sees
    field_kind: str  # name, uri (a resource), title, description or argument:<name>
    text: str


@dataclass
class PoisonHit:
    """A field that breaks the baseline, with every rule it breaks."""

    tool_name: str
    text: str
    findings: List[Finding] = field(default_factory=list)
    field_kind: str = "description"
    capability: str = "tool"

    def to_finding(self) -> Dict[str, Any]:
        """The finding as an answer, a refusal and an alert carry it."""
        return {
            "tool_name": self.tool_name,
            "capability": self.capability,
            "field_kind": self.field_kind,
            "description_excerpt": self.text[:EXCERPT_CHARS],
            "description_truncated": len(self.text) > EXCERPT_CHARS,
            "rules": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class MetadataReview:
    """An administrator's acceptance, sent with a write."""

    metadata_hash: str
    reason: str


class ToolMetadataRefused(Exception):
    """The catalog breaks the baseline and no review covers it."""

    def __init__(self, status_code: int, code: str, message: str, resource_type: str,
                 metadata_hash: str, hits: List[PoisonHit]):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.resource_type = resource_type
        self.metadata_hash = metadata_hash
        self.hits = hits

    def context(self) -> Dict[str, Any]:
        return {
            "resource_type": self.resource_type,
            "metadata_hash": self.metadata_hash,
            "findings": [h.to_finding() for h in self.hits],
        }


@dataclass
class Outcome:
    """What a write may store, and how it was decided."""

    hits: List[PoisonHit]
    metadata_hash: str
    #: The review this write stored (the caller audits it), if any.
    accepted: Optional[ToolMetadataReview] = None


# ---------------------------------------------------------------------------
# What is scanned
# ---------------------------------------------------------------------------


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _fields(capability: str, name: str, item: Dict[str, Any], *, name_text: Any,
            description: Any) -> List[Entry]:
    out: List[Entry] = []
    for field_kind, value in (("name", name_text), ("title", item.get("title")), ("description", description)):
        if isinstance(value, str) and value.strip():
            out.append(Entry(capability, name, field_kind, value))
    for arg in item.get("arguments") or []:
        if isinstance(arg, dict) and isinstance(arg.get("description"), str) and arg["description"].strip():
            out.append(Entry(capability, name, f"argument:{arg.get('name') or '?'}", arg["description"]))
    return out


def catalog_entries(resource_type: str, capabilities: Dict[str, Any]) -> List[Entry]:
    """Every name, title and description a client is offered: for an
    upstream server its tools, resources and prompts as discovered (and a
    prompt's argument descriptions); for a virtual server each tool's
    exposed name, the description it is served with (the override, else
    the upstream's) and the upstream title; each prompt's exposed name and
    each resource's exposed URI and upstream name; and for both the
    description they are served with (the override, else the upstream's),
    the upstream title and the argument descriptions."""
    if resource_type not in RESOURCE_TYPES:
        raise ValueError(f"not a resource type with a catalog: {resource_type}")
    caps = capabilities or {}
    out: List[Entry] = []
    if resource_type == "mcp_server":
        for key, capability in (("tools", "tool"), ("resources", "resource"), ("prompts", "prompt")):
            for item in caps.get(key) or []:
                item = _dict(item)
                name = item.get("name") or item.get("uri") or "<unnamed>"
                out += _fields(capability, name, item, name_text=item.get("name"),
                               description=item.get("description"))
        return out
    for tool in caps.get("tools") or []:
        tool = _dict(tool)
        tool_def = _dict(tool.get("tool_def"))
        exposed = tool.get("exposed_name") or tool.get("capability_name") or tool_def.get("name") or "<unnamed>"
        description = tool.get("description_override")
        if description is None:
            description = tool_def.get("description")
        out += _fields("tool", exposed, tool_def, name_text=exposed, description=description)
    for key, capability in (("resources", "resource"), ("prompts", "prompt")):
        for item in caps.get(key) or []:
            item = _dict(item)
            definition = _dict(item.get("def"))
            # What the client is offered: the exposed name (a resource's
            # exposed URI), and the override when there is one.
            exposed = item.get("exposed_name") or item.get("capability_name") or definition.get("name") \
                or definition.get("uri") or "<unnamed>"
            description = item.get("description_override")
            if description is None:
                description = definition.get("description")
            if capability == "resource":
                if isinstance(exposed, str) and exposed.strip():
                    out.append(Entry(capability, exposed, "uri", exposed))
                name_text = definition.get("name")
            else:
                name_text = exposed
            out += _fields(capability, exposed, definition, name_text=name_text, description=description)
    return out


def metadata_hash(entries: List[Entry]) -> str:
    """SHA-256 (hex) of the entries, in a canonical order: the identity of
    the metadata a review covers."""
    canonical = json.dumps(sorted([list(e) for e in entries]), ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def scan(entries: List[Entry]) -> List[PoisonHit]:
    """The entries that break the baseline, one hit per field."""
    hits: List[PoisonHit] = []
    for e in entries:
        findings = metadata_baseline.scan(e.text)
        if findings:
            hits.append(PoisonHit(tool_name=e.name, text=e.text, findings=findings,
                                  field_kind=e.field_kind, capability=e.capability))
    return hits


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


def _dedup_key(resource_type: str, resource_id: str, hit: PoisonHit) -> str:
    prefix = "mcp_poison" if resource_type == "mcp_server" else "vmcp_poison"
    return f"{prefix}:{resource_id}:{hit.capability}:{hit.tool_name}:{hit.field_kind}"


def raise_alerts(db: Session, *, tenant_id: str, resource_type: str, resource_id: str,
                 resource_name: str, hits: List[PoisonHit]) -> None:
    """One Mission Control alert per (server, entry, field); a repeat
    detection bumps the active one."""
    kind = "MCP server" if resource_type == "mcp_server" else "virtual MCP server"
    for hit in hits:
        dedup_key = _dedup_key(resource_type, resource_id, hit)
        rules = ", ".join(f.rule_id for f in hit.findings)
        title = f"Poisoned {hit.capability} {hit.field_kind} on {resource_name}: {hit.tool_name}"
        message = (
            f"The {hit.field_kind} of {hit.capability} '{hit.tool_name}' on {kind} "
            f"'{resource_name}' breaks the tool-metadata injection baseline ({rules}). "
            "The catalog is stored only when an administrator reviews it."
        )
        context = {
            "resource_type": resource_type,
            "resource_id": resource_id,
            "resource_name": resource_name,
            "tool_name": hit.tool_name,
            "capability": hit.capability,
            "findings": [hit.to_finding()],
        }
        existing = (
            db.query(SystemAlert)
            .filter(SystemAlert.dedup_key == dedup_key)
            .filter(SystemAlert.status.in_(("active", "acknowledged")))
            .first()
        )
        if existing is not None:
            existing.last_seen_at = datetime.now(timezone.utc)
            existing.occurrence_count = (existing.occurrence_count or 0) + 1
            existing.title, existing.message, existing.context = title, message, context
            continue
        db.add(SystemAlert(
            id=f"sysalert-{ULID()}",
            tenant_id=tenant_id,
            severity=ALERT_SEVERITY,
            category=ALERT_CATEGORY,
            source=f"{'mcp.server' if resource_type == 'mcp_server' else 'vmcp'}.{resource_id}",
            resource_type=resource_type,
            resource_id=resource_id,
            resource_name=resource_name,
            error_code=ERROR_CODE,
            title=title,
            message=message,
            context=context,
            status="active",
            dedup_key=dedup_key,
        ))
        log.warning("tool metadata breaks the injection baseline",
                    extra={"resource_id": resource_id, "tool_name": hit.tool_name,
                           "field_kind": hit.field_kind, "rules": rules})
    db.flush()


# ---------------------------------------------------------------------------
# The decision
# ---------------------------------------------------------------------------


def enforce(
    db: Session,
    *,
    tenant_id: str,
    resource_type: str,
    resource_id: str,
    resource_name: str,
    capabilities: Dict[str, Any],
    review: Optional[MetadataReview],
    reviewer: Optional[str],
) -> Outcome:
    """Decide whether `capabilities` may be stored for the server. Raises
    `ToolMetadataRefused` when it may not; stores the review when one is
    sent and needed (`Outcome.accepted`, for the caller to audit)."""
    entries = catalog_entries(resource_type, capabilities)
    digest = metadata_hash(entries)
    hits = scan(entries)
    if not hits:
        return Outcome(hits=[], metadata_hash=digest)
    raise_alerts(db, tenant_id=tenant_id, resource_type=resource_type, resource_id=resource_id,
                 resource_name=resource_name, hits=hits)
    reviewed = (
        db.query(ToolMetadataReview)
        .filter_by(tenant_id=tenant_id, resource_type=resource_type, resource_id=resource_id,
                   metadata_hash=digest)
        .first()
    )
    if reviewed is not None:
        return Outcome(hits=hits, metadata_hash=digest)
    if review is None:
        raise ToolMetadataRefused(
            422, REFUSED,
            f"{len(hits)} metadata field(s) break the tool-metadata injection baseline: "
            + "; ".join(f"{h.capability} '{h.tool_name}' {h.field_kind} ({', '.join(f.rule_id for f in h.findings)})"
                        for h in hits)
            + ". Correct them, or review them and send metadata_review with this metadata_hash and a reason.",
            resource_type, digest, hits,
        )
    if review.metadata_hash != digest or not reviewer:
        raise ToolMetadataRefused(
            409, STALE,
            "The review is of other metadata: the catalog changed after it was read. "
            "Review the findings below and send metadata_review with this metadata_hash.",
            resource_type, digest, hits,
        )
    row = ToolMetadataReview(
        id=f"tmr-{ULID()}",
        tenant_id=tenant_id,
        resource_type=resource_type,
        resource_id=resource_id,
        metadata_hash=digest,
        findings=[h.to_finding() for h in hits],
        reason=review.reason,
        reviewed_by=reviewer,
    )
    db.add(row)
    db.flush()
    return Outcome(hits=hits, metadata_hash=digest, accepted=row)


# ---------------------------------------------------------------------------
# For the routes that write a catalog
# ---------------------------------------------------------------------------


def review_from(model: Any) -> Optional[MetadataReview]:
    """The review a request carries (`MetadataReviewOverride`), if any."""
    if model is None:
        return None
    return MetadataReview(metadata_hash=model.metadata_hash, reason=model.reason)


def refusal(e: ToolMetadataRefused):
    """The coded refusal of a write the baseline refuses."""
    from app.core.refusal import Refusal

    return Refusal(e.status_code, e.code, e.message, **e.context())


def audit_acceptance(audit: Any, *, outcome: Outcome, admin: Any, admin_type: Any, tenant_id: str,
                     resource_type: str, resource_id: str, request: Any, db: Session) -> None:
    """Record an administrator's acceptance in the audit log, with the
    reason, the hash and the findings."""
    row = outcome.accepted
    if row is None:
        return
    from app.middleware.trusted_proxies import client_ip

    audit.log(
        action="tool_metadata_review_accept",
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=resource_type,
        resource_id=resource_id,
        details={
            "review_id": row.id,
            "metadata_hash": row.metadata_hash,
            "reason": row.reason,
            "findings": row.findings,
        },
        ip_address=client_ip(request) if request is not None else None,
        user_agent=request.headers.get("user-agent") if request is not None else None,
        request_method=request.method if request is not None else None,
        request_path=str(request.url.path) if request is not None else None,
        db=db,
    )
