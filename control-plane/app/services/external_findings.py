# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The external findings ingest

`POST /v1/integrations/findings` (a partner with a workload-identity token or
a shared secret) and `POST /v1/internal/integrations/findings` (an mTLS
partner, forwarded by the core's mTLS listener) are one handler, in this
order; the first step that refuses answers:

1. authentication (`app/services/integrations/principal.py`): 401
   `integration_credential_invalid`, 503 `integration_issuer_unavailable`,
   403 `integration_credential_suspended`, 403 `integration_scope_insufficient`;
2. the source's burst limit, counted for every request of the credential
   from here on, whatever it answers (429 `integration_rate_limited`);
3. `Content-Type: application/json` (415 `unsupported_media_type`);
4. a body of at most 64 KiB: a larger `Content-Length` is refused before
   anything is read, and the body is read through a capped reader, chunked
   or not (413 `payload_too_large`);
5. the payload (422 with the member's code; 403 `finding_kind_not_allowed`
   for a kind outside the source's `allowed_kinds`);
6. for a new finding: the hourly limits and the source's open-item quota
   (429), decided under a lock of the source's row.

An mTLS partner's body over 64 KiB never reaches the control plane: the
core refuses it and posts a fixed-shape notice of sizes only to
`POST /v1/internal/integrations/findings/refused`
(`account_refusal_notice`), which runs steps 1, 2 and 4 on it, so the
refusal is answered and counted as the public route's own.

What it writes, and nothing else: `external_findings` (the partner's payload,
validated), the Inbox item it raises (`assurance_inbox_items`,
`assurance_inbox_events`), `integration_token_uses`, the credential's
`last_used_at`, and, when the abuse controls suspend the credential, its
`suspended_at` / `suspended_reason` and the admin audit entry. A finding never
changes enforcement: no key, policy, agent identity or group is touched, and
the Inbox item offers actions an administrator takes.

A repost of an `external_id` counts on the same finding (`received_count`,
severity only upwards) and on its Inbox item while that is not resolved; a
resolved item is not raised again: a new occurrence takes a new
`external_id`.

The title and the evidence are partner data. They are stored as validated
(the title in NFC) and rendered as text only; nothing renders them as
markup.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any, Dict, Mapping, Optional

from sqlalchemy.orm import Session
from ulid import ULID

from app.constants.integrations import FINDING_KINDS, FINDING_SEVERITIES
from app.core import audit_attribution
from app.core.refusal import refusal_body
from app.database.models.api_key import APIKey
from app.database.models.assurance_inbox import INBOX_STATE_RESOLVED, AssuranceInboxItem
from app.database.models.external_finding import ExternalFinding
from app.database.models.integration_credential import IntegrationCredential
from app.database.models.integration_source import IntegrationSource
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services import spiffe_id
from app.services.integrations import abuse, clock, oidc_auth, source_policy
from app.services.integrations import principal as integration_principal

#: The largest body the ingest reads.
BODY_CAP_BYTES = 64 * 1024
EVIDENCE_CAP_BYTES = 16 * 1024
EVIDENCE_MAX_DEPTH = 8
EVIDENCE_MAX_MEMBERS = 200
EVIDENCE_MAX_STRING = 2048
TITLE_MAX = 200
EXTERNAL_ID_MAX = 128
CREDENTIAL_REF_MAX = 512
API_KEY_ID_MAX = 255
OBSERVED_PAST = timedelta(days=30)
OBSERVED_FUTURE = timedelta(minutes=5)
JWKS_RETRY_AFTER_S = 30
#: Every member a finding may carry.
MEMBERS = (
    "external_id", "source", "credential_ref", "api_key_id", "ai_system_id",
    "kind", "severity", "title", "evidence", "confidence", "observed_at",
)
INBOX_CATEGORY = "external_finding"
MAX_HIERARCHY_DEPTH = 10

_EXTERNAL_ID = re.compile(r"[A-Za-z0-9._:-]+")
_REF_API_KEY = re.compile(r"api_key:[^\s:←#]+")
_REF_TOKEN = re.compile(r"token:([^\s:←]+):([^\s←]+)")
_REF_X509 = re.compile(r"x509:(spiffe://[^\s#←]+)(?:#[0-9a-f]+)?")
_REF_BRUTOR_TOKEN = re.compile(r"brutor_token:[^\s←]+←(.+)")
_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})")


@dataclass
class Answer:
    """What the route answers: a status, a JSON body, headers."""

    status: int
    body: Dict[str, Any]
    headers: Dict[str, str] = field(default_factory=dict)

    @property
    def code(self) -> Optional[str]:
        detail = self.body.get("detail")
        return detail.get("code") if isinstance(detail, dict) else None


def refused(status: int, code: str, message: str, *, headers: Optional[Dict[str, str]] = None, **context: Any) -> Answer:
    return Answer(status, refusal_body(code, message, **context), dict(headers or {}))


def _invalid(code: str, field_name: Optional[str], message: str) -> Answer:
    return refused(422, code, message, field=field_name)


# ---------------------------------------------------------------------------
# Steps 1 and 2: who is posting, and may it post now
# ---------------------------------------------------------------------------


@dataclass
class Admitted:
    credential: IntegrationCredential
    source: Optional[IntegrationSource]


PUBLIC = "public"
FORWARDED = "forwarded"


def authenticate(db: Session, *, route: str, headers: Mapping[str, str]) -> Any:
    """`Admitted`, or the `Answer` that refuses. Writes the token use and the
    last use, and commits them."""
    try:
        if route == FORWARDED:
            credential = integration_principal.authenticate_forwarded(
                db,
                headers.get("authorization"),
                headers.get("x-tenant-id"),
                headers.get(integration_principal.FORWARDED_CREDENTIAL_HEADER.lower()),
            )
        else:
            credential = integration_principal.authenticate_bearer(
                db, headers.get("authorization"), headers.get("x-tenant-id")
            )
        credential, source = integration_principal.admit(db, credential)
    except integration_principal.AuthFailure as failure:
        db.commit()  # a token use recorded before a refusal stays used
        if not failure.code:
            return Answer(failure.status, {"detail": failure.message}, dict(failure.headers))
        return refused(failure.status, failure.code, failure.message, headers=failure.headers)
    except oidc_auth.IssuerUnavailable:
        db.rollback()
        return refused(
            503,
            "integration_issuer_unavailable",
            "The issuer's keys cannot be read now; the token was not accepted. Try again.",
            headers={"Retry-After": str(JWKS_RETRY_AFTER_S)},
            retry_after_seconds=JWKS_RETRY_AFTER_S,
        )
    integration_principal.touch(db, credential)
    db.commit()
    # A partner's credential: the audit trail's `api_token` channel.
    audit_attribution.confirm_channel(audit_attribution.Channel.API_TOKEN)
    return Admitted(credential, source)


def charge_burst(app: Any, admitted: Admitted) -> Optional[Answer]:
    """Charge the request against the source's burst limit; the 429 answer
    when over it."""
    per_minute = admitted.source.burst_per_minute if admitted.source is not None else None
    if per_minute is None:
        return None
    decision = abuse.charge_burst(app, admitted.credential.id, per_minute)
    if decision.allowed:
        return None
    return _rate_limited(abuse.LIMIT_BURST, decision.retry_after_seconds, per_minute)


def _rate_limited(limit: str, retry_after: int, allowed: int) -> Answer:
    return refused(
        429,
        "integration_rate_limited",
        f"Too many findings: the source's limit '{limit}' ({allowed}) is reached. "
        f"Try again in {retry_after} second{'s' if retry_after != 1 else ''}.",
        headers={"Retry-After": str(retry_after)},
        limit=limit,
        retry_after_seconds=retry_after,
    )


def settle(db: Session, app: Any, admitted: Admitted, answer: Answer, *, exceeded: Optional[abuse.Exceeded] = None,
           burst: bool = False) -> Answer:
    """Record what an answer to an admitted credential means for its source:
    the rate-limited Inbox item of a 429 `integration_rate_limited`, and the
    counters of the suspension rules. Commits."""
    credential, source = admitted.credential, admitted.source
    now = clock.now()
    if answer.code == "integration_rate_limited" and source is not None:
        if burst:
            abuse.raise_rate_limited(
                db, credential, source.source_name, abuse.LIMIT_BURST,
                credential_ids=[credential.id], count=None, allowed=source.burst_per_minute, now=now,
            )
        elif exceeded is not None:
            abuse.raise_rate_limited(
                db, credential, source.source_name, exceeded.limit,
                credential_ids=exceeded.credential_ids, count=exceeded.count, allowed=exceeded.allowed, now=now,
            )
    abuse.after_answer(db, abuse.counters_of(app), credential, source, answer.status, answer.code, now)
    db.commit()
    return answer


# ---------------------------------------------------------------------------
# Steps 3 and 4: the request
# ---------------------------------------------------------------------------


def media_type_refusal(content_type: Optional[str]) -> Optional[Answer]:
    media = (content_type or "").split(";", 1)[0].strip().lower()
    if media == "application/json":
        return None
    return refused(415, "unsupported_media_type", "Findings are posted as application/json.")


def too_large() -> Answer:
    return refused(413, "payload_too_large", f"A finding is at most {BODY_CAP_BYTES} bytes.")


def declared_length_refusal(content_length: Optional[str]) -> Optional[Answer]:
    """413 before anything is read, when the declared length is over the cap."""
    try:
        declared = int(content_length) if content_length is not None else None
    except ValueError:
        declared = None  # the server refuses such a request; the capped reader holds the cap anyway
    return too_large() if declared is not None and declared > BODY_CAP_BYTES else None


# ---------------------------------------------------------------------------
# Step 5: the payload
# ---------------------------------------------------------------------------


def _compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON number")


def _finite(text: str) -> float:
    value = float(text)
    if math.isinf(value):
        raise ValueError("number out of range")
    return value


def parse(raw: bytes) -> Any:
    """The JSON document of the body; ValueError when it is not one (NaN and
    infinities are not JSON)."""
    return json.loads(raw.decode("utf-8"), parse_constant=_refuse_constant, parse_float=_finite)


def _forbidden_character(ch: str) -> bool:
    o = ord(ch)
    return (
        o <= 0x1F or o == 0x7F or 0x80 <= o <= 0x9F
        or 0x200B <= o <= 0x200F or 0x202A <= o <= 0x202E or 0x2066 <= o <= 0x2069 or o == 0xFEFF
    )


def normalised_title(value: Any) -> Optional[str]:
    """The title in NFC when it is valid plain text of 1 to 200 characters
    without control, bidirectional or zero-width characters; else None."""
    if not isinstance(value, str):
        return None
    title = unicodedata.normalize("NFC", value)
    if not 1 <= len(title) <= TITLE_MAX or any(_forbidden_character(ch) for ch in title):
        return None
    return title


def _depth(value: Any) -> int:
    if isinstance(value, dict):
        return 1 + max((_depth(v) for v in value.values()), default=0)
    if isinstance(value, list):
        return 1 + max((_depth(v) for v in value), default=0)
    return 0


def _members(value: Any) -> int:
    if isinstance(value, dict):
        return len(value) + sum(_members(v) for v in value.values())
    if isinstance(value, list):
        return sum(_members(v) for v in value)
    return 0


def _strings_fit(value: Any) -> bool:
    if isinstance(value, str):
        return len(value) <= EVIDENCE_MAX_STRING
    if isinstance(value, dict):
        return all(len(k) <= EVIDENCE_MAX_STRING and _strings_fit(v) for k, v in value.items())
    if isinstance(value, list):
        return all(_strings_fit(v) for v in value)
    return True


def evidence_fits(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and len(_compact(value).encode("utf-8")) <= EVIDENCE_CAP_BYTES
        and _depth(value) <= EVIDENCE_MAX_DEPTH
        and _members(value) <= EVIDENCE_MAX_MEMBERS
        and _strings_fit(value)
    )


def _plain_ref(value: str) -> bool:
    if _REF_API_KEY.fullmatch(value) or _REF_TOKEN.fullmatch(value):
        return True
    x509 = _REF_X509.fullmatch(value)
    if x509 is None:
        return False
    try:
        spiffe_id.parse(x509.group(1))
    except spiffe_id.InvalidSpiffeId:
        return False
    return True


def credential_ref_valid(value: Any) -> bool:
    """`api_key:<id>`, `token:<idp>:<sub>`, `x509:<spiffe_id>[#hex]`, or
    `brutor_token:<jti>←<one of those>`; at most 512 characters."""
    if not isinstance(value, str) or not value or len(value) > CREDENTIAL_REF_MAX:
        return False
    token = _REF_BRUTOR_TOKEN.fullmatch(value)
    return _plain_ref(token.group(1)) if token else _plain_ref(value)


def observed_at(value: Any, now: datetime) -> Optional[datetime]:
    """An RFC 3339 time with an offset within [now - 30 days, now + 5 minutes]."""
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed if now - OBSERVED_PAST <= parsed <= now + OBSERVED_FUTURE else None


@dataclass
class Payload:
    external_id: str
    kind: str
    severity: str
    title: str
    credential_ref: Optional[str] = None
    api_key_id: Optional[str] = None
    ai_system_id: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)
    confidence: Optional[float] = None
    observed_at: Optional[datetime] = None
    has: Dict[str, bool] = field(default_factory=dict)


def _is_ai_system(group: Optional[ResourceGroup]) -> bool:
    return group is not None and group.group_type == GroupType.AI_SYSTEM


def validate(db: Session, document: Any, admitted: Admitted, now: datetime) -> Any:
    """The `Payload`, or the `Answer` naming the first member that is wrong."""
    credential = admitted.credential
    if not isinstance(document, dict):
        return _invalid("finding_invalid", None, "A finding is a JSON object.")
    unknown = [k for k in document if k not in MEMBERS]
    if unknown:
        return _invalid("finding_invalid", unknown[0], f"'{unknown[0]}' is not a member of a finding.")
    b = document
    external_id = b.get("external_id")
    if not (isinstance(external_id, str) and 1 <= len(external_id) <= EXTERNAL_ID_MAX
            and _EXTERNAL_ID.fullmatch(external_id)):
        return _invalid("external_id_invalid", "external_id",
                        "external_id is 1 to 128 characters of letters, digits, '.', '_', ':' and '-'.")
    if "source" in b and b["source"] != credential.source_name:
        return _invalid("source_mismatch", "source", "source, when sent, is the credential's source name.")
    if "credential_ref" in b and not credential_ref_valid(b["credential_ref"]):
        return _invalid("credential_ref_invalid", "credential_ref",
                        "credential_ref is api_key:<id>, token:<idp>:<sub>, x509:<spiffe_id>[#hash] or "
                        "brutor_token:<jti>←<one of those>, at most 512 characters.")
    if "api_key_id" in b:
        key_id = b["api_key_id"]
        if not (isinstance(key_id, str) and key_id and len(key_id) <= API_KEY_ID_MAX
                and db.query(APIKey.id).filter(APIKey.tenant_id == credential.tenant_id,
                                               APIKey.id == key_id).first()):
            return _invalid("api_key_unknown", "api_key_id", "api_key_id is not an API key of this tenant.")
    if "ai_system_id" in b:
        system_id = b["ai_system_id"]
        group = (
            db.query(ResourceGroup)
            .filter(ResourceGroup.tenant_id == credential.tenant_id, ResourceGroup.id == system_id)
            .first()
            if isinstance(system_id, str) and system_id else None
        )
        if not _is_ai_system(group):
            return _invalid("ai_system_unknown", "ai_system_id", "ai_system_id is not an AI System of this tenant.")
    if not any(k in b for k in ("credential_ref", "api_key_id", "ai_system_id")):
        return _invalid("finding_target_missing", None,
                        "A finding names at least one of credential_ref, api_key_id and ai_system_id.")
    if b.get("kind") not in FINDING_KINDS:
        return _invalid("kind_invalid", "kind", f"kind is one of {', '.join(FINDING_KINDS)}.")
    if b.get("severity") not in FINDING_SEVERITIES:
        return _invalid("severity_invalid", "severity", f"severity is one of {', '.join(FINDING_SEVERITIES)}.")
    title = normalised_title(b.get("title"))
    if title is None:
        return _invalid("title_invalid", "title",
                        "title is plain text of 1 to 200 characters, without control, bidirectional or "
                        "zero-width characters.")
    if "evidence" in b and not evidence_fits(b["evidence"]):
        return _invalid("evidence_invalid", "evidence",
                        "evidence is a JSON object of at most 16384 bytes, 8 levels, 200 members and "
                        "strings of 2048 characters.")
    confidence = b.get("confidence")
    if "confidence" in b and (isinstance(confidence, bool) or not isinstance(confidence, (int, float))
                              or not 0 <= confidence <= 1):
        return _invalid("confidence_invalid", "confidence", "confidence is a number from 0 to 1.")
    seen_at = None
    if "observed_at" in b:
        seen_at = observed_at(b["observed_at"], now)
        if seen_at is None:
            return _invalid("observed_at_invalid", "observed_at",
                            "observed_at is an RFC 3339 time with an offset, at most 30 days ago and 5 minutes "
                            "ahead.")
    if not source_policy.allows_kind(admitted.source, b["kind"]):
        return refused(403, "finding_kind_not_allowed",
                       f"This source may not post findings of kind '{b['kind']}'.", field="kind")
    return Payload(
        external_id=external_id,
        kind=b["kind"],
        severity=b["severity"],
        title=title,
        credential_ref=b.get("credential_ref"),
        api_key_id=b.get("api_key_id"),
        ai_system_id=b.get("ai_system_id"),
        evidence=b.get("evidence") or {},
        confidence=confidence,
        observed_at=seen_at,
        has={k: k in b for k in MEMBERS},
    )


# ---------------------------------------------------------------------------
# What a finding names
# ---------------------------------------------------------------------------


def _nearest_ai_system(db: Session, tenant_id: str, group_id: Optional[str]) -> Optional[str]:
    current = group_id
    for _ in range(MAX_HIERARCHY_DEPTH + 1):
        if not current:
            return None
        group = (
            db.query(ResourceGroup)
            .filter(ResourceGroup.tenant_id == tenant_id, ResourceGroup.id == current)
            .first()
        )
        if group is None:
            return None
        if _is_ai_system(group):
            return group.id
        current = group.parent_group_id
    return None


def _key_system(db: Session, tenant_id: str, key_id: str) -> Optional[str]:
    group_id = (
        db.query(APIKey.group_id).filter(APIKey.tenant_id == tenant_id, APIKey.id == key_id).scalar()
    )
    return _nearest_ai_system(db, tenant_id, group_id)


def ai_system_of(db: Session, tenant_id: str, payload: Payload) -> Optional[str]:
    """The AI System the item is raised for: the payload's; else the named
    key's (its group, or the nearest AI System above it); else none."""
    if payload.ai_system_id:
        return payload.ai_system_id
    if payload.api_key_id:
        return _key_system(db, tenant_id, payload.api_key_id)
    ref = payload.credential_ref or ""
    if _REF_API_KEY.fullmatch(ref):
        return _key_system(db, tenant_id, ref[len("api_key:"):])
    return None


def credential_resolved(db: Session, tenant_id: str, payload: Payload) -> bool:
    """Does the finding name a credential the tenant has? A reference that
    names none is accepted all the same: a partner may see a credential
    before Brutor does."""
    from app.database.models.agent_identity import AgentIdentity
    from app.database.models.idp_server import IdPServer

    ref = payload.credential_ref
    if ref is None:
        return payload.api_key_id is not None
    token = _REF_BRUTOR_TOKEN.fullmatch(ref)
    if token:
        ref = token.group(1)
    if _REF_API_KEY.fullmatch(ref):
        return db.query(APIKey.id).filter(
            APIKey.tenant_id == tenant_id, APIKey.id == ref[len("api_key:"):]
        ).first() is not None
    agents = db.query(AgentIdentity.id).filter(
        AgentIdentity.tenant_id == tenant_id, AgentIdentity.deleted_at.is_(None)
    )
    workload = _REF_TOKEN.fullmatch(ref)
    if workload:
        return agents.filter(
            AgentIdentity.idp_server_id == workload.group(1), AgentIdentity.idp_subject == workload.group(2)
        ).first() is not None
    x509 = _REF_X509.fullmatch(ref)
    if x509:
        return agents.join(IdPServer, IdPServer.id == AgentIdentity.idp_server_id).filter(
            IdPServer.workload_kind == "spiffe", AgentIdentity.idp_subject == x509.group(1)
        ).first() is not None
    return False


# ---------------------------------------------------------------------------
# Step 6: the finding, stored
# ---------------------------------------------------------------------------


def _inbox():
    from app.services.assurance_inbox import AssuranceInboxService

    return AssuranceInboxService()


def fingerprint(source_name: str, external_id: str) -> str:
    return f"external_finding:{source_name}:{external_id}"


def _existing(db: Session, tenant_id: str, item_source: str, external_id: str, *, lock: bool) -> Optional[ExternalFinding]:
    query = db.query(ExternalFinding).filter(
        ExternalFinding.tenant_id == tenant_id,
        ExternalFinding.source == item_source,
        ExternalFinding.external_id == external_id,
    )
    return (query.with_for_update() if lock else query).first()


def _answer_body(finding: ExternalFinding, *, deduplicated: bool, capped: bool, source: IntegrationSource,
                 resolved: bool) -> Dict[str, Any]:
    return {
        "id": finding.id,
        "inbox_item_id": finding.inbox_item_id,
        "deduplicated": deduplicated,
        "severity": finding.severity,
        "severity_capped": capped,
        "affects_health": bool(source.affects_health),
        "credential_resolved": resolved,
    }


def _repost(db: Session, finding: ExternalFinding, payload: Payload, source: IntegrationSource, now: datetime,
            stored: str, capped: bool, resolved: bool) -> Answer:
    finding.received_count = (finding.received_count or 1) + 1
    finding.last_received_at = now
    if source_policy.SEVERITY_RANK[stored] > source_policy.SEVERITY_RANK[finding.severity]:
        finding.severity = stored
    item = (
        db.query(AssuranceInboxItem)
        .filter(AssuranceInboxItem.tenant_id == finding.tenant_id, AssuranceInboxItem.id == finding.inbox_item_id)
        .first()
        if finding.inbox_item_id else None
    )
    if item is not None and item.state != INBOX_STATE_RESOLVED:
        counted = _inbox().raise_item(
            db,
            tenant_id=finding.tenant_id,
            category=INBOX_CATEGORY,
            severity=finding.severity,
            fingerprint=item.fingerprint,
            title=item.title,
            ai_system_id=item.ai_system_id,
            source=item.source,
            health_exempt=bool(item.health_exempt),
        )
        if counted is None:
            raise RuntimeError("the Inbox item of a reposted finding could not be counted")
    db.flush()
    return Answer(200, _answer_body(finding, deduplicated=True, capped=capped, source=source, resolved=resolved))


def ingest(db: Session, app: Any, admitted: Admitted, raw: bytes) -> Answer:
    """Steps 5 and 6. Commits; a refusal is settled (counted, and a rate
    limit raised in the Inbox) before it is answered."""
    credential, source = admitted.credential, admitted.source
    now = clock.now()
    if source is None:
        raise RuntimeError(f"integration credential {credential.id} has no source")
    try:
        document = parse(raw)
    except (ValueError, UnicodeDecodeError):
        return settle(db, app, admitted, _invalid("finding_invalid", None, "The body is not a JSON document."))
    payload = validate(db, document, admitted, now)
    if isinstance(payload, Answer):
        return settle(db, app, admitted, payload)

    tenant_id = credential.tenant_id
    item_source = source_policy.item_source(source.source_name)
    stored, capped = source_policy.cap(payload.severity, source)
    resolved = credential_resolved(db, tenant_id, payload)

    finding = _existing(db, tenant_id, item_source, payload.external_id, lock=True)
    if finding is not None:
        answer = _repost(db, finding, payload, source, now, stored, capped, resolved)
        db.commit()
        return answer

    # A new finding: the limits and the insert under the source's lock.
    locked = abuse.lock_source(db, tenant_id, source.source_name)
    if locked is None:
        raise RuntimeError(f"integration source {source.source_name} vanished")
    source = locked
    finding = _existing(db, tenant_id, item_source, payload.external_id, lock=True)
    if finding is not None:  # posted by a concurrent request a moment ago
        answer = _repost(db, finding, payload, source, now, stored, capped, resolved)
        db.commit()
        return answer
    ai_system_id = ai_system_of(db, tenant_id, payload)
    exceeded = abuse.hourly_exceeded(db, credential, source, ai_system_id, now)
    if exceeded is not None:
        answer = _rate_limited(exceeded.limit, exceeded.retry_after_seconds, exceeded.allowed)
        return settle(db, app, admitted, answer, exceeded=exceeded)
    if abuse.open_items(db, tenant_id, source.source_name) >= source.max_open_items:
        answer = refused(
            429,
            "external_findings_quota_exceeded",
            f"The source has {source.max_open_items} open Inbox items, its quota; findings are accepted again "
            "once some are resolved.",
            limit="open_items",
        )
        return settle(db, app, admitted, answer)

    finding = ExternalFinding(
        id=f"xf-{ULID()}",
        tenant_id=tenant_id,
        credential_id=credential.id,
        source=item_source,
        external_id=payload.external_id,
        ai_system_id=ai_system_id,
        credential_ref=payload.credential_ref,
        api_key_id=payload.api_key_id,
        kind=payload.kind,
        severity_reported=payload.severity,
        severity=stored,
        confidence=Decimal(str(payload.confidence)) if payload.confidence is not None else None,
        title=payload.title,
        evidence=payload.evidence,
        observed_at=payload.observed_at,
        received_count=1,
        first_received_at=now,
        last_received_at=now,
    )
    db.add(finding)
    db.flush()
    item = _inbox().raise_item(
        db,
        tenant_id=tenant_id,
        category=INBOX_CATEGORY,
        severity=stored,
        fingerprint=fingerprint(source.source_name, payload.external_id),
        title=payload.title,
        ai_system_id=ai_system_id,
        source=item_source,
        health_exempt=source_policy.health_exempt(source),
        evidence={
            "external_finding_id": finding.id,
            "kind": payload.kind,
            "credential_ref": payload.credential_ref,
            "api_key_id": payload.api_key_id,
            "confidence": payload.confidence,
            "severity_reported": payload.severity,
            "auth_method": credential.auth_method,
        },
    )
    if item is None:
        raise RuntimeError("the Inbox item of an external finding could not be raised")
    finding.inbox_item_id = item.id
    db.flush()
    body = _answer_body(finding, deduplicated=False, capped=capped, source=source, resolved=resolved)
    db.commit()
    return Answer(201, body)


# ---------------------------------------------------------------------------
# The core's refusal notice: a body the core refused as too large
# ---------------------------------------------------------------------------

#: The largest notice read (the fixed shape is under 150 bytes).
NOTICE_CAP_BYTES = 1024
#: The refusals the core notifies.
NOTICE_TOO_LARGE = "too_large"
#: The notice's members, every one required, no other allowed.
NOTICE_MEMBERS = ("refused", "cap_bytes", "declared_bytes", "observed_bytes")
_NOTICE_SIZE_MAX = 2**63 - 1


def _notice_invalid() -> Answer:
    # Never echoes what was sent: a notice is the gateway's, and a malformed
    # one is an installation fault, not the partner's.
    return refused(
        422,
        "integration_refusal_notice_invalid",
        "A refusal notice is a JSON object of exactly refused, cap_bytes, declared_bytes and observed_bytes.",
    )


def _no_duplicates(pairs: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for name, value in pairs:
        if name in out:
            raise ValueError("a member is repeated")
        out[name] = value
    return out


def _size(value: Any) -> bool:
    """An integer byte count over the cap (never a boolean, a fraction or text)."""
    return type(value) is int and BODY_CAP_BYTES < value <= _NOTICE_SIZE_MAX


def refusal_notice_valid(raw: bytes, content_type: Optional[str]) -> bool:
    """Is `raw` the fixed-shape notice: `{"refused": "too_large", "cap_bytes":
    <the cap>, "declared_bytes": <n> | null, "observed_bytes": <n> | null}`,
    exactly one size given and over the cap? Nothing in it is text a partner
    chose."""
    if media_type_refusal(content_type) is not None or len(raw) > NOTICE_CAP_BYTES:
        return False
    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_constant=_refuse_constant,
            parse_float=_finite,
        )
    except ValueError:
        return False
    if not isinstance(document, dict) or tuple(sorted(document)) != tuple(sorted(NOTICE_MEMBERS)):
        return False
    if document["refused"] != NOTICE_TOO_LARGE:
        return False
    if type(document["cap_bytes"]) is not int or document["cap_bytes"] != BODY_CAP_BYTES:
        return False
    sizes = [document["declared_bytes"], document["observed_bytes"]]
    given = [size for size in sizes if size is not None]
    return len(given) == 1 and _size(given[0])


def account_refusal_notice(
    db: Session, app: Any, headers: Mapping[str, str], raw: Optional[bytes], content_type: Optional[str]
) -> Answer:
    """The core's notice that it refused an mTLS partner's body as too large
    (`raw` None: the notice itself was over its cap). Answers what the public
    route answers an oversize body, and counts it alike: the gateway's key,
    then the notice's shape (422, not counted), then the credential (401 /
    403), the burst limit (429) and the 413, both counted by `settle`."""
    try:
        integration_principal.require_gateway(db, headers.get("authorization"))
    except integration_principal.AuthFailure as failure:
        db.rollback()
        return Answer(failure.status, {"detail": failure.message}, dict(failure.headers))
    if raw is None or not refusal_notice_valid(raw, content_type):
        db.rollback()
        return _notice_invalid()
    admitted = authenticate(db, route=FORWARDED, headers=headers)
    if isinstance(admitted, Answer):
        return admitted
    over = charge_burst(app, admitted)
    if over is not None:
        return settle(db, app, admitted, over, burst=True)
    return settle(db, app, admitted, too_large())


__all__ = [
    "Admitted",
    "Answer",
    "BODY_CAP_BYTES",
    "FORWARDED",
    "INBOX_CATEGORY",
    "MEMBERS",
    "NOTICE_CAP_BYTES",
    "NOTICE_MEMBERS",
    "NOTICE_TOO_LARGE",
    "PUBLIC",
    "account_refusal_notice",
    "authenticate",
    "charge_burst",
    "credential_ref_valid",
    "declared_length_refusal",
    "evidence_fits",
    "fingerprint",
    "ingest",
    "media_type_refusal",
    "normalised_title",
    "refusal_notice_valid",
    "refused",
    "settle",
    "too_large",
    "validate",
]
