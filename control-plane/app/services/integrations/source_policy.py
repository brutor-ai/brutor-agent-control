# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# An integration source's trust policy

What a partner's findings may do is the source's decision, not the partner's:

* `max_severity`: the highest Inbox severity a finding carries; a higher one
  is capped (the answer says `severity_capped`);
* `affects_health`: whether its items count toward health and review debt.
  Off (the default), every item of the source is `health_exempt`: shown and
  notified, never in health or review debt. Changing it re-stamps the
  source's items that are not resolved, in the same transaction;
* `allowed_kinds`: the finding kinds it may post (a kind outside answers 403
  `finding_kind_not_allowed`);
* the limits of `app/services/integrations/abuse.py` and whether abuse
  suspends a credential automatically.

A source is created, with the defaults (at most `warning`, no health
effect, every kind, the default limits), when an administrator creates the
first credential naming it; only an administrator changes it. Raising
`max_severity` to `critical` or turning `affects_health` on widens what a
partner can do to the tenant; the change is audited with its before and after
values and names the widening.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.constants.integrations import (
    DEFAULT_AFFECTS_HEALTH,
    DEFAULT_BURST_PER_MINUTE,
    DEFAULT_MAX_FINDINGS_PER_HOUR_PER_CREDENTIAL,
    DEFAULT_MAX_FINDINGS_PER_HOUR_PER_SYSTEM,
    DEFAULT_MAX_OPEN_ITEMS,
    DEFAULT_MAX_SEVERITY,
    DEFAULT_SUSPEND_ON_ABUSE,
    FINDING_KINDS,
    FINDING_SEVERITIES,
    ITEM_SOURCE_PREFIX,
)
from app.core.refusal import Refusal
from app.database.models.assurance_inbox import INBOX_STATE_RESOLVED, AssuranceInboxItem
from app.database.models.integration_source import IntegrationSource
from app.services.integrations import clock

SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}

#: The bounds of each limit (the CHECK `ck_integration_sources_limits`).
LIMIT_BOUNDS: Dict[str, Tuple[int, int]] = {
    "max_findings_per_hour_per_credential": (1, 10000),
    "max_findings_per_hour_per_system": (1, 10000),
    "burst_per_minute": (1, 600),
    "max_open_items": (1, 5000),
}
BOOLEAN_FIELDS = ("affects_health", "suspend_on_abuse")
DISPLAY_NAME_MAX = 255
#: Every member a policy change may name.
POLICY_FIELDS = ("display_name", "max_severity", "affects_health", "allowed_kinds", *LIMIT_BOUNDS, "suspend_on_abuse")


def item_source(source_name: str) -> str:
    """The `source` of the source's Inbox items."""
    return ITEM_SOURCE_PREFIX + source_name


def ensure_source(db: Session, tenant_id: str, source_name: str, *, actor: str) -> Tuple[IntegrationSource, bool]:
    """The tenant's source `source_name`, created with the default policy when
    there is none. `(source, created)`. Flushes."""
    source = (
        db.query(IntegrationSource)
        .filter(IntegrationSource.tenant_id == tenant_id, IntegrationSource.source_name == source_name)
        .first()
    )
    if source is not None:
        return source, False
    source = IntegrationSource(
        tenant_id=tenant_id,
        source_name=source_name,
        display_name=None,
        max_severity=DEFAULT_MAX_SEVERITY,
        affects_health=DEFAULT_AFFECTS_HEALTH,
        allowed_kinds=sorted(FINDING_KINDS),
        max_findings_per_hour_per_credential=DEFAULT_MAX_FINDINGS_PER_HOUR_PER_CREDENTIAL,
        max_findings_per_hour_per_system=DEFAULT_MAX_FINDINGS_PER_HOUR_PER_SYSTEM,
        burst_per_minute=DEFAULT_BURST_PER_MINUTE,
        max_open_items=DEFAULT_MAX_OPEN_ITEMS,
        suspend_on_abuse=DEFAULT_SUSPEND_ON_ABUSE,
        updated_by=actor,
        updated_at=clock.now(),
    )
    db.add(source)
    db.flush()
    return source, True


def _invalid(field: str, message: str) -> Refusal:
    return Refusal(422, "integration_source_policy_invalid", message, field=field)


def validate_change(body: Mapping[str, Any]) -> Dict[str, Any]:
    """The policy members of `body`, checked in the order they are given;
    422 `integration_source_policy_invalid` naming the first member that is
    unknown or out of bounds. `allowed_kinds` comes back sorted."""
    out: Dict[str, Any] = {}
    for name, value in body.items():
        if name not in POLICY_FIELDS:
            raise _invalid(name, f"'{name}' is not a member of a source's trust policy.")
        if name == "display_name":
            if value is not None and (not isinstance(value, str) or len(value) > DISPLAY_NAME_MAX):
                raise _invalid(name, f"The display name is text of at most {DISPLAY_NAME_MAX} characters, or null.")
            out[name] = (value.strip() or None) if isinstance(value, str) else None
        elif name == "max_severity":
            if value not in FINDING_SEVERITIES:
                raise _invalid(name, f"The highest severity is one of {', '.join(FINDING_SEVERITIES)}.")
            out[name] = value
        elif name == "allowed_kinds":
            if (
                not isinstance(value, list)
                or not value
                or any(kind not in FINDING_KINDS for kind in value)
                or len(set(value)) != len(value)
            ):
                raise _invalid(
                    name, f"The allowed kinds are at least one, each once, of {', '.join(FINDING_KINDS)}."
                )
            out[name] = sorted(value)
        elif name in LIMIT_BOUNDS:
            low, high = LIMIT_BOUNDS[name]
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                raise _invalid(name, f"'{name}' is a whole number from {low} to {high}.")
            out[name] = value
        elif name in BOOLEAN_FIELDS:
            if not isinstance(value, bool):
                raise _invalid(name, f"'{name}' is true or false.")
            out[name] = value
    return out


def widenings(before: Mapping[str, Any], after: Mapping[str, Any]) -> List[str]:
    """What a change lets the source do that it could not: a highest
    severity of `critical`, an effect on health."""
    out = []
    if after.get("max_severity") == "critical" and before.get("max_severity") != "critical":
        out.append("max_severity_critical")
    if after.get("affects_health") and not before.get("affects_health"):
        out.append("affects_health")
    return out


def restamp_open_items(db: Session, tenant_id: str, source_name: str, affects_health: bool) -> int:
    """Set `health_exempt` on the source's items that are not resolved; a
    resolved item keeps what it had. Flushes."""
    return db.execute(
        update(AssuranceInboxItem)
        .where(
            AssuranceInboxItem.tenant_id == tenant_id,
            AssuranceInboxItem.source == item_source(source_name),
            AssuranceInboxItem.state != INBOX_STATE_RESOLVED,
        )
        .values(health_exempt=not affects_health)
        .execution_options(synchronize_session=False)
    ).rowcount


def apply_change(
    db: Session, source: IntegrationSource, change: Mapping[str, Any], *, actor: str
) -> int:
    """Apply a validated change; returns the items re-stamped (when
    `affects_health` changed). Flushes; the caller audits and commits."""
    restamped = 0
    health_changed = "affects_health" in change and bool(change["affects_health"]) != bool(source.affects_health)
    for name, value in change.items():
        setattr(source, name, value)
    source.updated_by = actor
    source.updated_at = clock.now()
    db.flush()
    if health_changed:
        restamped = restamp_open_items(db, source.tenant_id, source.source_name, bool(source.affects_health))
    return restamped


def cap(severity: str, source: IntegrationSource) -> Tuple[str, bool]:
    """`(stored severity, capped)`: `severity` lowered to the source's highest."""
    if SEVERITY_RANK[severity] > SEVERITY_RANK[source.max_severity]:
        return source.max_severity, True
    return severity, False


def allows_kind(source: IntegrationSource, kind: str) -> bool:
    return kind in (source.allowed_kinds or [])


def health_exempt(source: IntegrationSource) -> bool:
    return not bool(source.affects_health)


def view(source: IntegrationSource, extra: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """The source as the admin API answers it."""
    out = source.to_dict()
    out.pop("tenant_id", None)
    out.update(extra or {})
    return out


__all__ = [
    "LIMIT_BOUNDS",
    "POLICY_FIELDS",
    "SEVERITY_RANK",
    "allows_kind",
    "apply_change",
    "cap",
    "ensure_source",
    "health_exempt",
    "item_source",
    "restamp_open_items",
    "validate_change",
    "view",
    "widenings",
]
