# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What the Identity tab and the assurance report show of the identity
findings: the networks and clients an AI System's credentials were used
from, and the system's findings.

A credential belongs to the AI System the detector attributes it to. An API
key: the nearest AI System up its group's chain, so the keys of a system are
those of its own group and of the groups below it, except below a nested AI
System, whose keys are that system's. A workload credential: the AI Systems
of its agent identity's groups, by the same rule (a token by its issuer and
subject, an X.509-SVID by its SPIFFE ID).
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.services.identity_detection import findings

#: The guardrail sentence the report and the console state for a system
#: whose production floor was lowered to network-bound keys.
GUARDRAIL_STATEMENT = (
    "Network findings run for every network-bound key of this system in production and cannot be "
    "switched off."
)
#: The item label of a finding on a guarded key.
GUARDED_LABEL = "network finding on a network-bound production key (always on)"

#: Items the report lists at most.
OPEN_LIMIT = 20
#: The Inbox category of a partner's findings.
EXTERNAL_CATEGORY = "external_finding"


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def attributed_groups(db: Session, system: Any) -> List[str]:
    """The system's group and the groups below it, not descending into a
    nested AI System."""
    from app.database.models.resource_group import ResourceGroup
    from app.services import identity_policy as ip

    children: Dict[Optional[str], List[Any]] = defaultdict(list)
    for group in db.query(ResourceGroup).filter(ResourceGroup.tenant_id == system.tenant_id):
        children[group.parent_group_id].append(group)
    out, stack = [system.id], [system.id]
    while stack:
        for child in children.get(stack.pop(), []):
            if ip.is_ai_system(child) or child.id in out:
                continue
            out.append(child.id)
            stack.append(child.id)
    return out


def system_keys(db: Session, system: Any) -> Dict[str, Any]:
    """The sighting key of each API key attributed to the system, with the key."""
    from app.database.models.api_key import APIKey

    groups = attributed_groups(db, system)
    keys = db.query(APIKey).filter(APIKey.tenant_id == system.tenant_id, APIKey.group_id.in_(groups))
    return {f"{findings.KEY_PREFIX}{k.id}": k for k in keys}


def system_credentials(db: Session, system: Any) -> Dict[str, Dict[str, Any]]:
    """Every credential attributed to the system, by sighting key: its API
    keys, and the workload credentials of the agent identities that are
    members of its groups."""
    from app.database.models.agent_identity import AgentIdentity, ResourceGroupAgentMember
    from app.database.models.idp_server import IdPServer

    out: Dict[str, Dict[str, Any]] = {
        ref: {"credential_class": findings.CLASS_KEY, "api_key_id": key.id, "api_key_name": key.name,
              "bound": bool(key.allowed_cidrs), "agent_identity_id": None}
        for ref, key in system_keys(db, system).items()
    }
    groups = attributed_groups(db, system)
    agents = (
        db.query(AgentIdentity, IdPServer.workload_kind)
        .join(ResourceGroupAgentMember, (ResourceGroupAgentMember.agent_id == AgentIdentity.id)
              & (ResourceGroupAgentMember.tenant_id == AgentIdentity.tenant_id))
        .outerjoin(IdPServer, IdPServer.id == AgentIdentity.idp_server_id)
        .filter(AgentIdentity.tenant_id == system.tenant_id, ResourceGroupAgentMember.group_id.in_(groups),
                AgentIdentity.idp_subject.isnot(None))
        .all()
    )
    for agent, kind in agents:
        refs = [f"token:{agent.idp_server_id}:{agent.idp_subject}"] if agent.idp_server_id else []
        if kind == "spiffe" or (agent.idp_subject or "").startswith("spiffe://"):
            refs.append(f"x509:{agent.idp_subject}")
        for ref in refs:
            out.setdefault(ref, {"credential_class": findings.CLASS_WORKLOAD, "api_key_id": None,
                                 "api_key_name": None, "bound": None, "agent_identity_id": agent.id})
    return out


def _iso(value: Optional[datetime]) -> Optional[str]:
    value = _aware(value)
    return value.isoformat() if value is not None else None


def networks(db: Session, system: Any, *, since: datetime, limit: int, offset: int) -> Dict[str, Any]:
    """Per credential of the system used since `since`, most recently used
    first: its networks and clients (at most 20 each, newest first)."""
    from app.database.models.credential_sighting import (
        CredentialClientSighting as C,
        CredentialNetworkSighting as N,
    )
    from app.services.identity_detection.detector import bind_time

    keys = system_credentials(db, system)
    if not keys:
        return {"items": [], "total": 0}
    cutoff = bind_time(db, since)
    latest = (
        db.query(N.credential_ref, func.max(N.last_seen).label("last"))
        .filter(N.tenant_id == system.tenant_id, N.credential_ref.in_(list(keys)), N.last_seen >= cutoff)
        .group_by(N.credential_ref)
        .order_by(func.max(N.last_seen).desc(), N.credential_ref)
        .all()
    )
    page = latest[offset: offset + limit]
    items = []
    for ref, _ in page:
        key = keys[ref]
        # A preview of each: the EVIDENCE_LIMIT newest, with the count of
        # every network and client the credential was used from.
        used_from = db.query(N).filter(N.tenant_id == system.tenant_id, N.credential_ref == ref, N.last_seen >= cutoff)
        used_by = db.query(C).filter(C.tenant_id == system.tenant_id, C.credential_ref == ref, C.last_seen >= cutoff)
        nets = used_from.order_by(N.last_seen.desc(), N.source_network).limit(findings.EVIDENCE_LIMIT).all()
        clients = used_by.order_by(C.last_seen.desc(), C.client_label).limit(findings.EVIDENCE_LIMIT).all()
        items.append({
            "credential_ref": ref,
            **key,
            "networks_total": used_from.count(),
            "client_labels_total": used_by.count(),
            "networks": [
                {
                    "source_network": n.source_network,
                    "network_class": n.network_class,
                    "network_label": n.network_label,
                    "first_seen": _iso(n.first_seen),
                    "last_seen": _iso(n.last_seen),
                    "calls": int(n.calls),
                    "expected": n.expected_at is not None,
                }
                for n in nets
            ],
            "client_labels": [
                {
                    "client_label": c.client_label,
                    "first_seen": _iso(c.first_seen),
                    "last_seen": _iso(c.last_seen),
                    "calls": int(c.calls),
                }
                for c in clients
            ],
        })
    return {"items": items, "total": len(latest)}


def network_counts(db: Session, system: Any, *, since: datetime) -> Dict[str, Any]:
    """Distinct networks the system's credentials were used from since
    `since`, by class."""
    from app.database.models.credential_sighting import CredentialNetworkSighting as N
    from app.services.identity_detection.detector import bind_time

    keys = system_credentials(db, system)
    by_class: Dict[str, int] = {}
    distinct = 0
    if keys:
        rows = (
            db.query(N.network_class, func.count(func.distinct(N.source_network)))
            .filter(N.tenant_id == system.tenant_id, N.credential_ref.in_(list(keys)),
                    N.last_seen >= bind_time(db, since))
            .group_by(N.network_class)
            .all()
        )
        by_class = {cls: int(n) for cls, n in rows}
        distinct = int(
            db.query(func.count(func.distinct(N.source_network)))
            .filter(N.tenant_id == system.tenant_id, N.credential_ref.in_(list(keys)),
                    N.last_seen >= bind_time(db, since))
            .scalar() or 0
        )
    return {"distinct": distinct, "by_class": by_class}


def _items(db: Session, tenant_id: str, ai_system_id: str):
    """The system's identity finding items, by fingerprint."""
    from sqlalchemy import or_

    from app.database.models.assurance_inbox import AssuranceInboxItem

    return db.query(AssuranceInboxItem).filter(
        AssuranceInboxItem.tenant_id == tenant_id,
        AssuranceInboxItem.category == findings.CATEGORY,
        AssuranceInboxItem.ai_system_id == ai_system_id,
        or_(*[
            AssuranceInboxItem.fingerprint.like(findings.fingerprint(name, ai_system_id, "") + "%")
            for name in findings.IDENTITY_FINDINGS
        ]),
    )


def _name(item: Any) -> str:
    """The finding of an item, without its `identity.` prefix."""
    return item.fingerprint.split(":", 2)[1]


def open_findings(db: Session, system: Any) -> Dict[str, int]:
    """Open (or acknowledged) identity findings of the system, per finding,
    and its open external findings (posted by partners)."""
    from app.database.models.assurance_inbox import INBOX_STATE_RESOLVED, AssuranceInboxItem

    counts = {name.removeprefix("identity."): 0 for name in findings.IDENTITY_FINDINGS}
    for item in _items(db, system.tenant_id, system.id).filter(AssuranceInboxItem.state != INBOX_STATE_RESOLVED):
        counts[_name(item)] = counts.get(_name(item), 0) + 1
    counts["external"] = int(
        db.query(func.count(AssuranceInboxItem.id))
        .filter(
            AssuranceInboxItem.tenant_id == system.tenant_id,
            AssuranceInboxItem.ai_system_id == system.id,
            AssuranceInboxItem.category == EXTERNAL_CATEGORY,
            AssuranceInboxItem.state != INBOX_STATE_RESOLVED,
        )
        .scalar() or 0
    )
    return counts


def report_findings(db: Session, system: Any, *, since: datetime) -> Dict[str, Any]:
    """The report's view: per finding, the items raised during the period, open
    now, and resolved during the period by disposition; and the open items."""
    from app.database.models.assurance_inbox import INBOX_DISPOSITIONS, INBOX_STATE_RESOLVED

    by_finding = {
        name.removeprefix("identity."): {
            "raised": 0, "open": 0, "resolved": {d: 0 for d in INBOX_DISPOSITIONS}}
        for name in findings.IDENTITY_FINDINGS
    }
    open_items = []
    since = _aware(since)
    for item in _items(db, system.tenant_id, system.id):
        entry = by_finding.setdefault(
            _name(item), {"raised": 0, "open": 0, "resolved": {d: 0 for d in INBOX_DISPOSITIONS}})
        if _aware(item.first_seen_at) >= since:
            entry["raised"] += 1
        if item.state != INBOX_STATE_RESOLVED:
            entry["open"] += 1
            evidence = item.evidence or {}
            open_items.append({
                "inbox_item_id": item.id,
                "finding": evidence.get("finding") or f"identity.{_name(item)}",
                "credential_ref": evidence.get("credential_ref"),
                "severity": item.severity,
                "last_seen_at": _iso(item.last_seen_at),
                "guarded_key": bool(evidence.get("guarded_key")),
            })
        elif item.resolved_at is not None and _aware(item.resolved_at) >= since and item.disposition:
            entry["resolved"][item.disposition] = entry["resolved"].get(item.disposition, 0) + 1
    open_items.sort(key=lambda i: i["last_seen_at"] or "", reverse=True)
    return {"by_finding": by_finding, "open": open_items[:OPEN_LIMIT]}


__all__ = [
    "GUARDED_LABEL",
    "GUARDRAIL_STATEMENT",
    "attributed_groups",
    "classification_for_report",
    "network_counts",
    "networks",
    "report_external_findings",
    "report_networks",
    "open_findings",
    "report_findings",
    "system_credentials",
    "system_keys",
]


# ---------------------------------------------------------------------------
# The report: networks and partners' findings
# ---------------------------------------------------------------------------

#: The cloud labels the report names, by calls.
TOP_CLOUD_LABELS = 5
#: The report's statement on partners' findings.
EXTERNAL_STATEMENT = (
    "Reported by external sources and not verified by Brutor; they never change enforcement."
)
#: How long one classification status read from the core serves reports.
CLASSIFICATION_TTL_SECONDS = 60.0
_classification_cache: Dict[str, Any] = {}


def classification_for_report(tenant_id: str) -> Dict[str, Any]:
    """`{"classification": {...} | None, "classification_error": reason | None}`
    from the core's status (cached for a minute: a batch of reports asks
    once). Only the provider, its fetch time, its age level as the core
    judged it and its staleness, and whether an operator database is
    configured: never a path or a digest. A status the console's route would
    not accept (a provider without its level, a level outside the four) is
    not one here either."""
    import time

    from pydantic import ValidationError

    from app.api.v1.models.admin.identity_policy import (
        NetworkClassificationMmdb,
        NetworkClassificationRanges,
    )
    from app.services import core_identity_client

    cached = _classification_cache.get("status")
    if cached is not None and time.monotonic() - cached[0] < CLASSIFICATION_TTL_SECONDS:
        return cached[1]
    try:
        status = core_identity_client.network_classification(tenant_id)
        ranges = NetworkClassificationRanges.model_validate(status.get("cloud_ranges"))
        mmdb = NetworkClassificationMmdb.model_validate(status.get("mmdb"))
        out = {
            "classification": {
                "cloud_ranges": [
                    {"provider": p.provider, "fetched_at": p.fetched_at, "loaded": p.loaded,
                     "stale": p.stale, "level": p.level}
                    for p in ranges.providers
                ],
                "stale": ranges.stale,
                "mmdb_configured": mmdb.configured,
            },
            "classification_error": None,
        }
    except core_identity_client.CoreUnavailable as unavailable:
        out = {"classification": None, "classification_error": str(unavailable)}
    except ValidationError:
        out = {"classification": None,
               "classification_error": "the core's answer is not a classification status"}
    _classification_cache["status"] = (time.monotonic(), out)
    return out


def report_networks(db: Session, system: Any, *, since: datetime) -> Dict[str, Any]:
    """The period's calls of the system's subtree by the client network's
    class (`unknown`: no client address), its distinct networks, the cloud
    labels with the most calls, the runs' distinct networks (median and
    most), and what the core classified with. Aggregated in SQL."""
    from sqlalchemy import text

    from app.constants.identity import NETWORK_CLASSES
    from app.services import identity_policy as ip

    params: Dict[str, Any] = {"tenant_id": system.tenant_id, "ai_system_id": system.id}
    window, extra = ip.since_datetime_clause(db, "pl.timestamp", since)
    params.update(extra)
    subtree = ip.SUBTREE_CTE + f""", scoped AS (
        SELECT pl.source_network, pl.network_class, pl.network_label
          FROM proxy_logs pl
         WHERE pl.tenant_id = :tenant_id AND pl.resource_group_id IN (SELECT id FROM subtree) AND {window}
    )"""
    calls = {cls: 0 for cls in NETWORK_CLASSES}
    calls["unknown"] = 0
    for cls, n in db.execute(text(subtree + " SELECT network_class, COUNT(*) FROM scoped GROUP BY network_class"),
                             params):
        calls[cls if cls in calls else "unknown"] += int(n)
    distinct = db.execute(text(subtree + " SELECT COUNT(DISTINCT source_network) FROM scoped"), params).scalar()
    labels = [
        {"label": label, "calls": int(n)}
        for label, n in db.execute(text(
            subtree + """ SELECT network_label, COUNT(*) AS n FROM scoped
             WHERE network_class = 'cloud' AND network_label IS NOT NULL
             GROUP BY network_label ORDER BY n DESC, network_label LIMIT :top"""),
            {**params, "top": TOP_CLOUD_LABELS})
    ]
    run_window, run_extra = ip.since_datetime_clause(db, "started_at", since)
    run_params = {"tenant_id": system.tenant_id, "ai_system_id": system.id, **run_extra}
    runs = f"""FROM ai_system_runs WHERE tenant_id = :tenant_id AND ai_system_id = :ai_system_id
                AND source_network_count IS NOT NULL AND {run_window}"""
    counted, most = db.execute(text(f"SELECT COUNT(*), MAX(source_network_count) {runs}"), run_params).one()
    median = None
    if counted:
        # The lower median (percentile_disc 0.5): a count a run had.
        median = db.execute(
            text(f"SELECT source_network_count {runs} ORDER BY source_network_count LIMIT 1 OFFSET :at"),
            {**run_params, "at": (int(counted) - 1) // 2},
        ).scalar()
    return {
        "calls_by_class": calls,
        "distinct_source_networks": int(distinct or 0),
        "top_cloud_labels": labels,
        "runs_source_network_count": {
            "p50": int(median) if median is not None else None,
            "max": int(most) if most is not None else None,
        },
        **classification_for_report(system.tenant_id),
    }


def report_external_findings(db: Session, system: Any, *, since: datetime) -> Dict[str, Any]:
    """Per partner source, the findings it posted about the system: raised
    during the period, open now, whether its policy lets them affect health,
    its severity cap, and how many of the period's were capped."""
    from app.database.models.assurance_inbox import INBOX_STATE_RESOLVED, AssuranceInboxItem
    from app.database.models.external_finding import ExternalFinding
    from app.database.models.integration_source import IntegrationSource
    from app.services.identity_detection.detector import bind_time

    rank = {"info": 0, "warning": 1, "critical": 2}
    by_source: Dict[str, Dict[str, Any]] = {}

    def entry(source: str) -> Dict[str, Any]:
        return by_source.setdefault(source, {"raised": 0, "open": 0, "affects_health": False,
                                             "max_severity": None, "capped": 0})

    cutoff = bind_time(db, since)
    for source, state, first_seen in db.query(
        AssuranceInboxItem.source, AssuranceInboxItem.state, AssuranceInboxItem.first_seen_at
    ).filter(
        AssuranceInboxItem.tenant_id == system.tenant_id,
        AssuranceInboxItem.ai_system_id == system.id,
        AssuranceInboxItem.category == EXTERNAL_CATEGORY,
        AssuranceInboxItem.source.isnot(None),
    ):
        e = entry(source)
        if _aware(first_seen) >= _aware(since):
            e["raised"] += 1
        if state != INBOX_STATE_RESOLVED:
            e["open"] += 1
    for source, reported, stored in db.query(
        ExternalFinding.source, ExternalFinding.severity_reported, ExternalFinding.severity
    ).filter(
        ExternalFinding.tenant_id == system.tenant_id,
        ExternalFinding.ai_system_id == system.id,
        ExternalFinding.first_received_at >= cutoff,
    ):
        if rank.get(reported, 0) > rank.get(stored, 0):
            entry(source)["capped"] += 1
    names = {s.removeprefix("external:"): s for s in by_source}
    if names:
        for policy in db.query(IntegrationSource).filter(
            IntegrationSource.tenant_id == system.tenant_id, IntegrationSource.source_name.in_(list(names))
        ):
            e = by_source[names[policy.source_name]]
            e["affects_health"] = bool(policy.affects_health)
            e["max_severity"] = policy.max_severity
    return {"by_source": dict(sorted(by_source.items())), "statement": EXTERNAL_STATEMENT}
