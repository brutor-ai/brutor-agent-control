# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The identity detector: raises the identity findings (`findings.py`) from the
sightings the core records and from the audit log.

Where it runs, and why: the core's audit writer stamps each row's network
and upserts a credential's network and client sightings off the request
path (a new pair within five seconds of the call landing, a known one
within a minute), with `noticed_at` set in database time when a pair is new
or back after 30 days. Detection is a read of what is new since the last
read, so it runs here, once a minute per tenant under a leader lease
(`scheduler.py`), with the policy, stage and attribution the control plane
owns, and costs the request path nothing.

Per tenant, in one transaction:

1. read the cursor (created 15 minutes back when absent);
2. recover the sightings the gateway recorded as lost (`sighting_gaps`)
   from the audit log (`rescan.py`), with any concurrent use inside them;
3. the credentials with something to evaluate, through indexes only:
   sightings noticed after the sightings cursor less two minutes (writes
   that committed late) or two networks used in the last ten minutes;
   audit rows after the logs cursor less fifteen minutes (rows the writer
   landed late) judged below their policy, and rows at level `key` of the
   groups of the AI Systems in production. Once a day the audit-log part
   reads the last 48 hours instead (rows replayed late from the core's
   spool);
4. per credential, its attribution (an API key: the nearest AI System up
   its group's chain; a workload credential: the AI Systems of its agent's
   groups, at most five) and its facts, aggregated in SQL; then
   `findings.decide`, which for an API key reads no setting;
5. per finding, unless the latest item of its fingerprint already holds
   every fact (the windows overlap), an Inbox item through `raise_item`
   with its evidence lists merged into the open item's; and, when the item
   is created for an AI System, an `identity` drift row (a fact class: no
   incident window excuses it);
6. both cursors move to the tick's start, unless an item could not be
   raised (then the next tick reads the same window again).

Sightings past their retention are deleted by the retention sweep
(`privacy.prune_sightings`), not here.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import func, or_, text
from sqlalchemy.orm import Session

from app.services.identity_detection import findings, rescan
from app.services.identity_detection.source_network import SIGHTED_KINDS, sighting_key_sql
from app.services.tenant import standing

log = logging.getLogger("brutor.identity-detection")

#: A new tenant's cursors start this far back.
INITIAL_LOOKBACK = timedelta(minutes=15)
#: Sightings noticed this long before the sightings cursor are read again:
#: a flush that committed after the last read must not be missed.
OVERLAP = timedelta(minutes=2)
#: Audit rows this long before the logs cursor are read again: the writer
#: lands rows in batches, after their row time.
LOGS_OVERLAP = timedelta(minutes=15)
#: Once a day the audit-log findings read this far back: rows the core
#: replayed late from its spool.
RESCAN_WINDOW = timedelta(hours=48)
RESCAN_EVERY = timedelta(hours=24)
#: The lease the detector's tick runs under.
LEASE_NAME = "identity_detection"
#: Who the detector is in an item's trail and a drift row.
SYSTEM_ACTOR = "system:identity-detection"

#: Inbox severity → drift severity.
_DRIFT_SEVERITY = {"info": "low", "warning": "medium", "critical": "high"}


def _aware(value: datetime) -> datetime:
    return findings.aware(value)


def _postgres(db: Session) -> bool:
    return db.get_bind().dialect.name == "postgresql"


def _db_now(db: Session) -> datetime:
    """The database clock on Postgres (what `noticed_at` is written in),
    the process clock elsewhere."""
    if _postgres(db):
        return _aware(db.execute(text("SELECT now()")).scalar())
    return datetime.now(timezone.utc)


def bind_time(db: Session, value: datetime) -> datetime:
    """A time as a filter compares it: aware on Postgres, naive UTC on
    SQLite (which stores what it was given as text)."""
    value = _aware(value)
    return value if _postgres(db) else value.astimezone(timezone.utc).replace(tzinfo=None)


def sql_time(db: Session, value: datetime) -> Any:
    """A time bound into a raw SQL statement: aware on Postgres; on SQLite
    the text SQLAlchemy stores (so equal times compare equal)."""
    value = _aware(value)
    if _postgres(db):
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S.%f")


def _time(value: Any) -> datetime:
    """A time as the database returned it: a datetime, or SQLite's text."""
    if isinstance(value, datetime):
        return _aware(value)
    return _aware(datetime.fromisoformat(str(value)))


# ---------------------------------------------------------------------------
# Attribution
# ---------------------------------------------------------------------------


@dataclass
class _System:
    """An AI System as the findings read it, resolved once per tick."""

    id: str
    stage: Optional[str]
    production: bool
    lowered: bool
    include_workload: bool
    #: The latest entry into a production stage (None outside production).
    production_since: Optional[datetime]


class _Attribution:
    """Who each credential is and where it belongs, read once per tick."""

    def __init__(self, db: Session, tenant_id: str):
        self.db = db
        self.tenant_id = tenant_id
        self._groups: Dict[str, Optional[str]] = {}
        self._systems: Dict[str, _System] = {}

    def nearest_system(self, group_id: Optional[str]) -> Optional[str]:
        """The nearest AI System up the group's chain (the group itself when
        it is one)."""
        if not group_id:
            return None
        if group_id not in self._groups:
            from app.database.models.resource_group import ResourceGroup
            from app.services import identity_policy as ip

            group = self.db.query(ResourceGroup).filter(
                ResourceGroup.tenant_id == self.tenant_id, ResourceGroup.id == group_id
            ).first()
            found = None
            if group is not None:
                for node in reversed(ip.group_chain(group)):
                    if ip.is_ai_system(node):
                        found = node.id
                        break
            self._groups[group_id] = found
        return self._groups[group_id]

    def system(self, ai_system_id: str) -> _System:
        if ai_system_id not in self._systems:
            self._systems[ai_system_id] = self._read_system(ai_system_id)
        return self._systems[ai_system_id]

    def _read_system(self, ai_system_id: str) -> _System:
        from app.constants.identity import PRODUCTION_STAGES
        from app.database.models.resource_group import ResourceGroup
        from app.services import identity_policy as ip

        group = self.db.query(ResourceGroup).filter(
            ResourceGroup.tenant_id == self.tenant_id, ResourceGroup.id == ai_system_id
        ).one()
        resolution = ip.resolve_group(self.db, group)
        effective = resolution["effective"]
        production = group.lifecycle_stage in PRODUCTION_STAGES
        # In production the floor is workload identity unless a gate
        # exception or the tenant setting lowered it to bound_key, and an
        # explicit policy can only tighten: an effective bound_key there is a
        # lowered floor, whichever source the resolution credits with it.
        lowered = production and (
            effective.get("min_assurance") == ip.EXCEPTION_LEVEL or ip.is_lowered(resolution)
        )
        return _System(
            id=group.id,
            stage=group.lifecycle_stage,
            production=production,
            lowered=lowered,
            include_workload=bool(effective.get("network_findings_include_workload")),
            production_since=self._production_since(group) if production else None,
        )

    def _production_since(self, group: Any) -> datetime:
        """The system's latest transition into a production stage from
        outside production; its creation when no transition is recorded (a
        system created in production)."""
        from app.constants.identity import PRODUCTION_STAGES
        from app.database.models.ai_system_lifecycle_event import AISystemLifecycleEvent as E

        at = (
            self.db.query(func.max(E.created_at))
            .filter(
                E.tenant_id == self.tenant_id,
                E.ai_system_id == group.id,
                E.to_stage.in_(PRODUCTION_STAGES),
                or_(E.from_stage.is_(None), E.from_stage.notin_(PRODUCTION_STAGES)),
            )
            .scalar()
        )
        if at is not None:
            return _time(at)
        created = getattr(group, "created_at", None)
        return _time(created) if created is not None else datetime.min.replace(tzinfo=timezone.utc)

    def contexts(self, ref: str) -> List[findings.Context]:
        """The contexts the credential is raised under: one per AI System it
        is attributed to (none: one estate context)."""
        cls = findings.credential_class(ref)
        if cls == findings.CLASS_KEY:
            return [self._key_context(ref)]
        if cls == findings.CLASS_WORKLOAD:
            return self._workload_contexts(ref)
        return []

    def _context(self, ref: str, cls: str, system_id: Optional[str], **identity: Any) -> findings.Context:
        if system_id is None:
            return findings.Context(credential_ref=ref, credential_class=cls, **identity)
        system = self.system(system_id)
        return findings.Context(
            credential_ref=ref,
            credential_class=cls,
            ai_system_id=system.id,
            stage=system.stage,
            production=system.production,
            lowered=system.lowered,
            include_workload=system.include_workload,
            **identity,
        )

    def _key_context(self, ref: str) -> findings.Context:
        from app.database.models.api_key import APIKey

        key_id = ref[len(findings.KEY_PREFIX):]
        key = self.db.query(APIKey).filter(APIKey.tenant_id == self.tenant_id, APIKey.id == key_id).first()
        system_id = self.nearest_system(getattr(key, "group_id", None))
        return self._context(
            ref, findings.CLASS_KEY, system_id,
            api_key_id=key_id, bound=bool(getattr(key, "allowed_cidrs", None)),
        )

    def agents(self, ref: str) -> List[str]:
        """The agent identities a workload credential authenticates as: a
        token by its issuer and subject, an X.509-SVID by its SPIFFE ID."""
        from app.database.models.agent_identity import AgentIdentity as A

        q = self.db.query(A.id).filter(A.tenant_id == self.tenant_id)
        if ref.startswith("token:"):
            idp, _, subject = ref[len("token:"):].partition(":")
            q = q.filter(A.idp_server_id == idp, A.idp_subject == subject)
        else:
            q = q.filter(A.idp_subject == ref[len("x509:"):])
        return sorted(a for (a,) in q.all())

    def _workload_contexts(self, ref: str) -> List[findings.Context]:
        from app.database.models.agent_identity import ResourceGroupAgentMember as M

        agents = self.agents(ref)
        systems: List[str] = []
        if agents:
            groups = [g for (g,) in self.db.query(M.group_id).filter(
                M.tenant_id == self.tenant_id, M.agent_id.in_(agents)).all()]
            systems = sorted({s for s in (self.nearest_system(g) for g in groups) if s})
        agent = agents[0] if agents else None
        if not systems:
            return [self._context(ref, findings.CLASS_WORKLOAD, None, agent_identity_id=agent)]
        raised, more = systems[: findings.AI_SYSTEMS_LIMIT], tuple(systems[findings.AI_SYSTEMS_LIMIT:])
        return [
            self._context(ref, findings.CLASS_WORKLOAD, s, agent_identity_id=agent, more_ai_system_ids=more)
            for s in raised
        ]

    def production_groups(self) -> Dict[str, List[str]]:
        """Per AI System in production, the groups its keys belong to (its
        own and those below it, not below a nested AI System)."""
        from app.constants.identity import PRODUCTION_STAGES
        from app.database.models.resource_group import ResourceGroup
        from app.services.identity_detection.views import attributed_groups

        out: Dict[str, List[str]] = {}
        for group in self.db.query(ResourceGroup).filter(
            ResourceGroup.tenant_id == self.tenant_id, ResourceGroup.lifecycle_stage.in_(PRODUCTION_STAGES)
        ):
            from app.services import identity_policy as ip

            if ip.is_ai_system(group):
                out[group.id] = attributed_groups(self.db, group)
        return out


# ---------------------------------------------------------------------------
# What is read
# ---------------------------------------------------------------------------


def _sighting_candidates(db: Session, tenant_id: str, since: datetime, now: datetime) -> set:
    """Credentials with a sighting noticed in (since, now], or two networks
    used within the concurrency window."""
    from app.database.models.credential_sighting import (
        CredentialClientSighting as C,
        CredentialNetworkSighting as N,
    )

    refs = set()
    for model in (N, C):
        refs |= {
            r for (r,) in db.query(model.credential_ref)
            .filter(model.tenant_id == tenant_id, model.noticed_at > bind_time(db, since),
                    model.noticed_at <= bind_time(db, now))
            .distinct()
        }
    refs |= {
        r for (r,) in db.query(N.credential_ref)
        .filter(N.tenant_id == tenant_id, N.last_seen >= bind_time(db, now - findings.CONCURRENT_WINDOW))
        .group_by(N.credential_ref)
        .having(func.count() >= 2)
    }
    return {r for r in refs if findings.credential_class(r) is not None}


def _sightings(db: Session, tenant_id: str, ref: str, since: datetime, now: datetime):
    """The credential's relevant sightings (every one noticed since the last
    pass or used within the concurrency window: never the newest few, which
    could hide a new one) and the earliest first use per dimension (over all
    its sightings). The evidence an item keeps is capped when it is stored
    (`findings.EVIDENCE_LIMIT`), not here."""
    from app.database.models.credential_sighting import (
        CredentialClientSighting as C,
        CredentialNetworkSighting as N,
    )

    recent = bind_time(db, now - findings.CONCURRENT_WINDOW)
    networks = [
        findings.NetworkSighting(
            source_network=r.source_network,
            network_class=r.network_class,
            network_label=r.network_label,
            first_seen=_time(r.first_seen),
            last_seen=_time(r.last_seen),
            noticed_at=_time(r.noticed_at),
            expected=r.expected_at is not None,
        )
        for r in db.query(N)
        .filter(N.tenant_id == tenant_id, N.credential_ref == ref,
                or_(N.noticed_at > bind_time(db, since), N.last_seen >= recent))
        .order_by(N.last_seen.desc(), N.source_network)
    ]
    clients = [
        findings.ClientSighting(
            client_label=r.client_label,
            first_seen=_time(r.first_seen),
            last_seen=_time(r.last_seen),
            noticed_at=_time(r.noticed_at),
            expected=r.expected_at is not None,
        )
        for r in db.query(C)
        .filter(C.tenant_id == tenant_id, C.credential_ref == ref, C.noticed_at > bind_time(db, since))
        .order_by(C.last_seen.desc(), C.client_label)
    ]
    first_network = db.query(func.min(N.first_seen)).filter(
        N.tenant_id == tenant_id, N.credential_ref == ref).scalar()
    first_client = db.query(func.min(C.first_seen)).filter(
        C.tenant_id == tenant_id, C.credential_ref == ref).scalar()
    return (
        networks,
        clients,
        _time(first_network) if first_network is not None else None,
        _time(first_client) if first_client is not None else None,
    )


def _top_rows(db: Session, where: str, params: Dict[str, Any]) -> Dict[str, List[findings.LogRow]]:
    """Per sighting key, the newest five audit rows matching `where`
    (aggregated in SQL: a window function, never every row)."""
    key = sighting_key_sql(db, "p")
    kinds = ", ".join(f"'{k}'" for k in SIGHTED_KINDS)
    rows = db.execute(
        text(
            f"""
            SELECT ref, id, ts, landed FROM (
                SELECT {key} AS ref, p.id AS id, p.timestamp AS ts, p.created_at AS landed,
                       row_number() OVER (PARTITION BY {key} ORDER BY p.timestamp DESC, p.id) AS n
                  FROM proxy_logs p
                 WHERE p.tenant_id = :tenant_id
                   AND p.timestamp > :since AND p.timestamp <= :now
                   AND p.credential_kind IN ({kinds}) AND p.credential_ref IS NOT NULL
                   AND {where}
            ) ranked
             WHERE n <= :cap
            """
        ),
        {**params, "cap": findings.PROXY_LOG_IDS_LIMIT},
    )
    out: Dict[str, List[findings.LogRow]] = {}
    for ref, row_id, ts, landed in rows:
        out.setdefault(ref, []).append(findings.LogRow(id=str(row_id), timestamp=_time(ts), landed_at=_time(landed)))
    return out


def _below_policy_rows(db: Session, tenant_id: str, since: datetime, now: datetime):
    """Rows judged below their policy (through `ix_proxy_logs_below_policy`)."""
    return _top_rows(db, "p.credential_policy_outcome = 'below_policy'", {
        "tenant_id": tenant_id, "since": sql_time(db, since), "now": sql_time(db, now)})


def _key_rows(db: Session, tenant_id: str, groups: Sequence[str], since: datetime, now: datetime):
    """Rows at level `key` of API keys acting in `groups` (through
    `ix_proxy_logs_credential`)."""
    if not groups:
        return {}
    names = {f"g{i}": g for i, g in enumerate(groups)}
    listed = ", ".join(f":{n}" for n in names)
    return _top_rows(
        db,
        f"p.resource_group_id IN ({listed}) AND p.credential_assurance = 'key' AND p.credential_kind = 'api_key'",
        {"tenant_id": tenant_id, "since": sql_time(db, since), "now": sql_time(db, now), **names},
    )


# ---------------------------------------------------------------------------
# Raising
# ---------------------------------------------------------------------------


def _latest_item(db: Session, tenant_id: str, fingerprint: str):
    from app.database.models.assurance_inbox import AssuranceInboxItem

    return (
        db.query(AssuranceInboxItem)
        .filter(AssuranceInboxItem.tenant_id == tenant_id, AssuranceInboxItem.fingerprint == fingerprint)
        .order_by(AssuranceInboxItem.first_seen_at.desc(), AssuranceInboxItem.id.desc())
        .first()
    )


def _who(ctx: findings.Context, names: Dict[str, Optional[str]]) -> str:
    if ctx.credential_class == findings.CLASS_KEY:
        return f"API key '{names.get(ctx.credential_ref) or ctx.api_key_id}'"
    return f"Workload credential '{ctx.credential_ref}'"


def title(finding: findings.Finding, ctx: findings.Context, name: Optional[str] = None) -> str:
    who = _who(ctx, {ctx.credential_ref: name})
    members = finding.members
    if finding.finding == findings.BELOW_POLICY:
        return f"{who} was used below the identity policy (audit mode)"
    if finding.finding == findings.KEY_IN_PRODUCTION:
        return f"{who} was used against an AI System in production"
    if finding.finding == findings.FIRST_SEEN_CLIENT:
        labels = ", ".join(c["client_label"] for c in members["client_labels"])
        return f"{who} was used by a client not seen for it before: {labels}"
    names = ", ".join(n["source_network"] for n in members["networks"])
    if finding.finding == findings.CONCURRENT_NETWORKS:
        return (
            f"{who} was used from {len(members['networks'])} networks within "
            f"{members['window_minutes']} minutes: {names}"
        )
    return f"{who} was used from a network not seen for it before: {names}"


def _drift_row(db: Session, tenant_id: str, ai_system_id: str, finding: str, fingerprint: str,
               severity: str, now: datetime) -> None:
    from ulid import ULID

    from app.database.models.ai_system_drift import DRIFT_IDENTITY, AISystemDriftEvent

    db.add(AISystemDriftEvent(
        id=f"drift-{ULID()}",
        tenant_id=tenant_id,
        ai_system_id=ai_system_id,
        drift_class=DRIFT_IDENTITY,
        metric_key=finding,
        detected_at=now,
        change_point_at=now,
        direction="shift",
        severity=_DRIFT_SEVERITY[severity],
        cause_confidence=1.0,
        cause_evidence={"inbox_fingerprint": fingerprint},
    ))


def _raise(
    db: Session,
    tenant_id: str,
    finding: findings.Finding,
    ctx: findings.Context,
    inbox: Any,
    *,
    read_until: datetime,
    now: datetime,
    name: Optional[str],
) -> Optional[str]:
    """Raise `finding` unless the latest item already holds it. `created`,
    `incremented`, `reported` (nothing new), or None when the Inbox refused."""
    from app.database.models.assurance_inbox import INBOX_STATE_RESOLVED

    fingerprint = findings.fingerprint(finding.finding, ctx.ai_system_id, ctx.credential_ref)
    previous = _latest_item(db, tenant_id, fingerprint)
    resolved = previous is not None and previous.state == INBOX_STATE_RESOLVED
    if previous is not None and findings.already_reported(finding, previous.evidence or {}, read_until=read_until):
        return "reported"
    evidence = ctx.base_evidence(finding.finding)
    evidence.update(finding.members)
    if previous is not None and not resolved:
        evidence = findings.merge_lists(evidence, previous.evidence or {})
    severity = findings.severity(finding.finding, production=ctx.production)
    shown = findings.Finding(finding.finding, evidence)
    item = inbox.raise_item(
        db,
        tenant_id=tenant_id,
        ai_system_id=ctx.ai_system_id,
        category=findings.CATEGORY,
        severity=severity,
        fingerprint=fingerprint,
        title=title(shown, ctx, name),
        evidence=evidence,
    )
    if item is None:
        return None
    if previous is not None and item.id == previous.id:
        return "incremented"
    if ctx.ai_system_id is not None:
        _drift_row(db, tenant_id, ctx.ai_system_id, finding.finding, fingerprint, severity, now)
    return "created"


def _key_names(db: Session, tenant_id: str, refs: Iterable[str]) -> Dict[str, Optional[str]]:
    from app.database.models.api_key import APIKey

    ids = {r[len(findings.KEY_PREFIX):]: r for r in refs if findings.is_key_credential(r)}
    if not ids:
        return {}
    return {
        ids[k]: name
        for k, name in db.query(APIKey.id, APIKey.name).filter(
            APIKey.tenant_id == tenant_id, APIKey.id.in_(list(ids)))
    }


def detect_tenant(db: Session, tenant_id: str, *, inbox: Any = None, now: Optional[datetime] = None) -> Dict[str, int]:
    """One tick for one tenant. Flushes; the caller commits. `now` replaces
    the database clock (a test's fixed clock)."""
    from app.database.models.credential_sighting import IdentityDetectionCursor
    from app.services.assurance_inbox import AssuranceInboxService

    inbox = inbox or AssuranceInboxService()
    now = _aware(now) if now is not None else _db_now(db)
    cursor = db.get(IdentityDetectionCursor, tenant_id)
    if cursor is None:
        start = bind_time(db, now - INITIAL_LOOKBACK)
        cursor = IdentityDetectionCursor(
            tenant_id=tenant_id, sightings_cursor=start, logs_cursor=start, updated_at=bind_time(db, now))
        db.add(cursor)
        db.flush()
    read_sightings, read_logs = _aware(cursor.sightings_cursor), _aware(cursor.logs_cursor)
    sightings_since = read_sightings - OVERLAP
    logs_since = read_logs - LOGS_OVERLAP
    full_rescan = cursor.rescanned_at is None or _aware(cursor.rescanned_at) <= now - RESCAN_EVERY
    if full_rescan:
        logs_since = min(logs_since, now - RESCAN_WINDOW)

    # Sightings the gateway lost (to load, or to a writer that died) are
    # recovered from the audit log first, so the decision below sees them.
    recovered = rescan.rescan_tenant(db, tenant_id, now=now)
    attribution = _Attribution(db, tenant_id)

    below = _below_policy_rows(db, tenant_id, logs_since, now)
    key_rows: Dict[str, Dict[str, List[findings.LogRow]]] = {}
    for system_id, groups in attribution.production_groups().items():
        for ref, rows in _key_rows(db, tenant_id, groups, logs_since, now).items():
            key_rows.setdefault(ref, {})[system_id] = rows

    refs = _sighting_candidates(db, tenant_id, sightings_since, now)
    refs |= {r for r in recovered.concurrent if findings.credential_class(r) is not None}
    refs |= {r for r in below if findings.credential_class(r) is not None}
    refs |= {r for r in key_rows if findings.is_key_credential(r)}
    names = _key_names(db, tenant_id, refs)

    counts = {"credentials": 0, "raised": 0, "incremented": 0, "already_reported": 0, "refused": 0,
              "gaps_rescanned": recovered.gaps, "rows_rescanned": recovered.rows,
              "full_rescan": int(full_rescan)}
    for ref in sorted(refs):
        counts["credentials"] += 1
        networks, clients, first_network, first_client = _sightings(db, tenant_id, ref, sightings_since, now)
        for ctx in attribution.contexts(ref):
            facts = findings.Facts(
                now=now,
                noticed_since=sightings_since,
                networks=networks,
                clients=clients,
                first_network_at=first_network,
                first_client_at=first_client,
                concurrent_in_gaps=recovered.concurrent.get(ref, ()),
                below_policy_rows=below.get(ref, ()),
                key_in_production_rows=_after(
                    key_rows.get(ref, {}).get(ctx.ai_system_id or "", ()),
                    attribution.system(ctx.ai_system_id).production_since if ctx.production else None,
                ),
            )
            for finding in findings.decide(ctx, facts):
                read_until = read_logs if finding.finding in findings.LOG_FINDINGS else read_sightings
                outcome = _raise(db, tenant_id, finding, ctx, inbox, read_until=read_until, now=now,
                                 name=names.get(ref))
                if outcome == "created":
                    counts["raised"] += 1
                elif outcome == "incremented":
                    counts["incremented"] += 1
                elif outcome == "reported":
                    counts["already_reported"] += 1
                else:
                    counts["refused"] += 1
    if counts["refused"] == 0:
        cursor.sightings_cursor = bind_time(db, now)
        cursor.logs_cursor = bind_time(db, now)
        if full_rescan:
            cursor.rescanned_at = bind_time(db, now)
        cursor.updated_at = bind_time(db, now)
    db.flush()
    return counts


def _after(rows: Sequence[findings.LogRow], since: Optional[datetime]) -> List[findings.LogRow]:
    """The rows after the system's entry into production."""
    if since is None:
        return []
    return [r for r in rows if _aware(r.timestamp) > _aware(since)]


def mark_expected(db: Session, item: Any, *, admin: str) -> int:
    """An administrator resolved a first-seen finding as `expected`: mark the
    networks (or client labels) it names expected, so a return after a long
    silence does not raise them again. Concurrent use is never marked: that
    resolution closes its item only. Returns the sightings marked."""
    from app.database.models.credential_sighting import (
        CredentialClientSighting as C,
        CredentialNetworkSighting as N,
    )

    evidence = item.evidence or {}
    finding = evidence.get("finding")
    ref = evidence.get("credential_ref")
    if item.category != findings.CATEGORY or not isinstance(ref, str):
        return 0
    if finding == findings.FIRST_SEEN_NETWORK:
        model, column, field, entries = N, N.source_network, "source_network", evidence.get("networks")
    elif finding == findings.FIRST_SEEN_CLIENT:
        model, column, field, entries = C, C.client_label, "client_label", evidence.get("client_labels")
    else:
        return 0
    names = [e[field] for e in entries or [] if isinstance(e, dict) and isinstance(e.get(field), str)]
    if not names:
        return 0
    now = datetime.now(timezone.utc)
    marked = (
        db.query(model)
        .filter(model.tenant_id == item.tenant_id, model.credential_ref == ref, column.in_(names))
        .update({model.expected_at: bind_time(db, now), model.expected_by: admin}, synchronize_session=False)
    )
    return int(marked or 0)


def expand_markers(db: Session) -> int:
    """Expand the markers of dead sightings writers, and prune old ones.
    Flushes; the caller commits."""
    from app.services.identity_detection.privacy import SIGHTING_RETENTION

    now = _db_now(db)
    expanded = rescan.expand_stale_markers(db, now=now)
    rescan.prune_markers(db, now=now, horizon=SIGHTING_RETENTION)
    return expanded


def run_once() -> Dict[str, int]:
    """One tick: every tenant, each in its own transaction."""
    from app.database import SessionLocal
    from app.database.models.tenant import Tenant

    totals = {"tenants": 0, "credentials": 0, "raised": 0, "incremented": 0, "already_reported": 0,
              "refused": 0, "gaps_rescanned": 0, "rows_rescanned": 0, "full_rescan": 0,
              "writers_lost": 0, "failed": 0}
    db = SessionLocal()
    try:
        # A sightings writer that died: its window becomes a gap per tenant,
        # rescanned below with the rest.
        totals["writers_lost"] = expand_markers(db)
        db.commit()
    except Exception:  # noqa: BLE001 — the tenants are still read below
        db.rollback()
        log.exception("identity detection: dead sightings writers could not be expanded")
    try:
        tenant_ids = [t for (t,) in standing.working(
            db.query(Tenant.id), Tenant.id, standing.START_WORK).order_by(Tenant.id)]
    finally:
        db.close()
    for tenant_id in tenant_ids:
        db = SessionLocal()
        try:
            counts = detect_tenant(db, tenant_id)
            db.commit()
            totals["tenants"] += 1
            for name, value in counts.items():
                totals[name] += value
        except Exception:  # noqa: BLE001 — one tenant must not stop the rest
            db.rollback()
            totals["failed"] += 1
            log.exception("identity detection failed for tenant %s", tenant_id)
        finally:
            db.close()
    return totals


__all__ = ["LEASE_NAME", "LOGS_OVERLAP", "OVERLAP", "bind_time", "sql_time", "detect_tenant", "mark_expected", "run_once", "title"]
