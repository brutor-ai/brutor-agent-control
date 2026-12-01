# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The identity findings of one credential, decided from plain facts.

Five findings, all of Assurance Inbox category `identity`:

| Finding | Fires when | Credentials |
|---|---|---|
| `identity.below_policy` | an audit row judged `below_policy` (a policy in audit mode) | every credential on the ladder |
| `identity.key_in_production` | an audit row at level `key` of an API key attributed to an AI System in production, after the system's latest entry into production, whatever its outcome | API keys |
| `identity.first_seen_network` | a network sighting noticed since the last read (a new pair, or one back after 30 days of silence), not marked expected, of a credential that had another network first | API keys always; workload credentials when the system's `network_findings_include_workload` is true |
| `identity.concurrent_networks` | two or more networks used within the last ten minutes | as above |
| `identity.first_seen_client` | as `first_seen_network`, for client labels | as above |

A credential's first network and first client label are its baseline,
never a finding. Severities: `below_policy` warning; `key_in_production`
critical; first-seen findings info in development and warning in
production; concurrent use warning in development and critical in
production.

`decide` reads the facts and nothing else. For an API key no setting, no
policy member, no disposition and no subscription can turn a network
finding off: the key branch reads only the stage (for the severity) and
whether the key is guarded (a network-bound production key under a lowered
floor, for the evidence). Evidence holds network prefixes, classes and
client labels, never a full address, and exactly the members of its
finding.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

BELOW_POLICY = "identity.below_policy"
KEY_IN_PRODUCTION = "identity.key_in_production"
FIRST_SEEN_NETWORK = "identity.first_seen_network"
CONCURRENT_NETWORKS = "identity.concurrent_networks"
FIRST_SEEN_CLIENT = "identity.first_seen_client"
#: The findings, in the order the detector raises them.
IDENTITY_FINDINGS = (BELOW_POLICY, KEY_IN_PRODUCTION, FIRST_SEEN_NETWORK, CONCURRENT_NETWORKS, FIRST_SEEN_CLIENT)
#: The three that read the sightings.
NETWORK_FINDINGS = (FIRST_SEEN_NETWORK, CONCURRENT_NETWORKS, FIRST_SEEN_CLIENT)
#: The two that read the audit log.
LOG_FINDINGS = (BELOW_POLICY, KEY_IN_PRODUCTION)

#: The Assurance Inbox category of identity findings.
CATEGORY = "identity"
#: Two networks used within this window are concurrent.
CONCURRENT_WINDOW = timedelta(minutes=10)
#: Networks or client labels kept in one item's evidence, newest first.
EVIDENCE_LIMIT = 20
#: Example audit row ids kept in one item's evidence, newest first.
PROXY_LOG_IDS_LIMIT = 5
#: The longest fingerprint the Inbox stores.
FINGERPRINT_MAX = 512
#: A workload credential is raised for at most this many AI Systems.
AI_SYSTEMS_LIMIT = 5

#: The sighting key prefix of API keys (plain and bound).
KEY_PREFIX = "api_key:"
#: The sighting key prefixes of workload credentials.
WORKLOAD_PREFIXES = ("token:", "x509:")
CLASS_KEY = "key"
CLASS_WORKLOAD = "workload"

PRODUCTION = "production"
DEVELOPMENT = "development"
#: (development, production) severity of each finding.
SEVERITY = {
    BELOW_POLICY: ("warning", "warning"),
    KEY_IN_PRODUCTION: ("critical", "critical"),
    FIRST_SEEN_NETWORK: ("info", "warning"),
    CONCURRENT_NETWORKS: ("warning", "critical"),
    FIRST_SEEN_CLIENT: ("info", "warning"),
}


def credential_class(credential_ref: str) -> Optional[str]:
    """`key`, `workload`, or None for a reference outside the findings."""
    if credential_ref.startswith(KEY_PREFIX):
        return CLASS_KEY
    if credential_ref.startswith(WORKLOAD_PREFIXES):
        return CLASS_WORKLOAD
    return None


def is_key_credential(credential_ref: str) -> bool:
    return credential_class(credential_ref) == CLASS_KEY


def severity(finding: str, *, production: bool) -> str:
    return SEVERITY[finding][1 if production else 0]


def fingerprint(finding: str, ai_system_id: Optional[str], credential_ref: str) -> str:
    """`identity:<finding>:<ai_system_id or none>:<credential_ref>`; the
    reference becomes `sha256:<hex>` when the whole would exceed 512."""
    head = f"identity:{finding.removeprefix('identity.')}:{ai_system_id or 'none'}:"
    if len(head) + len(credential_ref) > FINGERPRINT_MAX:
        credential_ref = "sha256:" + hashlib.sha256(credential_ref.encode()).hexdigest()
    return head + credential_ref


def aware(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def iso(value: Optional[datetime]) -> Optional[str]:
    """RFC 3339 UTC with a trailing Z; fractional seconds only when there are."""
    if value is None:
        return None
    value = aware(value)
    text = value.strftime("%Y-%m-%dT%H:%M:%S")
    if value.microsecond:
        text += f".{value.microsecond:06d}"
    return text + "Z"


def parse(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        return aware(datetime.fromisoformat(value))
    except ValueError:
        return None


@dataclass(frozen=True)
class NetworkSighting:
    source_network: str
    network_class: str
    network_label: Optional[str]
    first_seen: datetime
    last_seen: datetime
    noticed_at: datetime
    expected: bool

    @property
    def name(self) -> str:
        return self.source_network

    def entry(self) -> Dict[str, Any]:
        return {
            "source_network": self.source_network,
            "network_class": self.network_class,
            "network_label": self.network_label,
            "first_seen": iso(self.first_seen),
            "last_seen": iso(self.last_seen),
            "expected": self.expected,
        }


@dataclass(frozen=True)
class ClientSighting:
    client_label: str
    first_seen: datetime
    last_seen: datetime
    noticed_at: datetime
    expected: bool

    @property
    def name(self) -> str:
        return self.client_label

    def entry(self) -> Dict[str, Any]:
        return {"client_label": self.client_label, "first_seen": iso(self.first_seen), "last_seen": iso(self.last_seen)}


@dataclass(frozen=True)
class LogRow:
    """An audit row that counts for a log finding: its id, its row time, and
    when it landed (`proxy_logs.created_at`, database time)."""

    id: str
    timestamp: datetime
    landed_at: datetime


@dataclass(frozen=True)
class Context:
    """Who the credential is and the AI System it is attributed to."""

    credential_ref: str
    credential_class: str
    api_key_id: Optional[str] = None
    agent_identity_id: Optional[str] = None
    #: An API key with allowed networks.
    bound: bool = False
    ai_system_id: Optional[str] = None
    stage: Optional[str] = None
    production: bool = False
    #: The system's production floor was lowered to network-bound keys (a
    #: gate exception or the tenant setting).
    lowered: bool = False
    #: The system's effective `network_findings_include_workload`.
    include_workload: bool = False
    #: Workload credentials of more AI Systems than are raised: the rest.
    more_ai_system_ids: Tuple[str, ...] = ()

    @property
    def guarded(self) -> bool:
        """A network-bound key of a production system under a lowered floor."""
        return self.credential_class == CLASS_KEY and self.bound and self.production and self.lowered

    def base_evidence(self, finding: str) -> Dict[str, Any]:
        evidence: Dict[str, Any] = {
            "finding": finding,
            "credential_ref": self.credential_ref,
            "credential_class": self.credential_class,
            "api_key_id": self.api_key_id,
            "agent_identity_id": self.agent_identity_id,
            "stage": self.stage,
            "lowered_floor": self.lowered,
            "guarded_key": self.guarded,
        }
        if self.more_ai_system_ids:
            evidence["more_ai_system_ids"] = list(self.more_ai_system_ids)
        return evidence


@dataclass(frozen=True)
class Facts:
    """What the detector read for one credential in one tick."""

    now: datetime
    #: Sightings noticed after this are new (the cursor less the overlap).
    noticed_since: datetime
    networks: Sequence[NetworkSighting] = ()
    clients: Sequence[ClientSighting] = ()
    #: The earliest first use over all of the credential's network (client)
    #: sightings, which may be more than the ones read.
    first_network_at: Optional[datetime] = None
    first_client_at: Optional[datetime] = None
    #: Networks the rescan of a lost window found used concurrently.
    concurrent_in_gaps: Sequence[NetworkSighting] = ()
    #: Audit rows (newest first, at most five) below the policy, and at level
    #: `key` after the system's entry into production.
    below_policy_rows: Sequence[LogRow] = ()
    key_in_production_rows: Sequence[LogRow] = ()


@dataclass
class Finding:
    finding: str
    #: The finding's own evidence members (lists newest first).
    members: Dict[str, Any] = field(default_factory=dict)
    #: The facts behind it, to tell a re-read from a new occurrence.
    sightings: Sequence[Any] = ()
    rows: Sequence[LogRow] = ()


def _newest_first(sightings: Iterable[Any]) -> List[Any]:
    return sorted(sightings, key=lambda s: (-aware(s.last_seen).timestamp(), s.name))


def _new(sightings: Sequence[Any], since: datetime, now: datetime, baseline: Optional[datetime]) -> List[Any]:
    """Noticed after `since` (and not after `now`), not expected, and first
    used after the credential's earliest first use (the baseline)."""
    if baseline is None:
        return []
    return _newest_first(
        s for s in sightings
        if since < aware(s.noticed_at) <= now and not s.expected and aware(s.first_seen) > aware(baseline)
    )


def _row_ids(rows: Sequence[LogRow]) -> List[str]:
    ordered = sorted(rows, key=lambda r: (-aware(r.timestamp).timestamp(), r.id))
    return [r.id for r in ordered][:PROXY_LOG_IDS_LIMIT]


def network_findings_apply(ctx: Context) -> bool:
    """API keys always: no setting is read for them. Workload credentials
    only when their AI System's `network_findings_include_workload` says so."""
    if ctx.credential_class == CLASS_KEY:
        return True
    return ctx.include_workload


def network_findings(facts: Facts) -> List[Finding]:
    """The three network findings the sightings hold. Reads the facts and
    nothing else: no setting, policy member, stage or disposition."""
    out: List[Finding] = []
    now = aware(facts.now)
    new_networks = _new(facts.networks, facts.noticed_since, now, facts.first_network_at)
    if new_networks:
        out.append(Finding(FIRST_SEEN_NETWORK, {"networks": [n.entry() for n in new_networks]},
                           sightings=new_networks))
    concurrent = _concurrent(facts, now)
    if concurrent:
        out.append(Finding(
            CONCURRENT_NETWORKS,
            {"networks": [n.entry() for n in concurrent],
             "window_minutes": int(CONCURRENT_WINDOW.total_seconds() // 60)},
            sightings=concurrent,
        ))
    new_clients = _new(facts.clients, facts.noticed_since, now, facts.first_client_at)
    if new_clients:
        out.append(Finding(FIRST_SEEN_CLIENT, {"client_labels": [c.entry() for c in new_clients]},
                           sightings=new_clients))
    return out


def decide(ctx: Context, facts: Facts) -> List[Finding]:
    """The findings the facts hold, in raising order."""
    out: List[Finding] = []
    if facts.below_policy_rows:
        rows = list(facts.below_policy_rows)
        out.append(Finding(BELOW_POLICY, {"proxy_log_ids": _row_ids(rows)}, rows=rows))
    if ctx.credential_class == CLASS_KEY and ctx.production and facts.key_in_production_rows:
        rows = list(facts.key_in_production_rows)
        out.append(Finding(KEY_IN_PRODUCTION, {"proxy_log_ids": _row_ids(rows)}, rows=rows))
    if network_findings_apply(ctx):
        out.extend(network_findings(facts))
    return out


def _concurrent(facts: Facts, now: datetime) -> List[NetworkSighting]:
    """Two or more networks used within the window ending now, and those the
    rescan of a lost window found used within the window of each other."""
    recent = [n for n in facts.networks if aware(n.last_seen) >= now - CONCURRENT_WINDOW]
    held: Dict[str, NetworkSighting] = {}
    for group in (recent, facts.concurrent_in_gaps):
        if len(group) < 2:
            continue
        for n in group:
            seen = held.get(n.source_network)
            if seen is None or aware(n.last_seen) > aware(seen.last_seen):
                held[n.source_network] = n
    return _newest_first(held.values()) if len(held) >= 2 else []


# ---------------------------------------------------------------------------
# An occurrence against the item already there
# ---------------------------------------------------------------------------

_LISTS = {"networks": ("source_network", EVIDENCE_LIMIT), "client_labels": ("client_label", EVIDENCE_LIMIT),
          "proxy_log_ids": (None, PROXY_LOG_IDS_LIMIT)}


def merge_lists(new: Dict[str, Any], old: Dict[str, Any]) -> Dict[str, Any]:
    """`new`'s lists followed by the stored entries naming something they do
    not, capped; the other members as `new` has them."""
    out = dict(new)
    for name, (key, cap) in _LISTS.items():
        if name not in new:
            continue
        stored = old.get(name)
        stored = stored if isinstance(stored, list) else []
        if key is None:
            merged = list(new[name]) + [x for x in stored if x not in new[name]]
        else:
            names = {e[key] for e in new[name]}
            merged = list(new[name]) + [e for e in stored if isinstance(e, dict) and e.get(key) not in names]
        out[name] = merged[:cap]
    return out


def already_reported(finding: Finding, previous_evidence: Optional[Dict[str, Any]], *, read_until: datetime) -> bool:
    """Whether the latest item of the finding's fingerprint (open or
    resolved; its evidence as `previous_evidence`) already holds every fact
    of `finding`. The detector reads overlapping windows (two minutes of
    sightings, fifteen of the audit log, the daily 48-hour re-scan), so one
    fact is read more than once and must count once. `read_until`: how far
    the previous tick read, in database time (the cursor before this tick).

    * A first-seen sighting was reported when the item names it and it was
      recorded (`noticed_at`) no later than the previous read: a sighting
      recorded since, or committed too late for that read, is new.
    * An audit row was reported when the item names it, or it landed
      (`created_at`) no later than the previous read: rows that land late,
      the reason the windows overlap, are new.
    * Concurrent use was reported when the item names every network with a
      last use no earlier than the one read now.
    """
    if not previous_evidence:
        return False
    read_until = aware(read_until)
    if finding.finding == CONCURRENT_NETWORKS:
        reported = {
            e.get("source_network"): parse(e.get("last_seen"))
            for e in previous_evidence.get("networks") or []
            if isinstance(e, dict)
        }
        return all(
            reported.get(n.source_network) is not None and aware(n.last_seen) <= reported[n.source_network]
            for n in finding.sightings
        )
    if finding.finding in LOG_FINDINGS:
        ids = set(previous_evidence.get("proxy_log_ids") or [])
        return all(r.id in ids or aware(r.landed_at) <= read_until for r in finding.rows)
    key = "source_network" if finding.finding == FIRST_SEEN_NETWORK else "client_label"
    stored = previous_evidence.get("networks" if finding.finding == FIRST_SEEN_NETWORK else "client_labels")
    names = {e.get(key) for e in stored or [] if isinstance(e, dict)}
    return all(s.name in names and aware(s.noticed_at) <= read_until for s in finding.sightings)


__all__ = [
    "BELOW_POLICY",
    "CATEGORY",
    "CLASS_KEY",
    "CLASS_WORKLOAD",
    "CONCURRENT_NETWORKS",
    "CONCURRENT_WINDOW",
    "ClientSighting",
    "Context",
    "EVIDENCE_LIMIT",
    "FIRST_SEEN_CLIENT",
    "FIRST_SEEN_NETWORK",
    "Facts",
    "Finding",
    "IDENTITY_FINDINGS",
    "KEY_IN_PRODUCTION",
    "KEY_PREFIX",
    "LOG_FINDINGS",
    "LogRow",
    "NETWORK_FINDINGS",
    "NetworkSighting",
    "already_reported",
    "credential_class",
    "decide",
    "fingerprint",
    "is_key_credential",
    "merge_lists",
    "network_findings",
    "network_findings_apply",
    "severity",
]
