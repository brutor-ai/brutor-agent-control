# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# What a write does to the credential floor of AI Systems in production

The identity policy's floor of a group is resolved from its chain (its
ancestors, root first, and itself): an AI System of the chain in a
production stage holds it at `workload`, and a high-risk group of the chain
(by the shared rule, `app/constants/risk_tier.py`) at `workload_pop`. A write
that changes an input of that resolution for a system already in production
(a group's EU AI Act tier, a profile's classification the high-risk rule
reads, the group a group sits under) raises the floor **at once**: the
gateway refuses the calls below it from the next cache invalidation. The
write is applied, never refused; it says what it did.

`snapshot` resolves the effective floor of every group a write can change
(the groups it names and every group below them), each with the AI System
its traffic is attributed to (the nearest AI System of its chain). Taken
before and after the write (in the write's transaction, after its flush),
`changes` compares them: for each AI System in a production stage whose
groups' floor rose, `identity_floor_change`:

    {"ai_system_id", "min_assurance_before", "min_assurance_after",
     "credentials_refused_from_now": [{"credential_ref", "kind", "assurance",
                                       "calls", "last_seen"}],   # at most 20
     "total"}

The credentials are the lifecycle gate's query (`ai_system_lifecycle_gate`,
the identity floor) over the groups whose floor rose, at the floor they rose
to, over the gate's 7 days: the live credentials that reached them below it.

`raise_findings` raises the Assurance Inbox item of each change that names a
credential (`identity:floor_raised:<ai_system_id>`, a warning). A preview
(`?dry_run=true`) computes the same changes and raises nothing: its caller
rolls the transaction back.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional

from sqlalchemy import bindparam, text
from sqlalchemy.orm import Session

from app.constants.identity import PRODUCTION_STAGES

#: The Assurance Inbox item of a raised floor.
FINGERPRINT_PREFIX = "identity:floor_raised:"
INBOX_CATEGORY_IDENTITY = "identity"
DOCS_URL = "https://docs.brutor.ai/build-demo-system-agent/identity/production/#binding-agents-to-proof-of-possession"


def fingerprint(ai_system_id: str) -> str:
    return f"{FINGERPRINT_PREFIX}{ai_system_id}"


@dataclass(frozen=True)
class GroupFloor:
    """The effective floor of one acting group."""

    group_id: str
    min_assurance: str
    allow_user_keys: bool
    #: The AI System the group's traffic is attributed to, and its stage.
    ai_system_id: Optional[str]
    ai_system_stage: Optional[str]


def _subtree(children: Mapping[Optional[str], List[str]], roots: Iterable[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    todo = list(roots)
    while todo:
        gid = todo.pop()
        if gid in seen:
            continue
        seen.add(gid)
        out.append(gid)
        todo.extend(children.get(gid, ()))
    return out


def snapshot(db: Session, tenant_id: str, group_ids: Iterable[str]) -> Dict[str, GroupFloor]:
    """The effective floor of each of `group_ids` and of every group below
    them, as the session holds the tenant's groups now (flushed changes
    included), each with the AI System its traffic is attributed to."""
    from app.database.models.resource_group import ResourceGroup
    from app.services import identity_policy as ip
    from app.services.compliance.profile import frameworks_of

    db.flush()
    groups = {g.id: g for g in db.query(ResourceGroup).filter(ResourceGroup.tenant_id == tenant_id).all()}
    children: Dict[Optional[str], List[str]] = {}
    for g in groups.values():
        children.setdefault(g.parent_group_id, []).append(g.id)
    candidates = [gid for gid in _subtree(children, [i for i in group_ids if i in groups])]

    def chain(gid: str) -> List[Any]:
        out: List[Any] = []
        seen = set()
        current: Optional[str] = gid
        while current is not None and current in groups and current not in seen:
            seen.add(current)
            out.insert(0, groups[current])
            current = groups[current].parent_group_id
        return out

    chains = {gid: chain(gid) for gid in candidates}
    involved = sorted({g.id for c in chains.values() for g in c})
    frameworks = frameworks_of(db, tenant_id, involved)
    exceptions = ip.active_exceptions(db, tenant_id, involved)
    setting = ip.setting_is_on(ip.network_bound_setting_of(db, tenant_id))
    tenant_default = ip.tenant_default_of(db, tenant_id)

    out: Dict[str, GroupFloor] = {}
    for gid, groups_of in chains.items():
        resolution = ip.resolve(
            tenant_default=tenant_default,
            chain=ip.chain_nodes(groups_of, frameworks=frameworks, exceptions=exceptions),
            network_bound_keys_in_production=setting,
        )
        effective = resolution["effective"]
        system = next((g for g in reversed(groups_of) if ip.is_ai_system(g)), None)
        out[gid] = GroupFloor(
            group_id=gid,
            min_assurance=effective["min_assurance"],
            allow_user_keys=bool(effective["allow_user_keys"]),
            ai_system_id=system.id if system is not None else None,
            ai_system_stage=system.lifecycle_stage if system is not None else None,
        )
    return out


def _refused_from_now(
    db: Session, tenant_id: str, group_ids: List[str], required: str, allow_user_keys: bool
) -> List[Dict[str, Any]]:
    """The lifecycle gate's query over `group_ids` at `required`: the live
    credentials that reached them below it in the look-back window, newest
    first, each row with the total."""
    from app.services import ai_system_lifecycle_gate as gate
    from app.services import identity_policy as ip
    from app.services.governed_calls import is_call_sql

    window, params = ip.since_clause(db, "pl.timestamp", gate.IDENTITY_LOOKBACK_DAYS)
    now, now_params = ip.now_clause(db)
    groups_cte = "WITH subtree AS (SELECT id FROM resource_groups WHERE tenant_id = :tenant_id AND id IN :group_ids)\n"
    statement = text(
        groups_cte + gate._IDENTITY_FLOOR_SQL.format(window=window, now=now, calls=is_call_sql("pl"))
    ).bindparams(
        bindparam("below", expanding=True), bindparam("group_ids", expanding=True)
    )
    rows = db.execute(
        statement,
        {
            "tenant_id": tenant_id,
            "group_ids": group_ids,
            "below": ip.levels_below(required),
            "allow_user_keys": allow_user_keys,
            "limit": gate.OFFENDING_CREDENTIALS_LIMIT,
            **params,
            **now_params,
        },
    ).fetchall()
    return [
        {
            "credential_ref": r[0],
            "kind": r[1],
            "assurance": r[2],
            "calls": int(r[3]),
            "last_seen": gate._iso(r[4]),
            "_total": int(r[5]),
        }
        for r in rows
    ]


def changes(
    db: Session, tenant_id: str, before: Mapping[str, GroupFloor], after: Mapping[str, GroupFloor]
) -> List[Dict[str, Any]]:
    """The `identity_floor_change` of every AI System in a production stage
    whose groups' floor rose between `before` and `after`, the system whose
    traffic the write's own group is first."""
    from app.services import ai_system_lifecycle_gate as gate
    from app.services import identity_policy as ip

    raised: Dict[str, List[GroupFloor]] = {}
    lowest_before: Dict[str, str] = {}
    for gid, now in after.items():
        if now.ai_system_id is None or now.ai_system_stage not in PRODUCTION_STAGES:
            continue
        then = before.get(gid)
        then_level = then.min_assurance if then is not None else "key"
        if ip.level_rank(now.min_assurance) <= ip.level_rank(then_level):
            continue
        raised.setdefault(now.ai_system_id, []).append(now)
        current = lowest_before.get(now.ai_system_id)
        if current is None or ip.level_rank(then_level) < ip.level_rank(current):
            lowest_before[now.ai_system_id] = then_level

    out: List[Dict[str, Any]] = []
    for system_id, floors in raised.items():
        buckets: Dict[tuple, List[str]] = {}
        for f in floors:
            buckets.setdefault((f.min_assurance, f.allow_user_keys), []).append(f.group_id)
        rows: List[Dict[str, Any]] = []
        total = 0
        for (required, allow_user_keys), group_ids in buckets.items():
            found = _refused_from_now(db, tenant_id, sorted(group_ids), required, allow_user_keys)
            total += found[0]["_total"] if found else 0
            rows.extend(found)
        rows.sort(key=lambda r: (r["last_seen"] or "", r["credential_ref"] or ""), reverse=True)
        out.append(
            {
                "ai_system_id": system_id,
                "min_assurance_before": lowest_before[system_id],
                "min_assurance_after": max((f.min_assurance for f in floors), key=ip.level_rank),
                "credentials_refused_from_now": [
                    {k: v for k, v in r.items() if k != "_total"} for r in rows[: gate.OFFENDING_CREDENTIALS_LIMIT]
                ],
                "total": total,
            }
        )
    first_ids = [after[g].ai_system_id for g in after if after[g].ai_system_id]
    order = {sid: i for i, sid in reversed(list(enumerate(first_ids)))}
    out.sort(key=lambda c: (order.get(c["ai_system_id"], len(order)), c["ai_system_id"]))
    return out


def raise_findings(db: Session, tenant_id: str, floor_changes: List[Dict[str, Any]], *, cause: str) -> None:
    """The Assurance Inbox item of each change that names a credential the
    gateway refuses from now on (`identity:floor_raised:<ai_system_id>`).
    `cause` says which write raised it."""
    from app.services.assurance_inbox import AssuranceInboxService

    inbox = AssuranceInboxService()
    for change in floor_changes:
        if not change["total"]:
            continue
        system_id = change["ai_system_id"]
        inbox.raise_item(
            db,
            tenant_id=tenant_id,
            ai_system_id=system_id,
            category=INBOX_CATEGORY_IDENTITY,
            severity="warning",
            fingerprint=fingerprint(system_id),
            title=(
                f"The credential floor of this AI System rose to {change['min_assurance_after']} ({cause}): "
                f"{change['total']} credential(s) that reached it in the last 7 days are refused from now on"
            )[:500],
            evidence={
                **change,
                "cause": cause,
                "actions": [
                    {"label": "Bind the agents to proof of possession", "href": DOCS_URL},
                    {
                        "label": "Re-evaluate the lifecycle gate (active → active)",
                        "console": f"groups:{system_id}:governance:lifecycle",
                    },
                ],
            },
        )


__all__ = ["FINGERPRINT_PREFIX", "GroupFloor", "changes", "fingerprint", "raise_findings", "snapshot"]
