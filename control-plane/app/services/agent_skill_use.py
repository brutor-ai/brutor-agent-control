# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Who used a skill version: which AI Systems and callers had this content.

Keyed by the **content hash**, so the answer is about what was used and
survives the deletion of the row it was in. Three kinds, never added up:

* `loads`: the skill's content was handed to an agent through the gateway. One
  per activation (`agent_skill_activations`), and one per proxy-log row of a
  load, a file read or a rendered template that no activation covers (a caller
  that names no principal gets none);
* `script_runs`: executions in the skill runner (`agent_skill_executions`),
  whatever became of them;
* `distributions`: answers that handed the version's files to a host that runs
  them itself (proxy-log rows of the subtype `skill_distribution`). What the
  host did is not seen;
* `exports`: downloads by an administrator, from the audit trail
  (`agent_skill_export`). Only counted in `summary`: they are no use by an AI
  System, a caller or a run, and the audit trail has the names.

Only calls that were answered count: a refused one used nothing.

**How far back** (`records`): activations and executions are kept as long as
the tenant is; proxy-log rows go after the tenant's `data_retention.log_days`.
An answer without use says "no record", never "never used".

Never arguments or output: no column that could hold one is read.

Both editions (Community). Every table is read with the tenant.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import bindparam, text
from sqlalchemy.orm import Session

from app.database.models.agent_identity import AgentIdentity
from app.database.models.api_key import APIKey
from app.database.models.end_user import EndUser
from app.database.models.resource_group import ResourceGroup
from app.database.models.tenant import Tenant

KINDS = ("load", "script_run", "distribution")
BY = ("system", "caller", "run")
#: The audit trail's action of an administrator's export (`agent_skills_export.py`).
EXPORT_ACTION = "agent_skill_export"
#: The window of "recent use" in the block list's preview.
RECENT_DAYS = 30

#: The proxy-log rows that say a skill's content was handed out; the index
#: `ix_proxy_logs_skill_content` holds these and no other.
LOG_SUBTYPES = ("skill_load", "skill_read", "skill_render", "skill_distribution")
_SUBTYPES = ", ".join(f"'{s}'" for s in LOG_SUBTYPES)

# A person's session is one caller whatever kind of session it was.
_PRINCIPAL = "regexp_replace({0}, '^session:[^:]+:', 'user:')"

#: Every use of the content hashes `:hashes`: kind, hash, when, the group, the
#: caller, the run.
_USES = f"""
uses AS MATERIALIZED (
    SELECT 'script_run' AS kind, e.skill_content_hash AS content_hash, e.started_at AS at, e.group_id,
           coalesce({_PRINCIPAL.format('e.principal_ref')}, 'user:' || e.user_id::text) AS caller,
           e.root_task_id AS run_id
      FROM agent_skill_executions e
     WHERE e.tenant_id = :tenant AND e.skill_content_hash IN :hashes AND e.started_at >= :since
    UNION ALL
    SELECT 'load', a.content_hash, a.issued_at, a.group_id, {_PRINCIPAL.format('a.principal_ref')}, a.root_task_id
      FROM agent_skill_activations a
     WHERE a.tenant_id = :tenant AND a.content_hash IN :hashes AND a.issued_at >= :since
    UNION ALL
    SELECT CASE p.proxy_subtype WHEN 'skill_distribution' THEN 'distribution' ELSE 'load' END,
           p.custom_metadata #>> '{{skill,content_hash}}', p."timestamp", p.resource_group_id,
           CASE WHEN p.actor_agent_id <> '' THEN 'agent:' || p.actor_agent_id
                WHEN p.api_key_id <> '' THEN 'api_key:' || p.api_key_id
                WHEN p.gateway_user_id <> '' THEN 'user:' || p.gateway_user_id END,
           p.root_task_id
      FROM proxy_logs p
     WHERE p.tenant_id = :tenant AND p.proxy_subtype IN ({_SUBTYPES})
       AND p.custom_metadata #>> '{{skill,content_hash}}' IN :hashes AND p."timestamp" >= :since AND p.success
       AND (p.proxy_subtype = 'skill_distribution' OR p.custom_metadata #>> '{{skill,activation_id}}' IS NULL)
)"""

#: A group under an AI System is that system's use.
_SYSTEMS = """
up AS (
    SELECT g.id AS group_id, g.id AS at_id, g.parent_group_id, g.group_type::text = 'AI_SYSTEM' AS found, 0 AS depth
      FROM resource_groups g
     WHERE g.tenant_id = :tenant AND g.id IN (SELECT DISTINCT group_id FROM uses)
    UNION ALL
    SELECT up.group_id, g.id, g.parent_group_id, g.group_type::text = 'AI_SYSTEM', up.depth + 1
      FROM up JOIN resource_groups g ON g.id = up.parent_group_id AND g.tenant_id = :tenant
     WHERE NOT up.found AND up.depth < 32
),
placed AS (
    SELECT u.kind, u.at, u.caller, u.run_id, coalesce(s.at_id, u.group_id) AS system_id
      FROM uses u LEFT JOIN (SELECT group_id, at_id FROM up WHERE found) s ON s.group_id = u.group_id
)"""

_COUNTS = ("count(*) FILTER (WHERE kind = 'load') AS loads, "
           "count(*) FILTER (WHERE kind = 'script_run') AS script_runs, "
           "count(*) FILTER (WHERE kind = 'distribution') AS distributions, "
           "min(at) AS first_at, max(at) AS last_at")

_KEY = {"system": "system_id", "caller": "caller", "run": "run_id"}
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _statement(sql: str):
    return text(sql).bindparams(bindparam("hashes", expanding=True))


def _iso(at: Optional[datetime]) -> Optional[str]:
    return at.isoformat() if at else None


def records(db: Session, tenant_id: str) -> Dict[str, Any]:
    """How far back the records go. `log_days` null: kept until the tenant or
    an administrator deletes them."""
    policy = db.query(Tenant.data_retention).filter(Tenant.id == tenant_id).scalar() or {}
    return {"log_days": policy.get("log_days")}


def summary(db: Session, tenant_id: str, content_hash: Optional[str]) -> Dict[str, Any]:
    """Counts, first and last use of each kind. A draft has no content hash,
    and so no use."""
    found = {}
    if content_hash:
        found = {r.kind: r for r in db.execute(_statement(
            f"WITH {_USES} SELECT kind, count(*) AS n, min(at) AS first_at, max(at) AS last_at, "
            "count(DISTINCT caller) AS callers FROM uses GROUP BY kind"),
            {"tenant": tenant_id, "hashes": [content_hash], "since": _EPOCH})}
    out = {
        name: {"count": found[kind].n, "callers": found[kind].callers, "first_at": _iso(found[kind].first_at),
               "last_at": _iso(found[kind].last_at)} if kind in found
        else {"count": 0, "callers": 0, "first_at": None, "last_at": None}
        for name, kind in (("loads", "load"), ("script_runs", "script_run"), ("distributions", "distribution"))
    }
    e = db.execute(text(
        "SELECT count(*) AS n, count(DISTINCT admin_id) AS callers, min(timestamp) AS first_at, max(timestamp) AS last_at "
        "FROM tenant_admin_audit_logs WHERE tenant_id = :tenant AND action = :action AND success "
        "AND details ->> 'content_hash' = :hash"),
        {"tenant": tenant_id, "action": EXPORT_ACTION, "hash": content_hash}).one() if content_hash else None
    out["exports"] = {"count": e.n if e else 0, "callers": e.callers if e else 0, "first_at": _iso(e.first_at) if e else None,
                      "last_at": _iso(e.last_at) if e else None}
    return out


def page(db: Session, tenant_id: str, content_hash: Optional[str], by: str, *, limit: int,
         offset: int) -> Tuple[List[Dict[str, Any]], int]:
    """One page of the uses grouped by AI System, caller or run, the latest
    first, and how many groups there are. A use that names none is one entry
    with a null id; by run, it is left out (there is nothing to open)."""
    if not content_hash:
        return [], 0
    key = _KEY[by]
    where = "WHERE run_id IS NOT NULL" if by == "run" else ""
    rows = db.execute(_statement(
        f"WITH RECURSIVE {_USES}, {_SYSTEMS} "
        f"SELECT {key} AS id, {_COUNTS}, max(system_id) AS system_id, count(DISTINCT system_id) AS systems, "
        f"max(caller) AS caller, count(DISTINCT caller) AS callers, count(*) OVER () AS total "
        f"FROM placed {where} GROUP BY {key} ORDER BY max(at) DESC, {key} LIMIT :limit OFFSET :offset"),
        {"tenant": tenant_id, "hashes": [content_hash], "since": _EPOCH, "limit": limit, "offset": offset}).all()
    if rows:
        total = rows[0].total
    else:  # past the last page
        total = 0 if not offset else page(db, tenant_id, content_hash, by, limit=1, offset=0)[1]
    names = _names(db, tenant_id, rows if by == "run" else (), by, [r.id for r in rows])
    out = []
    for r in rows:
        entry: Dict[str, Any] = {"loads": r.loads, "script_runs": r.script_runs, "distributions": r.distributions,
                                 "first_at": _iso(r.first_at), "last_at": _iso(r.last_at)}
        if by == "run":
            entry.update(run_id=r.id, system=names.system(r.system_id), caller=names.caller(r.caller),
                         callers=r.callers)
        elif by == "system":
            entry.update(system=names.system(r.id), callers=r.callers)
        else:
            entry.update(caller=names.caller(r.id), systems=r.systems)
        out.append(entry)
    return out, total


def recent(db: Session, tenant_id: str, hashes: Iterable[str], *, now: Optional[datetime] = None) -> Dict[str, Dict[str, Any]]:
    """`{content hash: loads, script runs and distributions in the last
    RECENT_DAYS days, and the last of them}`, for the preview of a block."""
    wanted = sorted({h for h in hashes if h})
    if not wanted:
        return {}
    since = (now or datetime.now(timezone.utc)) - timedelta(days=RECENT_DAYS)
    rows = db.execute(_statement(f"WITH {_USES} SELECT content_hash, {_COUNTS} FROM uses GROUP BY content_hash"),
                      {"tenant": tenant_id, "hashes": wanted, "since": since})
    return {r.content_hash: {"days": RECENT_DAYS, "loads": r.loads, "script_runs": r.script_runs,
                             "distributions": r.distributions, "last_at": _iso(r.last_at)} for r in rows}


class _Names:
    """The names of the groups and callers of one page, as they are now. One
    that is gone keeps its id."""

    def __init__(self, groups: Dict[str, Any], callers: Dict[str, str]) -> None:
        self._groups = groups
        self._callers = callers

    def system(self, group_id: Optional[str]) -> Optional[Dict[str, Any]]:
        if group_id is None:
            return None
        g = self._groups.get(group_id)
        return {"id": group_id, "name": g.name if g is not None else None,
                "is_ai_system": bool(g is not None and g.group_type is not None
                                     and getattr(g.group_type, "name", "") == "AI_SYSTEM")}

    def caller(self, ref: Optional[str]) -> Optional[Dict[str, Any]]:
        if ref is None:
            return None
        kind, _, ident = ref.partition(":")
        if kind not in ("agent", "api_key", "user"):
            return {"kind": "other", "id": ref, "name": None}
        return {"kind": kind, "id": ident, "name": self._callers.get(ref)}


def _names(db: Session, tenant_id: str, runs: Iterable[Any], by: str, ids: List[Optional[str]]) -> _Names:
    groups = {r.system_id for r in runs} | (set(ids) if by == "system" else set())
    callers = {r.caller for r in runs} | (set(ids) if by == "caller" else set())
    of: Dict[str, List[str]] = {}
    for ref in callers:
        if ref:
            kind, _, ident = ref.partition(":")
            of.setdefault(kind, []).append(ident)
    found_groups = {g.id: g for g in db.query(ResourceGroup.id, ResourceGroup.name, ResourceGroup.group_type).filter(
        ResourceGroup.tenant_id == tenant_id, ResourceGroup.id.in_([g for g in groups if g])).all()} if groups else {}
    named: Dict[str, str] = {}
    if of.get("agent"):
        named.update({f"agent:{i}": n for i, n in db.query(AgentIdentity.id, AgentIdentity.name).filter(
            AgentIdentity.tenant_id == tenant_id, AgentIdentity.id.in_(of["agent"]))})
    if of.get("api_key"):
        named.update({f"api_key:{i}": n for i, n in db.query(APIKey.id, APIKey.name).filter(
            APIKey.tenant_id == tenant_id, APIKey.id.in_(of["api_key"]))})
    numbers = [int(i) for i in of.get("user", []) if i.isascii() and i.isdigit() and len(i) < 10]
    if numbers:
        named.update({f"user:{i}": n for i, n in db.query(EndUser.id, EndUser.username).filter(
            EndUser.tenant_id == tenant_id, EndUser.id.in_(numbers))})
    return _Names(found_groups, named)
