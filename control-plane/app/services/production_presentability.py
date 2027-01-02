# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Production needs a credential level that can be presented

An AI System in production refuses every machine call below its floor:
`workload` in production, `workload_pop` when its chain is high risk,
`bound_key` when a gate exception or the tenant setting lowers a floor that
is not high risk. A floor nobody can present is a system that sits in
production unable to serve. So, independent of traffic:

1. **The installation** must offer at least one credential form at the
   floor (`app.services.credential_forms`: proof of possession is offered
   only once its forms are registered and their server side runs).
2. **Every agent identity of the system** (a member of the system or of a
   group below it, or the holder of a live API key of one) must be
   configured to present a form the installation offers at the floor of the
   group it acts in: an enabled workload issuer of the right kind, an
   issuer the policy allows, a network-bound key under a lowered floor. An
   agent that is revoked or expired cannot authenticate and is not counted;
   a suspended or disabled one can come back, and is.

`evaluate` answers both for a system at a stage. The lifecycle gate refuses
a move into `active` it does not satisfy (`required_level_not_presentable`).
`refuse_unpresentable_entries`, a flush guard on every session, refuses any
other write that puts an AI System into a production stage it cannot serve
in: a path that bypasses the lifecycle route is refused at the table.

A system already in production is never demoted. When what it needs stops
being presentable (the installation stops offering a form, an issuer is
disabled, an exception lapses), `sweep` raises a critical Assurance Inbox
item for it, `identity:level_not_presentable:<ai_system_id>`, and clears
the item once the level can be presented again or the system leaves
service.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence

from app.constants.identity import PRODUCTION_STAGES
from app.services import credential_forms as forms
from app.services.tenant import plan_pause, standing

log = logging.getLogger("brutor-production-presentability")

#: The unmet reason of the lifecycle gate, and the code of a refused write.
REASON_NOT_PRESENTABLE = "required_level_not_presentable"

#: Why an agent cannot present the level, in order of precedence.
AGENT_ISSUER_NOT_ALLOWED = "issuer_not_allowed"
AGENT_FORM_NOT_OFFERED = "form_not_offered"
AGENT_NO_CREDENTIAL = "no_credential"
AGENT_BELOW_LEVEL = "below_level"
AGENT_REASONS = (AGENT_ISSUER_NOT_ALLOWED, AGENT_FORM_NOT_OFFERED, AGENT_NO_CREDENTIAL, AGENT_BELOW_LEVEL)

#: How many agents a refusal or a finding lists (the total is always given).
AGENTS_LISTED = 20
#: How many agents the one-line detail names.
AGENTS_NAMED = 3

#: The stages in which a system serves calls: the findings watch these.
#: (`retired` is a production stage for the floor, but a retired system is
#: meant to serve nothing.)
SERVING_STAGES = ("active", "deprecated")

INBOX_CATEGORY_IDENTITY = "identity"
FINGERPRINT_PREFIX = "identity:level_not_presentable:"
LEASE_NAME = "production_presentability"
SYSTEM_ACTOR = "system:production-presentability"
DOCS_URL = "https://docs.brutor.ai/build-demo-system-agent/identity/production/#a-level-nobody-can-present"


def fingerprint(ai_system_id: str) -> str:
    return f"{FINGERPRINT_PREFIX}{ai_system_id}"


# ---------------------------------------------------------------------------
# The verdict
# ---------------------------------------------------------------------------


@dataclass
class Presentability:
    ai_system_id: str
    stage: str
    required: str
    lowered_by: List[str]
    offered: List[forms.CredentialForm]
    agents_total: int
    agents_unable: List[Dict[str, Any]] = field(default_factory=list)
    #: Every agent of the system, in order, with the forms it can present at
    #: the floor of the group it was judged in (`form_verdicts`).
    agent_forms: List[Dict[str, Any]] = field(default_factory=list)
    #: Each registered form with why the installation does not offer it
    #: (None: offered).
    offer_reasons: Dict[str, Optional[str]] = field(default_factory=dict)

    @property
    def forms_at_level(self) -> List[forms.CredentialForm]:
        return forms.forms_meeting(self.offered, self.required)

    @property
    def installation_offers_level(self) -> bool:
        return bool(self.forms_at_level)

    @property
    def presentable(self) -> bool:
        return self.installation_offers_level and not self.agents_unable

    def to_dict(self) -> Dict[str, Any]:
        return {
            "required": self.required,
            "stage": self.stage,
            "lowered_by": list(self.lowered_by),
            "installation_offers_level": self.installation_offers_level,
            "offered_forms": [forms.form_view(f) for f in self.offered],
            "forms_at_level": [f.id for f in self.forms_at_level],
            "agents_total": self.agents_total,
            "agents_unable": self.agents_unable[:AGENTS_LISTED],
            "agents_unable_total": len(self.agents_unable),
            "docs_url": DOCS_URL,
        }

    def detail(self) -> str:
        """One sentence an operator can act on: the level, what the
        installation offers, the agents that cannot present it."""
        lowered = f" (lowered by {' and '.join(n.replace('_', ' ') for n in self.lowered_by)})" if self.lowered_by else ""
        parts = []
        offered = ", ".join(f"{f.id} ({f.level})" for f in self.offered) or "nothing"
        if not self.installation_offers_level:
            parts.append(f"this installation offers no credential form at {self.required}; it offers {offered}")
        if self.agents_unable:
            named = "; ".join(_agent_phrase(a) for a in self.agents_unable[:AGENTS_NAMED])
            more = len(self.agents_unable) - AGENTS_NAMED
            parts.append(
                f"{len(self.agents_unable)} of the system's {self.agents_total} agent(s) cannot present it: {named}"
                + (f"; and {more} more" if more > 0 else "")
            )
        elif self.installation_offers_level:
            return ""
        return f"In {self.stage} this system requires {self.required}{lowered}, and it cannot be presented: " + "; ".join(parts)


def _agent_phrase(agent: Mapping[str, Any]) -> str:
    name = agent["name"]
    reason = agent["reason"]
    if reason == AGENT_ISSUER_NOT_ALLOWED:
        why = f"its identity provider {agent['idp_server_id']} is not an allowed issuer"
    elif reason == AGENT_FORM_NOT_OFFERED:
        why = f"configured for {', '.join(agent['forms_not_offered'])}, which this installation does not offer"
    elif reason == AGENT_NO_CREDENTIAL:
        why = "no workload issuer and no API key it can use"
    else:
        why = f"reaches {agent['reaches']} at most ({', '.join(agent['forms'])})"
    if agent.get("required") and agent.get("required_differs"):
        why += f"; its group requires {agent['required']}"
    return f"{name} ({why})"


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def _subtree_ids(db: Any, tenant_id: str, ai_system_id: str) -> List[str]:
    from sqlalchemy import text

    from app.services import identity_policy as ip

    rows = db.execute(
        text(ip.SUBTREE_CTE + "SELECT id FROM subtree"), {"tenant_id": tenant_id, "ai_system_id": ai_system_id}
    ).fetchall()
    return [r[0] for r in rows]


def _live(value_revoked: Any, expires_at: Any, now: datetime) -> bool:
    expires_at = forms._aware(expires_at)
    return not value_revoked and (expires_at is None or expires_at > now)


def _agents_of(db: Any, tenant_id: str, group_ids: Sequence[str], now: datetime) -> Dict[str, Dict[str, Any]]:
    """The agent identities that act in `group_ids` (by membership, or by a
    live API key of one of the groups), each with the groups it acts in and
    its credentials. Revoked and expired agents are left out."""
    from app.database.models.agent_identity import AgentIdentity, ResourceGroupAgentMember
    from app.database.models.api_key import APIKey
    from app.database.models.idp_server import IdPServer

    acting: Dict[str, set] = {}
    for agent_id, group_id in (
        db.query(ResourceGroupAgentMember.agent_id, ResourceGroupAgentMember.group_id)
        .filter(ResourceGroupAgentMember.tenant_id == tenant_id, ResourceGroupAgentMember.group_id.in_(list(group_ids)))
        .all()
    ):
        acting.setdefault(agent_id, set()).add(group_id)
    for agent_id, group_id, revoked, expires_at in (
        db.query(APIKey.agent_id, APIKey.group_id, APIKey.revoked, APIKey.expires_at)
        .filter(APIKey.tenant_id == tenant_id, APIKey.agent_id.isnot(None), APIKey.group_id.in_(list(group_ids)))
        .all()
    ):
        if _live(revoked, expires_at, now):
            acting.setdefault(agent_id, set()).add(group_id)
    if not acting:
        return {}

    agents = [
        a
        for a in db.query(AgentIdentity)
        .filter(AgentIdentity.tenant_id == tenant_id, AgentIdentity.id.in_(list(acting)))
        .order_by(AgentIdentity.name, AgentIdentity.id)
        .all()
        if _live(a.revoked_at is not None, a.expires_at, now)
    ]
    idp_ids = {a.idp_server_id for a in agents if a.idp_server_id}
    idps = (
        {i.id: i for i in db.query(IdPServer).filter(IdPServer.tenant_id == tenant_id, IdPServer.id.in_(list(idp_ids))).all()}
        if idp_ids
        else {}
    )
    sources = trust_bundle_source_counts(db, tenant_id, idp_ids)
    keys: Dict[str, List[Any]] = {}
    for key in (
        db.query(APIKey)
        .filter(
            APIKey.tenant_id == tenant_id,
            APIKey.agent_id.in_([a.id for a in agents]),
            APIKey.is_platform_service.isnot(True),
        )
        .all()
        if agents
        else []
    ):
        if _live(key.revoked, key.expires_at, now):
            keys.setdefault(key.agent_id, []).append(key)

    return {
        a.id: {
            "credentials": forms.AgentCredentials(
                agent=a,
                idp=idps.get(a.idp_server_id),
                keys=tuple(keys.get(a.id, ())),
                trust_bundle_sources=sources.get(a.idp_server_id, 0),
            ),
            "groups": sorted(acting[a.id]),
        }
        for a in agents
    }


def trust_bundle_source_counts(db: Any, tenant_id: str, idp_ids: Any) -> Dict[str, int]:
    """How many trust bundle sources each of `idp_ids` has (one grouped
    query; an identity provider with none is left out)."""
    from sqlalchemy import func

    from app.database.models.idp_trust_bundle_source import IdPTrustBundleSource

    ids = [i for i in idp_ids if i]
    if not ids:
        return {}
    return {
        idp_id: int(n)
        for idp_id, n in db.query(IdPTrustBundleSource.idp_server_id, func.count(IdPTrustBundleSource.id))
        .filter(IdPTrustBundleSource.tenant_id == tenant_id, IdPTrustBundleSource.idp_server_id.in_(ids))
        .group_by(IdPTrustBundleSource.idp_server_id)
        .all()
    }


def _floor_of(resolution: Mapping[str, Any], now: datetime) -> forms.Floor:
    from app.services import identity_policy as ip

    return forms.Floor(
        effective=resolution["effective"],
        lowered=ip.is_lowered(resolution),
        min_prefix=resolution.get("min_prefix") or dict(ip.DEFAULT_MIN_PREFIX),
        now=now,
    )


def form_verdicts(
    credentials: forms.AgentCredentials, floor: forms.Floor, offered: Sequence[forms.CredentialForm]
) -> List[Dict[str, Any]]:
    """Every registered form judged for the agent under `floor`: whether it
    can present it and, when not, every reason (the registry's codes). The
    lifecycle gate's unable agents and the credential forms route answer
    with these."""
    offered_ids = {f.id for f in offered}
    return [
        forms.form_verdict(credentials, floor, form, offered=form.id in offered_ids).to_dict()
        for form in forms.registered()
    ]


def _judge_agent(
    credentials: forms.AgentCredentials,
    floor: forms.Floor,
    offered: Sequence[forms.CredentialForm],
    not_offered: Sequence[forms.CredentialForm],
) -> Optional[Dict[str, Any]]:
    """None when the agent can present the floor's level through a form
    the installation offers; else why not, with every form's verdict."""
    required = floor.effective["min_assurance"]
    able, refused = forms.presentable_forms(credentials, floor, offered)
    if forms.forms_meeting(able, required):
        return None
    would, _ = forms.presentable_forms(credentials, floor, forms.forms_meeting(not_offered, required))
    if forms.forms_meeting(refused, required):
        reason = AGENT_ISSUER_NOT_ALLOWED
    elif would:
        reason = AGENT_FORM_NOT_OFFERED
    elif not able:
        reason = AGENT_NO_CREDENTIAL
    else:
        reason = AGENT_BELOW_LEVEL
    reaches = max((f.level for f in able), key=forms.level_rank) if able else None
    agent = credentials.agent
    return {
        "agent_id": agent.id,
        "name": agent.name,
        "idp_server_id": agent.idp_server_id,
        "reason": reason,
        "required": required,
        "reaches": reaches,
        "forms": [f.id for f in able],
        "forms_not_offered": [f.id for f in would],
        "form_verdicts": form_verdicts(credentials, floor, offered),
    }


def evaluate(
    db: Any,
    system: Any,
    to_stage: str,
    *,
    resolution: Optional[Mapping[str, Any]] = None,
    now: Optional[datetime] = None,
) -> Presentability:
    """Whether `system`'s floor at `to_stage` can be presented: by the
    installation, and by every agent identity of the system at the floor of
    the group it acts in. `resolution`: the system's own resolution at
    `to_stage`, when the caller already has it."""
    from app.database.models.resource_group import ResourceGroup
    from app.services import identity_policy as ip

    now = now or datetime.now(timezone.utc)
    tenant_id = system.tenant_id
    if resolution is None:
        resolution = ip.resolve_group(db, system, to_stage=to_stage)
    required = resolution["effective"]["min_assurance"]
    installation = forms.Installation(db=db, tenant_id=tenant_id)
    offers = forms.offers(installation)
    offered = [f for f, reason in offers if reason is None]
    not_offered = [f for f, reason in offers if reason is not None]

    group_ids = _subtree_ids(db, tenant_id, system.id)
    agents = _agents_of(db, tenant_id, group_ids, now)

    floors: Dict[str, forms.Floor] = {system.id: _floor_of(resolution, now)}
    stage_of = {system.id: to_stage}
    wanted = {g for a in agents.values() for g in a["groups"]} - set(floors)
    if wanted:
        for group in db.query(ResourceGroup).filter(ResourceGroup.tenant_id == tenant_id, ResourceGroup.id.in_(list(wanted))):
            floors[group.id] = _floor_of(
                ip.resolve_chain(db, tenant_id, ip.group_chain(group), stage_of=stage_of), now
            )

    unable: List[Dict[str, Any]] = []
    agent_forms: List[Dict[str, Any]] = []
    for agent in agents.values():
        credentials = agent["credentials"]
        judged_in: Optional[str] = None
        verdicts: Optional[List[Dict[str, Any]]] = None
        for group_id in agent["groups"]:
            floor = floors.get(group_id)
            if floor is None:
                continue
            if judged_in is None:
                judged_in = group_id
                verdicts = form_verdicts(credentials, floor, offered)
            verdict = _judge_agent(credentials, floor, offered, not_offered)
            if verdict is not None:
                verdict["group_id"] = group_id
                verdict["required_differs"] = verdict["required"] != required
                unable.append(verdict)
                judged_in, verdicts = group_id, verdict["form_verdicts"]
                break
        a = credentials.agent
        agent_forms.append({
            "agent_id": a.id,
            "name": a.name,
            "idp_server_id": a.idp_server_id,
            "credential_binding": getattr(a, "credential_binding", None) or "any",
            "group_id": judged_in,
            "forms": verdicts if verdicts is not None else [],
        })

    return Presentability(
        ai_system_id=system.id,
        stage=to_stage,
        required=required,
        lowered_by=ip.lowered_by(resolution),
        offered=offered,
        agents_total=len(agents),
        agents_unable=unable,
        agent_forms=agent_forms,
        offer_reasons={f.id: reason for f, reason in offers},
    )


# ---------------------------------------------------------------------------
# The flush guard: no write puts a system into production it cannot serve in
# ---------------------------------------------------------------------------


class ProductionEntryRefused(ValueError):
    """A write would put an AI System into a production stage whose
    credential level cannot be presented."""

    code = REASON_NOT_PRESENTABLE

    def __init__(self, presentability: Presentability):
        super().__init__(
            f"AI System {presentability.ai_system_id} cannot enter {presentability.stage}: "
            f"{presentability.detail()}"
        )
        self.presentability = presentability

    def detail(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "message": str(self),
            "presentability": self.presentability.to_dict(),
        }


def enters_service(old_stage: Optional[str], new_stage: Optional[str]) -> bool:
    """Whether a stage change puts a system into production where it must
    serve: into any production stage from outside production, or into
    `active` from anywhere. Moves within production away from `active`
    (deprecating, retiring, back from retired) are always allowed: they
    take a system out of service, and a gate that traps a system is a gate
    people route around."""
    if new_stage not in PRODUCTION_STAGES:
        return False
    if old_stage not in PRODUCTION_STAGES:
        return True
    return new_stage == "active" and old_stage != "active"


def _is_ai_system_type(group_type: Any) -> bool:
    from app.database.models.resource_group import GroupType

    return group_type == GroupType.AI_SYSTEM or str(getattr(group_type, "value", group_type) or "").lower() == "ai_system"


def _previous_stage(session: Any, obj: Any) -> Optional[str]:
    """The stage the database holds for `obj` before this flush (within
    the transaction: an earlier flush counts), or None when it was not an
    AI System then."""
    from app.database.models.resource_group import ResourceGroup

    row = (
        session.query(ResourceGroup.lifecycle_stage, ResourceGroup.group_type)
        .filter(ResourceGroup.id == obj.id)
        .first()
    )
    if row is None or not _is_ai_system_type(row[1]):
        return None
    return row[0]


def entering_systems(session: Any) -> List[Any]:
    """The persistent AI Systems this flush moves into service."""
    from sqlalchemy import inspect as sa_inspect

    from app.database.models.resource_group import ResourceGroup
    from app.services import identity_policy as ip

    out = []
    for obj in list(session.dirty):
        if not isinstance(obj, ResourceGroup) or not ip.is_ai_system(obj):
            continue
        state = sa_inspect(obj)
        if not (state.attrs.lifecycle_stage.history.has_changes() or state.attrs.group_type.history.has_changes()):
            continue
        if enters_service(_previous_stage(session, obj), obj.lifecycle_stage):
            out.append(obj)
    return out


def refuse_unpresentable_entries(session: Any) -> None:
    """The flush guard. Raises `ProductionEntryRefused` for the first AI
    System the flush moves into service whose level cannot be presented."""
    with session.no_autoflush:
        for system in entering_systems(session):
            verdict = evaluate(session, system, system.lifecycle_stage)
            if not verdict.presentable:
                raise ProductionEntryRefused(verdict)


# ---------------------------------------------------------------------------
# Systems already in production: findings, never demotion
# ---------------------------------------------------------------------------


def _evidence(verdict: Presentability) -> Dict[str, Any]:
    return {
        **verdict.to_dict(),
        "ai_system_id": verdict.ai_system_id,
        "actions": [
            {"label": "Open Governance → Identity", "console": f"groups:{verdict.ai_system_id}:governance:identity"},
            {"label": "Move the agents to a level this installation offers", "href": DOCS_URL},
        ],
    }


def check_system(db: Any, system: Any, *, inbox: Any = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Raise or clear the finding of one system in service:
    `{"presentable": bool, "cleared": n}` (an open finding is cleared when
    it can serve; raised or refreshed when it cannot). Flushes; the caller
    commits."""
    from app.services.assurance_inbox import AssuranceInboxService

    inbox = inbox or AssuranceInboxService()
    verdict = evaluate(db, system, system.lifecycle_stage, now=now)
    if verdict.presentable:
        cleared = _clear(db, system.tenant_id, system.id, inbox, "the required credential level can be presented again")
        return {"presentable": True, "cleared": cleared}
    inbox.raise_item(
        db,
        tenant_id=system.tenant_id,
        ai_system_id=system.id,
        category=INBOX_CATEGORY_IDENTITY,
        severity="critical",
        fingerprint=fingerprint(system.id),
        title=(
            f"This AI System is {system.lifecycle_stage} but requires {verdict.required}, which cannot be "
            "presented: every call below it is refused"
        )[:500],
        evidence=_evidence(verdict),
    )
    return {"presentable": False, "cleared": 0}


def _clear(db: Any, tenant_id: str, ai_system_id: str, inbox: Any, why: str) -> int:
    from app.database.models.assurance_inbox import (
        DISPOSITION_FIXED,
        INBOX_STATE_RESOLVED,
        AssuranceInboxItem,
    )

    items = (
        db.query(AssuranceInboxItem)
        .filter(
            AssuranceInboxItem.tenant_id == tenant_id,
            AssuranceInboxItem.fingerprint == fingerprint(ai_system_id),
            AssuranceInboxItem.state != INBOX_STATE_RESOLVED,
        )
        .all()
    )
    for item in items:
        inbox.resolve(
            db, item, admin=SYSTEM_ACTOR, disposition=DISPOSITION_FIXED, note=f"Cleared automatically: {why}."
        )
    if items:
        db.flush()
    return len(items)


def sweep(db: Any, *, now: Optional[datetime] = None) -> Dict[str, int]:
    """Every AI System in service, every tenant: raise the finding of each
    that cannot be presented its level, clear the findings of those that
    can, and of those no longer in service. One system that fails to
    evaluate keeps its finding as it is."""
    from app.database.models.assurance_inbox import INBOX_STATE_RESOLVED, AssuranceInboxItem
    from app.database.models.resource_group import GroupType, ResourceGroup
    from app.services.assurance_inbox import AssuranceInboxService

    inbox = AssuranceInboxService()
    totals = {"raised": 0, "cleared": 0, "failed": 0}
    serving = (
        plan_pause.running(
            standing.working(db.query(ResourceGroup), ResourceGroup.tenant_id, standing.START_WORK), ResourceGroup.id)
        .filter(ResourceGroup.group_type == GroupType.AI_SYSTEM, ResourceGroup.lifecycle_stage.in_(SERVING_STAGES))
        .order_by(ResourceGroup.tenant_id, ResourceGroup.id)
        .all()
    )
    in_service = set()
    for system in serving:
        in_service.add((system.tenant_id, system.id))
        try:
            with db.begin_nested():
                result = check_system(db, system, inbox=inbox, now=now)
            totals["raised"] += int(not result["presentable"])
            totals["cleared"] += result["cleared"]
        except Exception:  # noqa: BLE001 — one system does not stop the rest
            totals["failed"] += 1
            log.exception("production presentability: %s could not be evaluated", system.id)

    open_items = (
        # A paused system is in service still: its finding stays as it is.
        plan_pause.running(standing.working(
            db.query(AssuranceInboxItem.tenant_id, AssuranceInboxItem.ai_system_id), AssuranceInboxItem.tenant_id,
            standing.START_WORK), AssuranceInboxItem.ai_system_id)
        .filter(
            AssuranceInboxItem.fingerprint.like(f"{FINGERPRINT_PREFIX}%"),
            AssuranceInboxItem.state != INBOX_STATE_RESOLVED,
        )
        .all()
    )
    for tenant_id, ai_system_id in open_items:
        if ai_system_id and (tenant_id, ai_system_id) not in in_service:
            totals["cleared"] += _clear(db, tenant_id, ai_system_id, inbox, "the system is no longer in service")
    return totals


def run_once() -> Dict[str, int]:
    """One sweep in its own session (the scheduler's tick, which also runs
    at start, so a configuration change is seen on the first tick)."""
    from app.database import SessionLocal

    db = SessionLocal()
    try:
        totals = sweep(db)
        db.commit()
        return totals
    except Exception:
        db.rollback()
        log.exception("production presentability: sweep failed")
        return {"raised": 0, "cleared": 0, "failed": 0}
    finally:
        db.close()


__all__ = [
    "AGENT_REASONS",
    "form_verdicts",
    "trust_bundle_source_counts",
    "FINGERPRINT_PREFIX",
    "LEASE_NAME",
    "Presentability",
    "ProductionEntryRefused",
    "REASON_NOT_PRESENTABLE",
    "SERVING_STAGES",
    "check_system",
    "enters_service",
    "entering_systems",
    "evaluate",
    "fingerprint",
    "refuse_unpresentable_entries",
    "run_once",
    "sweep",
]
