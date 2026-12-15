# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Tool spend and the cost claims that rest on it

A run's cost is model spend plus **declared tool spend**: the prices an
operator declared for the tool calls, resource reads, prompt gets, skill
invocations and A2A tasks the gateway dispatched. A priceable call with no
declared price is **unpriced**: it ran, and nothing says what it cost.

## What an unpriced call does to a cost claim

A cost term (an envelope term in US dollars that the report grades: the
per-run ceiling, the 30-day spend, the average costs) is graded on measured
spend. Measured spend counts nothing for an unpriced call, so it is a floor,
not a figure:

* no unpriced call in the runs a term is graded over: the term is `met` (or
  `breached`) as measured, and the claim is `within`;
* unpriced calls, and no requirement covering their kind was in force when
  their runs ran: the term is `met_partial` ("Within envelope (partial: N
  unpriced)") and the claim `within_partial`;
* unpriced calls of a kind a requirement covered while it was in force (the
  requirement refuses such calls, so this is a defect, a table changed
  mid-run or a requirement added mid-period): the claim is `withheld` and
  the term `insufficient_evidence` with reason `unpriced_under_requirement`;
* measured spend breaches the term: `breached`, whatever the unpriced calls
  (an unpriced call can only add spend).

A run is held to the requirement of the contract it ran under (the run's
`contract_id`; a run without one, to the contract active when it started),
so runs that started before the contract declaring a requirement took effect
are graded partial, never withheld.

## The report section

`tool_spend` states, over the system's part of the runs in the period, the
model and tool spend, the priced and unpriced
calls per kind, the unpriced calls per item, both requirement flags, and the
claim about the per-run cost ceiling when the active contract declares one.

The system's part follows the run ledger's attribution (`run_segments.rs`):
its OWN share of the runs it roots (the run minus the segments of the systems
it delegated to: root-own + Σ segments = run, exactly) plus its segments of
other systems' runs (a delegate's spend inside another system's run is the
delegate's). A segment is by definition a share of a run the system did NOT
root, so reading segments alone answers $0 for a plain agent's own runs.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Optional, Tuple

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.constants.pricing import PRICE_KINDS

CLAIM_WITHIN = "within"
CLAIM_WITHIN_PARTIAL = "within_partial"
CLAIM_WITHHELD = "withheld"
CLAIM_BREACHED = "breached"
CLAIM_STATUSES = (CLAIM_WITHIN, CLAIM_WITHIN_PARTIAL, CLAIM_WITHHELD, CLAIM_BREACHED)

#: Unpriced items listed in the report, most calls first.
UNPRICED_ITEMS_LISTED = 20
#: Audit rows a withheld claim links to.
WITHHELD_ROWS_LINKED = 20


def is_cost_term(term: str) -> bool:
    """A cost term: a dollar term the report grades (not an enforced-only one)."""
    from app.services import ai_system_envelope as env

    spec = env.term_spec(term) or {}
    return (
        spec.get("signal") == "cost"
        and spec.get("unit") == "usd"
        and spec.get("graded", True)
        and env.split_term(term)[0] not in env.ENFORCED_ONLY_TERMS
    )


def grade_claim(
    term_status: str, unpriced_calls: int, unpriced_under_requirement: int,
) -> Tuple[Optional[str], str, Optional[str]]:
    """(claim status, term status, reason) of one cost term graded on
    measured spend (`term_status` met or breached) given the unpriced calls
    in the runs it is graded over and how many of them a requirement in force
    covered. A term that could not be graded keeps its status and makes no
    claim."""
    from app.services import ai_system_envelope as env

    if term_status == env.STATUS_BREACHED:
        return CLAIM_BREACHED, env.STATUS_BREACHED, None
    if term_status != env.STATUS_MET:
        return None, term_status, None
    if unpriced_under_requirement > 0:
        return CLAIM_WITHHELD, env.STATUS_INSUFFICIENT, env.REASON_UNPRICED_UNDER_REQUIREMENT
    if unpriced_calls > 0:
        return CLAIM_WITHIN_PARTIAL, env.STATUS_MET_PARTIAL, None
    return CLAIM_WITHIN, env.STATUS_MET, None


# ---------------------------------------------------------------------------
# The requirement each run was held to
# ---------------------------------------------------------------------------


class RequirementLookup:
    """The price kinds a requirement covered for a run: from the contract
    it ran under, else the contract active when it started."""

    def __init__(self, db: Session, tenant_id: str, ai_system_id: str) -> None:
        from app.database.models.ai_system_contract import AISystemContract
        from app.services.ai_system_envelope import required_price_kinds

        rows = (
            db.query(AISystemContract.id, AISystemContract.promoted_at, AISystemContract.resolved_closure)
            .filter(
                AISystemContract.tenant_id == tenant_id,
                AISystemContract.ai_system_id == ai_system_id,
            )
            .all()
        )
        self._by_id: Dict[str, FrozenSet[str]] = {}
        self._promoted: List[Tuple[datetime, FrozenSet[str]]] = []
        for cid, promoted_at, closure in rows:
            kinds = required_price_kinds((closure or {}).get("operating_envelope"))
            self._by_id[cid] = kinds
            if promoted_at is not None:
                self._promoted.append((_aware(promoted_at), kinds))
        self._promoted.sort(key=lambda p: p[0])

    def kinds(self, contract_id: Optional[str], started_at: Optional[datetime]) -> FrozenSet[str]:
        if contract_id and contract_id in self._by_id:
            return self._by_id[contract_id]
        if started_at is None:
            return frozenset()
        started = _aware(started_at)
        covered: FrozenSet[str] = frozenset()
        for promoted_at, kinds in self._promoted:
            if promoted_at <= started:
                covered = kinds
        return covered

    @property
    def any(self) -> bool:
        return any(self._by_id.values())


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def unpriced_over_runs(
    db: Session, conds: Iterable[Any], lookup: Callable[[], RequirementLookup],
) -> Dict[str, Any]:
    """The unpriced calls of the runs `conds` select: in total, per kind,
    and those a requirement in force covered (with their runs)."""
    from app.database.models.ai_system_run import AISystemRun

    rows = (
        db.query(
            AISystemRun.root_task_id, AISystemRun.contract_id, AISystemRun.started_at,
            AISystemRun.unpriced_tool_call_count, AISystemRun.unpriced_by_kind,
        )
        .filter(*conds, AISystemRun.unpriced_tool_call_count > 0)
        .all()
    )
    total = 0
    by_kind: Dict[str, int] = {}
    under = 0
    under_by_kind: Dict[str, int] = {}
    under_roots: List[str] = []
    requirement: Optional[RequirementLookup] = None
    for root, contract_id, started_at, count, kinds in rows:
        total += int(count or 0)
        kinds = kinds if isinstance(kinds, dict) else {}
        for kind, n in kinds.items():
            by_kind[kind] = by_kind.get(kind, 0) + int(n or 0)
        if requirement is None:
            requirement = lookup()
        covered = requirement.kinds(contract_id, started_at)
        covered_here = sum(int(n or 0) for kind, n in kinds.items() if kind in covered)
        if covered_here:
            under += covered_here
            under_roots.append(root)
            for kind, n in kinds.items():
                if kind in covered:
                    under_by_kind[kind] = under_by_kind.get(kind, 0) + int(n or 0)
    return {
        "unpriced_calls": total,
        "unpriced_by_kind": dict(sorted(by_kind.items())),
        "unpriced_under_requirement": under,
        "under_requirement_by_kind": dict(sorted(under_by_kind.items())),
        "under_requirement_roots": under_roots,
    }


def unpriced_row_ids(
    db: Session, tenant_id: str, root_task_ids: List[str], kinds: Iterable[str],
) -> List[str]:
    """The audit rows of the unpriced calls of `kinds` in these runs (at
    most `WITHHELD_ROWS_LINKED`, oldest first): what a withheld claim links to."""
    from app.database.models.proxy_log import ProxyLog

    kinds = list(kinds)
    if not root_task_ids or not kinds:
        return []
    return [
        rid for (rid,) in db.query(ProxyLog.id)
        .filter(
            ProxyLog.tenant_id == tenant_id,
            ProxyLog.root_task_id.in_(root_task_ids),
            ProxyLog.tool_unpriced.is_(True),
            ProxyLog.priced_kind.in_(kinds),
        )
        .order_by(ProxyLog.timestamp.asc(), ProxyLog.id.asc())
        .limit(WITHHELD_ROWS_LINKED)
        .all()
    ]


def requirement_terms(kinds: Iterable[str]) -> List[str]:
    """The requirement terms that cover any of `kinds`."""
    from app.services.ai_system_envelope import REQUIREMENT_KINDS

    kinds = set(kinds)
    return sorted(term for term, covered in REQUIREMENT_KINDS.items() if kinds & set(covered))


# ---------------------------------------------------------------------------
# The report section
# ---------------------------------------------------------------------------


def _usd(value: float) -> str:
    return f"${value:,.2f}"


def ceiling_statement(claim: Dict[str, Any]) -> str:
    """The sentence a ceiling claim is read by."""
    ceiling = _usd(claim["max_cost_per_run_usd"])
    status = claim["status"]
    runs, within = claim["runs"], claim["runs_within"]
    n = claim["rests_on_unpriced_calls"]
    if status == CLAIM_BREACHED:
        return (
            f"{runs - within} of {runs} runs spent more than the {ceiling} cost ceiling, "
            "including declared tool prices."
        )
    if status == CLAIM_WITHHELD:
        terms = " and ".join(claim.get("requirements") or ["a price requirement"])
        return f"Withheld: {n} calls ran without a declared price while {terms} was in force."
    if status == CLAIM_WITHIN_PARTIAL:
        return (
            f"{n} of the calls in these runs had no declared price: the {ceiling} ceiling "
            "is met by the measured spend only."
        )
    return f"{within} of {runs} runs stayed within the {ceiling} cost ceiling, including declared tool prices."


def tool_spend_section(
    db: Session,
    system: Any,
    *,
    since: datetime,
    period_hours: int,
    contract_envelope: Optional[Dict[str, Any]],
    envelope_eval: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """The report's `tool_spend` section (see the module docstring)."""
    from app.database.models.ai_system_run import AISystemRun
    from app.database.models.ai_system_run_segment import AISystemRunSegment
    from app.services import ai_system_envelope as env

    tenant_id = system.tenant_id
    model_cost = 0.0
    tool_cost = 0.0
    unpriced = 0
    unpriced_by_kind: Dict[str, int] = {}
    roots: Dict[str, Optional[str]] = {}

    def _add(sign: int, cost: Any, tcost: Any, n: Any, kinds: Any) -> None:
        nonlocal model_cost, tool_cost, unpriced
        tool = float(tcost or 0)
        tool_cost += sign * tool
        model_cost += sign * (float(cost or 0) - tool)
        unpriced += sign * int(n or 0)
        for kind, count in (kinds if isinstance(kinds, dict) else {}).items():
            unpriced_by_kind[kind] = unpriced_by_kind.get(kind, 0) + sign * int(count or 0)

    # Its own share of the runs it roots: each run, minus the segments of the
    # systems it delegated to inside that run.
    own_runs = (
        AISystemRun.tenant_id == tenant_id,
        AISystemRun.ai_system_id == system.id,
        AISystemRun.started_at >= since,
    )
    for root, cost, tcost, n, kinds in db.query(
        AISystemRun.root_task_id,
        AISystemRun.total_cost_usd,
        AISystemRun.tool_cost_usd,
        AISystemRun.unpriced_tool_call_count,
        AISystemRun.unpriced_by_kind,
    ).filter(*own_runs):
        _add(1, cost, tcost, n, kinds)
        roots[root] = system.id
    for cost, tcost, n, kinds in (
        db.query(
            AISystemRunSegment.cost_usd,
            AISystemRunSegment.tool_cost_usd,
            AISystemRunSegment.unpriced_tool_call_count,
            AISystemRunSegment.unpriced_by_kind,
        )
        .join(AISystemRun, AISystemRun.id == AISystemRunSegment.run_id)
        .filter(*own_runs, AISystemRunSegment.segment_system_id != system.id)
    ):
        _add(-1, cost, tcost, n, kinds)

    # Its segments of other systems' runs.
    for root, root_system, cost, tcost, n, kinds in db.query(
        AISystemRunSegment.root_task_id,
        AISystemRunSegment.root_system_id,
        AISystemRunSegment.cost_usd,
        AISystemRunSegment.tool_cost_usd,
        AISystemRunSegment.unpriced_tool_call_count,
        AISystemRunSegment.unpriced_by_kind,
    ).filter(
        AISystemRunSegment.tenant_id == tenant_id,
        AISystemRunSegment.segment_system_id == system.id,
        AISystemRunSegment.first_action_at >= since,
    ):
        _add(1, cost, tcost, n, kinds)
        roots.setdefault(root, root_system)

    priced_by_kind, unpriced_items = _rows_of_system(db, tenant_id, system.id, roots)

    declared = contract_envelope or {}
    section: Dict[str, Any] = {
        "period_hours": period_hours,
        "model_cost_usd": round(model_cost, 8),
        "tool_cost_usd": round(tool_cost, 8),
        "priced_tool_calls": sum(priced_by_kind.values()),
        "priced_by_kind": dict(sorted(priced_by_kind.items())),
        "unpriced_tool_calls": unpriced,
        "unpriced_by_kind": dict(sorted((k, v) for k, v in unpriced_by_kind.items() if v)),
        "unpriced_by_item": unpriced_items,
        "require_tool_prices": declared.get(env.TERM_REQUIRE_TOOL_PRICES) is True,
        "require_resource_prices": declared.get(env.TERM_REQUIRE_RESOURCE_PRICES) is True,
    }
    ceiling = declared.get(env.TERM_MAX_COST_PER_RUN)
    if ceiling is not None:
        section["ceiling_claim"] = _ceiling_claim(float(ceiling), envelope_eval)
    return section


def _ceiling_claim(ceiling: float, envelope_eval: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The claim about the per-run cost ceiling, read from the term as the
    envelope evaluation graded it (the same runs, the same verdict)."""
    from app.services import ai_system_envelope as env

    term = next(
        (t for t in (envelope_eval or {}).get("terms") or [] if t["term"] == env.TERM_MAX_COST_PER_RUN),
        None,
    ) or {}
    claim: Dict[str, Any] = {
        "max_cost_per_run_usd": ceiling,
        "runs": int(term.get("runs") or 0),
        "runs_within": int(term.get("runs_within") or 0),
        "rests_on_unpriced_calls": int(term.get("unpriced_calls") or 0),
        "status": term.get("claim_status") or CLAIM_WITHIN,
    }
    if claim["status"] == CLAIM_WITHHELD:
        claim["rests_on_unpriced_calls"] = int(term.get("unpriced_under_requirement") or 0)
        claim["requirements"] = term.get("requirements") or []
        claim["unpriced_row_ids"] = term.get("unpriced_row_ids") or []
    claim["statement"] = ceiling_statement(claim)
    return claim


def _rows_of_system(
    db: Session, tenant_id: str, system_id: str, roots: Dict[str, Optional[str]],
) -> Tuple[Dict[str, int], List[Dict[str, Any]]]:
    """The priced calls per kind and the unpriced calls per item that this
    system made in these runs. A row is the system's when its group's
    nearest AI System is this system, or when it is the run root's own row
    (its group under the root, under no AI System, or no group at all) and
    this system is the root: the run ledger's attribution rule."""
    from app.database.models.agent_card import AgentCard
    from app.database.models.agent_skill import AgentSkill
    from app.database.models.mcp_server import MCPServer
    from app.database.models.proxy_log import ProxyLog
    from app.services.ai_system_composition import nearest_ai_system_map

    if not roots:
        return {}, []
    system_of = nearest_ai_system_map(db, tenant_id)
    rows = (
        db.query(
            ProxyLog.root_task_id, ProxyLog.resource_group_id, ProxyLog.priced_kind,
            ProxyLog.tool_cost_usd, ProxyLog.tool_unpriced, ProxyLog.server_id,
            ProxyLog.skill_id, ProxyLog.mcp_capability_name,
        )
        .filter(
            ProxyLog.tenant_id == tenant_id,
            ProxyLog.root_task_id.in_(list(roots)),
            ProxyLog.priced_kind.isnot(None),
        )
        .all()
    )
    priced: Dict[str, int] = {}
    items: Dict[Tuple[str, Optional[str], Optional[str]], int] = {}
    for root, group, kind, cost, unpriced, server_id, skill_id, item in rows:
        nearest = system_of.get(group) if group else None
        root_system = roots.get(root)
        owner = nearest if nearest and nearest != root_system else root_system
        if owner != system_id:
            continue
        if cost is not None:
            priced[kind] = priced.get(kind, 0) + 1
        elif unpriced:
            target = skill_id if kind == "skill" else server_id
            key = (kind, target, item)
            items[key] = items.get(key, 0) + 1
    names: Dict[str, str] = {}
    ids = {t for (_, t, _) in items if t}
    if ids:
        for model in (MCPServer, AgentSkill, AgentCard):
            for rid, name in db.query(model.id, model.name).filter(
                model.tenant_id == tenant_id, model.id.in_(ids)
            ):
                names[rid] = name
    listed = sorted(items.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1] or "", kv[0][2] or ""))
    return priced, [
        {"kind": kind, "target_id": target, "target_name": names.get(target) if target else None,
         "item": item, "calls": calls}
        for (kind, target, item), calls in listed[:UNPRICED_ITEMS_LISTED]
        if kind in PRICE_KINDS
    ]
