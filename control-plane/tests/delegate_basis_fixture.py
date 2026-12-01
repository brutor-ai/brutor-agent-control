# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Seeding for the delegate-basis tests: a caller AI System, a delegate whose
active contract declares one outcome with a basis (and one without), and
served segments of the caller's runs the delegate answered over A2A, each
with the basis conformance the gateway re-judged at finalize.
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

from datetime import datetime, timedelta, timezone
from itertools import count
from typing import Optional

from app.database.models.ai_system_contract import AISystemContract, hash_closure
from app.database.models.ai_system_run import AISystemRun
from app.database.models.ai_system_run_segment import AISystemRunSegment
from app.database.models.resource_group import GroupType, ResourceGroup
from tests.run_outcome_defaults import work_outcome

T1 = "t1"
_n = count(1)

#: The delegate's catalogue: `screening_completed` asks for a basis,
#: `noted` does not.
CATALOGUE = [
    {"id": "noted", "label": "Noted", "counts_toward_baseline": True},
    {"id": "screening_completed", "label": "Applicant screened", "counts_toward_baseline": True,
     "variants": [{"id": "clear", "label": "Clear"}, {"id": "hit", "label": "Hit"}],
     "basis": {"require": ["record", "as_of", "ruleset"], "max_validity_seconds": 900}},
]
#: A record id a test plants in a sealed basis: it must never reach a report,
#: an Inbox item or a response.
SEALED_ID = "rid1:kr-000000000001:" + "d9f22b621a734e223eaaccbd19c2a4530084e13991cfba78587f0a0eb38d260f"
CLEAR_ID = "APP-20261118-0001"


def now() -> datetime:
    return datetime.now(timezone.utc)


def system(h, gid: str, *, kind: str = "service", basis_health: bool = False) -> str:
    h.seed(lambda s: s.add(ResourceGroup(
        id=gid, tenant_id=T1, name=gid, display_name=gid.replace("-", " ").title(), description=gid,
        hierarchy_level=0, inherit_resources=True, is_active=True, is_system=False,
        group_type=GroupType.AI_SYSTEM, system_kind=kind, owner="team", intended_use="x",
        lifecycle_stage="active", delegate_basis_health=basis_health,
    )))
    return gid


def contract(h, sid: str, catalogue=None, *, version: int = 1, status: str = "active") -> str:
    closure = {"schema_version": 3, "ai_system": {"id": sid, "name": sid},
               "composition": {"llm_models": []}, "outcomes": catalogue or CATALOGUE, "v": version}
    cid = f"ctr-{sid}-v{version}"
    h.seed(lambda s: s.add(AISystemContract(
        id=cid, tenant_id=T1, ai_system_id=sid, version=version,
        contract_hash=hash_closure(closure), resolved_closure=closure, status=status,
        approved_by="approver",
    )))
    return cid


def basis(conformance: Optional[str], *, problem: Optional[str] = None, age: Optional[int] = 1) -> dict:
    """A sealed basis as the gateway stores it on a segment."""
    received = "2026-11-18T10:02:12.000000Z"
    doc = {"carrier": "header", "received_at": received}
    if conformance in ("ok", "capped") or (conformance == "invalid" and problem in (None, "as_of_in_future")):
        doc["raw_hmac"] = "rraw1:kr-000000000001:" + "0" * 64
    if conformance in ("ok", "capped"):
        doc["records"] = [{"kind": "application", "id_hmac": SEALED_ID, "version": "14"}]
        doc["ruleset"] = "fc-rules@2026.11.3"
        if age is not None:
            as_of = datetime(2026, 11, 18, 10, 2, 12, tzinfo=timezone.utc) - timedelta(seconds=age)
            doc["as_of"] = as_of.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if conformance == "missing":
        doc["missing"] = ["record", "as_of", "ruleset"]
    if conformance == "invalid":
        doc["problem"] = problem or "bad_timestamp"
    return doc


def served(h, caller: str, delegate: str, *, conformance: Optional[str] = "ok", n: int = 1,
           outcome_id: str = "screening_completed.clear", minutes_ago: float = 60.0,
           problem: Optional[str] = None, contract_id: Optional[str] = None, outcome: str = "answered",
           a2a: bool = True, at: Optional[datetime] = None, age: Optional[int] = 1,
           outcome_conformance: str = "declared") -> list:
    """`n` runs of `caller` that delegated once to `delegate`."""
    runs = []
    for _ in range(n):
        rid = f"run-{next(_n)}"
        when = at or (now() - timedelta(minutes=minutes_ago))

        def fn(s, rid=rid, when=when):
            s.add(AISystemRun(
                id=rid, tenant_id=T1, root_task_id=f"root-{rid}", ai_system_id=caller,
                started_at=when, ended_at=when, terminal_state="completed", **work_outcome("completed"),
                finalized_by="explicit", action_count=3, llm_call_count=1, chain_integrity="intact",
                delegate_basis_deviation_count=1 if conformance in ("missing", "invalid") else 0,
            ))
            s.flush()
            # A JSONB column given None stores JSON null: leave it out (SQL NULL).
            sealed = {} if conformance is None else {
                "outcome_basis": basis(conformance, problem=problem, age=age)}
            s.add(AISystemRunSegment(
                **sealed,
                id=f"seg-{next(_n)}", run_id=rid, tenant_id=T1, root_task_id=f"root-{rid}",
                root_system_id=caller, caller_system_id=caller, segment_system_id=delegate, min_depth=1,
                first_action_at=when, last_action_at=when + timedelta(seconds=5), action_count=2,
                llm_call_count=1, cost_usd=0.001, outcome=outcome,
                a2a_task_state="completed" if a2a else None,
                outcome_id=outcome_id, outcome_conformance=outcome_conformance,
                outcome_basis_conformance=conformance,
                contract_id=contract_id or f"ctr-{delegate}-v1",
            ))
        h.seed(fn)
        runs.append(rid)
    return runs
