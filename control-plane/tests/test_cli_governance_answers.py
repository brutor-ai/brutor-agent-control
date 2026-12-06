# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The control plane's own answers to `brutor systems`, `contracts`, `drift`
and `runs`, recorded for the CLI's tests so its mock server cannot drift from
this one.

Each exchange is driven here through the real routes with the query and the
body the CLI sends, and recorded in
`cli/crates/brutor-cli/tests/fixtures/governance_answers.json`: method,
path, query, request body, status and answer. The CLI's tests
(`tests/governance.rs`) serve these answers to the CLI and require it to send
these requests. Values that differ per run are made stable before they are
recorded: every UUID and ULID becomes `uuid-<n>` in order of first appearance, every
moment `2026-11-26T10:00:00Z`, a contract's hash and every other digest a
fixed one; the rest is
the server's.

Covered: the fleet, one AI System, the lifecycle and its gate (the options,
a check allowed and refused, a move made and refused), gate exceptions,
compliance documentation, contracts (mint, list, a version, its diff, its
document, approve refused to the minter and made by another person, promote,
reject, promoting a rejected one, and an approval made with a CLI session
that owes a step-up code: asked for, a wrong code, the right one), drift (the feed, one system's,
one finding, ack, resolve with each kind, false positive, a second close),
and runs (list, one run, its events in pages, trajectory, run-policy
verdicts, consequences).

A run's trajectory and its consequences are read with Postgres-only SQL:
those two exchanges are recorded with BRUTOR_PG_TESTS=1 only, and kept as
recorded without it (until then the CLI's tests build those two answers from
the API document's types).

To re-record on purpose, review the diff and commit it with the change:
    BRUTOR_UPDATE_CLI_ANSWERS=1 BRUTOR_PG_TESTS=1 pytest tests/test_cli_governance_answers.py
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from app.api.v1.endpoints.admin.ai_system_contracts import create_ai_system_contracts_router
from app.api.v1.endpoints.admin.ai_system_drift import create_ai_system_drift_router
from app.api.v1.endpoints.admin.ai_system_gate_exceptions import create_ai_system_gate_exceptions_router
from app.api.v1.endpoints.admin.ai_system_response import create_ai_system_response_router
from app.api.v1.endpoints.admin.ai_system_runs import create_ai_system_runs_router
from app.api.v1.endpoints.admin.ai_systems import create_ai_systems_router
from app.api.v1.endpoints.admin.compliance_documentation import create_compliance_documentation_router
from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.core.logging_system import BrutorLogger
from app.database.models.ai_system_drift import DRIFT_ACTIVE, DRIFT_BEHAVIOURAL, AISystemDriftEvent
from app.database.models.ai_system_run import AISystemRun
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.run_event_fact import RunEventFact
from app.services.usage_limit_enforcer import UsageLimitEnforcer
from tests.admin_endpoint_harness import throwaway_installed_pg_database
from tests.cli_session_harness import Clock, build as build_cli_harness, cli_headers_2fa, code, enable_totp

UPDATE_ENV = "BRUTOR_UPDATE_CLI_ANSWERS"
USE_PG = os.environ.get("BRUTOR_PG_TESTS") == "1"
RECORDING = (
    Path(__file__).resolve().parents[2] / "cli" / "crates" / "brutor-cli" / "tests" / "fixtures"
    / "governance_answers.json"
)
TENANT = "t1"
SYS = "sys-gov"
BARE = "sys-gov-bare"
ROOT = "root-gov"


def _now() -> datetime:
    """The clock, read when a test seeds or records (never at import)."""
    return datetime.now(timezone.utc).replace(microsecond=0)

MOMENT = "2026-11-26T10:00:00Z"
STABLE_HASH = "sha256:9f2c4e1ab7d03c55e8a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4c0ffee"

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b[0-9A-HJKMNP-TV-Z]{26}\b|(?<=-)[0-9A-HJKMNP-TV-Z]{26}|(?<=-)[0-9a-hjkmnp-tv-z]{26}\b")
_MOMENT = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?")
_HASH = re.compile(r"sha256:[0-9a-f]{64}")
_HEX64 = re.compile(r"\b[0-9a-f]{64}\b")
#: Members whose value differs per run whatever its form.
_VOLATILE_NUMBERS = {"duration_ms", "age_seconds", "computed_age_seconds"}


class Stable:
    """Per-run values made stable: UUIDs, moments, contract hashes."""

    def __init__(self) -> None:
        self.ids: Dict[str, str] = {}
        self.hashes: Dict[str, str] = {}
        self.digests: Dict[str, str] = {}

    def text(self, s: str) -> str:
        def uuid(m: re.Match) -> str:
            return self.ids.setdefault(m.group(0), f"uuid-{len(self.ids) + 1}")

        def digest(m: re.Match) -> str:
            # One contract hash is the fixed digest, others its variants.
            n = len(self.hashes)
            return self.hashes.setdefault(m.group(0), STABLE_HASH if n == 0 else STABLE_HASH[:-2] + f"{n:02d}")

        def record(m: re.Match) -> str:
            # A record's or document's digest: a fixed one per value.
            if m.group(0) in self.digests.values() or m.group(0) in {h.split(":", 1)[1] for h in self.hashes.values()}:
                return m.group(0)
            return self.digests.setdefault(m.group(0), f"{len(self.digests) + 1:064x}")

        s = _UUID.sub(uuid, s)
        s = _HASH.sub(digest, s)
        s = _HEX64.sub(record, s)
        for real, stable in list(self.hashes.items()):
            short_real = real.split(":", 1)[1][:12]
            s = s.replace(short_real, stable.split(":", 1)[1][:12])
        return _MOMENT.sub(MOMENT, s)

    def value(self, v: Any, key: str = "") -> Any:
        if isinstance(v, dict):
            return {k: self.value(x, k) for k, x in v.items()}
        if isinstance(v, list):
            return [self.value(x, key) for x in v]
        if isinstance(v, str):
            return self.text(v)
        if key in _VOLATILE_NUMBERS and isinstance(v, (int, float)) and not isinstance(v, bool):
            return 0
        return v


class Recorder:
    def __init__(self, h) -> None:
        self.h = h
        self.stable = Stable()
        self.exchanges: List[dict] = []

    def call(self, name: str, method: str, path: str, *, query: Optional[dict] = None, body: Any = None,
             headers: Optional[dict] = None, expect: int = 200):
        r = self.h.client.request(
            method, path, params=query, json=body, headers=headers or self.h.headers(TENANT)
        )
        assert r.status_code == expect, f"{name}: {r.status_code} {r.text}"
        answer = r.json() if r.content else None
        self.exchanges.append({
            "name": name,
            "method": method,
            "path": self.stable.text(path),
            "query": {k: _query_text(v) for k, v in (query or {}).items()},
            "request": self.stable.value(body) if body is not None else None,
            "status": r.status_code,
            "response": self.stable.value(answer),
        })
        return answer


def _query_text(v: Any) -> str:
    return str(v).lower() if isinstance(v, bool) else str(v)


@pytest.fixture(scope="module")
def database_url():
    yield from throwaway_installed_pg_database("brutor_cli_governance_answers")


@pytest.fixture()
def h(database_url, monkeypatch):
    now = _now()
    log = BrutorLogger("cli-governance-answers")
    # The sign-in routes of a CLI session too (the step-up of a decision).
    harness = build_cli_harness(
        monkeypatch,
        [
            create_ai_systems_router(log),
            create_resource_groups_router(UsageLimitEnforcer(logger=log), log),
            create_ai_system_response_router(log),
            create_ai_system_contracts_router(log),
            create_ai_system_gate_exceptions_router(log),
            create_compliance_documentation_router(log),
            create_ai_system_drift_router(log),
            create_ai_system_runs_router(log),
        ],
        database_url=database_url,
    )

    def seed(s):
        # The fleet lists by name: one name a prefix of the other sorts the same in every
        # collation (SQLite's bytes, Postgres's locale), so the recording is one answer.
        for sid, name, stage, owner in (
            (SYS, "Support assistant", "approved", "ops@example"),
            (BARE, "Support assistant undocumented", "proposed", None),
        ):
            s.add(ResourceGroup(
                id=sid, tenant_id=TENANT, name=name, description="governed", hierarchy_level=0,
                inherit_resources=True, is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM,
                system_kind="agent", owner=owner, intended_use="Answer support questions" if owner else None,
                lifecycle_stage=stage, eu_ai_act_risk_tier="limited",
            ))
        s.flush()
        for i, (status, kind) in enumerate((
            (DRIFT_ACTIVE, None), (DRIFT_ACTIVE, None), (DRIFT_ACTIVE, None), (DRIFT_ACTIVE, None),
        )):
            s.add(AISystemDriftEvent(
                id=f"drift-{i + 1}", tenant_id=TENANT, ai_system_id=SYS, drift_class=DRIFT_BEHAVIOURAL,
                metric_key="step_count", detected_at=now - timedelta(hours=2 + i),
                change_point_at=now - timedelta(hours=3 + i), baseline_value=5.0, observed_value=14.0,
                effect_size=8.4, direction="up", severity="high", attributed_cause="model_change",
                cause_confidence=0.85, status=status, resolution_kind=kind,
            ))

    harness.seed(seed)
    yield harness
    harness.close()


def _seed_run(h) -> None:
    now = _now()
    def rows(s):
        s.add(AISystemRun(
            id="run-gov", tenant_id=TENANT, root_task_id=ROOT, ai_system_id=SYS,
            started_at=now - timedelta(minutes=5), ended_at=now, duration_ms=300_000,
            terminal_state="completed", finalized_by="explicit", actor_type="agent_identity",
            actor_id="agent-1", agent_impl_name="support-agent", agent_impl_version="1.0.0",
            client_label="python-httpx", action_count=3, step_count=1, turn_count=1, llm_call_count=1,
            tool_call_count=2, total_tokens=4200, total_cost_usd=0.021,
        ))
        for seq in (1, 2, 3):
            s.add(RunEventFact(
                tenant_id=TENANT, root_task_id=ROOT, seq=seq, proxy_log_id=f"{ROOT}-l{seq}", decided_at=now,
                durability="async", ai_system_id=SYS, action="mcp:crm/lookup", decision="allowed",
                phase="response", provenance="gateway_observed", occurred_at=now, facts_state="extracted",
                facts={"found": True}, inputs=None,
            ))
        s.add(ProxyLog(id=f"{ROOT}-l1", tenant_id=TENANT, proxy_type="mcp", end_user_session_id="",
                       http_method="POST", endpoint="/mcp", success=True, http_status_code=200, duration_ms=12,
                       resource_group_id=SYS))
    h.seed(rows)


def _record(h, monkeypatch) -> Recorder:
    now = _now()
    from tests.compliance_evidence_fakes import install

    install(monkeypatch)
    rec = Recorder(h)
    second = h.second_person_headers(TENANT)
    sys_path = f"/v1/admin/ai-systems/{SYS}"

    # -- systems -----------------------------------------------------------
    rec.call("systems_list", "GET", "/v1/admin/ai-systems",
             query={"include_health": True, "include_inactive": False, "undocumented_only": False,
                    "limit": 500, "offset": 0})
    rec.call("system_show", "GET", f"/v1/admin/resource-groups/{SYS}")
    rec.call("system_show_default_group", "GET", f"/v1/admin/resource-groups/group-default-{TENANT}")
    rec.call("system_health", "GET", f"{sys_path}/health", query={"refresh": False})
    rec.call("lifecycle_options", "GET", f"/v1/admin/ai-systems/{BARE}/lifecycle")
    rec.call("lifecycle_check_refused", "POST", f"/v1/admin/ai-systems/{BARE}/lifecycle",
             query={"dry_run": True}, body={"to_stage": "approved", "no_successor": False})
    rec.call("lifecycle_move_refused", "POST", f"/v1/admin/ai-systems/{BARE}/lifecycle",
             query={"dry_run": False}, body={"to_stage": "approved", "no_successor": False}, expect=409)
    rec.call("lifecycle_check_allowed", "POST", f"{sys_path}/lifecycle",
             query={"dry_run": True}, body={"to_stage": "proposed", "approved_by": "Risk Owner",
                                            "no_successor": False})
    rec.call("lifecycle_moved", "POST", f"{sys_path}/lifecycle",
             query={"dry_run": False}, body={"to_stage": "proposed", "approved_by": "Risk Owner",
                                             "no_successor": False})

    # -- gate exceptions -----------------------------------------------------
    grant = rec.call("gate_exception_grant", "POST", f"{sys_path}/gate-exceptions", body={
        "requirement": "workload_identity_enforced", "granted_level": "bound_key",
        "justification": "Workload identity rollout finishes in Q1",
        "expires_at": (now + timedelta(days=30)).isoformat(),
    }, expect=201)
    rec.call("gate_exceptions_list", "GET", f"{sys_path}/gate-exceptions", query={"limit": 500, "offset": 0})
    r = h.client.delete(f"{sys_path}/gate-exceptions/{grant['id']}", headers=h.headers(TENANT))
    assert r.status_code == 204, r.text
    rec.exchanges.append({"name": "gate_exception_revoke", "method": "DELETE",
                          "path": rec.stable.text(f"{sys_path}/gate-exceptions/{grant['id']}"),
                          "query": {}, "request": None, "status": 204, "response": None})

    # -- contracts -------------------------------------------------------------
    minted = rec.call("contract_mint", "POST", f"{sys_path}/contracts", query={"force": False})
    cid, version = minted["contract"]["id"], minted["contract"]["version"]
    rec.call("contracts_list", "GET", f"{sys_path}/contracts", query={"limit": 500, "offset": 0})
    rec.call("contract_version", "GET", f"{sys_path}/contracts/{version}")
    rec.call("contract_diff", "GET", f"{sys_path}/contracts/{version}/diff")
    rec.call("contract_approve_self", "POST", f"/v1/admin/contracts/{cid}/approve",
             body={"note": "reviewed"}, expect=403)
    rec.call("contract_approve", "POST", f"/v1/admin/contracts/{cid}/approve",
             body={"note": "reviewed"}, headers=second)
    rec.call("contract_export", "GET", f"{sys_path}/contracts/{version}/export")
    rec.call("contract_promote", "POST", f"/v1/admin/contracts/{cid}/promote", headers=second)
    rec.call("contract_current", "GET", f"{sys_path}/contracts/current")
    again = rec.call("contract_mint_forced", "POST", f"{sys_path}/contracts", query={"force": True})
    rec.call("contract_reject", "POST", f"/v1/admin/contracts/{again['contract']['id']}/reject",
             body={"reason": "Widens the tool set"})
    rec.call("contract_promote_rejected", "POST", f"/v1/admin/contracts/{again['contract']['id']}/promote",
             headers=second, expect=409)

    # -- a decision made with a CLI session by a person with a second factor --
    third = rec.call("contract_mint_for_step_up", "POST", f"{sys_path}/contracts", query={"force": True})
    tid = third["contract"]["id"]
    secret = enable_totp(h, username="second_t1", tenant=TENANT)
    clock = Clock(monkeypatch)
    cli = cli_headers_2fa(h, secret, clock, username="second_t1", tenant=TENANT)
    rec.call("contract_approve_step_up_required", "POST", f"/v1/admin/contracts/{tid}/approve",
             body={"note": "reviewed"}, headers=cli, expect=428)
    wrong = f"{int(code(secret, clock)) ^ 1:06d}"
    rec.call("contract_approve_step_up_failed", "POST", f"/v1/admin/contracts/{tid}/approve",
             body={"note": "reviewed"}, headers={**cli, "X-Brutor-Step-Up": f"totp={wrong}"}, expect=401)
    clock.next_step()
    rec.call("contract_approve_with_step_up", "POST", f"/v1/admin/contracts/{tid}/approve",
             body={"note": "reviewed"}, headers={**cli, "X-Brutor-Step-Up": f"totp={code(secret, clock)}"})

    # -- documentation (after the contract: it names the version in force) ----
    rec.call("documentation", "GET", f"{sys_path}/documentation",
             query={"format": "json", "framework": "eu-ai-act"})

    # -- drift -----------------------------------------------------------------
    rec.call("drift_feed", "GET", "/v1/admin/drift", query={"limit": 500, "offset": 0, "period_hours": 720})
    rec.call("drift_system", "GET", f"{sys_path}/drift",
             query={"limit": 500, "offset": 0, "period_hours": 720, "status": "active"})
    rec.call("drift_show", "GET", "/v1/admin/drift/drift-1")
    rec.call("drift_show_unknown", "GET", "/v1/admin/drift/drift-none", expect=404)
    rec.call("drift_ack", "POST", "/v1/admin/drift/drift-1/ack", body={"note": "looking"})
    rec.call("drift_resolve_accepted", "POST", "/v1/admin/drift/drift-1/resolve",
             body={"kind": "accepted_change", "note": "The new model is the new normal"})
    rec.call("drift_resolve_cause_fixed", "POST", "/v1/admin/drift/drift-2/resolve",
             body={"kind": "cause_fixed", "note": "Provider outage", "cause_category": "provider_outage",
                   "tenant_wide": False})
    rec.call("drift_false_positive", "POST", "/v1/admin/drift/drift-3/false-positive",
             body={"kind": "false_positive", "note": "Seasonal traffic"})
    rec.call("drift_resolve_closed", "POST", "/v1/admin/drift/drift-1/resolve",
             body={"kind": "accepted_change", "note": "again"}, expect=409)
    return rec


def _record_runs(h, rec: Recorder) -> None:
    _seed_run(h)
    sys_path = f"/v1/admin/ai-systems/{SYS}"
    rec.call("runs_list", "GET", f"{sys_path}/runs", query={"limit": 500, "offset": 0, "period_hours": 168})
    rec.call("run_show", "GET", f"/v1/admin/runs/{ROOT}")
    rec.call("run_events_first", "GET", f"/v1/admin/runs/{ROOT}/events", query={"after_seq": 0, "limit": 2})
    rec.call("run_events_rest", "GET", f"/v1/admin/runs/{ROOT}/events", query={"after_seq": 2, "limit": 2})
    rec.call("run_policy_decisions", "GET", f"/v1/admin/runs/{ROOT}/policy-decisions",
             query={"limit": 1000, "offset": 0})
    if USE_PG:
        # Both paged: the CLI asks for the route's largest page (500) from offset 0.
        rec.call("run_trajectory", "GET", f"/v1/admin/runs/{ROOT}/trajectory",
                 query={"limit": 500, "offset": 0})
        rec.call("run_consequences", "GET", f"/v1/admin/runs/{ROOT}/consequences",
                 query={"limit": 500, "offset": 0})


#: Read with Postgres-only SQL: recorded with BRUTOR_PG_TESTS=1, else kept as recorded.
PG_EXCHANGES = ("run_trajectory", "run_consequences")


def test_the_cli_tests_serve_the_servers_own_answers(h, monkeypatch):
    rec = _record(h, monkeypatch)
    _record_runs(h, rec)
    recorded = json.loads(RECORDING.read_text()) if RECORDING.exists() else {"exchanges": []}
    if not USE_PG:
        # Kept as recorded with Postgres.
        rec.exchanges += [e for e in recorded["exchanges"] if e["name"] in PG_EXCHANGES]
    document = {"recorded_by": "control-plane/tests/test_cli_governance_answers.py", "exchanges": rec.exchanges}
    text = json.dumps(document, indent=2, sort_keys=False) + "\n"
    if os.environ.get(UPDATE_ENV) == "1":
        RECORDING.write_text(text)
        return
    assert RECORDING.exists(), f"no recording: {UPDATE_ENV}=1 BRUTOR_PG_TESTS=1 pytest {__file__}"
    current = {e["name"]: e for e in rec.exchanges}
    for e in recorded["exchanges"]:
        assert e == current.get(e["name"]), (
            f"the server's answer to {e['name']} changed: re-record with {UPDATE_ENV}=1 and review the diff"
        )
    assert set(current) == {e["name"] for e in recorded["exchanges"]}
