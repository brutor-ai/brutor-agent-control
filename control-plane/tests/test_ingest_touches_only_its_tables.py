# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A partner's finding never changes enforcement.

The ingest writes `external_findings`, the Inbox item it raises
(`assurance_inbox_items`, `assurance_inbox_events`), `integration_token_uses`,
the credential's `last_used_at`, and when the abuse controls suspend it,
`suspended_at`, `suspended_reason` and the admin audit entry
(`tenant_admin_audit_logs`). Nothing else.

1. Every statement the database receives while the ingest answers a request
   is recorded (the engine's `before_cursor_execute`), over every kind of
   request: a new finding, a repost, a workload-identity token, an mTLS
   forward, each refusal, a rate limit with its Inbox item, a suspension.
   A table outside the list, or a column of `integration_credentials` other
   than those, fails the test.
2. The source of the ingest (its modules and their imports within the ingest)
   names no module that writes keys, policies, agent identities or groups.

Both are proven against a plant: the ingest revoking an API key
(`logs/plant-ingest-tables.log`).
"""

from __future__ import annotations

import ast
import copy
import re
from pathlib import Path
from typing import Dict, List, Set

import pytest
from sqlalchemy import event

from tests.admin_endpoint_harness import throwaway_pg_database
from tests.integration_partner_world import CASES, partner_harness

ALLOWED_TABLES = {
    "external_findings",
    "assurance_inbox_items",
    "assurance_inbox_events",
    "integration_token_uses",
    "integration_credentials",
    "tenant_admin_audit_logs",
}
ALLOWED_CREDENTIAL_COLUMNS = {"last_used_at", "suspended_at", "suspended_reason"}

_DML = re.compile(r"^\s*(insert\s+into|update|delete\s+from)\s+\"?([a-z_]+)\"?", re.IGNORECASE)
_SET = re.compile(r"\bset\b(.*?)(\bwhere\b|$)", re.IGNORECASE | re.DOTALL)


class Recorder:
    def __init__(self) -> None:
        self.on = False
        self.writes: List[str] = []

    def __call__(self, conn, cursor, statement, parameters, context, executemany):
        if self.on and _DML.match(statement):
            self.writes.append(statement)

    def tables(self) -> Set[str]:
        return {_DML.match(s).group(2).lower() for s in self.writes}

    def credential_columns(self) -> Set[str]:
        out: Set[str] = set()
        for statement in self.writes:
            match = _DML.match(statement)
            if match.group(2).lower() == "integration_credentials" and match.group(1).lower() == "update":
                assignments = _SET.search(statement).group(1)
                out |= {a.split("=")[0].strip().strip('"') for a in assignments.split(",")}
            elif match.group(2).lower() == "integration_credentials":
                out.add(f"<{match.group(1).lower()}>")
        return out


@pytest.fixture(scope="module")
def harness():
    for url in throwaway_pg_database("pc_p7k3_tables"):
        with partner_harness(url) as h:
            recorder = Recorder()
            event.listen(h.h.engine, "before_cursor_execute", recorder)
            h.recorder = recorder
            yield h
            event.remove(h.h.engine, "before_cursor_execute", recorder)


AUTH = {c["name"]: c for c in CASES["auth_cases"]}
PAYLOAD = {c["name"]: c for c in CASES["payload_cases"]}
RATE = {c["name"]: c for c in CASES["rate_cases"]}

#: One case of each kind of request the ingest answers.
SCENARIOS: Dict[str, dict] = {
    "a new finding (secret)": AUTH["a_current_secret_is_accepted"],
    "a new finding (workload identity)": AUTH["oidc_a_good_token_is_accepted"],
    "a reused token": AUTH["oidc_a_reused_jti_is_refused"],
    "a new finding (mTLS, forwarded)": AUTH["mtls_a_matching_spiffe_id_is_accepted"],
    "an unknown secret": AUTH["an_unknown_secret_is_refused"],
    "a suspended credential": AUTH["a_suspended_credential_is_refused_with_its_state"],
    "a repost": RATE["per_credential_hour_at_300_still_accepts_a_repost"],
    "an invalid member": PAYLOAD["title_with_nul_is_refused"],
    "a kind not allowed": PAYLOAD["kind_outside_allowed_kinds_is_forbidden"],
    "an oversized body": PAYLOAD["a_body_of_65537_bytes_with_content_length_is_refused"],
    "another media type": PAYLOAD["content_type_text_is_refused"],
    "the burst limit": RATE["burst_at_60_refuses"],
    "an hourly limit": RATE["per_credential_hour_at_300_refuses"],
    "the open-item quota": RATE["open_items_at_500_refuses"],
    "a suspension for rate abuse": RATE["rate_abuse_429s_in_3_distinct_windows_suspend"],
    "a suspension for rejections": RATE["rejected_abuse_the_100th_rejection_in_10_minutes_suspends"],
}


def writes_of(h, case) -> Recorder:
    from tests.test_integration_findings_ingest import _prepare, _send

    _prepare(h, case)
    h.recorder.writes.clear()
    h.recorder.on = True
    try:
        _send(h, case)
    finally:
        h.recorder.on = False
    return h.recorder


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_the_ingest_writes_only_its_tables(harness, name):
    recorder = writes_of(harness, SCENARIOS[name])
    outside = recorder.tables() - ALLOWED_TABLES
    assert not outside, f"{name}: the ingest wrote {sorted(outside)}"
    columns = recorder.credential_columns() - ALLOWED_CREDENTIAL_COLUMNS
    assert not columns, f"{name}: the ingest wrote integration_credentials.{sorted(columns)}"


def test_the_recorder_sees_what_the_ingest_writes(harness):
    """The recorder itself: a new finding is seen writing its rows."""
    recorder = writes_of(harness, SCENARIOS["a new finding (secret)"])
    assert {"external_findings", "assurance_inbox_items", "assurance_inbox_events"} <= recorder.tables()


def test_a_suspension_writes_the_suspension_and_its_audit_entry(harness):
    recorder = writes_of(harness, SCENARIOS["a suspension for rejections"])
    assert "tenant_admin_audit_logs" in recorder.tables()
    assert {"suspended_at", "suspended_reason"} <= recorder.credential_columns()


# ---------------------------------------------------------------------------
# The source: what the ingest imports
# ---------------------------------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent
INGEST_MODULES = [
    "app/services/external_findings.py",
    "app/api/v1/endpoints/integrations/__init__.py",
    "app/api/v1/endpoints/integrations/findings.py",
    "app/api/v1/endpoints/integrations/internal.py",
    "app/api/v1/models/integrations.py",
    *sorted(str(p.relative_to(ROOT)) for p in (ROOT / "app/services/integrations").glob("*.py")),
]
#: The one of the tenant's modules that only asks: whether the tenant's
#: standing lets a finding in. `test_what_the_ingest_asks_of_the_tenant_writes_nothing`
#: holds it to that.
ASKS_ONLY = "app.services.tenant.standing"
#: And the one that asks whether a partner's keys may be fetched now.
ASKS_FOR_A_PLACE = "app.services.tenant.outgoing"
#: Modules that write API keys, identity policies, agent identities or
#: groups (or route to what does).
FORBIDDEN = re.compile(
    r"^app\.(services\.(identity_policy|brutor_token_keys|grant_constraints|end_user_group_manager|"
    r"agent_identit\w*|resource_group\w*|api_key\w*|ai_system_composition|ai_system_lifecycle_gate|"
    r"keyring\b.*|tenant\b.*)|api\.v1\.endpoints\.admin\.(?!integration_)\w+)$"
)


def imports_of(path: Path) -> Set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    out: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            out.add(node.module)
            out |= {f"{node.module}.{alias.name}" for alias in node.names}
    return out


def test_the_ingest_imports_nothing_that_writes_enforcement():
    found = {}
    for relative in INGEST_MODULES:
        bad = sorted(m for m in imports_of(ROOT / relative) if FORBIDDEN.match(m) and m not in (ASKS_ONLY, ASKS_FOR_A_PLACE, f"{ASKS_FOR_A_PLACE}.place"))
        if bad:
            found[relative] = bad
    assert not found, f"the ingest imports modules that write keys, policies, identities or groups: {found}"


def test_what_the_ingest_asks_of_the_tenant_writes_nothing():
    path = ROOT / (ASKS_ONLY.replace(".", "/") + ".py")
    assert not [m for m in imports_of(path) if FORBIDDEN.match(m)]
    calls = {node.func.attr for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)}
    # Its hooks are asked, and a query is narrowed: nothing is added, changed or committed.
    assert calls and calls <= {"all", "filter", "is_", "notin_", "where"}, calls


def test_the_place_for_a_call_touches_no_table():
    imports = imports_of(ROOT / (ASKS_FOR_A_PLACE.replace(".", "/") + ".py"))
    assert not [m for m in imports if FORBIDDEN.match(m) or m.startswith(("app.database", "sqlalchemy"))], imports


def test_the_source_scan_knows_the_writers():
    for module in ("app.services.identity_policy", "app.api.v1.endpoints.admin.resource_groups",
                   "app.api.v1.endpoints.admin.agent_identities", "app.services.keyring.runtime"):
        assert FORBIDDEN.match(module), module
    for module in ("app.services.assurance_inbox", "app.api.v1.endpoints.admin.integration_credentials",
                   "app.database.models.api_key"):
        assert not FORBIDDEN.match(module), module
