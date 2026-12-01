# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The runs carry their credential and what it attributes them to

A run records the lowest credential level over its steps, whether several
credentials made them, and their references. The run list and the run
details carry the three, and `credential_attribution` derived from the
level: a run made with a network-bound key is attributed to a network, not
to a workload.
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.admin.ai_system_runs import create_ai_system_runs_router
from app.core.logging_system import BrutorLogger
from app.database.models.ai_system_run import AISystemRun
from app.database.models.resource_group import GroupType, ResourceGroup
from tests.admin_endpoint_harness import build_admin_harness

TENANT = "t1"
SYS = "sys-credential"
REFS = ["api_key:key-1", "token:idp-1:spiffe://acme/agent"]


@pytest.fixture(scope="module")
def harness():
    h = build_admin_harness([create_ai_system_runs_router(BrutorLogger("run-credential-tests"))],
                            logger_name="run-credential-tests")
    now = datetime.now(timezone.utc)

    def seed(s):
        s.add(ResourceGroup(
            id=SYS, tenant_id=TENANT, name="Agent", description="a", hierarchy_level=0,
            inherit_resources=True, is_active=True, is_system=False,
            group_type=GroupType.AI_SYSTEM,
        ))
        s.flush()
        s.add(AISystemRun(
            id="run-bound", tenant_id=TENANT, root_task_id="root-bound", ai_system_id=SYS,
            started_at=now, terminal_state="completed", finalized_by="explicit", credential_assurance_min="bound_key", credential_mixed=True, credential_refs=REFS,
        ))
        s.add(AISystemRun(
            id="run-none", tenant_id=TENANT, root_task_id="root-none", ai_system_id=SYS,
            started_at=now - timedelta(minutes=5), terminal_state="completed",
            finalized_by="idle", ))
    h.seed(seed)
    yield h
    h.close()


def test_the_run_list_carries_the_credential_and_its_attribution(harness):
    r = harness.client.get(f"/v1/admin/ai-systems/{SYS}/runs", headers=harness.headers(TENANT))
    assert r.status_code == 200, r.text
    runs = {x["id"]: x for x in r.json()["runs"]}
    bound = runs["run-bound"]
    assert (bound["credential_assurance_min"], bound["credential_mixed"], bound["credential_refs"]) == (
        "bound_key", True, REFS,
    )
    assert bound["credential_attribution"] == "network"
    assert runs["run-none"]["credential_attribution"] is None


def test_the_run_details_carry_them_too(harness):
    r = harness.client.get("/v1/admin/runs/run-bound", headers=harness.headers(TENANT))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["credential_assurance_min"] == "bound_key"
    assert body["credential_refs"] == REFS
    assert body["credential_attribution"] == "network"
