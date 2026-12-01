# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`GET /v1/admin/resource-groups?q=`: the search a picker asks (the Admin
Console's AI System picker of "Verify a token"). `q` is a case-insensitive
part of a group's name, display name or ID; with `group_type` and
`is_active` it lists the tenant's active AI Systems that match, each with
its lifecycle stage, and never another tenant's.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.core.logging_system import BrutorLogger
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services.usage_limit_enforcer import UsageLimitEnforcer
from tests.admin_endpoint_harness import build_admin_harness

LIST = "/v1/admin/resource-groups"


@pytest.fixture()
def h():
    log = BrutorLogger("rg-search")
    harness = build_admin_harness([create_resource_groups_router(UsageLimitEnforcer(logger=log), log)], logger_name="rg-search")

    def fn(s):
        s.add_all([
            ResourceGroup(id="rg-loans", tenant_id="t1", name="loan-prescreen", display_name="Loan Pre-screening",
                          group_type=GroupType.AI_SYSTEM, lifecycle_stage="active"),
            ResourceGroup(id="rg-support", tenant_id="t1", name="support-bot", group_type=GroupType.AI_SYSTEM,
                          lifecycle_stage="proposed"),
            ResourceGroup(id="rg-retired", tenant_id="t1", name="loan-legacy", group_type=GroupType.AI_SYSTEM,
                          lifecycle_stage="retired", is_active=False),
            ResourceGroup(id="rg-team", tenant_id="t1", name="loan-team", group_type=GroupType.TEAM),
            ResourceGroup(id="rg-other", tenant_id="t2", name="loan-elsewhere", group_type=GroupType.AI_SYSTEM),
        ])

    harness.seed(fn)
    yield harness
    harness.close()


def _ids(h, **params):
    r = h.client.get(LIST, params=params, headers=h.headers())
    assert r.status_code == 200, r.text
    return [g["id"] for g in r.json()["groups"]], r.json()


@pytest.mark.parametrize("q", ["loan", "LOAN", "Pre-Screening", "rg-loa"])
def test_q_finds_a_part_of_the_name_display_name_or_id_ignoring_case(h, q):
    ids, _ = _ids(h, q=q, group_type="ai_system", is_active="true")
    assert ids == ["rg-loans"]


def test_the_picker_s_search_lists_active_ai_systems_with_their_stage(h):
    ids, body = _ids(h, group_type="ai_system", is_active="true", page_size=20)
    assert sorted(ids) == ["rg-loans", "rg-support"]
    assert {g["id"]: g["lifecycle_stage"] for g in body["groups"]} == {"rg-loans": "active", "rg-support": "proposed"}
    assert body["total"] == 2


def test_q_counts_what_it_matches_and_matches_no_other_tenant(h):
    ids, body = _ids(h, q="loan")
    assert sorted(ids) == ["rg-loans", "rg-retired", "rg-team"]
    assert body["total"] == 3


def test_q_treats_wildcards_as_text(h):
    assert _ids(h, q="%")[0] == []
    assert _ids(h, q="_")[0] == []
