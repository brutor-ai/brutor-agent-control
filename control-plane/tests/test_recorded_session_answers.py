# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The session answers of an installation without a system administrator, as the
Admin Console's tests read them (`tests/session_answers.py`):
`tests/fixtures/session_answers_community.json`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.core.admin_user.permissions import Permission
from app.database.models.admin import TenantRolePermission
from app.database.models.tenant import Tenant
from tests.admin_endpoint_harness import PASSWORD
from tests.cli_session_harness import LOGIN, Clock, build, enable_totp
from tests.principal_matrix import community_principals
from tests.session_answers import (
    assert_every_session_says_who_operates,
    assert_recorded,
    of_a_browser,
    of_an_enrolment,
)

RECORD = Path(__file__).parent / "fixtures" / "session_answers_community.json"


@pytest.fixture()
def h(monkeypatch):
    harness = build(monkeypatch)
    yield harness
    harness.close()


def test_the_sessions_of_a_tenant_administrator_alone(h, monkeypatch):
    clock = Clock(monkeypatch)
    # The harness's role holds what the composition under test registers: a
    # Community role holds the Community permissions, whichever suite runs.
    community = {permission.value for permission in Permission}
    h.seed(lambda s: s.query(TenantRolePermission).filter(TenantRolePermission.permission.not_in(community)).delete())
    with community_principals():
        record = of_a_browser(
            h, LOGIN, {"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1"}, clock, lambda: enable_totp(h)
        )
        h.seed(lambda s: s.query(Tenant).filter(Tenant.id == "t2").update({"mfa_policy": "required_all"}))
        record["enrolment"] = of_an_enrolment(
            h, LOGIN, {"username": "admin_t2", "password": PASSWORD, "tenant_id": "t2"}, clock
        )
    assert_every_session_says_who_operates(record, True)
    assert_recorded(RECORD, {"tenant_administrator_alone": record})
