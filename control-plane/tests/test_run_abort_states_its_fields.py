# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Stopping a run takes a body that lists its fields: the reason, and nothing
else. A field the route does not know is answered 422 naming it.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.run_interventions import create_run_interventions_router
from app.core.logging_system import BrutorLogger
from tests.admin_endpoint_harness import build_admin_harness

URL = "/v1/admin/ai-systems/runs/run-1/abort"


@pytest.fixture(scope="module")
def h():
    harness = build_admin_harness([create_run_interventions_router(BrutorLogger("t"))])
    yield harness
    harness.close()


def test_a_field_it_does_not_know_is_refused(h):
    r = h.client.post(URL, json={"reason": "runaway", "force": True}, headers=h.headers("t1"))
    assert r.status_code == 422 and "force" in r.text


@pytest.mark.parametrize("body", [{}, {"reason": "   "}])
def test_a_reason_is_required(h, body):
    r = h.client.post(URL, json=body, headers=h.headers("t1"))
    assert r.status_code == 422 and "reason" in r.text


def test_a_run_nobody_has_is_not_found(h):
    assert h.client.post(URL, json={"reason": "runaway"}, headers=h.headers("t1")).status_code == 404
