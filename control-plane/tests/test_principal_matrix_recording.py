# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Recording the principal matrix again (`tests/principal_matrix.py`,
`rerecorded`) is safe: the recording is the baseline the intended changes are
named against, so a cell of a route it holds is never rewritten; a route it
does not hold gets the cells it answers now, and a route that is gone leaves.
Recording an unchanged tree twice changes nothing, and recording a new route
changes only its row.
"""

from __future__ import annotations

import pytest

from tests.principal_matrix import COLUMNS, rerecorded

ROW = {column: 401 for column in COLUMNS}
RECORDED = {
    "GET /v1/admin/a": dict(ROW, tenant=200),
    "POST /v1/admin/b": dict(ROW, tenant=400, system=400),
}
# What the code answers now: an intended change has turned b's system cell from 400 to 422.
NOW = {
    "GET /v1/admin/a": dict(ROW, tenant=200),
    "POST /v1/admin/b": dict(ROW, tenant=400, system=422),
}


def test_an_unchanged_tree_records_no_difference_however_often():
    once = rerecorded(RECORDED, NOW)
    assert once == RECORDED
    assert rerecorded(once, NOW) == once


def test_a_new_route_adds_only_its_own_row():
    now = dict(NOW, **{"DELETE /v1/admin/c": dict(ROW, system=204)})
    got = rerecorded(RECORDED, now)
    assert got == dict(RECORDED, **{"DELETE /v1/admin/c": dict(ROW, system=204)})
    assert rerecorded(got, now) == got


def test_a_route_that_is_gone_leaves_the_recording():
    now = {"GET /v1/admin/a": NOW["GET /v1/admin/a"]}
    assert rerecorded(RECORDED, now) == {"GET /v1/admin/a": RECORDED["GET /v1/admin/a"]}


def test_a_row_of_the_wrong_shape_is_refused():
    with pytest.raises(ValueError, match="columns"):
        rerecorded(RECORDED, dict(NOW, **{"GET /v1/admin/d": {"anonymous": 401}}))
