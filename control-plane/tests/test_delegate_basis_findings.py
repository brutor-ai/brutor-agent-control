# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The `delegate_basis_nonconforming` Inbox finding

One warning per caller–delegate edge per UTC day with at least one served
outcome returned without a valid basis (missing or invalid; a gateway key
fault excluded), raised on the delegate whether or not it counts basis
deviations in its health. A second sweep of the same day raises again only
when the day's count grew; its evidence holds counts, outcome ids and run
ids, never a record id or the raw basis text.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from app.database.models.assurance_inbox import INBOX_CATEGORIES, AssuranceInboxItem
from app.services import delegate_basis_findings as findings
from tests.admin_endpoint_harness import build_admin_harness
# BRUTOR_PG_TESTS=1 runs this module on a throwaway Postgres database too.
from tests.test_ai_system_runs_routes_smoke import database_url  # noqa: F401
from tests.delegate_basis_fixture import CLEAR_ID, SEALED_ID, T1, contract, served, system


@pytest.fixture(scope="module")
def h(database_url):  # noqa: F811
    harness = build_admin_harness([], logger_name="delegate-basis-findings", database_url=database_url)
    yield harness
    harness.close()


# Placeholders; the clock is read when the module's tests run, not when it is
# collected (`_yesterday`).
DAY = datetime(2026, 1, 1, tzinfo=timezone.utc)
DAY_TEXT = DAY.strftime("%Y-%m-%d")


@pytest.fixture(scope="module", autouse=True)
def _yesterday():
    import sys

    module = sys.modules[__name__]
    saved = (module.DAY, module.DAY_TEXT)
    module.DAY = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=1)
    module.DAY_TEXT = module.DAY.strftime("%Y-%m-%d")
    yield
    module.DAY, module.DAY_TEXT = saved


def _sweep(h, since=None):
    s = h.Factory()
    try:
        n = findings.emit_delegate_basis_findings(s, T1, since or datetime.now(timezone.utc) - timedelta(hours=1))
        s.commit()
        return n
    finally:
        s.close()


def _items(h, delegate):
    s = h.Factory()
    try:
        return s.query(AssuranceInboxItem).filter_by(tenant_id=T1, ai_system_id=delegate,
                                                     category=findings.INBOX_CATEGORY).all()
    finally:
        s.close()


def test_the_category_is_registered():
    assert findings.INBOX_CATEGORY == "delegate_basis_nonconforming"
    assert findings.INBOX_CATEGORY in INBOX_CATEGORIES
    assert INBOX_CATEGORIES[-1] == "agent"


def test_one_item_per_edge_per_day_with_the_published_shape(h):
    caller = system(h, "dbf-caller", kind="agent")
    other = system(h, "dbf-other", kind="agent")
    delegate = system(h, "dbf-delegate")  # off: raised anyway
    contract(h, delegate)
    served(h, caller, delegate, conformance="missing", n=2, at=DAY + timedelta(hours=3))
    served(h, caller, delegate, conformance="invalid", problem="bad_timestamp", at=DAY + timedelta(hours=4),
           outcome_id="screening_completed.hit")
    served(h, caller, delegate, conformance="invalid", problem="record_key_unavailable",
           at=DAY + timedelta(hours=5))
    served(h, caller, delegate, conformance="ok", n=3, at=DAY + timedelta(hours=6))
    served(h, other, delegate, conformance="missing", at=DAY + timedelta(hours=7))
    served(h, caller, delegate, conformance="missing", at=DAY - timedelta(hours=2))  # the day before

    assert _sweep(h) == 3
    items = {i.fingerprint: i for i in _items(h, delegate)}
    assert set(items) == {
        f"delegate_basis_nonconforming:{caller}:{delegate}:{DAY_TEXT}",
        f"delegate_basis_nonconforming:{other}:{delegate}:{DAY_TEXT}",
        f"delegate_basis_nonconforming:{caller}:{delegate}:{(DAY - timedelta(days=1)).strftime('%Y-%m-%d')}",
    }
    item = items[f"delegate_basis_nonconforming:{caller}:{delegate}:{DAY_TEXT}"]
    assert item.severity == "warning" and item.state == "open"
    assert item.title == f"Dbf Delegate returned 3 outcomes to Dbf Caller without a valid basis on {DAY_TEXT}"
    ev = item.evidence
    assert ev["caller_system_id"] == caller and ev["delegate_system_id"] == delegate and ev["day"] == DAY_TEXT
    assert (ev["missing"], ev["invalid"]) == (2, 1)
    assert ev["by_problem"] == {"bad_timestamp": 1}
    assert ev["outcome_ids"] == ["screening_completed.clear", "screening_completed.hit"]
    assert len(ev["run_ids"]) == 3
    # No record id, clear or hashed, and no raw text.
    text = json.dumps(ev)
    assert SEALED_ID not in text and SEALED_ID.split(":")[-1] not in text and CLEAR_ID not in text
    assert "rraw1" not in text and "rid1" not in text


def test_a_second_sweep_raises_only_when_the_day_grew(h):
    caller = system(h, "dbf2-caller", kind="agent")
    delegate = system(h, "dbf2-delegate", basis_health=True)
    contract(h, delegate)
    served(h, caller, delegate, conformance="missing", at=DAY + timedelta(hours=1))
    assert _sweep(h) == 1
    assert _sweep(h) == 0                      # the same totals raise nothing
    (item,) = _items(h, delegate)
    assert item.occurrence_count == 1
    served(h, caller, delegate, conformance="invalid", at=DAY + timedelta(hours=2))
    assert _sweep(h) == 1
    (item,) = _items(h, delegate)
    assert item.occurrence_count == 2
    assert (item.evidence["missing"], item.evidence["invalid"]) == (1, 1)


def test_a_resolved_item_is_raised_again_only_when_the_day_grew(h):
    caller = system(h, "dbf3-caller", kind="agent")
    delegate = system(h, "dbf3-delegate")
    contract(h, delegate)
    served(h, caller, delegate, conformance="missing", at=DAY + timedelta(hours=1))
    assert _sweep(h) == 1
    s = h.Factory()
    item = s.query(AssuranceInboxItem).filter_by(ai_system_id=delegate).one()
    item.state, item.resolved_at, item.disposition = "resolved", datetime.now(timezone.utc), "fixed"
    s.commit()
    s.close()
    assert _sweep(h) == 0
    served(h, caller, delegate, conformance="missing", at=DAY + timedelta(hours=2))
    assert _sweep(h) == 1
    assert sorted(i.state for i in _items(h, delegate)) == ["open", "resolved"]


def test_only_segments_finalized_since_the_watermark_open_a_day(h):
    caller = system(h, "dbf4-caller", kind="agent")
    delegate = system(h, "dbf4-delegate")
    contract(h, delegate)
    served(h, caller, delegate, conformance="missing", at=DAY + timedelta(hours=1))
    assert _sweep(h, since=datetime.now(timezone.utc) + timedelta(minutes=1)) == 0
    assert _sweep(h) == 1


def test_a_gateway_key_fault_alone_raises_nothing(h):
    caller = system(h, "dbf5-caller", kind="agent")
    delegate = system(h, "dbf5-delegate")
    contract(h, delegate)
    served(h, caller, delegate, conformance="invalid", problem="record_key_unavailable", n=3,
           at=DAY + timedelta(hours=1))
    served(h, caller, delegate, conformance="missing", a2a=False, at=DAY + timedelta(hours=1))
    assert _sweep(h) == 0
    assert _items(h, delegate) == []


def test_the_scheduler_runs_the_sweep_under_its_own_lease():
    import inspect

    from app.services.ai_system_response import assurance_scheduler

    src = inspect.getsource(assurance_scheduler.assurance_scheduler_loop)
    assert "delegate_basis_findings.LEASE_NAME" in src and "delegate_basis_findings.run_once" in src
    assert findings.LEASE_NAME == "delegate_basis_findings"
