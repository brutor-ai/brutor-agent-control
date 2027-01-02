# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""One tenant's address that never answers holds up that tenant's scheduled work and nobody else's."""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from unittest import mock

import pytest

from app.services import notification_dispatcher
from app.services.concurrency.tenant_lanes import TenantLanes


@contextmanager
def _always(_name):
    yield True


def test_twenty_five_stuck_deliveries_of_a_do_not_delay_b():
    lanes, stuck, sent = TenantLanes("t", places=2, lease=_always), threading.Event(), threading.Event()

    def work(tenant_id):
        if tenant_id == "b":
            sent.set()
            return
        for _ in range(25):
            stuck.wait(30)

    try:
        began = time.monotonic()
        assert lanes.drive(["a", "a", "b"], work) == 2
        assert sent.wait(5) and time.monotonic() - began < 5
        for _ in range(100):
            if lanes.open() == ["a"]:
                break
            time.sleep(0.01)
        assert lanes.open() == ["a"]
        # The next tick leaves the busy lane alone.
        assert lanes.drive(["a"], work) == 0
    finally:
        stuck.set()
    assert lanes.wait(5)


def test_a_lane_is_left_to_whoever_holds_the_tenants_lease():
    held, did = [], []

    @contextmanager
    def lease(name):
        held.append(name)
        yield name != "t:a"

    lanes = TenantLanes("t", lease=lease)
    lanes.drive(["a", "b"], did.append)
    assert lanes.wait(5)
    assert sorted(held) == ["t:a", "t:b"] and did == ["b"]


def test_a_lane_that_fails_can_be_driven_again():
    lanes = TenantLanes("t", lease=_always)
    for _ in range(2):
        assert lanes.drive(["a"], mock.Mock(side_effect=RuntimeError("no"))) == 1
        assert lanes.wait(5)
        for _ in range(100):
            if not lanes.open():
                break
            time.sleep(0.01)


@pytest.mark.parametrize("tenants", [[], ["t1", "t2"]])
def test_the_dispatchers_tick_starts_a_lane_for_each_tenant_with_something_to_send(monkeypatch, tenants):
    dispatcher = mock.Mock()
    dispatcher.tenants_with_work.return_value = tenants
    lanes = mock.Mock()
    monkeypatch.setattr(notification_dispatcher, "_dispatcher", dispatcher)
    monkeypatch.setattr(notification_dispatcher, "SessionLocal", mock.Mock())
    monkeypatch.setattr(notification_dispatcher, "LANES", lanes)
    notification_dispatcher.tick()
    lanes.drive.assert_called_once_with(tenants, notification_dispatcher.run_once)
