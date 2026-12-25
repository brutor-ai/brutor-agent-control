# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Sightings the gateway lost are recovered, so load never hides a finding.

The gateway's hand-off to its sightings writer never blocks the audit
writer: under a burst it drops sightings, and when the writer's pending set
is full it drops pairs. Either way it writes the window it lost to
`sighting_gaps` right after the rows landed (the core's
`a_full_hand_off_records_the_window_it_lost`), with the shape these tests
seed. A writer that dies leaves its marker (`writer`), no longer renewed.
The detector rescans the audit log for each gap before it decides.

What is held here:

  * a burst from a new network whose sightings were all lost still raises
    first seen network and concurrent networks;
  * concurrent use inside an old gap, already past the live ten-minute
    window, is still found;
  * a rescan never counts a call twice, and reads only its tenant;
  * a gap widened after its rescan is rescanned again;
  * a dead writer's marker becomes a gap per tenant; a live one does not.

SQLite and, with BRUTOR_PG_TESTS=1, Postgres.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.database.models.credential_sighting import CredentialNetworkSighting, SightingGap
from app.database.models.proxy_log import ProxyLog
from app.services.identity_detection import detector
from tests.test_identity_network_findings import client, detect, items, key, network, one
from tests.test_identity_policy_routes import _exception, _group, harness_on


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    yield from harness_on(request.param, "fx_d28_gaps")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def calls(h, ref, ip, *, minutes_ago, n=1, ua="curl/8.7.1", tenant="t1", spread_seconds=0):
    """`n` audit rows of the key `ref` from `ip`, `minutes_ago` before now
    (spread over `spread_seconds`), as the gateway lands them."""
    def fn(s):
        at = _now() - timedelta(minutes=minutes_ago)
        for i in range(n):
            s.add(ProxyLog(
                id=f"plog-{uuid.uuid4().hex[:16]}", tenant_id=tenant, proxy_type="llm", http_method="POST",
                endpoint="/v1/chat/completions", success=True, end_user_session_id="sess",
                timestamp=at + timedelta(seconds=spread_seconds * i / max(n, 1)),
                credential_kind="api_key", credential_ref=ref, credential_assurance="key",
                client_ip=ip, user_agent=ua, **_stamped(ip),
            ))

    h.seed(fn)


def _stamped(ip):
    """The network columns the core's writer stamps on the row (an IPv4
    address here: its /24, class `other` or `private`, and the AS label of a
    documentation range)."""
    a, b, c, _ = (int(p) for p in ip.split("."))
    private = a == 10 or (a, b) == (192, 168) or (a == 172 and 16 <= b <= 31)
    return {"source_network": f"{a}.{b}.{c}.0/24", "network_class": "private" if private else "other",
            "network_label": None if private else "as64500"}


def gap(h, *, start_ago, end_ago, reason="channel_full", tenant="t1", updated_ago=0.0, rescanned_ago=None,
        dropped=1):
    gap_id = f"gap-{uuid.uuid4().hex[:20]}"

    def fn(s):
        now = _now()
        s.add(SightingGap(
            id=gap_id, tenant_id=tenant, reason=reason,
            window_from=now - timedelta(minutes=start_ago), window_to=now - timedelta(minutes=end_ago),
            dropped=dropped, recorded_at=now - timedelta(minutes=updated_ago),
            updated_at=now - timedelta(minutes=updated_ago),
            rescanned_at=None if rescanned_ago is None else now - timedelta(minutes=rescanned_ago),
        ))

    h.seed(fn)
    return gap_id


def get_gap(h, gap_id):
    s = h.Factory()
    try:
        g = s.get(SightingGap, gap_id)
        return None if g is None else (g.rescanned_at, g.updated_at, g.window_from, g.window_to)
    finally:
        s.close()


def sightings(h, ref):
    s = h.Factory()
    try:
        return {r.source_network: (r.calls, r.network_class) for r in
                s.query(CredentialNetworkSighting).filter(CredentialNetworkSighting.credential_ref == ref)}
    finally:
        s.close()


class TestLostToLoad:
    def test_a_burst_from_a_new_network_whose_sightings_were_lost_still_raises_its_findings(self, h):
        sid = _group(h, "sys-p", ai_system=True, stage="active", tier="limited")
        _exception(h, sid)
        ref = key(h, "kb", group=sid, allowed_cidrs=["203.0.113.0/28"])
        # The key's own network, sighted as usual.
        network(h, ref, "203.0.113.0/24", first=60 * 24, last=1, noticed=60 * 24)
        client(h, ref, "curl/8", first=60 * 24, last=1, noticed=60 * 24)
        calls(h, ref, "203.0.113.5", minutes_ago=1)
        # A burst from a network the key was never used from: the rows
        # landed, every one of their sightings was dropped.
        calls(h, ref, "198.51.100.23", minutes_ago=2, n=40, ua="python-requests/2.31", spread_seconds=30)
        gap_id = gap(h, start_ago=2.5, end_ago=1.5, dropped=40)

        counts = detect(h)

        assert counts["gaps_rescanned"] == 1 and counts["rows_rescanned"] == 40
        first = one(h, "first_seen_network")
        assert [n["source_network"] for n in first["evidence"]["networks"]] == ["198.51.100.0/24"]
        assert first["evidence"]["guarded_key"] is True and first["severity"] == "warning"
        concurrent = one(h, "concurrent_networks")
        assert {n["source_network"] for n in concurrent["evidence"]["networks"]} == {
            "203.0.113.0/24", "198.51.100.0/24"}
        assert concurrent["severity"] == "critical"
        assert [c["client_label"] for c in one(h, "first_seen_client")["evidence"]["client_labels"]] == [
            "python-requests/2"]
        assert get_gap(h, gap_id)[0] is not None, "the gap is marked rescanned"

    def test_the_rescan_keeps_the_class_and_label_the_core_stamped(self, h):
        """A recovered sighting carries the row's stamped `cloud` class and
        its label (this plane has no cloud ranges to derive them from), and a
        row the core could not stamp (no address) yields no sighting."""
        ref = key(h, "kc")
        network(h, ref, "203.0.113.0/24", first=60 * 24, last=60, noticed=60 * 24)

        def rows(s):
            at = _now() - timedelta(minutes=2)
            s.add(ProxyLog(
                id=f"plog-{uuid.uuid4().hex[:16]}", tenant_id="t1", proxy_type="llm", http_method="POST",
                endpoint="/v1/chat/completions", success=True, end_user_session_id="sess", timestamp=at,
                credential_kind="api_key", credential_ref=ref, credential_assurance="key",
                client_ip="52.94.76.10", user_agent="curl/8.7.1",
                source_network="52.94.76.0/24", network_class="cloud", network_label="aws:eu-west-1",
            ))
            s.add(ProxyLog(
                id=f"plog-{uuid.uuid4().hex[:16]}", tenant_id="t1", proxy_type="llm", http_method="POST",
                endpoint="/v1/chat/completions", success=True, end_user_session_id="sess", timestamp=at,
                credential_kind="api_key", credential_ref=ref, credential_assurance="key",
                client_ip=None, user_agent="curl/8.7.1",
            ))

        h.seed(rows)
        gap(h, start_ago=3, end_ago=1)
        counts = detect(h)
        assert counts["rows_rescanned"] == 1
        s = h.Factory()
        try:
            got = {r.source_network: (r.network_class, r.network_label)
                   for r in s.query(CredentialNetworkSighting).filter(CredentialNetworkSighting.credential_ref == ref)}
        finally:
            s.close()
        assert got["52.94.76.0/24"] == ("cloud", "aws:eu-west-1")
        assert set(got) == {"203.0.113.0/24", "52.94.76.0/24"}
        first = one(h, "first_seen_network")
        assert first["evidence"]["networks"][0]["network_class"] == "cloud"
        assert first["evidence"]["networks"][0]["network_label"] == "aws:eu-west-1"

    def test_concurrent_use_inside_an_old_gap_is_still_found(self, h):
        ref = key(h, "ko")
        network(h, ref, "203.0.113.0/24", first=60 * 24 * 3, last=60 * 2 + 1, noticed=60 * 24 * 3)
        # Two hours ago: the key used from its network and, three minutes
        # apart, from another; long past the live ten-minute window.
        calls(h, ref, "203.0.113.9", minutes_ago=121)
        calls(h, ref, "192.0.2.77", minutes_ago=118)
        gap(h, start_ago=125, end_ago=115)

        detect(h)

        concurrent = one(h, "concurrent_networks")
        assert {n["source_network"] for n in concurrent["evidence"]["networks"]} == {
            "203.0.113.0/24", "192.0.2.0/24"}
        assert [n["source_network"] for n in one(h, "first_seen_network")["evidence"]["networks"]] == [
            "192.0.2.0/24"]

    def test_a_tick_finds_what_it_recovers_whatever_the_databases_clock_says(self, h):
        """The recovered pair was noticed at the database's clock. On SQLite
        that has whole seconds, so a tick that crossed one read the pair as
        noticed after itself, and its first_seen_network was missing (about
        one run in twenty). The tick here is five seconds old when it writes."""
        ref = key(h, "ks")
        network(h, ref, "203.0.113.0/24", first=60 * 24 * 3, last=60 * 2, noticed=60 * 24 * 3)
        calls(h, ref, "192.0.2.77", minutes_ago=118)
        gap(h, start_ago=125, end_ago=115, updated_ago=1)
        tick = _now() - timedelta(seconds=5)

        s = h.Factory()
        try:
            detector.detect_tenant(s, "t1", now=tick)
            s.commit()
            noticed = {r.source_network: r.noticed_at for r in s.query(CredentialNetworkSighting)}
        finally:
            s.close()

        assert [n["source_network"] for n in one(h, "first_seen_network")["evidence"]["networks"]] == [
            "192.0.2.0/24"]
        assert noticed["192.0.2.0/24"].replace(tzinfo=timezone.utc) == tick

    def test_uses_further_apart_than_the_window_are_not_concurrent(self, h):
        ref = key(h, "kf")
        network(h, ref, "203.0.113.0/24", first=60 * 24 * 3, last=60 * 3, noticed=60 * 24 * 3)
        calls(h, ref, "203.0.113.9", minutes_ago=180)
        calls(h, ref, "192.0.2.77", minutes_ago=160)
        gap(h, start_ago=185, end_ago=155)
        detect(h)
        assert [i["evidence"]["finding"] for i in items(h)] == ["identity.first_seen_network"]

    def test_a_rescan_never_counts_a_call_twice(self, h):
        ref = key(h, "kc")
        # Five calls, all sighted; the gap over them lost none that matter.
        network(h, ref, "203.0.113.0/24", first=10, last=5, noticed=60 * 24, calls=5)
        calls(h, ref, "203.0.113.4", minutes_ago=8, n=3)
        gap(h, start_ago=9, end_ago=7)
        detect(h)
        detect(h)
        assert sightings(h, ref) == {"203.0.113.0/24": (5, "other")}
        assert items(h) == []

    def test_only_its_tenant_is_read(self, h):
        ref = key(h, "kt")
        network(h, ref, "203.0.113.0/24", first=60 * 24, last=1, noticed=60 * 24)
        calls(h, ref, "198.51.100.1", minutes_ago=2, tenant="t2")
        gap(h, start_ago=3, end_ago=1)
        detect(h)
        assert set(sightings(h, ref)) == {"203.0.113.0/24"}

    def test_a_gap_widened_after_its_rescan_is_rescanned_again(self, h):
        ref = key(h, "kw")
        network(h, ref, "203.0.113.0/24", first=60 * 24, last=1, noticed=60 * 24)
        gap_id = gap(h, start_ago=3, end_ago=2)
        detect(h)
        assert items(h) == []
        rescanned = get_gap(h, gap_id)[0]
        assert rescanned is not None

        # The burst went on: more rows landed, and the gateway widened the gap.
        calls(h, ref, "198.51.100.1", minutes_ago=0.5)

        def widen(s):
            g = s.get(SightingGap, gap_id)
            g.window_to = _now()
            g.updated_at = _now() + timedelta(seconds=1)

        h.seed(widen)
        detect(h)
        assert [n["source_network"] for n in one(h, "first_seen_network")["evidence"]["networks"]] == [
            "198.51.100.0/24"]


class TestDeadWriter:
    def _marker(self, h, *, updated_ago, start_ago, end_ago):
        marker_id = f"writer-{uuid.uuid4().hex[:20]}"

        def fn(s):
            now = _now()
            s.add(SightingGap(
                id=marker_id, tenant_id=None, reason="writer",
                window_from=now - timedelta(minutes=start_ago), window_to=now - timedelta(minutes=end_ago),
                dropped=0, recorded_at=now - timedelta(minutes=30), updated_at=now - timedelta(minutes=updated_ago),
            ))

        h.seed(fn)
        return marker_id

    def _expand(self, h):
        s = h.Factory()
        try:
            n = detector.expand_markers(s)
            s.commit()
            return n
        finally:
            s.close()

    def test_a_dead_writers_window_is_rescanned_for_every_tenant(self, h):
        ref = key(h, "kd")
        network(h, ref, "203.0.113.0/24", first=60 * 24, last=12, noticed=60 * 24)
        # The writer held this sighting when it died, ten minutes ago.
        calls(h, ref, "198.51.100.8", minutes_ago=11)
        marker_id = self._marker(h, updated_ago=10, start_ago=11.5, end_ago=10.5)

        assert self._expand(h) == 1
        s = h.Factory()
        try:
            expanded = {g.tenant_id: g.reason for g in s.query(SightingGap).filter(SightingGap.tenant_id.isnot(None))}
            assert expanded == {"t1": "writer_exit", "t2": "writer_exit"}
            assert s.get(SightingGap, marker_id).rescanned_at is not None
        finally:
            s.close()
        assert self._expand(h) == 0, "expanded once"

        detect(h)
        assert [n["source_network"] for n in one(h, "first_seen_network")["evidence"]["networks"]] == [
            "198.51.100.0/24"]

    def test_a_live_writers_marker_is_left_alone(self, h):
        self._marker(h, updated_ago=0.1, start_ago=1, end_ago=0)
        assert self._expand(h) == 0
        s = h.Factory()
        try:
            assert s.query(SightingGap).filter(SightingGap.tenant_id.isnot(None)).count() == 0
        finally:
            s.close()
