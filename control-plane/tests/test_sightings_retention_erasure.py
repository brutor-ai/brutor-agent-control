# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
How long the network findings' data lives, and what a person's erasure
removes from it.

* The retention sweep deletes a credential's network and client sightings
  silent for 90 days, or for the tenant's `log_days` when that is shorter
  (a summary never outlives the rows it summarises), for every tenant,
  with or without a retention policy, in batches; the sightings gaps
  rescanned that long ago go with them.
* With `log_days`, a partner's external finding older than it whose Inbox
  item is resolved is deleted; the item stays. One whose item is open stays.
* Erasure clears the client network and its label on the person's audit
  rows and keeps the class; the person's personal keys lose their sightings,
  their last used address and network, and the networks and clients named
  in their identity findings (`tests/test_admin_data_erasure_http.py`).

SQLite, and Postgres with BRUTOR_PG_TESTS=1.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.models.admin.retention import DataRetentionPolicy
from app.database.models.assurance_inbox import AssuranceInboxItem
from app.database.models.credential_sighting import (
    CredentialClientSighting,
    CredentialNetworkSighting,
    SightingGap,
)
from app.database.models.external_finding import ExternalFinding
from app.database.models.integration_source import IntegrationSource
from app.database.models.proxy_log import ProxyLog
from app.database.models.tenant import Tenant
from app.services.data_retention import sweeper
from tests.test_identity_policy_routes import harness_on

DAY = timedelta(days=1)


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    yield from harness_on(request.param, "sightings_retention")


def _now():
    return datetime.now(timezone.utc)


def _sightings(h, ref, *ages_days, tenant="t1"):
    """One network and one client sighting per age (days since last use)."""
    def fn(s):
        now = _now()
        for i, age in enumerate(ages_days):
            last = now - DAY * age
            s.add(CredentialNetworkSighting(
                tenant_id=tenant, credential_ref=ref, source_network=f"198.51.{i}.0/24", network_class="other",
                first_seen=last - DAY, last_seen=last, calls=1, noticed_at=last - DAY))
            s.add(CredentialClientSighting(
                tenant_id=tenant, credential_ref=ref, client_label=f"client-{i}/1",
                first_seen=last - DAY, last_seen=last, calls=1, noticed_at=last - DAY))

    h.seed(fn)


def _left(h, tenant="t1"):
    s = h.Factory()
    try:
        nets = sorted(r.source_network for r in s.query(CredentialNetworkSighting).filter_by(tenant_id=tenant))
        clients = sorted(r.client_label for r in s.query(CredentialClientSighting).filter_by(tenant_id=tenant))
        return nets, clients
    finally:
        s.close()


def _sweep(h, policy=None, tenant="t1", batch=sweeper.BATCH_SIZE):
    s = h.Factory()
    try:
        return sweeper.sweep_tenant(s, s.get(Tenant, tenant), policy or DataRetentionPolicy(), batch=batch)
    finally:
        s.close()


class TestSightingsRetention:
    def test_ninety_days_of_silence_without_any_policy(self, h):
        _sightings(h, "api_key:k1", 91, 89, 1)
        result = _sweep(h)
        assert result.errors == []
        assert result.sightings_deleted == 2
        assert _left(h) == (["198.51.1.0/24", "198.51.2.0/24"], ["client-1/1", "client-2/1"])

    def test_a_shorter_log_retention_is_the_horizon(self, h):
        _sightings(h, "api_key:k1", 31, 29)
        result = _sweep(h, DataRetentionPolicy(log_days=30))
        assert result.sightings_deleted == 2
        assert _left(h) == (["198.51.1.0/24"], ["client-1/1"])

    def test_a_longer_log_retention_never_keeps_them_past_ninety_days(self, h):
        _sightings(h, "api_key:k1", 120, 91, 60)
        _sweep(h, DataRetentionPolicy(log_days=365))
        assert _left(h) == (["198.51.2.0/24"], ["client-2/1"])

    def test_a_backlog_drains_in_batches_within_one_sweep(self, h):
        _sightings(h, "api_key:k1", *([100] * 7))
        result = _sweep(h, batch=2)
        assert result.sightings_deleted == 14 and "sightings" not in result.unconverged
        assert _left(h) == ([], [])

    def test_only_the_tenants_own_sightings(self, h):
        _sightings(h, "api_key:k1", 100)
        _sightings(h, "api_key:k2", 100, tenant="t2")
        _sweep(h)
        assert _left(h) == ([], [])
        assert _left(h, "t2") == (["198.51.0.0/24"], ["client-0/1"])

    def test_gaps_rescanned_past_the_horizon_go_with_them(self, h):
        def fn(s):
            now = _now()
            for gid, age, rescanned in (("gap-old", 100, True), ("gap-new", 10, True), ("gap-pending", 100, False)):
                at = now - DAY * age
                s.add(SightingGap(id=gid, tenant_id="t1", reason="channel_full", window_from=at, window_to=at,
                                  dropped=1, recorded_at=at, updated_at=at, rescanned_at=at if rescanned else None))

        h.seed(fn)
        result = _sweep(h)
        assert result.sighting_gaps_deleted == 1
        s = h.Factory()
        try:
            assert sorted(g.id for g in s.query(SightingGap).all()) == ["gap-new", "gap-pending"]
        finally:
            s.close()

    def test_the_scheduler_sweeps_a_tenant_without_a_policy(self, h, monkeypatch):
        from app.services.data_retention import scheduler

        _sightings(h, "api_key:k1", 100)
        monkeypatch.setattr(scheduler, "SessionLocal", h.Factory)
        results = scheduler.run_once()
        assert {r.tenant_id: r.sightings_deleted for r in results}.get("t1") == 2
        assert _left(h) == ([], [])


class TestExternalFindingsRetention:
    def _finding(self, h, fid, *, age_days, item_state):
        def fn(s):
            now = _now()
            if s.get(IntegrationSource, ("t1", "partner")) is None:
                s.add(IntegrationSource(tenant_id="t1", source_name="partner", updated_by="admin_t1"))
                s.flush()
            s.add(AssuranceInboxItem(
                id=f"inbox-{fid}", tenant_id="t1", category="external_finding", severity="warning",
                fingerprint=f"external_finding:partner:{fid}", title="t", evidence={"external_finding_id": fid},
                state=item_state, source="external:partner", health_exempt=True,
                disposition="fixed" if item_state == "resolved" else None,
                resolution_note="done" if item_state == "resolved" else None,
                resolved_at=now if item_state == "resolved" else None,
                resolved_by="admin_t1" if item_state == "resolved" else None,
            ))
            s.flush()
            at = now - DAY * age_days
            s.add(ExternalFinding(
                id=fid, tenant_id="t1", source="external:partner", external_id=fid, kind="other",
                severity_reported="warning", severity="warning", title="t", evidence={},
                received_count=1, first_received_at=at, last_received_at=at, inbox_item_id=f"inbox-{fid}",
            ))

        h.seed(fn)

    def test_old_findings_of_resolved_items_go_and_the_items_stay(self, h):
        self._finding(h, "xf-old-resolved", age_days=40, item_state="resolved")
        self._finding(h, "xf-old-open", age_days=40, item_state="open")
        self._finding(h, "xf-new-resolved", age_days=10, item_state="resolved")
        result = _sweep(h, DataRetentionPolicy(log_days=30))
        assert result.external_findings_deleted == 1
        s = h.Factory()
        try:
            assert sorted(x.id for x in s.query(ExternalFinding).all()) == ["xf-new-resolved", "xf-old-open"]
            assert s.get(AssuranceInboxItem, "inbox-xf-old-resolved") is not None
        finally:
            s.close()

    def test_without_a_log_retention_nothing_of_theirs_goes(self, h):
        self._finding(h, "xf-old-resolved", age_days=400, item_state="resolved")
        assert _sweep(h).external_findings_deleted == 0


class TestErasureOfTheAuditRowsNetwork:
    def test_the_network_and_label_go_and_the_class_stays(self, h):
        from app.api.v1.models.admin.data_erasure import DataErasureRequest
        from app.services.data_erasure import erase

        def fn(s):
            for rid, subject in (("plog-mine", "alice-sub"), ("plog-theirs", "bob-sub")):
                s.add(ProxyLog(
                    id=rid, tenant_id="t1", proxy_type="llm", end_user_session_id="sess", http_method="POST",
                    endpoint="/v1/chat", success=True, timestamp=_now(), subject_id=subject,
                    client_ip="52.94.76.10", user_agent="curl/8.7.1",
                    source_network="52.94.76.0/24", network_class="cloud", network_label="aws:eu-west-1",
                ))

        h.seed(fn)
        s = h.Factory()
        try:
            dry = erase(s, "t1", DataErasureRequest(subject_id="alice-sub", dry_run=True), requested_by="admin_t1")
            assert dry.counts["proxy_logs"] == 1
            s.commit()
            assert s.get(ProxyLog, "plog-mine").source_network == "52.94.76.0/24"
            erase(s, "t1", DataErasureRequest(subject_id="alice-sub"), requested_by="admin_t1")
            s.commit()
        finally:
            s.close()
        s = h.Factory()
        try:
            mine, theirs = s.get(ProxyLog, "plog-mine"), s.get(ProxyLog, "plog-theirs")
            assert (mine.client_ip, mine.source_network, mine.network_label) == (None, None, None)
            assert mine.network_class == "cloud" and mine.erased_at is not None
            assert (theirs.source_network, theirs.network_label) == ("52.94.76.0/24", "aws:eu-west-1")
        finally:
            s.close()
