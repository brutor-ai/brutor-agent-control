# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The network findings: where an API key is used from.

The core records, per tenant and credential, every network (/24 or /48) and
every client label a credential was used from (`credential_network_sightings`,
`credential_client_sightings`). The identity detector reads what is new and
raises three Assurance Inbox findings (category `identity`) for API keys:

  * **first seen network**: the key was used from a network it was not used
    from before. The key's first network is its baseline, not a finding.
  * **concurrent networks**: the key was used from two or more networks
    within ten minutes. Nothing suppresses it.
  * **first seen client**: the key was used by a client (`<product>/<major>`)
    it was not used by before. The first client is the baseline.

Severities: first-seen findings are `info` in development and `warning` in
production; concurrent networks are `warning` in development and `critical`
in production. Each item names the key, the AI System, the networks (or
clients) and their times, is deduplicated by fingerprint, and is raised once
per new fact however often the detector reads it.

Everything runs on SQLite and, with BRUTOR_PG_TESTS=1, on Postgres.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pytest

from app.database.models.api_key import APIKey
from app.database.models.assurance_inbox import AssuranceInboxItem
from app.database.models.credential_sighting import (
    CredentialClientSighting,
    CredentialNetworkSighting,
    IdentityDetectionCursor,
)
from app.services.assurance_inbox import AssuranceInboxService
from app.services.identity_detection import detector, findings
from tests.test_identity_policy_routes import _group, harness_on


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    yield from harness_on(request.param, "fx_d28_findings")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def key(h, kid, *, group=None, user_id=None, allowed_cidrs=None, tenant="t1"):
    def fn(s):
        s.add(APIKey(
            id=kid, tenant_id=tenant, name=f"key {kid}", key_hash=f"hash-{kid}", key_prefix="sk_x",
            scope="user" if user_id else "global", user_id=user_id, group_id=group,
            allowed_cidrs=allowed_cidrs,
            expires_at=_now() + timedelta(days=30) if allowed_cidrs else None,
        ))

    h.seed(fn)
    return f"api_key:{kid}"


def network(h, ref, net, *, first, last=None, noticed=None, cls="other", calls=1, expected=False, tenant="t1"):
    """A network sighting: `first`/`last`/`noticed` are minutes before now."""
    def fn(s):
        now = _now()
        s.merge(CredentialNetworkSighting(
            tenant_id=tenant, credential_ref=ref, source_network=net, network_class=cls,
            first_seen=now - timedelta(minutes=first),
            last_seen=now - timedelta(minutes=first if last is None else last),
            calls=calls,
            noticed_at=now - timedelta(minutes=first if noticed is None else noticed),
            expected_at=now if expected else None, expected_by="admin_t1" if expected else None,
        ))

    h.seed(fn)


def client(h, ref, label, *, first, last=None, noticed=None, tenant="t1"):
    def fn(s):
        now = _now()
        s.merge(CredentialClientSighting(
            tenant_id=tenant, credential_ref=ref, client_label=label,
            first_seen=now - timedelta(minutes=first),
            last_seen=now - timedelta(minutes=first if last is None else last),
            calls=1, noticed_at=now - timedelta(minutes=first if noticed is None else noticed),
        ))

    h.seed(fn)


def detect(h, tenant="t1"):
    s = h.Factory()
    try:
        counts = detector.detect_tenant(s, tenant)
        s.commit()
        return counts
    finally:
        s.close()


def items(h, *, state=None):
    s = h.Factory()
    try:
        q = s.query(AssuranceInboxItem).filter(AssuranceInboxItem.category == "identity")
        if state:
            q = q.filter(AssuranceInboxItem.state == state)
        return [i.to_dict() for i in q.order_by(AssuranceInboxItem.fingerprint, AssuranceInboxItem.first_seen_at).all()]
    finally:
        s.close()


def one(h, finding):
    found = [i for i in items(h) if i["evidence"].get("finding") == f"identity.{finding}"]
    assert len(found) == 1, found
    return found[0]


def nets(item):
    return [n["source_network"] for n in item["evidence"]["networks"]]


class TestFirstSeenNetwork:
    def test_the_first_network_is_the_baseline(self, h):
        ref = key(h, "k1")
        network(h, ref, "203.0.113.0/24", first=3)
        client(h, ref, "curl/8", first=3)
        detect(h)
        assert items(h) == []

    def test_a_second_network_is_a_finding(self, h):
        sid = _group(h, "sys-dev", ai_system=True, stage="approved")
        ref = key(h, "k1", group=sid)
        network(h, ref, "203.0.113.0/24", first=600, last=5, noticed=600)
        network(h, ref, "198.51.100.0/24", first=2)
        detect(h)
        item = one(h, "first_seen_network")
        assert item["category"] == "identity" and item["severity"] == "info"
        assert item["ai_system_id"] == sid
        assert item["fingerprint"] == f"identity:first_seen_network:{sid}:{ref}"
        ev = item["evidence"]
        assert ev["credential_ref"] == ref and ev["credential_class"] == "key"
        assert ev["api_key_id"] == "k1" and ev["agent_identity_id"] is None
        assert ev["stage"] == "approved" and ev["guarded_key"] is False
        assert nets(item) == ["198.51.100.0/24"]
        (n,) = ev["networks"]
        assert n["network_class"] == "other" and n["expected"] is False
        assert set(n) == {"source_network", "network_class", "network_label", "first_seen", "last_seen", "expected"}
        assert n["first_seen"].endswith("Z") and n["last_seen"].endswith("Z")
        assert set(ev) == {"finding", "credential_ref", "credential_class", "api_key_id", "agent_identity_id",
                           "stage", "lowered_floor", "guarded_key", "networks"}
        assert "k1" in item["title"] and "198.51.100.0/24" in item["title"]

    def test_an_expected_network_does_not_fire(self, h):
        ref = key(h, "k1")
        network(h, ref, "203.0.113.0/24", first=600, noticed=600)
        network(h, ref, "198.51.100.0/24", first=2, expected=True)
        detect(h)
        assert items(h) == []

    def test_what_was_noticed_before_the_cursor_is_not_read_again(self, h):
        ref = key(h, "k1")
        network(h, ref, "203.0.113.0/24", first=600, noticed=600)
        network(h, ref, "198.51.100.0/24", first=30)

        def cursor(s):
            s.add(IdentityDetectionCursor(
                tenant_id="t1", sightings_cursor=_now() - timedelta(minutes=5),
                logs_cursor=_now() - timedelta(minutes=5)))

        h.seed(cursor)
        detect(h)
        assert items(h) == []

    def test_the_cursor_advances(self, h):
        detect(h)
        s = h.Factory()
        try:
            row = s.get(IdentityDetectionCursor, "t1")
            at = row.sightings_cursor if row.sightings_cursor.tzinfo else row.sightings_cursor.replace(tzinfo=timezone.utc)
            assert _now() - at < timedelta(minutes=1)
        finally:
            s.close()

    def test_a_return_after_thirty_days_fires_again_unless_expected(self, h):
        ref = key(h, "k1")
        network(h, ref, "203.0.113.0/24", first=60 * 24 * 90, last=1, noticed=60 * 24 * 90)
        # Seen 80 days ago, silent since, back now: the core noticed it again.
        network(h, ref, "198.51.100.0/24", first=60 * 24 * 80, last=1, noticed=1)
        detect(h)
        assert nets(one(h, "first_seen_network")) == ["198.51.100.0/24"]


class TestConcurrentNetworks:
    def test_two_networks_within_ten_minutes(self, h):
        sid = _group(h, "sys-prod", ai_system=True, stage="active")
        ref = key(h, "k1", group=sid)
        network(h, ref, "203.0.113.0/24", first=900, last=1, noticed=900)
        network(h, ref, "198.51.100.0/24", first=900, last=2, noticed=900)
        detect(h)
        item = one(h, "concurrent_networks")
        assert item["severity"] == "critical"
        assert item["fingerprint"] == f"identity:concurrent_networks:{sid}:{ref}"
        assert sorted(nets(item)) == ["198.51.100.0/24", "203.0.113.0/24"]
        assert item["evidence"]["window_minutes"] == 10
        assert all(n["last_seen"] for n in item["evidence"]["networks"])

    def test_in_development_it_is_a_warning(self, h):
        sid = _group(h, "sys-dev", ai_system=True, stage="proposed")
        ref = key(h, "k1", group=sid)
        network(h, ref, "203.0.113.0/24", first=900, last=1, noticed=900)
        network(h, ref, "198.51.100.0/24", first=900, last=2, noticed=900)
        detect(h)
        assert one(h, "concurrent_networks")["severity"] == "warning"

    def test_a_move_from_one_network_to_another_is_not_concurrent(self, h):
        ref = key(h, "k1")
        network(h, ref, "203.0.113.0/24", first=900, last=30, noticed=900)
        network(h, ref, "198.51.100.0/24", first=900, last=1, noticed=900)
        detect(h)
        assert items(h) == []

    def test_the_same_facts_read_twice_raise_once(self, h):
        ref = key(h, "k1")
        network(h, ref, "203.0.113.0/24", first=900, last=1, noticed=900)
        network(h, ref, "198.51.100.0/24", first=900, last=2, noticed=900)
        detect(h)
        detect(h)
        assert one(h, "concurrent_networks")["occurrence_count"] == 1

    def test_rapid_alternation_counts_each_new_use_once(self, h):
        ref = key(h, "k1")
        network(h, ref, "203.0.113.0/24", first=900, last=4, noticed=900)
        network(h, ref, "198.51.100.0/24", first=900, last=3, noticed=900)
        detect(h)
        # The key keeps alternating: each tick sees newer last uses.
        network(h, ref, "203.0.113.0/24", first=900, last=2, noticed=900)
        detect(h)
        network(h, ref, "198.51.100.0/24", first=900, last=1, noticed=900)
        detect(h)
        detect(h)
        item = one(h, "concurrent_networks")
        assert item["occurrence_count"] == 3
        assert sorted(nets(item)) == ["198.51.100.0/24", "203.0.113.0/24"]

    def test_a_third_network_joins_the_open_item(self, h):
        ref = key(h, "k1")
        network(h, ref, "203.0.113.0/24", first=900, last=3, noticed=900)
        network(h, ref, "198.51.100.0/24", first=900, last=3, noticed=900)
        detect(h)
        network(h, ref, "192.0.2.0/24", first=900, last=1, noticed=900)
        detect(h)
        item = one(h, "concurrent_networks")
        assert item["occurrence_count"] == 2
        assert sorted(nets(item)) == ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]

    def test_resolving_it_as_expected_suppresses_nothing(self, h):
        ref = key(h, "k1")
        network(h, ref, "203.0.113.0/24", first=900, last=3, noticed=900)
        network(h, ref, "198.51.100.0/24", first=900, last=3, noticed=900)
        detect(h)
        resolve(h, one(h, "concurrent_networks")["id"], "expected")
        detect(h)
        assert len(items(h, state="open")) == 0, "no new use: nothing new to raise"
        network(h, ref, "198.51.100.0/24", first=900, last=1, noticed=900)
        detect(h)
        (fresh,) = items(h, state="open")
        assert fresh["evidence"]["finding"] == "identity.concurrent_networks"


class TestFirstSeenClient:
    def test_a_second_client_is_a_finding_and_the_first_is_not(self, h):
        sid = _group(h, "sys-prod", ai_system=True, stage="active")
        ref = key(h, "k1", group=sid)
        client(h, ref, "python-requests/2", first=600, noticed=600)
        client(h, ref, "curl/8", first=1)
        detect(h)
        item = one(h, "first_seen_client")
        assert item["severity"] == "warning"
        assert [c["client_label"] for c in item["evidence"]["client_labels"]] == ["curl/8"]
        assert item["fingerprint"] == f"identity:first_seen_client:{sid}:{ref}"


def resolve(h, item_id, disposition):
    s = h.Factory()
    try:
        item = s.get(AssuranceInboxItem, item_id)
        AssuranceInboxService().resolve(s, item, admin="admin_t1", disposition=disposition, note="checked")
        s.commit()
    finally:
        s.close()


class TestExpected:
    def test_expected_marks_the_networks_of_the_item(self, h):
        ref = key(h, "k1")
        network(h, ref, "203.0.113.0/24", first=600, noticed=600)
        network(h, ref, "198.51.100.0/24", first=2)
        detect(h)
        resolve(h, one(h, "first_seen_network")["id"], "expected")
        s = h.Factory()
        try:
            rows = {r.source_network: r for r in s.query(CredentialNetworkSighting).all()}
            assert rows["198.51.100.0/24"].expected_at is not None
            assert rows["198.51.100.0/24"].expected_by == "admin_t1"
            assert rows["203.0.113.0/24"].expected_at is None
        finally:
            s.close()

    def test_another_disposition_marks_nothing(self, h):
        ref = key(h, "k1")
        network(h, ref, "203.0.113.0/24", first=600, noticed=600)
        network(h, ref, "198.51.100.0/24", first=2)
        detect(h)
        resolve(h, one(h, "first_seen_network")["id"], "true_positive")
        s = h.Factory()
        try:
            assert all(r.expected_at is None for r in s.query(CredentialNetworkSighting).all())
        finally:
            s.close()

    def test_an_expected_client_is_marked(self, h):
        ref = key(h, "k1")
        client(h, ref, "python-requests/2", first=600, noticed=600)
        client(h, ref, "curl/8", first=1)
        detect(h)
        resolve(h, one(h, "first_seen_client")["id"], "expected")
        s = h.Factory()
        try:
            row = s.get(CredentialClientSighting, ("t1", ref, "curl/8"))
            assert row.expected_at is not None
        finally:
            s.close()


class TestDedupAndScope:
    def test_first_seen_read_twice_raises_once_and_a_new_network_merges(self, h):
        ref = key(h, "k1")
        network(h, ref, "203.0.113.0/24", first=600, noticed=600)
        network(h, ref, "198.51.100.0/24", first=3)
        detect(h)
        detect(h)
        assert one(h, "first_seen_network")["occurrence_count"] == 1
        network(h, ref, "192.0.2.0/24", first=1)
        detect(h)
        item = one(h, "first_seen_network")
        assert item["occurrence_count"] == 2
        assert nets(item) == ["192.0.2.0/24", "198.51.100.0/24"], "newest first"

    def test_a_key_of_no_ai_system_is_an_estate_item(self, h):
        ref = key(h, "k1", user_id=901)
        network(h, ref, "203.0.113.0/24", first=900, last=1, noticed=900)
        network(h, ref, "198.51.100.0/24", first=900, last=1, noticed=900)
        detect(h)
        item = one(h, "concurrent_networks")
        assert item["ai_system_id"] is None
        assert item["fingerprint"] == f"identity:concurrent_networks:none:{ref}"
        assert item["severity"] == "warning"

    def test_the_nearest_ai_system_up_the_chain(self, h):
        sid = _group(h, "sys-a", ai_system=True, stage="active")
        team = _group(h, "team-a", parent=sid)
        ref = key(h, "k1", group=team)
        network(h, ref, "203.0.113.0/24", first=900, last=1, noticed=900)
        network(h, ref, "198.51.100.0/24", first=900, last=1, noticed=900)
        detect(h)
        assert one(h, "concurrent_networks")["ai_system_id"] == sid

    def test_workload_credentials_raise_nothing(self, h):
        ref = "token:idp-a:spiffe://example.org/agent"
        network(h, ref, "203.0.113.0/24", first=900, last=1, noticed=900)
        network(h, ref, "198.51.100.0/24", first=900, last=1, noticed=900)
        network(h, ref, "192.0.2.0/24", first=1)
        detect(h)
        assert items(h) == []

    def test_another_tenant_is_not_read(self, h):
        ref = key(h, "k2", tenant="t2")
        network(h, ref, "203.0.113.0/24", first=900, last=1, noticed=900, tenant="t2")
        network(h, ref, "198.51.100.0/24", first=900, last=1, noticed=900, tenant="t2")
        detect(h, "t1")
        assert items(h) == []
        detect(h, "t2")
        assert one(h, "concurrent_networks")["evidence"]["credential_ref"] == ref

    def test_no_full_address_in_any_evidence(self, h):
        sid = _group(h, "sys-p", ai_system=True, stage="active")
        ref = key(h, "k1", group=sid)
        network(h, ref, "203.0.113.0/24", first=900, last=1, noticed=900)
        network(h, ref, "2001:db8:aa::/48", first=900, last=1, noticed=900)
        network(h, ref, "198.51.100.0/24", first=1)
        client(h, ref, "python-requests/2", first=600, noticed=600)
        client(h, ref, "curl/8", first=1)
        detect(h)
        assert {i["evidence"]["finding"] for i in items(h)} == {
            "identity.first_seen_network", "identity.concurrent_networks", "identity.first_seen_client"}
        for item in items(h):
            for text in [item["title"], *_strings(item["evidence"])]:
                assert _host_addresses(text) == [], text


def _host_addresses(text: str):
    """Every token of `text` that is a single address rather than a network."""
    import ipaddress

    found = []
    for token in re.split(r"[\s,;'\"()\[\]{}]+", text):
        token = token.strip(".:")
        try:
            ipaddress.ip_address(token)
        except ValueError:
            continue
        found.append(token)
    return found


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


class TestFingerprint:
    def test_a_long_reference_is_hashed(self):
        ref = "api_key:" + "x" * 600
        fp = findings.fingerprint(findings.CONCURRENT_NETWORKS, "sys-1", ref)
        assert len(fp) <= 512
        assert re.fullmatch(r"identity:concurrent_networks:sys-1:sha256:[0-9a-f]{64}", fp)

    def test_a_short_reference_is_kept(self):
        assert findings.fingerprint(findings.FIRST_SEEN_CLIENT, None, "api_key:k") == (
            "identity:first_seen_client:none:api_key:k")

    @pytest.mark.parametrize("finding, production, want", [
        (findings.FIRST_SEEN_NETWORK, False, "info"),
        (findings.FIRST_SEEN_NETWORK, True, "warning"),
        (findings.FIRST_SEEN_CLIENT, False, "info"),
        (findings.FIRST_SEEN_CLIENT, True, "warning"),
        (findings.CONCURRENT_NETWORKS, False, "warning"),
        (findings.CONCURRENT_NETWORKS, True, "critical"),
    ])
    def test_the_severities(self, finding, production, want):
        assert findings.severity(finding, production=production) == want


class TestIdentityTabAndReport:
    def _setup(self, h):
        from tests.test_identity_policy_routes import _exception

        sid = _group(h, "sys-t", ai_system=True, stage="active", tier="limited")
        _exception(h, sid)
        team = _group(h, "team-t", parent=sid)
        nested = _group(h, "sys-nested", parent=sid, ai_system=True, stage="approved")
        ref = key(h, "kt", group=team, allowed_cidrs=["203.0.113.0/28"])
        other = key(h, "kn", group=nested)
        network(h, ref, "203.0.113.0/24", first=900, last=1, noticed=900)
        network(h, ref, "10.4.4.0/24", first=2, last=1, cls="private")
        client(h, ref, "python-requests/2", first=900, last=1, noticed=900)
        network(h, other, "192.0.2.0/24", first=10)
        detect(h)
        return sid, ref

    def test_the_networks_route(self, h):
        sid, ref = self._setup(h)
        r = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/networks", headers=h.headers())
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["total"] == 1
        (item,) = body["items"]
        assert item["credential_ref"] == ref and item["api_key_id"] == "kt" and item["bound"] is True
        assert sorted(n["source_network"] for n in item["networks"]) == ["10.4.4.0/24", "203.0.113.0/24"]
        assert {n["network_class"] for n in item["networks"]} == {"private", "other"}
        assert [c["client_label"] for c in item["client_labels"]] == ["python-requests/2"]
        assert (item["networks_total"], item["client_labels_total"]) == (2, 1)

    def test_the_networks_route_says_how_many_networks_its_latest_twenty_are_of(self, h):
        """Each credential shows its 20 newest networks and clients; it says
        how many it was used from, never twenty as if they were all."""
        sid, ref = self._setup(h)
        for i in range(25):
            network(h, ref, f"198.51.{i}.0/24", first=30 + i, last=20 + i)
        r = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/networks", headers=h.headers())
        (item,) = r.json()["items"]
        assert len(item["networks"]) == 20 and item["networks_total"] == 27

    def test_the_summary(self, h):
        sid, _ = self._setup(h)
        r = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/summary", headers=h.headers())
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["networks"] == {"distinct": 2, "by_class": {"other": 1, "private": 1}}
        assert body["open_findings"] == {
            "below_policy": 0, "key_in_production": 0, "first_seen_network": 1, "concurrent_networks": 1,
            "first_seen_client": 0, "external": 0}
        assert body["network_findings_guarded"] is True

    def test_the_summary_counts_every_finding_and_the_partners(self, h):
        from app.services.assurance_inbox import AssuranceInboxService

        sid, ref = self._setup(h)

        def fn(s):
            from app.database.models.integration_source import IntegrationSource

            s.add(IntegrationSource(tenant_id="t1", source_name="acme-sec", updated_by="admin_t1"))
            s.flush()
            svc = AssuranceInboxService()
            for finding in ("below_policy", "key_in_production"):
                svc.raise_item(s, tenant_id="t1", ai_system_id=sid, category="identity", severity="warning",
                               fingerprint=findings.fingerprint(f"identity.{finding}", sid, ref), title="t",
                               evidence={"finding": f"identity.{finding}", "credential_ref": ref})
            svc.raise_item(s, tenant_id="t1", ai_system_id=sid, category="external_finding", severity="warning",
                           fingerprint="external_finding:acme-sec:x1", title="t", source="external:acme-sec",
                           health_exempt=True, evidence={})

        h.seed(fn)
        body = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/summary", headers=h.headers()).json()
        assert body["open_findings"] == {
            "below_policy": 1, "key_in_production": 1, "first_seen_network": 1, "concurrent_networks": 1,
            "first_seen_client": 0, "external": 1}

    def test_the_networks_route_lists_the_systems_workload_credentials(self, h):
        from app.database.models.agent_identity import AgentIdentity, ResourceGroupAgentMember
        from app.database.models.idp_server import IdPServer

        sid, _ = self._setup(h)

        def fn(s):
            s.add(IdPServer(id="idp-spf", tenant_id="t1", name="S", issuer="spiffe://prod.example.org",
                            type="manual", protocol="oidc", workload_kind="spiffe",
                            spiffe_trust_domain="prod.example.org"))
            s.flush()
            s.add(AgentIdentity(id="agid-w", tenant_id="t1", name="w", idp_server_id="idp-a", idp_subject="svc-w"))
            s.add(AgentIdentity(id="agid-x", tenant_id="t1", name="x", idp_server_id="idp-spf",
                                idp_subject="spiffe://prod.example.org/ns/a"))
            s.flush()
            s.add(ResourceGroupAgentMember(tenant_id="t1", agent_id="agid-w", group_id="team-t"))
            s.add(ResourceGroupAgentMember(tenant_id="t1", agent_id="agid-x", group_id=sid))

        h.seed(fn)
        network(h, "token:idp-a:svc-w", "192.0.2.0/24", first=3)
        network(h, "x509:spiffe://prod.example.org/ns/a", "198.51.100.0/24", first=4, cls="cloud")
        # A token of the nested system's agent is not this system's.
        body = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/networks", headers=h.headers()).json()
        by_ref = {i["credential_ref"]: i for i in body["items"]}
        assert set(by_ref) == {"api_key:kt", "token:idp-a:svc-w", "x509:spiffe://prod.example.org/ns/a"}
        token = by_ref["token:idp-a:svc-w"]
        assert token["credential_class"] == "workload" and token["agent_identity_id"] == "agid-w"
        assert token["api_key_id"] is None and token["bound"] is None
        assert by_ref["x509:spiffe://prod.example.org/ns/a"]["networks"][0]["network_class"] == "cloud"
        assert body["total"] == 3

    def test_the_credentials_route_counts_networks_and_names_the_last_class(self, h):
        import uuid

        from app.database.models.proxy_log import ProxyLog

        sid, ref = self._setup(h)

        def fn(s):
            now = _now()
            for minutes, net, cls in ((30, "203.0.113.0/24", "other"), (20, "10.4.4.0/24", "private"),
                                      (10, "203.0.113.0/24", "other"), (5, None, None)):
                s.add(ProxyLog(
                    id=f"plog-{uuid.uuid4().hex[:12]}", tenant_id="t1", proxy_type="llm", http_method="POST",
                    endpoint="/v1/chat/completions", success=True, end_user_session_id="sess",
                    timestamp=now - timedelta(minutes=minutes), credential_kind="api_key", credential_ref=ref,
                    credential_assurance="bound_key", credential_policy_outcome="met", resource_group_id="team-t",
                    source_network=net, network_class=cls, client_ip=None if net is None else "10.4.4.4",
                ))

        h.seed(fn)
        body = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/credentials", headers=h.headers()).json()
        (item,) = body["items"]
        assert item["networks"] == 2
        assert item["last_network_class"] is None
        assert item["calls"] == 4

    def test_the_report_section(self, h):
        import jsonschema

        from app.database.models.resource_group import ResourceGroup
        from app.services.ai_system_assurance import build_report
        from app.standards import REPORT_SPEC, load_schema

        sid, ref = self._setup(h)
        s = h.Factory()
        try:
            report = build_report(s, s.get(ResourceGroup, sid), period_hours=72)
        finally:
            s.close()
        section = report["identity_assurance"]
        found = section["findings"]
        assert found["by_finding"]["concurrent_networks"]["raised"] == 1
        assert found["by_finding"]["first_seen_network"]["open"] == 1
        assert found["by_finding"]["first_seen_client"] == {
            "raised": 0, "open": 0,
            "resolved": {"true_positive": 0, "false_positive": 0, "expected": 0, "fixed": 0}}
        assert {i["finding"] for i in found["open"]} == {
            "identity.concurrent_networks", "identity.first_seen_network"}
        assert all(i["guarded_key"] is True and i["credential_ref"] == ref for i in found["open"])
        assert section["network_findings_guardrail"] == {
            "applies": True,
            "statement": "Network findings run for every network-bound key of this system in production "
                         "and cannot be switched off.",
        }
        jsonschema.validate(report, load_schema(REPORT_SPEC))

    def test_a_system_without_a_lowered_floor(self, h):
        from app.database.models.resource_group import ResourceGroup
        from app.services.ai_system_assurance import build_report

        sid = _group(h, "sys-plain", ai_system=True, stage="approved")
        s = h.Factory()
        try:
            section = build_report(s, s.get(ResourceGroup, sid), period_hours=72)["identity_assurance"]
        finally:
            s.close()
        assert section["network_findings_guardrail"]["applies"] is False
        assert section["findings"]["open"] == []


def test_a_new_network_is_found_however_many_known_ones_were_used_since(h):
    """Detection read the credential's 100 most recently used sightings: a
    new network behind 100 expected ones in use was never raised. It reads
    every sighting noticed since the last pass or used within the window."""
    sid = _group(h, "sys-many", ai_system=True, stage="approved")
    ref = key(h, "k-many", group=sid)
    network(h, ref, "203.0.113.0/24", first=900, last=1, noticed=900)  # the baseline
    for i in range(110):
        network(h, ref, f"10.{i // 250}.{i % 250}.0/24", first=800, last=1, noticed=800, cls="private",
                expected=True)
    network(h, ref, "198.51.100.0/24", first=3, last=2, noticed=3)  # new, used just before the others
    detect(h)
    assert nets(one(h, "first_seen_network")) == ["198.51.100.0/24"]
