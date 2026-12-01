# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Network-bound API keys over HTTP.

What is worth defending:

  * **`allowed_cidrs` is checked on create and edit**, every problem named
    (422 `allowed_cidrs_invalid`), stored in canonical form; null clears
    it, `[]` is refused.
  * **A group whose policy requires `bound_key` gets only bound keys**: a
    key without networks or without an expiry is refused at mint, and an
    edit may not strip either (422 `key_network_binding_required`).
  * **A lowered production floor (a gate exception, the tenant setting)
    takes only narrow ranges** (422 `allowed_cidrs_too_wide`, with the
    tenant's minimum lengths), and caps the key at 90 days.
  * **Above `bound_key` a key is still refused** (an `active` system
    without an exception).
  * **The key list says what each key can reach** (`reachable_level`), its
    networks, its rotation and where it was last used.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from app.database.models.api_key import APIKey
from tests.test_identity_policy_routes import (
    DEV_DEFAULT,
    _exception,
    _group,
    harness_on,
    _in_days,
    _mint,
    _network_bound,
    _now,
)

BOUND = dict(DEV_DEFAULT, mode="enforce", min_assurance="bound_key", allow_user_keys=False)


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    yield from harness_on(request.param, "p2_s5_keys")


@pytest.fixture()
def hp():
    """Postgres only: the key list reads `is_valid`, which compares the
    stored expiry with an aware clock, and SQLite hands it back naive."""
    yield from harness_on("postgres", "p2_s5_keys")


def _patch(h, key_id, body):
    return h.client.patch(f"/v1/admin/resource-groups/api-keys/{key_id}", json=body, headers=h.headers())


def _keys(h, gid):
    r = h.client.get(f"/v1/admin/resource-groups/{gid}/api-keys", headers=h.headers())
    assert r.status_code == 200, r.text
    return {k["id"]: k for k in r.json()["keys"]}


def _stored(h, key_id):
    s = h.Factory()
    try:
        return s.get(APIKey, key_id)
    finally:
        s.close()


class TestAllowedCidrs:
    def test_a_key_is_bound_on_create_and_stored_canonically(self, h):
        gid = _group(h, "rg-dev")
        r = _mint(h, gid, allowed_cidrs=["10.1.2.0/24", "2001:DB8::/48"], expires_at=_in_days(30))
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["allowed_cidrs"] == ["10.1.2.0/24", "2001:db8::/48"]
        assert body["reachable_level"] == "bound_key"
        assert _stored(h, body["id"]).allowed_cidrs == ["10.1.2.0/24", "2001:db8::/48"]

    def test_every_problem_is_named(self, h):
        gid = _group(h, "rg-bad")
        r = _mint(h, gid, allowed_cidrs=["10.1.2.7/24", "office", "10.1.2.0/24", "10.1.2.0/24"])
        assert r.status_code == 422, r.text
        detail = r.json()["detail"]
        assert detail["code"] == "allowed_cidrs_invalid"
        assert detail["entries"] == [
            {"index": 0, "value": "10.1.2.7/24", "problem": "host_bits_set"},
            {"index": 1, "value": "office", "problem": "not_a_cidr"},
            {"index": 3, "value": "10.1.2.0/24", "problem": "duplicate"},
        ]

    def test_an_empty_list_is_refused_and_null_is_not_bound(self, h):
        gid = _group(h, "rg-empty")
        r = _mint(h, gid, allowed_cidrs=[])
        assert r.status_code == 422
        assert r.json()["detail"]["entries"] == [{"index": None, "value": None, "problem": "empty"}]
        r = _mint(h, gid, allowed_cidrs=None)
        assert r.status_code == 201, r.text
        assert r.json()["allowed_cidrs"] is None
        assert r.json()["reachable_level"] == "key"

    def test_an_edit_sets_and_clears_the_binding(self, hp):
        gid = _group(hp, "rg-edit")
        key_id = _mint(hp, gid, expires_at=_in_days(10)).json()["id"]
        r = _patch(hp, key_id, {"allowed_cidrs": ["192.0.2.0/28"]})
        assert r.status_code == 200, r.text
        assert _stored(hp, key_id).allowed_cidrs == ["192.0.2.0/28"]
        assert _keys(hp, gid)[key_id]["reachable_level"] == "bound_key"
        r = _patch(hp, key_id, {"allowed_cidrs": ["10.0.0.0/7"]})
        assert r.status_code == 422
        assert r.json()["detail"]["entries"][0]["problem"] == "prefix_out_of_range"
        r = _patch(hp, key_id, {"allowed_cidrs": None})
        assert r.status_code == 200, r.text
        assert _stored(hp, key_id).allowed_cidrs is None
        # Not sent: left alone.
        _patch(hp, key_id, {"allowed_cidrs": ["192.0.2.0/28"]})
        assert _patch(hp, key_id, {"name": "renamed"}).status_code == 200
        assert _stored(hp, key_id).allowed_cidrs == ["192.0.2.0/28"]


class TestBindingRequired:
    def test_a_bound_key_policy_mints_only_bound_keys(self, h):
        gid = _group(h, "rg-bound", policy=BOUND)
        for body in ({}, {"allowed_cidrs": ["10.1.2.0/24"]}, {"expires_at": _in_days(10)}):
            r = _mint(h, gid, **body)
            assert r.status_code == 422, (body, r.text)
            assert r.json()["detail"]["code"] == "key_network_binding_required", body
        r = _mint(h, gid, allowed_cidrs=["10.1.2.0/24"], expires_at=_in_days(10))
        assert r.status_code == 201, r.text
        assert r.json()["reachable_level"] == "bound_key"

    def test_an_edit_may_not_strip_the_binding(self, h):
        gid = _group(h, "rg-bound2", policy=BOUND)
        key_id = _mint(h, gid, allowed_cidrs=["10.1.2.0/24"], expires_at=_in_days(10)).json()["id"]
        for body in ({"allowed_cidrs": None}, {"expires_at": None}):
            r = _patch(h, key_id, body)
            assert r.status_code == 422, (body, r.text)
            assert r.json()["detail"]["code"] == "key_network_binding_required"
        assert _patch(h, key_id, {"allowed_cidrs": ["10.9.0.0/16"]}).status_code == 200
        assert _patch(h, key_id, {"name": "still-bound"}).status_code == 200

    def test_audit_mode_does_not_require_the_binding(self, h):
        gid = _group(h, "rg-audit", policy=dict(BOUND, mode="audit"))
        assert _mint(h, gid).status_code == 201

    def test_above_bound_key_a_key_is_still_refused(self, h):
        sid = _group(h, "sys-live", ai_system=True, stage="active")
        r = _mint(h, sid, allowed_cidrs=["10.1.2.16/28"], expires_at=_in_days(10))
        assert r.status_code == 422
        assert r.json()["detail"]["code"] == "key_refused_by_identity_policy"


class TestLoweredFloor:
    @pytest.mark.parametrize("lowering", ["exception", "tenant_setting"])
    def test_a_lowered_floor_takes_narrow_bound_keys_within_90_days(self, h, lowering):
        sid = _group(h, f"sys-{lowering}", ai_system=True, stage="active", tier="limited")
        if lowering == "exception":
            _exception(h, sid)
        else:
            _network_bound(h)
        r = _mint(h, sid, allowed_cidrs=["10.1.2.0/24"], expires_at=_in_days(30))
        assert r.status_code == 422, r.text
        detail = r.json()["detail"]
        assert detail["code"] == "allowed_cidrs_too_wide"
        assert detail["entries"] == ["10.1.2.0/24"]
        assert detail["min_ipv4_prefix_length"] == 28 and detail["min_ipv6_prefix_length"] == 64
        flag = "lowered_by_exception" if lowering == "exception" else "lowered_by_tenant_setting"
        assert detail["sources"]["min_assurance"][flag] is True

        r = _mint(h, sid, allowed_cidrs=["10.1.2.16/28", "2001:db8:1:2::/64"], expires_at=_in_days(91))
        assert r.json()["detail"]["code"] == "key_expiry_exceeds_ceiling"
        r = _mint(h, sid, allowed_cidrs=["10.1.2.16/28", "2001:db8:1:2::/64"], expires_at=_in_days(89))
        assert r.status_code == 201, r.text
        assert r.json()["reachable_level"] == "bound_key"
        r = _mint(h, sid, access_mode="user", user_id=901, allowed_cidrs=["10.1.2.16/28"],
                  expires_at=_in_days(10))
        assert r.json()["detail"]["code"] == "user_key_not_allowed"

    def test_the_tenant_minimum_lengths_apply(self, h):
        sid = _group(h, "sys-min", ai_system=True, stage="active")
        _network_bound(h, {"min_ipv4_prefix_length": 30})
        r = _mint(h, sid, allowed_cidrs=["10.1.2.16/29"], expires_at=_in_days(10))
        assert r.json()["detail"]["code"] == "allowed_cidrs_too_wide"
        assert r.json()["detail"]["min_ipv4_prefix_length"] == 30
        assert _mint(h, sid, allowed_cidrs=["10.1.2.16/30"], expires_at=_in_days(10)).status_code == 201

    def test_a_wide_key_minted_in_development_reaches_only_key_in_production(self, hp):
        sid = _group(hp, "sys-promo", ai_system=True, stage="approved")
        key_id = _mint(hp, sid, allowed_cidrs=["10.1.0.0/16"], expires_at=_in_days(30)).json()["id"]
        assert _keys(hp, sid)[key_id]["reachable_level"] == "bound_key"
        s = hp.Factory()
        try:
            from app.database.models.resource_group import ResourceGroup

            s.get(ResourceGroup, sid).lifecycle_stage = "active"
            s.commit()
        finally:
            s.close()
        _exception(hp, sid)
        assert _keys(hp, sid)[key_id]["reachable_level"] == "key"

    def test_a_high_risk_system_is_never_lowered(self, h):
        sid = _group(h, "sys-hr", ai_system=True, stage="active", tier="high")
        _network_bound(h)
        r = _mint(h, sid, allowed_cidrs=["10.1.2.16/28"], expires_at=_in_days(10))
        assert r.json()["detail"]["code"] == "key_refused_by_identity_policy"


class TestKeyList:
    def test_the_list_carries_the_binding_rotation_and_last_use(self, hp):
        gid = _group(hp, "rg-list", policy=dict(DEV_DEFAULT, max_key_ttl_days=30))
        bound = _mint(hp, gid, allowed_cidrs=["10.1.2.0/24"], expires_at=_in_days(20)).json()["id"]
        plain = _mint(hp, gid, expires_at=_in_days(20)).json()["id"]
        s = hp.Factory()
        try:
            row = s.get(APIKey, bound)
            row.last_used_ip = "10.1.2.7"
            row.last_used_network = "10.1.2.0/24"
            s.commit()
        finally:
            s.close()
        keys = _keys(hp, gid)
        assert keys[bound]["allowed_cidrs"] == ["10.1.2.0/24"]
        assert keys[bound]["reachable_level"] == "bound_key"
        assert keys[bound]["last_used_ip"] == "10.1.2.7"
        assert keys[bound]["last_used_network"] == "10.1.2.0/24"
        assert keys[bound]["rotated_from_id"] is None and keys[bound]["rotation_overlap_until"] is None
        assert keys[plain]["reachable_level"] == "key"

    def test_the_list_says_the_class_of_the_last_used_network(self, hp):
        from datetime import datetime, timezone

        from app.database.models.credential_sighting import CredentialNetworkSighting

        gid = _group(hp, "rg-class", policy=dict(DEV_DEFAULT, max_key_ttl_days=30))
        seen = _mint(hp, gid, expires_at=_in_days(20)).json()["id"]
        unsighted = _mint(hp, gid, expires_at=_in_days(20)).json()["id"]
        unused = _mint(hp, gid, expires_at=_in_days(20)).json()["id"]
        at = datetime(2026, 11, 23, 12, 0, tzinfo=timezone.utc)
        s = hp.Factory()
        try:
            for key_id, network in ((seen, "203.0.113.0/24"), (unsighted, "198.51.100.0/24")):
                row = s.get(APIKey, key_id)
                row.last_used_ip = network.replace("0/24", "9")
                row.last_used_network = network
            tenant = s.get(APIKey, seen).tenant_id
            # The key's sighting of its last network, another of an older
            # network, and the second key's sighting of a network it did not
            # use last: only the first is its last network's class.
            for ref, network, cls in (
                (f"api_key:{seen}", "203.0.113.0/24", "cloud"),
                (f"api_key:{seen}", "10.0.0.0/24", "private"),
                (f"api_key:{unsighted}", "192.0.2.0/24", "other"),
            ):
                s.add(CredentialNetworkSighting(
                    tenant_id=tenant, credential_ref=ref, source_network=network, network_class=cls,
                    first_seen=at, last_seen=at, calls=1, noticed_at=at,
                ))
            s.commit()
        finally:
            s.close()
        keys = _keys(hp, gid)
        assert keys[seen]["last_used_network_class"] == "cloud"
        assert keys[unsighted]["last_used_network_class"] is None
        assert keys[unused]["last_used_network_class"] is None

    def test_an_expiry_beyond_a_tightened_ceiling_reaches_only_key(self, hp):
        gid = _group(hp, "rg-tight")
        key_id = _mint(hp, gid, allowed_cidrs=["10.1.2.0/24"], expires_at=_in_days(60)).json()["id"]
        assert _keys(hp, gid)[key_id]["reachable_level"] == "bound_key"
        r = hp.client.put(f"/v1/admin/resource-groups/{gid}/identity-policy",
                         json={"policy": dict(DEV_DEFAULT, max_key_ttl_days=30)}, headers=hp.headers())
        assert r.status_code == 200, r.text
        assert _keys(hp, gid)[key_id]["reachable_level"] == "key"
        assert _now() + timedelta(days=59) < _stored(hp, key_id).expires_at.replace(tzinfo=_now().tzinfo)
