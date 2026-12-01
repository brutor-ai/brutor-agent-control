# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The tenant setting "network-bound keys accepted in production"
(`network_bound_keys_in_production` on `/v1/admin/tenants/current`).

What is worth defending:

  * **Off by default; on, it lowers every production floor that is not high
    risk to `bound_key`** (90-day keys, never personal keys), and the
    source says so. An explicit stricter policy still wins; a development
    system is unchanged.
  * **Only narrower than the defaults** (/28, /64), refused otherwise with
    one code; `enabled_at` and `enabled_by` are the server's, kept while the
    lengths stay the same.
  * **Its own permission** (`identity_policy:manage`) besides the route's.
  * **Audited twice**: the tenant update's entry and its own action with
    before and after.
"""

from __future__ import annotations

import pytest

from app.core.admin_user.permissions import Permission
from tests.test_identity_policy_routes import DEV_DEFAULT, _audit_rows, _get, _group, _network_bound, harness_on

SETTING = "network_bound_keys_in_production"


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    yield from harness_on(request.param, "p2_s5_setting")


def _patch(h, value, headers=None):
    return h.client.patch("/v1/admin/tenants/current", json={SETTING: value}, headers=headers or h.headers())


def _current(h):
    r = h.client.get("/v1/admin/tenants/current", headers=h.headers())
    assert r.status_code == 200, r.text
    return r.json()[SETTING]


class TestTheSetting:
    def test_it_is_off_by_default(self, h):
        assert _current(h) is None

    def test_on_it_is_stored_with_who_and_when(self, h):
        r = _patch(h, {})
        assert r.status_code == 200, r.text
        stored = r.json()[SETTING]
        assert stored["min_ipv4_prefix_length"] == 28 and stored["min_ipv6_prefix_length"] == 64
        assert stored["enabled_by"] == "admin_t1" and stored["enabled_at"]
        assert _current(h) == stored

    def test_the_same_lengths_keep_who_and_when(self, h):
        first = _patch(h, {"min_ipv4_prefix_length": 30}).json()[SETTING]
        again = _patch(h, {"min_ipv4_prefix_length": 30, "min_ipv6_prefix_length": 64}).json()[SETTING]
        assert again == first
        changed = _patch(h, {"min_ipv4_prefix_length": 32}).json()[SETTING]
        assert changed["min_ipv4_prefix_length"] == 32
        assert changed["enabled_at"] >= first["enabled_at"]
        assert len(_audit_rows(h, "tenant.network_bound_keys_in_production.update")) == 2

    def test_off_again(self, h):
        _patch(h, {})
        r = _patch(h, None)
        assert r.status_code == 200, r.text
        assert r.json()[SETTING] is None and _current(h) is None

    @pytest.mark.parametrize("value", [
        {"min_ipv4_prefix_length": 24},
        {"min_ipv6_prefix_length": 48},
        {"min_ipv4_prefix_length": 33},
        {"min_ipv4_prefix_length": "28"},
        {"min_ipv6_prefix_length": True},
        {"trusted": True},
        {"enabled_at": "2026-01-01T00:00:00Z"},
        {"enabled_by": "someone"},
        [28, 64],
        "on",
    ])
    def test_a_value_it_does_not_take_is_refused_with_one_code(self, h, value):
        r = _patch(h, value)
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["code"] == "network_bound_setting_invalid"
        assert _current(h) is None

    def test_it_needs_identity_policy_manage(self, h):
        only_config = h.limited_headers("t1", [Permission.GATEWAY_CONFIG_UPDATE])
        r = _patch(h, {}, only_config)
        assert r.status_code == 403, r.text
        assert r.json()["detail"]["code"] == "permission_denied"
        assert r.json()["detail"]["permission"] == "identity_policy:manage"
        assert _current(h) is None

    def test_both_audit_entries(self, h):
        _patch(h, {})
        (own,) = _audit_rows(h, "tenant.network_bound_keys_in_production.update")
        assert own.details["before"] is None
        assert own.details["after"]["min_ipv4_prefix_length"] == 28
        updates = _audit_rows(h, "tenant_update")
        assert any(SETTING in (r.details or {}).get("changes", {}) for r in updates)


class TestResolution:
    def test_it_lowers_a_production_floor_and_names_itself(self, h):
        sid = _group(h, "sys-on", ai_system=True, stage="active", tier="limited")
        child = _group(h, "rg-on-child", parent=sid)
        _network_bound(h)
        for gid in (sid, child):
            body = _get(h, gid).json()
            assert body["effective"]["min_assurance"] == "bound_key"
            assert body["effective"]["max_key_ttl_days"] == 90
            assert body["effective"]["allow_user_keys"] is False
            assert body["sources"]["min_assurance"]["lowered_by_tenant_setting"] is True
            assert "lowered_by_exception" not in body["sources"]["min_assurance"]

    def test_not_a_development_system_nor_a_high_risk_one(self, h):
        dev = _group(h, "sys-dev", ai_system=True, stage="approved")
        hr = _group(h, "sys-hr", ai_system=True, stage="active", tier="high")
        _network_bound(h)
        assert _get(h, dev).json()["effective"] == DEV_DEFAULT
        body = _get(h, hr).json()
        assert body["effective"]["min_assurance"] == "workload_pop"
        assert "lowered_by_tenant_setting" not in body["sources"]["mode"]

    def test_an_explicit_stricter_policy_still_wins(self, h):
        strict = dict(DEV_DEFAULT, mode="enforce", min_assurance="workload", allow_user_keys=False,
                      max_key_ttl_days=30)
        sid = _group(h, "sys-ex", ai_system=True, stage="active", policy=strict)
        _network_bound(h)
        body = _get(h, sid).json()
        assert body["effective"]["min_assurance"] == "workload"
        assert body["effective"]["max_key_ttl_days"] == 30
        assert body["sources"]["min_assurance"]["kind"] == "explicit"

    def test_turning_it_off_restores_the_floor(self, h):
        sid = _group(h, "sys-off", ai_system=True, stage="active")
        _network_bound(h)
        _patch(h, None)
        assert _get(h, sid).json()["effective"]["min_assurance"] == "workload"
