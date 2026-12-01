# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Rotating an API key: `POST /v1/admin/resource-groups/api-keys/{key_id}/rotate`.

What is worth defending:

  * **The successor is the same key with a new secret**: every binding is
    copied (name, scope, group, agent, user, skills, networks), it points at
    its predecessor, and its secret is shown once.
  * **The predecessor ends with the overlap**, never later than it would
    have ended anyway; nothing else about it changes.
  * **A rotation cannot mint what a create could not**: the successor is
    held to the group's identity policy as a new key.
  * **One rotation at a time**, and never of a key that no longer works or
    of the platform's own key.
  * **Audited** with both ids.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.database.models.api_key import APIKey
from tests.test_identity_policy_routes import (
    harness_on,
    DEV_DEFAULT,
    _audit_rows,
    _group,
    _in_days,
    _mint,
    _now,
)


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    yield from harness_on(request.param, "p2_s5_rotation")


def _rotate(h, key_id, **body):
    return h.client.post(f"/v1/admin/resource-groups/api-keys/{key_id}/rotate", json=body, headers=h.headers())


def _row(h, key_id):
    s = h.Factory()
    try:
        return s.get(APIKey, key_id)
    finally:
        s.close()


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def _close(a: datetime, b: datetime, seconds: float = 60) -> bool:
    return abs((_aware(a) - _aware(b)).total_seconds()) < seconds


class TestRotation:
    def test_the_successor_copies_every_binding(self, h):
        gid = _group(h, "rg-rot")
        created = _mint(h, gid, description="ci runner", allowed_cidrs=["10.1.2.0/24"],
                        expires_at=_in_days(30)).json()
        s = h.Factory()
        try:
            row = s.get(APIKey, created["id"])
            row.allowed_skill_ids = ["skill-1"]
            row.skill_rate_limit_daily = 50
            s.commit()
        finally:
            s.close()

        r = _rotate(h, created["id"])
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["key_value"] and body["key_value"] != created["key_value"]
        assert body["id"] != created["id"]
        assert body["name"] == created["name"] and body["description"] == "ci runner"
        assert body["allowed_cidrs"] == ["10.1.2.0/24"]
        assert body["rotated_from_id"] == created["id"]
        assert body["reachable_level"] == "bound_key"
        successor = _row(h, body["id"])
        assert successor.group_id == gid and successor.scope == "global"
        assert successor.allowed_skill_ids == ["skill-1"] and successor.skill_rate_limit_daily == 50
        assert successor.key_hash != _row(h, created["id"]).key_hash

    def test_the_successor_lives_as_long_as_the_predecessor_did(self, h):
        gid = _group(h, "rg-span")
        key_id = _mint(h, gid, expires_at=_in_days(30)).json()["id"]
        body = _rotate(h, key_id).json()
        assert _close(datetime.fromisoformat(body["expires_at"]), _now() + timedelta(days=30))
        explicit = _mint(h, gid, expires_at=_in_days(30)).json()["id"]
        body = _rotate(h, explicit, expires_at=_in_days(5)).json()
        assert _close(datetime.fromisoformat(body["expires_at"]), _now() + timedelta(days=5))
        never = _mint(h, gid).json()["id"]
        assert _rotate(h, never).json()["expires_at"] is None

    def test_the_predecessor_ends_with_the_overlap(self, h):
        gid = _group(h, "rg-overlap")
        key_id = _mint(h, gid, expires_at=_in_days(30)).json()["id"]
        body = _rotate(h, key_id, overlap_hours=2).json()
        predecessor = body["predecessor"]
        assert predecessor["id"] == key_id
        until = datetime.fromisoformat(predecessor["rotation_overlap_until"])
        assert _close(until, _now() + timedelta(hours=2))
        assert _close(datetime.fromisoformat(predecessor["expires_at"]), until, 1)
        row = _row(h, key_id)
        assert _close(row.rotation_overlap_until, until, 1) and _close(row.expires_at, until, 1)
        assert row.enabled and not row.revoked

    def test_a_predecessor_ending_sooner_keeps_its_end(self, h):
        gid = _group(h, "rg-soon")
        key_id = _mint(h, gid, expires_at=(_now() + timedelta(hours=3)).isoformat()).json()["id"]
        body = _rotate(h, key_id, overlap_hours=24).json()
        assert _close(datetime.fromisoformat(body["predecessor"]["expires_at"]), _now() + timedelta(hours=3))

    def test_the_overlap_is_bounded(self, h):
        gid = _group(h, "rg-bounds")
        key_id = _mint(h, gid).json()["id"]
        assert _rotate(h, key_id, overlap_hours=0).status_code == 422
        assert _rotate(h, key_id, overlap_hours=169).status_code == 422
        assert _rotate(h, key_id, unknown=1).status_code == 422

    def test_one_rotation_at_a_time(self, h):
        gid = _group(h, "rg-once")
        key_id = _mint(h, gid).json()["id"]
        assert _rotate(h, key_id).status_code == 201
        r = _rotate(h, key_id)
        assert r.status_code == 409
        assert r.json()["detail"]["code"] == "key_already_rotated"

    @pytest.mark.parametrize("state", ["revoked", "expired", "disabled", "platform"])
    def test_a_key_that_does_not_work_is_not_rotatable(self, h, state):
        gid = _group(h, f"rg-{state}")
        key_id = _mint(h, gid).json()["id"]
        s = h.Factory()
        try:
            row = s.get(APIKey, key_id)
            if state == "revoked":
                row.revoked = True
            elif state == "expired":
                row.expires_at = _now() - timedelta(minutes=1)
            elif state == "disabled":
                row.enabled = False
            else:
                row.is_platform_service = True
            s.commit()
        finally:
            s.close()
        r = _rotate(h, key_id)
        assert r.status_code == 409, r.text
        assert r.json()["detail"]["code"] == "key_not_rotatable"

    def test_the_successor_is_held_to_the_policy_as_a_new_key(self, h):
        gid = _group(h, "rg-ceiling")
        key_id = _mint(h, gid, expires_at=_in_days(60)).json()["id"]
        r = h.client.put(f"/v1/admin/resource-groups/{gid}/identity-policy",
                         json={"policy": dict(DEV_DEFAULT, max_key_ttl_days=30)}, headers=h.headers())
        assert r.status_code == 200, r.text
        r = _rotate(h, key_id)
        assert r.status_code == 422
        assert r.json()["detail"]["code"] == "key_expiry_exceeds_ceiling"
        assert _row(h, key_id).rotation_overlap_until is None
        assert _rotate(h, key_id, expires_at=_in_days(20)).status_code == 201

    def test_unknown_and_foreign_keys_are_not_found(self, h):
        assert _rotate(h, "apikey-none").status_code == 404
        gid = _group(h, "rg-t2", tenant="t2")
        key_id = h.client.post(f"/v1/admin/resource-groups/{gid}/api-keys", json={"name": "x"},
                               headers=h.headers("t2")).json()["id"]
        assert _rotate(h, key_id).status_code == 404

    def test_it_is_audited_with_both_ids(self, h):
        gid = _group(h, "rg-audit")
        key_id = _mint(h, gid).json()["id"]
        successor = _rotate(h, key_id).json()["id"]
        (row,) = _audit_rows(h, "resource_group.api_key.rotate")
        assert row.details["predecessor_id"] == key_id
        assert row.details["successor_id"] == successor
        assert "key_value" not in row.details and "key_hash" not in row.details
