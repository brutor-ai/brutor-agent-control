# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The token issuers over HTTP:

* `GET /v1/admin/keyring/issuers`, `POST .../{issuer}/keys` (stage),
  `POST .../{issuer}/keys/{kid}/retire`: the installation's operator with
  `keyring:read` / `keyring:manage`; every change in the admin audit log, a
  refused one too, and as a key event; nothing returned is key material.
* `GET /v1/issuers` and `GET /v1/issuers/{issuer}/jwks.json`: public, no
  sign-in and no tenant; the JWK Set holds what verifies now and what is
  staged to, with an ETag. The Portal's issuer only where the Portal is.

On SQLite, and on a throwaway Postgres with BRUTOR_PG_TESTS=1.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.composition.principals import PRINCIPALS
from app.database.models.admin import SystemAdminAuditLog, TenantAdminAuditLog
from app.services import issuer_keys as ik
from app.services.keyring import audit as key_audit

BASE = "/v1/admin/keyring/issuers"


@pytest.fixture(scope="module")
def harness():
    from app.api.v1.endpoints.admin.issuer_keys import create_issuer_keys_router
    from app.api.v1.endpoints.issuers import create_issuers_router
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

    gen = throwaway_pg_database("fxb_sc94_issuer_api")
    url = next(gen)
    ik.clear_cache()
    h = build_admin_harness([create_issuer_keys_router(), create_issuers_router()], database_url=url)
    try:
        yield h
    finally:
        h.close()
        gen.close()
        ik.clear_cache()


@pytest.fixture()
def events():
    seen = []
    remove = key_audit.add_sink(lambda event, fields: seen.append((event, fields)))
    yield seen
    remove()


def _operator(h):
    """The operator's session, signed again when a test retired the key that
    signed the cached one (a retired key ends every session it signed)."""
    headers = h.sys_headers() if PRINCIPALS.has_platform_wide() else h.headers("t1")
    if h.client.get("/v1/admin/users/me", headers=headers).status_code == 401:
        h._tokens.clear()
        headers = h.sys_headers() if PRINCIPALS.has_platform_wide() else h.headers("t1")
    return headers


def _audit(h, action: str):
    model = SystemAdminAuditLog if PRINCIPALS.has_platform_wide() else TenantAdminAuditLog
    s = h.Factory()
    try:
        return [(r.success, r.resource_id, r.details) for r in
                s.query(model).filter(model.action == action).order_by(model.timestamp, model.id)]
    finally:
        s.close()


def _installed():
    return [i.name for i in ik.installed_issuers()]


def _activate_now(h, issuer):
    """The staged key's time has come (moved back, with its predecessor's end)."""
    from app.database.models.issuer_signing_key import IssuerSigningKey

    s = h.Factory()
    try:
        rows = s.query(IssuerSigningKey).filter(IssuerSigningKey.issuer == issuer).all()
        staged = next(r for r in rows if r.status == "staged")
        shift = ik._aware(staged.activate_at) - datetime.now(timezone.utc) + timedelta(seconds=ik.LEEWAY_SECS + 1)
        for r in rows:
            if r.status == "staged":
                r.activate_at = ik._aware(r.activate_at) - shift
            elif r.retire_after is not None and r.status in ("active", "retiring"):
                r.retire_after = ik._aware(r.retire_after) - shift
        s.commit()
    finally:
        s.close()
    ik.clear_cache()


def _issuer(h, name):
    body = h.client.get(BASE, headers=_operator(h)).json()
    return next(i for i in body["issuers"] if i["issuer"] == name)


def test_the_status_names_each_issuer_and_its_keys_and_no_key_material(harness):
    r = harness.client.get(BASE, headers=_operator(harness))
    assert r.status_code == 200, r.text
    issuers = r.json()["issuers"]
    assert [i["issuer"] for i in issuers] == _installed()
    assert ("portal-session" in _installed()) == ("portal" in __import__(
        "app.composition.edition", fromlist=["x"]).composed_enterprise_features())
    for i in issuers:
        assert i["alg"] == "ES256" and i["jwks_uri"] == f"/v1/issuers/{i['issuer']}/jwks.json"
        assert [k["status"] for k in i["keys"]] == ["active"]
    assert "PRIVATE" not in r.text and "bk1." not in r.text and "private" not in r.text


def test_a_rotation_is_staged_audited_and_the_old_key_verifies_through_its_overlap(harness, events):
    h = harness
    op = _operator(h)
    old = _issuer(h, "sign-in")["keys"][0]["kid"]
    s = h.Factory()
    try:
        before = ik.sign(s, ik.SIGN_IN, {"sub": "x"}, timedelta(minutes=5))
    finally:
        s.close()
    assert h.client.post(f"{BASE}/sign-in/keys", json={"unknown": 1}, headers=op).status_code == 422
    assert h.client.post(f"{BASE}/sign-in/keys", json={"activation_delay_secs": 60}, headers=op).status_code == 422
    r = h.client.post(f"{BASE}/sign-in/keys", json={}, headers=op)
    assert r.status_code == 201, r.text
    body = r.json()
    new = body["staged_kid"]
    assert body["previous_kid"] == old and new != old and body["activate_at"]
    keys = {k["kid"]: k["status"] for k in _issuer(h, "sign-in")["keys"]}
    assert keys == {new: "staged", old: "active"}
    [(ok, kid, details)] = _audit(h, "issuer_key_stage")
    assert ok and kid == new and details["overlap_secs"] == ik.SIGN_IN.default_overlap_secs
    assert details["activation_delay_secs"] == ik.ACTIVATION_DELAY_MIN_SECS
    assert "PRIVATE" not in str(details) and "bk1." not in str(details)
    assert [e for e, f in events if f.get("issuer") == "sign-in"] == ["version_created"]
    # Published before it signs: the one that signs first.
    assert [k["kid"] for k in h.client.get("/v1/issuers/sign-in/jwks.json").json()["keys"]] == [old, new]
    # A second one while it waits: refused, and audited.
    assert h.client.post(f"{BASE}/sign-in/keys", json={}, headers=op).status_code == 409
    _activate_now(h, "sign-in")
    assert {k["kid"]: k["status"] for k in _issuer(h, "sign-in")["keys"]} == {new: "active", old: "retiring"}
    s = h.Factory()
    try:
        assert ik.verify(s, ik.SIGN_IN, before)["sub"] == "x"
        after = ik.sign(s, ik.SIGN_IN, {"sub": "y"}, timedelta(minutes=5))
    finally:
        s.close()
    assert __import__("jwt").get_unverified_header(after)["kid"] == new
    assert [k["kid"] for k in h.client.get("/v1/issuers/sign-in/jwks.json").json()["keys"]] == [new, old]

    # The old key ended now: refused from then on, out of the JWK Set.
    retired = h.client.post(f"{BASE}/sign-in/keys/{old}/retire", headers=op)
    assert retired.status_code == 200, retired.text
    assert [k["kid"] for k in h.client.get("/v1/issuers/sign-in/jwks.json").json()["keys"]] == [new]
    s = h.Factory()
    try:
        with pytest.raises(ik.InvalidToken):
            ik.verify(s, ik.SIGN_IN, before)
    finally:
        s.close()
    [(ok, kid, _)] = _audit(h, "issuer_key_retire")
    assert ok and kid == old
    assert [ok for ok, _, _ in _audit(h, "issuer_key_stage") if not ok] == [False]


def test_refusals_are_audited(harness):
    h = harness
    op = _operator(h)
    active = _issuer(h, "admin-session")["keys"][0]["kid"]
    r = h.client.post(f"{BASE}/admin-session/keys/{active}/retire", headers=op)
    assert r.status_code == 409 and "stage its successor first" in r.text
    assert h.client.post(f"{BASE}/admin-session/keys/nope/retire", headers=op).status_code == 404
    too_long = ik.ADMIN_SESSION.default_overlap_secs + 1
    r = h.client.post(f"{BASE}/admin-session/keys", json={"overlap_secs": too_long}, headers=op)
    assert r.status_code == 409
    assert h.client.post(f"{BASE}/nobody/keys", json={}, headers=op).status_code == 404
    if "portal-session" not in _installed():
        # A Community installation has no Portal issuer: nothing to rotate.
        assert h.client.post(f"{BASE}/portal-session/keys", json={}, headers=op).status_code == 404
    assert [ok for ok, _, _ in _audit(h, "issuer_key_retire") if not ok] == [False, False]
    assert _issuer(h, "admin-session")["keys"][0]["kid"] == active


def test_an_overlap_of_zero_ends_the_old_key_at_the_activation(harness):
    h = harness
    op = _operator(h)
    old = _issuer(h, "admin-session")["keys"][0]["kid"]
    r = h.client.post(f"{BASE}/admin-session/keys", json={"overlap_secs": 0}, headers=op)
    assert r.status_code == 201, r.text
    assert r.json()["previous_retire_after"] == r.json()["activate_at"]
    _activate_now(h, "admin-session")
    statuses = {k["kid"]: k["status"] for k in _issuer(h, "admin-session")["keys"]}
    assert statuses[old] == "retired" and statuses[r.json()["staged_kid"]] == "active"


def test_only_the_installation_operator_with_the_permission_reaches_it(harness):
    h = harness
    assert h.client.get(BASE).status_code in (401, 403)
    assert h.client.post(f"{BASE}/sign-in/keys", json={}).status_code in (401, 403)
    if PRINCIPALS.has_platform_wide():
        # A tenant administrator, whatever its role holds, acts on one tenant.
        assert h.client.get(BASE, headers=h.headers("t1")).status_code == 403
        assert h.client.post(f"{BASE}/sign-in/keys", json={}, headers=h.headers("t1")).status_code == 403


def test_the_published_issuers_and_jwk_sets_are_public(harness):
    h = harness
    r = h.client.get("/v1/issuers")
    assert r.status_code == 200
    assert [i["issuer"] for i in r.json()["issuers"]] == _installed()
    admin = r.json()["issuers"][0]
    assert admin["iss"] == "urn:brutor:control-plane:admin-session"
    assert admin["aud"] == ["urn:brutor:control-plane", "urn:brutor:core-gateway"]
    assert admin["typ"] == "brutor-admin+jwt" and admin["alg"] == "ES256" and admin["session_typ"] == "admin"
    assert r.json()["issuers"][1]["session_typ"] is None
    jwks = h.client.get("/v1/issuers/admin-session/jwks.json")
    assert jwks.status_code == 200
    assert jwks.headers["content-type"].startswith("application/jwk-set+json")
    assert jwks.headers["cache-control"] == "no-cache"
    [key] = jwks.json()["keys"]
    assert set(key) == {"kty", "crv", "x", "y", "kid", "alg", "use"}
    again = h.client.get("/v1/issuers/admin-session/jwks.json", headers={"If-None-Match": jwks.headers["etag"]})
    assert again.status_code == 304
    assert h.client.get("/v1/issuers/nobody/jwks.json").status_code == 404


def test_every_key_change_tells_the_core_after_the_commit(harness, monkeypatch):
    """Stage, retire and retire-now of the key that signs publish the core's
    invalidation topic `issuer_signing_key` once committed, so a replica drops
    its cached keys at once instead of at its next read."""
    from app.services import cache_invalidation

    h = harness
    op = _operator(h)
    sent = []

    async def publish(redis_client, resource_type, tenant_id, resource_id, action="update"):
        from app.database.models.issuer_signing_key import IssuerSigningKey

        s = h.Factory()
        try:  # Published after the commit: the change is visible to another session.
            kid = resource_id.split(":", 1)[1]
            committed = s.query(IssuerSigningKey).filter(IssuerSigningKey.kid == kid).one().status
        finally:
            s.close()
        sent.append((resource_type, tenant_id, resource_id, action, committed))
        return True

    monkeypatch.setattr(cache_invalidation, "publish_invalidation", publish)
    old = next(k["kid"] for k in _issuer(h, "admin-session")["keys"] if k["status"] == "active")
    staged = h.client.post(f"{BASE}/admin-session/keys", json={}, headers=op).json()["staged_kid"]
    # A refused change publishes nothing.
    told = len(sent)
    assert h.client.post(f"{BASE}/admin-session/keys", json={}, headers=op).status_code == 409
    assert len(sent) == told
    # Retiring the key that signs ends the operator's own session too: the
    # last request of this test.
    assert h.client.post(f"{BASE}/admin-session/keys/{old}/retire", headers=op).status_code == 200
    assert cache_invalidation.INVALIDATION_ISSUER_SIGNING_KEY == "issuer_signing_key"
    # (An activation an earlier test left due is written down, and told, first.)
    assert sent[-2:] == [
        ("issuer_signing_key", "", f"admin-session:{staged}", "create", "staged"),
        ("issuer_signing_key", "", f"admin-session:{old}", "delete", "retired"),
    ]
    expected = {"create": "staged", "update": "active", "delete": "retired"}
    assert all(committed == expected[action] for *_, action, committed in sent), sent
