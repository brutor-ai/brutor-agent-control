# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Evidence settings + key rotation — HTTP behavioural spec (a178_evidence_programme)

    GET  /v1/admin/evidence/settings
    PUT  /v1/admin/evidence/settings
    POST /v1/admin/evidence/keys/rotate

On the shared admin harness (real auth, full-schema SQLite). The core is
never contacted: `core_client.rotate_key` is replaced per test.
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import pytest

from app.api.v1.endpoints.admin.evidence import create_evidence_router
from app.core.logging_system import BrutorLogger
from app.database.models.evidence_settings import EvidenceSettings
from app.services.evidence import core_client
from tests.admin_endpoint_harness import build_admin_harness

TENANT = "t1"
OTHER = "t2"
SETTINGS = "/v1/admin/evidence/settings"
ROTATE = "/v1/admin/evidence/keys/rotate"


@pytest.fixture(scope="module")
def _module_harness():
    h = build_admin_harness([create_evidence_router(BrutorLogger("evidence-settings-tests"))])
    yield h
    h.close()


@pytest.fixture()
def harness(_module_harness):
    """One app per module (login is bcrypt-slow); settings rows are cleared
    before each test so tests do not see each other's writes."""
    _module_harness.seed(lambda s: s.query(EvidenceSettings).delete())
    return _module_harness


def _row(harness, tenant):
    s = harness.Factory()
    try:
        return s.get(EvidenceSettings, tenant)
    finally:
        s.close()


class TestSettings:
    def test_defaults_without_a_row(self, harness):
        r = harness.client.get(SETTINGS, headers=harness.headers())
        assert r.status_code == 200, r.text
        assert r.json() == {
            "tenant_id": TENANT,
            "per_tenant_key": False,
            "salt_digests_default": False,
            "updated_at": None,
            "updated_by": None,
        }
        assert _row(harness, TENANT) is None, "GET must not create a row"

    def test_put_creates_then_updates_partially(self, harness):
        r = harness.client.put(SETTINGS, json={"salt_digests_default": True}, headers=harness.headers())
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["salt_digests_default"] is True and body["per_tenant_key"] is False
        assert body["updated_at"] and body["updated_by"]

        r = harness.client.put(SETTINGS, json={"per_tenant_key": True}, headers=harness.headers())
        assert r.status_code == 200
        assert r.json()["per_tenant_key"] is True
        assert r.json()["salt_digests_default"] is True, "omitted fields are unchanged"

        assert harness.client.get(SETTINGS, headers=harness.headers()).json()["per_tenant_key"] is True

    def test_tenant_isolation(self, harness):
        harness.client.put(SETTINGS, json={"per_tenant_key": True}, headers=harness.headers())
        other = harness.client.get(SETTINGS, headers=harness.headers(OTHER)).json()
        assert other["tenant_id"] == OTHER and other["per_tenant_key"] is False
        # A tenant admin cannot address another tenant.
        r = harness.client.get(SETTINGS, params={"tenant_id": OTHER}, headers=harness.headers())
        assert r.status_code in (400, 403)


    def test_body_type_is_validated(self, harness):
        r = harness.client.put(SETTINGS, json={"per_tenant_key": "maybe"}, headers=harness.headers())
        assert r.status_code == 422

    def test_unauthenticated(self, harness):
        assert harness.client.get(SETTINGS).status_code in (401, 403)
        assert harness.client.put(SETTINGS, json={}).status_code in (401, 403)
        assert harness.client.post(ROTATE).status_code in (401, 403)


class TestRotate:
    def test_refused_while_per_tenant_key_is_off(self, harness, monkeypatch):
        called = []
        monkeypatch.setattr(core_client, "rotate_key", lambda t, **kw: called.append(t) or {})
        r = harness.client.post(ROTATE, headers=harness.headers())
        assert r.status_code == 409
        assert r.json()["detail"]["code"] == "per_tenant_key_disabled"
        assert called == []

    def test_rotates_through_the_core(self, harness, monkeypatch):
        harness.client.put(SETTINGS, json={"per_tenant_key": True}, headers=harness.headers())
        called = []

        def fake(tenant_id, **kw):
            called.append(tenant_id)
            assert kw == {"key_ref": None, "algorithm": None}
            return {
                "kid": "ab" * 32,
                "previous_kid": "cd" * 32,
                "tenant_id": tenant_id,
                "rotation_record_id": "ef" * 32,
                "created_at": "2026-09-19T12:00:00Z",
                "status": "active",
            }

        monkeypatch.setattr(core_client, "rotate_key", fake)
        r = harness.client.post(ROTATE, headers=harness.headers())
        assert r.status_code == 200, r.text
        assert called == [TENANT]
        body = r.json()
        assert body["kid"] == "ab" * 32 and body["rotation_record_id"] == "ef" * 32
        assert body["status"] == "active", "core members pass through, not stripped"

    @pytest.mark.parametrize(
        "code,status",
        [
            ("evidence_disabled", 503),
            ("tenant_key_unavailable", 503),
            ("core_unreachable", 502),
            ("core_error", 502),
            ("invalid_record", 422),
            ("evidence_key_in_use", 409),
            ("invalid_request", 422),
            ("key_backend_error", 502),
        ],
    )
    def test_core_errors_map_to_http(self, harness, monkeypatch, code, status):
        harness.client.put(SETTINGS, json={"per_tenant_key": True}, headers=harness.headers())
        monkeypatch.setattr(core_client, "rotate_key", lambda t, **kw: {"error": code, "detail": "why"})
        r = harness.client.post(ROTATE, headers=harness.headers())
        assert r.status_code == status
        assert r.json()["detail"] == {"code": code, "message": "why"}


class TestRotateKeyChoice:
    """The body names the new key's algorithm, or a key on the operator's key
    backend; a tenant administrator of a multi-tenant installation may not
    name one (the key is the operator's to give)."""

    def _fake(self, calls):
        def fake(tenant_id, **kw):
            calls.append((tenant_id, kw))
            return {"kid": "ab" * 32, "previous_kid": "cd" * 32, "tenant_id": tenant_id,
                    "rotation_record_id": "ef" * 32, "custody": "referenced", "algorithm": "ES256",
                    "previous_key_disabled": None}
        return fake

    def test_the_algorithm_passes_to_the_core(self, harness, monkeypatch):
        harness.client.put(SETTINGS, json={"per_tenant_key": True}, headers=harness.headers())
        calls = []
        monkeypatch.setattr(core_client, "rotate_key", self._fake(calls))
        r = harness.client.post(ROTATE, json={"algorithm": "ES256"}, headers=harness.headers())
        assert r.status_code == 200, r.text
        assert calls == [(TENANT, {"key_ref": None, "algorithm": "ES256"})]
        assert r.json()["custody"] == "referenced" and r.json()["algorithm"] == "ES256"

    def test_an_unknown_algorithm_or_member_is_refused(self, harness, monkeypatch):
        harness.client.put(SETTINGS, json={"per_tenant_key": True}, headers=harness.headers())
        calls = []
        monkeypatch.setattr(core_client, "rotate_key", self._fake(calls))
        for body in ({"algorithm": "RS256"}, {"seed": "00"}):
            r = harness.client.post(ROTATE, json=body, headers=harness.headers())
            assert r.status_code == 422, (body, r.text)
        assert calls == []

    def test_a_tenant_administrator_names_no_backend_key(self, harness, monkeypatch):
        from app.api.v1.endpoints.admin import evidence as ep

        harness.client.put(SETTINGS, json={"per_tenant_key": True}, headers=harness.headers())
        calls = []
        monkeypatch.setattr(core_client, "rotate_key", self._fake(calls))
        monkeypatch.setattr(ep, "composed_edition", lambda: "enterprise")
        r = harness.client.post(ROTATE, json={"key_ref": "arn:aws:kms:eu-west-1:1:key/x"}, headers=harness.headers())
        assert r.status_code == 403, r.text
        assert r.json()["detail"]["code"] == "key_ref_platform_only"
        assert calls == []

    def test_the_community_tenant_administrator_runs_the_installation(self, harness, monkeypatch):
        from app.api.v1.endpoints.admin import evidence as ep

        harness.client.put(SETTINGS, json={"per_tenant_key": True}, headers=harness.headers())
        calls = []
        monkeypatch.setattr(core_client, "rotate_key", self._fake(calls))
        monkeypatch.setattr(ep, "composed_edition", lambda: "community")
        r = harness.client.post(ROTATE, json={"key_ref": "pkcs11:token=t;object=k"}, headers=harness.headers())
        assert r.status_code == 200, r.text
        assert calls[0][1]["key_ref"] == "pkcs11:token=t;object=k"
