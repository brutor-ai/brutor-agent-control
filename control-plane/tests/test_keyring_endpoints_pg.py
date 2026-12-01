# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The rotation API: `GET /v1/admin/keyring`, `POST .../versions` (stage),
`POST .../activate`, `POST .../versions/{kid}/retire`, `POST .../reencrypt`.

Who may call it: the installation's operator (the system administrator where
one exists, the tenant administrator of an installation without one) holding
`keyring:read` or `keyring:manage`. Every change is in the admin audit log,
a refused one too. Nothing returned is key material.
"""

from __future__ import annotations

import os

import pytest
from sqlalchemy import text

from app.composition.principals import PRINCIPALS
from app.core.admin_user.permissions import Permission
from app.services.keyring import runtime as keyring_runtime
from app.services.keyring.store import read_rows
from tests.app_factory import edition_under_test, COMMUNITY

pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)

BASE = "/v1/admin/keyring"


@pytest.fixture(scope="module")
def harness():
    from app.api.v1.endpoints.admin.keyring import create_keyring_router
    from app.services.config_manager import ConfigManager
    from app.services.oauth.encryption_service import EncryptionService
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

    gen = throwaway_pg_database("fx_k3_keyring_api")
    url = next(gen)
    service = EncryptionService(config_manager=ConfigManager(validate=False))
    h = build_admin_harness([create_keyring_router(service)], database_url=url)
    previous = keyring_runtime.runtime()

    def read():
        with h.engine.connect() as c:
            return read_rows(c)

    keyring_runtime.configure(reader=read, reload_every=30)
    try:
        yield h
    finally:
        keyring_runtime._runtime = previous
        h.close()
        gen.close()


def _operator(h):
    """The installation's operator: the system administrator where the
    composition has one, else the tenant administrator."""
    return h.sys_headers() if PRINCIPALS.has_platform_wide() else h.headers("t1")


def _audit_rows(h, action: str):
    table = "system_admin_audit_logs" if PRINCIPALS.has_platform_wide() else "tenant_admin_audit_logs"
    with h.engine.connect() as c:
        return c.execute(text(f"SELECT success, resource_id, details::text FROM {table} WHERE action = :a "
                              "ORDER BY timestamp"), {"a": action}).all()


def test_the_status_of_an_installation_on_its_bootstrap_version(harness):
    r = harness.client.get(BASE, headers=_operator(harness))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["recorded"] is False and body["activation_floor_secs"] == 300
    # The longest overlap any purpose registers (an approval's content
    # binding: seven days and an hour), and 60 s of skew: 608,460 s.
    assert body["retirement_wait_secs"] == 7 * 24 * 3600 + 3600 + 60
    [version] = body["versions"]
    assert version["kid"] == body["encrypting_kid"] and version["kid"].startswith("boot-")
    assert version["origin"] == "bootstrap" and version["state"] == "active"
    assert "root" not in r.text and "salt" not in r.text and "check" not in r.text


def test_a_rotation_through_the_api_is_audited_step_by_step(harness):
    h = harness
    op = _operator(h)
    # Below the floor: refused by validation.
    assert h.client.post(f"{BASE}/versions", json={"activation_delay_secs": 10}, headers=op).status_code == 422
    assert h.client.post(f"{BASE}/versions", json={"unknown": 1}, headers=op).status_code == 422
    r = h.client.post(f"{BASE}/versions", json={"activation_delay_secs": 300}, headers=op)
    assert r.status_code == 201, r.text
    kid = r.json()["kid"]
    assert kid.startswith("kr-") and r.json()["details"]["bootstrap_recorded"]
    # Staged twice: refused, and the refusal is audited.
    assert h.client.post(f"{BASE}/versions", json={}, headers=op).status_code == 409
    # Too early to record the activation.
    early = h.client.post(f"{BASE}/activate", headers=op)
    assert early.status_code == 409 and "activates at" in early.text
    status = h.client.get(BASE, headers=op).json()
    assert [v["state"] for v in status["versions"]] == ["active", "staged"]
    # Its time passes.
    with h.engine.begin() as c:
        c.execute(text("UPDATE keyring_versions SET activate_at = activate_at - 301 WHERE kid = :k"), {"k": kid})
    keyring_runtime.runtime().refresh()
    done = h.client.post(f"{BASE}/activate", headers=op)
    assert done.status_code == 200 and done.json()["kid"] == kid
    boot = done.json()["details"]["previous_kid"]
    # Retiring too soon after the activation: refused.
    soon = h.client.post(f"{BASE}/versions/{boot}/retire", headers=op)
    assert soon.status_code == 409 and "decrypted only since" in soon.text
    assert h.client.post(f"{BASE}/versions/kr-000000000000/retire", headers=op).status_code == 404
    with h.engine.begin() as c:
        c.execute(text("UPDATE keyring_versions SET deactivated_at = deactivated_at - :w WHERE kid = :k"),
                  {"k": boot, "w": status["retirement_wait_secs"] + 1})
    keyring_runtime.runtime().refresh()
    run = h.client.post(f"{BASE}/reencrypt", headers=op)
    assert run.status_code == 200, run.text
    assert all(p["error"] is None for p in run.json()["passes"])
    # The bootstrap version keys the asserted run and session ids: retiring
    # it is a split, refused until the body acknowledges it.
    assert status["asserted_ids_kid"] == boot
    unsplit = h.client.post(f"{BASE}/versions/{boot}/retire", headers=op)
    assert unsplit.status_code == 409 and "split_asserted_ids" in unsplit.text
    assert h.client.post(f"{BASE}/versions/{boot}/retire", json={"split_asserted_ids": "yes"},
                         headers=op).status_code == 422
    retired = h.client.post(f"{BASE}/versions/{boot}/retire", json={"split_asserted_ids": True}, headers=op)
    assert retired.status_code == 200, retired.text
    assert retired.json()["details"]["split_asserted_ids"] == {"from": boot, "to": kid}
    status = h.client.get(BASE, headers=op).json()
    assert {v["kid"]: v["state"] for v in status["versions"]} == {boot: "retired", kid: "active"}

    stage_rows = _audit_rows(h, "keyring_version_stage")
    # A body refused by validation never reaches the route; the second stage is refused there.
    assert [s for s, *_ in stage_rows] == [True, False]
    assert _audit_rows(h, "keyring_version_activate")[-1][:2] == (True, kid)
    retire_rows = _audit_rows(h, "keyring_version_retire")
    # Too soon, unknown, the split not acknowledged (a body refused by validation never reaches the route).
    assert [s for s, *_ in retire_rows] == [False, False, False, True] and retire_rows[-1][1] == boot
    assert _audit_rows(h, "keyring_reencrypt")[-1][0] is True


def test_a_missing_permission_is_refused(harness):
    h = harness
    if PRINCIPALS.has_platform_wide():
        pytest.skip("where a system administrator exists, a tenant administrator is refused whatever it holds")
    reader = h.limited_headers("t1", [Permission.KEYRING_READ])
    assert h.client.get(BASE, headers=reader).status_code == 200
    for path in ("/versions", "/activate", "/reencrypt"):
        assert h.client.post(f"{BASE}{path}", headers=reader).status_code == 403, path
    nobody = h.limited_headers("t1", [Permission.SYSTEM_READ])
    assert h.client.get(BASE, headers=nobody).status_code == 403


def test_a_tenant_administrator_is_refused_where_a_system_administrator_exists(harness):
    h = harness
    if not PRINCIPALS.has_platform_wide():
        pytest.skip("an installation without a system administrator is its tenant administrator's")
    assert edition_under_test() != COMMUNITY
    assert h.client.get(BASE, headers=h.headers("t1")).status_code == 403
    assert h.client.post(f"{BASE}/versions", json={}, headers=h.headers("t1")).status_code == 403
