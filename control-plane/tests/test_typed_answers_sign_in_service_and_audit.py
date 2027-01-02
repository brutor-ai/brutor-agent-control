# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Typed answers of the service-information routes, the sign-in steps of a tenant
administrator and the administrators' audit trail (list and file).

Each operation is called through the real route with rows that fill every
optional member. `assert_every_answer_kept` proves the response model drops
nothing the handler returned; `assert_answer_declared` proves every served
member is in the operation's schema. The audit-log list proves the offset
pagination contract; the export proves it declares only its real file types.
No test prints a token or a password.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pyotp
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from app.api.v1.endpoints import service_info
from app.api.v1.endpoints.admin.mfa import create_2fa_login_router, create_mfa_router
from app.core.logging_system import BrutorLogger
from app.database import get_db
from app.database.models.admin import TenantAdmin, TenantAdminAuditLog
from app.database.models.tenant import Tenant
from app.services.config_manager import ConfigManager
from app.services.mfa.totp_service import seal_totp_secret
from tests.admin_endpoint_harness import PASSWORD, build_admin_harness
from tests.response_fidelity import (
    assert_answer_declared,
    assert_every_answer_kept,
    lost_members,
    served_answers,
)
from tests.totp_codes import next_code, totp_steps  # noqa: F401 (totp_steps: an autouse fixture)

LOGIN = "/v1/admin/users/tenant/login"
LOGIN_2FA = "/v1/admin/users/login/2fa"
AUDIT = "/v1/admin/users/audit-logs"
EXPORT = "/v1/admin/users/audit-logs/export"
CONSOLE = "https://admin.typed-answers.test"
CREDENTIALS = {"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1"}


@pytest.fixture()
def h(monkeypatch):
    monkeypatch.setenv("BRUTOR_CORS_ORIGINS", CONSOLE)
    log = BrutorLogger("typed-answers-a")
    harness = build_admin_harness(
        [
            service_info.create_service_info_router(ConfigManager(), log),
            create_mfa_router(),
            create_2fa_login_router(),
        ],
        logger_name="typed-answers-a",
    )
    yield harness
    harness.close()


def _give_2fa(h, username="admin_t1") -> str:
    secret = pyotp.random_base32()

    def _w(s):
        a = s.query(TenantAdmin).filter(TenantAdmin.username == username).one()
        a.totp_secret = seal_totp_secret(a, secret)
        a.totp_enabled = True
        a.totp_verified_at = datetime.now(timezone.utc)

    h.seed(_w)
    return secret


# --------------------------------------------------------------------------
# service information
# --------------------------------------------------------------------------


def test_root_answer_keeps_and_declares_every_member(h):
    def seed(s):
        s.query(TenantAdmin).filter(TenantAdmin.username == "admin_t1").update(
            {"last_login": datetime.now(timezone.utc), "full_name": "Ada Admin"}
        )

    h.seed(seed)
    headers = h.headers()
    with served_answers() as rec:
        r = h.client.get("/v1/", headers=headers)
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "GET", "/v1/", r.json())
    body = r.json()
    assert body["status"] == "running" and body["data_scope"] == "tenant: t1"
    assert body["authenticated_user"]["full_name"] == "Ada Admin"
    assert set(body["configuration"]) == {"registered_servers", "enabled_servers", "virtual_servers"}


def test_auth_info_and_version_keep_and_declare_every_member(h):
    with served_answers() as rec:
        info = h.client.get("/v1/auth/info")
    assert info.status_code == 200
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "GET", "/v1/auth/info", info.json())
    headers = h.headers()
    with served_answers() as rec:
        version = h.client.get("/v1/version", headers=headers)
    assert version.status_code == 200, version.text
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "GET", "/v1/version", version.json())
    sha = version.json()["api"]["sha256"]
    assert len(sha) == 64 and all(c in "0123456789abcdef" for c in sha)


def test_health_answers_healthy_and_degraded_with_status_200(h):
    with served_answers() as rec:
        ok = h.client.get("/v1/health")
    assert ok.status_code == 200
    assert set(ok.json()) == {"status", "timestamp"} and ok.json()["status"] == "healthy"
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "GET", "/v1/health", ok.json())

    class Broken:
        def execute(self, *_a, **_k):
            raise RuntimeError("host db.internal refused")

    def broken_db():
        yield Broken()

    h.app.dependency_overrides[get_db] = broken_db
    with served_answers() as rec:
        bad = h.client.get("/v1/health")
    assert bad.status_code == 200
    assert bad.json()["status"] == "degraded" and bad.json()["database"] == "unhealthy"
    assert "db.internal" not in bad.text
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "GET", "/v1/health", bad.json())


# --------------------------------------------------------------------------
# sign-in steps
# --------------------------------------------------------------------------


def test_password_sign_in_keeps_and_declares_every_member(h):
    with served_answers() as rec:
        r = h.client.post(LOGIN, json=CREDENTIALS)
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "POST", LOGIN, r.json())
    body = r.json()
    assert body["access_token"] and body["token_type"] == "bearer" and body["admin"]["username"] == "admin_t1"
    assert body["admin"]["permissions"] and "temp_token" not in body


def test_two_factor_challenge_and_second_step_keep_and_declare_every_member(h):
    secret = _give_2fa(h)
    with served_answers() as rec:
        challenge = h.client.post(LOGIN, json=CREDENTIALS)
    assert challenge.status_code == 200, challenge.text
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "POST", LOGIN, challenge.json())
    body = challenge.json()
    assert body["requires_2fa"] is True and body["temp_token"] and "access_token" not in body
    assert set(body["admin"]) == {"username", "email"}

    with served_answers() as rec:
        done = h.client.post(LOGIN_2FA, json={"temp_token": body["temp_token"], "code": next_code(secret)})
    assert done.status_code == 200, done.text
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "POST", LOGIN_2FA, done.json())
    assert done.json()["token"] and done.json()["admin"]["totp_enabled"] is True


def test_enrolment_challenge_keeps_and_declares_every_member(h):
    h.seed(lambda s: s.query(Tenant).filter(Tenant.id == "t1").update({"mfa_policy": "required_all"}))
    with served_answers() as rec:
        r = h.client.post(LOGIN, json=CREDENTIALS)
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "POST", LOGIN, r.json())
    assert r.json()["requires_2fa_enrollment"] is True and r.json()["temp_token"]


def test_a_browser_sign_in_declares_its_members_and_sends_no_token_in_the_body(h):
    browser = TestClient(h.app, base_url="https://testserver", headers={"Origin": CONSOLE})
    r = browser.post(LOGIN, json=CREDENTIALS)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["csrf_token"] and body["session_expires_at"]
    assert "access_token" not in body and "token" not in body
    assert_answer_declared(h.app, "POST", LOGIN, body)


def test_a_sign_in_answer_has_no_member_that_is_null_for_being_absent(h):
    secret = _give_2fa(h)
    body = h.client.post(LOGIN, json=CREDENTIALS).json()
    assert set(body) == {
        "requires_2fa", "temp_token", "admin_type", "tenant_id", "tenant_display_name", "admin",
        "second_factors", "passkeys_at", "passkeys_only",
    }
    assert secret  # the answer carries no secret of the second factor


# --------------------------------------------------------------------------
# GET /v1/admin/users/audit-logs
# --------------------------------------------------------------------------


def _seed_trail(h, n=7, tenant="t1", action="probe", stamp=None):
    stamp = stamp or datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)

    def seed(s):
        for i in range(n):
            s.add(TenantAdminAuditLog(
                id=f"{tenant}-{action}-{i:02d}-{uuid.uuid4().hex[:6]}", tenant_id=tenant, action=action,
                resource_type="probe", resource_id=f"r{i}", success=(i % 2 == 0),
                details={"i": i, "nested": {"k": ["a", "b"]}}, ip_address="10.0.0.1", user_agent="ua/1",
                channel="cli", client="tool/1.0", request_method="POST", request_path="/v1/probe",
                timestamp=stamp,  # every row ties in the sort key
            ))

    h.seed(seed)


def test_audit_logs_answer_keeps_and_declares_every_member(h):
    _seed_trail(h, n=3)
    headers = h.headers()
    with served_answers() as rec:
        r = h.client.get(AUDIT, params={"action_filter": "probe", "user_filter": "nobody-x"}, headers=headers)
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert r.json()["logs"] == [] and r.json()["total"] == 0
    with served_answers() as rec:
        r = h.client.get(AUDIT, params={"action_filter": "probe", "success_only": "true"}, headers=headers)
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "GET", AUDIT, r.json())
    body = r.json()
    assert body["total"] == 2 and len(body["logs"]) == 2
    applied = {k: v for k, v in body["filters_applied"].items() if v is not None}
    assert applied == {"action_filter": "probe", "success_only": True}
    entry = body["logs"][0]
    assert entry["details"]["nested"] == {"k": ["a", "b"]} and entry["channel"] == "cli" and entry["client"] == "tool/1.0"
    assert "count" not in body


def test_audit_logs_pages_concatenate_to_the_whole_set_with_ties_in_the_sort_key(h):
    _seed_trail(h, n=7)
    _seed_trail(h, n=4, tenant="t2")  # another tenant's rows are never counted
    headers = h.headers("t1")
    whole = h.client.get(AUDIT, params={"limit": 1000, "action_filter": "probe"}, headers=headers).json()
    assert whole["total"] == 7 and whole["offset"] == 0 and whole["limit"] == 1000
    ids, offset = [], 0
    while True:
        r = h.client.get(AUDIT, params={"limit": 3, "offset": offset, "action_filter": "probe"}, headers=headers)
        assert r.status_code == 200, r.text
        page = r.json()
        assert page["total"] == 7 and page["limit"] == 3 and page["offset"] == offset
        ids.extend(e["id"] for e in page["logs"])
        offset += 3
        if offset >= page["total"]:
            break
    assert len(ids) == len(set(ids)) == 7
    assert ids == [e["id"] for e in whole["logs"]]
    assert all(i.startswith("t1-") for i in ids)
    beyond = h.client.get(AUDIT, params={"offset": 50, "action_filter": "probe"}, headers=headers).json()
    assert beyond["logs"] == [] and beyond["total"] == 7


def test_audit_logs_refuse_bad_paging_and_declare_the_pagination(h):
    headers = h.headers()
    assert h.client.get(AUDIT, params={"limit": 1001}, headers=headers).status_code == 422
    assert h.client.get(AUDIT, params={"limit": 0}, headers=headers).status_code == 422
    assert h.client.get(AUDIT, params={"offset": -1}, headers=headers).status_code == 422
    assert h.client.get(AUDIT, params={"limit": 1000}, headers=headers).status_code == 200
    operation = h.app.openapi()["paths"][AUDIT]["get"]
    assert operation["x-brutor-pagination"] == {"style": "offset", "limit_max": 1000, "items": "logs"}
    params = {p["name"]: p for p in operation["parameters"]}
    assert params["limit"]["schema"]["maximum"] == 1000 and params["limit"]["schema"]["default"] == 100
    assert params["offset"]["schema"]["minimum"] == 0 and params["offset"]["schema"]["default"] == 0


# --------------------------------------------------------------------------
# GET /v1/admin/users/audit-logs/export
# --------------------------------------------------------------------------


def test_export_declares_only_its_real_media_types(h):
    responses = h.app.openapi()["paths"][EXPORT]["get"]["responses"]
    assert set(responses["200"]["content"]) == {"text/csv", "application/x-ndjson"}
    assert "application/json" not in responses["200"]["content"]


def test_export_serves_the_declared_media_types(h):
    _seed_trail(h, n=2)
    headers = h.headers()
    csv = h.client.get(EXPORT, params={"format": "csv"}, headers=headers)
    assert csv.status_code == 200 and csv.headers["content-type"].startswith("text/csv")
    jsonl = h.client.get(EXPORT, params={"format": "jsonl"}, headers=headers)
    assert jsonl.status_code == 200 and jsonl.headers["content-type"].startswith("application/x-ndjson")
    assert h.client.get(EXPORT, params={"format": "xml"}, headers=headers).status_code == 422


# --------------------------------------------------------------------------
# the plant: a model that lacks a member is caught
# --------------------------------------------------------------------------


def test_the_fidelity_check_fails_on_a_model_missing_a_member():
    class Incomplete(BaseModel):
        status: str

    app = FastAPI()

    @app.get("/x", response_model=Incomplete)
    def x():
        return {"status": "ok", "database": "unhealthy"}

    with served_answers() as rec:
        r = TestClient(app).get("/x")
    assert r.json() == {"status": "ok"}
    assert lost_members(rec[0].raw, rec[0].served) == ["$.database"]
    with pytest.raises(AssertionError):
        assert_every_answer_kept(rec)
