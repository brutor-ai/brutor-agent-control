# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every response of the control plane names its request (`X-Request-ID`).

The id is the caller's when it sent a well-formed one, and one given to the
request otherwise. It is the id the admin audit trail files the request's
changes under, so an operator can find the record of a change from the
response that made it.
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app.middleware.request_id import RequestIdMiddleware
from app.services import admin_audit


def _client():
    app = FastAPI()
    app.add_middleware(RequestIdMiddleware)

    @app.get("/seen")
    def seen(request: Request):
        return {"id": admin_audit.request_id(request)}

    return TestClient(app)


def test_the_callers_request_id_is_kept_and_answered():
    r = _client().get("/seen", headers={"X-Request-ID": "caller-42"})
    assert r.headers["X-Request-ID"] == "caller-42"
    assert r.json()["id"] == "caller-42"


def test_a_request_without_one_is_given_one_and_it_is_the_one_audited():
    r = _client().get("/seen")
    assert r.headers["X-Request-ID"]
    assert r.json()["id"] == r.headers["X-Request-ID"]


def test_a_malformed_one_is_replaced():
    r = _client().get("/seen", headers={"X-Request-ID": "x" * 300})
    assert r.headers["X-Request-ID"] != "x" * 300
    assert r.json()["id"] == r.headers["X-Request-ID"]


def test_the_application_answers_with_it():
    from tests.app_factory import create_app

    r = TestClient(create_app()).get("/v1/admin/standards", headers={"X-Request-ID": "app-1"})
    assert r.headers.get("X-Request-ID") == "app-1"


def test_a_browser_may_send_and_read_it():
    from app.middleware.cors import ALLOW_HEADERS, EXPOSE_HEADERS

    assert "x-request-id" in [h.strip().lower() for h in ALLOW_HEADERS.split(",")]
    assert "x-request-id" in [h.strip().lower() for h in EXPOSE_HEADERS.split(",")]
