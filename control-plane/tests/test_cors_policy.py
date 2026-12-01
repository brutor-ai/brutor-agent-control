# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The Control Plane's cross-origin policy.

* The origins a browser may call the admin API from are listed in
  `BRUTOR_CORS_ORIGINS`, always: the variable is required and has no
  default, so no installation runs on a localhost list it never chose.
  Each entry is an origin (`scheme://host[:port]`), never `*` or a URL with
  a path.
* A response says whom it was for: `Access-Control-Allow-Origin` is the
  request's own listed origin, never `*` and never another origin, and
  every response carries `Vary: Origin`, because the answer to one origin
  is not the answer to another (a shared cache must not hand one to the
  other).
"""

import pytest
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from app import env_vars
from app.env_registry import EnvError

ALLOWED = "https://admin.example.test"
OTHER = "https://evil.example.test"


class _Config:
    def __init__(self, origins):
        self._origins = origins

    def get_cors_origins(self):
        return list(self._origins)


def _client(origins=(ALLOWED,), vary=None):
    from app.middleware.cors import CORSMiddleware

    def ok(request):
        response = PlainTextResponse("ok")
        if vary:
            response.headers["Vary"] = vary
        return response

    app = Starlette(routes=[Route("/v1/admin/thing", ok, methods=["GET", "POST"])])
    app.add_middleware(CORSMiddleware, config_manager=_Config(origins))
    return TestClient(app)


def _vary(response):
    return [part.strip().lower() for part in response.headers.get("vary", "").split(",") if part.strip()]


# --- the variable --------------------------------------------------------------------


def test_the_origins_are_required_and_have_no_default():
    assert env_vars.BRUTOR_CORS_ORIGINS.required is True
    assert env_vars.BRUTOR_CORS_ORIGINS.default is None


def test_a_missing_list_is_refused_at_start(monkeypatch):
    from app.env_registry import REGISTRY

    monkeypatch.delenv("BRUTOR_CORS_ORIGINS", raising=False)
    missing = [(p.kind, p.name) for p in REGISTRY.view(enterprise=False).problems(missing=True) if p.name == "BRUTOR_CORS_ORIGINS"]
    assert missing == [("missing", "BRUTOR_CORS_ORIGINS")]


@pytest.mark.parametrize(
    "value",
    [
        "*",
        "https://admin.example.test, *",
        "admin.example.test",
        "https://admin.example.test/",
        "https://admin.example.test/console",
        "ftp://admin.example.test",
        "https://",
        "https://admin.example.test:0",
        "https://admin.example.test:99999",
        "https://*.example.test",
        "https://user@admin.example.test",
        "https://admin.example.test?x=1",
    ],
)
def test_an_entry_that_is_not_an_origin_is_refused(monkeypatch, value):
    monkeypatch.setenv("BRUTOR_CORS_ORIGINS", value)
    with pytest.raises(EnvError):
        env_vars.BRUTOR_CORS_ORIGINS.items()


def test_origins_are_read_as_listed(monkeypatch):
    monkeypatch.setenv(
        "BRUTOR_CORS_ORIGINS", "https://admin.example.test, http://localhost:3002,https://[::1]:8443"
    )
    assert env_vars.BRUTOR_CORS_ORIGINS.items() == [
        "https://admin.example.test",
        "http://localhost:3002",
        "https://[::1]:8443",
    ]


# --- the middleware ------------------------------------------------------------------


def test_a_listed_origin_is_answered_for_itself_with_credentials_and_vary():
    response = _client().get("/v1/admin/thing", headers={"Origin": ALLOWED})
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == ALLOWED
    assert response.headers["access-control-allow-credentials"] == "true"
    assert "origin" in _vary(response)


def test_an_unlisted_origin_gets_no_cors_headers_but_still_vary():
    response = _client().get("/v1/admin/thing", headers={"Origin": OTHER})
    assert "access-control-allow-origin" not in response.headers
    assert "access-control-allow-credentials" not in response.headers
    assert "origin" in _vary(response)


@pytest.mark.parametrize("origins", [(ALLOWED,), ()])
def test_a_request_without_origin_gets_no_allow_origin_at_all(origins):
    # Neither `*` (an empty list used to give it) nor the first listed origin.
    response = _client(origins).get("/v1/admin/thing")
    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers
    assert "access-control-allow-credentials" not in response.headers
    assert "origin" in _vary(response)


def test_an_empty_list_allows_no_origin():
    response = _client(()).get("/v1/admin/thing", headers={"Origin": ALLOWED})
    assert "access-control-allow-origin" not in response.headers


def test_vary_keeps_what_the_route_said():
    response = _client(vary="Accept-Encoding").get("/v1/admin/thing", headers={"Origin": ALLOWED})
    assert _vary(response) == ["accept-encoding", "origin"]


def test_a_preflight_of_a_listed_origin_is_answered_with_vary_and_the_csrf_header():
    response = _client().options(
        "/v1/admin/thing",
        headers={
            "Origin": ALLOWED,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type, x-csrf-token",
        },
    )
    assert response.status_code == 204
    assert response.headers["access-control-allow-origin"] == ALLOWED
    allowed_headers = [h.strip().lower() for h in response.headers["access-control-allow-headers"].split(",")]
    assert "x-csrf-token" in allowed_headers
    assert "origin" in _vary(response)


def test_a_preflight_of_an_unlisted_origin_is_refused_with_vary():
    response = _client().options(
        "/v1/admin/thing", headers={"Origin": OTHER, "Access-Control-Request-Method": "POST"}
    )
    assert response.status_code == 403
    assert "access-control-allow-origin" not in response.headers
    assert "origin" in _vary(response)
