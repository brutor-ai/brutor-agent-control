# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Who the partner routes let in, and who the admin routes keep out, across the
whole application (`tests/principal_matrix.py` sweeps `/v1/integrations/` and
`/v1/internal/integrations/` beside `/v1/admin/`):

* every admin route refuses a partner's integration secret (the `brutor_int_`
  prefix is the integration principal's, and it authenticates no admin route);
* the findings routes refuse an administrator's session, an API key, nothing at
  all; the public route ignores `X-Brutor-Integration-Credential`; the internal
  route takes the platform service key and nothing else.
"""

from __future__ import annotations

import pytest

from tests.admin_endpoint_harness import build_admin_harness
from tests.principal_matrix import PREFIXES, admin_routes, key, no_network, unlimited_limiter, url

SECRET = "brutor_int_TEST-ONLY-current-not-a-real-secret"
PARTNER = ("/v1/integrations/", "/v1/internal/integrations/")


@pytest.fixture(scope="module")
def app():
    """The Community composition's routers on a bare application (as the
    matrix asks them), on the harness's database and principals."""
    from app.database import get_db
    from tests.principal_matrix import community_app, community_registries

    h = build_admin_harness([], logger_name="test-integration-principals")
    with community_registries():
        real = community_app(h.app.dependency_overrides[get_db])
        h.app.router.routes.extend(r for r in real.router.routes if r not in h.app.router.routes)
        real.router.routes.extend(r for r in h.app.router.routes if r not in real.router.routes)
        real.state.rate_limiter = unlimited_limiter()
        yield real, h
    h.close()


def test_the_matrix_sweeps_the_partner_routes(app):
    real, _ = app
    assert set(PARTNER) <= set(PREFIXES)
    routes = {key(r) for r in admin_routes(real)}
    assert {"POST /v1/integrations/findings", "POST /v1/internal/integrations/findings"} <= routes


def test_no_admin_route_takes_an_integration_secret(app):
    """An integration secret is answered on every admin route exactly as no
    credential at all: it opens nothing (a route anybody may call answers
    both alike)."""
    from fastapi.testclient import TestClient

    real, _ = app
    client = TestClient(real, raise_server_exceptions=False)
    differs = []
    with no_network():
        for method, path in admin_routes(real):
            if path.startswith(PARTNER) or path == "/v1/admin/users/logout":
                continue
            anonymous = client.request(method, url(path), json={}, headers={"X-Tenant-ID": "t1"})
            partner = client.request(method, url(path), json={}, headers={
                "Authorization": f"Bearer {SECRET}", "X-Tenant-ID": "t1"})
            if partner.status_code != anonymous.status_code and partner.status_code not in (401, 403):
                differs.append(f"{method} {path}: {partner.status_code} (anonymous {anonymous.status_code})")
    assert not differs, differs


@pytest.mark.parametrize("path", ["/v1/integrations/findings", "/v1/internal/integrations/findings"])
def test_the_findings_routes_refuse_every_administrator_and_key(app, path):
    from fastapi.testclient import TestClient

    real, h = app
    client = TestClient(real, raise_server_exceptions=False)
    callers = {
        "anonymous": {},
        "tenant administrator": h.headers("t1"),
        "an API key": {"Authorization": "Bearer sk-not-a-partner-credential"},
        "the credential header alone": {"X-Brutor-Integration-Credential": "int-01JTESTSEC0000000000000000"},
    }
    with no_network():
        for name, headers in callers.items():
            response = client.post(path, json={}, headers={"X-Tenant-ID": "t1", **headers})
            assert response.status_code == 401, (name, response.status_code, response.text[:200])


def test_the_internal_route_names_the_platform_service_key(app):
    from fastapi.testclient import TestClient

    real, _ = app
    client = TestClient(real, raise_server_exceptions=False)
    response = client.post("/v1/internal/integrations/findings", json={}, headers={
        "Authorization": f"Bearer {SECRET}", "X-Tenant-ID": "t1",
        "X-Brutor-Integration-Credential": "int-01JTESTSEC0000000000000000"})
    assert response.status_code == 401
    assert response.json() == {"detail": "The platform service key is required for this route."}
