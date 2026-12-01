# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A Community build has no discovery routes at all: absent, not forbidden.

Shadow-AI discovery is Enterprise-only (`editions.yaml`, route prefixes
`/v1/admin/discovery` and `/v1/discovery`). A Community control plane does
not mount the signed ingest or the register, so every discovery request,
signed, authenticated or not, is answered 404 by the router: never a 401 or
403 that would tell a caller the route exists behind a check. The contrast
row is a Community admin route that does exist, which answers an
unauthenticated request 401: the 404 is not how this application answers
everything.

The discovery smoke's Community half (layer 1 of the discovery smoke; the
Enterprise half is `enterprise/tests/discovery/test_discovery_scanner_smoke.py`).
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.database.models.tenant import Tenant
from tests.app_factory import create_community_app

#: Every route of the Enterprise discovery routers (admin and ingest), with
#: a body where the route takes one.
DISCOVERY_REQUESTS = [
    ("POST", "/v1/discovery/events", {"schema_version": "1.0", "source": {"tenant_id": "default"}}),
    ("POST", "/v1/discovery/agent-events", {"source": {"tenant_id": "default"}, "events": []}),
    ("GET", "/v1/admin/discovery/assets", None),
    ("GET", "/v1/admin/discovery/assets/some-id", None),
    ("POST", "/v1/admin/discovery/assets/some-id/dismiss", {}),
    ("POST", "/v1/admin/discovery/assets/some-id/onboard", {}),
    ("POST", "/v1/admin/discovery/reconcile", None),
    ("GET", "/v1/admin/discovery/devices", None),
    ("GET", "/v1/admin/discovery/agent-events", None),
    ("GET", "/v1/admin/discovery/coverage", None),
    ("GET", "/v1/admin/discovery/collector-keys", None),
    ("POST", "/v1/admin/discovery/collector-keys", {"collector_id": "c", "public_key": "x",
                                                     "expires_at": "2027-01-01T00:00:00Z"}),
    ("POST", "/v1/admin/discovery/collector-keys/k/rotate", {}),
    ("POST", "/v1/admin/discovery/collector-keys/k/revoke", None),
    ("GET", "/v1/admin/discovery/ingest-adapters", None),
]


@pytest.fixture(scope="module")
def community():
    """The Community application over an in-memory database with the one
    tenant, `default`: the database the middlewares read before any route
    is matched (a Community install has it)."""
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False},
                           poolclass=StaticPool, future=True)
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    with factory() as s:
        s.add(Tenant(id="default", name="default", display_name="Default", primary_contact_email="ops@default.example",
                     is_active=True, is_default=True))
        s.commit()

    def session():
        s = factory()
        try:
            yield s
        finally:
            s.close()

    app = create_community_app()
    app.dependency_overrides[get_db] = session
    patch = pytest.MonkeyPatch()
    # The middlewares that read the database before routing (tenant,
    # maintenance mode) take it from their own `get_db` import.
    for middleware in ("app.middleware.tenant", "app.middleware.maintenance"):
        patch.setattr(f"{middleware}.get_db", session)
    try:
        yield app, TestClient(app, raise_server_exceptions=False)
    finally:
        patch.undo()
        engine.dispose()


def test_the_community_application_mounts_no_discovery_route(community):
    app, _ = community
    paths = sorted({getattr(r, "path", "") for r in app.routes})
    assert paths, "the Community application has no routes"
    mounted = [p for p in paths if p.startswith(("/v1/discovery", "/v1/admin/discovery"))]
    assert mounted == []


@pytest.mark.parametrize("method, path, body", DISCOVERY_REQUESTS, ids=[f"{m} {p}" for m, p, _ in DISCOVERY_REQUESTS])
@pytest.mark.parametrize("auth", [None, "Bearer not-a-token"], ids=["anonymous", "bearer"])
def test_every_discovery_request_is_not_found(community, method, path, body, auth):
    _, client = community
    headers = {"Authorization": auth} if auth else {}
    r = client.request(method, path, json=body, headers=headers)
    assert r.status_code == 404, f"{method} {path}: {r.status_code} {r.text[:300]}"
    assert r.json() == {"detail": "Not Found"}, r.text[:300]


def test_a_community_admin_route_that_exists_answers_401(community):
    """The contrast: the 404 above is the route's absence, not a blanket answer."""
    _, client = community
    r = client.get("/v1/admin/mcp-servers")
    assert r.status_code == 401, f"{r.status_code} {r.text[:300]}"
