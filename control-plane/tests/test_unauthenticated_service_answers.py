# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What the Control Plane says about itself to a caller that has not signed in.

Before sign-in a route answers only what sign-in or a probe needs: `/health`
the status and the time, `/auth/info` the edition and how to sign in. The
exact version, the feature list and the configuration answer a signed-in
administrator only (`/` and `/version`): an unauthenticated version helps
whoever looks for a deployment of a vulnerable release.

The pin: each unauthenticated route's exact answer keys. A field added to one
of them fails here, deliberately (docs: operations/health-and-version).
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints import service_info
from app.composition.edition import COMMUNITY, ENTERPRISE
from app.core.logging_system import BrutorLogger
from app.services.config_manager import ConfigManager
from tests.admin_endpoint_harness import build_admin_harness

# The unauthenticated routes of `service_info` and their exact answer keys.
UNAUTHENTICATED_ANSWER_KEYS = {
    "/health": {"status", "timestamp"},
    "/auth/info": {"edition", "sign_in"},
}
SIGN_IN_KEYS = {"method", "admin_type", "endpoint", "client_kinds"}
# The routes that answer a signed-in administrator only.
SIGNED_IN_ONLY = ("/", "/version")
FINGERPRINTS = ("version", "service", "uptime", "runtime", "features", "rbac")


@pytest.fixture()
def h():
    harness = build_admin_harness(
        [service_info.create_service_info_router(ConfigManager(), BrutorLogger("test-unauth"))],
        logger_name="test-unauth",
    )
    yield harness
    harness.close()


def test_the_pin_covers_every_route_of_the_router():
    router = service_info.create_service_info_router(ConfigManager(), BrutorLogger("test-unauth"))
    paths = {route.path for route in router.routes}
    assert paths == set(UNAUTHENTICATED_ANSWER_KEYS) | set(SIGNED_IN_ONLY)


@pytest.mark.parametrize("path", sorted(UNAUTHENTICATED_ANSWER_KEYS))
def test_each_unauthenticated_answer_has_exactly_its_keys(h, path):
    r = h.client.get(f"/v1{path}")
    assert r.status_code == 200, r.text
    assert set(r.json()) == UNAUTHENTICATED_ANSWER_KEYS[path], r.json()
    lowered = r.text.lower()
    for leaked in FINGERPRINTS:
        assert f'"{leaked}"' not in lowered, (path, leaked)
    assert ConfigManager().get_version() not in r.text


def test_auth_info_names_the_edition_and_the_sign_in_routes_that_exist(h):
    body = h.client.get("/v1/auth/info").json()
    assert body["edition"] in (COMMUNITY, ENTERPRISE)
    mounted = service_info._mounted_paths(h.app)
    assert body["sign_in"], body
    for entry in body["sign_in"]:
        assert set(entry) == SIGN_IN_KEYS, entry
        assert entry["method"] in ("password", "device"), entry
        assert entry["endpoint"] in mounted, entry
    by_type = {entry["admin_type"]: entry["endpoint"] for entry in body["sign_in"] if entry["method"] == "password"}
    assert by_type["tenant"] == "/v1/admin/users/tenant/login"
    # The system administrator's sign-in is listed exactly when it is served.
    assert ("system" in by_type) == ("/v1/admin/users/system/login" in mounted)
    # The session kinds each issues: a tenant administrator's password may
    # give a CLI session; a system administrator's never does (the device
    # sign-in only), and the device sign-in gives a CLI session.
    kinds = {(e["method"], e["admin_type"]): e["client_kinds"] for e in body["sign_in"]}
    assert kinds[("password", "tenant")] == ["console", "cli"]
    if "system" in by_type:
        assert kinds[("password", "system")] == ["console"]
    if ("device", None) in kinds:
        assert kinds[("device", None)] == ["cli"]


def test_auth_info_names_the_edition_the_app_was_composed_as(h):
    h.app.state.edition = ENTERPRISE
    assert h.client.get("/v1/auth/info").json()["edition"] == ENTERPRISE
    h.app.state.edition = COMMUNITY
    assert h.client.get("/v1/auth/info").json()["edition"] == COMMUNITY


@pytest.mark.parametrize("path", SIGNED_IN_ONLY)
def test_the_version_answers_a_signed_in_administrator_only(h, path):
    r = h.client.get(f"/v1{path}")
    assert r.status_code == 401, r.text
    assert ConfigManager().get_version() not in r.text
    r = h.client.get(f"/v1{path}", headers={"Authorization": "Bearer not-a-token"})
    assert r.status_code == 401, r.text


def test_the_signed_in_version_carries_the_version_and_the_edition(h):
    r = h.client.get("/v1/version", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["version"] == ConfigManager().get_version()
    assert body["edition"] in (COMMUNITY, ENTERPRISE)
    assert body["service"] == service_info.SERVICE_NAME
