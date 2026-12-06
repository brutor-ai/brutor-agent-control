# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What the signed-in `GET /version` reports of the composition, and what the
public `GET /auth/info` lists of the sign-in methods.

* `features`: every Enterprise feature of the boundary file, `available`
  when the application is composed of it and `licensed` as the licence of
  the composition answers (null without one). Derived from the composition,
  never written down: a Community application reports every feature
  unavailable and unlicensed, an application composed of a feature reports
  that one available.
* `api`: the name of the document the application serves and its digest
  (RFC 8785 text without `info.version`, SHA-256), equal to the digest of
  the recorded Community document for the Community application.
* `/auth/info`: each sign-in method whose endpoint the process serves; the
  device sign-in exactly when its endpoint is mounted.

The Enterprise half (the full composition, the licence's answers) is
`enterprise/tests/test_service_capabilities.py`.
"""

from __future__ import annotations

import hashlib
import json

import pytest
from fastapi import APIRouter

from app.api.v1.endpoints import service_info
from app.composition import capabilities
from app.composition.capabilities import FeatureCapability, api_digest, feature_capabilities
from app.composition.edition import COMMUNITY, ENTERPRISE
from app.composition.extensions import EXTENSION_INTERFACE_VERSION, Extension, compose
from app.composition.features import BOUNDARY_FEATURES, CLUSTERING, ENTERPRISE_FEATURES, PORTAL
from app.core.logging_system import BrutorLogger
from app.services.config_manager import ConfigManager
from tests.admin_endpoint_harness import build_admin_harness
from tests.app_factory import create_community_app
from tests.edition_boundary import edition_boundary_file
from tests.openapi_documents import COMMUNITY_SNAPSHOT_PATH

# The keys the old hard-coded map had: none of them is a capability.
RETIRED_FEATURE_KEYS = (
    "multi_tenancy",
    "rbac",
    "audit_logging",
    "mcp_server_management",
    "virtual_server_management",
    "llm_model_management",
    "api_key_management",
    "user_management",
    "guardrail_management",
)


@pytest.fixture()
def h():
    harness = build_admin_harness(
        [service_info.create_service_info_router(ConfigManager(), BrutorLogger("test-capabilities"))],
        logger_name="test-capabilities",
    )
    yield harness
    harness.close()


def _version(h) -> dict:
    r = h.client.get("/v1/version", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.json()


# --- the ids ------------------------------------------------------------------


def test_the_reported_ids_are_the_enterprise_features_of_the_boundary_file():
    assert BOUNDARY_FEATURES == frozenset(edition_boundary_file()["enterprise_features"])
    # The features the control plane has a part of, and the one it has none of yet.
    assert BOUNDARY_FEATURES - ENTERPRISE_FEATURES == {CLUSTERING}


# --- the features: derived from the composition --------------------------------


def test_nothing_composed_and_no_licence_is_every_feature_unavailable_and_unlicensed():
    caps = feature_capabilities((), None)
    assert list(caps) == sorted(BOUNDARY_FEATURES)
    assert set(caps.values()) == {FeatureCapability(available=False, licensed=None)}


def test_a_composed_feature_is_available_and_the_licence_answers_for_each():
    asked = []

    def licence(feature: str) -> bool:
        asked.append(feature)
        return feature == PORTAL

    caps = feature_capabilities({PORTAL}, licence)
    assert caps[PORTAL] == FeatureCapability(available=True, licensed=True)
    assert caps[CLUSTERING] == FeatureCapability(available=False, licensed=False)
    assert sorted(asked) == sorted(BOUNDARY_FEATURES)


def test_an_answer_of_the_licence_that_is_not_true_is_not_licensed():
    caps = feature_capabilities((), lambda feature: "yes")  # type: ignore[arg-type,return-value]
    assert {cap.licensed for cap in caps.values()} == {False}


def test_a_composition_of_a_feature_the_boundary_does_not_name_is_refused():
    with pytest.raises(ValueError, match="not Enterprise Edition features"):
        feature_capabilities({"teleportation"}, None)


def test_a_community_application_is_composed_of_no_feature_and_has_no_licence():
    app = create_community_app()
    assert app.state.edition == COMMUNITY
    assert app.state.enterprise_features == frozenset()
    assert app.state.feature_licence is None


def test_a_community_build_never_reports_an_enterprise_capability(h):
    # The harness is the Community composition when the run is the Community
    # Edition; whatever the run, an application that states it is composed
    # of nothing reports nothing.
    h.app.state.enterprise_features = frozenset()
    h.app.state.feature_licence = None
    h.app.state.edition = COMMUNITY
    body = _version(h)
    assert set(body["features"]) == BOUNDARY_FEATURES
    for feature, cap in body["features"].items():
        assert cap == {"available": False, "licensed": None}, feature
    for retired in RETIRED_FEATURE_KEYS:
        assert retired not in body["features"]


def test_the_answer_follows_what_the_application_is_composed_of(h):
    h.app.state.enterprise_features = frozenset({PORTAL})
    h.app.state.feature_licence = lambda feature: feature == PORTAL
    h.app.state.edition = ENTERPRISE
    body = _version(h)
    assert body["edition"] == ENTERPRISE
    assert body["features"][PORTAL] == {"available": True, "licensed": True}
    assert body["features"]["knowledge_base"] == {"available": False, "licensed": False}
    assert body["api"]["document"] == "control-plane-enterprise"


def test_the_version_answer_has_exactly_its_keys(h):
    body = _version(h)
    assert set(body) == {"service", "version", "edition", "api", "features"}
    assert set(body["api"]) == {"document", "sha256"}
    assert body["version"] == ConfigManager().get_version()
    assert body["service"] == service_info.SERVICE_NAME


# --- one licence per composition ------------------------------------------------


def test_two_extensions_that_answer_for_the_licence_are_refused():
    first = Extension(name="one", interface_version=EXTENSION_INTERFACE_VERSION, feature_licence=lambda f: True)
    second = Extension(name="two", interface_version=EXTENSION_INTERFACE_VERSION, feature_licence=lambda f: False)
    with pytest.raises(ValueError, match="one licence"):
        compose([first, second])


def test_the_composition_carries_the_licence_of_its_extension():
    def licence(feature: str) -> bool:
        return False

    assert compose([]).feature_licence is None
    assert (
        compose([Extension(name="licensor", interface_version=EXTENSION_INTERFACE_VERSION, feature_licence=licence)])
        .feature_licence
        is licence
    )


# --- the API document ------------------------------------------------------------


def _recorded_community_digest() -> str:
    return api_digest(json.loads(COMMUNITY_SNAPSHOT_PATH.read_text(encoding="utf-8")))


def test_the_digest_of_the_community_application_is_the_digest_of_its_recording():
    assert api_digest(create_community_app().openapi()) == _recorded_community_digest()


def test_the_digest_leaves_out_the_version_and_nothing_else():
    document = {"openapi": "3.1.0", "info": {"title": "t", "version": "1.2.3"}, "paths": {"/a": {}}}
    released = {**document, "info": {"title": "t", "version": "9.9.9"}}
    assert api_digest(document) == api_digest(released)
    assert api_digest(document) == api_digest({**document, "info": {"title": "t"}})
    assert api_digest(document) != api_digest({**document, "paths": {"/a": {}, "/b": {}}})
    assert document["info"]["version"] == "1.2.3", "the document is not changed"
    # The vector the core gateway's `edition::api_digest` pins.
    expected = hashlib.sha256(b'{"info":{"title":"t"},"openapi":"3.1.0","paths":{"/a":{}}}').hexdigest()
    assert api_digest(document) == expected == "44de50a7295c55d54084772d5a72cc480b2fb33141a2ad701128105ced73d71e"


def test_the_version_names_the_document_the_application_serves(h):
    h.app.state.edition = COMMUNITY
    body = _version(h)
    assert body["api"]["document"] == capabilities.api_document_name(COMMUNITY) == "control-plane-community"
    assert body["api"]["sha256"] == api_digest(h.app.openapi())
    # Computed once per application.
    assert h.app.state.api_digest == body["api"]["sha256"]


# --- /auth/info: the sign-in methods ---------------------------------------------


def test_the_device_sign_in_is_listed_exactly_when_its_endpoint_is_served():
    assert ("device", None, "/v1/admin/auth/device") in service_info.SIGN_IN_ROUTES
    device = APIRouter()

    @device.post("/admin/auth/device")
    def start():  # pragma: no cover
        return {}

    without = build_admin_harness(
        [service_info.create_service_info_router(ConfigManager(), BrutorLogger("test-auth-info"))],
        logger_name="test-auth-info",
    )
    with_device = build_admin_harness(
        [service_info.create_service_info_router(ConfigManager(), BrutorLogger("test-auth-info")), device],
        logger_name="test-auth-info",
    )
    try:
        listed = without.client.get("/v1/auth/info").json()["sign_in"]
        assert "device" not in {entry["method"] for entry in listed}
        listed = with_device.client.get("/v1/auth/info").json()["sign_in"]
        assert {"method": "device", "admin_type": None, "endpoint": "/v1/admin/auth/device",
                "client_kinds": ["cli"]} in listed
        assert {"method": "password", "admin_type": "tenant", "endpoint": "/v1/admin/users/tenant/login",
                "client_kinds": ["console", "cli"]} in listed
    finally:
        without.close()
        with_device.close()
