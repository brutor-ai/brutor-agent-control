# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`GET /v1/admin/identity/network-classification`: what the core classifies
client networks with, read from the core's internal route with the platform
service key, member for member (never a path), plus whether a rule refusing
API keys by network class can be enforced with it.

The age of the cloud range files is the core's to judge: each provider's
`level` (`fresh`, `warning` past 14 days, `critical` past 25, `stale` past
30 or more than a day ahead of the clock) and `stale`; this route surfaces
both per provider and `stale` overall, and `key_rule` says
whether a `key_refused_network_classes` rule naming `cloud` or `other` is
failing closed now. The core unreachable, answering an error, or answering
something that is not a status: 503 `network_classification_core_unavailable`.
"""

from __future__ import annotations

import httpx
import pytest

from app.services import core_identity_client
from tests.test_identity_policy_routes import harness_on
from tests.test_verify_token_route import CORE, SERVICE_KEY, StubCore

ROUTE = "/v1/admin/identity/network-classification"


def _status(*, stale=False, configured=True, providers=None, error=None, level=None):
    level = level or ("stale" if stale else "fresh")
    providers = providers if providers is not None else [
        {"provider": "aws", "fetched_at": "2026-11-20T03:00:00Z", "sha256": "a" * 64, "prefixes": 9876,
         "loaded": True, "error": None, "stale": stale, "level": level},
        {"provider": "gcp", "fetched_at": "2026-11-20T03:00:00Z", "sha256": "b" * 64, "prefixes": 812,
         "loaded": True, "error": None, "stale": False, "level": "fresh"},
    ]
    return {
        "cloud_ranges": {"configured": configured, "providers": providers,
                         "stale": any(p["stale"] for p in providers), "error": error},
        "mmdb": {"configured": True, "files": [
            {"database_type": "GeoLite2-ASN", "build_epoch": 1763600000, "loaded": True, "error": None}]},
        "loaded_at": "2026-11-20T03:01:00Z",
    }


@pytest.fixture(params=["sqlite"])
def h(request):
    yield from harness_on(request.param, "network_classification")


@pytest.fixture()
def core(monkeypatch):
    stub = StubCore()
    monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", CORE)
    monkeypatch.setenv("BRUTOR_GATEWAY_SERVICE_API_KEY", SERVICE_KEY)
    monkeypatch.setattr(core_identity_client, "_TRANSPORT", httpx.MockTransport(stub))
    return stub


def test_the_status_is_the_cores_with_the_key_rule(h, core):
    core.answer = _status()
    r = h.client.get(ROUTE, headers=h.headers())
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["cloud_ranges"] == _status()["cloud_ranges"]
    assert body["mmdb"] == _status()["mmdb"]
    assert body["loaded_at"] == "2026-11-20T03:01:00Z"
    assert body["key_rule"] == {"ranges_usable": True, "stale_after_days": 30}
    (request,) = core.requests
    assert request.method == "GET" and request.url.path == "/v1/internal/identity/network-classification"
    assert request.headers["authorization"] == f"Bearer {SERVICE_KEY}"
    assert request.headers["x-tenant-id"] == "t1"


@pytest.mark.parametrize(
    "status, usable",
    [
        (_status(stale=True), False),
        (_status(configured=False, providers=[]), False),
        (_status(providers=[], error="provenance_missing"), False),
        (_status(providers=[{"provider": "aws", "fetched_at": None, "sha256": None, "prefixes": 0,
                             "loaded": False, "error": "sha256_mismatch", "stale": False, "level": None}]), False),
    ],
    ids=["a_stale_provider", "not_configured", "provenance_missing", "a_provider_that_did_not_load"],
)
def test_staleness_and_missing_ranges_are_surfaced(h, core, status, usable):
    core.answer = status
    body = h.client.get(ROUTE, headers=h.headers()).json()
    assert body["key_rule"]["ranges_usable"] is usable
    assert body["cloud_ranges"]["stale"] == status["cloud_ranges"]["stale"]
    assert [p["stale"] for p in body["cloud_ranges"]["providers"]] == [
        p["stale"] for p in status["cloud_ranges"]["providers"]]


@pytest.mark.parametrize("level, usable", [("fresh", True), ("warning", True), ("critical", True),
                                           ("stale", False)])
def test_each_providers_age_level_is_the_cores(h, core, level, usable):
    core.answer = _status(level=level, stale=level == "stale")
    body = h.client.get(ROUTE, headers=h.headers()).json()
    assert [p["level"] for p in body["cloud_ranges"]["providers"]] == [level, "fresh"]
    assert body["key_rule"]["ranges_usable"] is usable


def test_a_provider_that_did_not_load_has_no_level(h, core):
    core.answer = _status(providers=[{"provider": "azure", "fetched_at": None, "sha256": None, "prefixes": 0,
                                      "loaded": False, "error": "missing", "stale": False, "level": None}])
    body = h.client.get(ROUTE, headers=h.headers()).json()
    assert body["cloud_ranges"]["providers"][0]["level"] is None


@pytest.mark.parametrize("level", ["ancient", "WARNING", 3])
def test_a_level_the_core_never_sends_is_not_a_status(h, core, level):
    core.answer = _status(level=level)
    r = h.client.get(ROUTE, headers=h.headers())
    assert r.status_code == 503, r.text
    assert "network_classification_core_unavailable" in r.text


def test_a_provider_without_a_level_is_not_a_status(h, core):
    status = _status()
    del status["cloud_ranges"]["providers"][0]["level"]
    core.answer = status
    assert h.client.get(ROUTE, headers=h.headers()).status_code == 503


def test_a_path_the_core_never_sends_is_never_returned(h, core):
    status = _status()
    status["cloud_ranges"]["dir"] = "/etc/brutor/cloud-ip-ranges"
    status["mmdb"]["files"][0]["path"] = "/srv/GeoLite2-ASN.mmdb"
    core.answer = status
    text = h.client.get(ROUTE, headers=h.headers()).text
    assert "/etc/brutor" not in text and "/srv/" not in text


@pytest.mark.parametrize("failure", ["unreachable", "error_status", "not_json", "not_a_status"])
def test_the_core_not_answering_is_503(h, core, failure):
    if failure == "unreachable":
        core.raises = httpx.ConnectError("refused")
    elif failure == "error_status":
        core.status = 500
    elif failure == "not_json":
        core.raw = b"<html>"
    else:
        core.answer = {"cloud_ranges": "nothing"}
    r = h.client.get(ROUTE, headers=h.headers())
    assert r.status_code == 503, r.text
    assert "network_classification_core_unavailable" in r.text
