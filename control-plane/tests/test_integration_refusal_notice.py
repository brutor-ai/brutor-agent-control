# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`POST /v1/internal/integrations/findings/refused`: the core's notice of an
mTLS partner's finding it refused as too large.

The core never forwards a body over 64 KiB; it sends this fixed-shape notice
instead (the verified credential and the tenant in the forward's headers, the
declared or observed size in the body, nothing of the partner's), so that the
abuse controls count the refusal exactly as the public route counts its own:

* a notice of a live credential answers what the public route answers an
  oversize body (413 `payload_too_large`), charged against the source's
  burst limit (429) and counted toward `rejected_abuse`, together with the
  credential's other rejections;
* a suspended credential's notice answers 403 and is not counted;
* only the gateway's own key (`BRUTOR_GATEWAY_SERVICE_API_KEY`, registered as
  the platform service key) is accepted; every other caller is 401 and
  nothing is counted;
* a notice that is not exactly the fixed shape is 422
  `integration_refusal_notice_invalid`, never counted and never echoed;
* notices racing on two workers, one Redis and one Postgres are
  `tests/test_integration_abuse_controls.py`'s (the suite's Redis is opted in
  there).

On in-memory SQLite, and on a throwaway Postgres when BRUTOR_PG_TESTS=1.
"""

from __future__ import annotations

import copy
import json
import os
from datetime import timedelta
from unittest import mock

import pytest

from app.services.integrations import abuse
from tests.admin_endpoint_harness import throwaway_pg_database
from tests.integration_partner_world import CASES, PLATFORM_KEY, TENANT, detail, partner_harness

NOTICE_PATH = "/v1/internal/integrations/findings/refused"
FINDINGS_PATH = "/v1/internal/integrations/findings"
CAP = 64 * 1024

PAYLOAD = {c["name"]: c for c in CASES["payload_cases"]}
MTLS_CASE = PAYLOAD["mtls_a_body_of_65537_bytes_is_refused_by_the_core"]
MTLS = MTLS_CASE["world"]["credentials"][0]["id"]
#: A secret credential of the same source, for the callers that are not the gateway.
SECRET_CASE = CASES["rate_cases"][0]
SECRET = "brutor_int_TEST-ONLY-current-not-a-real-secret"
#: What a partner put in its body: never in a notice, never in an answer.
PARTNER_TEXT = "Key seen in a public paste <script>alert(1)</script>"


@pytest.fixture(scope="module")
def harness():
    for url in throwaway_pg_database("pc_p7nt_notice"):
        with partner_harness(url) as h:
            yield h


def _world(h, **policy):
    world = copy.deepcopy(MTLS_CASE["world"])
    world["source_policy"].update({"burst_per_minute": 600, **policy})
    h.reset(MTLS_CASE["clock"])
    h.seed_world(world)
    return world


def notice(declared=None, observed=None, **override):
    body = {"refused": "too_large", "cap_bytes": CAP, "declared_bytes": declared, "observed_bytes": observed}
    body.update(override)
    return body


def gateway_headers(credential=MTLS, key=PLATFORM_KEY):
    return {
        "Authorization": f"Bearer {key}",
        "X-Tenant-ID": TENANT,
        "X-Brutor-Integration-Credential": credential,
        "Content-Type": "application/json",
    }


def _notify(h, body=None, *, headers=None, raw=None):
    payload = raw if raw is not None else json.dumps(body if body is not None else notice(declared=CAP + 1))
    return h.client.post(NOTICE_PATH, content=payload, headers=headers or gateway_headers())


def _rejections(h, credential=MTLS):
    """The credential's rejections within the last ten minutes, as the
    suspension rule counts them (the HTTP harness counts in this process, so
    the local counters are read directly: noting one more would change them)."""
    counters = abuse.counters_of(h.app)
    assert counters._redis is None
    bound = int((h.clock.now() - abuse.REJECTED_ABUSE_SPAN).timestamp() * 1000)
    return len([t for t in counters._local._rejections.get(credential, []) if t > bound])


# ---------------------------------------------------------------------------
# What a notice answers and counts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sizes", [{"declared": CAP + 1}, {"observed": CAP + 4096},
                                   {"declared": 10 * 1024 * 1024 * 1024}])
def test_a_notice_answers_413_and_counts_as_a_rejection(harness, sizes):
    h = harness
    _world(h)
    response = _notify(h, notice(**sizes))
    assert response.status_code == 413, response.text
    assert detail(response)["code"] == "payload_too_large"
    assert _rejections(h) == 1
    # The credential was used, as by any post of the public route.
    assert h.credential(MTLS).last_used_at is not None
    # Nothing was ingested: no finding, no item.
    assert h.finding("acme-0001") is None


def test_the_100th_rejection_suspends_whether_notices_or_422s(harness):
    h = harness
    _world(h)
    for i in range(60):
        forwarded = h.client.post(FINDINGS_PATH, content=json.dumps({
            "external_id": f"r-{i}", "credential_ref": "api_key:key-01JTESTKEY", "kind": "credential_leak",
            "severity": "warning", "title": ""}), headers=gateway_headers())
        assert forwarded.status_code == 422, forwarded.text
        h.clock.at += timedelta(seconds=1)
    for i in range(39):
        assert _notify(h, notice(observed=CAP + 1 + i)).status_code == 413
        h.clock.at += timedelta(seconds=1)
    assert h.credential(MTLS).suspended_at is None
    assert _notify(h).status_code == 413  # the 100th
    credential = h.credential(MTLS)
    assert credential.suspended_reason == "rejected_abuse" and credential.suspended_at is not None
    audits = [x for x in h.audit() if x.action == "integration_credential.suspend"]
    assert len(audits) == 1 and audits[0].resource_id == MTLS
    assert audits[0].details["counts"]["rejected_answers"] == 100
    assert h.items(f"integration:suspended:{MTLS}")[0].severity == "critical"
    # Suspended: every later notice answers 403 and counts nothing more.
    refused = _notify(h)
    assert refused.status_code == 403 and detail(refused)["code"] == "integration_credential_suspended"
    assert _rejections(h) == 100


def test_notices_never_suspend_without_suspend_on_abuse(harness):
    h = harness
    _world(h, suspend_on_abuse=False)
    for _ in range(110):
        assert _notify(h).status_code == 413
        h.clock.at += timedelta(seconds=1)
    assert h.credential(MTLS).suspended_at is None


def test_a_notice_is_charged_against_the_burst_limit(harness):
    h = harness
    _world(h, burst_per_minute=3)
    answers = [_notify(h).status_code for _ in range(5)]
    assert answers == [413, 413, 413, 429, 429]
    limited = _notify(h)
    assert detail(limited)["limit"] == "burst" and int(limited.headers["retry-after"]) >= 1
    item = h.items("integration:rate_limited:acme-sec:2026-11-23")[0]
    assert item.evidence["limits"] == {"burst": 3}
    # The burst limit is shared with the credential's findings.
    forwarded = h.client.post(FINDINGS_PATH, content=json.dumps({
        "external_id": "after", "credential_ref": "api_key:key-01JTESTKEY", "kind": "credential_leak",
        "severity": "warning", "title": "ok"}), headers=gateway_headers())
    assert forwarded.status_code == 429


def test_429_notices_in_three_windows_suspend_for_rate_abuse(harness):
    h = harness
    _world(h, burst_per_minute=1)
    for minute in (0, 11, 22):
        h.forget_burst()
        h.clock.at = h.clock.at.replace(minute=minute)
        assert _notify(h).status_code == 413
        assert _notify(h).status_code == 429
    assert h.credential(MTLS).suspended_reason == "rate_abuse"


def test_a_suspended_credentials_notice_answers_403_and_counts_nothing(harness):
    h = harness
    _world(h)
    response = h.client.post(f"/v1/admin/integration-credentials/{MTLS}/suspend",
                             json={"reason": "the partner reported a leaked key"}, headers=h.h.headers(TENANT))
    assert response.status_code == 200, response.text
    refused = _notify(h)
    assert refused.status_code == 403 and detail(refused)["code"] == "integration_credential_suspended"
    assert _rejections(h) == 0


@pytest.mark.parametrize("change", ["revoked", "expired", "another_tenant", "unknown", "not_mtls"])
def test_a_notice_of_a_credential_that_does_not_stand_is_401_and_not_counted(harness, change):
    h = harness
    _world(h)
    credential, tenant = MTLS, TENANT
    if change in ("revoked", "expired"):
        from app.database.models.integration_credential import IntegrationCredential

        def go(s):
            row = s.query(IntegrationCredential).filter(IntegrationCredential.id == MTLS).one()
            if change == "revoked":
                row.revoked_at, row.revoked_by = h.clock.now(), "admin"
            else:
                row.expires_at = h.clock.now() - timedelta(seconds=1)

        h.h.seed(go)
    elif change == "another_tenant":
        tenant = "t-elsewhere"
    elif change == "unknown":
        credential = "int-01JTESTNOSUCH0000000000000"
    else:
        seeded = copy.deepcopy(SECRET_CASE["world"])
        h.seed_credentials(seeded["credentials"][:1])
        credential = seeded["credentials"][0]["id"]
    headers = gateway_headers(credential)
    headers["X-Tenant-ID"] = tenant
    response = _notify(h, headers=headers)
    assert response.status_code == 401, response.text
    assert detail(response)["code"] == "integration_credential_invalid"
    assert _rejections(h, credential) == 0


# ---------------------------------------------------------------------------
# Only the gateway's own key
# ---------------------------------------------------------------------------


def _seed_other_platform_key(h, value):
    import hashlib

    from app.database.models.api_key import APIKey

    def go(s):
        s.add(APIKey(
            id="key-platform-other", tenant_id=TENANT, name="another platform key",
            key_hash=hashlib.sha256(value.encode()).hexdigest(), key_prefix=value[:20],
            scope="global", group_id=None, is_platform_service=True, enabled=True, created_by="system",
        ))

    h.h.seed(go)


@pytest.mark.parametrize("caller", ["none", "integration_secret", "api_key", "another_platform_key",
                                    "registered_but_revoked", "not_configured_here"])
def test_only_the_gateways_own_key_is_accepted(harness, caller):
    h = harness
    _world(h)
    seeded = copy.deepcopy(SECRET_CASE["world"])
    h.seed_credentials(seeded["credentials"][:1])
    headers = gateway_headers()
    env = {}
    if caller == "none":
        del headers["Authorization"]
    elif caller == "integration_secret":
        headers["Authorization"] = f"Bearer {SECRET}"
    elif caller == "api_key":
        headers["Authorization"] = "Bearer sk-not-the-gateways-key-0123456789abcdef"
    elif caller == "another_platform_key":
        other = "brutor-test-another-platform-key-not-real"
        _seed_other_platform_key(h, other)
        headers["Authorization"] = f"Bearer {other}"
    elif caller == "registered_but_revoked":
        from app.database.models.api_key import APIKey

        def go(s):
            s.query(APIKey).filter(APIKey.id == "key-platform-service").one().revoked = True

        h.h.seed(go)
    else:
        env = {"BRUTOR_GATEWAY_SERVICE_API_KEY": ""}
    with mock.patch.dict(os.environ, env):
        response = _notify(h, headers=headers)
    assert response.status_code == 401, response.text
    assert response.json() == {"detail": "The platform service key is required for this route."}
    assert _rejections(h) == 0
    assert h.credential(MTLS).last_used_at is None


def test_the_findings_route_too_takes_only_the_gateways_own_key(harness):
    h = harness
    _world(h)
    other = "brutor-test-another-platform-key-not-real"
    _seed_other_platform_key(h, other)
    response = h.client.post(FINDINGS_PATH, content=json.dumps({"external_id": "x"}),
                             headers=gateway_headers(key=other))
    assert response.status_code == 401
    assert response.json() == {"detail": "The platform service key is required for this route."}


def test_the_public_route_has_no_notice(harness):
    h = harness
    _world(h)
    headers = gateway_headers()
    headers["Authorization"] = f"Bearer {SECRET}"
    response = h.client.post("/v1/integrations/findings/refused", content=json.dumps(notice(declared=CAP + 1)),
                             headers=headers)
    assert response.status_code in (404, 405)


# ---------------------------------------------------------------------------
# The fixed shape, strictly
# ---------------------------------------------------------------------------


INVALID_NOTICES = {
    "a partner's member": notice(declared=CAP + 1, title=PARTNER_TEXT),
    "a partner's text as the reason": notice(declared=CAP + 1, refused=PARTNER_TEXT),
    "another refusal": notice(declared=CAP + 1, refused="unsupported_media_type"),
    "no reason": {k: v for k, v in notice(declared=CAP + 1).items() if k != "refused"},
    "no observed member": {k: v for k, v in notice(declared=CAP + 1).items() if k != "observed_bytes"},
    "another cap": notice(declared=CAP + 1, cap_bytes=CAP * 2),
    "neither size": notice(),
    "both sizes": notice(declared=CAP + 1, observed=CAP + 1),
    "a declared size within the cap": notice(declared=CAP),
    "an observed size within the cap": notice(observed=CAP),
    "a negative size": notice(declared=-1),
    "a size as text": notice(declared=str(CAP + 1)),
    "a size as a boolean": notice(declared=True),
    "a fractional size": notice(declared=CAP + 1.5),
    "a size past 63 bits": notice(declared=2 ** 63),
    "a cap as a boolean": notice(declared=CAP + 1, cap_bytes=True),
    "a list": [notice(declared=CAP + 1)],
}


@pytest.mark.parametrize("name", list(INVALID_NOTICES))
def test_a_notice_of_another_shape_is_422_and_counts_nothing(harness, name):
    h = harness
    _world(h)
    response = _notify(h, INVALID_NOTICES[name])
    assert response.status_code == 422, (name, response.text)
    assert detail(response)["code"] == "integration_refusal_notice_invalid"
    assert PARTNER_TEXT not in response.text and "script" not in response.text
    assert _rejections(h) == 0
    # The credential was never looked at: an invalid notice is the gateway's fault.
    assert h.credential(MTLS).last_used_at is None


@pytest.mark.parametrize("raw,content_type", [
    (b"not json", "application/json"),
    (b'{"refused":"too_large","cap_bytes":65536,"declared_bytes":65537,"observed_bytes":null,'
     b'"refused":"too_large"}', "application/json"),
    (b'{"refused":"too_large","cap_bytes":65536,"declared_bytes":NaN,"observed_bytes":null}', "application/json"),
    (json.dumps(notice(declared=CAP + 1)).encode(), "text/plain"),
    (json.dumps(notice(declared=CAP + 1)).encode() + b" " * 2048, "application/json"),
    (b"\xff\xfe", "application/json"),
])
def test_a_notice_that_is_no_such_document_is_422(harness, raw, content_type):
    h = harness
    _world(h)
    headers = gateway_headers()
    headers["Content-Type"] = content_type
    response = _notify(h, raw=raw, headers=headers)
    assert response.status_code == 422, response.text
    assert detail(response)["code"] == "integration_refusal_notice_invalid"
    assert _rejections(h) == 0


def test_a_notice_chunked_past_its_cap_is_422(harness):
    h = harness
    _world(h)

    def chunks():
        for _ in range(8):
            yield b" " * 512

    response = h.client.post(NOTICE_PATH, content=chunks(), headers=gateway_headers())
    assert response.status_code == 422 and detail(response)["code"] == "integration_refusal_notice_invalid"
